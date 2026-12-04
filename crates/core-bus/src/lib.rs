//! Unified async `CommandBus`, L0-L3 access middleware, SQLite FTS5 index,
//! shadow checkpoints, OS Keyring secrets, `.tplpkg` templates, and EventBus.

pub mod daemon;
pub mod owner;
pub mod profile;
pub mod sandbox;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL},
};
use chrono::Utc;
use ring::digest as ring_digest;
use ring::hmac as ring_hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

use wpmmcc_env_providers::{
    EnvContext, EnvOrchestrator, ServiceSpec, WorkspaceRecipe, is_compose_provider,
    load_workspace_recipe, redact_secrets,
};
use wpmmcc_p2p_sync::{
    P2pError,
    assist::{propose_assist, resolve_assist},
    chunked::{
        DEFAULT_CHUNK_BYTES, diff_sync_bundle_against_workspace_with_options,
        download_chunked_via_relay, send_chunked_via_relay,
    },
    e2ee::{
        e2ee_key_fingerprint, encode_e2ee_key_b64, generate_project_e2ee_key, open_e2ee_bundle,
        open_e2ee_payload, parse_e2ee_key_str, seal_e2ee_bundle, seal_e2ee_payload,
    },
    identity::{DeviceIdentity, derive_node_id},
    sync_bundle::{
        SyncApplyOptions, SyncBoundsConfig, SyncManifest, SyncPackOptions,
        advance_sync_baseline_selective, apply_sync_bundle_with_options, compute_manifest_blake3,
        extract_sync_manifest_from_bytes, load_tombstone_log, pack_sync_bundle_with_options,
        save_tombstone_log, update_tombstone_log,
    },
    transport::{
        DirectPullMemberVerifier, DirectPullVerifyError, DirectSyncListener, ProjectKeyResolver,
        RelayTicket, VerifiedPullMember, ack_relay_envelopes, direct_pull_bundle_v2,
        direct_push_bundle, discover_candidate_direct_addrs, poll_relay_inbox_leased,
        send_envelope_smart,
    },
};
use wpmmcc_pm_engine::{
    PmError,
    checkpoint::{
        self, clear_workspace_needs_recovery, create_checkpoint, is_workspace_needs_recovery,
    },
    checkpoint_cas,
    index::{EnvironmentInstanceRecord, LocalIndex},
    lock::ProjectWriteLock,
    official_templates::{instantiate_official_template_with_options, list_official_templates},
    secrets::{SecretBackend, list_secret_keys, resolve_runtime_secrets, set_secret},
    template::{
        TemplateImportOptions, TemplatePackOptions, TemplateUpgradeOptions,
        adopt_template_with_options, import_template_with_options, import_template_with_wizard,
        pack_template_with_options, preview_template, upgrade_template_with_options,
        validate_template,
    },
    github_scan::{
        detect_workspace_layout, ensure_missing_governance_files, soft_scan_public_git,
    },
    watcher::EchoSuppressor,
};
use wpmmcc_preview_proxy::PreviewProxyServer;
use wpmmcc_protocol::{
    AdvisoryWarning, AgentAdapterStatus, AgentRunStatus, AssetType, BoardCard, BoardColumn,
    ChangeDeltaCard, ChecklistItem, CloudInvitationItem, CloudP2pSyncReport, CloudSessionInfo,
    CloudSharedProjectItem, CloudTemplateItem, CommandEnvelope, CommandError, CommandRequest,
    DecisionCard, DecisionOption, DiagnosticBundleReport, EnvAction, ErrorCode, EventsPollResponse,
    ExecutionRecord, IssueRecord, IssueStatus, OperationState, P2pInboxItem, PermissionLevel,
    PreviewProxyInfo, PreviewTelemetryEvent, PreviewTelemetrySummary, ProjectBriefData,
    ProjectMode, ProjectProfile, ResponseMeta, RunTargetDef, RunningServiceSummary, SpecDocument,
    TemplateImportReport, TemplateMigrationManifest, TemplateTrustResetReport, WpmmccProject,
};

pub use profile::{
    LOCAL_MEMBERSHIP_KEY, ProfileConfig, StagingError, StagingFailure, StagingOutcome,
};
pub use wpmmcc_pm_engine::index::L3PendingRequest;
pub use wpmmcc_protocol::{BusEvent, EventsPollResponse as BusEventsPollResponse};

const EVENT_RING_CAPACITY: usize = 2048;

/// Lightweight summary of a declared `workspace.toml` service for owner/UI queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceServiceSummary {
    pub id: String,
    pub label: String,
    pub provider: String,
    pub port: Option<u32>,
    pub health_url: Option<String>,
}

struct RunningManagedService {
    summary: RunningServiceSummary,
    runtime: RunningServiceRuntime,
}

enum RunningServiceRuntime {
    Native(PathBuf, wpmmcc_env_providers::ServicePidRecord),
    Compose(Arc<EnvContext>, Box<wpmmcc_env_providers::ServiceSpec>),
}

/// Caller identity passed to `CommandBus::dispatch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CallerContext {
    /// Local desktop GUI user (authorized for L0-L3).
    HumanUi,
    /// Local `wpmmcc-dev` CLI caller. L3 allowed only when interactive TTY or valid UI Nonce.
    LocalCli {
        interactive_tty: bool,
        ui_nonce: Option<String>,
    },
    /// External Agent via `wpmmcc-dev-mcp`. Locked to a single `project_id`; L3 strictly forbidden.
    AgentMcp {
        session_project_id: Option<String>,
        session_id: String,
    },
}

/// Single authoritative execution bus for UI, CLI, and MCP adapters.
#[derive(Clone)]
pub struct CommandBus {
    pub profile: ProfileConfig,
    epoch: String,
    event_seq: Arc<AtomicU64>,
    event_ring: Arc<std::sync::Mutex<VecDeque<BusEvent>>>,
    events: broadcast::Sender<BusEvent>,
    index: Arc<LocalIndex>,
    secrets: Arc<SecretBackend>,
    echo_suppressor: EchoSuppressor,
    orchestrator: Arc<EnvOrchestrator>,
    identity: Arc<DeviceIdentity>,
    l3_fallback_key: [u8; 32],
    direct_listener: Arc<tokio::sync::Mutex<Option<Arc<DirectSyncListener>>>>,
    preview_proxies: Arc<tokio::sync::Mutex<BTreeMap<String, PreviewProxyServer>>>,
    active_cancellations: Arc<std::sync::Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>>,
    operation_notifiers: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Notify>>>>,
    resource_locks: Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    project_drain_locks: Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::RwLock<()>>>>>,
    storage_runtime_lock: Arc<tokio::sync::Mutex<()>>,
    hw_cache: Arc<std::sync::Mutex<Option<(Instant, wpmmcc_protocol::HardwareReport)>>>,
    storage_init_error: Option<String>,
    staging_error: Option<String>,
    /// Active cloud/local membership key; data lives under `memberships/<key>/`.
    active_membership: Arc<std::sync::RwLock<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CloudSessionMeta {
    api_base_url: String,
    email: String,
    updated_at: String,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
}

impl CommandBus {
    /// Create a new `CommandBus` bound to an isolated `ProfileConfig`.
    pub fn new(profile: ProfileConfig) -> Self {
        let mut storage_errors: Vec<String> = Vec::new();
        if let Err(err) = profile.ensure_dirs() {
            tracing::error!(
                error = %err,
                data_dir = %profile.data_dir.display(),
                "Failed to ensure profile storage directories"
            );
            storage_errors.push(format!("初始化数据目录失败: {err}"));
        }
        let staging_error = match profile.stage_bundled_binaries() {
            Ok(_) => None,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    bin_dir = %profile.bin_dir.display(),
                    "Failed to stage bundled sidecar binaries"
                );
                Some(err.to_string())
            }
        };
        let (tx, _) = broadcast::channel(512);
        let index = match LocalIndex::open_split(&profile.index_db_file, &profile.control_db_file) {
            Ok(idx) => idx,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    data_dir = %profile.data_dir.display(),
                    "Failed to open persistent SQLite index; write operations will be rejected"
                );
                storage_errors.push(format!("打开持久化 SQLite 索引失败: {err}"));
                LocalIndex::open_in_memory().expect("in-memory sqlite index")
            }
        };
        let storage_init_error = if storage_errors.is_empty() {
            None
        } else {
            Some(storage_errors.join("; "))
        };
        let secrets = SecretBackend::for_profile(&profile.profile_name, &profile.data_dir);
        // Migrate legacy flat cloud token into the active membership namespace once.
        let active_key = profile.read_active_membership_key();
        if let Ok(Some(legacy_tok)) = secrets.get_account_secret("access_token") {
            let scoped = secrets
                .get_membership_secret(&active_key, "access_token")
                .ok()
                .flatten();
            if scoped.is_none() {
                let _ = secrets.set_membership_secret(&active_key, "access_token", &legacy_tok);
            }
            let _ = secrets.delete_account_secret("access_token");
        }
        let identity = DeviceIdentity::load_or_create(&profile.data_dir.join("node-identity.json"))
            .unwrap_or_else(|_| DeviceIdentity::generate_ephemeral().expect("ephemeral node id"));
        let mut fallback_key = [0u8; 32];
        let _ = SystemRandom::new().fill(&mut fallback_key);
        let l3_fallback_key = load_or_create_l3_key_file(&profile.data_dir).unwrap_or(fallback_key);
        Self {
            profile,
            epoch: Uuid::new_v4().simple().to_string(),
            event_seq: Arc::new(AtomicU64::new(0)),
            event_ring: Arc::new(std::sync::Mutex::new(VecDeque::with_capacity(
                EVENT_RING_CAPACITY,
            ))),
            events: tx,
            index: Arc::new(index),
            secrets: Arc::new(secrets),
            echo_suppressor: EchoSuppressor::new(),
            orchestrator: Arc::new(EnvOrchestrator::default()),
            identity: Arc::new(identity),
            l3_fallback_key,
            direct_listener: Arc::new(tokio::sync::Mutex::new(None)),
            preview_proxies: Arc::new(tokio::sync::Mutex::new(BTreeMap::new())),
            active_cancellations: Arc::new(std::sync::Mutex::new(HashMap::new())),
            operation_notifiers: Arc::new(std::sync::Mutex::new(HashMap::new())),
            resource_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            project_drain_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            storage_runtime_lock: Arc::new(tokio::sync::Mutex::new(())),
            hw_cache: Arc::new(std::sync::Mutex::new(None)),
            storage_init_error,
            staging_error,
            active_membership: Arc::new(std::sync::RwLock::new(active_key)),
        }
    }

    /// Return the owner/bus boot epoch identifier used for event stream resync checks.
    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    /// Access the split `LocalIndex` (`index.sqlite` + `control.sqlite`).
    pub fn index(&self) -> &Arc<LocalIndex> {
        &self.index
    }

    fn active_membership_key(&self) -> String {
        self.active_membership
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn cloud_session_path(&self) -> PathBuf {
        self.profile
            .membership_cloud_session_path(&self.active_membership_key())
    }

    fn membership_backups_dir(&self) -> PathBuf {
        self.profile
            .membership_backups_dir(&self.active_membership_key())
    }

    fn membership_plugins_dir(&self) -> PathBuf {
        self.profile
            .membership_plugins_dir(&self.active_membership_key())
    }

    fn activate_membership(&self, key: &str) -> Result<String, CommandError> {
        let activated = self
            .profile
            .set_active_membership_key(key)
            .map_err(|e| internal_err(&format!("切换本机会员目录失败: {e}")))?;
        // Ensure plugin staging marker exists so the membership tree is inspectable.
        let plugins = self.profile.membership_plugins_dir(&activated);
        let marker = plugins.join("README.txt");
        if !marker.exists() {
            let _ = fs::write(
                &marker,
                "wpmmcc-dev membership plugin staging directory.\nAgent MCP binaries stay in the shared profile bin/; per-account plugin bundles and backups live here.\n",
            );
        }
        {
            let mut guard = self
                .active_membership
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = activated.clone();
        }
        Ok(activated)
    }

    fn set_cloud_access_token(&self, token: &str) -> Result<(), CommandError> {
        self.secrets
            .set_membership_secret(&self.active_membership_key(), "access_token", token)
            .map_err(pm_err_to_cmd_err)
    }

    fn get_cloud_access_token(&self) -> Option<String> {
        self.secrets
            .get_membership_secret(&self.active_membership_key(), "access_token")
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn delete_cloud_access_token(&self) -> Result<(), CommandError> {
        self.secrets
            .delete_membership_secret(&self.active_membership_key(), "access_token")
            .map_err(pm_err_to_cmd_err)
    }

    /// Return whether persistent SQLite initialization failed.
    pub fn has_storage_init_error(&self) -> bool {
        self.storage_init_error.is_some()
    }

    /// Return the sidecar staging diagnostic error captured during `CommandBus::new`, if any.
    pub fn last_staging_error(&self) -> Option<&str> {
        self.staging_error.as_deref()
    }

    fn collect_hardware_report_fresh(&self) -> wpmmcc_protocol::HardwareReport {
        let mut extra_dirs: Vec<PathBuf> = Vec::new();
        if let Some(env_bin) = std::env::var_os("WPMMCC_BIN_DIR")
            && !env_bin.is_empty()
        {
            extra_dirs.push(PathBuf::from(env_bin));
        }
        extra_dirs.push(self.profile.bin_dir.clone());
        let mut report = wpmmcc_hw_advisor::collect_hardware_report_with_bins(&extra_dirs);
        for tool in &mut report.tools {
            if !tool.installed {
                for dir in &extra_dirs {
                    if let Some(found) = check_executable_in_dir(dir, &tool.name) {
                        tool.installed = true;
                        tool.resolved_path = Some(found.to_string_lossy().to_string());
                        break;
                    }
                }
            }
        }
        if let Some(err_msg) = self.last_staging_error() {
            report.recommendations.push(format!(
                "内置 sidecar 二进制落位失败（请检查 bin 目录权限与占用后重启）：{err_msg}"
            ));
        }
        if let Ok(mut guard) = self.hw_cache.lock() {
            *guard = Some((Instant::now(), report.clone()));
        }
        report
    }

    fn get_cached_hardware_report(&self) -> wpmmcc_protocol::HardwareReport {
        const HW_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);
        if let Ok(guard) = self.hw_cache.lock()
            && let Some((ts, ref cached)) = *guard
            && ts.elapsed() < HW_CACHE_TTL
        {
            return cached.clone();
        }
        self.collect_hardware_report_fresh()
    }

    fn invalidate_hw_cache(&self) {
        if let Ok(mut guard) = self.hw_cache.lock() {
            *guard = None;
        }
    }

    fn mint_l3_ticket_from_parts(
        &self,
        command_id: &str,
        project_scope: &str,
        params_sha256: &str,
        ttl_secs: u64,
    ) -> Result<String, CommandError> {
        let key = load_or_create_l3_key_file(&self.profile.data_dir)
            .unwrap_or(self.l3_fallback_key);
        let ticket_id = format!("l3t_{}", Uuid::new_v4().simple());
        let issued_at_ms = Utc::now().timestamp_millis();
        let expires_at_ms = issued_at_ms.saturating_add((ttl_secs.min(3600) as i64) * 1000);

        self.index
            .insert_l3_ticket(
                &ticket_id,
                command_id,
                project_scope,
                params_sha256,
                issued_at_ms,
                expires_at_ms,
            )
            .map_err(pm_err_to_cmd_err)?;

        let payload = l3_ticket_signing_payload(
            &ticket_id,
            command_id,
            project_scope,
            params_sha256,
            expires_at_ms,
        );
        let hmac_key = ring_hmac::Key::new(ring_hmac::HMAC_SHA256, &key);
        let tag = ring_hmac::sign(&hmac_key, payload.as_bytes());
        let mac_b64 = B64_URL.encode(tag.as_ref());
        Ok(format!("{ticket_id}.{mac_b64}"))
    }

    /// Issue a cryptographically signed, single-use, short-lived L3 approval ticket bound to
    /// `(command_id, canonical_project_scope, params_sha256, expires_at_ms)` and stored in SQLite.
    ///
    /// Returned format: `<ticket_id>.<base64url_hmac_sha256>`.
    pub fn issue_l3_ui_ticket(
        &self,
        project_root: Option<&Path>,
        request: &CommandRequest,
        ttl_secs: u64,
    ) -> Result<String, CommandError> {
        let command_id = request.command_id();
        let project_scope = canonical_project_scope(project_root);
        let params_sha256 = canonical_request_sha256(request)?;
        self.mint_l3_ticket_from_parts(command_id, &project_scope, &params_sha256, ttl_secs)
    }

    /// Issue an L3 UI approval ticket strictly enforcing `CallerContext::HumanUi`.
    pub fn issue_l3_ui_ticket_for_caller(
        &self,
        caller: &CallerContext,
        project_root: Option<&Path>,
        request: &CommandRequest,
        ttl_secs: u64,
    ) -> Result<String, CommandError> {
        if !matches!(caller, CallerContext::HumanUi) {
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: "仅限桌面端人类 UI 上下文签发 L3 审批票据".to_string(),
                hint: "CLI 终端与外部 Agent/MCP 禁止自行签发 L3 票据，请在 wpmmcc-dev 桌面端完成人工审批。"
                    .to_string(),
                retryable: false,
            });
        }
        self.issue_l3_ui_ticket(project_root, request, ttl_secs)
    }

    /// List unexpired pending CLI L3 approval requests awaiting Desktop UI confirmation.
    pub fn list_pending_l3_requests(&self) -> Result<Vec<L3PendingRequest>, CommandError> {
        let now_ms = Utc::now().timestamp_millis();
        self.index
            .list_pending_l3_requests(now_ms)
            .map_err(pm_err_to_cmd_err)
    }

    /// Atomically approve a queued CLI L3 request from `CallerContext::HumanUi` and mint a
    /// single-use cryptographic `<ticket_id>.<hmac>` ticket bound to its exact command & params.
    pub fn approve_pending_l3_request(
        &self,
        caller: &CallerContext,
        request_id: &str,
        ttl_secs: u64,
    ) -> Result<String, CommandError> {
        if !matches!(caller, CallerContext::HumanUi) {
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: "仅限桌面端人类 UI 上下文批准终端 L3 审批队列请求".to_string(),
                hint: "CLI 终端与外部 Agent/MCP 严禁自批 L3 请求，请打开 wpmmcc-dev 桌面端人工审批。"
                    .to_string(),
                retryable: false,
            });
        }
        let clean_id = request_id.trim();
        if clean_id.is_empty() {
            return Err(invalid_params("request_id 不能为空"));
        }
        let now_ms = Utc::now().timestamp_millis();
        let Some(pending) = self
            .index
            .consume_pending_l3_request(clean_id, now_ms)
            .map_err(pm_err_to_cmd_err)?
        else {
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: format!("待审批 L3 请求 `{clean_id}` 不存在、已过期或已被处理"),
                hint: "请重新在 CLI 触发该命令以生成新的待审批请求。".to_string(),
                retryable: false,
            });
        };
        let ticket = self.mint_l3_ticket_from_parts(
            &pending.command_id,
            &pending.project_scope,
            &pending.params_sha256,
            ttl_secs,
        )?;
        self.emit("l3.approval_granted", None, &pending.request_id);
        Ok(ticket)
    }

    /// Lazily bind and return the local direct-P2P TCP sync listener (`0.0.0.0:<port>`).
    pub async fn ensure_direct_sync_listener(&self) -> Result<Arc<DirectSyncListener>, CommandError> {
        let mut guard = self.direct_listener.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let data_dir = self.profile.data_dir.clone();
        let key_resolver: ProjectKeyResolver = Arc::new(move |proj_id: &str| {
            if proj_id.is_empty()
                || proj_id.contains('/')
                || proj_id.contains('\\')
                || proj_id.contains("..")
            {
                return None;
            }
            let path = data_dir.join("p2p-keys").join(format!("{proj_id}.key"));
            let raw = fs::read_to_string(path).ok()?;
            parse_e2ee_key_str(&raw).ok()
        });
        let verifier_profile = self.profile.clone();
        let verifier_secrets = self.secrets.clone();
        let verifier_identity = self.identity.clone();
        let member_verifier: DirectPullMemberVerifier =
            Arc::new(move |proj_id, requester_node_id, _req_epoch| {
                let profile = verifier_profile.clone();
                let secrets = verifier_secrets.clone();
                let identity = verifier_identity.clone();
                Box::pin(async move {
                    let clean_proj_id = validate_safe_remote_id(&proj_id, "shared_project_id")
                        .map_err(|e| DirectPullVerifyError::NotMember(e.message))?;
                    let resolved = resolve_project_member_directory(
                        &profile,
                        &secrets,
                        &identity,
                        &clean_proj_id,
                        &[],
                        None,
                    )
                    .await
                    .map_err(|e| match e.code {
                        ErrorCode::AuthScopeViolation => DirectPullVerifyError::NotMember(e.message),
                        _ => DirectPullVerifyError::Unavailable(e.message),
                    })?;

                    let matched_pk = resolved
                        .node_pubkeys
                        .get(&requester_node_id)
                        .cloned()
                        .or_else(|| {
                            resolved.public_keys_b64.iter().find_map(|pk| {
                                let bytes = B64.decode(pk.as_bytes()).ok()?;
                                if derive_node_id(&bytes) == requester_node_id {
                                    Some(pk.clone())
                                } else {
                                    None
                                }
                            })
                        });
                    match matched_pk {
                        Some(public_key_b64) => Ok(VerifiedPullMember {
                            public_key_b64,
                            current_key_epoch: resolved.key_epoch,
                        }),
                        None => Err(DirectPullVerifyError::NotMember(format!(
                            "节点 {requester_node_id} 不在共享项目 `{clean_proj_id}` 的有效成员白名单中"
                        ))),
                    }
                })
            });
        let listener = Arc::new(
            DirectSyncListener::bind_with_auth(
                "0.0.0.0:0",
                Some(key_resolver),
                Some(member_verifier),
            )
            .await
            .map_err(p2p_err_to_cmd_err)?,
        );
        *guard = Some(listener.clone());
        Ok(listener)
    }

    fn verify_and_consume_l3_ticket(
        &self,
        token: &str,
        project_dir: Option<&Path>,
        request: &CommandRequest,
    ) -> Result<(), CommandError> {
        let deny = || CommandError {
            code: ErrorCode::AuthHumanApprovalRequired,
            message: format!(
                "L3 高危指令 `{}` 的审批票据无效、已过期、已复用或与目标项目/参数不匹配",
                request.command_id()
            ),
            hint: "请通过桌面端确认弹窗重新签发一次性 L3 审批票据，禁止伪造或重放 --ui-nonce。"
                .to_string(),
            retryable: false,
        };

        let trimmed = token.trim();
        let Some((ticket_id, mac_b64)) = trimmed.split_once('.') else {
            return Err(deny());
        };
        if ticket_id.is_empty() || mac_b64.is_empty() || mac_b64.contains('.') {
            return Err(deny());
        }
        let Ok(mac_bytes) = B64_URL.decode(mac_b64.as_bytes()) else {
            return Err(deny());
        };
        let Ok(Some(expires_at_ms)) = self.index.get_l3_ticket_expiry(ticket_id) else {
            return Err(deny());
        };

        let command_id = request.command_id();
        let project_scope = canonical_project_scope(project_dir);
        let Ok(params_sha256) = canonical_request_sha256(request) else {
            return Err(deny());
        };

        let key = load_or_create_l3_key_file(&self.profile.data_dir)
            .unwrap_or(self.l3_fallback_key);
        let hmac_key = ring_hmac::Key::new(ring_hmac::HMAC_SHA256, &key);
        let payload = l3_ticket_signing_payload(
            ticket_id,
            command_id,
            &project_scope,
            &params_sha256,
            expires_at_ms,
        );
        if ring_hmac::verify(&hmac_key, payload.as_bytes(), &mac_bytes).is_err() {
            return Err(deny());
        }

        let now_ms = Utc::now().timestamp_millis();
        if expires_at_ms < now_ms {
            return Err(deny());
        }

        match self.index.consume_l3_ticket(
            ticket_id,
            command_id,
            &project_scope,
            &params_sha256,
            now_ms,
        ) {
            Ok(true) => Ok(()),
            _ => Err(deny()),
        }
    }

    pub(crate) fn precheck_caller_scope_for_owner(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: &CommandRequest,
    ) -> Result<(), CommandError> {
        if matches!(caller, CallerContext::AgentMcp { .. })
            && (!req.is_mcp_exposed() || requires_l3_human_approval(req))
        {
            if matches!(
                req,
                CommandRequest::BoardUpsert {
                    column: BoardColumn::Done,
                    ..
                }
            ) {
                return Err(CommandError {
                    code: ErrorCode::AuthHumanApprovalRequired,
                    message: "只有人类验收确认后才能将任务卡片标记为已完成 (done)".to_string(),
                    hint: "请调用 submit_for_testing 提交白话验收步骤清单，将卡片移入待测试列等待人类确认。"
                        .to_string(),
                    retryable: false,
                });
            }
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: format!("指令 `{}` 禁止通过 MCP 协议暴露或调用", req.command_id()),
                hint: "L3 高危操作与系统初始化受安全防火墙保护，仅限人类在桌面端或交互终端确认执行。"
                    .to_string(),
                retryable: false,
            });
        }

        if let CallerContext::AgentMcp {
            session_project_id, ..
        } = caller
        {
            let is_global = matches!(
                req,
                CommandRequest::HwDoctor
                    | CommandRequest::MirrorRace { .. }
                    | CommandRequest::AgentScan
                    | CommandRequest::AgentInstall { .. }
                    | CommandRequest::AgentUninstall { .. }
                    | CommandRequest::ProjectInit { .. }
                    | CommandRequest::ProjectList
                    | CommandRequest::ProjectDelete { .. }
                    | CommandRequest::ProjectSearch { .. }
                    | CommandRequest::ProjectOrphanVolumesList
                    | CommandRequest::ProjectOrphanVolumeClear { .. }
                    | CommandRequest::TemplatePreview { .. }
                    | CommandRequest::TemplateValidate { .. }
                    | CommandRequest::GithubSoftScan { .. }
                    | CommandRequest::TemplateTrustReset { .. }
                    | CommandRequest::TemplateImport { .. }
                    | CommandRequest::CloudSessionStatus
                    | CommandRequest::CloudLogin { .. }
                    | CommandRequest::CloudLogout
                    | CommandRequest::CloudTemplatesList { .. }
                    | CommandRequest::CloudTemplateInstall { .. }
                    | CommandRequest::CloudSharedProjectsList
                    | CommandRequest::P2pIdentity
                    | CommandRequest::P2pSyncInbox { .. }
                    | CommandRequest::HwMigrateStorage { .. }
                    | CommandRequest::HwWslAssist { .. }
                    | CommandRequest::RuntimeCatalogList
                    | CommandRequest::RuntimeInstall { .. }
                    | CommandRequest::TemplateCatalogOfficial
                    | CommandRequest::TemplateInstantiateOfficial { .. }
                    | CommandRequest::DiagnosticsExport { .. }
                    | CommandRequest::RegistryRefresh { .. }
                    | CommandRequest::HardwareSerialList
                    | CommandRequest::HardwareSerialRead { .. }
                    | CommandRequest::AuditLogList { .. }
                    | CommandRequest::AgentRunList { .. }
                    | CommandRequest::ManageOperation { .. }
                    | CommandRequest::CloudAuthExchangeCode { .. }
                    | CommandRequest::CloudInvitationList
                    | CommandRequest::CloudInvitationRespond { .. }
                    | CommandRequest::CloudSharedProjectInvite { .. }
                    | CommandRequest::ProjectSetExecTrusted { .. }
                    | CommandRequest::RunningServicesList
                    | CommandRequest::RunningServicesStopAll
                    | CommandRequest::AdapterPreview { .. }
                    | CommandRequest::SchemasExport
            );
            if let CommandRequest::ManageOperation { operation_id, .. } = req {
                let bound_pid = session_project_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| CommandError {
                        code: ErrorCode::AuthScopeViolation,
                        message: "MCP 会话未绑定有效项目 (session_project_id=None)，已拒绝操作管理调用"
                            .to_string(),
                        hint: "请在包含有效 wpmmcc.json 的项目目录中启动 wpmmcc-dev-mcp。"
                            .to_string(),
                        retryable: false,
                    })?;
                if let Ok(Some(op)) = self.index.get_operation(operation_id.trim())
                    && op.project_id.as_deref() != Some(bound_pid)
                {
                    return Err(CommandError {
                        code: ErrorCode::AuthScopeViolation,
                        message: "跨项目越权访问被拦截：目标 operation 不属于当前 MCP 会话绑定的项目"
                            .to_string(),
                        hint: "仅允许查询、等待或取消当前项目作用域内的操作。".to_string(),
                        retryable: false,
                    });
                }
            }
            if !is_global
                && let Some(project_root) = project_dir.and_then(sandbox::find_project_root)
                && let Ok(project) = load_project(&project_root)
            {
                match session_project_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    None => {
                        return Err(CommandError {
                            code: ErrorCode::AuthScopeViolation,
                            message: "MCP 会话未绑定有效项目 (session_project_id=None)，已拒绝项目级操作".to_string(),
                            hint: "请在包含有效 wpmmcc.json 的项目目录中启动 wpmmcc-dev-mcp。".to_string(),
                            retryable: false,
                        });
                    }
                    Some(bound_id) if bound_id != project.project_id => {
                        return Err(CommandError {
                            code: ErrorCode::AuthScopeViolation,
                            message: "跨项目越权访问被拦截：会话绑定项目与目标目录不一致".to_string(),
                            hint: "请在对应项目的终端窗口中操作，禁止跨项目调用。".to_string(),
                            retryable: false,
                        });
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn authorize_caller(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: &CommandRequest,
    ) -> Result<(), CommandError> {
        if matches!(caller, CallerContext::AgentMcp { .. })
            && (!req.is_mcp_exposed() || requires_l3_human_approval(req))
        {
            if matches!(
                req,
                CommandRequest::BoardUpsert {
                    column: BoardColumn::Done,
                    ..
                }
            ) {
                return Err(CommandError {
                    code: ErrorCode::AuthHumanApprovalRequired,
                    message: "只有人类验收确认后才能将任务卡片标记为已完成 (done)".to_string(),
                    hint: "请调用 submit_for_testing 提交白话验收步骤清单，将卡片移入待测试列等待人类确认。"
                        .to_string(),
                    retryable: false,
                });
            }
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: format!("指令 `{}` 禁止通过 MCP 协议暴露或调用", req.command_id()),
                hint: "L3 高危操作与系统初始化受安全防火墙保护，仅限人类在桌面端或交互终端确认执行。"
                    .to_string(),
                retryable: false,
            });
        }

        if requires_l3_human_approval(req) {
            match caller {
                CallerContext::HumanUi => return Ok(()),
                CallerContext::AgentMcp { .. } => {
                    return Err(CommandError {
                        code: ErrorCode::AuthHumanApprovalRequired,
                        message: format!(
                            "L3 高危指令 `{}` 严禁由外部 Agent/MCP 调用",
                            req.command_id()
                        ),
                        hint: "请由人类用户在桌面端或经一次性票据确认后执行。".to_string(),
                        retryable: false,
                    });
                }
                CallerContext::LocalCli {
                    interactive_tty: _,
                    ui_nonce,
                } => {
                    let Some(token) = ui_nonce
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        let request_id = format!("l3req_{}", Uuid::new_v4().simple());
                        let project_scope = canonical_project_scope(project_dir);
                        let params_sha256 = canonical_request_sha256(req).unwrap_or_default();
                        let request_json = redact_request_json_for_queue(req);
                        let now_ms = Utc::now().timestamp_millis();
                        let expires_at_ms = now_ms.saturating_add(5 * 60 * 1000);
                        let pending = L3PendingRequest {
                            request_id: request_id.clone(),
                            command_id: req.command_id().to_string(),
                            project_dir: project_dir.map(|p| p.to_string_lossy().to_string()),
                            project_scope,
                            params_sha256,
                            request_json,
                            created_at_ms: now_ms,
                            expires_at_ms,
                            status: "pending".to_string(),
                        };
                        let _ = self.index.insert_pending_l3_request(&pending);
                        self.emit("l3.approval_requested", None, &request_id);
                        return Err(CommandError {
                            code: ErrorCode::AuthHumanApprovalRequired,
                            message: format!(
                                "L3 高危指令 `{}` 需要桌面端人类审批签发的一次性票据 (request_id={request_id})",
                                req.command_id()
                            ),
                            hint: format!(
                                "请打开 wpmmcc-dev 桌面端「项目 › 安全与密钥 -> 终端 L3 审批队列」批准请求 {request_id} 后传入 --ui-ticket <ticket> 执行"
                            ),
                            retryable: false,
                        });
                    };
                    self.verify_and_consume_l3_ticket(token, project_dir, req)?;
                }
            }
        }

        Ok(())
    }

    /// Resolve the managed `wpmmcc-dev-mcp` binary path, staging it from alongside the running
    /// executable (or Cargo's `deps/..` parent build directory) into `profile.bin_dir` if present.
    pub fn resolve_effective_mcp_bin(&self) -> PathBuf {
        let target = self.profile.mcp_binary_path();
        if target.is_file() {
            return target;
        }
        if let Ok(exe) = std::env::current_exe() {
            let mut candidates = Vec::new();
            if let Some(parent) = exe.parent() {
                candidates.push(parent.to_path_buf());
                if let Some(grandparent) = parent.parent() {
                    candidates.push(grandparent.to_path_buf());
                }
            }
            let bin_name = format!("wpmmcc-dev-mcp{}", std::env::consts::EXE_SUFFIX);
            for dir in candidates {
                let has_exact = dir.join(&bin_name).is_file();
                match self.profile.stage_binaries_from_dir(&dir) {
                    Ok(outcome) => {
                        if (has_exact
                            || !outcome.staged.is_empty()
                            || !outcome.up_to_date.is_empty())
                            && target.is_file()
                        {
                            return target;
                        }
                    }
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            source_dir = %dir.display(),
                            dest = %target.display(),
                            "Failed to stage wpmmcc-dev-mcp sidecar binary"
                        );
                        if target.is_file() {
                            return target;
                        }
                    }
                }
            }
        }
        target
    }

    fn mcp_extra_args(&self) -> Vec<String> {
        if self.profile.profile_name != "default" {
            vec!["--profile".to_string(), self.profile.profile_name.clone()]
        } else {
            vec![]
        }
    }

    /// Access the shared internal write echo suppressor used by the desktop watcher.
    pub fn echo_suppressor(&self) -> EchoSuppressor {
        self.echo_suppressor.clone()
    }

    /// Start the profile-scoped daemon notifier server and write `daemon.json`.
    pub fn start_daemon(&self) -> Result<daemon::DaemonHandle, String> {
        daemon::start_daemon_notifier(&self.profile, self.events.clone())
    }

    /// Best-effort push notification to desktop daemon when a CLI/MCP mutating call finishes.
    pub async fn notify_daemon_for_envelope(&self, env: &CommandEnvelope<serde_json::Value>) {
        if !env.ok || !is_mutating_command_id(&env.command_id) {
            return;
        }
        let evt = BusEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            epoch: self.epoch.clone(),
            seq: 0,
            event: format!("{}.completed", env.command_id),
            project_id: env.project_id.clone(),
            env_id: None,
            execution_id: None,
            detail: serde_json::Value::String(env.command_id.clone()),
            resync_required: false,
        };
        daemon::notify_daemon_best_effort(&self.profile, &evt).await;
    }

    /// Stop all background service processes and preview proxies managed by this bus instance.
    pub async fn shutdown_managed_services(&self) {
        self.stop_all_preview_proxies().await;
        self.orchestrator.stop_all().await;
    }

    /// Subscribe to state-change events emitted after write operations.
    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.events.subscribe()
    }

    /// Emit a typed `BusEvent` with monotonic sequence cursor into the 2048-entry ring buffer and broadcast channel.
    pub fn emit_scoped(
        &self,
        event: &str,
        project_id: Option<&str>,
        env_id: Option<&str>,
        execution_id: Option<&str>,
        detail: serde_json::Value,
    ) -> BusEvent {
        let seq = self.event_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let evt = BusEvent {
            event_id: format!("evt_{}", Uuid::new_v4().simple()),
            epoch: self.epoch.clone(),
            seq,
            event: event.to_string(),
            project_id: project_id.map(ToString::to_string),
            env_id: env_id.map(ToString::to_string),
            execution_id: execution_id.map(ToString::to_string),
            detail,
            resync_required: false,
        };
        if let Ok(mut ring) = self.event_ring.lock() {
            if ring.len() >= EVENT_RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(evt.clone());
        }
        let _ = self.events.send(evt.clone());
        evt
    }

    /// Ingest an externally pushed `BusEvent` (e.g. `POST /notify`), assigning this owner's `epoch` and next `seq`.
    pub fn push_external_event(&self, mut evt: BusEvent) -> BusEvent {
        let seq = self.event_seq.fetch_add(1, Ordering::SeqCst) + 1;
        if evt.event_id.trim().is_empty() {
            evt.event_id = format!("evt_{}", Uuid::new_v4().simple());
        }
        evt.epoch = self.epoch.clone();
        evt.seq = seq;
        evt.resync_required = false;
        if let Ok(mut ring) = self.event_ring.lock() {
            if ring.len() >= EVENT_RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(evt.clone());
        }
        let _ = self.events.send(evt.clone());
        evt
    }

    /// Poll buffered events since `since_seq` for `client_epoch`, signalling `resync_required` on gap or epoch change.
    pub fn poll_events(
        &self,
        since_seq: Option<u64>,
        client_epoch: Option<&str>,
    ) -> EventsPollResponse {
        let current_seq = self.event_seq.load(Ordering::SeqCst);
        let ring = self
            .event_ring
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let oldest_seq = ring.front().map(|e| e.seq).unwrap_or(0);

        if let Some(ce) = client_epoch.map(str::trim).filter(|s| !s.is_empty())
            && ce != self.epoch
        {
            return EventsPollResponse {
                epoch: self.epoch.clone(),
                current_seq,
                oldest_seq,
                resync_required: true,
                events: vec![],
            };
        }

        if let Some(since) = since_seq {
            let has_gap = if ring.is_empty() {
                since > current_seq
            } else {
                since < oldest_seq.saturating_sub(1) || since > current_seq
            };
            if has_gap {
                return EventsPollResponse {
                    epoch: self.epoch.clone(),
                    current_seq,
                    oldest_seq,
                    resync_required: true,
                    events: vec![],
                };
            }
            let events = ring
                .into_iter()
                .filter(|e| e.seq > since)
                .collect();
            return EventsPollResponse {
                epoch: self.epoch.clone(),
                current_seq,
                oldest_seq,
                resync_required: false,
                events,
            };
        }

        EventsPollResponse {
            epoch: self.epoch.clone(),
            current_seq,
            oldest_seq,
            resync_required: false,
            events: ring.into_iter().collect(),
        }
    }

    /// List declarative `run.json` targets for a validated project directory.
    pub fn list_run_targets_for_project(&self, project_dir: &str) -> Vec<RunTargetDef> {
        let Some(root) = validate_registered_or_valid_project_dir(project_dir) else {
            return vec![];
        };
        wpmmcc_preview_proxy::load_run_targets(&root).unwrap_or_default()
    }

    /// List declared `workspace.toml` services for a validated project directory.
    pub fn list_workspace_services_for_project(
        &self,
        project_dir: &str,
    ) -> Vec<WorkspaceServiceSummary> {
        let Some(root) = validate_registered_or_valid_project_dir(project_dir) else {
            return vec![];
        };
        let Ok(recipe) = load_workspace_recipe(&root) else {
            return vec![];
        };
        recipe
            .services
            .into_iter()
            .map(|s| WorkspaceServiceSummary {
                id: s.id,
                label: s.label,
                provider: s.provider,
                port: s.port,
                health_url: s.health_url,
            })
            .collect()
    }

    /// Start (or restart) an owner-managed `PreviewProxyServer` for `(project_dir, service_id)`.
    pub async fn start_service_preview_proxy(
        &self,
        service_id: &str,
        upstream_url: String,
        project_dir: Option<&str>,
    ) -> PreviewProxyInfo {
        let key = normalize_preview_key(project_dir, service_id);
        let mut guard = self.preview_proxies.lock().await;
        if let Some(prev) = guard.remove(&key) {
            prev.shutdown();
        }
        match PreviewProxyServer::start(upstream_url).await {
            Ok(srv) => {
                let info = srv.info();
                guard.insert(key, srv);
                let pid = project_dir
                    .and_then(|d| sandbox::find_project_root(Path::new(d)))
                    .and_then(|r| load_project(&r).ok())
                    .map(|p| p.project_id);
                self.emit_scoped(
                    "preview.started",
                    pid.as_deref(),
                    None,
                    None,
                    serde_json::json!({
                        "service_id": service_id,
                        "proxy_url": info.proxy_url,
                        "upstream_url": info.upstream_url,
                    }),
                );
                info
            }
            Err(_) => PreviewProxyInfo {
                running: false,
                proxy_url: None,
                upstream_url: None,
                telemetry_count: 0,
            },
        }
    }

    /// Stop an owner-managed `PreviewProxyServer` for `(project_dir, service_id)`.
    pub async fn stop_service_preview_proxy(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> PreviewProxyInfo {
        let key = normalize_preview_key(project_dir, service_id);
        let mut guard = self.preview_proxies.lock().await;
        if let Some(prev) = guard.remove(&key) {
            prev.shutdown();
            let pid = project_dir
                .and_then(|d| sandbox::find_project_root(Path::new(d)))
                .and_then(|r| load_project(&r).ok())
                .map(|p| p.project_id);
            self.emit_scoped(
                "preview.stopped",
                pid.as_deref(),
                None,
                None,
                serde_json::json!({ "service_id": service_id }),
            );
        }
        PreviewProxyInfo {
            running: false,
            proxy_url: None,
            upstream_url: None,
            telemetry_count: 0,
        }
    }

    /// Read buffered telemetry events from an owner-managed `PreviewProxyServer`.
    pub async fn get_service_preview_telemetry(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> Vec<PreviewTelemetryEvent> {
        let key = normalize_preview_key(project_dir, service_id);
        let guard = self.preview_proxies.lock().await;
        guard
            .get(&key)
            .map(PreviewProxyServer::recent_events)
            .unwrap_or_default()
    }

    /// Tear down any preview proxies bound to `project_root` (called on `env down` and `project.delete`).
    pub async fn stop_project_preview_proxies(&self, project_root: &Path) {
        let canon = fs::canonicalize(project_root)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| project_root.to_string_lossy().into_owned());
        let prefix = format!("{canon}::");
        let mut guard = self.preview_proxies.lock().await;
        let keys: Vec<String> = guard
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        for key in keys {
            if let Some(srv) = guard.remove(&key) {
                srv.shutdown();
            }
        }
    }

    /// Tear down all active preview proxies held by this bus/owner.
    pub async fn stop_all_preview_proxies(&self) {
        let mut guard = self.preview_proxies.lock().await;
        let keys: Vec<String> = guard.keys().cloned().collect();
        for key in keys {
            if let Some(srv) = guard.remove(&key) {
                srv.shutdown();
            }
        }
    }

    /// B6: Renew the scoped lease of an active `PreviewProxyServer`.
    pub async fn touch_service_preview_lease(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> bool {
        let key = normalize_preview_key(project_dir, service_id);
        let guard = self.preview_proxies.lock().await;
        if let Some(srv) = guard.get(&key) {
            srv.touch_lease();
            true
        } else {
            false
        }
    }

    /// B6: Sweep and stop expired `PreviewProxyServer` handles (`is_lease_expired(ttl)`),
    /// without ever terminating managed `env up` services.
    pub async fn sweep_expired_preview_proxies(&self, ttl: Duration) -> usize {
        let mut guard = self.preview_proxies.lock().await;
        let expired_keys: Vec<String> = guard
            .iter()
            .filter_map(|(k, srv)| srv.is_lease_expired(ttl).then_some(k.clone()))
            .collect();
        let count = expired_keys.len();
        for key in expired_keys {
            if let Some(srv) = guard.remove(&key) {
                srv.shutdown();
            }
        }
        count
    }

    /// B1: Build an aggregated `PreviewTelemetrySummary` for any active preview proxy bound to `project_root`.
    pub async fn get_project_preview_telemetry_summary(
        &self,
        project_root: &Path,
        max_events: usize,
    ) -> Option<PreviewTelemetrySummary> {
        let canon = fs::canonicalize(project_root)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| project_root.to_string_lossy().into_owned());
        let prefix = format!("{canon}::");
        let guard = self.preview_proxies.lock().await;
        let mut summaries: Vec<PreviewTelemetrySummary> = guard
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, srv)| srv.telemetry_summary(max_events))
            .collect();
        if summaries.is_empty() {
            return None;
        }
        let mut primary = summaries.remove(0);
        for extra in summaries {
            primary.error_count = primary.error_count.saturating_add(extra.error_count);
            primary.recent_events.extend(extra.recent_events);
        }
        if primary.recent_events.len() > max_events {
            let keep_from = primary.recent_events.len() - max_events;
            primary.recent_events = primary.recent_events.split_off(keep_from);
        }
        Some(primary)
    }

    /// Compute `(project_id, env_project_id, resource_scope)` for operation serialization and tracking.
    pub fn resolve_operation_scope(
        &self,
        project_dir: Option<&Path>,
        req: &CommandRequest,
    ) -> (Option<String>, Option<String>, String) {
        let project_root = project_dir.and_then(sandbox::find_project_root);
        let project = project_root
            .as_deref()
            .and_then(|root| load_project(root).ok());
        let project_id = project.as_ref().map(|p| p.project_id.clone());
        let env_project_id = match (project_root.as_deref(), project.as_ref()) {
            (Some(root), Some(proj)) => {
                let wt = detect_card_worktree_context(root);
                Some(derive_env_project_id(
                    &proj.project_id,
                    wt.as_ref().map(|(card_id, _)| card_id.as_str()),
                ))
            }
            _ => None,
        };
        let resource_scope = if req.permission_level() == PermissionLevel::L0Read {
            "read".to_string()
        } else {
            match req {
                CommandRequest::ManageOperation { operation_id, .. } => {
                    format!("op_ctrl:{}", operation_id.trim())
                }
                CommandRequest::EnvControl { .. }
                | CommandRequest::TestRun { .. }
                | CommandRequest::WorktreeCreate { .. }
                | CommandRequest::WorktreeRemove { .. } => "env".to_string(),
                CommandRequest::BoardUpsert { card_id, .. } => format!(
                    "board:{}",
                    card_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("_new")
                ),
                CommandRequest::BoardComplete { card_id, .. }
                | CommandRequest::BoardChecklistToggle { card_id, .. }
                | CommandRequest::BoardReleaseLease { card_id }
                | CommandRequest::TestSubmit { card_id, .. } => {
                    format!("board:{}", card_id.trim())
                }
                CommandRequest::IssueClaim { issue_id, .. }
                | CommandRequest::IssueResolve { issue_id, .. }
                | CommandRequest::IssueVerify { issue_id, .. } => {
                    format!("issue:{}", issue_id.trim())
                }
                CommandRequest::ProjectDelete { project_id, .. } => {
                    format!("project:{}", project_id.trim())
                }
                _ if project_id.is_some() => "project".to_string(),
                _ => "global".to_string(),
            }
        };
        (project_id, env_project_id, resource_scope)
    }

    pub(crate) async fn acquire_resource_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.resource_locks.lock().await;
        guard
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub(crate) async fn acquire_project_drain_lock(
        &self,
        project_key: &str,
    ) -> Arc<tokio::sync::RwLock<()>> {
        let mut guard = self.project_drain_locks.lock().await;
        guard
            .entry(project_key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::RwLock::new(())))
            .clone()
    }

    pub(crate) fn register_operation_notifier(&self, operation_id: &str) -> Arc<tokio::sync::Notify> {
        let notify = Arc::new(tokio::sync::Notify::new());
        if let Ok(mut guard) = self.operation_notifiers.lock() {
            guard.insert(operation_id.to_string(), notify.clone());
        }
        notify
    }

    pub(crate) fn get_operation_notifier(&self, operation_id: &str) -> Option<Arc<tokio::sync::Notify>> {
        self.operation_notifiers
            .lock()
            .ok()
            .and_then(|guard| guard.get(operation_id).cloned())
    }

    pub(crate) fn finish_operation_notifier(&self, operation_id: &str) {
        if let Ok(mut guard) = self.operation_notifiers.lock()
            && let Some(notify) = guard.remove(operation_id)
        {
            notify.notify_waiters();
        }
    }

    pub(crate) fn register_cancellation(
        &self,
        operation_id: &str,
    ) -> tokio::sync::watch::Receiver<bool> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        if let Ok(mut guard) = self.active_cancellations.lock() {
            guard.insert(operation_id.to_string(), tx);
        }
        rx
    }

    pub(crate) fn unregister_cancellation(&self, operation_id: &str) {
        if let Ok(mut guard) = self.active_cancellations.lock() {
            guard.remove(operation_id);
        }
    }

    pub(crate) fn trigger_cancellation(&self, operation_id: &str) -> bool {
        if let Ok(guard) = self.active_cancellations.lock()
            && let Some(tx) = guard.get(operation_id)
        {
            let _ = tx.send(true);
            return true;
        }
        false
    }

    /// Execute any control-plane command through unified security & governance middlewares.
    pub async fn dispatch(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: CommandRequest,
    ) -> CommandEnvelope<serde_json::Value> {
        self.dispatch_with_cancel(caller, project_dir, req, None, None)
            .await
    }

    /// Execute any control-plane command with optional owner `operation_id` and cancellation receiver.
    pub async fn dispatch_with_cancel(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: CommandRequest,
        operation_id: Option<&str>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> CommandEnvelope<serde_json::Value> {
        let started = Instant::now();
        let command_id = req.command_id();
        let perm_level = req.permission_level();

        if let Some(ref init_err) = self.storage_init_error
            && perm_level != PermissionLevel::L0Read
        {
            return CommandEnvelope::failure(
                command_id,
                None,
                CommandError {
                    code: ErrorCode::InternalError,
                    message: format!("本地持久化存储初始化失败，已拒绝写入以防数据丢失：{init_err}"),
                    hint: "请检查本地数据目录写入权限、磁盘空间及 index.sqlite 状态后重启应用。"
                        .to_string(),
                    retryable: false,
                },
                meta_elapsed(started),
            );
        }

        let should_audit =
            matches!(caller, CallerContext::AgentMcp { .. }) || perm_level != PermissionLevel::L0Read;
        let pre_project_id = if should_audit {
            project_dir
                .and_then(sandbox::find_project_root)
                .and_then(|root| load_project(&root).ok())
                .map(|p| p.project_id)
        } else {
            None
        };
        let req_summary = if should_audit {
            redact_secrets(&redact_request_json_for_queue(&req))
        } else {
            String::new()
        };

        let mut env = self
            .dispatch_inner_with_cancel(caller, project_dir, req, started, operation_id, cancel_rx)
            .await;

        if should_audit && self.storage_init_error.is_none() {
            let (caller_kind, caller_id) = caller_audit_identity(caller);
            let perm_str = permission_level_str(perm_level);
            let err_code = env.error.as_ref().map(|e| error_code_str(e.code));
            let effective_scope = env
                .project_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(pre_project_id.as_deref())
                .map(ToString::to_string)
                .unwrap_or_else(|| canonical_project_scope(project_dir));
            let detail_raw = if let Some(ref e) = env.error {
                format!("{req_summary} | err={}", e.message)
            } else {
                req_summary
            };
            let detail_summary: String = redact_secrets(&detail_raw).chars().take(512).collect();
            let elapsed_ms = started.elapsed().as_millis();
            let duration_ms = (elapsed_ms.min(u64::MAX as u128) as u64).min(u32::MAX as u64) as u32;
            if let Err(err) = self.index.record_audit_log(
                caller_kind,
                &caller_id,
                command_id,
                perm_str,
                &effective_scope,
                env.ok,
                err_code,
                &detail_summary,
                duration_ms,
            ) {
                tracing::error!(
                    error = %err,
                    command_id = %command_id,
                    caller_kind = %caller_kind,
                    caller_id = %caller_id,
                    "Failed to persist audit log entry"
                );
                env.advisory_warnings.push(AdvisoryWarning {
                    code: "AUDIT_LOG_WRITE_FAILED".to_string(),
                    message: format!("审计日志写入失败（请检查本地 index.sqlite 状态与磁盘空间）: {err}"),
                });
            }
        }

        env
    }

    async fn dispatch_inner_with_cancel(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: CommandRequest,
        started: Instant,
        operation_id: Option<&str>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> CommandEnvelope<serde_json::Value> {
        let command_id = req.command_id();

        if let Err(err) = self.authorize_caller(caller, project_dir, &req) {
            return CommandEnvelope::failure(command_id, None, err, meta_elapsed(started));
        }

        // Global commands that do not require an existing project directory.
        match &req {
            CommandRequest::HwDoctor => {
                let report = self.collect_hardware_report_fresh();
                let mut warnings = Vec::new();
                if let Some(err_msg) = self.last_staging_error() {
                    warnings.push(AdvisoryWarning {
                        code: "SIDECAR_STAGING_FAILED".to_string(),
                        message: format!("内置 sidecar 二进制落位失败：{err_msg}"),
                    });
                }
                return ok_json(command_id, None, &report, warnings, started);
            }
            CommandRequest::MirrorRace { preset } => {
                let mirrors_override = self.profile.data_dir.join("registry/mirrors.json");
                let res = wpmmcc_runtime_mgr::race_default_mirrors(preset, Some(&mirrors_override)).await;
                return ok_json(command_id, None, &res, vec![], started);
            }
            CommandRequest::AgentScan => {
                let list = self.handle_agent_scan(project_dir).await;
                return ok_json(command_id, None, &list, vec![], started);
            }
            CommandRequest::AgentInstall { agent_id, scope } => {
                return match self
                    .handle_agent_install(project_dir, agent_id, scope)
                    .await
                {
                    Ok(status) => ok_json(command_id, None, &status, vec![], started),
                    Err(msg) => CommandEnvelope::failure(
                        command_id,
                        None,
                        invalid_params(&msg),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::AgentUninstall { agent_id, scope } => {
                let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
                let adapters_override = self.profile.data_dir.join("registry/agent-adapters.json");
                let resolved_proj = project_dir.and_then(sandbox::find_project_root);
                let _ = fs::create_dir_all(self.membership_backups_dir());
                let _ = fs::create_dir_all(self.membership_plugins_dir());
                return match wpmmcc_agent_adapters::uninstall_adapter_scoped(
                    &home,
                    resolved_proj.as_deref().or(project_dir),
                    &self.membership_backups_dir(),
                    agent_id,
                    scope,
                    Some(&adapters_override),
                ) {
                    Ok(status) => ok_json(command_id, None, &status, vec![], started),
                    Err(msg) => CommandEnvelope::failure(
                        command_id,
                        None,
                        invalid_params(&msg),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::ProjectInit {
                dir,
                name,
                profile,
                overwrite,
            } => {
                return self.handle_project_init(dir, name, *profile, *overwrite, started);
            }
            CommandRequest::ProjectList => {
                return match self.index.list_projects() {
                    Ok(projects) => {
                        ok_json(command_id, None, &serde_json::json!({ "projects": projects }), vec![], started)
                    }
                    Err(e) => CommandEnvelope::failure(command_id, None, pm_err_to_cmd_err(e), meta_elapsed(started)),
                };
            }
            CommandRequest::ProjectOrphanVolumesList => {
                let list = wpmmcc_pm_engine::orphan_volumes::list_orphan_volume_tombstones(
                    &self.profile.data_dir,
                );
                return ok_json(
                    command_id,
                    None,
                    &serde_json::json!({ "tombstones": list }),
                    vec![],
                    started,
                );
            }
            CommandRequest::ProjectOrphanVolumeClear { tombstone_id } => {
                return match wpmmcc_pm_engine::orphan_volumes::remove_orphan_volume_tombstone(
                    &self.profile.data_dir,
                    tombstone_id,
                ) {
                    Ok(true) => {
                        self.emit("project.orphan_volumes.cleared", None, tombstone_id);
                        ok_json(
                            command_id,
                            None,
                            &serde_json::json!({ "ok": true, "tombstone_id": tombstone_id }),
                            vec![],
                            started,
                        )
                    }
                    Ok(false) => CommandEnvelope::failure(
                        command_id,
                        None,
                        CommandError {
                            code: ErrorCode::ProjectNotFound,
                            message: format!("未找到孤儿卷墓碑 `{tombstone_id}`"),
                            hint: "先执行 projects orphan-volumes 查看列表。".to_string(),
                            retryable: false,
                        },
                        meta_elapsed(started),
                    ),
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        None,
                        pm_err_to_cmd_err(e),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::ProjectDelete {
                project_id,
                purge_files,
                delete_volumes,
            } => {
                return self
                    .handle_project_delete(
                        project_dir,
                        project_id,
                        *purge_files,
                        *delete_volumes,
                        started,
                    )
                    .await;
            }
            CommandRequest::ProjectSearch { query } => {
                let scoped_pid = project_dir
                    .and_then(sandbox::find_project_root)
                    .and_then(|root| load_project(&root).ok())
                    .map(|p| p.project_id);
                return match self.index.search(scoped_pid.as_deref(), query, 25) {
                    Ok(hits) => ok_json(
                        command_id,
                        scoped_pid,
                        &serde_json::json!({ "hits": hits }),
                        vec![],
                        started,
                    ),
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        scoped_pid,
                        pm_err_to_cmd_err(e),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::TemplatePreview { template_path } => {
                return match preview_template(Path::new(template_path)) {
                    Ok(rep) => ok_json(command_id, None, &rep, vec![], started),
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        None,
                        pm_err_to_cmd_err(e),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::TemplateValidate {
                template_path,
                level,
                wizard_answers,
            } => {
                let Some(parsed_level) =
                    wpmmcc_protocol::TemplateValidationLevel::parse(&level)
                else {
                    return CommandEnvelope::failure(
                        command_id,
                        None,
                        CommandError {
                            code: ErrorCode::InvalidParams,
                            message: format!(
                                "无效的验证级别 `{level}`（支持 static|instantiate|env_live）"
                            ),
                            hint: "使用 --level instantiate（社区）或 env_live（付费/官方）".to_string(),
                            retryable: false,
                        },
                        meta_elapsed(started),
                    );
                };
                return match validate_template(
                    Path::new(template_path),
                    parsed_level,
                    &wizard_answers,
                ) {
                    Ok(rep) => {
                        self.emit(
                            "template.validated",
                            None,
                            &format!(
                                "{}@{};level={};passed={}",
                                rep.bundle.template_id,
                                rep.bundle.version,
                                rep.bundle.level.as_str(),
                                rep.passed
                            ),
                        );
                        ok_json(command_id, None, &rep, vec![], started)
                    }
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        None,
                        pm_err_to_cmd_err(e),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::GithubSoftScan {
                repo_url,
                branch,
                base_dir,
                local_path,
                dest_dir,
                ensure_governance,
                project_name,
            } => {
                return match handle_github_soft_scan(
                    repo_url.as_deref(),
                    branch.as_deref(),
                    &base_dir,
                    local_path.as_deref(),
                    dest_dir.as_deref(),
                    *ensure_governance,
                    project_name.as_deref(),
                ) {
                    Ok(rep) => {
                        let pack = rep
                            .pointer("/detection/suggested_pack")
                            .and_then(|v| v.as_str())
                            .unwrap_or("none");
                        self.emit("github.soft_scanned", None, pack);
                        ok_json(command_id, None, &rep, vec![], started)
                    }
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        None,
                        pm_err_to_cmd_err(e),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::TemplateTrustReset { registry_url } => {
                return match self.handle_template_trust_reset(registry_url.as_deref()) {
                    Ok(rep) => {
                        self.emit(
                            "template.trust.reset",
                            None,
                            rep.registry_url.as_deref().unwrap_or("all"),
                        );
                        ok_json(command_id, None, &rep, vec![], started)
                    }
                    Err(err) => CommandEnvelope::failure(
                        command_id,
                        None,
                        err,
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::TemplateImport {
                template_path,
                dest_dir,
                project_name,
                overwrite,
                allow_unsigned,
                wizard_answers,
            } => {
                if !allow_unsigned {
                    match preview_template(Path::new(template_path)) {
                        Ok(prev) => {
                            if prev.signature_trust_level == "unsigned" && !prev.signature_verified
                            {
                                return CommandEnvelope::failure(
                                    command_id,
                                    None,
                                    CommandError {
                                        code: ErrorCode::InvalidParams,
                                        message: "模板包为未签名包 (unsigned)，默认禁止导入；如确认来源可信，请显式传入 allow_unsigned=true 或 --allow-unsigned".to_string(),
                                        hint: "请先执行 template preview 核对文件清单与风险提示，确认可信后添加 --allow-unsigned（或在请求中传入 allow_unsigned: true）再次导入。".to_string(),
                                        retryable: false,
                                    },
                                    meta_elapsed(started),
                                );
                            }
                        }
                        Err(e) => {
                            return CommandEnvelope::failure(
                                command_id,
                                None,
                                pm_err_to_cmd_err(e),
                                meta_elapsed(started),
                            );
                        }
                    }
                }
                let import_opts = TemplateImportOptions {
                    overwrite: *overwrite,
                    require_signature: false,
                    wizard_answers: wizard_answers.clone(),
                };
                return match import_template_with_wizard(
                    Path::new(template_path),
                    Path::new(dest_dir),
                    project_name,
                    &[],
                    &import_opts,
                ) {
                    Ok(rep) => {
                        let dest = PathBuf::from(&rep.project_dir);
                        let _ = ensure_wpmmcc_dev_gitignore(&dest);
                        self.echo_suppressor.mark_self_write(&dest);
                        let _ = self.index.reindex_project_from_fs(&dest);
                        // B3: Third-party .tplpkg imports start untrusted until human runs/trusts them.
                        let _ = self.index.set_project_origin_and_trust(
                            &rep.project.project_id,
                            "template_import",
                            false,
                        );
                        self.emit(
                            "project.imported",
                            Some(&rep.project.project_id),
                            &rep.project_dir,
                        );
                        ok_json(
                            command_id,
                            Some(rep.project.project_id.clone()),
                            &rep,
                            vec![],
                            started,
                        )
                    }
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        None,
                        pm_err_to_cmd_err(e),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::P2pIdentity => {
                return ok_json(command_id, None, &self.identity.to_info(), vec![], started);
            }
            CommandRequest::P2pSyncInbox {
                shared_project_id,
                relay_url,
            } => {
                return match self
                    .handle_p2p_sync_inbox(shared_project_id, relay_url)
                    .await
                {
                    Ok(data) => ok_json(command_id, None, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudSessionStatus => {
                let info = self.handle_cloud_session_status().await;
                return ok_json(command_id, None, &info, vec![], started);
            }
            CommandRequest::CloudLogin {
                api_base_url,
                email,
                access_token,
            } => {
                return match self.handle_cloud_login(api_base_url, email, access_token).await {
                    Ok(info) => ok_json(command_id, None, &info, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudLogout => {
                return match self.handle_cloud_logout().await {
                    Ok((info, warnings)) => ok_json(command_id, None, &info, warnings, started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudAuthExchangeCode {
                api_base_url,
                code,
                code_verifier,
                device_name,
                allow_custom_api_url,
            } => {
                return match self
                    .handle_cloud_auth_exchange_code(
                        api_base_url,
                        code,
                        code_verifier.as_deref(),
                        device_name.as_deref(),
                        *allow_custom_api_url,
                    )
                    .await
                {
                    Ok(info) => ok_json(command_id, None, &info, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudInvitationList => {
                return match self.handle_cloud_invitation_list().await {
                    Ok(data) => ok_json(command_id, None, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudInvitationRespond {
                invitation_id,
                accept,
            } => {
                return match self
                    .handle_cloud_invitation_respond(invitation_id, *accept)
                    .await
                {
                    Ok(data) => ok_json(command_id, None, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudSharedProjectInvite {
                shared_project_id,
                email,
                role,
            } => {
                return match self
                    .handle_cloud_shared_project_invite(shared_project_id, email, role.as_deref())
                    .await
                {
                    Ok(data) => ok_json(command_id, None, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::ProjectSetExecTrusted {
                project_id,
                trusted,
            } => {
                return match self.handle_project_set_exec_trusted(project_id, *trusted) {
                    Ok(proj) => {
                        self.emit(
                            "project.trust.updated",
                            Some(&proj.project_id),
                            if proj.exec_trusted_by_human {
                                "trusted"
                            } else {
                                "untrusted"
                            },
                        );
                        ok_json(
                            command_id,
                            Some(proj.project_id.clone()),
                            &proj,
                            vec![],
                            started,
                        )
                    }
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::RunningServicesList => {
                return match self.collect_running_services().await {
                    Ok((running, warnings)) => {
                        let services: Vec<_> = running.into_iter().map(|s| s.summary).collect();
                        ok_json(command_id, None, &serde_json::json!({ "services": services }), warnings, started)
                    }
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::RunningServicesStopAll => {
                return match self.handle_running_services_stop_all().await {
                    Ok(res) => ok_json(command_id, None, &res, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::AdapterPreview {
                agent_id,
                scope,
                uninstall,
            } => {
                return match self.handle_adapter_preview(project_dir, agent_id, scope, *uninstall) {
                    Ok(preview) => ok_json(command_id, None, &preview, vec![], started),
                    Err(msg) => CommandEnvelope::failure(
                        command_id,
                        None,
                        invalid_params(&msg),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::SchemasExport => {
                let schemas = wpmmcc_protocol::export_workspace_json_schemas();
                return ok_json(command_id, None, &schemas, vec![], started);
            }
            CommandRequest::ManageOperation {
                action,
                operation_id: target_op_id,
                wait_ms,
            } => {
                return match self
                    .handle_manage_operation(caller, action, target_op_id, *wait_ms)
                    .await
                {
                    Ok((data, op_pid)) => ok_json(command_id, op_pid, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudTemplatesList {
                api_base_url,
                profile,
                category,
                source,
            } => {
                return match self
                    .handle_cloud_templates_list(
                        api_base_url.as_deref(),
                        profile.as_deref(),
                        category.as_deref(),
                        source.as_deref(),
                    )
                    .await
                {
                    Ok(data) => ok_json(command_id, None, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudTemplateInstall {
                api_base_url,
                template_id,
                dest_dir,
                project_name,
                overwrite,
            } => {
                return match self
                    .handle_cloud_template_install(
                        api_base_url.as_deref(),
                        template_id,
                        dest_dir,
                        project_name,
                        *overwrite,
                    )
                    .await
                {
                    Ok(rep) => ok_json(
                        command_id,
                        Some(rep.project.project_id.clone()),
                        &rep,
                        vec![],
                        started,
                    ),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::CloudSharedProjectsList => {
                return match self.handle_cloud_shared_projects_list().await {
                    Ok(data) => ok_json(command_id, None, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::HwMigrateStorage { target_dir } => {
                let _storage_guard = self.storage_runtime_lock.lock().await;
                let has_running = match self.collect_running_services().await {
                    Ok((running, warnings)) => !running.is_empty() || !warnings.is_empty(),
                    Err(e) => return CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
                return match self
                    .profile
                    .migrate_storage_dir_with_running_services(Path::new(target_dir), has_running)
                {
                    Ok(rep) => {
                        self.invalidate_hw_cache();
                        self.emit("hw.storage_migrated", None, &rep.new_runtimes_dir);
                        ok_json(command_id, None, &rep, vec![], started)
                    }
                    Err(msg) => CommandEnvelope::failure(
                        command_id,
                        None,
                        invalid_params(&msg),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::HwWslAssist { execute } => {
                let exec_flag = *execute;
                let rep = if exec_flag {
                    match tokio::time::timeout(
                        Duration::from_secs(120),
                        tokio::task::spawn_blocking(move || wpmmcc_hw_advisor::assist_wsl2(true)),
                    )
                    .await
                    {
                        Ok(Ok(r)) => r,
                        Ok(Err(e)) => {
                            return CommandEnvelope::failure(
                                command_id,
                                None,
                                internal_err(&format!("执行 WSL2 引导任务失败: {e}")),
                                meta_elapsed(started),
                            );
                        }
                        Err(_) => {
                            return CommandEnvelope::failure(
                                command_id,
                                None,
                                CommandError {
                                    code: ErrorCode::EnvUnavailable,
                                    message: "执行 WSL2 自动配置超时 (120s)".to_string(),
                                    hint: "请在管理员 PowerShell 中手动执行 `wsl --install` 后重试。"
                                        .to_string(),
                                    retryable: true,
                                },
                                meta_elapsed(started),
                            );
                        }
                    }
                } else {
                    wpmmcc_hw_advisor::assist_wsl2(false)
                };
                return ok_json(command_id, None, &rep, vec![], started);
            }
            CommandRequest::RuntimeCatalogList => {
                let mirrors_override = self.profile.data_dir.join("registry/mirrors.json");
                let runtimes_dir = self.profile.effective_runtimes_dir();
                let catalog = wpmmcc_runtime_mgr::list_runtime_catalog(
                    &runtimes_dir,
                    &self.profile.bin_dir,
                    Some(&mirrors_override),
                );
                return ok_json(
                    command_id,
                    None,
                    &serde_json::json!({ "runtimes": catalog }),
                    vec![],
                    started,
                );
            }
            CommandRequest::RuntimeInstall {
                tool_id,
                preset,
                source_url,
                expected_sha256,
                offline_archive,
            } => {
                let _storage_guard = self.storage_runtime_lock.lock().await;
                let mirrors_override = self.profile.data_dir.join("registry/mirrors.json");
                let runtimes_dir = self.profile.effective_runtimes_dir();
                return match wpmmcc_runtime_mgr::install_managed_runtime(
                    tool_id,
                    &runtimes_dir,
                    &self.profile.bin_dir,
                    preset,
                    source_url.as_deref(),
                    expected_sha256.as_deref(),
                    offline_archive.as_deref().map(Path::new),
                    Some(&mirrors_override),
                )
                .await
                {
                    Ok(rep) => {
                        self.invalidate_hw_cache();
                        self.emit("runtime.installed", None, &rep.tool_id);
                        ok_json(command_id, None, &rep, vec![], started)
                    }
                    Err(err) => CommandEnvelope::failure(
                        command_id,
                        None,
                        CommandError {
                            code: ErrorCode::EnvUnavailable,
                            message: err.to_string(),
                            hint: "请检查网络镜像预设或提供有效离线 .tar.gz 安装包路径与 SHA256。".to_string(),
                            retryable: true,
                        },
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::TemplateCatalogOfficial => {
                let templates = list_official_templates();
                return ok_json(
                    command_id,
                    None,
                    &serde_json::json!({ "templates": templates }),
                    vec![],
                    started,
                );
            }
            CommandRequest::TemplateInstantiateOfficial {
                template_id,
                dest_dir,
                project_name,
                overwrite,
            } => {
                return match instantiate_official_template_with_options(
                    template_id,
                    Path::new(dest_dir),
                    project_name,
                    *overwrite,
                ) {
                    Ok(rep) => {
                        let dest = PathBuf::from(&rep.project_dir);
                        let _ = ensure_wpmmcc_dev_gitignore(&dest);
                        self.echo_suppressor.mark_self_write(&dest);
                        if let Ok(recipe) = load_workspace_recipe(&dest) {
                            for svc in &recipe.services {
                                let _ = self.index.allocate_port_with_hint(
                                    &rep.project.project_id,
                                    &svc.id,
                                    svc.port,
                                );
                            }
                        }
                        let _ = self.index.reindex_project_from_fs(&dest);
                        // B3: Built-in official templates are trusted by default.
                        let _ = self.index.set_project_origin_and_trust(
                            &rep.project.project_id,
                            "official_template",
                            true,
                        );
                        self.emit(
                            "project.imported",
                            Some(&rep.project.project_id),
                            &rep.project_dir,
                        );
                        ok_json(
                            command_id,
                            Some(rep.project.project_id.clone()),
                            &rep,
                            vec![],
                            started,
                        )
                    }
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        None,
                        pm_err_to_cmd_err(e),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::DiagnosticsExport { output_path } => {
                return match self.handle_diagnostics_export(project_dir, output_path) {
                    Ok(rep) => ok_json(command_id, None, &rep, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::RegistryRefresh {
                url,
                public_key_b64,
            } => {
                let reg_dir = self.profile.data_dir.join("registry");
                return match wpmmcc_runtime_mgr::signed_registry::fetch_and_apply_signed_registry(
                    &reg_dir,
                    url,
                    public_key_b64,
                )
                .await
                {
                    Ok(rep) => {
                        self.emit("registry.refreshed", None, &rep.asset_kind);
                        ok_json(command_id, None, &rep, vec![], started)
                    }
                        Err(err) => CommandEnvelope::failure(
                        command_id,
                        None,
                        CommandError {
                            code: ErrorCode::GuardrailSecretDetected,
                            message: err.to_string(),
                            hint: "请提供经过有效 Ed25519 私钥签名的 Track-B 注册表 JSON 信封。".to_string(),
                            retryable: false,
                        },
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::HardwareSerialList => {
                let ports = wpmmcc_env_providers::app_hw::scan_serial_ports();
                return ok_json(
                    command_id,
                    None,
                    &serde_json::json!({ "ports": ports }),
                    vec![],
                    started,
                );
            }
            CommandRequest::HardwareSerialRead { port, max_lines } => {
                return match wpmmcc_env_providers::app_hw::read_serial_tail(
                    port,
                    max_lines.unwrap_or(50),
                ) {
                    Ok(lines) => ok_json(
                        command_id,
                        None,
                        &serde_json::json!({ "port": port, "lines": lines }),
                        vec![],
                        started,
                    ),
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        None,
                        invalid_params(&e.to_string()),
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::AuditLogList { limit } => {
                let scoped_pid = project_dir
                    .and_then(sandbox::find_project_root)
                    .and_then(|root| load_project(&root).ok())
                    .map(|p| p.project_id);
                return match self.handle_audit_log_list(scoped_pid.as_deref(), *limit) {
                    Ok(data) => ok_json(command_id, scoped_pid, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        scoped_pid,
                        e,
                        meta_elapsed(started),
                    ),
                };
            }
            CommandRequest::AgentRunList { limit, status } => {
                let scoped_pid = project_dir
                    .and_then(sandbox::find_project_root)
                    .and_then(|root| load_project(&root).ok())
                    .map(|p| p.project_id);
                return match self.handle_agent_run_list(scoped_pid.as_deref(), *status, *limit) {
                    Ok(data) => ok_json(command_id, scoped_pid, &data, vec![], started),
                    Err(e) => CommandEnvelope::failure(
                        command_id,
                        scoped_pid,
                        e,
                        meta_elapsed(started),
                    ),
                };
            }
            _ => {}
        }

        let Some(start_dir) = project_dir else {
            return CommandEnvelope::failure(
                command_id,
                None,
                CommandError {
                    code: ErrorCode::ProjectNotFound,
                    message: "未指定项目目录且当前路径不处于 wpmmcc-dev 项目内".to_string(),
                    hint: "请先初始化项目或通过 --project-dir 指定项目目录。".to_string(),
                    retryable: false,
                },
                meta_elapsed(started),
            );
        };

        let project_root = match sandbox::find_project_root_with_data_dir(
            start_dir,
            Some(&self.profile.data_dir),
        ) {
            sandbox::ProjectRootResolution::Found(root) => root,
            sandbox::ProjectRootResolution::DamagedProject(damaged_root) => {
                // J02: Allow checkpoint status / restore preview / restore directly on a damaged project
                // BEFORE `load_project` (which requires an intact `wpmmcc.json`).
                let fallback_pid = self.lookup_project_id_for_root(&damaged_root);
                match req {
                    CommandRequest::VcsCheckpointStatus => {
                        return match self.handle_checkpoint_status_for_id(
                            &damaged_root,
                            fallback_pid.as_deref(),
                        ) {
                            Ok((data, warnings)) => {
                                CommandEnvelope::success(
                                    command_id,
                                    fallback_pid,
                                    data,
                                    warnings,
                                    meta_elapsed(started),
                                )
                            }
                            Err(err) => CommandEnvelope::failure(
                                command_id,
                                fallback_pid,
                                err,
                                meta_elapsed(started),
                            ),
                        };
                    }
                    CommandRequest::CheckpointRestorePreview { checkpoint_id } => {
                        return match self.handle_checkpoint_restore_preview(
                            &damaged_root,
                            fallback_pid.as_deref(),
                            &checkpoint_id,
                        ) {
                            Ok((data, warnings)) => {
                                CommandEnvelope::success(
                                    command_id,
                                    fallback_pid,
                                    data,
                                    warnings,
                                    meta_elapsed(started),
                                )
                            }
                            Err(err) => CommandEnvelope::failure(
                                command_id,
                                fallback_pid,
                                err,
                                meta_elapsed(started),
                            ),
                        };
                    }
                    CommandRequest::VcsCheckpointRestore { checkpoint_id } => {
                        return match self
                            .handle_checkpoint_restore_for_root(
                                &damaged_root,
                                fallback_pid.as_deref(),
                                &checkpoint_id,
                            )
                            .await
                        {
                            Ok((data, warnings)) => {
                                let restored_pid = load_project(&damaged_root)
                                    .ok()
                                    .map(|p| p.project_id)
                                    .or(fallback_pid);
                                CommandEnvelope::success(
                                    command_id,
                                    restored_pid,
                                    data,
                                    warnings,
                                    meta_elapsed(started),
                                )
                            }
                            Err(err) => CommandEnvelope::failure(
                                command_id,
                                fallback_pid,
                                err,
                                meta_elapsed(started),
                            ),
                        };
                    }
                    _ => {
                        return CommandEnvelope::failure(
                            command_id,
                            fallback_pid,
                            CommandError {
                                code: ErrorCode::RecoveryRequired,
                                message: format!(
                                    "检测到损坏的项目目录 `{}`（缺少 wpmmcc.json，但存在项目检查点或恢复标记），已阻断普通命令以防越界操作父项目",
                                    damaged_root.display()
                                ),
                                hint: "请使用 `checkpoint status` 查看可用检查点并执行 `checkpoint restore --id <checkpoint_id>` 恢复项目。".to_string(),
                                retryable: false,
                            },
                            meta_elapsed(started),
                        );
                    }
                }
            }
            sandbox::ProjectRootResolution::NotFound => {
                return CommandEnvelope::failure(
                    command_id,
                    None,
                    CommandError {
                        code: ErrorCode::ProjectNotFound,
                        message: format!("在 {} 及上级目录未找到 wpmmcc.json", start_dir.display()),
                        hint: "请运行 `wpmmcc-dev init` 创建项目或在桌面端导入模板。".to_string(),
                        retryable: false,
                    },
                    meta_elapsed(started),
                );
            }
        };

        let project = match load_project(&project_root) {
            Ok(p) => p,
            Err(err) => {
                // J02: Even if wpmmcc.json exists on disk but is corrupted/unparseable, still allow
                // checkpoint inspection/restore to recover the workspace!
                let fallback_pid = self.lookup_project_id_for_root(&project_root);
                match req {
                    CommandRequest::VcsCheckpointStatus => {
                        return match self.handle_checkpoint_status_for_id(
                            &project_root,
                            fallback_pid.as_deref(),
                        ) {
                            Ok((data, warnings)) => CommandEnvelope::success(
                                command_id,
                                fallback_pid,
                                data,
                                warnings,
                                meta_elapsed(started),
                            ),
                            Err(e) => CommandEnvelope::failure(
                                command_id,
                                fallback_pid,
                                e,
                                meta_elapsed(started),
                            ),
                        };
                    }
                    CommandRequest::CheckpointRestorePreview { checkpoint_id } => {
                        return match self.handle_checkpoint_restore_preview(
                            &project_root,
                            fallback_pid.as_deref(),
                            &checkpoint_id,
                        ) {
                            Ok((data, warnings)) => CommandEnvelope::success(
                                command_id,
                                fallback_pid,
                                data,
                                warnings,
                                meta_elapsed(started),
                            ),
                            Err(e) => CommandEnvelope::failure(
                                command_id,
                                fallback_pid,
                                e,
                                meta_elapsed(started),
                            ),
                        };
                    }
                    CommandRequest::VcsCheckpointRestore { checkpoint_id } => {
                        return match self
                            .handle_checkpoint_restore_for_root(
                                &project_root,
                                fallback_pid.as_deref(),
                                &checkpoint_id,
                            )
                            .await
                        {
                            Ok((data, warnings)) => {
                                let restored_pid = load_project(&project_root)
                                    .ok()
                                    .map(|p| p.project_id)
                                    .or(fallback_pid);
                                CommandEnvelope::success(
                                    command_id,
                                    restored_pid,
                                    data,
                                    warnings,
                                    meta_elapsed(started),
                                )
                            }
                            Err(e) => CommandEnvelope::failure(
                                command_id,
                                fallback_pid,
                                e,
                                meta_elapsed(started),
                            ),
                        };
                    }
                    _ => {
                        return CommandEnvelope::failure(
                            command_id,
                            fallback_pid,
                            err,
                            meta_elapsed(started),
                        );
                    }
                }
            }
        };

        // A7: Block mutating project commands when workspace is flagged as `needs_recovery`
        // until human restores a checkpoint (still permitting checkpoint status/restore/preview).
        let is_recovery_exempt = matches!(
            req,
            CommandRequest::VcsCheckpointStatus
                | CommandRequest::VcsCheckpointRestore { .. }
                | CommandRequest::CheckpointRestorePreview { .. }
        );
        if !is_recovery_exempt
            && req.permission_level() != PermissionLevel::L0Read
            && let Some(reason) = is_workspace_needs_recovery(&project_root)
        {
            return CommandEnvelope::failure(
                command_id,
                Some(project.project_id),
                CommandError {
                    code: ErrorCode::RecoveryRequired,
                    message: format!("工作区处于待恢复锁定状态，已阻断写入操作：{reason}"),
                    hint: "请先通过检查点恢复 (`vcs.checkpoint.restore`) 将工作区恢复至安全快照后再继续操作。".to_string(),
                    retryable: false,
                },
                meta_elapsed(started),
            );
        }

        // Scope Jail: MCP sessions are locked to their startup project_id.
        if let CallerContext::AgentMcp {
            session_project_id, ..
        } = caller
        {
            match session_project_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                None => {
                    return CommandEnvelope::failure(
                        command_id,
                        Some(project.project_id),
                        CommandError {
                            code: ErrorCode::AuthScopeViolation,
                            message: "MCP 会话未绑定有效项目 (session_project_id=None)，已拒绝项目级操作".to_string(),
                            hint: "请在包含有效 wpmmcc.json 的项目目录中启动 wpmmcc-dev-mcp。".to_string(),
                            retryable: false,
                        },
                        meta_elapsed(started),
                    );
                }
                Some(bound_id) if bound_id != project.project_id => {
                    return CommandEnvelope::failure(
                        command_id,
                        Some(project.project_id),
                        CommandError {
                            code: ErrorCode::AuthScopeViolation,
                            message: "跨项目越权访问被拦截：会话绑定项目与目标目录不一致".to_string(),
                            hint: "请在对应项目的终端窗口中操作，禁止跨项目调用。".to_string(),
                            retryable: false,
                        },
                        meta_elapsed(started),
                    );
                }
                _ => {}
            }
        }

        let agent_obs = if self.storage_init_error.is_none() {
            self.extract_agent_run_hook(caller, &project_root, &req)
        } else {
            None
        };
        if let Some(ref obs) = agent_obs {
            let now_ms = Utc::now().timestamp_millis();
            let _ = self.index.record_agent_run_activity(
                &project.project_id,
                &obs.session_id,
                &obs.agent_id,
                obs.card_id.as_deref(),
                obs.issue_id.as_deref(),
                obs.worktree_path.as_deref(),
                now_ms,
            );
        }

        let project_id_str = project.project_id.clone();
        let pid = Some(project_id_str.clone());
        // K22: Hold a reference-counted echo-suppression guard for all mutating project commands.
        let _echo_guard = if req.permission_level() != PermissionLevel::L0Read {
            Some(self.echo_suppressor.begin_self_write(&project_root))
        } else {
            None
        };
        let res = match req {
            CommandRequest::ProjectGitRemoteGet { name } => {
                match git_remote_get(&project_root, &name) {
                    Ok(rep) => Ok((serde_json::to_value(rep).unwrap(), vec![])),
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                }
            }
            CommandRequest::ProjectGitRemoteSet { url, name } => {
                match git_remote_set(&project_root, &name, &url) {
                    Ok(rep) => {
                        self.emit(
                            "project.git_remote.set",
                            Some(&project.project_id),
                            &name,
                        );
                        Ok((serde_json::to_value(rep).unwrap(), vec![]))
                    }
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                }
            }
            CommandRequest::BriefGet {
                include_standards,
                include_open_issues,
            } => {
                self.handle_brief_get(
                    &project_root,
                    &project,
                    include_standards,
                    include_open_issues,
                )
                .await
            }
            CommandRequest::SpecGet => self.handle_spec_get(&project_root),
            CommandRequest::SpecPropose {
                title,
                summary_plain,
                acceptance_criteria,
            } => self.handle_spec_propose(
                &project_root,
                project,
                caller,
                title,
                summary_plain,
                acceptance_criteria,
            ),
            CommandRequest::SpecFreeze => self.handle_spec_freeze(&project_root, project),
            CommandRequest::DecisionList => self.handle_decision_list(&project_root),
            CommandRequest::DecisionCreate {
                question_plain,
                context_plain,
                options,
            } => self.handle_decision_create(
                &project_root,
                &project,
                question_plain,
                context_plain,
                options,
            ),
            CommandRequest::DecisionResolve {
                decision_id,
                option_id,
            } => self.handle_decision_resolve(&project_root, &project, &decision_id, &option_id),
            CommandRequest::EnvControl {
                target_service,
                action,
                command,
            } => {
                self.handle_env_control_with_cancel(
                    &project_root,
                    &project,
                    caller,
                    target_service,
                    action,
                    command,
                    operation_id,
                    cancel_rx,
                )
                .await
            }
            CommandRequest::BoardList => self.handle_board_list(&project_root),
            CommandRequest::BoardUpsert {
                card_id,
                title,
                column,
                note,
                expected_revision,
                claimed_by,
            } => {
                self.handle_board_upsert(
                    &project_root,
                    &project,
                    caller,
                    card_id,
                    title,
                    column,
                    note,
                    expected_revision,
                    claimed_by,
                )
                .await
            }
            CommandRequest::BoardChecklistToggle {
                card_id,
                step,
                passed,
                expected_revision,
            } => self.handle_board_checklist_toggle(
                &project_root,
                &project,
                caller,
                &card_id,
                step,
                passed,
                expected_revision,
            ),
            CommandRequest::BoardComplete {
                card_id,
                force,
                expected_revision,
            } => self.handle_board_complete(
                &project_root,
                &project,
                caller,
                &card_id,
                force,
                expected_revision,
            ),
            CommandRequest::BoardReleaseLease { card_id } => {
                self.handle_board_release_lease(&project_root, &project, caller, &card_id)
            }
            CommandRequest::BoardSyncExternal {
                provider,
                api_base,
                repo_or_workspace,
                token,
                direction,
            } => {
                match wpmmcc_pm_engine::issue_sync::sync_external_board(
                    &project_root,
                    &provider,
                    &api_base,
                    &repo_or_workspace,
                    &token,
                    &direction,
                )
                .await
                {
                    Ok(rep) => {
                        self.echo_suppressor.mark_self_write(&project_root);
                        let _ = self.index.reindex_project_from_fs(&project_root);
                        self.emit(
                            "board.synced",
                            Some(&project.project_id),
                            format!("{}:{}", rep.provider, rep.direction),
                        );
                        Ok((serde_json::to_value(rep).unwrap(), vec![]))
                    }
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                }
            }
            CommandRequest::WorktreeList => {
                match wpmmcc_pm_engine::worktree::list_card_worktrees(&project_root) {
                    Ok(worktrees) => Ok((serde_json::json!({ "worktrees": worktrees }), vec![])),
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                }
            }
            CommandRequest::WorktreeCreate {
                card_id,
                branch_name,
            } => match wpmmcc_pm_engine::worktree::create_card_worktree(
                &project_root,
                &card_id,
                branch_name.as_deref(),
            ) {
                Ok(mut info) => {
                    if let Ok(port_base) = self
                        .index
                        .allocate_port(&project.project_id, &format!("wt:{}", info.card_id))
                    {
                        if let Ok(Some(updated)) = wpmmcc_pm_engine::worktree::set_worktree_port_base(
                            &project_root,
                            &info.card_id,
                            port_base,
                        ) {
                            info = updated;
                        } else {
                            info.allocated_port_base = Some(port_base);
                        }
                    }
                    if self.storage_init_error.is_none() {
                        let wt_env_id = derive_env_project_id(&project.project_id, Some(&info.card_id));
                        let wt_canon = fs::canonicalize(&info.path)
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|_| info.path.clone());
                        let _ = self.index.upsert_environment_instance(&EnvironmentInstanceRecord {
                            env_project_id: wt_env_id.clone(),
                            project_id: project.project_id.clone(),
                            worktree_id: Some(info.card_id.clone()),
                            canonical_root_path: wt_canon,
                            compose_project_name: format!("wpmmcc-{wt_env_id}"),
                            lease_namespace: format!("{}::wt::{}", project.project_id, info.card_id),
                            updated_at_ms: Utc::now().timestamp_millis(),
                        });
                    }
                    self.emit("worktree.created", Some(&project.project_id), &info.card_id);
                    Ok((serde_json::to_value(info).unwrap(), vec![]))
                }
                Err(e) => Err(pm_err_to_cmd_err(e)),
            },
            CommandRequest::WorktreeRemove { card_id, force } => {
                match wpmmcc_pm_engine::worktree::remove_card_worktree(
                    &project_root,
                    &card_id,
                    force,
                ) {
                    Ok(info) => {
                        let _ = self
                            .index
                            .release_port_leases(&format!("{}::wt::{}", project.project_id, info.card_id));
                        let _ = self
                            .index
                            .release_port_lease(&project.project_id, &format!("wt:{}", info.card_id));
                        let wt_env_id = derive_env_project_id(&project.project_id, Some(&info.card_id));
                        let _ = self.index.remove_environment_instance(&wt_env_id);
                        self.emit("worktree.removed", Some(&project.project_id), &info.card_id);
                        Ok((serde_json::to_value(info).unwrap(), vec![]))
                    }
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                }
            }
            CommandRequest::TestSubmit {
                card_id,
                summary_plain,
                checklist,
                expected_revision,
            } => {
                self.handle_test_submit(
                    &project_root,
                    &project,
                    caller,
                    &card_id,
                    &summary_plain,
                    checklist,
                    expected_revision,
                )
                .await
            }
            CommandRequest::TestRun { target_id, inputs } => {
                self.handle_test_run_with_cancel(
                    &project_root,
                    &project,
                    caller,
                    &target_id,
                    &inputs,
                    operation_id,
                    cancel_rx,
                )
                .await
            }
            CommandRequest::IssueList { status } => self.handle_issue_list(&project_root, status),
            CommandRequest::IssueCreate {
                title,
                description,
                target_id,
                target_inputs,
                page_url,
                expected_behavior,
                repro_steps,
            } => self.handle_issue_create(
                &project_root,
                &project,
                title,
                description,
                target_id,
                target_inputs,
                page_url,
                expected_behavior,
                repro_steps,
            ),
            CommandRequest::IssueClaim { issue_id, agent_id } => {
                self.handle_issue_claim(&project_root, &project, caller, &issue_id, agent_id)
            }
            CommandRequest::IssueResolve {
                issue_id,
                fix_summary_plain,
                knowledge_note,
                agent_id,
            } => self.handle_issue_resolve(
                &project_root,
                &project,
                caller,
                &issue_id,
                fix_summary_plain,
                knowledge_note,
                agent_id,
            ),
            CommandRequest::IssueVerify { issue_id, approved } => {
                self.handle_issue_verify(&project_root, &project, &issue_id, approved)
            }
            CommandRequest::AssetUpsert {
                asset_type,
                id,
                title,
                content,
            } => self.handle_asset_upsert(&project_root, &project, asset_type, &id, &title, &content),
            CommandRequest::ProjectReindex => {
                let existed_before = self
                    .index
                    .get_project(&project.project_id)
                    .ok()
                    .flatten()
                    .is_some();
                match self.index.reindex_project_from_fs(&project_root) {
                    Ok(mut idx) => {
                        // B3: Opening / indexing an existing external project defaults to untrusted until human confirms.
                        if !existed_before {
                            let _ = self.index.set_project_origin_and_trust(
                                &project.project_id,
                                "opened_existing",
                                false,
                            );
                            idx.origin = "opened_existing".to_string();
                            idx.exec_trusted_by_human = false;
                        }
                        self.emit("project.reindexed", Some(&project.project_id), &project.name);
                        Ok((serde_json::to_value(idx).unwrap(), vec![]))
                    }
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                }
            }
            CommandRequest::ChangeDeltaList => self.handle_change_delta_list(&project_root),
            CommandRequest::ChangeDeltaCreate {
                title,
                summary_plain,
                impacted_specs,
            } => self.handle_change_delta_create(
                &project_root,
                &project,
                title,
                summary_plain,
                impacted_specs,
            ),
            CommandRequest::SecretListKeys { env_profile } => {
                match list_secret_keys(
                    &self.secrets,
                    &project_root,
                    &project.project_id,
                    env_profile.as_deref(),
                ) {
                    Ok(keys) => Ok((serde_json::json!({ "keys": keys }), vec![])),
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                }
            }
            CommandRequest::SecretSet {
                key,
                value,
                env_profile,
            } => {
                let _lock = ProjectWriteLock::acquire(&project_root).map_err(pm_err_to_cmd_err);
                match _lock {
                    Err(err) => Err(err),
                    Ok(_guard) => match set_secret(
                        &self.secrets,
                        &project_root,
                        &project.project_id,
                        &env_profile,
                        &key,
                        &value,
                    ) {
                        Ok(status) => {
                            self.echo_suppressor.mark_self_write(&project_root);
                            self.emit("secret.updated", Some(&project.project_id), &status.key);
                            Ok((serde_json::to_value(&status).unwrap(), vec![]))
                        }
                        Err(e) => Err(pm_err_to_cmd_err(e)),
                    },
                }
            }
            CommandRequest::VcsCheckpointStatus => {
                self.handle_checkpoint_status_for_id(&project_root, Some(&project.project_id))
            }
            CommandRequest::VcsCheckpointCreate { note } => {
                self.handle_checkpoint_create(&project_root, &project, note)
            }
            CommandRequest::VcsCheckpointRestore { checkpoint_id } => {
                self.handle_checkpoint_restore_for_root(
                    &project_root,
                    Some(&project.project_id),
                    &checkpoint_id,
                )
                .await
            }
            CommandRequest::CheckpointRestorePreview { checkpoint_id } => {
                self.handle_checkpoint_restore_preview(
                    &project_root,
                    Some(&project.project_id),
                    &checkpoint_id,
                )
            }
            CommandRequest::TemplatePack {
                output_path,
                template_id,
                name,
                version,
                description,
                clean_skeleton,
                extra_managed_paths,
                migrations,
            } => match validate_template_migrations(migrations) {
                Err(e) => Err(e),
                Ok(validated_migrations) => {
                    let pkcs8 = load_or_create_template_author_keypair(&self.profile.data_dir);
                    match pkcs8 {
                        Err(e) => Err(e),
                        Ok(key_bytes) => {
                            let pack_opts = TemplatePackOptions {
                                clean_skeleton,
                                extra_managed_paths,
                                include_deploy_managed: true,
                                migrations: validated_migrations,
                            };
                            match pack_template_with_options(
                                &project_root,
                                Path::new(&output_path),
                                &template_id,
                                &name,
                                &version,
                                &description,
                                Some(&key_bytes),
                                &pack_opts,
                            ) {
                                Ok(manifest) => {
                                    Ok((serde_json::to_value(manifest).unwrap(), vec![]))
                                }
                                Err(e) => Err(pm_err_to_cmd_err(e)),
                            }
                        }
                    }
                }
            },
            CommandRequest::TemplateUpgrade {
                template_path,
                accept_conflicts,
                accept_new_managed_paths,
                wizard_answers,
            } => {
                let upg_opts = TemplateUpgradeOptions {
                    accept_conflicts,
                    accept_new_managed_paths,
                    wizard_answers,
                    ..Default::default()
                };
                self.handle_template_upgrade_inner(
                    &project_root,
                    &project,
                    &template_path,
                    &upg_opts,
                )
            }
            CommandRequest::TemplateUpgradeWithMigrations {
                template_path,
                accept_conflicts,
                accept_new_managed_paths,
                accept_delete_paths,
                accept_renames,
                wizard_answers,
            } => {
                let upg_opts = TemplateUpgradeOptions {
                    accept_conflicts,
                    accept_new_managed_paths,
                    accept_delete_paths,
                    accept_renames,
                    wizard_answers,
                };
                self.handle_template_upgrade_inner(
                    &project_root,
                    &project,
                    &template_path,
                    &upg_opts,
                )
            }
            CommandRequest::TemplateAdopt {
                template_path,
                accept_conflicts,
                wizard_answers,
            } => {
                let adopt_opts = TemplateUpgradeOptions {
                    accept_conflicts,
                    wizard_answers,
                    ..Default::default()
                };
                self.handle_template_adopt_inner(
                    &project_root,
                    &project,
                    &template_path,
                    &adopt_opts,
                )
            }
            CommandRequest::ReleasePreflight => {
                let report = wpmmcc_delivery::run_release_preflight(&project_root);
                let warnings = preflight_advisory_warnings(&report);
                Ok((serde_json::to_value(report).unwrap(), warnings))
            }
            CommandRequest::ReleasePrepare { version, strict } => {
                let preflight = wpmmcc_delivery::run_release_preflight(&project_root);
                if preflight.passed
                    && is_strict_release_gate(strict)
                    && preflight.warning_count > 0
                {
                    Err(strict_release_gate_err(&preflight))
                } else {
                    let warnings = preflight_advisory_warnings(&preflight);
                    match wpmmcc_delivery::prepare_release_bundle(&project_root, &project, &version)
                    {
                        Ok(bundle) => Ok((bundle, warnings)),
                        Err(msg) => {
                            let is_secret = msg.contains("密钥")
                                || msg.contains("secret")
                                || msg.contains("SECRET")
                                || msg.contains(".env");
                            let (code, hint) = if is_secret {
                                (
                                    ErrorCode::GuardrailSecretDetected,
                                    "请先运行 `release preflight` 查看阻断项详情并清理敏感内容。",
                                )
                            } else if msg.contains("无效的发布版本号") || msg.contains("版本号") {
                                (
                                    ErrorCode::InvalidParams,
                                    "请提供合法的语义化发布版本号（例如 1.0.0）。",
                                )
                            } else {
                                (
                                    ErrorCode::EnvUnavailable,
                                    "请先运行 `release preflight` 检查项目可运行入口、依赖声明或构建文件后再执行发布准备。",
                                )
                            };
                            Err(CommandError {
                                code,
                                message: msg,
                                hint: hint.to_string(),
                                retryable: false,
                            })
                        }
                    }
                }
            }
            CommandRequest::ReleaseExport { version, strict } => {
                let preflight = wpmmcc_delivery::run_release_preflight(&project_root);
                if preflight.passed
                    && is_strict_release_gate(strict)
                    && preflight.warning_count > 0
                {
                    Err(strict_release_gate_err(&preflight))
                } else {
                    let mut warnings = preflight_advisory_warnings(&preflight);
                    match wpmmcc_delivery::export_release_archive(&project_root, &project, &version)
                    {
                        Ok(exported) => {
                            if let Some(hist_warn) = exported
                                .get("history_warning")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                warnings.push(AdvisoryWarning {
                                    code: "EXPORT_HISTORY_CORRUPT_BACKUP".to_string(),
                                    message: hist_warn.to_string(),
                                });
                            }
                            let ver_str = exported["version"].as_str().unwrap_or(&version);
                            self.emit(
                                "release.exported",
                                Some(&project.project_id),
                                format!("v{ver_str}"),
                            );
                            Ok((exported, warnings))
                        }
                        Err(msg) => {
                            let code = if msg.contains("无效的发布版本号") {
                                ErrorCode::InvalidParams
                            } else {
                                ErrorCode::EnvUnavailable
                            };
                            Err(CommandError {
                                code,
                                message: msg,
                                hint: "请先运行 `release preflight` 检查阻断项并确认磁盘可写。"
                                    .to_string(),
                                retryable: false,
                            })
                        }
                    }
                }
            }
            CommandRequest::ReleaseExportManifest => {
                match wpmmcc_delivery::build_release_export_manifest(&project_root) {
                    Ok(manifest) => Ok((serde_json::to_value(manifest).unwrap(), vec![])),
                    Err(msg) => Err(invalid_params(&msg)),
                }
            }
            CommandRequest::DeployHistoryList => self.handle_deploy_history_list(&project_root),
            CommandRequest::P2pSyncPack {
                output_path,
                base_manifest_path,
                use_baseline,
            } => self.handle_p2p_sync_pack(
                &project_root,
                &output_path,
                base_manifest_path.as_deref(),
                use_baseline,
            ),
            CommandRequest::P2pSyncApply { bundle_path } => {
                self.handle_p2p_sync_apply(&project_root, &project, &bundle_path)
            }
            CommandRequest::P2pSyncDiff { bundle_path } => {
                let baseline_path = local_sync_baseline_path(&project_root);
                let local_base_manifest = read_json_optional::<SyncManifest>(&baseline_path);
                let sync_opts = SyncApplyOptions {
                    local_base_manifest,
                    conflict_node_id: Some("peer".to_string()),
                    preserve_unbased_conflicts: true,
                    bounds: SyncBoundsConfig::from_env(),
                };
                match diff_sync_bundle_against_workspace_with_options(
                    &project_root,
                    Path::new(&bundle_path),
                    &sync_opts,
                ) {
                    Ok(rep) => Ok((serde_json::to_value(rep).unwrap(), vec![])),
                    Err(e) => Err(p2p_err_to_cmd_err(e)),
                }
            }
            CommandRequest::P2pAssistPropose {
                peer_node_id,
                tier,
                summary_plain,
                proposed_command,
            } => match propose_assist(
                &project_root,
                &peer_node_id,
                tier,
                &summary_plain,
                proposed_command,
            ) {
                Ok(rec) => {
                    self.emit("p2p.assist.proposed", Some(&project.project_id), &rec.request_id);
                    Ok((serde_json::to_value(rec).unwrap(), vec![]))
                }
                Err(e) => Err(p2p_err_to_cmd_err(e)),
            },
            CommandRequest::P2pAssistApprove {
                request_id,
                approved,
            } => match resolve_assist(&project_root, &request_id, approved) {
                Ok(rec) => {
                    self.emit("p2p.assist.resolved", Some(&project.project_id), &rec.request_id);
                    Ok((serde_json::to_value(rec).unwrap(), vec![]))
                }
                Err(e) => Err(p2p_err_to_cmd_err(e)),
            },
            CommandRequest::P2pNetPush {
                shared_project_id,
                relay_url,
                transfer_id,
                e2ee_key,
                force_full,
            } => self
                .handle_p2p_net_push(
                    &project_root,
                    &shared_project_id,
                    &relay_url,
                    transfer_id.as_deref(),
                    e2ee_key.as_deref(),
                    force_full,
                )
                .await
                .map(|(rep, warnings)| (serde_json::to_value(rep).unwrap(), warnings)),
            CommandRequest::P2pNetPull {
                shared_project_id,
                relay_url,
                transfer_id,
                total_chunks,
                expected_blake3,
                apply_now,
                e2ee_key,
                direct_addr,
            } => self
                .handle_p2p_net_pull(
                    &project_root,
                    &project,
                    &shared_project_id,
                    &relay_url,
                    &transfer_id,
                    total_chunks,
                    &expected_blake3,
                    apply_now,
                    e2ee_key.as_deref(),
                    direct_addr.as_deref(),
                )
                .await
                .map(|(rep, warnings)| (serde_json::to_value(rep).unwrap(), warnings)),
            CommandRequest::HwDoctor
            | CommandRequest::MirrorRace { .. }
            | CommandRequest::AgentScan
            | CommandRequest::AgentInstall { .. }
            | CommandRequest::AgentUninstall { .. }
            | CommandRequest::ProjectInit { .. }
            | CommandRequest::ProjectList
            | CommandRequest::ProjectDelete { .. }
            | CommandRequest::ProjectSearch { .. }
            | CommandRequest::ProjectOrphanVolumesList
            | CommandRequest::ProjectOrphanVolumeClear { .. }
            | CommandRequest::TemplatePreview { .. }
            | CommandRequest::TemplateValidate { .. }
            | CommandRequest::GithubSoftScan { .. }
            | CommandRequest::TemplateTrustReset { .. }
            | CommandRequest::TemplateImport { .. }
            | CommandRequest::CloudSessionStatus
            | CommandRequest::CloudLogin { .. }
            | CommandRequest::CloudLogout
            | CommandRequest::CloudTemplatesList { .. }
            | CommandRequest::CloudTemplateInstall { .. }
            | CommandRequest::CloudSharedProjectsList
            | CommandRequest::P2pIdentity
            | CommandRequest::P2pSyncInbox { .. }
            | CommandRequest::HwMigrateStorage { .. }
            | CommandRequest::HwWslAssist { .. }
            | CommandRequest::RuntimeCatalogList
            | CommandRequest::RuntimeInstall { .. }
            | CommandRequest::TemplateCatalogOfficial
            | CommandRequest::TemplateInstantiateOfficial { .. }
            | CommandRequest::DiagnosticsExport { .. }
            | CommandRequest::RegistryRefresh { .. }
            | CommandRequest::HardwareSerialList
            | CommandRequest::HardwareSerialRead { .. }
            | CommandRequest::AuditLogList { .. }
            | CommandRequest::AgentRunList { .. }
            | CommandRequest::ManageOperation { .. }
            | CommandRequest::CloudAuthExchangeCode { .. }
            | CommandRequest::CloudInvitationList
            | CommandRequest::CloudInvitationRespond { .. }
            | CommandRequest::CloudSharedProjectInvite { .. }
            | CommandRequest::ProjectSetExecTrusted { .. }
            | CommandRequest::RunningServicesList
            | CommandRequest::RunningServicesStopAll
            | CommandRequest::AdapterPreview { .. }
            | CommandRequest::SchemasExport => unreachable!(),
        };

        if let Some(ref obs) = agent_obs
            && let Ok((ref data, _)) = res
        {
            let now_ms = Utc::now().timestamp_millis();
            if command_id == "board.upsert"
                && obs.card_id.is_none()
                && let Some(new_cid) = data.get("card_id").and_then(|v| v.as_str())
            {
                let _ = self.index.record_agent_run_activity(
                    &project_id_str,
                    &obs.session_id,
                    &obs.agent_id,
                    Some(new_cid),
                    obs.issue_id.as_deref(),
                    obs.worktree_path.as_deref(),
                    now_ms,
                );
            }
            if obs.completes_run {
                let _ = self.index.complete_agent_runs_for_session(
                    &project_id_str,
                    &obs.session_id,
                    obs.card_id.as_deref(),
                    obs.issue_id.as_deref(),
                    AgentRunStatus::Completed,
                    now_ms,
                );
            }
        }

        match res {
            Ok((data, warnings)) => {
                CommandEnvelope::success(command_id, pid, data, warnings, meta_elapsed(started))
            }
            Err(err) => CommandEnvelope::failure(command_id, pid, err, meta_elapsed(started)),
        }
    }

    fn emit(&self, event: &str, project_id: Option<&str>, detail: impl Into<String>) {
        let _ = self.emit_scoped(
            event,
            project_id,
            None,
            None,
            serde_json::Value::String(detail.into()),
        );
    }

    fn handle_project_init(
        &self,
        dir: &str,
        name: &str,
        profile: ProjectProfile,
        overwrite: bool,
        started: Instant,
    ) -> CommandEnvelope<serde_json::Value> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return CommandEnvelope::failure(
                "project.init",
                None,
                invalid_params("项目名称不能为空"),
                meta_elapsed(started),
            );
        }

        let target = PathBuf::from(dir);
        let target_non_empty = match wpmmcc_pm_engine::dir_has_entries(&target) {
            Ok(v) => v,
            Err(e) => {
                return CommandEnvelope::failure(
                    "project.init",
                    None,
                    internal_err(&format!("检查目标项目目录状态失败: {e}")),
                    meta_elapsed(started),
                );
            }
        };
        if target_non_empty && !overwrite {
            return CommandEnvelope::failure(
                "project.init",
                None,
                invalid_params(
                    "目标目录已存在项目或文件，为防止覆盖您的业务代码与规则已拦截初始化。请更换新目录，或显式确认备份并覆盖 (--overwrite)。",
                ),
                meta_elapsed(started),
            );
        }
        if target_non_empty && overwrite
            && let Err(e) = create_checkpoint(&target, "Auto backup before re-init")
        {
            return CommandEnvelope::failure(
                "project.init",
                None,
                pm_err_to_cmd_err(e),
                meta_elapsed(started),
            );
        }

        if let Err(e) = fs::create_dir_all(&target) {
            return CommandEnvelope::failure(
                "project.init",
                None,
                internal_err(&format!("创建项目目录失败: {e}")),
                meta_elapsed(started),
            );
        }

        let existing_proj = if overwrite {
            load_project(&target).ok()
        } else {
            None
        };
        let slug = slugify(trimmed_name);
        let project_id = existing_proj
            .as_ref()
            .map(|p| p.project_id.clone())
            .unwrap_or_else(|| format!("proj_{}", Uuid::new_v4().simple()));
        let created_at = existing_proj
            .as_ref()
            .map(|p| p.created_at.clone())
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        let spec_frozen = existing_proj.as_ref().map(|p| p.spec_frozen).unwrap_or(false);
        let project = WpmmccProject {
            schema_version: "1.0".to_string(),
            project_id: project_id.clone(),
            slug: slug.clone(),
            name: trimmed_name.to_string(),
            profile,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".to_string(),
            created_at: created_at.clone(),
            spec_frozen,
            code_baseline: existing_proj
                .as_ref()
                .and_then(|p| p.code_baseline.clone())
                .or_else(|| {
                    Some(wpmmcc_protocol::CodeBaseline {
                        marked_at: created_at,
                        source: "project_init".to_string(),
                        template_id: None,
                        template_version: None,
                        note: None,
                    })
                }),
        };

        for sub in [
            "specs",
            "changes",
            "standards",
            "board",
            "issues",
            "decisions",
            "knowledge",
            "docs",
            ".agents/skills/wpmmcc-workflow",
            ".wpmmcc-dev/checkpoints",
            ".wpmmcc-dev/logs",
            ".wpmmcc-dev/artifacts",
        ] {
            if let Err(e) = fs::create_dir_all(target.join(sub)) {
                return CommandEnvelope::failure(
                    "project.init",
                    Some(project_id),
                    internal_err(&format!("初始化子目录 {sub} 失败: {e}")),
                    meta_elapsed(started),
                );
            }
        }

        let workspace_toml = render_workspace_toml(profile, &slug);
        let run_json = render_default_run_json(profile);
        let constitution_md = render_constitution_md(profile, trimmed_name);
        let charter_md = wpmmcc_pm_engine::render_charter_md(trimmed_name, profile, None);
        let agents_md = render_project_agents_md(trimmed_name, profile);
        let skill_md = render_project_skill_md();

        let writes: Vec<(&str, String)> = vec![
            ("workspace.toml", workspace_toml),
            ("run.json", run_json),
            (".env.prod.example", "# 生产环境变量模板\nAPP_PORT=8080\n".to_string()),
            ("standards/constitution.md", constitution_md),
            ("specs/charter.md", charter_md),
            ("AGENTS.md", agents_md),
            (".agents/skills/wpmmcc-workflow/SKILL.md", skill_md),
        ];

        if let Err(e) = sandbox::atomic_write_json(&target.join("wpmmcc.json"), &project) {
            return CommandEnvelope::failure(
                "project.init",
                Some(project_id),
                internal_err(&format!("写入 wpmmcc.json 失败: {e}")),
                meta_elapsed(started),
            );
        }
        for (rel, content) in writes {
            if overwrite
                && matches!(rel, "standards/constitution.md" | "specs/charter.md")
                && target.join(rel).is_file()
            {
                continue;
            }
            if let Err(e) = sandbox::atomic_write_str(&target.join(rel), &content) {
                return CommandEnvelope::failure(
                    "project.init",
                    Some(project_id),
                    internal_err(&format!("写入 {rel} 失败: {e}")),
                    meta_elapsed(started),
                );
            }
        }
        if let Err(e) = ensure_wpmmcc_dev_gitignore(&target) {
            return CommandEnvelope::failure(
                "project.init",
                Some(project_id),
                internal_err(&format!("写入 .wpmmcc-dev/.gitignore 失败: {e}")),
                meta_elapsed(started),
            );
        }

        self.echo_suppressor.mark_self_write(&target);
        if let Ok(recipe) = load_workspace_recipe(&target) {
            for svc in &recipe.services {
                let _ = self
                    .index
                    .allocate_port_with_hint(&project_id, &svc.id, svc.port);
            }
        }
        let _ = self.index.reindex_project_from_fs(&target);
        // B3: Projects created locally via `project.init` are trusted by default.
        let _ = self
            .index
            .set_project_origin_and_trust(&project_id, "created", true);
        self.emit("project.created", Some(&project_id), target.to_string_lossy());
        ok_json(
            "project.init",
            Some(project_id),
            &serde_json::json!({
                "project": project,
                "project_dir": target.to_string_lossy()
            }),
            vec![],
            started,
        )
    }

    async fn handle_project_delete(
        &self,
        project_dir: Option<&Path>,
        project_id: &str,
        purge_files: bool,
        delete_volumes: bool,
        started: Instant,
    ) -> CommandEnvelope<serde_json::Value> {
        let clean_id = project_id.trim();
        if clean_id.is_empty() {
            return CommandEnvelope::failure(
                "project.delete",
                None,
                invalid_params("project_id 不能为空"),
                meta_elapsed(started),
            );
        }

        // Resolve target project root from SQLite global index or caller-provided project_dir.
        let indexed_root = self
            .index
            .list_projects()
            .ok()
            .and_then(|list| list.into_iter().find(|p| p.project_id == clean_id))
            .map(|p| PathBuf::from(p.root_path));

        let fallback_root = project_dir.and_then(sandbox::find_project_root).filter(|root| {
            load_project(root)
                .map(|p| p.project_id == clean_id)
                .unwrap_or(false)
        });

        let target_root = indexed_root.or(fallback_root);

        // K15: Validate ALL `purge_files` path & safety guardrails BEFORE stopping services or touching SQLite!
        let validated_purge_canon = if purge_files {
            let Some(ref root) = target_root else {
                return CommandEnvelope::failure(
                    "project.delete",
                    Some(clean_id.to_string()),
                    invalid_params(
                        "无法定位项目本地目录以执行物理清理（项目未在索引中或目录不存在）",
                    ),
                    meta_elapsed(started),
                );
            };
            let canon_root = match fs::canonicalize(root) {
                Ok(p) => p,
                Err(err) => {
                    return CommandEnvelope::failure(
                        "project.delete",
                        Some(clean_id.to_string()),
                        invalid_params(&format!("项目目录无法解析或已不存在: {err}")),
                        meta_elapsed(started),
                    );
                }
            };

            let home_canon = dirs::home_dir().and_then(|h| fs::canonicalize(h).ok());
            let is_unsafe_home = home_canon
                .as_ref()
                .is_some_and(|h| &canon_root == h || h.starts_with(&canon_root));
            let component_count = canon_root.components().count();
            if !canon_root.join("wpmmcc.json").is_file() || component_count < 4 || is_unsafe_home {
                return CommandEnvelope::failure(
                    "project.delete",
                    Some(clean_id.to_string()),
                    CommandError {
                        code: ErrorCode::GuardrailPathOutOfSandbox,
                        message: format!(
                            "安全红线拦截：拒绝物理删除非标准项目目录或高危路径 ({})",
                            canon_root.display()
                        ),
                        hint: "仅允许物理删除包含 wpmmcc.json 且非根目录/用户主目录的独立项目目录。"
                            .to_string(),
                        retryable: false,
                    },
                    meta_elapsed(started),
                );
            }
            Some(canon_root)
        } else {
            None
        };

        // Snapshot worktree list BEFORE physical deletion so we can release leases cleanly afterward.
        let worktree_card_ids: Vec<String> = target_root
            .as_deref()
            .and_then(|root| wpmmcc_pm_engine::worktree::list_card_worktrees(root).ok())
            .map(|wts| wts.into_iter().map(|wt| wt.card_id).collect())
            .unwrap_or_default();

        // Step 2: Stop managed services & preview proxies before removing disk files.
        if let Some(ref root) = target_root {
            self.stop_project_managed_services(root, clean_id, delete_volumes)
                .await;
            self.stop_project_preview_proxies(root).await;
            // C-12 / W5.1: keep a tombstone when volumes are intentionally retained.
            if !delete_volumes {
                let _ = wpmmcc_pm_engine::orphan_volumes::record_orphan_volume_tombstone(
                    &self.profile.data_dir,
                    clean_id,
                    Some(root.as_path()),
                );
            }
        }

        // Step 3: If `purge_files`, remove directory on disk FIRST; if it fails, leave SQLite intact!
        if let Some(ref canon_root) = validated_purge_canon
            && let Err(err) = fs::remove_dir_all(canon_root)
        {
            return CommandEnvelope::failure(
                "project.delete",
                Some(clean_id.to_string()),
                internal_err(&format!("物理删除项目目录失败（索引记录已保留以便重试）: {err}")),
                meta_elapsed(started),
            );
        }

        // Step 4: ONLY AFTER physical deletion succeeds (or when keeping files), clean SQLite index,
        // environment instances, and port leases!
        for card_id in worktree_card_ids {
            let wt_ns = format!("{clean_id}::wt::{card_id}");
            let _ = self.index.release_port_leases(&wt_ns);
            let wt_env_id = derive_env_project_id(clean_id, Some(&card_id));
            let _ = self.index.remove_environment_instance(&wt_env_id);
        }
        let _ = self.index.remove_environment_instance(clean_id);
        let _ = self.index.release_port_leases(clean_id);
        let _ = self.index.remove_project(clean_id);

        self.emit("project.deleted", Some(clean_id), clean_id);
        if let Some(canon_root) = validated_purge_canon {
            ok_json(
                "project.delete",
                Some(clean_id.to_string()),
                &serde_json::json!({
                    "deleted_project_id": clean_id,
                    "files_purged": true,
                    "purged_path": canon_root.to_string_lossy(),
                    "status": "purged_by_human"
                }),
                vec![],
                started,
            )
        } else {
            ok_json(
                "project.delete",
                Some(clean_id.to_string()),
                &serde_json::json!({
                    "deleted_project_id": clean_id,
                    "files_purged": false,
                    "status": "unindexed_keep_files"
                }),
                vec![],
                started,
            )
        }
    }

    async fn handle_agent_scan(&self, project_dir: Option<&Path>) -> Vec<AgentAdapterStatus> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let mcp_bin = self.resolve_effective_mcp_bin();
        let extra_args = self.mcp_extra_args();
        let adapters_override = self.profile.data_dir.join("registry/agent-adapters.json");
        let resolved_proj = project_dir.and_then(sandbox::find_project_root);
        let mut list = wpmmcc_agent_adapters::scan_agents_scoped(
            &home,
            resolved_proj.as_deref().or(project_dir),
            &mcp_bin,
            Some(&adapters_override),
        );
        if mcp_bin.is_file() && !verify_mcp_binary_handshake(&mcp_bin, &extra_args).await {
            for adapter in &mut list {
                if adapter.status == "connected_healthy" {
                    adapter.status = "connected_needs_update".to_string();
                }
                adapter.mcp_handshake_ok = false;
            }
        }
        list
    }

    async fn handle_agent_install(
        &self,
        project_dir: Option<&Path>,
        agent_id: &str,
        scope: &str,
    ) -> Result<AgentAdapterStatus, String> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let mcp_bin = self.resolve_effective_mcp_bin();
        let extra_args = self.mcp_extra_args();
        let adapters_override = self.profile.data_dir.join("registry/agent-adapters.json");
        let resolved_proj = project_dir.and_then(sandbox::find_project_root);
        let _ = fs::create_dir_all(self.membership_backups_dir());
        let _ = fs::create_dir_all(self.membership_plugins_dir());
        let mut status = wpmmcc_agent_adapters::install_adapter_scoped(
            &home,
            resolved_proj.as_deref().or(project_dir),
            &self.membership_backups_dir(),
            &mcp_bin,
            &extra_args,
            agent_id,
            scope,
            Some(&adapters_override),
        )?;
        if mcp_bin.is_file() && !verify_mcp_binary_handshake(&mcp_bin, &extra_args).await {
            if status.status == "connected_healthy" {
                status.status = "connected_needs_update".to_string();
            }
            status.mcp_handshake_ok = false;
        }
        Ok(status)
    }

    fn handle_deploy_history_list(
        &self,
        root: &Path,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let report = wpmmcc_delivery::read_export_history_with_recovery(root);
        let mut warnings = Vec::new();
        if let Some(ref warn) = report.corrupt_backup_warning {
            warnings.push(AdvisoryWarning {
                code: "EXPORT_HISTORY_CORRUPT_BACKUP".to_string(),
                message: warn.clone(),
            });
        }
        Ok((serde_json::to_value(report).unwrap(), warnings))
    }

    fn record_project_write(&self, root: &Path, project_id: &str, event: &str, detail: &str) {
        self.echo_suppressor.mark_self_write(root);
        let _ = self.index.reindex_project_from_fs(root);
        self.emit(event, Some(project_id), detail);
    }

    async fn handle_brief_get(
        &self,
        root: &Path,
        project: &WpmmccProject,
        include_standards: bool,
        include_open_issues: bool,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let spec: Option<SpecDocument> = read_json_optional(&root.join("specs/baseline.json"));
        let cards: Vec<BoardCard> = read_dir_json(&root.join("board"));
        let decisions: Vec<DecisionCard> = read_dir_json(&root.join("decisions"));
        let issues: Vec<IssueRecord> = read_dir_json(&root.join("issues"));
        let changes = read_change_deltas(root);
        let secret_keys =
            list_secret_keys(&self.secrets, root, &project.project_id, None).unwrap_or_default();
        let port_leases = self
            .index
            .list_port_leases(&project.project_id)
            .unwrap_or_default();

        let open_issues_count = if include_open_issues {
            issues
                .iter()
                .filter(|i| {
                    matches!(
                        i.status,
                        IssueStatus::Open | IssueStatus::InProgress | IssueStatus::Reopened
                    )
                })
                .count() as u32
        } else {
            0
        };
        let pending_decisions_count =
            decisions.iter().filter(|d| d.status == "pending").count() as u32;
        let active_changes_count =
            changes.iter().filter(|c| c.status != "closed").count() as u32;

        let mut advisory_notes = Vec::new();
        if !project.spec_frozen {
            advisory_notes.push(
                "当前项目规格书尚未冻结，如需求有歧义请先通过 request_user_decision 与小白确认。"
                    .to_string(),
            );
        }
        let constitution_exists =
            resolve_sandboxed_regular_file(root, "standards/constitution.md").is_some();
        if include_standards && constitution_exists {
            advisory_notes
                .push("已启用领域宪法 standards/constitution.md（只读约束）。".to_string());
        }

        let (constitution_markdown, charter_markdown) = if include_standards {
            (
                read_sandboxed_markdown(root, "standards/constitution.md"),
                read_sandboxed_markdown(root, "specs/charter.md"),
            )
        } else {
            (None, None)
        };

        let preview_telemetry = self.get_project_preview_telemetry_summary(root, 20).await;

        let github_detection: Option<wpmmcc_protocol::DetectionReport> =
            read_json_optional(&root.join(".wpmmcc-dev/detection-report.json"));
        if let Some(ref det) = github_detection {
            if !det.clone_ok || !det.errors.is_empty() {
                advisory_notes.push(format!(
                    "GitHub Soft Scan 有失败/错误（不阻断项目）：{}",
                    det.errors.join("; ")
                ));
            } else {
                advisory_notes.push(format!(
                    "GitHub Soft Scan 建议 pack={:?} compose={:?} dockerfile={:?}",
                    det.suggested_pack, det.compose_file, det.dockerfile
                ));
            }
        }

        // S4-2: recommend project-scope connect; never auto-install.
        let recommended_agents: Vec<AgentAdapterStatus> = self
            .handle_agent_scan(Some(root))
            .await
            .into_iter()
            .filter(|a| {
                a.recommended
                    && a.status != "connected_healthy"
                    && a.supported_scopes.contains("project")
            })
            .collect();
        if !recommended_agents.is_empty() {
            advisory_notes.push(format!(
                "推荐在本项目接入 Agent（不自动安装全局）: {}",
                recommended_agents
                    .iter()
                    .map(|a| a.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let agent_runs = self
            .index
            .list_agent_runs(Some(&project.project_id), None, 20)
            .unwrap_or_default();

        let brief = ProjectBriefData {
            project: project.clone(),
            spec,
            open_issues_count,
            pending_decisions_count,
            board_cards_count: cards.len() as u32,
            hardware_summary: Some(self.get_cached_hardware_report()),
            advisory_notes,
            secret_keys,
            port_leases,
            active_changes_count,
            constitution_markdown,
            charter_markdown,
            preview_telemetry,
            github_detection,
            recommended_agents,
            agent_runs,
        };

        Ok((serde_json::to_value(brief).unwrap(), vec![]))
    }

    fn handle_spec_get(
        &self,
        root: &Path,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let spec: Option<SpecDocument> = read_json_optional(&root.join("specs/baseline.json"));
        Ok((serde_json::json!({ "spec": spec }), vec![]))
    }

    fn handle_spec_propose(
        &self,
        root: &Path,
        _project: WpmmccProject,
        caller: &CallerContext,
        title: String,
        summary_plain: String,
        acceptance_criteria: Vec<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let mut fresh_proj = load_project(root)?;
        let path = sandbox::safe_join_in_sandbox(root, "specs/baseline.json")?;
        let disk_baseline_frozen =
            read_json_optional::<SpecDocument>(&path).is_some_and(|s| s.frozen);
        let is_frozen = fresh_proj.spec_frozen || disk_baseline_frozen;

        if is_frozen && matches!(caller, CallerContext::AgentMcp { .. }) {
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: "规格书已由人类冻结，Agent 不可直接覆盖基线规格".to_string(),
                hint: "请改用 manage_spec(action=\"propose_delta\") 提交需求变更提案，或请用户在桌面端修改规格。"
                    .to_string(),
                retryable: false,
            });
        }

        let spec = SpecDocument {
            title,
            summary_plain,
            acceptance_criteria,
            frozen: false,
            updated_at: Utc::now().to_rfc3339(),
        };
        sandbox::atomic_write_json(&path, &spec)
            .map_err(|e| internal_err(&format!("写入 specs/baseline.json 失败: {e}")))?;

        let md = format!(
            "# 规格书草案：{}\n\n{}\n\n## 验收条款\n{}\n",
            spec.title,
            spec.summary_plain,
            spec.acceptance_criteria
                .iter()
                .enumerate()
                .map(|(i, item)| format!("{}. {item}", i + 1))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let md_path = sandbox::safe_join_in_sandbox(root, "specs/baseline.md")?;
        sandbox::atomic_write_str(&md_path, &md)
            .map_err(|e| internal_err(&format!("写入 specs/baseline.md 失败: {e}")))?;

        let mut warnings = Vec::new();
        if is_frozen {
            fresh_proj.spec_frozen = false;
            sandbox::atomic_write_json(&root.join("wpmmcc.json"), &fresh_proj)
                .map_err(|e| internal_err(&format!("更新 wpmmcc.json 解冻状态失败: {e}")))?;
            warnings.push(AdvisoryWarning {
                code: "SPEC_AUTO_UNFROZEN".to_string(),
                message: "规格书已由人类重新起草并自动解除冻结状态，请在确认新版基线后重新冻结。"
                    .to_string(),
            });
        }

        self.record_project_write(root, &fresh_proj.project_id, "spec.proposed", &spec.title);
        Ok((serde_json::to_value(&spec).unwrap(), warnings))
    }

    fn handle_spec_freeze(
        &self,
        root: &Path,
        _project: WpmmccProject,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let mut fresh_proj = load_project(root)?;
        let spec_path = sandbox::safe_join_in_sandbox(root, "specs/baseline.json")?;
        let mut spec: SpecDocument = read_json_optional(&spec_path)
            .ok_or_else(|| invalid_params("尚未生成规格书草案，请先由 Agent 或人工起草后再冻结"))?;
        spec.frozen = true;
        spec.updated_at = Utc::now().to_rfc3339();
        sandbox::atomic_write_json(&spec_path, &spec)
            .map_err(|e| internal_err(&format!("冻结规格书失败: {e}")))?;

        fresh_proj.spec_frozen = true;
        sandbox::atomic_write_json(&root.join("wpmmcc.json"), &fresh_proj)
            .map_err(|e| internal_err(&format!("更新 wpmmcc.json 失败: {e}")))?;

        self.record_project_write(root, &fresh_proj.project_id, "spec.frozen", &spec.title);
        Ok((serde_json::to_value(&spec).unwrap(), vec![]))
    }

    fn handle_decision_create(
        &self,
        root: &Path,
        project: &WpmmccProject,
        question_plain: String,
        context_plain: String,
        options: Vec<DecisionOption>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        if options.is_empty() {
            return Err(invalid_params("澄清/决策至少需要提供 1 个选项"));
        }
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let id = format!("DEC-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let card = DecisionCard {
            decision_id: id.clone(),
            status: "pending".to_string(),
            question_plain,
            context_plain,
            options,
            chosen_option_id: None,
            created_at: Utc::now().to_rfc3339(),
        };
        let path = sandbox::safe_join_in_sandbox(root, &format!("decisions/{id}.json"))?;
        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("保存决策卡失败: {e}")))?;
        self.record_project_write(root, &project.project_id, "decision.created", &id);
        Ok((serde_json::to_value(&card).unwrap(), vec![]))
    }

    fn handle_decision_list(
        &self,
        root: &Path,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let mut decisions: Vec<DecisionCard> = read_dir_json(&root.join("decisions"));
        decisions.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok((serde_json::json!({ "decisions": decisions }), vec![]))
    }

    fn handle_decision_resolve(
        &self,
        root: &Path,
        project: &WpmmccProject,
        decision_id: &str,
        option_id: &str,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("decisions/{decision_id}.json"))?;
        let mut card: DecisionCard = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到决策单 {decision_id}")))?;
        if !card.options.iter().any(|o| o.id == option_id) {
            return Err(invalid_params(&format!("无效选项 {option_id}")));
        }
        card.chosen_option_id = Some(option_id.to_string());
        card.status = "resolved".to_string();
        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("更新决策单失败: {e}")))?;
        self.record_project_write(root, &project.project_id, "decision.resolved", decision_id);
        Ok((serde_json::to_value(&card).unwrap(), vec![]))
    }

    fn build_env_context(
        &self,
        root: &Path,
        project: &WpmmccProject,
        recipe: Option<&WorkspaceRecipe>,
        target_service: Option<&str>,
    ) -> EnvContext {
        let runtimes_dir = self.profile.effective_runtimes_dir();
        let mut scoped_env = wpmmcc_runtime_mgr::build_scoped_env(
            &runtimes_dir,
            &self.profile.bin_dir,
            "auto",
        );

        // Inject resolved dev secrets into child env strictly in memory (never logged/serialized),
        // tracking every explicitly user-supplied key so `service_scoped_context` preserves it
        // identically across both `all` (`service_id: None`) and targeted service calls (`R-05`).
        let mut explicit_env_keys = BTreeSet::new();
        let runtime_secrets =
            resolve_runtime_secrets(&self.secrets, root, &project.project_id, "dev");
        for (k, v) in runtime_secrets {
            explicit_env_keys.insert(k.clone());
            scoped_env.insert(k, v);
        }

        let mut allocated_ports = BTreeMap::new();
        let wt_ctx = detect_card_worktree_context(root);
        let env_project_id = derive_env_project_id(
            &project.project_id,
            wt_ctx.as_ref().map(|(card_id, _)| card_id.as_str()),
        );
        let effective_lease_ns = match &wt_ctx {
            Some((card_id, _)) => format!("{}::wt::{}", project.project_id, card_id),
            None => project.project_id.clone(),
        };

        if self.storage_init_error.is_none() {
            let canon_root = fs::canonicalize(root)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| root.to_string_lossy().into_owned());
            let _ = self.index.upsert_environment_instance(&EnvironmentInstanceRecord {
                env_project_id: env_project_id.clone(),
                project_id: project.project_id.clone(),
                worktree_id: wt_ctx.as_ref().map(|(c, _)| c.clone()),
                canonical_root_path: canon_root,
                compose_project_name: format!("wpmmcc-{env_project_id}"),
                lease_namespace: effective_lease_ns.clone(),
                updated_at_ms: Utc::now().timestamp_millis(),
            });
        }

        if let Some(recipe) = recipe {
            for (idx, svc) in recipe.services.iter().enumerate() {
                let port_res = match &wt_ctx {
                    Some((card_id, port_base)) => {
                        if idx == 0
                            && let Some(base_p) = *port_base
                            && self
                                .index
                                .find_port_lease(&project.project_id, &format!("wt:{card_id}"))
                                .ok()
                                .flatten()
                                == Some(base_p)
                        {
                            Ok(base_p)
                        } else {
                            let hint = port_base.map(|b| b.saturating_add(idx as u32));
                            self.index
                                .allocate_port_with_hint(&effective_lease_ns, &svc.id, hint)
                        }
                    }
                    None => self
                        .index
                        .allocate_port_with_hint(&effective_lease_ns, &svc.id, svc.port),
                };
                if let Ok(port) = port_res {
                    allocated_ports.insert(svc.id.clone(), port);
                }
            }

            // Inject allocated per-service ports into scoped_env (`WPMMCC_PORT_<SVC>` + primary `WPMMCC_PORT`/`PORT`),
            // never clobbering explicitly user-supplied keys (`R-05`).
            for (svc_id, port) in &allocated_ports {
                let env_key = format!("WPMMCC_PORT_{}", sanitize_port_env_suffix(svc_id));
                if !explicit_env_keys.contains(&env_key) {
                    scoped_env.insert(env_key, port.to_string());
                }
            }
            let primary_port = match target_service {
                Some(id) => {
                    scoped_env.insert("WPMMCC_SERVICE_ID".to_string(), id.to_string());
                    allocated_ports.get(id).copied()
                }
                None => recipe
                    .services
                    .iter()
                    .find_map(|s| allocated_ports.get(&s.id).copied()),
            };
            if let Some(p) = primary_port {
                if !explicit_env_keys.contains("WPMMCC_PORT") {
                    scoped_env.insert("WPMMCC_PORT".to_string(), p.to_string());
                }
                if !explicit_env_keys.contains("PORT") {
                    scoped_env.insert("PORT".to_string(), p.to_string());
                }
            }
        }

        EnvContext {
            project_id: env_project_id,
            project_root: root.to_path_buf(),
            scoped_env,
            allocated_ports,
            explicit_env_keys,
        }
    }

    fn provision_compose_dev_secrets_if_needed(
        &self,
        root: &Path,
        project: &WpmmccProject,
        svc: &ServiceSpec,
        ctx: &mut EnvContext,
        warnings: &mut Vec<AdvisoryWarning>,
    ) {
        if !is_compose_provider(&svc.provider) || project.mode != ProjectMode::DevLocal {
            return;
        }
        let Some(compose_rel) = svc
            .compose_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let Ok(canonical_root) = fs::canonicalize(root) else {
            return;
        };
        let Ok(workdir) = fs::canonicalize(canonical_root.join(&svc.workdir)) else {
            return;
        };
        if !workdir.starts_with(&canonical_root) {
            return;
        }
        let Ok(compose_path) = fs::canonicalize(workdir.join(compose_rel)) else {
            return;
        };
        if !compose_path.starts_with(&canonical_root) {
            return;
        }
        let Ok(raw) = fs::read_to_string(&compose_path) else {
            return;
        };

        // K16: Hold ProjectWriteLock while updating `.wpmmcc-dev/env-schema.json` during auto-provisioning.
        let _write_lock = match ProjectWriteLock::acquire(root) {
            Ok(g) => g,
            Err(_) => return,
        };
        let required = wpmmcc_env_providers::extract_required_compose_vars(&raw);
        let mut auto_keys = Vec::new();

        // DevLocal: project `.env` wins for required compose vars (also repairs stale vault junk
        // that previously auto-filled connection URLs with random tokens).
        if let Ok(dotenv_text) = fs::read_to_string(canonical_root.join(".env")) {
            for (key, value) in parse_dotenv_assignments(&dotenv_text) {
                if !required.iter().any(|r| r == &key) || value.is_empty() {
                    continue;
                }
                if set_secret(&self.secrets, root, &project.project_id, "dev", &key, &value).is_ok()
                {
                    ctx.scoped_env.insert(key.clone(), value);
                    if !auto_keys.contains(&key) {
                        auto_keys.push(key);
                    }
                }
            }
        }

        // Pass 1: scalar secrets (passwords / tokens / app keys) — never invent fake DB URLs here.
        for var in &required {
            if ctx.scoped_env.contains_key(var) || is_connection_url_secret_key(var) {
                continue;
            }
            let secret = if is_laravel_style_app_key(var) {
                synthesize_laravel_app_key()
            } else {
                random_dev_secret_token(24)
            };
            if set_secret(&self.secrets, root, &project.project_id, "dev", var, &secret).is_ok() {
                ctx.scoped_env.insert(var.clone(), secret);
                auto_keys.push(var.clone());
            }
        }

        // Pass 2: synthesize connection URLs from the password secrets now in scoped_env.
        for var in &required {
            if ctx.scoped_env.contains_key(var) || !is_connection_url_secret_key(var) {
                continue;
            }
            let Some(secret) = synthesize_dev_database_url(var, &ctx.scoped_env) else {
                warnings.push(AdvisoryWarning {
                    code: "ENV_DEV_SECRET_URL_REQUIRED".to_string(),
                    message: format!(
                        "compose 需要连接串 `{var}`，但无法从密码变量自动合成；请在项目 `.env` 或密钥保险箱中设置完整 URL"
                    ),
                });
                continue;
            };
            if set_secret(&self.secrets, root, &project.project_id, "dev", var, &secret).is_ok() {
                ctx.scoped_env.insert(var.clone(), secret);
                auto_keys.push(var.clone());
            }
        }

        if !auto_keys.is_empty() {
            self.echo_suppressor.mark_self_write(root);
            warnings.push(AdvisoryWarning {
                code: "ENV_DEV_SECRET_AUTO_PROVISIONED".to_string(),
                message: format!(
                    "已为本地开发容器自动生成并托管密钥至安全保险箱：{}",
                    auto_keys.join(", ")
                ),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_env_control_with_cancel(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        target_service: Option<String>,
        action: EnvAction,
        command: Option<String>,
        operation_id: Option<&str>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(cancelled_cmd_err("环境操作已取消"));
        }
        let recipe = load_workspace_recipe(root).map_err(|e| CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!("读取 workspace.toml 失败: {e}"),
            hint: "请检查 workspace.toml 的语法、schema_version、provider 与服务字段。".to_string(),
            retryable: false,
        })?;

        let target_trimmed = target_service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let available_services = if recipe.services.is_empty() {
            "无".to_string()
        } else {
            recipe
                .services
                .iter()
                .map(|s| s.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };

        // IL-01: Strictly validate target_service (and exec command) BEFORE any side effects!
        match action {
            EnvAction::Up | EnvAction::Down => {
                if let Some(raw) = target_trimmed {
                    if raw.eq_ignore_ascii_case("all") {
                        if recipe.services.is_empty() {
                            return Err(invalid_params("workspace.toml 中未声明任何服务"));
                        }
                    } else if !recipe.services.iter().any(|s| s.id == raw) {
                        return Err(invalid_params(&format!(
                            "未找到服务 `{raw}`（可用服务：{available_services}）"
                        )));
                    }
                } else if recipe.services.is_empty() {
                    return Err(invalid_params("workspace.toml 中未声明任何服务"));
                }
            }
            EnvAction::Logs => {
                if let Some(raw) = target_trimmed
                    && !raw.eq_ignore_ascii_case("all")
                    && !recipe.services.iter().any(|s| s.id == raw)
                {
                    return Err(invalid_params(&format!(
                        "未找到服务 `{raw}`（可用服务：{available_services}）"
                    )));
                }
            }
            EnvAction::Prepare => {
                if let Some(raw) = target_trimmed
                    && !raw.eq_ignore_ascii_case("all")
                    && !recipe.services.iter().any(|s| s.id == raw)
                {
                    return Err(invalid_params(&format!(
                        "未找到服务 `{raw}`（可用服务：{available_services}）"
                    )));
                }
            }
            EnvAction::Exec => {
                let cmd = command
                    .as_deref()
                    .filter(|c| !c.trim().is_empty())
                    .ok_or_else(|| invalid_params("env exec 需要传入 command 参数"))?;
                if matches!(caller, CallerContext::AgentMcp { .. }) {
                    validate_mcp_env_exec_command(root, cmd)?;
                }
                if let Some(raw) = target_trimmed
                    && !recipe.services.iter().any(|s| s.id == raw)
                {
                    return Err(invalid_params(&format!(
                        "未找到服务 `{raw}`（可用服务：{available_services}）"
                    )));
                }
            }
            EnvAction::Status => {}
        }

        // B3: Hybrid untrusted external project execution gate.
        if matches!(action, EnvAction::Prepare | EnvAction::Up | EnvAction::Exec) {
            self.enforce_exec_trust_gate(root, project, caller, matches!(action, EnvAction::Prepare | EnvAction::Up))?;
        }

        let mut ctx = self.build_env_context(
            root,
            project,
            Some(&recipe),
            target_trimmed.filter(|raw| !raw.eq_ignore_ascii_case("all")),
        );

        match action {
            EnvAction::Status => {
                let services = self.orchestrator.status(&ctx, &recipe).await;
                let preview_telemetry = self.get_project_preview_telemetry_summary(root, 20).await;
                Ok((
                    serde_json::json!({
                        "project_id": project.project_id,
                        "env_project_id": ctx.project_id,
                        "compose_project_name": format!("wpmmcc-{}", ctx.project_id),
                        "profile": project.profile.as_str(),
                        "services": services,
                        "allocated_ports": ctx.allocated_ports,
                        "preview_telemetry": preview_telemetry
                    }),
                    vec![],
                ))
            }
            EnvAction::Prepare => {
                let exec_id = operation_id.map(|op_id| {
                    let eid = format!("exec_{}", Uuid::new_v4().simple());
                    let _ = self.index.insert_execution(&ExecutionRecord {
                        execution_id: eid.clone(),
                        operation_id: op_id.to_string(),
                        env_project_id: ctx.project_id.clone(),
                        command_label: format!(
                            "env.prepare:{}",
                            target_trimmed.unwrap_or("default")
                        ),
                        pid: None,
                        compose_project_name: None,
                        state: OperationState::Running,
                        exit_code: None,
                        started_at_ms: Utc::now().timestamp_millis(),
                        ended_at_ms: None,
                    });
                    eid
                });
                let res = self
                    .orchestrator
                    .prepare_service_with_cancel(&ctx, &recipe, target_trimmed, cancel_rx)
                    .await
                    .map_err(env_err_to_cmd_err);
                if let Some(eid) = exec_id {
                    let (st, ec) = match &res {
                        Ok(_) => (OperationState::Succeeded, Some(0)),
                        Err(e) if e.message.contains("取消") || e.message.contains("cancelled") => {
                            (OperationState::Cancelled, None)
                        }
                        Err(_) => (OperationState::Failed, None),
                    };
                    let _ = self.index.update_execution(
                        &eid,
                        st,
                        None,
                        None,
                        ec,
                        Some(Utc::now().timestamp_millis()),
                    );
                }
                let res = res?;
                let detail = res
                    .get("service_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("all");
                self.emit("env.prepared", Some(&project.project_id), detail);
                Ok((res, vec![]))
            }
            EnvAction::Exec => {
                let cmd = command
                    .filter(|c| !c.trim().is_empty())
                    .ok_or_else(|| invalid_params("env exec 需要传入 command 参数"))?;
                let exec_id = operation_id.map(|op_id| {
                    let eid = format!("exec_{}", Uuid::new_v4().simple());
                    let _ = self.index.insert_execution(&ExecutionRecord {
                        execution_id: eid.clone(),
                        operation_id: op_id.to_string(),
                        env_project_id: ctx.project_id.clone(),
                        command_label: format!("env.exec:{}", target_trimmed.unwrap_or("default")),
                        pid: None,
                        compose_project_name: None,
                        state: OperationState::Running,
                        exit_code: None,
                        started_at_ms: Utc::now().timestamp_millis(),
                        ended_at_ms: None,
                    });
                    eid
                });
                let res = self
                    .orchestrator
                    .exec_service_with_cancel(&ctx, &recipe, target_trimmed, &cmd, cancel_rx)
                    .await
                    .map_err(env_err_to_cmd_err);
                if let Some(eid) = exec_id {
                    let (st, ec) = match &res {
                        Ok(r) => (OperationState::Succeeded, Some(r.exit_code)),
                        Err(e) if e.message.contains("取消") || e.message.contains("cancelled") => {
                            (OperationState::Cancelled, None)
                        }
                        Err(_) => (OperationState::Failed, None),
                    };
                    let _ = self.index.update_execution(
                        &eid,
                        st,
                        None,
                        None,
                        ec,
                        Some(Utc::now().timestamp_millis()),
                    );
                }
                let res = res?;
                Ok((serde_json::to_value(res).unwrap(), vec![]))
            }
            EnvAction::Logs => {
                if target_trimmed.is_some_and(|raw| raw.eq_ignore_ascii_case("all")) {
                    let mut combined = String::new();
                    let mut any_truncated = false;
                    let mut per_service = Vec::with_capacity(recipe.services.len());
                    for svc in &recipe.services {
                        let log = self.orchestrator.logs(&ctx, &recipe, Some(&svc.id));
                        if log.truncated {
                            any_truncated = true;
                        }
                        if !log.excerpt.trim().is_empty() {
                            combined.push_str(&format!("=== {} ===\n{}\n", svc.id, log.excerpt));
                        }
                        per_service.push(serde_json::json!({
                            "service_id": svc.id,
                            "logs": log
                        }));
                    }
                    Ok((
                        serde_json::json!({
                            "service_id": "all",
                            "logs": {
                                "excerpt": combined,
                                "truncated": any_truncated,
                                "full_log_path": serde_json::Value::Null
                            },
                            "services": per_service
                        }),
                        vec![],
                    ))
                } else {
                    let svc_id = target_trimmed
                        .or_else(|| recipe.services.first().map(|s| s.id.as_str()))
                        .unwrap_or("default")
                        .to_string();
                    let logs = self.orchestrator.logs(&ctx, &recipe, target_trimmed);
                    Ok((
                        serde_json::json!({
                            "service_id": svc_id,
                            "logs": logs
                        }),
                        vec![],
                    ))
                }
            }
            EnvAction::Up | EnvAction::Down => {
                if action == EnvAction::Down {
                    self.stop_project_preview_proxies(root).await;
                }
                let exec_id = operation_id.map(|op_id| {
                    let eid = format!("exec_{}", Uuid::new_v4().simple());
                    let has_compose = recipe.services.iter().any(|s| is_compose_provider(&s.provider));
                    let _ = self.index.insert_execution(&ExecutionRecord {
                        execution_id: eid.clone(),
                        operation_id: op_id.to_string(),
                        env_project_id: ctx.project_id.clone(),
                        command_label: format!(
                            "env.{}",
                            if action == EnvAction::Up { "up" } else { "down" }
                        ),
                        pid: None,
                        compose_project_name: has_compose.then(|| format!("wpmmcc-{}", ctx.project_id)),
                        state: OperationState::Running,
                        exit_code: None,
                        started_at_ms: Utc::now().timestamp_millis(),
                        ended_at_ms: None,
                    });
                    eid
                });
                let mut warnings = Vec::new();
                if target_trimmed.is_some_and(|raw| raw.eq_ignore_ascii_case("all")) {
                    let action_str = if action == EnvAction::Up { "up" } else { "down" };
                    let mut service_results = Vec::with_capacity(recipe.services.len());
                    let mut required_failures: Vec<(String, CommandError)> = Vec::new();
                    let mut seen_whole_compose_down: BTreeSet<(String, String)> = BTreeSet::new();

                    for svc in &recipe.services {
                        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                            if let Some(ref eid) = exec_id {
                                let _ = self.index.update_execution(
                                    eid,
                                    OperationState::Cancelled,
                                    None,
                                    None,
                                    None,
                                    Some(Utc::now().timestamp_millis()),
                                );
                            }
                            return Err(cancelled_cmd_err("环境启停操作已取消"));
                        }
                        let port_opt = ctx.allocated_ports.get(&svc.id).copied().or(svc.port);
                        if action == EnvAction::Up {
                            self.provision_compose_dev_secrets_if_needed(
                                root,
                                project,
                                svc,
                                &mut ctx,
                                &mut warnings,
                            );
                        } else if is_compose_provider(&svc.provider)
                            && svc
                                .compose_service
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .is_none()
                        {
                            let compose_key = (
                                svc.workdir.trim().to_string(),
                                svc.compose_file
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("docker-compose.yml")
                                    .to_string(),
                            );
                            if !seen_whole_compose_down.insert(compose_key) {
                                service_results.push(serde_json::json!({
                                    "service_id": svc.id,
                                    "provider": svc.provider,
                                    "optional": svc.optional,
                                    "ok": true,
                                    "skipped": true,
                                    "port": port_opt,
                                    "message": "已由共享 compose 文件的整栈停止步骤合并处理"
                                }));
                                continue;
                            }
                        }

                        let svc_ctx = wpmmcc_env_providers::service_scoped_context(&ctx, svc);

                        let op_res = match self.orchestrator.try_resolve(&svc.provider) {
                            Ok(prov) => match action {
                                EnvAction::Up => {
                                    prov.up(&svc_ctx, svc).await.map_err(env_err_to_cmd_err)
                                }
                                EnvAction::Down => {
                                    prov.down(&svc_ctx, svc).await.map_err(env_err_to_cmd_err)
                                }
                                _ => unreachable!(),
                            },
                            Err(e) => Err(env_err_to_cmd_err(e)),
                        };

                        match op_res {
                            Ok(msg) => {
                                service_results.push(serde_json::json!({
                                    "service_id": svc.id,
                                    "provider": svc.provider,
                                    "optional": svc.optional,
                                    "ok": true,
                                    "port": port_opt,
                                    "message": msg
                                }));
                            }
                            Err(err) => {
                                service_results.push(serde_json::json!({
                                    "service_id": svc.id,
                                    "provider": svc.provider,
                                    "optional": svc.optional,
                                    "ok": false,
                                    "port": port_opt,
                                    "error_code": error_code_str(err.code),
                                    "message": err.message
                                }));
                                if svc.optional {
                                    warnings.push(AdvisoryWarning {
                                        code: "ENV_OPTIONAL_SERVICE_FAILED".to_string(),
                                        message: format!(
                                            "可选服务 `{}` 执行 {action_str} 失败（已跳过）：{}",
                                            svc.id, err.message
                                        ),
                                    });
                                } else {
                                    required_failures.push((svc.id.clone(), err));
                                }
                            }
                        }
                    }

                    if !required_failures.is_empty() {
                        if let Some(ref eid) = exec_id {
                            let _ = self.index.update_execution(
                                eid,
                                OperationState::Failed,
                                None,
                                None,
                                None,
                                Some(Utc::now().timestamp_millis()),
                            );
                        }
                        let first_err = required_failures[0].1.clone();
                        let details = required_failures
                            .iter()
                            .map(|(id, e)| format!("{id}: {}", e.message))
                            .collect::<Vec<_>>()
                            .join("；");
                        return Err(CommandError {
                            code: first_err.code,
                            message: format!(
                                "批量执行 env {action_str} 失败（{} 个必需服务出错）：{details}",
                                required_failures.len()
                            ),
                            hint: first_err.hint,
                            retryable: first_err.retryable,
                        });
                    }

                    if let Some(ref eid) = exec_id {
                        let _ = self.index.update_execution(
                            eid,
                            OperationState::Succeeded,
                            None,
                            None,
                            Some(0),
                            Some(Utc::now().timestamp_millis()),
                        );
                    }
                    let all_succeeded = service_results
                        .iter()
                        .all(|r| r["ok"].as_bool() == Some(true));
                    self.emit("env.updated", Some(&project.project_id), "all");
                    return Ok((
                        serde_json::json!({
                            "action": action_str,
                            "target": "all",
                            "env_project_id": ctx.project_id,
                            "services": service_results,
                            "allocated_ports": ctx.allocated_ports,
                            "all_succeeded": all_succeeded
                        }),
                        warnings,
                    ));
                }

                let svc = match target_trimmed {
                    Some(raw) => recipe
                        .services
                        .iter()
                        .find(|s| s.id == raw)
                        .ok_or_else(|| {
                            invalid_params(&format!(
                                "未找到服务 `{raw}`（可用服务：{available_services}）"
                            ))
                        })?,
                    None => recipe
                        .services
                        .first()
                        .ok_or_else(|| invalid_params("workspace.toml 中未声明任何服务"))?,
                };

                if action == EnvAction::Up {
                    self.provision_compose_dev_secrets_if_needed(
                        root,
                        project,
                        svc,
                        &mut ctx,
                        &mut warnings,
                    );
                }

                let svc_ctx = wpmmcc_env_providers::service_scoped_context(&ctx, svc);
                let prov = self
                    .orchestrator
                    .try_resolve(&svc.provider)
                    .map_err(env_err_to_cmd_err)?;
                let msg = match action {
                    EnvAction::Up => prov.up(&svc_ctx, svc).await.map_err(env_err_to_cmd_err),
                    EnvAction::Down => prov.down(&svc_ctx, svc).await.map_err(env_err_to_cmd_err),
                    _ => unreachable!(),
                };
                if let Some(ref eid) = exec_id {
                    let st = if msg.is_ok() {
                        OperationState::Succeeded
                    } else {
                        OperationState::Failed
                    };
                    let _ = self.index.update_execution(
                        eid,
                        st,
                        None,
                        None,
                        msg.is_ok().then_some(0),
                        Some(Utc::now().timestamp_millis()),
                    );
                }
                let msg = msg?;
                self.emit("env.updated", Some(&project.project_id), &svc.id);
                Ok((
                    serde_json::json!({
                        "service_id": svc.id,
                        "provider": svc.provider,
                        "env_project_id": ctx.project_id,
                        "port": ctx.allocated_ports.get(&svc.id).copied().or(svc.port),
                        "allocated_ports": ctx.allocated_ports,
                        "message": msg
                    }),
                    warnings,
                ))
            }
        }
    }

    fn handle_board_list(
        &self,
        root: &Path,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let cards: Vec<BoardCard> = read_dir_json(&root.join("board"));
        Ok((serde_json::json!({ "cards": cards }), vec![]))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_board_upsert(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        card_id: Option<String>,
        title: String,
        column: BoardColumn,
        note: Option<String>,
        expected_revision: Option<u32>,
        claimed_by: Option<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let cid = card_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("TASK-{}", &Uuid::new_v4().simple().to_string()[..6]));
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{cid}.json"))?;

        // R4-08: Perform bounded git/FS evidence collection BEFORE acquiring ProjectWriteLock!
        let pre_existing: Option<BoardCard> = read_json_optional(&path);
        let pre_now_str = Utc::now().to_rfc3339();
        let pre_created_at = pre_existing
            .as_ref()
            .and_then(|c| c.created_at.clone())
            .unwrap_or_else(|| pre_now_str.clone());
        let should_capture_baseline = match &pre_existing {
            None => true,
            Some(prev) => {
                (prev.baseline_commit.is_none()
                    && (column == BoardColumn::Doing
                        || matches!(caller, CallerContext::AgentMcp { .. })
                        || claimed_by.as_deref().is_some_and(|s| !s.trim().is_empty())))
                    || (prev.column == BoardColumn::Todo && column == BoardColumn::Doing)
            }
        };
        let captured_baseline = if should_capture_baseline {
            get_git_head_short_async(root.to_path_buf()).await
        } else {
            None
        };
        let pre_baseline = captured_baseline
            .clone()
            .or_else(|| pre_existing.as_ref().and_then(|c| c.baseline_commit.clone()));
        let agent_wt_path = if self.storage_init_error.is_none() {
            self.index
                .find_agent_run_for_card(&project.project_id, &cid)
                .ok()
                .flatten()
                .and_then(|r| r.worktree_path)
                .map(PathBuf::from)
        } else {
            None
        };
        let attribution = collect_card_changed_files_async(
            root.to_path_buf(),
            Some(cid.clone()),
            Some(pre_created_at.clone()),
            pre_baseline.clone(),
            agent_wt_path,
        )
        .await;

        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let existing: Option<BoardCard> = read_json_optional(&path);
        let now = Utc::now();
        let now_str = now.to_rfc3339();

        if let Some(ref prev) = existing {
            if prev.column == BoardColumn::Done && matches!(caller, CallerContext::AgentMcp { .. })
            {
                return Err(CommandError {
                    code: ErrorCode::AuthHumanApprovalRequired,
                    message: "已完成人类验收的任务卡片 (done) 受锁定保护，禁止 Agent 修改或退回"
                        .to_string(),
                    hint: "已完成卡片仅限人类在桌面端修改，如需后续开发请新建任务卡片。"
                        .to_string(),
                    retryable: false,
                });
            }
            if matches!(caller, CallerContext::AgentMcp { .. }) && expected_revision.is_none() {
                return Err(version_conflict_err(&format!(
                    "更新已有任务卡片 `{cid}` 必须传入当前版本号 expected_revision={} 以防止并发覆盖",
                    prev.revision
                )));
            }
            if let Some(exp) = expected_revision
                && prev.revision != exp
            {
                return Err(version_conflict_err(&format!(
                    "看板卡片 `{cid}` 发生并发版本冲突：期望版本 revision={exp}，当前磁盘版本 revision={}，请刷新看板后重试",
                    prev.revision
                )));
            }
            if let CallerContext::AgentMcp { session_id, .. } = caller {
                let sid = session_id.trim();
                if let Some(owner) = prev
                    .owner_session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && owner != sid
                    && is_board_card_lease_active(prev, now)
                {
                    return Err(CommandError {
                        code: ErrorCode::LeaseConflict,
                        message: format!(
                            "看板卡片 `{cid}` 正由其他 Agent 会话 `{owner}` 持有活跃租约，当前会话 `{sid}` 不能越权修改"
                        ),
                        hint: "请等待原会话完成、租约 30 分钟过期或由人类释放租约后再操作。".to_string(),
                        retryable: false,
                    });
                }
            }
        } else if let Some(exp) = expected_revision
            && exp != 0
        {
            return Err(version_conflict_err(&format!(
                "看板卡片 `{cid}` 发生并发版本冲突：期望版本 revision={exp}，当前磁盘版本 revision=0，请刷新看板后重试"
            )));
        }

        let current_rev = existing.as_ref().map(|c| c.revision).unwrap_or(0);
        let created_at = existing
            .as_ref()
            .and_then(|c| c.created_at.clone())
            .unwrap_or_else(|| now_str.clone());
        let (next_owner_session_id, next_lease_expires_at) = if column == BoardColumn::Done {
            (None, None)
        } else {
            match caller {
                CallerContext::AgentMcp { session_id, .. } => {
                    let sid = session_id.trim();
                    let owner = Some(if sid.is_empty() {
                        "agent".to_string()
                    } else {
                        sid.to_string()
                    });
                    let exp = (now + chrono::Duration::seconds(effective_board_card_lease_ttl_secs()))
                        .to_rfc3339();
                    (owner, Some(exp))
                }
                CallerContext::HumanUi | CallerContext::LocalCli { .. } => {
                    let owner = existing.as_ref().and_then(|c| c.owner_session_id.clone());
                    let exp = existing
                        .as_ref()
                        .and_then(preserved_lease_expires_at_for_human_edit);
                    (owner, exp)
                }
            }
        };

        let next_claimed_by = match claimed_by {
            Some(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => existing.as_ref().and_then(|c| c.claimed_by.clone()),
        };

        let next_baseline_commit = match &existing {
            None => captured_baseline,
            Some(prev) => {
                if prev.column == BoardColumn::Todo && column == BoardColumn::Doing {
                    captured_baseline.or_else(|| prev.baseline_commit.clone())
                } else {
                    prev.baseline_commit.clone().or(captured_baseline)
                }
            }
        };

        let card = BoardCard {
            card_id: cid.clone(),
            title,
            column,
            note,
            updated_by: match caller {
                CallerContext::AgentMcp { session_id, .. } => {
                    if session_id.trim().is_empty() {
                        "agent".to_string()
                    } else {
                        session_id.trim().to_string()
                    }
                }
                CallerContext::HumanUi => "human-ui".to_string(),
                CallerContext::LocalCli { .. } => "human-cli".to_string(),
            },
            updated_at: now_str,
            checklist: existing.map(|c| c.checklist).unwrap_or_default(),
            claimed_by: next_claimed_by,
            revision: current_rev.saturating_add(1).max(1),
            created_at: Some(created_at),
            owner_session_id: next_owner_session_id,
            lease_expires_at: next_lease_expires_at,
            baseline_commit: next_baseline_commit,
            changed_files: attribution.changed_files,
            unattributed_dirty_count: attribution.unattributed_dirty_count,
            attributed_files: attribution.attributed_files,
            heuristic_mtime_files: attribution.heuristic_mtime_files,
            unattributed_dirty_files: attribution.unattributed_dirty_files,
        };
        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("保存看板卡片失败: {e}")))?;

        let mut warnings = Vec::new();
        if !project.spec_frozen {
            warnings.push(AdvisoryWarning {
                code: "SOFT_SPEC_NOT_FROZEN".to_string(),
                message: "当前项目规格书尚未冻结，建议尽早请用户在桌面端确认基线（软提示，不阻塞开发）。".to_string(),
            });
        }
        if attribution.truncated {
            warnings.push(AdvisoryWarning {
                code: "GIT_ATTRIBUTION_TRUNCATED".to_string(),
                message: attribution.incomplete_reason.clone().unwrap_or_else(|| {
                    format!(
                        "仓库变更条目超出扫描上限 ({GIT_ATTRIBUTION_SCAN_LIMIT})，卡片变更文件归属已截断"
                    )
                }),
            });
        }

        self.record_project_write(root, &project.project_id, "board.updated", &cid);
        let mut val = serde_json::to_value(&card).unwrap();
        if attribution.truncated
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert(
                "attribution_truncated".to_string(),
                serde_json::Value::Bool(true),
            );
        }
        Ok((val, warnings))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_board_checklist_toggle(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        card_id: &str,
        step: u32,
        passed: bool,
        expected_revision: Option<u32>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let clean_id = card_id.trim();
        if clean_id.is_empty() {
            return Err(invalid_params("card_id 不能为空"));
        }
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{clean_id}.json"))?;
        let mut card: BoardCard = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到看板卡片 {clean_id}")))?;
        if let Some(exp) = expected_revision
            && card.revision != exp
        {
            return Err(version_conflict_err(&format!(
                "任务卡片已在后台更新（确认时版本 v{exp}，当前版本 v{}），请刷新核对后再操作",
                card.revision
            )));
        }
        normalize_legacy_checklist_steps(&mut card.checklist);
        let item = card
            .checklist
            .iter_mut()
            .find(|c| c.step == step)
            .ok_or_else(|| invalid_params(&format!("看板卡片 {clean_id} 不存在验收步骤 #{step}")))?;
        item.passed = passed;
        // R4-11: Preserve lease_expires_at untouched (and freeze legacy card expiry before advancing updated_at).
        if matches!(caller, CallerContext::HumanUi | CallerContext::LocalCli { .. }) {
            card.lease_expires_at = preserved_lease_expires_at_for_human_edit(&card);
        }
        card.updated_by = match caller {
            CallerContext::HumanUi => "human-ui".to_string(),
            CallerContext::LocalCli { .. } => "human-cli".to_string(),
            CallerContext::AgentMcp { session_id, .. } => session_id.clone(),
        };
        card.revision = card.revision.saturating_add(1).max(1);
        card.updated_at = Utc::now().to_rfc3339();
        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("更新验收清单状态失败: {e}")))?;
        self.record_project_write(
            root,
            &project.project_id,
            "board.checklist.updated",
            &format!("{clean_id}#step{step}={passed}"),
        );
        Ok((serde_json::to_value(&card).unwrap(), vec![]))
    }

    fn handle_board_complete(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        card_id: &str,
        force: bool,
        expected_revision: Option<u32>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{card_id}.json"))?;
        let mut card: BoardCard = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到看板卡片 {card_id}")))?;
        if let Some(exp) = expected_revision
            && card.revision != exp
        {
            return Err(version_conflict_err(&format!(
                "任务卡片已在后台更新（确认时版本 v{exp}，当前版本 v{}），请刷新核对后再操作",
                card.revision
            )));
        }
        let mut warnings = Vec::new();
        if !force {
            if card.column != BoardColumn::Testing && card.column != BoardColumn::Done {
                return Err(invalid_params(
                    "只有处于「待我测试 (testing)」列的任务卡片才能执行验收通过",
                ));
            }
            if !card.checklist.is_empty() && card.checklist.iter().any(|item| !item.passed) {
                return Err(invalid_params(
                    "尚有未勾选通过的验收步骤，请逐条测试勾选后再完成验收",
                ));
            }
        } else {
            warnings.push(AdvisoryWarning {
                code: "BOARD_COMPLETE_FORCED".to_string(),
                message: format!(
                    "任务卡片 `{card_id}` 已由人类强制确认完成（跳过列状态或未勾选验收步骤检查）。"
                ),
            });
        }
        card.column = BoardColumn::Done;
        // R4-11: Automatically clear Agent session ownership & lease when completing card.
        card.owner_session_id = None;
        card.lease_expires_at = None;
        card.updated_by = match caller {
            CallerContext::HumanUi => "human-ui".to_string(),
            CallerContext::LocalCli { .. } => "human-cli".to_string(),
            CallerContext::AgentMcp { session_id, .. } => session_id.clone(),
        };
        card.revision = card.revision.saturating_add(1).max(1);
        card.updated_at = Utc::now().to_rfc3339();
        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("更新卡片完成状态失败: {e}")))?;
        let event = if force {
            "board.completed.forced"
        } else {
            "board.completed"
        };
        self.record_project_write(root, &project.project_id, event, card_id);
        Ok((serde_json::to_value(&card).unwrap(), warnings))
    }

    fn handle_board_release_lease(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        card_id: &str,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let clean_id = card_id.trim();
        if clean_id.is_empty() {
            return Err(invalid_params("card_id 不能为空"));
        }
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{clean_id}.json"))?;
        let mut card: BoardCard = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到看板卡片 {clean_id}")))?;
        card.owner_session_id = None;
        card.lease_expires_at = None;
        card.claimed_by = None;
        card.updated_by = match caller {
            CallerContext::HumanUi => "human-ui".to_string(),
            CallerContext::LocalCli { .. } => "human-cli".to_string(),
            CallerContext::AgentMcp { session_id, .. } => session_id.clone(),
        };
        card.revision = card.revision.saturating_add(1).max(1);
        card.updated_at = Utc::now().to_rfc3339();
        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("释放看板卡片租约失败: {e}")))?;
        self.record_project_write(root, &project.project_id, "board.lease_released", clean_id);
        Ok((serde_json::to_value(&card).unwrap(), vec![]))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_test_submit(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        card_id: &str,
        summary_plain: &str,
        checklist: Vec<ChecklistItem>,
        expected_revision: Option<u32>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let mut seen_steps = BTreeSet::new();
        for item in &checklist {
            if item.step == 0 {
                return Err(invalid_params(
                    "验收清单步骤编号 step 必须为大于 0 的正整数",
                ));
            }
            if !seen_steps.insert(item.step) {
                return Err(invalid_params(&format!(
                    "验收清单存在重复的步骤编号 step #{}，请确保每个步骤编号唯一",
                    item.step
                )));
            }
        }

        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{card_id}.json"))?;

        // R4-08: Perform bounded git/FS evidence collection BEFORE acquiring ProjectWriteLock!
        let pre_existing: Option<BoardCard> = read_json_optional(&path);
        let pre_now_str = Utc::now().to_rfc3339();
        let pre_created_at = pre_existing
            .as_ref()
            .and_then(|c| c.created_at.clone())
            .unwrap_or_else(|| pre_now_str.clone());
        let captured_baseline = if pre_existing
            .as_ref()
            .and_then(|c| c.baseline_commit.as_deref())
            .is_none()
        {
            get_git_head_short_async(root.to_path_buf()).await
        } else {
            None
        };
        let pre_baseline = pre_existing
            .as_ref()
            .and_then(|c| c.baseline_commit.clone())
            .or_else(|| captured_baseline.clone());
        let agent_wt_path = if self.storage_init_error.is_none() {
            self.index
                .find_agent_run_for_card(&project.project_id, card_id)
                .ok()
                .flatten()
                .and_then(|r| r.worktree_path)
                .map(PathBuf::from)
        } else {
            None
        };
        let attribution = collect_card_changed_files_async(
            root.to_path_buf(),
            Some(card_id.to_string()),
            Some(pre_created_at),
            pre_baseline,
            agent_wt_path,
        )
        .await;

        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let existing: Option<BoardCard> = read_json_optional(&path);
        let now = Utc::now();
        let now_str = now.to_rfc3339();

        if let Some(ref prev) = existing {
            if prev.column == BoardColumn::Done && matches!(caller, CallerContext::AgentMcp { .. })
            {
                return Err(CommandError {
                    code: ErrorCode::AuthHumanApprovalRequired,
                    message: "已完成人类验收的任务卡片 (done) 受锁定保护，禁止 Agent 修改或退回"
                        .to_string(),
                    hint: "已完成卡片仅限人类在桌面端修改，如需后续开发请新建任务卡片。"
                        .to_string(),
                    retryable: false,
                });
            }
            if matches!(caller, CallerContext::AgentMcp { .. }) && expected_revision.is_none() {
                return Err(version_conflict_err(&format!(
                    "提交已有任务卡片 `{card_id}` 提测必须传入当前版本号 expected_revision={} 以防止并发覆盖",
                    prev.revision
                )));
            }
            if let Some(exp) = expected_revision
                && prev.revision != exp
            {
                return Err(version_conflict_err(&format!(
                    "看板卡片 `{card_id}` 发生并发版本冲突：期望版本 revision={exp}，当前磁盘版本 revision={}，请刷新看板后重试",
                    prev.revision
                )));
            }
            if let CallerContext::AgentMcp { session_id, .. } = caller {
                let sid = session_id.trim();
                if let Some(owner) = prev
                    .owner_session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && owner != sid
                    && is_board_card_lease_active(prev, now)
                {
                    return Err(CommandError {
                        code: ErrorCode::LeaseConflict,
                        message: format!(
                            "看板卡片 `{card_id}` 正由其他 Agent 会话 `{owner}` 持有活跃租约，当前会话 `{sid}` 不能越权提交提测"
                        ),
                        hint: "请等待原会话完成、租约 30 分钟过期或由人类释放租约后再操作。".to_string(),
                        retryable: false,
                    });
                }
            }
        } else if let Some(exp) = expected_revision
            && exp != 0
        {
            return Err(version_conflict_err(&format!(
                "看板卡片 `{card_id}` 尚未创建，期望版本 revision={exp} 与当前版本 revision=0 不一致"
            )));
        }

        let mut card: BoardCard = existing.unwrap_or_else(|| BoardCard {
            card_id: card_id.to_string(),
            title: summary_plain.to_string(),
            column: BoardColumn::Testing,
            note: Some(summary_plain.to_string()),
            updated_by: "agent".to_string(),
            updated_at: now_str.clone(),
            checklist: vec![],
            claimed_by: None,
            revision: 0,
            created_at: Some(now_str.clone()),
            owner_session_id: None,
            lease_expires_at: None,
            baseline_commit: captured_baseline.clone(),
            changed_files: vec![],
            unattributed_dirty_count: 0,
            attributed_files: vec![],
            heuristic_mtime_files: vec![],
            unattributed_dirty_files: vec![],
        });

        let prev_passed: BTreeSet<(String, String)> = card
            .checklist
            .iter()
            .filter(|item| item.passed)
            .map(|item| (item.action.trim().to_string(), item.expected.trim().to_string()))
            .collect();

        if checklist.is_empty() && !card.checklist.is_empty() {
            // Preserve existing human-reviewed checklist instead of wiping it on an empty resubmit.
        } else {
            card.checklist = checklist
                .into_iter()
                .map(|mut item| {
                    let key = (item.action.trim().to_string(), item.expected.trim().to_string());
                    item.passed = prev_passed.contains(&key);
                    item
                })
                .collect();
        }

        card.column = BoardColumn::Testing;
        card.note = Some(summary_plain.to_string());
        card.updated_by = match caller {
            CallerContext::AgentMcp { session_id, .. } => {
                if session_id.trim().is_empty() {
                    "agent".to_string()
                } else {
                    session_id.trim().to_string()
                }
            }
            CallerContext::HumanUi => "human-ui".to_string(),
            CallerContext::LocalCli { .. } => "human-cli".to_string(),
        };
        match caller {
            CallerContext::AgentMcp { session_id, .. } => {
                let sid = session_id.trim();
                card.owner_session_id = Some(if sid.is_empty() {
                    "agent".to_string()
                } else {
                    sid.to_string()
                });
                card.lease_expires_at = Some(
                    (now + chrono::Duration::seconds(effective_board_card_lease_ttl_secs()))
                        .to_rfc3339(),
                );
            }
            CallerContext::HumanUi | CallerContext::LocalCli { .. } => {
                card.lease_expires_at = preserved_lease_expires_at_for_human_edit(&card);
            }
        }
        if card.created_at.is_none() {
            card.created_at = Some(now_str.clone());
        }
        if card.baseline_commit.is_none() {
            card.baseline_commit = captured_baseline;
        }
        card.changed_files = attribution.changed_files;
        card.unattributed_dirty_count = attribution.unattributed_dirty_count;
        card.attributed_files = attribution.attributed_files;
        card.heuristic_mtime_files = attribution.heuristic_mtime_files;
        card.unattributed_dirty_files = attribution.unattributed_dirty_files;
        card.revision = card.revision.saturating_add(1).max(1);
        card.updated_at = now_str;

        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("提交提测单失败: {e}")))?;

        let mut warnings = Vec::new();
        if !project.spec_frozen {
            warnings.push(AdvisoryWarning {
                code: "SOFT_SPEC_NOT_FROZEN".to_string(),
                message: "规格书尚未冻结，已按软规范流程推进至「待我测试」。".to_string(),
            });
        }
        if card.checklist.is_empty() {
            warnings.push(AdvisoryWarning {
                code: "SOFT_EMPTY_CHECKLIST".to_string(),
                message: "建议附带 3~5 条白话验收步骤方便非技术用户逐条点击验证。".to_string(),
            });
        }
        if attribution.truncated {
            warnings.push(AdvisoryWarning {
                code: "GIT_ATTRIBUTION_TRUNCATED".to_string(),
                message: attribution.incomplete_reason.clone().unwrap_or_else(|| {
                    format!(
                        "仓库变更条目超出扫描上限 ({GIT_ATTRIBUTION_SCAN_LIMIT})，卡片变更文件归属已截断"
                    )
                }),
            });
        }

        self.record_project_write(root, &project.project_id, "test.submitted", card_id);
        let mut val = serde_json::to_value(&card).unwrap();
        if attribution.truncated
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert(
                "attribution_truncated".to_string(),
                serde_json::Value::Bool(true),
            );
        }
        Ok((val, warnings))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_test_run_with_cancel(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        target_id: &str,
        inputs: &BTreeMap<String, String>,
        operation_id: Option<&str>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(cancelled_cmd_err("测试运行已取消"));
        }
        // B3: Enforce execution trust gate for external untrusted projects on test.run.
        self.enforce_exec_trust_gate(root, project, caller, false)?;
        let targets = if root.join("run.json").is_file() {
            wpmmcc_preview_proxy::load_run_targets(root).map_err(|e| CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!("run.json 校验失败: {e}"),
                hint: "请检查 run.json 格式、targets 定义及未知字段后重试。".to_string(),
                retryable: false,
            })?
        } else {
            return Err(invalid_params("项目缺少 run.json"));
        };
        let recipe = load_workspace_recipe(root).ok();
        let bound_service_id = targets
            .into_iter()
            .find(|t| t.id == target_id)
            .and_then(|t| t.service_id)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let env_ctx = self.build_env_context(
            root,
            project,
            recipe.as_ref(),
            bound_service_id.as_deref(),
        );
        let exec_id = operation_id.map(|op_id| {
            let eid = format!("exec_{}", Uuid::new_v4().simple());
            let _ = self.index.insert_execution(&ExecutionRecord {
                execution_id: eid.clone(),
                operation_id: op_id.to_string(),
                env_project_id: env_ctx.project_id.clone(),
                command_label: format!("test.run:{target_id}"),
                pid: None,
                compose_project_name: None,
                state: OperationState::Running,
                exit_code: None,
                started_at_ms: Utc::now().timestamp_millis(),
                ended_at_ms: None,
            });
            eid
        });
        let empty_overrides = BTreeMap::new();
        let res = wpmmcc_preview_proxy::execute_run_target_in_context_with_timeout_and_cancel(
            root,
            target_id,
            inputs,
            &empty_overrides,
            Some(&env_ctx),
            Duration::from_secs(30),
            cancel_rx,
        )
        .await;
        if let Some(eid) = exec_id {
            let (st, ec) = match &res {
                Ok(r) => (OperationState::Succeeded, Some(r.exit_code)),
                Err(e) if e.contains("cancelled") || e.contains("取消") => {
                    (OperationState::Cancelled, None)
                }
                Err(_) => (OperationState::Failed, None),
            };
            let _ = self.index.update_execution(
                &eid,
                st,
                None,
                None,
                ec,
                Some(Utc::now().timestamp_millis()),
            );
        }
        let res = res.map_err(|e| {
            if e.contains("cancelled") || e.contains("取消") {
                cancelled_cmd_err(&e)
            } else {
                invalid_params(&e)
            }
        })?;
        self.emit("test.executed", Some(&project.project_id), target_id);
        Ok((serde_json::to_value(res).unwrap(), vec![]))
    }

    fn handle_issue_list(
        &self,
        root: &Path,
        status: Option<IssueStatus>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let mut issues: Vec<IssueRecord> = read_dir_json(&root.join("issues"));
        if let Some(filter) = status {
            issues.retain(|i| i.status == filter);
        }
        Ok((serde_json::json!({ "issues": issues }), vec![]))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_issue_create(
        &self,
        root: &Path,
        project: &WpmmccProject,
        title: String,
        description: String,
        target_id: Option<String>,
        target_inputs: BTreeMap<String, String>,
        page_url: Option<String>,
        expected_behavior: Option<String>,
        repro_steps: Option<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let id = format!("ISS-{}", &Uuid::new_v4().simple().to_string()[..6]);
        let now = Utc::now().to_rfc3339();
        let rec = IssueRecord {
            issue_id: id.clone(),
            status: IssueStatus::Open,
            title,
            description,
            fix_summary_plain: None,
            claimed_by: None,
            claimed_session_id: None,
            claimed_at: None,
            target_id: clean_optional_str(target_id),
            target_inputs,
            page_url: clean_optional_str(page_url),
            expected_behavior: clean_optional_str(expected_behavior),
            repro_steps: clean_optional_str(repro_steps),
            created_at: now.clone(),
            updated_at: now,
        };
        let path = sandbox::safe_join_in_sandbox(root, &format!("issues/{id}.json"))?;
        sandbox::atomic_write_json(&path, &rec)
            .map_err(|e| internal_err(&format!("创建 Issue 失败: {e}")))?;
        self.record_project_write(root, &project.project_id, "issue.created", &id);
        Ok((serde_json::to_value(&rec).unwrap(), vec![]))
    }

    fn handle_audit_log_list(
        &self,
        project_scope: Option<&str>,
        limit: Option<u32>,
    ) -> Result<serde_json::Value, CommandError> {
        let logs = self
            .index
            .list_audit_logs(project_scope, limit.unwrap_or(100))
            .map_err(pm_err_to_cmd_err)?;
        Ok(serde_json::json!({ "logs": logs }))
    }

    fn handle_issue_claim(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        issue_id: &str,
        agent_id: Option<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let clean_id = issue_id.trim();
        if clean_id.is_empty() {
            return Err(invalid_params("issue_id 不能为空"));
        }
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("issues/{clean_id}.json"))?;
        let mut rec: IssueRecord = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到 Issue {clean_id}")))?;
        if rec.status == IssueStatus::Closed {
            return Err(invalid_params("该 Issue 已关闭，无需认领"));
        }
        let (auth_key, display_claimed_by) = match caller {
            CallerContext::AgentMcp { session_id, .. } => {
                let sid = session_id.trim();
                let key = if sid.is_empty() {
                    format!("mcp-{}", &Uuid::new_v4().simple().to_string()[..8])
                } else {
                    sid.to_string()
                };
                let display = format_mcp_claimed_by(&key, agent_id.as_deref());
                (key, display)
            }
            CallerContext::HumanUi => {
                let lbl = sanitize_agent_display_label(agent_id.as_deref())
                    .unwrap_or_else(|| "human-ui".to_string());
                (lbl.clone(), lbl)
            }
            CallerContext::LocalCli { .. } => {
                let lbl = sanitize_agent_display_label(agent_id.as_deref())
                    .unwrap_or_else(|| "human-cli".to_string());
                (lbl.clone(), lbl)
            }
        };
        let now = Utc::now();
        if is_claim_lease_active(&rec, now)
            && issue_claim_owner_key(&rec) != Some(auth_key.as_str())
        {
            return Err(CommandError {
                code: ErrorCode::LeaseConflict,
                message: format!(
                    "该 Issue 已被其他会话 `{}` 认领锁定（状态={:?}），当前会话 `{auth_key}` 不可抢占",
                    rec.claimed_by.as_deref().unwrap_or(""),
                    rec.status
                ),
                hint: "请等待认领方完成修复并经人类复测、租约过期或认领其他未锁定 Issue。"
                    .to_string(),
                retryable: false,
            });
        }
        let now_str = now.to_rfc3339();
        rec.status = IssueStatus::InProgress;
        rec.claimed_by = Some(display_claimed_by.clone());
        rec.claimed_session_id = Some(auth_key);
        rec.claimed_at = Some(now_str.clone());
        rec.updated_at = now_str;
        sandbox::atomic_write_json(&path, &rec)
            .map_err(|e| internal_err(&format!("认领 Issue 失败: {e}")))?;
        self.record_project_write(
            root,
            &project.project_id,
            "issue.claimed",
            &format!("{clean_id}:{display_claimed_by}"),
        );
        Ok((serde_json::to_value(&rec).unwrap(), vec![]))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_issue_resolve(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        issue_id: &str,
        fix_summary_plain: String,
        knowledge_note: Option<String>,
        agent_id: Option<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("issues/{issue_id}.json"))?;
        let mut rec: IssueRecord = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到 Issue {issue_id}")))?;
        if rec.status == IssueStatus::Closed {
            return Err(invalid_params(
                "该 Issue 已由人类确认关闭，不可再标记为待复测；如需继续跟进请新建 Issue 或由人类重新打开",
            ));
        }
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        if let CallerContext::AgentMcp { session_id, .. } = caller {
            let sid = session_id.trim();
            let auth_key = if sid.is_empty() {
                "agent".to_string()
            } else {
                sid.to_string()
            };
            let lease_active = is_claim_lease_active(&rec, now);
            if lease_active && issue_claim_owner_key(&rec) != Some(auth_key.as_str()) {
                return Err(CommandError {
                    code: ErrorCode::LeaseConflict,
                    message: format!(
                        "该 Issue 正在由 `{}` 认领处理中（状态={:?}），当前会话 `{auth_key}` 不能越权标记已解决",
                        rec.claimed_by.as_deref().unwrap_or(""),
                        rec.status
                    ),
                    hint: "请等待认领方完成修复并经人类复测、租约过期或认领其他未锁定 Issue。"
                        .to_string(),
                    retryable: false,
                });
            }
            if !lease_active || rec.claimed_session_id.is_none() {
                rec.claimed_session_id = Some(auth_key.clone());
            }
            if !lease_active
                || rec
                    .claimed_by
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                rec.claimed_by = Some(format_mcp_claimed_by(&auth_key, agent_id.as_deref()));
            }
        }
        rec.claimed_at = Some(now_str.clone());
        rec.status = IssueStatus::ReadyForRetest;
        rec.fix_summary_plain = Some(fix_summary_plain);
        rec.updated_at = now_str;

        // K20: Validate & write `knowledge/{issue_id}.md` FIRST (with rollback if `issues/{issue_id}.json` fails).
        let kb_rollback: Option<(PathBuf, Option<Vec<u8>>)> = if let Some(note) = knowledge_note {
            let kb_path = sandbox::safe_join_in_sandbox(root, &format!("knowledge/{issue_id}.md"))?;
            let prev_bytes = fs::read(&kb_path).ok();
            let kb = format!("# {issue_id} 避坑沉淀\n\n{note}\n");
            sandbox::atomic_write_str(&kb_path, &kb)
                .map_err(|e| internal_err(&format!("沉淀避坑知识失败: {e}")))?;
            Some((kb_path, prev_bytes))
        } else {
            None
        };

        if let Err(e) = sandbox::atomic_write_json(&path, &rec) {
            if let Some((kb_path, prev_bytes)) = kb_rollback {
                match prev_bytes {
                    Some(old) => {
                        let _ = wpmmcc_pm_engine::atomic_write_bytes(&kb_path, &old);
                    }
                    None => {
                        let _ = fs::remove_file(&kb_path);
                    }
                }
            }
            return Err(internal_err(&format!("更新 Issue 失败: {e}")));
        }

        self.record_project_write(root, &project.project_id, "issue.resolved", issue_id);
        Ok((serde_json::to_value(&rec).unwrap(), vec![]))
    }

    fn handle_issue_verify(
        &self,
        root: &Path,
        project: &WpmmccProject,
        issue_id: &str,
        approved: bool,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("issues/{issue_id}.json"))?;
        let mut rec: IssueRecord = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到 Issue {issue_id}")))?;
        if approved && rec.status != IssueStatus::ReadyForRetest {
            return Err(invalid_params(
                "只有处于「待复测 (ready_for_retest)」状态的 Issue 才能确认修好关闭，当前尚未收到 Agent 修复提交",
            ));
        }
        if approved {
            rec.status = IssueStatus::Closed;
        } else {
            rec.status = IssueStatus::Reopened;
            rec.claimed_by = None;
            rec.claimed_session_id = None;
            rec.claimed_at = None;
        }
        rec.updated_at = Utc::now().to_rfc3339();
        sandbox::atomic_write_json(&path, &rec)
            .map_err(|e| internal_err(&format!("复测确认失败: {e}")))?;
        self.record_project_write(root, &project.project_id, "issue.verified", issue_id);
        Ok((serde_json::to_value(&rec).unwrap(), vec![]))
    }

    fn handle_asset_upsert(
        &self,
        root: &Path,
        project: &WpmmccProject,
        asset_type: AssetType,
        id: &str,
        title: &str,
        content: &str,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        if sandbox::is_protected_read_only_path(id) {
            return Err(CommandError {
                code: ErrorCode::GuardrailReadOnlyAsset,
                message: format!("受保护文件 {id} 为只读红线，禁止写入"),
                hint: "standards/constitution.md、wpmmcc.json 与 .env* 不允许通过 asset.upsert 修改。"
                    .to_string(),
                retryable: false,
            });
        }

        let safe_id = id.trim_matches('/');
        if safe_id.is_empty() {
            return Err(invalid_params("资产 ID 不能为空"));
        }

        if matches!(asset_type, AssetType::RunManifest) {
            wpmmcc_protocol::parse_and_validate_run_manifest(content).map_err(|msg| {
                CommandError {
                    code: ErrorCode::ValidationFailed,
                    message: format!("run.json 校验失败: {msg}"),
                    hint: "请修正 run.json 中的 targets、inputs、service_id、workdir 或未知字段后重试。"
                        .to_string(),
                    retryable: false,
                }
            })?;
        }

        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let rel = match asset_type {
            AssetType::Requirement => format!("specs/req-{safe_id}.md"),
            AssetType::Doc => format!("docs/{safe_id}.md"),
            AssetType::Knowledge => format!("knowledge/{safe_id}.md"),
            AssetType::RunManifest => "run.json".to_string(),
        };

        let target = sandbox::safe_join_in_sandbox(root, &rel)?;
        let body = match asset_type {
            AssetType::RunManifest => content.to_string(),
            _ => format!("# {title}\n\n{content}\n"),
        };
        sandbox::atomic_write_str(&target, &body)
            .map_err(|e| internal_err(&format!("写入资产 {rel} 失败: {e}")))?;

        self.record_project_write(root, &project.project_id, "asset.updated", &rel);
        Ok((serde_json::json!({ "path": rel }), vec![]))
    }

    fn handle_change_delta_list(
        &self,
        root: &Path,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let mut changes = read_change_deltas(root);
        changes.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok((serde_json::json!({ "changes": changes }), vec![]))
    }

    fn handle_change_delta_create(
        &self,
        root: &Path,
        project: &WpmmccProject,
        title: String,
        summary_plain: String,
        impacted_specs: Vec<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        if title.trim().is_empty() {
            return Err(invalid_params("变更提案标题不能为空"));
        }
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let id = format!("CHG-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let card = ChangeDeltaCard {
            change_id: id.clone(),
            title: title.trim().to_string(),
            summary_plain,
            impacted_specs,
            status: "proposed".to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        // K20: Write `changes/{id}/delta.md` FIRST, then atomically commit `changes/{id}/delta.json` (rollback on failure).
        let md_path = sandbox::safe_join_in_sandbox(root, &format!("changes/{id}/delta.md"))?;
        let json_path = sandbox::safe_join_in_sandbox(root, &format!("changes/{id}/delta.json"))?;
        let md = format!(
            "# 变更提案 {id}：{}\n\n{}\n\n## 涉及规格文件\n{}\n",
            card.title,
            card.summary_plain,
            card.impacted_specs
                .iter()
                .map(|s| format!("- `{s}`"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        sandbox::atomic_write_str(&md_path, &md)
            .map_err(|e| internal_err(&format!("写入 delta.md 失败: {e}")))?;

        if let Err(e) = sandbox::atomic_write_json(&json_path, &card) {
            let _ = fs::remove_file(&md_path);
            if let Some(dir) = md_path.parent() {
                let _ = fs::remove_dir(dir);
            }
            return Err(internal_err(&format!("写入变更提案失败: {e}")));
        }

        self.record_project_write(root, &project.project_id, "change.created", &id);
        Ok((serde_json::to_value(&card).unwrap(), vec![]))
    }

    fn lookup_project_id_for_root(&self, root: &Path) -> Option<String> {
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let canon_str = canon.to_string_lossy().to_string();
        let raw_str = root.to_string_lossy().to_string();
        self.index
            .list_projects()
            .ok()?
            .into_iter()
            .find(|p| {
                p.root_path == canon_str
                    || p.root_path == raw_str
                    || fs::canonicalize(&p.root_path)
                        .map(|cp| cp == canon)
                        .unwrap_or(false)
            })
            .map(|p| p.project_id)
    }

    fn enforce_exec_trust_gate(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        human_may_trust_on_run: bool,
    ) -> Result<(), CommandError> {
        let indexed = self
            .index
            .get_project(&project.project_id)
            .ok()
            .flatten();
        match caller {
            CallerContext::AgentMcp { .. } => {
                let is_trusted = match indexed {
                    Some(p) => p.exec_trusted_by_human,
                    None => {
                        // First time seeing an unindexed external workspace -> register as untrusted `opened_existing`.
                        if self.storage_init_error.is_none() {
                            let _ = self.index.reindex_project_from_fs(root);
                            let _ = self.index.set_project_origin_and_trust(
                                &project.project_id,
                                "opened_existing",
                                false,
                            );
                        }
                        false
                    }
                };
                if !is_trusted {
                    return Err(CommandError {
                        code: ErrorCode::UntrustedProject,
                        message: format!(
                            "项目 `{}` ({}) 为外部来源项目，尚未获得人类执行信任，已拦截 Agent 自动执行",
                            project.name, project.project_id
                        ),
                        hint: "外部来源项目尚未经人类确认信任，请先在桌面端运行或确认信任该项目后再允许 Agent 自动执行命令。".to_string(),
                        retryable: false,
                    });
                }
            }
            CallerContext::HumanUi
            | CallerContext::LocalCli {
                interactive_tty: true,
                ..
            } => {
                if human_may_trust_on_run && self.storage_init_error.is_none() {
                    if indexed.is_none() {
                        let _ = self.index.reindex_project_from_fs(root);
                    }
                    let _ = self
                        .index
                        .set_project_exec_trusted(&project.project_id, true);
                }
            }
            CallerContext::LocalCli {
                interactive_tty: false,
                ..
            } => {}
        }
        Ok(())
    }

    async fn stop_project_managed_services(
        &self,
        root: &Path,
        project_id: &str,
        delete_volumes: bool,
    ) {
        if root.join(".wpmmcc-dev/pids").is_dir()
            && let Ok(recipe) = load_workspace_recipe(root)
        {
            let mut scoped_env = BTreeMap::new();
            if delete_volumes {
                scoped_env.insert(
                    "WPMMCC_COMPOSE_REMOVE_VOLUMES".to_string(),
                    "1".to_string(),
                );
            }
            let ctx = EnvContext {
                project_id: project_id.to_string(),
                project_root: root.to_path_buf(),
                scoped_env,
                allocated_ports: BTreeMap::new(),
                explicit_env_keys: BTreeSet::new(),
            };
            for svc in &recipe.services {
                if root
                    .join(".wpmmcc-dev/pids")
                    .join(format!("{}.json", svc.id))
                    .is_file()
                    && let Ok(prov) = self.orchestrator.try_resolve(&svc.provider)
                {
                    let _ = prov.down(&ctx, svc).await;
                }
            }
        }
        let _ = wpmmcc_env_providers::process_mgr::cleanup_orphan_services_for_project(root);
    }

    fn handle_checkpoint_status_for_id(
        &self,
        root: &Path,
        project_id: Option<&str>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let checkpoints = if let Some(pid) = project_id {
            checkpoint_cas::list_checkpoints_merged(root, &self.profile.data_dir, pid)
        } else {
            checkpoint::list_checkpoints(root)
        };
        let needs_recovery = is_workspace_needs_recovery(root);
        Ok((
            serde_json::json!({
                "checkpoints": checkpoints,
                "needs_recovery": needs_recovery,
            }),
            vec![],
        ))
    }

    fn handle_checkpoint_create(
        &self,
        root: &Path,
        project: &WpmmccProject,
        note: String,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let rec = checkpoint_cas::create_cas_checkpoint(
            root,
            &self.profile.data_dir,
            &project.project_id,
            &note,
        )
        .map_err(pm_err_to_cmd_err)?;
        let _ = checkpoint_cas::gc_cas_objects(
            &self.profile.data_dir,
            &project.project_id,
            checkpoint_cas::DEFAULT_CAS_GC_PROTECT_SECS,
        );
        self.echo_suppressor.mark_self_write(root);
        self.emit(
            "checkpoint.created",
            Some(&project.project_id),
            &rec.checkpoint_id,
        );
        Ok((serde_json::to_value(&rec).unwrap(), vec![]))
    }

    fn handle_checkpoint_restore_preview(
        &self,
        root: &Path,
        project_id: Option<&str>,
        checkpoint_id: &str,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let conflicts = if let Some(pid) = project_id {
            checkpoint_cas::preview_restore_conflicts_merged(
                root,
                &self.profile.data_dir,
                pid,
                checkpoint_id,
            )
            .map_err(pm_err_to_cmd_err)?
        } else {
            checkpoint::preview_restore_conflicts(root, checkpoint_id)
                .map_err(pm_err_to_cmd_err)?
        };
        Ok((
            serde_json::json!({
                "checkpoint_id": checkpoint_id,
                "conflict_count": conflicts.len(),
                "conflicts": conflicts,
            }),
            vec![],
        ))
    }

    async fn handle_checkpoint_restore_for_root(
        &self,
        root: &Path,
        project_id: Option<&str>,
        checkpoint_id: &str,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        // A7: Stop running managed services & preview proxies before overwriting project files.
        let pid_label = project_id.unwrap_or("damaged");
        self.stop_project_managed_services(root, pid_label, false)
            .await;
        self.stop_project_preview_proxies(root).await;

        let _echo_guard = self.echo_suppressor.begin_self_write(root);
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;

        let report = if let Some(pid) = project_id {
            checkpoint_cas::restore_checkpoint_merged(
                root,
                &self.profile.data_dir,
                pid,
                checkpoint_id,
            )
            .map_err(pm_err_to_cmd_err)?
        } else {
            checkpoint::restore_checkpoint(root, checkpoint_id).map_err(pm_err_to_cmd_err)?
        };

        clear_workspace_needs_recovery(root);

        // I01: Invalidate stale local & shared sync baselines so restored workspace never looks newer than peers.
        let invalidated_shared_ids = invalidate_sync_baselines_after_restore(root);

        let effective_pid = load_project(root)
            .ok()
            .map(|p| p.project_id)
            .or_else(|| project_id.map(ToString::to_string));
        if let Some(ref pid) = effective_pid {
            self.record_project_write(
                root,
                pid,
                "checkpoint.restored",
                &report.restored_checkpoint_id,
            );
        } else {
            self.echo_suppressor.mark_self_write(root);
            self.emit("checkpoint.restored", None, &report.restored_checkpoint_id);
        }

        // Best-effort cloud rendezvous digest re-report after rollback if logged in & shared projects existed.
        if !invalidated_shared_ids.is_empty()
            && let Ok((api_base, token)) = self.require_cloud_session()
            && let Ok((manifest, _)) = wpmmcc_p2p_sync::sync_bundle::build_sync_manifest(root)
        {
            let digest = compute_manifest_blake3(&manifest);
            let my_addrs = self.active_direct_addrs_if_bound().await;
            for sid in invalidated_shared_ids {
                self.best_effort_report_rendezvous(
                    &api_base,
                    &token,
                    &sid,
                    &my_addrs,
                    Some(&digest),
                )
                .await;
            }
        }

        Ok((serde_json::to_value(&report).unwrap(), vec![]))
    }

    fn handle_project_set_exec_trusted(
        &self,
        project_id: &str,
        trusted: bool,
    ) -> Result<wpmmcc_protocol::IndexedProject, CommandError> {
        let clean_id = project_id.trim();
        if clean_id.is_empty() {
            return Err(invalid_params("project_id 不能为空"));
        }
        let existing = self
            .index
            .get_project(clean_id)
            .map_err(pm_err_to_cmd_err)?
            .ok_or_else(|| CommandError {
                code: ErrorCode::ProjectNotFound,
                message: format!("未找到索引项目 `{clean_id}`"),
                hint: "请先打开或初始化该项目后再设置执行信任状态。".to_string(),
                retryable: false,
            })?;
        self.index
            .set_project_exec_trusted(&existing.project_id, trusted)
            .map_err(pm_err_to_cmd_err)?;
        self.index
            .get_project(&existing.project_id)
            .map_err(pm_err_to_cmd_err)?
            .ok_or_else(|| internal_err("更新项目执行信任状态后未能重新读取项目记录"))
    }

    async fn collect_running_services(
        &self,
    ) -> Result<(Vec<RunningManagedService>, Vec<AdvisoryWarning>), CommandError> {
        let projects = self.index.list_projects().map_err(pm_err_to_cmd_err)?;
        let instances = self.index.list_environment_instances().map_err(pm_err_to_cmd_err)?;
        let proxies_snapshot: BTreeMap<String, Option<String>> = {
            let guard = self.preview_proxies.lock().await;
            guard
                .iter()
                .map(|(k, srv)| (k.clone(), srv.info().proxy_url))
                .collect()
        };

        let mut running = Vec::new();
        let mut warnings = Vec::new();
        for proj in projects {
            let live_instances: Vec<_> = instances.iter()
                .filter(|inst| inst.project_id == proj.project_id)
                .collect();
            let main_root = PathBuf::from(&proj.root_path);
            let mut roots = vec![(main_root.clone(), None, live_instances.iter().copied()
                .find(|inst| inst.worktree_id.is_none()))];
            let canonical_main = fs::canonicalize(&main_root).unwrap_or(main_root);
            let worktrees = canonical_main.join(".wpmmcc-dev/worktrees");
            for inst in live_instances.iter().copied().filter(|inst| inst.worktree_id.is_some()) {
                let root = PathBuf::from(&inst.canonical_root_path);
                if root.parent() == Some(worktrees.as_path()) {
                    roots.push((root, inst.worktree_id.clone(), Some(inst)));
                }
            }
            for (root, worktree_id, instance) in roots {
                if let Some(inst) = instance
                    && (!fs::canonicalize(&root)
                        .is_ok_and(|path| path == Path::new(&inst.canonical_root_path))
                        || inst.env_project_id
                            != derive_env_project_id(&proj.project_id, worktree_id.as_deref()))
                {
                    warnings.push(AdvisoryWarning {
                        code: "RUNNING_SERVICES_QUERY_FAILED".into(),
                        message: format!("{}: 无法确认环境实例对应的目录", inst.env_project_id),
                    });
                    continue;
                }
                let root_str = root.to_string_lossy();
                let summary = |service_id: &str, pid, port| RunningServiceSummary {
                        project_id: proj.project_id.clone(),
                        project_name: proj.name.clone(),
                        worktree_id: worktree_id.clone(),
                        service_id: service_id.to_string(),
                        pid,
                        port,
                        preview_proxy_url: proxies_snapshot
                            .get(&normalize_preview_key(Some(&root_str), service_id))
                            .cloned()
                            .flatten(),
                };
                if let Ok(entries) = fs::read_dir(root.join(".wpmmcc-dev/pids")) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.extension().and_then(|s| s.to_str()) != Some("json") {
                            continue;
                        }
                        if let Some(service_id) = path.file_stem().and_then(|s| s.to_str())
                            && let Some(rec) = wpmmcc_env_providers::process_mgr::read_pid_record(&root, service_id)
                            && wpmmcc_env_providers::process_mgr::verify_pid_matches_record(&rec)
                        {
                            running.push(RunningManagedService {
                                summary: summary(service_id, Some(rec.pid), rec.port),
                                runtime: RunningServiceRuntime::Native(root.clone(), rec),
                            });
                        }
                    }
                }
                let Some(inst) = instance else { continue };
                let recipe = match load_workspace_recipe(&root) {
                    Ok(recipe) => recipe,
                    Err(e) => {
                        warnings.push(AdvisoryWarning {
                            code: "RUNNING_SERVICES_QUERY_FAILED".into(),
                            message: format!("{}: {e}", inst.env_project_id),
                        });
                        continue;
                    }
                };
                if !recipe.services.iter().any(|svc| is_compose_provider(&svc.provider)) {
                    continue;
                }
                let mut allocated_ports = BTreeMap::new();
                for svc in &recipe.services {
                    if let Some(port) = self.index.find_port_lease(&inst.lease_namespace, &svc.id)
                        .map_err(pm_err_to_cmd_err)?
                    {
                        allocated_ports.insert(svc.id.clone(), port);
                    }
                }
                if let Some(card_id) = &worktree_id
                    && let Some(first) = recipe.services.first()
                    && let Some(port) = self.index.find_port_lease(&proj.project_id, &format!("wt:{card_id}"))
                        .map_err(pm_err_to_cmd_err)?
                {
                    allocated_ports.insert(first.id.clone(), port);
                }
                let ctx = Arc::new(EnvContext {
                    project_id: inst.env_project_id.clone(),
                    project_root: root.clone(),
                    scoped_env: wpmmcc_runtime_mgr::build_scoped_env(
                        &self.profile.effective_runtimes_dir(), &self.profile.bin_dir, "auto",
                    ),
                    allocated_ports,
                    explicit_env_keys: BTreeSet::new(),
                });
                for svc in recipe.services.into_iter().filter(|s| is_compose_provider(&s.provider)) {
                    match wpmmcc_env_providers::compose_service_is_running(&ctx, &svc).await {
                        Ok(true) => running.push(RunningManagedService {
                            summary: summary(&svc.id, None, wpmmcc_env_providers::effective_service_port(&ctx, &svc)),
                            runtime: RunningServiceRuntime::Compose(Arc::clone(&ctx), Box::new(svc)),
                        }),
                        Ok(false) => {}
                        Err(e) => warnings.push(AdvisoryWarning {
                            code: "RUNNING_SERVICES_QUERY_FAILED".into(),
                            message: format!("{} / {}: {e}", inst.env_project_id, svc.id),
                        }),
                    }
                }
            }
        }
        Ok((running, warnings))
    }

    async fn handle_running_services_stop_all(&self) -> Result<serde_json::Value, CommandError> {
        let (before, warnings) = self.collect_running_services().await?;
        let mut failures: Vec<_> = warnings.into_iter().map(|w| w.message).collect();
        let mut stopped = Vec::new();
        let mut native_roots = BTreeSet::new();
        self.stop_all_preview_proxies().await;
        for service in &before {
            match &service.runtime {
                RunningServiceRuntime::Native(root, _) => {
                    if native_roots.insert(root) {
                        let env_id = derive_env_project_id(&service.summary.project_id, service.summary.worktree_id.as_deref());
                        self.stop_project_managed_services(root, &env_id, false).await;
                    }
                }
                RunningServiceRuntime::Compose(ctx, svc) => {
                    let mut ctx = wpmmcc_env_providers::service_scoped_context(ctx, svc);
                    for (key, value) in resolve_runtime_secrets(
                        &self.secrets, &ctx.project_root, &service.summary.project_id, "dev",
                    ) {
                        ctx.explicit_env_keys.insert(key.clone());
                        ctx.scoped_env.insert(key, value);
                    }
                    let result = match self.orchestrator.try_resolve(&svc.provider) {
                        Ok(provider) => provider.down(&ctx, svc).await,
                        Err(e) => Err(e),
                    };
                    if let Err(e) = result {
                        failures.push(format!("{} / {}: {e}", ctx.project_id, svc.id));
                    }
                }
            }
        }
        self.orchestrator.stop_all().await;

        for service in before {
            let sid = &service.summary.service_id;
            let running = match &service.runtime {
                RunningServiceRuntime::Native(_, rec) =>
                    Ok(wpmmcc_env_providers::verify_pid_matches_record(rec)),
                RunningServiceRuntime::Compose(ctx, svc) => wpmmcc_env_providers::compose_service_is_running(ctx, svc).await,
            };
            match running {
                Ok(false) => stopped.push(service.summary),
                Ok(true) => failures.push(format!("{} / {sid}: 服务仍在运行", service.summary.project_name)),
                Err(e) => failures.push(format!("{} / {sid}: {e}", service.summary.project_name)),
            }
        }
        self.emit(
            "env.services.stopped_all",
            None,
            format!("stopped={}", stopped.len()),
        );
        if !failures.is_empty() {
            return Err(env_err_to_cmd_err(wpmmcc_env_providers::EnvError::Exec(format!(
                "已停止 {} 个服务，部分服务无法停止或确认状态：{}",
                stopped.len(),
                failures.join("; "),
            ))));
        }
        Ok(serde_json::json!({
            "stopped_count": stopped.len(),
            "stopped_services": stopped,
        }))
    }

    fn handle_adapter_preview(
        &self,
        project_dir: Option<&Path>,
        agent_id: &str,
        scope: &str,
        uninstall: bool,
    ) -> Result<wpmmcc_protocol::AdapterChangePreview, String> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let adapters_override = self.profile.data_dir.join("registry/agent-adapters.json");
        let resolved_proj = project_dir.and_then(sandbox::find_project_root);
        let proj_arg = resolved_proj.as_deref().or(project_dir);
        if uninstall {
            wpmmcc_agent_adapters::preview_adapter_uninstall(
                &home,
                proj_arg,
                agent_id,
                scope,
                Some(&adapters_override),
            )
        } else {
            let mcp_bin = self.resolve_effective_mcp_bin();
            let extra_args = self.mcp_extra_args();
            wpmmcc_agent_adapters::preview_adapter_install(
                &home,
                proj_arg,
                &mcp_bin,
                &extra_args,
                agent_id,
                scope,
                Some(&adapters_override),
            )
        }
    }

    async fn handle_manage_operation(
        &self,
        caller: &CallerContext,
        action: &str,
        operation_id: &str,
        wait_ms: Option<u32>,
    ) -> Result<(serde_json::Value, Option<String>), CommandError> {
        let clean_op_id = operation_id.trim();
        if clean_op_id.is_empty() {
            return Err(invalid_params("operation_id 不能为空"));
        }
        let clean_action = action.trim().to_ascii_lowercase();
        if !matches!(clean_action.as_str(), "get" | "wait" | "cancel") {
            return Err(invalid_params(&format!(
                "不支持的 manage_operation action `{action}`（允许：get、wait、cancel）"
            )));
        }

        let op = self
            .index
            .get_operation(clean_op_id)
            .map_err(pm_err_to_cmd_err)?
            .ok_or_else(|| CommandError {
                code: ErrorCode::ProjectNotFound,
                message: format!("操作 `{clean_op_id}` 不存在"),
                hint: "请确认 operation_id 是否正确。".to_string(),
                retryable: false,
            })?;

        // Enforce single-project `cwd` jail for MCP callers.
        if let CallerContext::AgentMcp {
            session_project_id, ..
        } = caller
        {
            let bound = session_project_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: "MCP 会话未绑定有效项目 (session_project_id=None)".to_string(),
                    hint: "请在项目目录内启动 wpmmcc-dev-mcp。".to_string(),
                    retryable: false,
                })?;
            if op.project_id.as_deref() != Some(bound) {
                return Err(CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: "跨项目越权访问被拦截：目标 operation 不属于当前 MCP 会话绑定项目"
                        .to_string(),
                    hint: "仅允许管理当前项目作用域内的操作。".to_string(),
                    retryable: false,
                });
            }
        }

        let op_pid = op.project_id.clone();
        match clean_action.as_str() {
            "get" => Ok((
                serde_json::json!({
                    "operation": op,
                    "completed": op.state.is_terminal(),
                }),
                op_pid,
            )),
            "wait" => {
                let clamped = wait_ms.unwrap_or(30_000).clamp(1, owner::MAX_BOUNDED_WAIT_MS);
                let deadline = tokio::time::Instant::now() + Duration::from_millis(clamped as u64);
                let mut current = op;
                while !current.state.is_terminal() {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let step = deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(100));
                    if let Some(notify) = self.get_operation_notifier(clean_op_id) {
                        let _ = tokio::time::timeout(step, notify.notified()).await;
                    } else {
                        tokio::time::sleep(step).await;
                    }
                    if let Ok(Some(latest)) = self.index.get_operation(clean_op_id) {
                        current = latest;
                    } else {
                        break;
                    }
                }
                Ok((
                    serde_json::json!({
                        "operation": current,
                        "completed": current.state.is_terminal(),
                    }),
                    op_pid,
                ))
            }
            "cancel" => {
                if !op.state.is_terminal() {
                    let _ = self.trigger_cancellation(clean_op_id);
                    let now_ms = Utc::now().timestamp_millis();
                    let execs = self
                        .index
                        .list_executions_for_operation(clean_op_id)
                        .unwrap_or_default();
                    for exec in execs {
                        if !exec.state.is_terminal() {
                            if let Some(pid) = exec.pid {
                                let _ =
                                    wpmmcc_env_providers::process_mgr::kill_process_group_force(pid)
                                        .await;
                            }
                            let _ = self.index.update_execution(
                                &exec.execution_id,
                                OperationState::Cancelled,
                                None,
                                None,
                                None,
                                Some(now_ms),
                            );
                        }
                    }
                    let cancel_err = CommandError {
                        code: ErrorCode::InternalError,
                        message: "操作已被取消".to_string(),
                        hint: "操作已收到取消请求并终止关联进程组。".to_string(),
                        retryable: false,
                    };
                    let _ = self.index.update_operation_state(
                        clean_op_id,
                        OperationState::Cancelled,
                        op.result_json.as_ref(),
                        Some(&cancel_err),
                        now_ms,
                    );
                    let _ = self.emit_scoped(
                        "operation.cancelled",
                        op.project_id.as_deref(),
                        op.env_project_id.as_deref(),
                        Some(clean_op_id),
                        serde_json::json!({ "command_id": op.command_id }),
                    );
                    self.finish_operation_notifier(clean_op_id);
                }
                let updated = self
                    .index
                    .get_operation(clean_op_id)
                    .ok()
                    .flatten()
                    .unwrap_or(op);
                Ok((
                    serde_json::json!({
                        "operation": updated,
                        "completed": updated.state.is_terminal(),
                    }),
                    op_pid,
                ))
            }
            _ => unreachable!(),
        }
    }

    fn build_cloud_session_info_from_me(
        &self,
        api_base_url: String,
        fallback_email: Option<String>,
        device_id: Option<String>,
        val: &serde_json::Value,
    ) -> CloudSessionInfo {
        let rem_bytes = val["relay_remaining_bytes"].as_i64().unwrap_or(0);
        CloudSessionInfo {
            logged_in: true,
            api_base_url: Some(api_base_url),
            user_id: val["user_id"].as_str().map(ToString::to_string),
            email: val["email"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or(fallback_email),
            is_paid_member: val["is_paid_member"].as_bool().unwrap_or(false),
            membership_expires_at: val["membership_expires_at"]
                .as_str()
                .map(ToString::to_string),
            published_templates_count: val["published_templates_count"].as_u64().unwrap_or(0) as u32,
            published_templates_limit: val["published_templates_limit"].as_u64().unwrap_or(100)
                as u32,
            shared_projects_count: val["shared_projects_count"].as_u64().unwrap_or(0) as u32,
            shared_projects_limit: val["shared_projects_limit"].as_u64().unwrap_or(100) as u32,
            max_members_per_project: val["max_members_per_project"].as_u64().unwrap_or(5) as u32,
            relay_included_gb: val["relay_included_gb"].as_f64().unwrap_or(0.0),
            relay_topup_gb: val["relay_topup_gb"].as_f64().unwrap_or(0.0),
            relay_remaining_gb: val["relay_remaining_gb"].as_f64().unwrap_or(0.0),
            relay_remaining_bytes: rem_bytes.to_string(),
            relay_max_mbps: val["relay_max_mbps"].as_u64().unwrap_or(10) as u32,
            node_id: self.identity.node_id.clone(),
            device_id: device_id.or_else(|| val["device_id"].as_str().map(ToString::to_string)),
        }
    }

    async fn fetch_and_verify_cloud_me(
        &self,
        base: &str,
        token: &str,
    ) -> Result<serde_json::Value, CommandError> {
        let client = build_http_client(10)?;
        let url = format!("{}/v1/me", base.trim_end_matches('/'));
        let resp = client
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| cloud_transport_err("验证云端账号会话 (/v1/me)", &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(
                status,
                &body,
                "云端账号会话验证失败，未保存凭据",
            ));
        }
        resp.json::<serde_json::Value>()
            .await
            .map_err(|e| internal_err(&format!("解析云端 /v1/me 响应失败: {e}")))
    }

    async fn handle_cloud_session_status(&self) -> CloudSessionInfo {
        let meta: Option<CloudSessionMeta> = read_json_optional(&self.cloud_session_path());
        let token = self.get_cloud_access_token();

        let (Some(session_meta), Some(tok)) = (meta, token) else {
            return offline_free_session(self.identity.node_id.clone(), None, None, false);
        };

        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .no_proxy()
            .build()
        else {
            let mut info = offline_free_session(
                self.identity.node_id.clone(),
                Some(session_meta.api_base_url),
                Some(session_meta.email),
                true,
            );
            info.device_id = session_meta.device_id;
            return info;
        };

        let url = format!("{}/v1/me", session_meta.api_base_url.trim_end_matches('/'));
        let Ok(resp) = client.get(url).bearer_auth(&tok).send().await else {
            let mut info = offline_free_session(
                self.identity.node_id.clone(),
                Some(session_meta.api_base_url),
                Some(session_meta.email),
                true,
            );
            info.device_id = session_meta.device_id;
            return info;
        };
        if !resp.status().is_success() {
            return offline_free_session(
                self.identity.node_id.clone(),
                Some(session_meta.api_base_url),
                Some(session_meta.email),
                false,
            );
        }
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            let mut info = offline_free_session(
                self.identity.node_id.clone(),
                Some(session_meta.api_base_url),
                Some(session_meta.email),
                true,
            );
            info.device_id = session_meta.device_id;
            return info;
        };

        self.build_cloud_session_info_from_me(
            session_meta.api_base_url,
            Some(session_meta.email),
            session_meta.device_id,
            &val,
        )
    }

    async fn handle_cloud_login(
        &self,
        api_base_url: &str,
        email: &str,
        access_token: &str,
    ) -> Result<CloudSessionInfo, CommandError> {
        let base_raw = api_base_url.trim().trim_end_matches('/');
        let mail = email.trim().to_string();
        let tok = access_token.trim().to_string();
        if base_raw.is_empty() || mail.is_empty() || tok.is_empty() {
            return Err(invalid_params("官网地址、邮箱与 Access Token 均不能为空"));
        }

        // K30: Enforce cloud API URL allowlist & verify `/v1/me` BEFORE persisting credentials.
        let base = validate_cloud_api_url(base_raw, false)?;
        let me = self.fetch_and_verify_cloud_me(&base, &tok).await?;
        let authoritative_email = me["email"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or(mail);
        let device_id = me["device_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let user_id = me["user_id"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let membership_key = user_id
            .map(ProfileConfig::membership_key_for_user_id)
            .unwrap_or_else(|| ProfileConfig::membership_key_for_user_id(&authoritative_email));
        self.activate_membership(&membership_key)?;

        let meta = CloudSessionMeta {
            api_base_url: base.clone(),
            email: authoritative_email.clone(),
            updated_at: Utc::now().to_rfc3339(),
            device_id: device_id.clone(),
            user_id: user_id.map(ToString::to_string),
        };
        // Persist keyring secret first so a keyring error does not leave orphaned cloud-session.json.
        self.set_cloud_access_token(&tok)?;
        sandbox::atomic_write_json(&self.cloud_session_path(), &meta)
            .map_err(|e| internal_err(&format!("保存云端会话配置失败: {e}")))?;

        self.emit("cloud.logged_in", None, &meta.email);
        Ok(self.build_cloud_session_info_from_me(base, Some(authoritative_email), device_id, &me))
    }

    async fn handle_cloud_auth_exchange_code(
        &self,
        api_base_url: &str,
        code: &str,
        code_verifier: Option<&str>,
        device_name: Option<&str>,
        allow_custom_api_url: bool,
    ) -> Result<CloudSessionInfo, CommandError> {
        let clean_code = code.trim();
        if clean_code.is_empty() {
            return Err(invalid_params("桌面一次性换取码 code 不能为空"));
        }
        let base = validate_cloud_api_url(api_base_url, allow_custom_api_url)?;
        let client = build_http_client(15)?;
        let exchange_url = format!("{base}/v1/auth/desktop-exchange");
        let mut body = serde_json::json!({ "code": clean_code });
        if let Some(verifier) = code_verifier.map(str::trim).filter(|s| !s.is_empty()) {
            body["code_verifier"] = serde_json::Value::String(verifier.to_string());
        }
        if let Some(dname) = device_name.map(str::trim).filter(|s| !s.is_empty()) {
            body["device_name"] = serde_json::Value::String(dname.to_string());
        }

        let resp = client
            .post(&exchange_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| cloud_transport_err("核销桌面一次性换取码 (/v1/auth/desktop-exchange)", &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(
                status,
                &err_body,
                "核销桌面一次性换取码失败",
            ));
        }
        let exchanged: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| internal_err(&format!("解析桌面换取码响应失败: {e}")))?;
        let access_token = exchanged["access_token"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| internal_err("云端换取响应缺少 access_token"))?
            .to_string();
        let exchange_device_id = exchanged["device_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let exchange_email = exchanged["email"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        // K30 / B5: Verify issued desktop token via `/v1/me` BEFORE persisting credentials.
        let me = self.fetch_and_verify_cloud_me(&base, &access_token).await?;
        let authoritative_email = me["email"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(exchange_email)
            .unwrap_or_default();
        let device_id = exchange_device_id.or_else(|| {
            me["device_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });

        let user_id = me["user_id"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let membership_key = user_id
            .map(ProfileConfig::membership_key_for_user_id)
            .filter(|k| k != LOCAL_MEMBERSHIP_KEY)
            .or_else(|| {
                if authoritative_email.is_empty() {
                    None
                } else {
                    Some(ProfileConfig::membership_key_for_user_id(&authoritative_email))
                }
            })
            .unwrap_or_else(|| LOCAL_MEMBERSHIP_KEY.to_string());
        self.activate_membership(&membership_key)?;

        let meta = CloudSessionMeta {
            api_base_url: base.clone(),
            email: authoritative_email.clone(),
            updated_at: Utc::now().to_rfc3339(),
            device_id: device_id.clone(),
            user_id: user_id.map(ToString::to_string),
        };
        self.set_cloud_access_token(&access_token)?;
        sandbox::atomic_write_json(&self.cloud_session_path(), &meta)
            .map_err(|e| internal_err(&format!("保存云端会话配置失败: {e}")))?;

        self.emit("cloud.logged_in", None, &meta.email);
        Ok(self.build_cloud_session_info_from_me(
            base,
            if authoritative_email.is_empty() {
                None
            } else {
                Some(authoritative_email)
            },
            device_id,
            &me,
        ))
    }

    fn handle_diagnostics_export(
        &self,
        project_dir: Option<&Path>,
        output_path: &str,
    ) -> Result<DiagnosticBundleReport, CommandError> {
        let out_trim = output_path.trim();
        if out_trim.is_empty() {
            return Err(invalid_params("诊断包输出路径不能为空"));
        }

        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let mcp_bin = self.resolve_effective_mcp_bin();
        let hw = self.get_cached_hardware_report();
        let prof = self
            .profile
            .to_runtime_info_with_membership(&self.active_membership_key());
        let runtimes_dir = self.profile.effective_runtimes_dir();
        let catalog = wpmmcc_runtime_mgr::list_runtime_catalog(
            &runtimes_dir,
            &self.profile.bin_dir,
            None,
        );
        let adapters_override = self.profile.data_dir.join("registry/agent-adapters.json");
        let resolved_proj = project_dir.and_then(sandbox::find_project_root);
        let adapters = wpmmcc_agent_adapters::scan_agents_scoped(
            &home,
            resolved_proj.as_deref().or(project_dir),
            &mcp_bin,
            Some(&adapters_override),
        );

        let mut raw_entries: Vec<(String, String)> = vec![
            (
                "hardware.json".to_string(),
                serde_json::to_string_pretty(&hw).unwrap_or_default(),
            ),
            (
                "profile.json".to_string(),
                serde_json::to_string_pretty(&prof).unwrap_or_default(),
            ),
            (
                "runtime-catalog.json".to_string(),
                serde_json::to_string_pretty(&catalog).unwrap_or_default(),
            ),
            (
                "agent-adapters.json".to_string(),
                serde_json::to_string_pretty(&adapters).unwrap_or_default(),
            ),
        ];

        let mut logs_manifest = DiagnosticsLogsManifest::default();
        let mut pre_redacted_entries = 0u32;

        let prof_logs = collect_prioritized_logs_capped(
            &self.profile.logs_dir,
            "profile",
            DIAGNOSTICS_LOG_DIR_CAP_BYTES,
            DIAGNOSTICS_LOG_FILE_CAP_BYTES,
        );
        pre_redacted_entries = pre_redacted_entries.saturating_add(prof_logs.redacted_files);
        logs_manifest.extend_from(prof_logs.manifest);
        if !prof_logs.combined_text.is_empty() {
            raw_entries.push(("profile-logs.txt".to_string(), prof_logs.combined_text));
        }

        if let Some(root) = project_dir.and_then(sandbox::find_project_root) {
            if let Ok(ws_raw) = fs::read_to_string(root.join("workspace.toml")) {
                raw_entries.push(("project/workspace.toml".to_string(), ws_raw));
            }
            let proj_logs = collect_prioritized_logs_capped(
                &root.join(".wpmmcc-dev/logs"),
                "project",
                DIAGNOSTICS_LOG_DIR_CAP_BYTES,
                DIAGNOSTICS_LOG_FILE_CAP_BYTES,
            );
            pre_redacted_entries = pre_redacted_entries.saturating_add(proj_logs.redacted_files);
            logs_manifest.extend_from(proj_logs.manifest);
            if !proj_logs.combined_text.is_empty() {
                raw_entries.push((
                    "project/project-logs.txt".to_string(),
                    proj_logs.combined_text,
                ));
            }
        }

        raw_entries.push((
            "logs-manifest.json".to_string(),
            serde_json::to_string_pretty(&logs_manifest).unwrap_or_default(),
        ));

        let mut redacted_entries = pre_redacted_entries;
        let sanitized: Vec<(String, Vec<u8>)> = raw_entries
            .into_iter()
            .map(|(name, raw)| {
                let clean = redact_secrets(&raw);
                if clean != raw {
                    redacted_entries = redacted_entries.saturating_add(1);
                }
                (name, clean.into_bytes())
            })
            .collect();

        let refs: Vec<(&str, &[u8])> = sanitized
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let archive_bytes =
            wpmmcc_runtime_mgr::create_tar_gz_from_bytes(&refs, Path::new(out_trim))
                .map_err(|e| internal_err(&format!("打包脱敏诊断包失败: {e}")))?;

        let files_included = sanitized.into_iter().map(|(n, _)| n).collect();
        Ok(DiagnosticBundleReport {
            output_path: out_trim.to_string(),
            archive_bytes,
            files_included,
            redacted_entries,
        })
    }

    async fn handle_cloud_logout(&self) -> Result<(CloudSessionInfo, Vec<AdvisoryWarning>), CommandError> {
        let mut warnings = Vec::new();
        let meta_path = self.cloud_session_path();
        let existing_meta: Option<CloudSessionMeta> = read_json_optional(&meta_path);
        let existing_token = self.get_cloud_access_token();

        // K28: Revoke ONLY the current desktop Bearer session on the server before wiping local credentials.
        if let (Some(meta), Some(tok)) = (existing_meta, existing_token)
            && !meta.api_base_url.trim().is_empty()
        {
            let logout_url = format!("{}/v1/auth/logout", meta.api_base_url.trim_end_matches('/'));
            match build_http_client(8) {
                Ok(client) => match client.post(&logout_url).bearer_auth(&tok).send().await {
                    Ok(resp) if resp.status().is_success() => {}
                    Ok(resp)
                        if resp.status() == reqwest::StatusCode::UNAUTHORIZED
                            || resp.status() == reqwest::StatusCode::FORBIDDEN => {}
                    Ok(resp) => {
                        warnings.push(AdvisoryWarning {
                            code: "CLOUD_LOGOUT_SERVER_UNREACHABLE".to_string(),
                            message: format!(
                                "服务端吊销当前会话返回异常状态 {}，已继续清除本地登录凭据。",
                                resp.status()
                            ),
                        });
                    }
                    Err(e) => {
                        warnings.push(AdvisoryWarning {
                            code: "CLOUD_LOGOUT_SERVER_UNREACHABLE".to_string(),
                            message: format!(
                                "离线或服务端不可达导致远端会话未能及时吊销 ({e})，已清除本地登录凭据。"
                            ),
                        });
                    }
                },
                Err(e) => {
                    warnings.push(AdvisoryWarning {
                        code: "CLOUD_LOGOUT_SERVER_UNREACHABLE".to_string(),
                        message: format!(
                            "构建登出 HTTP 客户端失败 ({})，已继续清除本地登录凭据。",
                            e.message
                        ),
                    });
                }
            }
        }

        // K28: Propagate local credential cleanup errors (never swallow with `let _ =`!).
        match fs::remove_file(&meta_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(internal_err(&format!(
                    "删除本地云端会话文件 `{}` 失败: {e}",
                    meta_path.display()
                )));
            }
        }
        self.delete_cloud_access_token()?;
        // Switch back to the offline/local membership home; keep other accounts intact.
        let _ = self.activate_membership(LOCAL_MEMBERSHIP_KEY);

        self.emit("cloud.logged_out", None, "logout");
        Ok((
            offline_free_session(self.identity.node_id.clone(), None, None, false),
            warnings,
        ))
    }

    fn resolve_cloud_api_base_url(&self, override_url: Option<&str>) -> String {
        if let Some(url) = override_url.map(str::trim).filter(|s| !s.is_empty()) {
            return url.trim_end_matches('/').to_string();
        }
        let meta: Option<CloudSessionMeta> = read_json_optional(&self.cloud_session_path());
        if let Some(m) = meta
            && !m.api_base_url.trim().is_empty()
        {
            return m.api_base_url.trim().trim_end_matches('/').to_string();
        }
        OFFICIAL_CLOUD_API_BASE_URL.to_string()
    }

    /// K28: Only return the stored Bearer token when `cloud-session.json` exists AND its
    /// normalized `api_base_url` matches `target_api_base` (preventing cross-host token leakage).
    fn optional_cloud_token(&self, target_api_base: &str) -> Option<String> {
        let meta: CloudSessionMeta = read_json_optional(&self.cloud_session_path())?;
        let saved_base = meta.api_base_url.trim().trim_end_matches('/');
        let target_base = target_api_base.trim().trim_end_matches('/');
        if saved_base.is_empty() || !saved_base.eq_ignore_ascii_case(target_base) {
            return None;
        }
        self.get_cloud_access_token()
    }

    fn require_cloud_session(&self) -> Result<(String, String), CommandError> {
        require_cloud_session_parts(
            &self.cloud_session_path(),
            &self.secrets,
            &self.active_membership_key(),
        )
    }

    async fn handle_cloud_templates_list(
        &self,
        api_base_url: Option<&str>,
        profile: Option<&str>,
        category: Option<&str>,
        source: Option<&str>,
    ) -> Result<serde_json::Value, CommandError> {
        let base = self.resolve_cloud_api_base_url(api_base_url);
        let url = format!("{base}/v1/templates");
        let mut query_params: Vec<(&str, &str)> = Vec::new();
        if let Some(p) = profile.map(str::trim).filter(|s| !s.is_empty()) {
            query_params.push(("profile", p));
        }
        if let Some(c) = category.map(str::trim).filter(|s| !s.is_empty()) {
            query_params.push(("category", c));
        }
        if let Some(s) = source.map(str::trim).filter(|s| !s.is_empty()) {
            query_params.push(("source", s));
        }

        let client = build_http_client(15)?;
        let mut req = client.get(&url);
        if !query_params.is_empty() {
            req = req.query(&query_params);
        }
        if let Some(tok) = self.optional_cloud_token(&base) {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| cloud_transport_err("获取云端模板列表", &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(status, &body, "获取云端模板列表失败"));
        }

        #[derive(Deserialize)]
        struct TemplatesApiResp {
            templates: Vec<CloudTemplateItem>,
        }
        let parsed: TemplatesApiResp = resp
            .json()
            .await
            .map_err(|e| internal_err(&format!("解析云端模板列表响应失败: {e}")))?;

        Ok(serde_json::json!({
            "api_base_url": base,
            "templates": parsed.templates,
        }))
    }

    async fn handle_cloud_template_install(
        &self,
        api_base_url: Option<&str>,
        template_id: &str,
        dest_dir: &str,
        project_name: &str,
        overwrite: bool,
    ) -> Result<TemplateImportReport, CommandError> {
        let clean_tpl_id = validate_safe_remote_id(template_id, "template_id")?;
        let clean_dest = dest_dir.trim();
        let clean_name = project_name.trim();
        if clean_dest.is_empty() || clean_name.is_empty() {
            return Err(invalid_params("安装目标目录与项目名称均不能为空"));
        }

        let base = self.resolve_cloud_api_base_url(api_base_url);
        let acquire_url = format!("{base}/v1/templates/{clean_tpl_id}/acquire");
        let client = build_http_client(60)?;

        let mut acquire_req = client.post(&acquire_url);
        if let Some(tok) = self.optional_cloud_token(&base) {
            acquire_req = acquire_req.bearer_auth(tok);
        }
        let acquire_resp = acquire_req
            .send()
            .await
            .map_err(|e| cloud_transport_err("获取云端模板下载授权", &e))?;
        if !acquire_resp.status().is_success() {
            let status = acquire_resp.status();
            let body = acquire_resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(
                status,
                &body,
                "获取云端模板下载授权失败",
            ));
        }

        #[derive(Deserialize)]
        struct AcquireApiResp {
            download_url: String,
            #[serde(default)]
            version: Option<String>,
            #[serde(default)]
            package_sha256: Option<String>,
            #[serde(default)]
            package_signature_b64: Option<String>,
            #[serde(default)]
            registry_public_key_b64: Option<String>,
            #[serde(default)]
            is_official: bool,
        }
        let acquired: AcquireApiResp = acquire_resp
            .json()
            .await
            .map_err(|e| internal_err(&format!("解析云端模板获取响应失败: {e}")))?;

        let dl_url = resolve_download_url(&base, &acquired.download_url)?;
        // Never attach Bearer auth to presigned S3 / CDN URLs to avoid signature rejection.
        let dl_resp = client
            .get(&dl_url)
            .send()
            .await
            .map_err(|e| cloud_transport_err("下载云端 .tplpkg 模板包", &e))?;
        if !dl_resp.status().is_success() {
            let status = dl_resp.status();
            let body = dl_resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(
                status,
                &body,
                "下载云端 .tplpkg 模板包失败",
            ));
        }

        let hdr_sha = dl_resp
            .headers()
            .get("X-Template-Sha256")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let hdr_sig = dl_resp
            .headers()
            .get("X-Template-Signature")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let hdr_pub = dl_resp
            .headers()
            .get("X-Template-Public-Key")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let hdr_ver = dl_resp
            .headers()
            .get("X-Template-Version")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let pkg_bytes = dl_resp
            .bytes()
            .await
            .map_err(|e| cloud_transport_err("读取云端 .tplpkg 响应体", &e))?;
        if pkg_bytes.is_empty() {
            return Err(internal_err("下载的云端 .tplpkg 模板包内容为空"));
        }

        let package_sha256 = acquired
            .package_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(hdr_sha)
            .ok_or_else(|| CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "云端模板缺少 package_sha256 校验摘要，出于供应链安全已拒绝安装"
                    .to_string(),
                hint: "请确认云端模板仓库已启用 SHA-256 与 Ed25519 签名校验。".to_string(),
                retryable: false,
            })?;
        let package_signature_b64 = acquired
            .package_signature_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(hdr_sig)
            .ok_or_else(|| CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "云端模板缺少 Ed25519 package_signature_b64 签名，出于供应链安全已拒绝安装"
                    .to_string(),
                hint: "仅允许安装经受信任模板注册表 Ed25519 签名的云端模板包。".to_string(),
                retryable: false,
            })?;
        let registry_public_key_b64 = acquired
            .registry_public_key_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(hdr_pub)
            .ok_or_else(|| CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "云端模板缺少 registry_public_key_b64 签名公钥，出于供应链安全已拒绝安装"
                    .to_string(),
                hint: "请检查云端模板仓库签名公钥配置或通过 WPMMCC_TEMPLATE_REGISTRY_PUBKEY 固定公钥。"
                    .to_string(),
                retryable: false,
            })?;
        let version = acquired
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or(hdr_ver)
            .unwrap_or_default();

        let (trusted_pub, should_pin_tofu) =
            self.resolve_trusted_template_registry_pubkey(&base, &registry_public_key_b64)?;

        let actual_sha256 = sha256_hex_bytes(&pkg_bytes);
        if !actual_sha256.eq_ignore_ascii_case(&package_sha256) {
            return Err(CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: format!(
                    "云端模板包 SHA-256 校验失败（疑似下载篡改）: expected {package_sha256}, got {actual_sha256}"
                ),
                hint: "下载字节与云端签名摘要不一致，已阻断导入以防供应链投毒。".to_string(),
                retryable: false,
            });
        }

        let canonical_sign_msg = format!(
            "wpmmcc-cloud-tpl-v1\n{clean_tpl_id}\n{version}\n{}",
            package_sha256.to_ascii_lowercase()
        );
        if !wpmmcc_p2p_sync::verify_ed25519(
            &trusted_pub,
            canonical_sign_msg.as_bytes(),
            &package_signature_b64,
        ) {
            return Err(CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "云端模板包 Ed25519 签名校验失败，已阻断安装".to_string(),
                hint: "模板签名与受信任注册表公钥不匹配，请核实仓库公钥与模板完整性。".to_string(),
                retryable: false,
            });
        }

        if should_pin_tofu {
            self.pin_template_registry_pubkey(&base, &trusted_pub)?;
        }

        let tmp_pkg = std::env::temp_dir().join(format!(
            "wpmmcc-cloud-tpl-{}.tplpkg",
            Uuid::new_v4().simple()
        ));
        let guard = TempFileGuard::new(tmp_pkg.clone());
        fs::write(&tmp_pkg, &pkg_bytes)
            .map_err(|e| internal_err(&format!("写入临时模板包失败: {e}")))?;

        let rep = import_template_with_options(
            &tmp_pkg,
            Path::new(clean_dest),
            clean_name,
            false,
            &[],
            overwrite,
        )
        .map_err(pm_err_to_cmd_err)?;
        drop(guard);

        let dest = PathBuf::from(&rep.project_dir);
        let _ = ensure_wpmmcc_dev_gitignore(&dest);
        self.echo_suppressor.mark_self_write(&dest);
        let _ = self.index.reindex_project_from_fs(&dest);
        let is_official_trusted = is_official_cloud_api_base(&base) && acquired.is_official;
        let _ = self.index.set_project_origin_and_trust(
            &rep.project.project_id,
            if is_official_trusted {
                "official_template"
            } else {
                "template_import"
            },
            is_official_trusted,
        );
        self.emit(
            "project.imported",
            Some(&rep.project.project_id),
            &rep.project_dir,
        );

        Ok(rep)
    }

    fn trusted_template_registries_path(&self) -> PathBuf {
        self.profile
            .data_dir
            .join("trusted-template-registries.json")
    }

    fn load_trusted_template_registries(&self) -> Result<BTreeMap<String, String>, CommandError> {
        let path = self.trusted_template_registries_path();
        let path_disp = path.display();
        let hint = format!(
            "请核验或修复 `{path_disp}`（JSON 对象 `{{\"<api_base>\": \"<pubkey_b64>\"}}`），或运行人工确认命令 `wpmmcc-dev template trust-reset` 备份并重置信任缓存，或通过环境变量 WPMMCC_TEMPLATE_REGISTRY_PUBKEY 固定公钥。"
        );

        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => {
                return Err(CommandError {
                    code: ErrorCode::CorruptTrustStore,
                    message: format!(
                        "无法读取模板注册表 TOFU 公钥缓存 `{path_disp}` ({e})，出于安全已阻断回退到自动信任"
                    ),
                    hint,
                    retryable: false,
                });
            }
        };

        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CommandError {
                code: ErrorCode::CorruptTrustStore,
                message: format!(
                    "模板注册表 TOFU 公钥缓存 `{path_disp}` 不是常规文件（检测到符号链接或目录），出于安全已阻断安装"
                ),
                hint,
                retryable: false,
            });
        }

        let raw = fs::read_to_string(&path).map_err(|e| CommandError {
            code: ErrorCode::CorruptTrustStore,
            message: format!(
                "读取模板注册表 TOFU 公钥缓存 `{path_disp}` 失败 ({e})，出于安全已阻断回退到自动信任"
            ),
            hint: hint.clone(),
            retryable: false,
        })?;

        if raw.trim().is_empty() {
            return Err(CommandError {
                code: ErrorCode::CorruptTrustStore,
                message: format!(
                    "模板注册表 TOFU 公钥缓存 `{path_disp}` 为空或已截断，出于安全已阻断回退到自动信任"
                ),
                hint,
                retryable: false,
            });
        }

        let pins: BTreeMap<String, String> = serde_json::from_str(&raw).map_err(|e| CommandError {
            code: ErrorCode::CorruptTrustStore,
            message: format!(
                "模板注册表 TOFU 公钥缓存 `{path_disp}` 格式损坏或 JSON 类型无效 ({e})，出于安全已阻断回退到自动信任"
            ),
            hint: hint.clone(),
            retryable: false,
        })?;

        if pins
            .iter()
            .any(|(k, v)| k.trim().is_empty() || v.trim().is_empty())
        {
            return Err(CommandError {
                code: ErrorCode::CorruptTrustStore,
                message: format!(
                    "模板注册表 TOFU 公钥缓存 `{path_disp}` 包含空的仓库地址或公钥条目，出于安全已阻断安装"
                ),
                hint,
                retryable: false,
            });
        }

        Ok(pins)
    }

    fn reset_trusted_template_registry_pins_with_backup(
        &self,
    ) -> Result<Option<PathBuf>, CommandError> {
        let path = self.trusted_template_registries_path();
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(internal_err(&format!(
                "检查模板注册表 TOFU 公钥缓存 `{}` 失败: {e}",
                path.display()
            ))),
            Ok(meta) => {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    return Err(invalid_params(&format!(
                        "模板注册表 TOFU 路径 `{}` 是目录，无法备份重置",
                        path.display()
                    )));
                }
                let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
                let backup = self.profile.data_dir.join(format!(
                    "trusted-template-registries.json.corrupt.{ts}.{}.bak",
                    &Uuid::new_v4().simple().to_string()[..8]
                ));
                fs::rename(&path, &backup).map_err(|e| {
                    internal_err(&format!(
                        "备份损坏的模板注册表 TOFU 公钥缓存 `{}` -> `{}` 失败: {e}",
                        path.display(),
                        backup.display()
                    ))
                })?;
                Ok(Some(backup))
            }
        }
    }

    fn handle_template_trust_reset(
        &self,
        registry_url: Option<&str>,
    ) -> Result<TemplateTrustResetReport, CommandError> {
        let normalized_url = registry_url
            .map(str::trim)
            .map(|s| s.trim_end_matches('/'))
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let path = self.trusted_template_registries_path();
        if let Some(ref target_url) = normalized_url {
            match self.load_trusted_template_registries() {
                Ok(mut pins) => {
                    if pins.remove(target_url).is_none() {
                        return Ok(TemplateTrustResetReport {
                            reset: false,
                            registry_url: Some(target_url.clone()),
                            backup_path: None,
                            cleared_entries: 0,
                        });
                    }
                    let ts = Utc::now().format("%Y%m%dT%H%M%SZ");
                    let backup = self.profile.data_dir.join(format!(
                        "trusted-template-registries.json.reset.{ts}.{}.bak",
                        &Uuid::new_v4().simple().to_string()[..8]
                    ));
                    if path.is_file() {
                        fs::copy(&path, &backup).map_err(|e| {
                            internal_err(&format!(
                                "备份模板注册表 TOFU 公钥缓存 `{}` -> `{}` 失败: {e}",
                                path.display(),
                                backup.display()
                            ))
                        })?;
                    }
                    if pins.is_empty() {
                        let _ = fs::remove_file(&path);
                    } else {
                        sandbox::atomic_write_json(&path, &pins).map_err(|e| {
                            internal_err(&format!("更新模板注册表 TOFU 公钥缓存失败: {e}"))
                        })?;
                    }
                    return Ok(TemplateTrustResetReport {
                        reset: true,
                        registry_url: Some(target_url.clone()),
                        backup_path: Some(backup.to_string_lossy().to_string()),
                        cleared_entries: 1,
                    });
                }
                Err(err) if err.code == ErrorCode::CorruptTrustStore => {
                    let backup = self.reset_trusted_template_registry_pins_with_backup()?;
                    let did_reset = backup.is_some();
                    return Ok(TemplateTrustResetReport {
                        reset: did_reset,
                        registry_url: Some(target_url.clone()),
                        backup_path: backup.map(|p| p.to_string_lossy().to_string()),
                        cleared_entries: u32::from(did_reset),
                    });
                }
                Err(err) => return Err(err),
            }
        }

        let prev_count = self
            .load_trusted_template_registries()
            .map(|pins| pins.len().min(u32::MAX as usize) as u32)
            .unwrap_or(0);
        let backup = self.reset_trusted_template_registry_pins_with_backup()?;
        let cleared_entries = if backup.is_some() {
            prev_count.max(1)
        } else {
            0
        };
        Ok(TemplateTrustResetReport {
            reset: backup.is_some(),
            registry_url: None,
            backup_path: backup.map(|p| p.to_string_lossy().to_string()),
            cleared_entries,
        })
    }

    fn resolve_trusted_template_registry_pubkey(
        &self,
        api_base: &str,
        advertised_pubkey_b64: &str,
    ) -> Result<(String, bool), CommandError> {
        let env_override = std::env::var("WPMMCC_TEMPLATE_REGISTRY_PUBKEY").ok();
        self.resolve_trusted_template_registry_pubkey_with_env(
            api_base,
            advertised_pubkey_b64,
            env_override.as_deref(),
        )
    }

    fn resolve_trusted_template_registry_pubkey_with_env(
        &self,
        api_base: &str,
        advertised_pubkey_b64: &str,
        env_override: Option<&str>,
    ) -> Result<(String, bool), CommandError> {
        if let Some(trimmed) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
            if trimmed != advertised_pubkey_b64 {
                return Err(CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: "云端模板注册表公钥与 WPMMCC_TEMPLATE_REGISTRY_PUBKEY 固定公钥不一致，已阻断安装"
                        .to_string(),
                    hint: "检测到注册表公钥不匹配（疑似中间人或仓库被劫持），请核对官方公钥。".to_string(),
                    retryable: false,
                });
            }
            return Ok((trimmed.to_string(), false));
        }

        let norm_base = api_base.trim().trim_end_matches('/');

        // A8 / K30: Official template registry MUST match the compiled-in Ed25519 root public key
        // (never silent TOFU).
        if is_official_cloud_api_base(norm_base) {
            let official_root = std::env::var("WPMMCC_OFFICIAL_TEMPLATE_PUBKEY_B64")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| OFFICIAL_TEMPLATE_REGISTRY_ROOT_PUBKEY_B64.to_string());
            if advertised_pubkey_b64 != official_root {
                return Err(CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: format!(
                        "官方模板注册表 `{norm_base}` 返回的 Ed25519 公钥与客户端内置根公钥不一致，已阻断安装"
                    ),
                    hint: "检测到官方模板注册表公钥异常，请升级客户端或核对 WPMMCC_OFFICIAL_TEMPLATE_PUBKEY_B64 / WPMMCC_TEMPLATE_REGISTRY_PUBKEY。".to_string(),
                    retryable: false,
                });
            }
            return Ok((official_root, false));
        }

        // Non-official registries: still validate local pin store fail-closed (M-04) and DISABLE silent TOFU (A8 / K30).
        let pins = self.load_trusted_template_registries()?;
        if let Some(existing) = pins.get(norm_base) {
            if existing != advertised_pubkey_b64 {
                return Err(CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: format!(
                        "模板注册表 `{norm_base}` 的 Ed25519 公钥发生未授权变更，已阻断安装"
                    ),
                    hint: "如确认该仓库轮换了签名公钥，请人工核验后执行 `wpmmcc-dev template trust-reset`（或在桌面端重置信任钉扎）或设置 WPMMCC_TEMPLATE_REGISTRY_PUBKEY。"
                        .to_string(),
                    retryable: false,
                });
            }
            return Ok((existing.clone(), false));
        }

        Err(CommandError {
            code: ErrorCode::AuthScopeViolation,
            message: format!(
                "非官方模板注册表 `{norm_base}` 尚未显式信任（已禁用静默 TOFU），已阻断安装；对端声明公钥: {advertised_pubkey_b64}"
            ),
            hint: "请人工核验该非官方仓库的 Ed25519 公钥后，通过环境变量 WPMMCC_TEMPLATE_REGISTRY_PUBKEY 显式固定公钥或先完成人工信任钉扎后再安装。"
                .to_string(),
            retryable: false,
        })
    }

    fn pin_template_registry_pubkey(
        &self,
        api_base: &str,
        pubkey_b64: &str,
    ) -> Result<(), CommandError> {
        let path = self.trusted_template_registries_path();
        let mut pins = self.load_trusted_template_registries()?;
        pins.insert(
            api_base.trim().trim_end_matches('/').to_string(),
            pubkey_b64.to_string(),
        );
        sandbox::atomic_write_json(&path, &pins)
            .map_err(|e| internal_err(&format!("保存模板注册表公钥缓存失败: {e}")))?;
        Ok(())
    }

    async fn handle_cloud_shared_projects_list(&self) -> Result<serde_json::Value, CommandError> {
        let (base, token) = self.require_cloud_session()?;
        let url = format!("{base}/v1/shared-projects");
        let client = build_http_client(15)?;
        let resp = client
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| cloud_transport_err("获取共享项目列表", &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(status, &body, "获取共享项目列表失败"));
        }

        #[derive(Deserialize)]
        struct SharedProjectsApiResp {
            shared_projects: Vec<CloudSharedProjectItem>,
        }
        let parsed: SharedProjectsApiResp = resp
            .json()
            .await
            .map_err(|e| internal_err(&format!("解析共享项目列表响应失败: {e}")))?;

        Ok(serde_json::json!({
            "shared_projects": parsed.shared_projects,
        }))
    }

    async fn handle_cloud_invitation_list(&self) -> Result<serde_json::Value, CommandError> {
        let (base, token) = self.require_cloud_session()?;
        let url = format!("{base}/v1/shared-projects/invitations");
        let client = build_http_client(15)?;
        let resp = client
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| cloud_transport_err("获取协作邀请列表", &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(status, &body, "获取协作邀请列表失败"));
        }

        #[derive(Deserialize)]
        struct RawInvitationItem {
            invitation_id: String,
            shared_project_id: String,
            #[serde(default)]
            project_name: String,
            #[serde(default)]
            inviter_user_id: String,
            #[serde(default)]
            inviter_email: String,
            #[serde(default)]
            role: Option<String>,
            status: String,
            created_at: String,
            #[serde(default)]
            expires_at: Option<String>,
        }
        #[derive(Deserialize)]
        struct InvitationsApiResp {
            #[serde(default)]
            invitations: Vec<RawInvitationItem>,
        }
        let parsed: InvitationsApiResp = resp
            .json()
            .await
            .map_err(|e| internal_err(&format!("解析协作邀请列表响应失败: {e}")))?;
        let items: Vec<CloudInvitationItem> = parsed
            .invitations
            .into_iter()
            .map(|r| CloudInvitationItem {
                invitation_id: r.invitation_id,
                shared_project_id: r.shared_project_id,
                project_name: r.project_name,
                inviter_user_id: r.inviter_user_id,
                inviter_email: r.inviter_email,
                role: r
                    .role
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "collaborator".to_string()),
                status: r.status,
                created_at: r.created_at,
                expires_at: r.expires_at,
            })
            .collect();

        Ok(serde_json::json!({ "invitations": items }))
    }

    async fn handle_cloud_invitation_respond(
        &self,
        invitation_id: &str,
        accept: bool,
    ) -> Result<serde_json::Value, CommandError> {
        let clean_id = validate_safe_remote_id(invitation_id, "invitation_id")?;
        let (base, token) = self.require_cloud_session()?;
        let action = if accept { "accept" } else { "decline" };
        let url = format!("{base}/v1/shared-projects/invitations/{clean_id}/{action}");
        let client = build_http_client(15)?;
        let resp = client
            .post(&url)
            .bearer_auth(&token)
            .send()
            .await
            .map_err(|e| cloud_transport_err("响应协作邀请", &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(status, &body, "响应协作邀请失败"));
        }
        let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| {
            serde_json::json!({
                "ok": true,
                "invitation_id": clean_id,
                "accepted": accept,
            })
        });
        self.emit(
            "cloud.invitation.responded",
            None,
            format!("{clean_id}:{action}"),
        );
        Ok(body)
    }

    async fn handle_cloud_shared_project_invite(
        &self,
        shared_project_id: &str,
        email: &str,
        role: Option<&str>,
    ) -> Result<serde_json::Value, CommandError> {
        let clean_proj_id = validate_safe_remote_id(shared_project_id, "shared_project_id")?;
        let clean_email = email.trim();
        if clean_email.is_empty() {
            return Err(invalid_params("受邀协作者邮箱或用户 ID 不能为空"));
        }
        let (base, token) = self.require_cloud_session()?;
        let url = format!("{base}/v1/shared-projects/{clean_proj_id}/invitations");
        let client = build_http_client(15)?;
        let mut req_body = serde_json::json!({ "email_or_id": clean_email });
        if let Some(r) = role.map(str::trim).filter(|s| !s.is_empty()) {
            req_body["role"] = serde_json::Value::String(r.to_string());
        }
        let resp = client
            .post(&url)
            .bearer_auth(&token)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| cloud_transport_err("发送共享项目协作邀请", &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(
                status,
                &body,
                "发送共享项目协作邀请失败",
            ));
        }
        let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| {
            serde_json::json!({
                "ok": true,
                "shared_project_id": clean_proj_id,
                "email_or_id": clean_email,
            })
        });
        self.emit("cloud.invitation.created", None, &clean_proj_id);
        Ok(body)
    }

    async fn request_cloud_relay_ticket(
        &self,
        client: &reqwest::Client,
        api_base: &str,
        token: &str,
        shared_project_id: &str,
        relay_url: Option<&str>,
        requested_bytes: Option<u64>,
    ) -> Result<RelayTicket, CommandError> {
        let mut req_body = serde_json::json!({ "node_id": self.identity.node_id });
        if let Some(bytes) = requested_bytes.filter(|&b| b > 0) {
            req_body["requested_bytes"] = serde_json::json!(bytes);
        }
        if let Some(r_url) = relay_url.map(str::trim).filter(|s| !s.is_empty()) {
            let health_url = format!("{}/health", r_url.trim_end_matches('/'));
            if let Ok(resp) = tokio::time::timeout(
                Duration::from_secs(2),
                client.get(&health_url).send(),
            )
            .await
                && let Ok(resp) = resp
                && resp.status().is_success()
                && let Ok(val) = resp.json::<serde_json::Value>().await
                && let Some(rid) = val["relay_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                req_body["relay_id"] = serde_json::Value::String(rid.to_string());
            }
        }
        let url = format!("{api_base}/v1/shared-projects/{shared_project_id}/relay-ticket");
        let resp = client
            .post(&url)
            .bearer_auth(token)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| cloud_transport_err("申请官方中转 RelayTicket", &e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(
                status,
                &body,
                "申请官方中转 RelayTicket 失败",
            ));
        }

        #[derive(Deserialize)]
        struct RelayTicketApiResp {
            ticket: RelayTicket,
        }
        let parsed: RelayTicketApiResp = resp
            .json()
            .await
            .map_err(|e| internal_err(&format!("解析 RelayTicket 响应失败: {e}")))?;
        Ok(parsed.ticket)
    }

    /// F-05: Best-effort release of an exhausted relay reservation so unused bytes return to quota
    /// before requesting a rollover ticket.
    async fn release_cloud_relay_reservation(
        &self,
        client: &reqwest::Client,
        relay_url: &str,
        ticket: &RelayTicket,
    ) {
        let Ok(hdr) = ticket.to_header_b64() else {
            return;
        };
        let url = format!(
            "{}/v1/relay/reservations/release",
            relay_url.trim_end_matches('/')
        );
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            client.post(&url).header("X-Relay-Ticket", hdr).send(),
        )
        .await;
    }

    fn project_e2ee_key_path(&self, shared_project_id: &str) -> PathBuf {
        self.profile
            .data_dir
            .join("p2p-keys")
            .join(format!("{shared_project_id}.key"))
    }

    fn read_saved_project_e2ee_key(&self, shared_project_id: &str) -> Option<[u8; 32]> {
        let path = self.project_e2ee_key_path(shared_project_id);
        let raw = fs::read_to_string(path).ok()?;
        parse_e2ee_key_str(&raw).ok()
    }

    fn persist_project_e2ee_key(
        &self,
        shared_project_id: &str,
        key: &[u8; 32],
    ) -> Result<(), CommandError> {
        let path = self.project_e2ee_key_path(shared_project_id);
        let encoded = encode_e2ee_key_b64(key);
        write_secret_file_0600(&path, encoded.as_bytes())
            .map_err(|e| internal_err(&format!("保存项目 E2EE 密钥失败: {e}")))
    }

    fn resolve_or_create_project_e2ee_key(
        &self,
        shared_project_id: &str,
        explicit_key: Option<&str>,
    ) -> Result<[u8; 32], CommandError> {
        if let Some(raw) = explicit_key.map(str::trim).filter(|s| !s.is_empty()) {
            let key = parse_e2ee_key_str(raw).map_err(p2p_err_to_cmd_err)?;
            self.persist_project_e2ee_key(shared_project_id, &key)?;
            return Ok(key);
        }
        if let Some(saved) = self.read_saved_project_e2ee_key(shared_project_id) {
            return Ok(saved);
        }
        let generated = generate_project_e2ee_key().map_err(p2p_err_to_cmd_err)?;
        self.persist_project_e2ee_key(shared_project_id, &generated)?;
        Ok(generated)
    }

    fn resolve_project_e2ee_key_for_pull(
        &self,
        shared_project_id: &str,
        explicit_key: Option<&str>,
    ) -> Result<[u8; 32], CommandError> {
        if let Some(raw) = explicit_key.map(str::trim).filter(|s| !s.is_empty()) {
            let key = parse_e2ee_key_str(raw).map_err(p2p_err_to_cmd_err)?;
            self.persist_project_e2ee_key(shared_project_id, &key)?;
            return Ok(key);
        }
        self.read_saved_project_e2ee_key(shared_project_id)
            .ok_or_else(|| {
                invalid_params(
                    "本地未找到该共享项目的 E2EE 密钥，请通过 --e2ee-key 传入项目共享密钥",
                )
            })
    }

    fn persisted_inbox_path(&self, shared_project_id: &str) -> PathBuf {
        self.profile
            .data_dir
            .join("p2p-inbox")
            .join(format!("{shared_project_id}.json"))
    }

    fn load_persisted_inbox(&self, shared_project_id: &str) -> Vec<P2pInboxItem> {
        read_json_optional::<Vec<P2pInboxItem>>(&self.persisted_inbox_path(shared_project_id))
            .unwrap_or_default()
    }

    fn save_persisted_inbox(
        &self,
        shared_project_id: &str,
        items: &[P2pInboxItem],
    ) -> Result<(), CommandError> {
        let path = self.persisted_inbox_path(shared_project_id);
        sandbox::atomic_write_json(&path, &items)
            .map_err(|e| internal_err(&format!("保存 P2P 收件箱缓存失败: {e}")))
    }

    async fn handle_p2p_sync_inbox(
        &self,
        shared_project_id: &str,
        relay_url: &str,
    ) -> Result<serde_json::Value, CommandError> {
        let clean_proj_id = validate_safe_remote_id(shared_project_id, "shared_project_id")?;
        let listener = self.ensure_direct_sync_listener().await?;
        let my_direct_addrs = discover_candidate_direct_addrs(listener.port());

        // Best-effort rendezvous registration so peers discover our live direct TCP address & Ed25519 pubkey.
        let cloud_session = self.require_cloud_session().ok();
        if let Some((ref api_base, ref token)) = cloud_session
            && let Ok(client) = build_http_client(10)
        {
            let rdv_url = format!("{api_base}/v1/shared-projects/{clean_proj_id}/rendezvous");
            let _ = client
                .post(&rdv_url)
                .bearer_auth(token)
                .json(&serde_json::json!({
                    "node_id": self.identity.node_id,
                    "direct_addrs": my_direct_addrs,
                    "public_key_b64": self.identity.public_key_b64,
                }))
                .send()
                .await;
        }

        let mut persisted = self.load_persisted_inbox(&clean_proj_id);
        let mut relay_warning: Option<String> = None;

        // Poll Relay mailbox if a valid HTTP(S) relay_url is supplied and we have a cloud session.
        let relay_trimmed = relay_url.trim().trim_end_matches('/');
        if (relay_trimmed.starts_with("http://") || relay_trimmed.starts_with("https://"))
            && let Some((ref api_base, ref token)) = cloud_session
        {
            match build_http_client(15) {
                Ok(client) => {
                    match self
                        .request_cloud_relay_ticket(
                            &client,
                            api_base,
                            token,
                            &clean_proj_id,
                            Some(relay_trimmed),
                            None,
                        )
                        .await
                    {
                        Ok(ticket) => match poll_relay_inbox_leased(relay_trimmed, &ticket).await {
                            Ok(polled) if !polled.is_empty() => {
                                if let Some(key) = self.read_saved_project_e2ee_key(&clean_proj_id)
                                {
                                    let mut ack_ids = Vec::new();
                                    let mut added_any = false;
                                    for entry in polled {
                                        if let Ok(plain) = open_e2ee_payload(&key, &entry.envelope)
                                            && let Ok(notif) =
                                                serde_json::from_slice::<RelaySyncNotification>(
                                                    &plain,
                                                )
                                            && notif.shared_project_id == clean_proj_id
                                        {
                                            if !persisted
                                                .iter()
                                                .any(|i| i.transfer_id == notif.transfer_id)
                                            {
                                                persisted.push(P2pInboxItem {
                                                    source: "relay".to_string(),
                                                    shared_project_id: notif.shared_project_id,
                                                    transfer_id: notif.transfer_id,
                                                    chunk_count: notif.chunk_count,
                                                    bundle_blake3: notif.bundle_blake3,
                                                    sender_node_id: notif.sender_node_id,
                                                    relay_url: Some(notif.relay_url),
                                                    direct_addr: None,
                                                    e2ee_key_fingerprint: Some(
                                                        notif.e2ee_key_fingerprint,
                                                    ),
                                                    files_packed: notif.files_packed,
                                                    created_at: notif.created_at,
                                                });
                                                added_any = true;
                                            }
                                            if !entry.envelope_id.is_empty() {
                                                ack_ids.push(entry.envelope_id);
                                            }
                                        }
                                    }
                                    if added_any {
                                        self.save_persisted_inbox(&clean_proj_id, &persisted)?;
                                    }
                                    if !ack_ids.is_empty() {
                                        let _ = ack_relay_envelopes(
                                            relay_trimmed,
                                            &ticket,
                                            &ack_ids,
                                        )
                                        .await;
                                    }
                                } else {
                                    relay_warning = Some(
                                        "收到中转加密通知但本地尚未配置项目 E2EE 密钥，暂未确认删除"
                                            .to_string(),
                                    );
                                }
                            }
                            Ok(_) => {}
                            Err(e) => {
                                relay_warning = Some(e.to_string());
                            }
                        },
                        Err(e) => {
                            relay_warning = Some(e.message);
                        }
                    }
                }
                Err(e) => {
                    relay_warning = Some(e.message);
                }
            }
        }

        let mut merged: BTreeMap<String, P2pInboxItem> = BTreeMap::new();
        for item in persisted {
            merged.insert(item.transfer_id.clone(), item);
        }
        let primary_direct_addr = my_direct_addrs
            .first()
            .cloned()
            .or_else(|| Some(format!("127.0.0.1:{}", listener.port())));
        for direct in listener.list_inbox(&clean_proj_id).await {
            merged.insert(
                direct.transfer_id.clone(),
                P2pInboxItem {
                    source: "direct_p2p".to_string(),
                    shared_project_id: direct.shared_project_id,
                    transfer_id: direct.transfer_id,
                    chunk_count: 1,
                    bundle_blake3: direct.bundle_blake3,
                    sender_node_id: direct.sender_node_id,
                    relay_url: None,
                    direct_addr: primary_direct_addr.clone(),
                    e2ee_key_fingerprint: direct.e2ee_key_fingerprint,
                    files_packed: direct.files_packed,
                    created_at: direct.received_at,
                },
            );
        }

        let mut items: Vec<P2pInboxItem> = merged.into_values().collect();
        items.sort_by(|a, b| b.created_at.cmp(&a.created_at));

        Ok(serde_json::json!({
            "shared_project_id": clean_proj_id,
            "node_id": self.identity.node_id,
            "direct_addrs": my_direct_addrs,
            "relay_warning": relay_warning,
            "items": items
        }))
    }

    fn p2p_staging_paths(&self, clean_proj_id: &str, tid: &str) -> (PathBuf, PathBuf) {
        let dir = self.profile.data_dir.join("p2p-staging");
        let base = format!("{clean_proj_id}_{tid}");
        (dir.join(format!("{base}.wire")), dir.join(format!("{base}.json")))
    }

    async fn active_direct_addrs_if_bound(&self) -> Vec<String> {
        let guard = self.direct_listener.lock().await;
        match guard.as_ref() {
            Some(listener) => discover_candidate_direct_addrs(listener.port()),
            None => Vec::new(),
        }
    }

    async fn best_effort_report_rendezvous(
        &self,
        api_base: &str,
        token: &str,
        clean_proj_id: &str,
        direct_addrs: &[String],
        workspace_manifest_blake3: Option<&str>,
    ) {
        if let Ok(client) = build_http_client(10) {
            let rdv_url = format!("{api_base}/v1/shared-projects/{clean_proj_id}/rendezvous");
            let mut body = serde_json::json!({
                "node_id": self.identity.node_id,
                "direct_addrs": direct_addrs,
                "public_key_b64": self.identity.public_key_b64,
            });
            if let Some(hash) = workspace_manifest_blake3 {
                body["workspace_manifest_blake3"] = serde_json::Value::String(hash.to_string());
            }
            let _ = client.post(&rdv_url).bearer_auth(token).json(&body).send().await;
        }
    }

    #[cfg(test)]
    fn p2p_member_cache_path(&self, clean_proj_id: &str) -> PathBuf {
        p2p_member_cache_path_for(&self.profile, clean_proj_id)
    }

    async fn verify_sender_in_cloud_members(
        &self,
        clean_proj_id: &str,
        sender_public_key_b64: &str,
        local_baseline_blake3: Option<&str>,
    ) -> Result<Vec<AdvisoryWarning>, CommandError> {
        let my_addrs = self.active_direct_addrs_if_bound().await;
        let resolved = resolve_project_member_directory(
            &self.profile,
            &self.secrets,
            &self.identity,
            clean_proj_id,
            &my_addrs,
            local_baseline_blake3,
        )
        .await?;

        let mut warnings = Vec::new();
        if !resolved
            .public_keys_b64
            .iter()
            .any(|pk| pk == sender_public_key_b64)
        {
            if resolved.used_cache.is_some() {
                return Err(CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: "发送方 Ed25519 公钥不在本地缓存的共享项目有效成员白名单中，拒绝应用"
                        .to_string(),
                    hint: "该同步包可能来自未授权设备或已被移除的旧成员，请联网刷新成员列表并核实发送方身份。"
                        .to_string(),
                    retryable: false,
                });
            }
            return Err(CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "发送方 Ed25519 公钥不在该共享项目当前有效成员白名单中，拒绝应用"
                    .to_string(),
                hint: "该同步包可能来自已被移除的旧成员或伪造身份；请立即轮换共享项目 E2EE 密钥并仅接收有效成员同步包。"
                    .to_string(),
                retryable: false,
            });
        }

        if let Some(cached_at) = resolved.used_cache {
            warnings.push(AdvisoryWarning {
                code: "P2P_MEMBER_CHECK_CACHED".to_string(),
                message: format!(
                    "云端成员接口暂时不可达，已使用本地缓存的成员公钥白名单校验共享项目 `{clean_proj_id}` 同步包（缓存时间：{cached_at}）。"
                ),
            });
        }

        if resolved.key_rotation_required {
            warnings.push(AdvisoryWarning {
                code: "P2P_E2EE_KEY_ROTATION_REQUIRED".to_string(),
                message: format!(
                    "共享项目 `{clean_proj_id}` 发生过成员移除或密钥纪元变更 (key_epoch={}), 建议尽快通过 --e2ee-key 轮换共享项目 E2EE 密钥。",
                    resolved.key_epoch.max(1)
                ),
            });
        }
        Ok(warnings)
    }

    fn p2p_pull_cache_dir(&self) -> PathBuf {
        self.profile.data_dir.join("p2p-pull-cache")
    }

    fn p2p_pull_cache_path(
        &self,
        clean_proj_id: &str,
        clean_tid: &str,
        blake3_hex: &str,
    ) -> Option<PathBuf> {
        let hex = blake3_hex.trim().to_ascii_lowercase();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(
            self.p2p_pull_cache_dir()
                .join(format!("{clean_proj_id}_{clean_tid}_{hex}.bin")),
        )
    }

    /// F03 扩展 + F-03: Local P2P sync bundle packing with optional automatic `.wpmmcc-dev/sync-baseline.json`
    /// & tombstone log management.
    fn handle_p2p_sync_pack(
        &self,
        project_root: &Path,
        output_path: &str,
        base_manifest_path: Option<&str>,
        use_baseline: Option<bool>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let out_trim = output_path.trim();
        if out_trim.is_empty() {
            return Err(invalid_params("同步包输出路径 output_path 不能为空"));
        }
        let mut warnings = Vec::new();
        let local_base_path = local_sync_baseline_path(project_root);
        let local_tomb_path = local_sync_tombstones_path(project_root);

        match use_baseline {
            Some(incremental_mode) => {
                let prev_base = read_json_optional::<SyncManifest>(&local_base_path);
                let existing_tombstones = load_tombstone_log(&local_tomb_path);
                let pack_opts = SyncPackOptions {
                    include_all_files: !incremental_mode,
                    tombstone_base: prev_base.as_ref(),
                    tombstones: &existing_tombstones,
                    bounds: SyncBoundsConfig::from_env(),
                };
                let (rep, new_manifest) =
                    pack_sync_bundle_with_options(project_root, Path::new(out_trim), &pack_opts)
                        .map_err(p2p_err_to_cmd_err)?;

                let present: BTreeSet<String> = new_manifest.files.keys().cloned().collect();
                let next_tombstones = if let Some(ref base) = prev_base {
                    let newly_deleted: Vec<String> = base
                        .files
                        .keys()
                        .filter(|k| !present.contains(*k))
                        .cloned()
                        .collect();
                    update_tombstone_log(&existing_tombstones, base, &newly_deleted, &present)
                } else {
                    existing_tombstones
                        .into_iter()
                        .filter(|t| !present.contains(&t.path))
                        .collect()
                };
                if let Err(e) = save_tombstone_log(&local_tomb_path, &next_tombstones) {
                    warnings.push(AdvisoryWarning {
                        code: "P2P_TOMBSTONE_PERSIST_FAILED".to_string(),
                        message: format!(
                            "同步包已打包但写入本地删除墓碑日志 `{}` 失败: {e}",
                            local_tomb_path.display()
                        ),
                    });
                }
                if let Err(e) = sandbox::atomic_write_json(&local_base_path, &new_manifest) {
                    warnings.push(AdvisoryWarning {
                        code: "P2P_BASELINE_PERSIST_FAILED".to_string(),
                        message: format!(
                            "同步包已打包但更新本地同步基线 `{}` 失败: {e}",
                            local_base_path.display()
                        ),
                    });
                }
                Ok((serde_json::to_value(rep).unwrap(), warnings))
            }
            None => {
                let base_manifest = match base_manifest_path
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(p) => {
                        let raw = fs::read_to_string(p).map_err(|e| {
                            invalid_params(&format!("读取 base_manifest_path `{p}` 失败: {e}"))
                        })?;
                        let parsed: SyncManifest = serde_json::from_str(&raw).map_err(|e| {
                            invalid_params(&format!("解析 base_manifest_path `{p}` 失败: {e}"))
                        })?;
                        Some(parsed)
                    }
                    None => None,
                };
                let pack_opts = SyncPackOptions {
                    include_all_files: base_manifest.is_none(),
                    tombstone_base: base_manifest.as_ref(),
                    tombstones: &[],
                    bounds: SyncBoundsConfig::from_env(),
                };
                let (rep, _manifest) =
                    pack_sync_bundle_with_options(project_root, Path::new(out_trim), &pack_opts)
                        .map_err(p2p_err_to_cmd_err)?;
                Ok((serde_json::to_value(rep).unwrap(), warnings))
            }
        }
    }

    /// I01 + F-04 + K21 + B3: Local P2P sync bundle application with strict baseline persistence warnings.
    fn handle_p2p_sync_apply(
        &self,
        project_root: &Path,
        project: &WpmmccProject,
        bundle_path: &str,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(project_root).map_err(pm_err_to_cmd_err)?;
        let baseline_path = local_sync_baseline_path(project_root);
        let local_base_manifest = read_json_optional::<SyncManifest>(&baseline_path);
        let had_baseline = local_base_manifest.is_some();
        let sync_opts = SyncApplyOptions {
            local_base_manifest,
            conflict_node_id: Some("peer".to_string()),
            preserve_unbased_conflicts: true,
            bounds: SyncBoundsConfig::from_env(),
        };
        let rep = apply_sync_bundle_with_options(project_root, Path::new(bundle_path), &sync_opts)
            .map_err(p2p_err_to_cmd_err)?;

        let mut warnings = Vec::new();
        if !rep.conflict_copies.is_empty() {
            warnings.push(AdvisoryWarning {
                code: "P2P_SYNC_CONFLICTS_PRESERVED".to_string(),
                message: format!(
                    "检测到 {} 个同步分歧文件，已保留本地版本并生成冲突副本：{}",
                    rep.conflict_copies.len(),
                    rep.conflict_files.join(", ")
                ),
            });
        }

        // F-04 / K21: Never swallow baseline write errors after applying bundle!
        match fs::read(bundle_path)
            .map_err(|e| format!("读取同步包失败: {e}"))
            .and_then(|bytes| {
                extract_sync_manifest_from_bytes(&bytes).map_err(|e| e.to_string())
            }) {
            Ok(incoming_manifest) => {
                let next_baseline = advance_sync_baseline_selective(
                    sync_opts.local_base_manifest.as_ref(),
                    &incoming_manifest,
                    &rep,
                );
                if let Err(e) = sandbox::atomic_write_json(&baseline_path, &next_baseline) {
                    warnings.push(AdvisoryWarning {
                        code: "P2P_BASELINE_PERSIST_FAILED".to_string(),
                        message: format!(
                            "同步包已应用但写入本地同步基线 `{}` 失败 ({e})；安全检查点 ID: {}",
                            baseline_path.display(),
                            rep.safety_checkpoint_id
                        ),
                    });
                }
            }
            Err(e) => {
                warnings.push(AdvisoryWarning {
                    code: "P2P_BASELINE_PERSIST_FAILED".to_string(),
                    message: format!(
                        "同步包已应用但提取同步清单更新基线失败 ({e})；安全检查点 ID: {}",
                        rep.safety_checkpoint_id
                    ),
                });
            }
        }

        // B3: Initial P2P apply into an opened/unindexed external project marks it untrusted until human approves.
        if !had_baseline {
            let existing_origin = self
                .index
                .get_project(&project.project_id)
                .ok()
                .flatten()
                .map(|r| r.origin);
            if matches!(
                existing_origin.as_deref(),
                None | Some("opened_existing") | Some("p2p_sync")
            ) {
                let _ = self.index.set_project_origin_and_trust(
                    &project.project_id,
                    "p2p_sync",
                    false,
                );
            }
        }

        self.record_project_write(
            project_root,
            &project.project_id,
            "p2p.synced",
            &rep.safety_checkpoint_id,
        );
        Ok((serde_json::to_value(rep).unwrap(), warnings))
    }

    async fn handle_p2p_net_push(
        &self,
        project_root: &Path,
        shared_project_id: &str,
        relay_url: &str,
        transfer_id: Option<&str>,
        e2ee_key: Option<&str>,
        force_full: bool,
    ) -> Result<(CloudP2pSyncReport, Vec<AdvisoryWarning>), CommandError> {
        let clean_proj_id = validate_safe_remote_id(shared_project_id, "shared_project_id")?;
        let raw_trimmed = relay_url.trim();
        let is_direct_only_url = raw_trimmed.eq_ignore_ascii_case("direct")
            || raw_trimmed.eq_ignore_ascii_case("direct:")
            || raw_trimmed.to_ascii_lowercase().starts_with("direct://");
        let relay_trimmed = raw_trimmed.trim_end_matches('/');
        let clean_relay = if is_direct_only_url {
            if relay_trimmed.eq_ignore_ascii_case("direct:") {
                "direct".to_string()
            } else {
                relay_trimmed.to_string()
            }
        } else {
            validate_http_url(relay_url, "relay_url")?
        };
        let explicit_tid = transfer_id.map(str::trim).filter(|s| !s.is_empty());
        let tid = match explicit_tid {
            Some(raw) => validate_safe_remote_id(raw, "transfer_id")?,
            None => format!("xfer_{}", Uuid::new_v4().simple()),
        };

        let (api_base, token) = self.require_cloud_session()?;
        let project_key = self.resolve_or_create_project_e2ee_key(&clean_proj_id, e2ee_key)?;
        let key_fp = e2ee_key_fingerprint(&project_key);

        // R-05: Check staging cache when caller supplies an explicit transfer_id.
        let (staging_wire_path, staging_meta_path) = self.p2p_staging_paths(&clean_proj_id, &tid);
        let mut resumed_staging: Option<(Vec<u8>, P2pStagingMeta)> = None;
        if explicit_tid.is_some()
            && let Some(meta) = read_json_optional::<P2pStagingMeta>(&staging_meta_path)
        {
            if meta.completed {
                return Err(invalid_params(
                    "该 transfer_id 已完成上传，推送新变更请留空 transfer_id 以生成全新传输 ID",
                ));
            }
            if staging_wire_path.is_file()
                && let Ok(cached_wire) = fs::read(&staging_wire_path)
            {
                let cached_hash = blake3::hash(&cached_wire).to_hex().to_string();
                if cached_hash.eq_ignore_ascii_case(&meta.wire_blake3) {
                    if meta.key_fp != key_fp {
                        return Err(invalid_params(
                            "续传该 transfer_id 时提供的 E2EE 密钥与原始未完成批次不一致",
                        ));
                    }
                    resumed_staging = Some((cached_wire, meta));
                }
            }
        }

        // Load local incremental sync baseline & tombstone log BEFORE rendezvous (F-03).
        let baseline_path = sync_baseline_path(project_root, &clean_proj_id);
        let tombstones_path = sync_tombstones_path(project_root, &clean_proj_id);
        let prev_baseline: Option<SyncManifest> = read_json_optional(&baseline_path);
        let prev_baseline_blake3 = prev_baseline.as_ref().map(compute_manifest_blake3);
        let existing_tombstones = load_tombstone_log(&tombstones_path);

        // R-02 + R-03: Bind DirectSyncListener & call cloud rendezvous FIRST (before packing!)
        // so we can inspect ALL remote peers' workspace_manifest_blake3 before deciding full vs incremental.
        let listener = self.ensure_direct_sync_listener().await?;
        let my_direct_addrs = discover_candidate_direct_addrs(listener.port());

        let client = build_http_client(30)?;
        let rdv_url = format!("{api_base}/v1/shared-projects/{clean_proj_id}/rendezvous");
        let rdv_resp = client
            .post(&rdv_url)
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "node_id": self.identity.node_id,
                "direct_addrs": my_direct_addrs,
                "public_key_b64": self.identity.public_key_b64,
                "workspace_manifest_blake3": prev_baseline_blake3,
            }))
            .send()
            .await
            .map_err(|e| cloud_transport_err("注册共享项目 P2P 节点", &e))?;
        if !rdv_resp.status().is_success() {
            let status = rdv_resp.status();
            let body = rdv_resp.text().await.unwrap_or_default();
            return Err(map_cloud_http_error(status, &body, "P2P 节点协调失败"));
        }

        #[derive(Deserialize)]
        struct RendezvousPeerInfo {
            #[serde(default)]
            node_id: String,
            #[serde(default)]
            direct_addrs: Vec<String>,
            #[serde(default)]
            workspace_manifest_blake3: Option<String>,
        }
        #[derive(Deserialize)]
        struct RendezvousApiResp {
            #[serde(default)]
            peers: Vec<RendezvousPeerInfo>,
        }
        let rdv: RendezvousApiResp = rdv_resp
            .json()
            .await
            .map_err(|e| internal_err(&format!("解析 P2P 节点协调响应失败: {e}")))?;
        let peer_count = rdv.peers.len().min(u32::MAX as usize) as u32;

        // Inspect ALL other members returned by rendezvous before deciding incremental vs full.
        let all_other_members: Vec<&RendezvousPeerInfo> = rdv
            .peers
            .iter()
            .filter(|p| p.node_id.trim() != self.identity.node_id)
            .collect();
        let use_incremental = !force_full
            && prev_baseline.is_some()
            && !all_other_members.is_empty()
            && all_other_members.iter().all(|p| {
                p.workspace_manifest_blake3
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    == prev_baseline_blake3.as_deref()
            });

        // Pack & seal ONLY if not resuming an existing incomplete staged transfer (R-05).
        // F-03: Decouple `include_all_files` from `tombstone_base` + `tombstones` so full fallback
        // pushes STILL propagate deletions to lagging peers!
        let (wire_bytes, wire_blake3, files_packed, incremental, new_manifest_opt) =
            if let Some((cached_wire, meta)) = resumed_staging {
                (
                    cached_wire,
                    meta.wire_blake3,
                    meta.files_packed,
                    meta.incremental,
                    meta.manifest,
                )
            } else {
                let tmp_bundle = std::env::temp_dir().join(format!(
                    "wpmmcc-p2p-push-{}.tar.zst",
                    Uuid::new_v4().simple()
                ));
                let guard = TempFileGuard::with_synctmp(tmp_bundle.clone());
                let pack_opts = SyncPackOptions {
                    include_all_files: !use_incremental,
                    tombstone_base: prev_baseline.as_ref(),
                    tombstones: &existing_tombstones,
                    bounds: SyncBoundsConfig::from_env(),
                };
                let (pack_rep, new_manifest) =
                    pack_sync_bundle_with_options(project_root, &tmp_bundle, &pack_opts)
                        .map_err(p2p_err_to_cmd_err)?;
                let plain_bytes = fs::read(&tmp_bundle)
                    .map_err(|e| internal_err(&format!("读取临时同步包失败: {e}")))?;
                drop(guard);

                // Encrypt & Ed25519-sign the entire `.tar.zst` BEFORE chunking or network transmission.
                let wire = seal_e2ee_bundle(
                    &plain_bytes,
                    &project_key,
                    &self.identity,
                    &clean_proj_id,
                    &tid,
                )
                .map_err(p2p_err_to_cmd_err)?;
                let wire_hash = blake3::hash(&wire).to_hex().to_string();

                // Persist staging cache (.wire + .json { completed: false }) BEFORE uploading for R-05 resume.
                let staging_meta = P2pStagingMeta {
                    completed: false,
                    files_packed: pack_rep.files_packed,
                    key_fp: key_fp.clone(),
                    wire_blake3: wire_hash.clone(),
                    incremental: use_incremental,
                    manifest: Some(new_manifest.clone()),
                };
                write_secret_file_0600(&staging_wire_path, &wire)
                    .map_err(|e| internal_err(&format!("写入 P2P 续传暂存包失败: {e}")))?;
                sandbox::atomic_write_json(&staging_meta_path, &staging_meta)
                    .map_err(|e| internal_err(&format!("写入 P2P 续传元数据失败: {e}")))?;

                (
                    wire,
                    wire_hash,
                    pack_rep.files_packed,
                    use_incremental,
                    Some(new_manifest),
                )
            };

        listener
            .stage_outgoing(
                &clean_proj_id,
                &tid,
                wire_bytes.clone(),
                files_packed,
                Some(key_fp.clone()),
            )
            .await;

        // Collect dialable remote peers (excluding self) and attempt free Direct P2P TCP delivery FIRST.
        let remote_peers: Vec<(String, Vec<String>)> = all_other_members
            .iter()
            .filter_map(|p| {
                let nid = p.node_id.trim().to_string();
                if nid.is_empty() {
                    return None;
                }
                let addrs: Vec<String> = p
                    .direct_addrs
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| {
                        !s.is_empty()
                            && !is_own_direct_addr(
                                s,
                                listener.port(),
                                &my_direct_addrs,
                                &listener.addr,
                            )
                    })
                    .collect();
                Some((nid, addrs))
            })
            .collect();

        let mut direct_delivered = 0usize;
        let mut first_direct_addr: Option<String> = None;
        for (_, addrs) in &remote_peers {
            for addr in addrs {
                if direct_push_bundle(addr, &clean_proj_id, &tid, files_packed, &wire_bytes)
                    .await
                    .is_ok()
                {
                    direct_delivered += 1;
                    if first_direct_addr.is_none() {
                        first_direct_addr = Some(addr.clone());
                    }
                    break;
                }
            }
        }

        let mut advisory_warnings = Vec::new();

        if !remote_peers.is_empty() && direct_delivered == remote_peers.len() {
            // Mark staging completed and remove `.wire` to save disk space.
            let done_meta = P2pStagingMeta {
                completed: true,
                files_packed,
                key_fp: key_fp.clone(),
                wire_blake3: wire_blake3.clone(),
                incremental,
                manifest: None,
            };
            if let Err(e) = sandbox::atomic_write_json(&staging_meta_path, &done_meta) {
                advisory_warnings.push(AdvisoryWarning {
                    code: "P2P_STAGING_META_PERSIST_FAILED".to_string(),
                    message: format!(
                        "同步包已直连送达，但写入续传完成状态 `{}` 失败: {e}",
                        staging_meta_path.display()
                    ),
                });
            }
            let _ = fs::remove_file(&staging_wire_path);

            if let Some(ref nm) = new_manifest_opt {
                let present: BTreeSet<String> = nm.files.keys().cloned().collect();
                let next_tombstones = if let Some(ref base) = prev_baseline {
                    let newly_deleted: Vec<String> = base
                        .files
                        .keys()
                        .filter(|k| !present.contains(*k))
                        .cloned()
                        .collect();
                    update_tombstone_log(&existing_tombstones, base, &newly_deleted, &present)
                } else {
                    existing_tombstones
                        .iter()
                        .filter(|t| !present.contains(&t.path))
                        .cloned()
                        .collect()
                };
                if let Err(e) = save_tombstone_log(&tombstones_path, &next_tombstones) {
                    advisory_warnings.push(AdvisoryWarning {
                        code: "P2P_TOMBSTONE_PERSIST_FAILED".to_string(),
                        message: format!(
                            "同步包已直连送达，但持久化墓碑日志 `{}` 失败: {e}",
                            tombstones_path.display()
                        ),
                    });
                }
                // K21: Only publish new digest to cloud rendezvous if baseline persisted cleanly!
                match sandbox::atomic_write_json(&baseline_path, nm) {
                    Ok(()) => {
                        let new_b3 = compute_manifest_blake3(nm);
                        self.best_effort_report_rendezvous(
                            &api_base,
                            &token,
                            &clean_proj_id,
                            &my_direct_addrs,
                            Some(&new_b3),
                        )
                        .await;
                    }
                    Err(e) => {
                        advisory_warnings.push(AdvisoryWarning {
                            code: "P2P_BASELINE_PERSIST_FAILED".to_string(),
                            message: format!(
                                "同步包已直连送达，但写入本地同步基线 `{}` 失败 ({e})；已跳过云端基线摘要上报以避免后续增量失真。",
                                baseline_path.display()
                            ),
                        });
                    }
                }
            }
            return Ok((
                CloudP2pSyncReport {
                    direction: "push".to_string(),
                    shared_project_id: clean_proj_id,
                    relay_url: clean_relay,
                    transfer_id: tid,
                    chunk_count: 1,
                    bundle_blake3: wire_blake3,
                    peer_count,
                    applied: false,
                    diff: None,
                    apply_report: None,
                    transport: "direct_p2p".to_string(),
                    e2ee_encrypted: true,
                    signature_verified: true,
                    sender_node_id: Some(self.identity.node_id.clone()),
                    e2ee_key_fingerprint: Some(key_fp),
                    files_packed,
                    incremental,
                    direct_addr: first_direct_addr.or_else(|| my_direct_addrs.first().cloned()),
                },
                advisory_warnings,
            ));
        }

        if is_direct_only_url {
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: "未找到可直接 TCP 连接的在线协作成员，且未配置官方中转地址".to_string(),
                hint: "请确认对端已打开同步收件箱或提供有效的 http(s):// relay_url 作为回退中转。"
                    .to_string(),
                retryable: true,
            });
        }

        // F-05: Fallback to metered official Relay with requested_bytes + automatic 402 reservation release & ticket rollover.
        let requested_bytes = Some(wire_bytes.len() as u64);
        let mut ticket = self
            .request_cloud_relay_ticket(
                &client,
                &api_base,
                &token,
                &clean_proj_id,
                Some(&clean_relay),
                requested_bytes,
            )
            .await?;

        let (chunk_count, bundle_blake3) = {
            let mut rollovers = 0u32;
            loop {
                match send_chunked_via_relay(
                    &clean_relay,
                    &ticket,
                    &tid,
                    &wire_bytes,
                    DEFAULT_CHUNK_BYTES,
                )
                .await
                {
                    Ok(res) => break res,
                    Err(P2pError::QuotaExhausted(_)) if rollovers < 8 => {
                        rollovers += 1;
                        self.release_cloud_relay_reservation(&client, &clean_relay, &ticket)
                            .await;
                        ticket = self
                            .request_cloud_relay_ticket(
                                &client,
                                &api_base,
                                &token,
                                &clean_proj_id,
                                Some(&clean_relay),
                                requested_bytes,
                            )
                            .await?;
                    }
                    Err(e) => return Err(p2p_err_to_cmd_err(e)),
                }
            }
        };

        // Best-effort post lightweight E2EE sync notifications into remote peers' Relay mailboxes
        // so peers discover incoming pushes via `p2p.sync.inbox` without copy-pasting metadata.
        if !remote_peers.is_empty() {
            let notif = RelaySyncNotification {
                kind: "p2p_sync_ready".to_string(),
                shared_project_id: clean_proj_id.clone(),
                transfer_id: tid.clone(),
                chunk_count,
                bundle_blake3: bundle_blake3.clone(),
                sender_node_id: self.identity.node_id.clone(),
                relay_url: clean_relay.clone(),
                e2ee_key_fingerprint: key_fp.clone(),
                files_packed,
                created_at: Utc::now().to_rfc3339(),
            };
            if let Ok(notif_bytes) = serde_json::to_vec(&notif) {
                for (peer_node_id, _) in &remote_peers {
                    if let Ok(sealed_notif) = seal_e2ee_payload(
                        &self.identity,
                        &project_key,
                        &clean_proj_id,
                        peer_node_id,
                        &notif_bytes,
                    ) {
                        let _ = send_envelope_smart(
                            None,
                            Some(&clean_relay),
                            Some(&ticket),
                            &sealed_notif,
                        )
                        .await;
                    }
                }
            }
        }

        // Mark staging completed and remove `.wire` to save disk space.
        let done_meta = P2pStagingMeta {
            completed: true,
            files_packed,
            key_fp: key_fp.clone(),
            wire_blake3: bundle_blake3.clone(),
            incremental,
            manifest: None,
        };
        if let Err(e) = sandbox::atomic_write_json(&staging_meta_path, &done_meta) {
            advisory_warnings.push(AdvisoryWarning {
                code: "P2P_STAGING_META_PERSIST_FAILED".to_string(),
                message: format!(
                    "同步包已上传至中转，但写入续传完成状态 `{}` 失败: {e}",
                    staging_meta_path.display()
                ),
            });
        }
        let _ = fs::remove_file(&staging_wire_path);

        if let Some(ref nm) = new_manifest_opt {
            let present: BTreeSet<String> = nm.files.keys().cloned().collect();
            let next_tombstones = if let Some(ref base) = prev_baseline {
                let newly_deleted: Vec<String> = base
                    .files
                    .keys()
                    .filter(|k| !present.contains(*k))
                    .cloned()
                    .collect();
                update_tombstone_log(&existing_tombstones, base, &newly_deleted, &present)
            } else {
                existing_tombstones
                    .iter()
                    .filter(|t| !present.contains(&t.path))
                    .cloned()
                    .collect()
            };
            if let Err(e) = save_tombstone_log(&tombstones_path, &next_tombstones) {
                advisory_warnings.push(AdvisoryWarning {
                    code: "P2P_TOMBSTONE_PERSIST_FAILED".to_string(),
                    message: format!(
                        "同步包已上传至中转，但持久化墓碑日志 `{}` 失败: {e}",
                        tombstones_path.display()
                    ),
                });
            }
            // K21: Only publish new digest to cloud rendezvous if baseline persisted cleanly!
            match sandbox::atomic_write_json(&baseline_path, nm) {
                Ok(()) => {
                    let new_b3 = compute_manifest_blake3(nm);
                    self.best_effort_report_rendezvous(
                        &api_base,
                        &token,
                        &clean_proj_id,
                        &my_direct_addrs,
                        Some(&new_b3),
                    )
                    .await;
                }
                Err(e) => {
                    advisory_warnings.push(AdvisoryWarning {
                        code: "P2P_BASELINE_PERSIST_FAILED".to_string(),
                        message: format!(
                            "同步包已上传至中转，但写入本地同步基线 `{}` 失败 ({e})；已跳过云端基线摘要上报以避免后续增量失真。",
                            baseline_path.display()
                        ),
                    });
                }
            }
        }

        Ok((
            CloudP2pSyncReport {
                direction: "push".to_string(),
                shared_project_id: clean_proj_id,
                relay_url: clean_relay,
                transfer_id: tid,
                chunk_count,
                bundle_blake3,
                peer_count,
                applied: false,
                diff: None,
                apply_report: None,
                transport: "relay".to_string(),
                e2ee_encrypted: true,
                signature_verified: true,
                sender_node_id: Some(self.identity.node_id.clone()),
                e2ee_key_fingerprint: Some(key_fp),
                files_packed,
                incremental,
                direct_addr: my_direct_addrs.first().cloned(),
            },
            advisory_warnings,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_p2p_net_pull(
        &self,
        project_root: &Path,
        project: &WpmmccProject,
        shared_project_id: &str,
        relay_url: &str,
        transfer_id: &str,
        total_chunks: u32,
        expected_blake3: &str,
        apply_now: bool,
        e2ee_key: Option<&str>,
        direct_addr: Option<&str>,
    ) -> Result<(CloudP2pSyncReport, Vec<AdvisoryWarning>), CommandError> {
        let clean_proj_id = validate_safe_remote_id(shared_project_id, "shared_project_id")?;
        let clean_tid = validate_safe_remote_id(transfer_id, "transfer_id")?;
        let clean_blake3 = expected_blake3.trim().to_ascii_lowercase();
        let relay_trimmed = relay_url.trim().trim_end_matches('/');

        let project_key = self.resolve_project_e2ee_key_for_pull(&clean_proj_id, e2ee_key)?;
        let key_fp = e2ee_key_fingerprint(&project_key);

        // 1) Check local DirectSyncListener incoming inbox cache first (zero relay traffic/quota!).
        let cached_direct = {
            let guard = self.direct_listener.lock().await;
            if let Some(listener) = guard.as_ref() {
                listener
                    .get_bundle(&clean_proj_id, &clean_tid)
                    .await
                    .filter(|b| b.is_incoming)
            } else {
                None
            }
        };

        let explicit_direct = direct_addr
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
                relay_trimmed
                    .strip_prefix("direct://")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        // G04: Check verified local ciphertext pull cache before hitting Relay/Direct again
        // (avoids double-billing Relay quota across preview -> apply_now!).
        let mut from_disk_cache = false;
        let cached_disk_wire = if cached_direct.is_none()
            && let Some(cache_path) =
                self.p2p_pull_cache_path(&clean_proj_id, &clean_tid, &clean_blake3)
            && cache_path.is_file()
            && let Ok(bytes) = fs::read(&cache_path)
            && blake3::hash(&bytes)
                .to_hex()
                .to_string()
                .eq_ignore_ascii_case(&clean_blake3)
        {
            from_disk_cache = true;
            Some(bytes)
        } else {
            None
        };

        let (wire_bytes, transport, effective_chunks, used_relay_url, used_direct_addr) =
            if let Some(cached) = cached_direct {
                (
                    cached.wire_bytes,
                    "direct_p2p".to_string(),
                    1u32,
                    relay_trimmed.to_string(),
                    explicit_direct,
                )
            } else if let Some(bytes) = cached_disk_wire {
                let is_direct = explicit_direct.is_some()
                    || relay_trimmed.eq_ignore_ascii_case("direct")
                    || relay_trimmed.eq_ignore_ascii_case("direct:");
                (
                    bytes,
                    if is_direct {
                        "direct_p2p".to_string()
                    } else {
                        "relay".to_string()
                    },
                    total_chunks.max(1),
                    relay_trimmed.to_string(),
                    explicit_direct,
                )
            } else if let Some(addr) = explicit_direct {
                let my_addrs = self.active_direct_addrs_if_bound().await;
                let resolved = resolve_project_member_directory(
                    &self.profile,
                    &self.secrets,
                    &self.identity,
                    &clean_proj_id,
                    &my_addrs,
                    None,
                )
                .await?;
                let bytes = direct_pull_bundle_v2(
                    &addr,
                    &clean_proj_id,
                    &clean_tid,
                    &self.identity,
                    resolved.key_epoch,
                )
                .await
                .map_err(p2p_err_to_cmd_err)?;
                (
                    bytes,
                    "direct_p2p".to_string(),
                    1u32,
                    format!("direct://{addr}"),
                    Some(addr),
                )
            } else {
                let clean_relay = validate_http_url(relay_url, "relay_url")?;
                if total_chunks == 0 {
                    return Err(invalid_params("total_chunks 必须大于 0"));
                }
                if clean_blake3.is_empty() {
                    return Err(invalid_params("expected_blake3 不能为空"));
                }
                let (api_base, token) = self.require_cloud_session()?;
                let client = build_http_client(30)?;
                let est_bytes = Some((total_chunks as u64).saturating_mul(DEFAULT_CHUNK_BYTES as u64));
                let mut ticket = self
                    .request_cloud_relay_ticket(
                        &client,
                        &api_base,
                        &token,
                        &clean_proj_id,
                        Some(&clean_relay),
                        est_bytes,
                    )
                    .await?;
                // F-05: Rollover relay ticket on 402 QuotaExhausted after releasing exhausted reservation.
                let bytes = {
                    let mut rollovers = 0u32;
                    loop {
                        match download_chunked_via_relay(
                            &clean_relay,
                            &ticket,
                            &clean_tid,
                            total_chunks,
                            &clean_blake3,
                        )
                        .await
                        {
                            Ok(b) => break b,
                            Err(P2pError::QuotaExhausted(_)) if rollovers < 8 => {
                                rollovers += 1;
                                self.release_cloud_relay_reservation(&client, &clean_relay, &ticket)
                                    .await;
                                ticket = self
                                    .request_cloud_relay_ticket(
                                        &client,
                                        &api_base,
                                        &token,
                                        &clean_proj_id,
                                        Some(&clean_relay),
                                        est_bytes,
                                    )
                                    .await?;
                            }
                            Err(e) => return Err(p2p_err_to_cmd_err(e)),
                        }
                    }
                };
                (bytes, "relay".to_string(), total_chunks, clean_relay, None)
            };

        let actual_wire_blake3 = blake3::hash(&wire_bytes).to_hex().to_string();
        if !clean_blake3.is_empty() && !actual_wire_blake3.eq_ignore_ascii_case(&clean_blake3) {
            return Err(invalid_params(&format!(
                "拉取同步包 BLAKE3 校验失败: expected {clean_blake3}, got {actual_wire_blake3}"
            )));
        }

        // G04: Persist verified ciphertext in 0600 local cache on preview (`!apply_now`) so subsequent
        // `apply_now: true` skips redundant Relay download while still re-verifying AEAD/Ed25519/members!
        let pull_cache_path =
            self.p2p_pull_cache_path(&clean_proj_id, &clean_tid, &actual_wire_blake3);
        if !apply_now && !from_disk_cache
            && let Some(ref cache_p) = pull_cache_path
        {
            let _ = write_secret_file_0600(cache_p, &wire_bytes);
            prune_p2p_pull_cache(&self.p2p_pull_cache_dir(), 3600, 500 * 1024 * 1024);
        }

        // Authenticate Ed25519 signature & decrypt ChaCha20-Poly1305 E2EE envelope BEFORE diff/apply.
        let opened = open_e2ee_bundle(&wire_bytes, &project_key, &clean_proj_id)
            .map_err(p2p_err_to_cmd_err)?;

        // R-09 + R-14: Verify sender Ed25519 public key against active cloud shared project members whitelist,
        // loading per-project or local `.wpmmcc-dev/sync-baseline.json` as 3-way base manifest.
        let baseline_path = sync_baseline_path(project_root, &clean_proj_id);
        let local_baseline_path = local_sync_baseline_path(project_root);
        let local_base_manifest = read_json_optional::<SyncManifest>(&baseline_path)
            .or_else(|| read_json_optional::<SyncManifest>(&local_baseline_path));
        let had_baseline = local_base_manifest.is_some();
        let current_baseline_b3 = local_base_manifest
            .as_ref()
            .map(compute_manifest_blake3);
        let mut advisory_warnings = self
            .verify_sender_in_cloud_members(
                &clean_proj_id,
                &opened.sender_public_key_b64,
                current_baseline_b3.as_deref(),
            )
            .await?;

        let tmp_bundle = std::env::temp_dir().join(format!(
            "wpmmcc-p2p-pull-{}.tar.zst",
            Uuid::new_v4().simple()
        ));
        let _guard = TempFileGuard::new(tmp_bundle.clone());
        fs::write(&tmp_bundle, &opened.plaintext)
            .map_err(|e| internal_err(&format!("写入临时解密同步包失败: {e}")))?;

        let sync_opts = SyncApplyOptions {
            local_base_manifest,
            conflict_node_id: Some(opened.sender_node_id.clone()),
            preserve_unbased_conflicts: true,
            bounds: SyncBoundsConfig::from_env(),
        };

        if !apply_now {
            let diff = diff_sync_bundle_against_workspace_with_options(
                project_root,
                &tmp_bundle,
                &sync_opts,
            )
            .map_err(p2p_err_to_cmd_err)?;
            return Ok((
                CloudP2pSyncReport {
                    direction: "pull".to_string(),
                    shared_project_id: clean_proj_id,
                    relay_url: used_relay_url,
                    transfer_id: clean_tid,
                    chunk_count: effective_chunks,
                    bundle_blake3: actual_wire_blake3,
                    peer_count: 0,
                    applied: false,
                    diff: Some(diff),
                    apply_report: None,
                    transport,
                    e2ee_encrypted: true,
                    signature_verified: true,
                    sender_node_id: Some(opened.sender_node_id),
                    e2ee_key_fingerprint: Some(key_fp),
                    files_packed: 0,
                    incremental: false,
                    direct_addr: used_direct_addr,
                },
                advisory_warnings,
            ));
        }

        let _lock = ProjectWriteLock::acquire(project_root).map_err(pm_err_to_cmd_err)?;
        let apply_report = apply_sync_bundle_with_options(project_root, &tmp_bundle, &sync_opts)
            .map_err(p2p_err_to_cmd_err)?;
        if !apply_report.conflict_copies.is_empty() {
            advisory_warnings.push(AdvisoryWarning {
                code: "P2P_SYNC_CONFLICTS_PRESERVED".to_string(),
                message: format!(
                    "检测到 {} 个同步分歧文件，已保留本地版本并生成冲突副本：{}",
                    apply_report.conflict_copies.len(),
                    apply_report.conflict_files.join(", ")
                ),
            });
        }

        // R-02 + R-14 + F-04 + K21: Advance baseline ONLY for accepted/non-conflicted files,
        // NEVER swallow baseline write errors, and ONLY report rendezvous / clear inbox if persisted cleanly!
        let mut baseline_persisted_ok = true;
        match extract_sync_manifest_from_bytes(&opened.plaintext) {
            Ok(incoming_manifest) => {
                let next_baseline = advance_sync_baseline_selective(
                    sync_opts.local_base_manifest.as_ref(),
                    &incoming_manifest,
                    &apply_report,
                );
                if let Err(e) = sandbox::atomic_write_json(&baseline_path, &next_baseline) {
                    baseline_persisted_ok = false;
                    advisory_warnings.push(AdvisoryWarning {
                        code: "P2P_BASELINE_PERSIST_FAILED".to_string(),
                        message: format!(
                            "同步包已应用但写入共享项目基线 `{}` 失败 ({e})；安全检查点 ID: {}。已保留收件箱条目且未向云端广播新摘要。",
                            baseline_path.display(),
                            apply_report.safety_checkpoint_id
                        ),
                    });
                }
                if let Err(e) = sandbox::atomic_write_json(&local_baseline_path, &next_baseline) {
                    baseline_persisted_ok = false;
                    advisory_warnings.push(AdvisoryWarning {
                        code: "P2P_BASELINE_PERSIST_FAILED".to_string(),
                        message: format!(
                            "同步包已应用但写入本地同步基线 `{}` 失败 ({e})；安全检查点 ID: {}。已保留收件箱条目且未向云端广播新摘要。",
                            local_baseline_path.display(),
                            apply_report.safety_checkpoint_id
                        ),
                    });
                }
                if baseline_persisted_ok {
                    let applied_b3 = compute_manifest_blake3(&next_baseline);
                    if let Ok((api_base, token)) = self.require_cloud_session() {
                        let my_addrs = self.active_direct_addrs_if_bound().await;
                        self.best_effort_report_rendezvous(
                            &api_base,
                            &token,
                            &clean_proj_id,
                            &my_addrs,
                            Some(&applied_b3),
                        )
                        .await;
                    }
                }
            }
            Err(e) => {
                baseline_persisted_ok = false;
                advisory_warnings.push(AdvisoryWarning {
                    code: "P2P_BASELINE_PERSIST_FAILED".to_string(),
                    message: format!(
                        "同步包已应用但提取同步清单更新基线失败 ({e})；安全检查点 ID: {}。已保留收件箱条目且未向云端广播新摘要。",
                        apply_report.safety_checkpoint_id
                    ),
                });
            }
        }

        // B3: Mark initial P2P pulled external/unindexed project untrusted until human approves.
        if !had_baseline {
            let existing_origin = self
                .index
                .get_project(&project.project_id)
                .ok()
                .flatten()
                .map(|r| r.origin);
            if matches!(
                existing_origin.as_deref(),
                None | Some("opened_existing") | Some("p2p_sync")
            ) {
                let _ = self.index.set_project_origin_and_trust(
                    &project.project_id,
                    "p2p_sync",
                    false,
                );
            }
        }

        // Clear applied transfer from local caches & persisted inbox ONLY if baseline persisted cleanly (F-04 / K21).
        if baseline_persisted_ok {
            if let Some(ref cache_p) = pull_cache_path {
                let _ = fs::remove_file(cache_p);
            }
            {
                let guard = self.direct_listener.lock().await;
                if let Some(listener) = guard.as_ref() {
                    listener.remove_inbox_item(&clean_proj_id, &clean_tid).await;
                }
            }
            let mut persisted = self.load_persisted_inbox(&clean_proj_id);
            let prev_len = persisted.len();
            persisted.retain(|i| i.transfer_id != clean_tid);
            if persisted.len() != prev_len
                && let Err(e) = self.save_persisted_inbox(&clean_proj_id, &persisted)
            {
                advisory_warnings.push(AdvisoryWarning {
                    code: "P2P_INBOX_PERSIST_FAILED".to_string(),
                    message: format!("同步包已应用但更新本地收件箱缓存失败: {}", e.message),
                });
            }
        }

        self.record_project_write(
            project_root,
            &project.project_id,
            "p2p.synced",
            &apply_report.safety_checkpoint_id,
        );

        Ok((
            CloudP2pSyncReport {
                direction: "pull".to_string(),
                shared_project_id: clean_proj_id,
                relay_url: used_relay_url,
                transfer_id: clean_tid,
                chunk_count: effective_chunks,
                bundle_blake3: actual_wire_blake3,
                peer_count: 0,
                applied: true,
                diff: None,
                apply_report: Some(apply_report),
                transport,
                e2ee_encrypted: true,
                signature_verified: true,
                sender_node_id: Some(opened.sender_node_id),
                e2ee_key_fingerprint: Some(key_fp),
                files_packed: 0,
                incremental: false,
                direct_addr: used_direct_addr,
            },
            advisory_warnings,
        ))
    }

    fn handle_template_upgrade_inner(
        &self,
        project_root: &Path,
        project: &WpmmccProject,
        template_path: &str,
        upg_opts: &TemplateUpgradeOptions,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        match ProjectWriteLock::acquire(project_root) {
            Err(e) => Err(pm_err_to_cmd_err(e)),
            Ok(_lock) => match upgrade_template_with_options(
                project_root,
                Path::new(template_path),
                upg_opts,
            ) {
                Ok(rep) => {
                    self.echo_suppressor.mark_self_write(project_root);
                    let _ = self.index.reindex_project_from_fs(project_root);
                    self.emit(
                        "template.upgraded",
                        Some(&project.project_id),
                        &rep.to_version,
                    );
                    Ok((serde_json::to_value(rep).unwrap(), vec![]))
                }
                Err(e) => Err(pm_err_to_cmd_err(e)),
            },
        }
    }

    fn handle_template_adopt_inner(
        &self,
        project_root: &Path,
        project: &WpmmccProject,
        template_path: &str,
        adopt_opts: &TemplateUpgradeOptions,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        match ProjectWriteLock::acquire(project_root) {
            Err(e) => Err(pm_err_to_cmd_err(e)),
            Ok(_lock) => match adopt_template_with_options(
                project_root,
                Path::new(template_path),
                adopt_opts,
            ) {
                Ok(rep) => {
                    self.echo_suppressor.mark_self_write(project_root);
                    let _ = self.index.reindex_project_from_fs(project_root);
                    self.emit(
                        "template.adopted",
                        Some(&project.project_id),
                        &rep.to_version,
                    );
                    Ok((serde_json::to_value(rep).unwrap(), vec![]))
                }
                Err(e) => Err(pm_err_to_cmd_err(e)),
            },
        }
    }

    fn handle_agent_run_list(
        &self,
        project_id: Option<&str>,
        status: Option<AgentRunStatus>,
        limit: Option<u32>,
    ) -> Result<serde_json::Value, CommandError> {
        if let Some(ref msg) = self.storage_init_error {
            return Err(internal_err(&format!("本地控制状态库不可用: {msg}")));
        }
        let stale_secs = std::env::var("WPMMCC_AGENT_RUN_STALE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(1800);
        let now_ms = Utc::now().timestamp_millis();
        let stale_before_ms = now_ms.saturating_sub(stale_secs.saturating_mul(1000));
        let _ = self
            .index
            .reconcile_stale_agent_runs(stale_before_ms, now_ms);
        let runs = self
            .index
            .list_agent_runs(project_id, status, limit.unwrap_or(50))
            .map_err(pm_err_to_cmd_err)?;
        Ok(serde_json::json!({ "runs": runs }))
    }

    fn extract_agent_run_hook(
        &self,
        caller: &CallerContext,
        project_root: &Path,
        req: &CommandRequest,
    ) -> Option<AgentRunHookInfo> {
        let (session_id, mut agent_id) = match caller {
            CallerContext::AgentMcp { session_id, .. } => {
                let sid = if session_id.trim().is_empty() {
                    "mcp-session".to_string()
                } else {
                    session_id.trim().to_string()
                };
                let derived_agent = sid
                    .split('-')
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("mcp-agent")
                    .to_string();
                (sid, derived_agent)
            }
            CallerContext::LocalCli { .. } => {
                let env_agent = std::env::var("WPMMCC_AGENT_ID")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())?;
                if !matches!(
                    req,
                    CommandRequest::BoardUpsert { .. }
                        | CommandRequest::TestSubmit { .. }
                        | CommandRequest::IssueClaim { .. }
                        | CommandRequest::IssueResolve { .. }
                        | CommandRequest::BoardReleaseLease { .. }
                ) {
                    return None;
                }
                (format!("cli-{env_agent}"), env_agent)
            }
            CallerContext::HumanUi => return None,
        };

        let mut card_id: Option<String> = None;
        let mut issue_id: Option<String> = None;
        let mut completes_run = false;

        match req {
            CommandRequest::BoardUpsert {
                card_id: cid,
                claimed_by,
                ..
            } => {
                card_id = cid.clone();
                if let Some(cb) = claimed_by
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    agent_id = cb.to_string();
                }
            }
            CommandRequest::TestSubmit { card_id: cid, .. } => {
                card_id = Some(cid.clone());
                completes_run = true;
            }
            CommandRequest::BoardReleaseLease { card_id: cid } => {
                card_id = Some(cid.clone());
            }
            CommandRequest::IssueClaim {
                issue_id: iid,
                agent_id: aid,
            } => {
                issue_id = Some(iid.clone());
                if let Some(a) = aid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    agent_id = a.to_string();
                }
            }
            CommandRequest::IssueResolve {
                issue_id: iid,
                agent_id: aid,
                ..
            } => {
                issue_id = Some(iid.clone());
                if let Some(a) = aid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    agent_id = a.to_string();
                }
                completes_run = true;
            }
            _ => {}
        }

        let mut worktree_path: Option<String> = None;
        if let Some((wt_card_id, _)) = detect_card_worktree_context(project_root) {
            // K19: Never attach worktree `card_id` onto issue-scoped actions (`IssueClaim`/`IssueResolve`)
            // so resolving an issue inside a card worktree does not accidentally close the card's active run.
            if card_id.is_none() && issue_id.is_none() {
                card_id = Some(wt_card_id);
            }
            worktree_path = Some(project_root.to_string_lossy().to_string());
        } else if let Some(ref cid) = card_id {
            let wt_dir = project_root.join(".wpmmcc-dev/worktrees").join(cid);
            if wt_dir.is_dir() {
                worktree_path = Some(wt_dir.to_string_lossy().to_string());
            }
        }

        Some(AgentRunHookInfo {
            session_id,
            agent_id,
            card_id,
            issue_id,
            worktree_path,
            completes_run,
        })
    }
}

struct AgentRunHookInfo {
    session_id: String,
    agent_id: String,
    card_id: Option<String>,
    issue_id: Option<String>,
    worktree_path: Option<String>,
    completes_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedP2pMembers {
    shared_project_id: String,
    public_keys_b64: Vec<String>,
    #[serde(default)]
    node_pubkeys: BTreeMap<String, String>,
    updated_at: String,
    #[serde(default)]
    key_epoch: u64,
}

struct ResolvedProjectMembers {
    public_keys_b64: Vec<String>,
    node_pubkeys: BTreeMap<String, String>,
    key_epoch: u64,
    key_rotation_required: bool,
    used_cache: Option<String>,
}

fn p2p_member_cache_path_for(profile: &ProfileConfig, clean_proj_id: &str) -> PathBuf {
    profile
        .data_dir
        .join("p2p-member-cache")
        .join(format!("{clean_proj_id}.json"))
}

fn require_cloud_session_parts(
    session_path: &Path,
    secrets: &SecretBackend,
    membership_key: &str,
) -> Result<(String, String), CommandError> {
    let meta: CloudSessionMeta = read_json_optional(session_path).ok_or_else(|| CommandError {
        code: ErrorCode::AuthScopeViolation,
        message: "尚未登录云端账号，无法访问云端协同或官方中转".to_string(),
        hint: "请先在账号页完成官网登录，或使用浏览器安全授权登录。".to_string(),
        retryable: false,
    })?;
    let token = secrets
        .get_membership_secret(membership_key, "access_token")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommandError {
            code: ErrorCode::AuthScopeViolation,
            message: "云端访问令牌缺失或已登出".to_string(),
            hint: "请重新登录官网账号后再试。".to_string(),
            retryable: false,
        })?;
    let base = meta.api_base_url.trim().trim_end_matches('/').to_string();
    if base.is_empty() {
        return Err(invalid_params("云端会话配置缺少有效的 api_base_url"));
    }
    Ok((base, token))
}

async fn resolve_project_member_directory(
    profile: &ProfileConfig,
    secrets: &SecretBackend,
    identity: &DeviceIdentity,
    clean_proj_id: &str,
    my_addrs: &[String],
    local_baseline_blake3: Option<&str>,
) -> Result<ResolvedProjectMembers, CommandError> {
    let membership_key = profile.read_active_membership_key();
    let session_path = profile.membership_cloud_session_path(&membership_key);
    let (api_base, token) = require_cloud_session_parts(&session_path, secrets, &membership_key)?;
    let client = build_http_client(10)?;

    let mut registered_pubkeys: Vec<String> = Vec::new();
    let mut node_pubkeys: BTreeMap<String, String> = BTreeMap::new();
    let mut key_rotation_required = false;
    let mut key_epoch: Option<u64> = None;

    // 1) Preferred authoritative endpoint: GET /v1/shared-projects/{id}/members
    let members_url = format!("{api_base}/v1/shared-projects/{clean_proj_id}/members");
    if let Ok(resp) = client.get(&members_url).bearer_auth(&token).send().await {
        let status = resp.status();
        if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "当前账号已失去该共享项目访问权限或成员资格已被移除".to_string(),
                hint: "请确认您在云端共享项目中的有效成员状态后重试。".to_string(),
                retryable: false,
            });
        }
        if status.is_success()
            && let Ok(val) = resp.json::<serde_json::Value>().await
        {
            extract_member_pubkeys_and_rotation(
                &val,
                &mut registered_pubkeys,
                &mut node_pubkeys,
                &mut key_rotation_required,
                &mut key_epoch,
            );
        }
    }

    // 2) Fallback: check /rendezvous peers if /members wasn't available or had no pubkeys yet.
    if registered_pubkeys.is_empty() {
        let rdv_url = format!("{api_base}/v1/shared-projects/{clean_proj_id}/rendezvous");
        let mut req_body = serde_json::json!({
            "node_id": identity.node_id,
            "direct_addrs": my_addrs,
            "public_key_b64": identity.public_key_b64,
        });
        if let Some(b3) = local_baseline_blake3 {
            req_body["workspace_manifest_blake3"] = serde_json::Value::String(b3.to_string());
        }
        if let Ok(resp) = client
            .post(&rdv_url)
            .bearer_auth(&token)
            .json(&req_body)
            .send()
            .await
        {
            let status = resp.status();
            if status == reqwest::StatusCode::FORBIDDEN
                || status == reqwest::StatusCode::UNAUTHORIZED
            {
                return Err(CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: "当前账号已失去该共享项目访问权限或成员资格已被移除".to_string(),
                    hint: "请确认您在云端共享项目中的有效成员状态后重试。".to_string(),
                    retryable: false,
                });
            }
            if status.is_success()
                && let Ok(val) = resp.json::<serde_json::Value>().await
            {
                extract_member_pubkeys_and_rotation(
                    &val,
                    &mut registered_pubkeys,
                    &mut node_pubkeys,
                    &mut key_rotation_required,
                    &mut key_epoch,
                );
            }
        }
    }

    let cache_path = p2p_member_cache_path_for(profile, clean_proj_id);
    let prev_cached = read_json_optional::<CachedP2pMembers>(&cache_path);
    let prev_cached_epoch = prev_cached.as_ref().map(|c| c.key_epoch).unwrap_or(0);

    if !registered_pubkeys.is_empty() {
        let new_epoch = key_epoch.unwrap_or(prev_cached_epoch);
        if let Some(ep) = key_epoch
            && prev_cached_epoch > 0
            && ep > prev_cached_epoch
        {
            key_rotation_required = true;
        }
        let cached = CachedP2pMembers {
            shared_project_id: clean_proj_id.to_string(),
            public_keys_b64: registered_pubkeys.clone(),
            node_pubkeys: node_pubkeys.clone(),
            updated_at: Utc::now().to_rfc3339(),
            key_epoch: new_epoch,
        };
        let _ = sandbox::atomic_write_json(&cache_path, &cached);
        return Ok(ResolvedProjectMembers {
            public_keys_b64: registered_pubkeys,
            node_pubkeys,
            key_epoch: new_epoch,
            key_rotation_required,
            used_cache: None,
        });
    }

    if let Some(cached) = prev_cached
        && !cached.public_keys_b64.is_empty()
    {
        let ttl_secs = effective_p2p_cache_ttl_secs();
        if !is_p2p_member_cache_fresh(&cached.updated_at, Utc::now(), ttl_secs) {
            return Err(CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!(
                    "云端成员接口不可达，且本地缓存的共享项目成员白名单已过期或时间无效（updated_at={}，最大有效期 {} 秒），出于安全已拒绝应用同步包",
                    cached.updated_at, ttl_secs
                ),
                hint: "请恢复云端 API 连接以刷新共享项目有效成员公钥白名单后再重试。".to_string(),
                retryable: true,
            });
        }
        let mut merged_node_pubkeys = cached.node_pubkeys.clone();
        for pk in &cached.public_keys_b64 {
            if let Ok(pub_bytes) = B64.decode(pk.as_bytes()) {
                merged_node_pubkeys
                    .entry(derive_node_id(&pub_bytes))
                    .or_insert_with(|| pk.clone());
            }
        }
        return Ok(ResolvedProjectMembers {
            public_keys_b64: cached.public_keys_b64,
            node_pubkeys: merged_node_pubkeys,
            key_epoch: cached.key_epoch,
            key_rotation_required,
            used_cache: Some(cached.updated_at),
        });
    }

    Err(CommandError {
        code: ErrorCode::EnvUnavailable,
        message: "无法连接云端验证共享项目成员公钥，出于安全已拒绝未验证的同步包".to_string(),
        hint: "请检查云端 API 连接状态后重试；首次拉取必须成功联网验证共享项目成员公钥。"
            .to_string(),
        retryable: true,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct P2pStagingMeta {
    completed: bool,
    files_packed: u32,
    key_fp: String,
    wire_blake3: String,
    #[serde(default)]
    incremental: bool,
    #[serde(default)]
    manifest: Option<SyncManifest>,
}

fn is_own_direct_addr(
    addr: &str,
    own_port: u16,
    my_addrs: &[String],
    listener_addr: &str,
) -> bool {
    let trimmed = addr.trim();
    if trimmed == listener_addr || my_addrs.iter().any(|a| a == trimmed) {
        return true;
    }
    if own_port > 0
        && let Ok(sock) = trimmed.parse::<std::net::SocketAddr>()
        && sock.port() == own_port
        && (sock.ip().is_loopback() || sock.ip().is_unspecified())
    {
        return true;
    }
    false
}

fn extract_member_pubkeys_and_rotation(
    val: &serde_json::Value,
    pubkeys: &mut Vec<String>,
    node_pubkeys: &mut BTreeMap<String, String>,
    key_rotation_required: &mut bool,
    key_epoch: &mut Option<u64>,
) {
    if val["key_rotation_required"].as_bool() == Some(true)
        || val["project"]["key_rotation_required"].as_bool() == Some(true)
    {
        *key_rotation_required = true;
    }
    if let Some(ep) = val["key_epoch"]
        .as_u64()
        .or_else(|| val["project"]["key_epoch"].as_u64())
    {
        *key_epoch = Some(ep);
    }
    for array_key in ["members", "peers"] {
        if let Some(arr) = val[array_key].as_array() {
            for item in arr {
                let status = item["status"]
                    .as_str()
                    .unwrap_or("active")
                    .trim()
                    .to_ascii_lowercase();
                if matches!(status.as_str(), "removed" | "revoked" | "inactive") {
                    continue;
                }
                let pk = item["public_key_b64"]
                    .as_str()
                    .or_else(|| item["ed25519_public_key_b64"].as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(pk) = pk {
                    if !pubkeys.iter().any(|existing| existing == pk) {
                        pubkeys.push(pk.to_string());
                    }
                    if let Some(nid) = item["node_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        node_pubkeys.insert(nid.to_string(), pk.to_string());
                    }
                    if let Ok(pub_bytes) = B64.decode(pk.as_bytes()) {
                        node_pubkeys.insert(derive_node_id(&pub_bytes), pk.to_string());
                    }
                }
            }
        }
    }
    if let Some(arr) = val["active_public_keys"].as_array() {
        for item in arr {
            if let Some(pk) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                if !pubkeys.iter().any(|existing| existing == pk) {
                    pubkeys.push(pk.to_string());
                }
                if let Ok(pub_bytes) = B64.decode(pk.as_bytes()) {
                    node_pubkeys.insert(derive_node_id(&pub_bytes), pk.to_string());
                }
            }
        }
    }
}

fn redact_request_json_for_queue(req: &CommandRequest) -> String {
    let mut cloned = req.clone();
    match &mut cloned {
        CommandRequest::SecretSet { value, .. } => {
            *value = "***REDACTED***".to_string();
        }
        CommandRequest::CloudLogin { access_token, .. } => {
            *access_token = "***REDACTED***".to_string();
        }
        CommandRequest::CloudAuthExchangeCode {
            code,
            code_verifier,
            ..
        } => {
            *code = "***REDACTED***".to_string();
            if let Some(v) = code_verifier {
                *v = "***REDACTED***".to_string();
            }
        }
        CommandRequest::BoardSyncExternal { token, .. } => {
            *token = "***REDACTED***".to_string();
        }
        CommandRequest::P2pNetPush {
            e2ee_key: Some(key),
            ..
        }
        | CommandRequest::P2pNetPull {
            e2ee_key: Some(key),
            ..
        } => {
            *key = "***REDACTED***".to_string();
        }
        _ => {}
    }
    serde_json::to_string(&cloned).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelaySyncNotification {
    kind: String,
    shared_project_id: String,
    transfer_id: String,
    chunk_count: u32,
    bundle_blake3: String,
    sender_node_id: String,
    relay_url: String,
    e2ee_key_fingerprint: String,
    files_packed: u32,
    created_at: String,
}

fn local_sync_baseline_path(project_root: &Path) -> PathBuf {
    project_root.join(".wpmmcc-dev/sync-baseline.json")
}

fn sync_baseline_path(project_root: &Path, shared_project_id: &str) -> PathBuf {
    project_root
        .join(".wpmmcc-dev/sync-baselines")
        .join(format!("{shared_project_id}.json"))
}

pub(crate) fn write_secret_file_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".sec.{}.tmp", Uuid::new_v4().simple()));
    {
        let mut f = fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn load_or_create_l3_key_file(data_dir: &Path) -> std::io::Result<[u8; 32]> {
    let key_path = data_dir.join("l3-ticket.key");
    if let Ok(existing) = fs::read(&key_path)
        && existing.len() == 32
    {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&existing);
        return Ok(arr);
    }
    let mut key = [0u8; 32];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| std::io::Error::other("SystemRandom failed"))?;
    write_secret_file_0600(&key_path, &key)?;
    Ok(key)
}

fn load_or_create_template_author_keypair(data_dir: &Path) -> Result<Vec<u8>, CommandError> {
    let key_path = data_dir.join("template-author-ed25519.pk8");
    if let Ok(existing) = fs::read(&key_path)
        && !existing.is_empty()
        && ring::signature::Ed25519KeyPair::from_pkcs8(&existing).is_ok()
    {
        return Ok(existing);
    }
    let rng = SystemRandom::new();
    let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| internal_err("生成模板作者 Ed25519 签名密钥对失败"))?;
    let bytes = doc.as_ref().to_vec();
    write_secret_file_0600(&key_path, &bytes)
        .map_err(|e| internal_err(&format!("持久化模板作者 Ed25519 密钥失败: {e}")))?;
    Ok(bytes)
}

pub(crate) fn requires_l3_human_approval(req: &CommandRequest) -> bool {
    req.permission_level() == PermissionLevel::L3HumanOnly
        || matches!(
            req,
            CommandRequest::BoardUpsert {
                column: BoardColumn::Done,
                ..
            }
        )
}

pub(crate) fn canonical_project_scope(project_dir: Option<&Path>) -> String {
    let Some(dir) = project_dir else {
        return "<global>".to_string();
    };
    let base = sandbox::find_project_root(dir).unwrap_or_else(|| dir.to_path_buf());
    fs::canonicalize(&base)
        .unwrap_or(base)
        .to_string_lossy()
        .to_string()
}

fn canonicalize_json_value(val: serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(canonicalize_json_value).collect())
        }
        other => other,
    }
}

pub(crate) fn canonical_request_sha256(request: &CommandRequest) -> Result<String, CommandError> {
    let val = serde_json::to_value(request)
        .map_err(|e| internal_err(&format!("序列化命令请求失败: {e}")))?;
    let canon = canonicalize_json_value(val);
    let bytes = serde_json::to_vec(&canon)
        .map_err(|e| internal_err(&format!("编码规范请求 JSON 失败: {e}")))?;
    let digest = ring_digest::digest(&ring_digest::SHA256, &bytes);
    Ok(digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(""))
}

fn l3_ticket_signing_payload(
    ticket_id: &str,
    command_id: &str,
    project_scope: &str,
    params_sha256: &str,
    expires_at_ms: i64,
) -> String {
    format!("{ticket_id}|{command_id}|{project_scope}|{params_sha256}|{expires_at_ms}")
}

fn validate_template_migrations(
    migrations: Option<TemplateMigrationManifest>,
) -> Result<Option<TemplateMigrationManifest>, CommandError> {
    let Some(mig) = migrations else {
        return Ok(None);
    };
    if mig.renames.is_empty() {
        return Ok(None);
    }
    let mut seen_from = BTreeSet::new();
    let mut seen_to = BTreeSet::new();
    let mut clean_renames = Vec::with_capacity(mig.renames.len());
    for rule in mig.renames {
        let from_raw = rule.from.trim();
        let to_raw = rule.to.trim();
        if from_raw.is_empty() || to_raw.is_empty() {
            return Err(invalid_params(
                "migrations.renames 中的 from/to 路径不能为空",
            ));
        }
        let from_norm = wpmmcc_pm_engine::normalize_safe_rel_path(Path::new(from_raw))
            .map_err(pm_err_to_cmd_err)?;
        let to_norm = wpmmcc_pm_engine::normalize_safe_rel_path(Path::new(to_raw))
            .map_err(pm_err_to_cmd_err)?;
        if from_norm == to_norm {
            return Err(invalid_params(&format!(
                "模板迁移重命名规则无效 (`from` == `to`: `{from_norm}`)"
            )));
        }
        if !seen_from.insert(from_norm.clone()) {
            return Err(invalid_params(&format!(
                "migrations.renames 存在重复的源路径 `from`: `{from_norm}`"
            )));
        }
        if !seen_to.insert(to_norm.clone()) {
            return Err(invalid_params(&format!(
                "migrations.renames 存在重复的目标路径 `to`: `{to_norm}`"
            )));
        }
        clean_renames.push(wpmmcc_protocol::TemplateRenameRule {
            from: from_norm,
            to: to_norm,
        });
    }
    Ok(Some(TemplateMigrationManifest {
        renames: clean_renames,
    }))
}

fn parse_dotenv_assignments(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || key.contains(char::is_whitespace) {
            continue;
        }
        let mut value = value.trim().to_string();
        if (value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\''))
        {
            value = value[1..value.len() - 1].to_string();
        }
        out.push((key.to_string(), value));
    }
    out
}

fn is_connection_url_secret_key(var: &str) -> bool {
    let upper = var.to_ascii_uppercase();
    upper.ends_with("_URL")
        || upper.ends_with("_URI")
        || upper == "DATABASE_URL"
        || upper.contains("DATABASE_URL")
}

fn is_laravel_style_app_key(var: &str) -> bool {
    let upper = var.to_ascii_uppercase();
    upper == "APP_KEY" || upper.ends_with("_APP_KEY")
}

fn random_dev_secret_token(len: usize) -> String {
    format!(
        "{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
    .chars()
    .take(len)
    .collect()
}

fn synthesize_laravel_app_key() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    format!("base64:{}", B64.encode(bytes))
}

fn synthesize_dev_database_url(var: &str, env: &BTreeMap<String, String>) -> Option<String> {
    match var {
        "JOBS_DATABASE_URL" => env
            .get("JOBS_DB_PASS")
            .map(|p| format!("postgres://jobs:{p}@db:5432/jobs?sslmode=disable")),
        "PGRST_DB_URI" => env
            .get("PGRST_DB_PASS")
            .map(|p| format!("postgres://authenticator:{p}@db:5432/app")),
        "HASURA_DATABASE_URL" => env
            .get("HASURA_DB_PASS")
            .map(|p| format!("postgres://hasura:{p}@db:5432/hasura")),
        "SUPABASE_DB_URI" => env
            .get("SUPABASE_DB_PASS")
            .map(|p| format!("postgres://authenticator:{p}@db:5432/app")),
        "UMAMI_DATABASE_URL" => env
            .get("UMAMI_DB_PASS")
            .map(|p| format!("postgresql://umami:{p}@db:5432/umami")),
        _ => None,
    }
}

fn sanitize_port_env_suffix(service_id: &str) -> String {
    let mut out = String::with_capacity(service_id.len());
    for ch in service_id.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "DEFAULT".to_string()
    } else {
        out
    }
}

fn sanitize_compose_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_lowercase() || low.is_ascii_digit() || low == '_' {
            out.push(low);
            last_dash = false;
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches(['-', '_']);
    if trimmed.is_empty() {
        "wt".to_string()
    } else {
        trimmed.to_string()
    }
}

fn derive_env_project_id(project_id: &str, worktree_card_id: Option<&str>) -> String {
    let Some(card_id) = worktree_card_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return project_id.to_string();
    };
    const MAX_LEN: usize = 52;
    let clean_proj = sanitize_compose_token(project_id);
    let raw_card = sanitize_compose_token(card_id);
    let card_part = if raw_card.len() <= 24 {
        raw_card
    } else {
        let hash8 = &sha256_hex_bytes(card_id.as_bytes())[..8];
        let head = raw_card[..15].trim_end_matches(['-', '_']);
        if head.is_empty() {
            hash8.to_string()
        } else {
            format!("{head}-{hash8}")
        }
    };
    let sep = "-wt-";
    let max_proj_len = MAX_LEN.saturating_sub(sep.len() + card_part.len());
    let proj_part = if clean_proj.len() <= max_proj_len {
        clean_proj.as_str()
    } else {
        clean_proj[..max_proj_len].trim_end_matches(['-', '_'])
    };
    let proj_part = if proj_part.is_empty() { "p" } else { proj_part };
    format!("{proj_part}{sep}{card_part}")
}

/// Detect whether `root` is a per-card worktree `<main_root>/.wpmmcc-dev/worktrees/<card_id>`
/// and return `(card_id, allocated_port_base)`.
fn detect_card_worktree_context(root: &Path) -> Option<(String, Option<u32>)> {
    let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let wt_parent = canon.parent()?;
    if wt_parent.file_name().and_then(|s| s.to_str()) != Some("worktrees") {
        return None;
    }
    let meta_dir = wt_parent.parent()?;
    if meta_dir.file_name().and_then(|s| s.to_str()) != Some(".wpmmcc-dev") {
        return None;
    }
    let main_root = meta_dir.parent()?;
    let card_id = canon.file_name()?.to_str()?.to_string();

    let port_from_registry = wpmmcc_pm_engine::worktree::list_card_worktrees(main_root)
        .ok()
        .and_then(|list| {
            list.into_iter().find(|w| {
                w.card_id == card_id
                    || fs::canonicalize(&w.path).ok().as_deref() == Some(canon.as_path())
            })
        })
        .and_then(|w| w.allocated_port_base);

    let port_from_env = fs::read_to_string(canon.join(".wpmmcc-worktree.env"))
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find_map(|line| line.trim().strip_prefix("PORT="))
                .and_then(|v| v.trim().parse::<u32>().ok())
        });

    Some((card_id, port_from_registry.or(port_from_env)))
}

struct TempFileGuard {
    path: PathBuf,
    synctmp: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            synctmp: None,
        }
    }

    fn with_synctmp(path: PathBuf) -> Self {
        let synctmp = Some(path.with_extension("synctmp"));
        Self { path, synctmp }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        if let Some(tmp) = &self.synctmp {
            let _ = fs::remove_file(tmp);
        }
    }
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client, CommandError> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .no_proxy()
        .build()
        .map_err(|e| internal_err(&format!("创建 HTTP 客户端失败: {e}")))
}

fn validate_safe_remote_id(raw: &str, field: &str) -> Result<String, CommandError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid_params(&format!("参数 `{field}` 格式无效")));
    }
    Ok(trimmed.to_string())
}

fn validate_http_url(raw: &str, field: &str) -> Result<String, CommandError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        || trimmed.len() <= "http://".len()
    {
        return Err(invalid_params(&format!(
            "参数 `{field}` 必须为有效的 http:// 或 https:// 地址"
        )));
    }
    Ok(trimmed.to_string())
}

fn resolve_download_url(api_base: &str, download_url: &str) -> Result<String, CommandError> {
    let trimmed = download_url.trim();
    if trimmed.is_empty() {
        return Err(internal_err("云端未返回有效的模板下载地址"));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Ok(trimmed.to_string())
    } else if trimmed.starts_with('/') {
        Ok(format!("{}{trimmed}", api_base.trim_end_matches('/')))
    } else {
        Ok(format!("{}/{trimmed}", api_base.trim_end_matches('/')))
    }
}

/// A10: Structured network error classifier returning `(category, actionable_chinese_hint)`.
pub fn classify_reqwest_error(err: &reqwest::Error) -> (&'static str, &'static str) {
    let lower = err.to_string().to_ascii_lowercase();
    if err.is_timeout() || lower.contains("timed out") || lower.contains("timeout") {
        (
            "TIMEOUT",
            "网络请求超时：请检查网络连接、代理设置或稍后重试。",
        )
    } else if lower.contains("dns")
        || lower.contains("failed to lookup address")
        || lower.contains("nodename nor servname")
        || lower.contains("no such host")
        || lower.contains("resolve")
    {
        (
            "DNS",
            "域名解析失败 (DNS)：请检查本机 DNS 配置、域名拼写或网络连通性。",
        )
    } else if lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("certificate")
        || lower.contains("handshake")
    {
        (
            "TLS",
            "TLS/证书握手失败：请检查系统时间、HTTPS 证书链或公司代理根证书配置。",
        )
    } else if err.is_connect()
        || lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("tcp connect error")
    {
        (
            "CONNECTION_REFUSED",
            "目标服务拒绝连接：请确认官网 API 或中转服务地址正确且服务已启动。",
        )
    } else if let Some(status) = err.status() {
        match status.as_u16() {
            401 | 403 => (
                "AUTH",
                "认证或权限校验失败：请检查登录状态、令牌有效性或成员权限。",
            ),
            402 | 429 => (
                "QUOTA",
                "流量配额不足或触发频率限制：请检查中转流量余量或稍后重试。",
            ),
            _ => (
                "HTTP_ERROR",
                "服务端返回异常 HTTP 状态：请检查服务健康状态或稍后重试。",
            ),
        }
    } else if lower.contains("cancel") || lower.contains("abort") || lower.contains("closed") {
        (
            "ABORTED",
            "连接已中断或被主动取消：如需继续请重新发起请求。",
        )
    } else {
        (
            "NETWORK",
            "网络请求失败：请检查网络连接、代理配置及服务地址是否可达。",
        )
    }
}

fn cloud_transport_err(action: &str, err: &reqwest::Error) -> CommandError {
    let (category, hint) = classify_reqwest_error(err);
    CommandError {
        code: ErrorCode::EnvUnavailable,
        message: format!("{action}网络请求失败 [{category}]: {err}"),
        hint: hint.to_string(),
        retryable: !matches!(category, "AUTH" | "TLS"),
    }
}

fn map_cloud_http_error(status: reqwest::StatusCode, body: &str, context: &str) -> CommandError {
    let detail = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"].as_str().map(ToString::to_string))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| body.trim().to_string());
    let msg = if detail.is_empty() {
        format!("{context}: HTTP {status}")
    } else {
        format!("{context} ({status}): {detail}")
    };
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        CommandError {
            code: ErrorCode::AuthScopeViolation,
            message: msg,
            hint: "请检查云端账号登录状态、付费会员有效期或模板/共享项目权限。".to_string(),
            retryable: false,
        }
    } else if status == reqwest::StatusCode::BAD_REQUEST || status == reqwest::StatusCode::NOT_FOUND
    {
        invalid_params(&msg)
    } else {
        CommandError {
            code: ErrorCode::EnvUnavailable,
            message: msg,
            hint: "请检查云端服务、中转节点状态及账号配额后重试。".to_string(),
            retryable: true,
        }
    }
}

fn offline_free_session(
    node_id: String,
    api_base_url: Option<String>,
    email: Option<String>,
    logged_in: bool,
) -> CloudSessionInfo {
    CloudSessionInfo {
        logged_in,
        api_base_url,
        user_id: None,
        email,
        is_paid_member: false,
        membership_expires_at: None,
        published_templates_count: 0,
        published_templates_limit: 100,
        shared_projects_count: 0,
        shared_projects_limit: 100,
        max_members_per_project: 5,
        relay_included_gb: 0.0,
        relay_topup_gb: 0.0,
        relay_remaining_gb: 0.0,
        relay_remaining_bytes: "0".to_string(),
        relay_max_mbps: 10,
        node_id,
        device_id: None,
    }
}

pub const OFFICIAL_CLOUD_API_BASE_URL: &str = "https://api.wpmmcc.dev";

/// A8 / K30: Built-in Ed25519 root public key (32 bytes, base64) for the official template registry.
/// Overridable via `WPMMCC_OFFICIAL_TEMPLATE_PUBKEY_B64` (rotation/testing) or
/// `WPMMCC_TEMPLATE_REGISTRY_PUBKEY` (explicit global pin).
pub const OFFICIAL_TEMPLATE_REGISTRY_ROOT_PUBKEY_B64: &str =
    "s+NphjIObXN5dPHCMUktNueoqfPPDt86duc+gO3NOEY=";

fn is_official_cloud_api_base(url: &str) -> bool {
    url.trim()
        .trim_end_matches('/')
        .eq_ignore_ascii_case(OFFICIAL_CLOUD_API_BASE_URL)
}

fn is_loopback_http_api_url(parsed: &reqwest::Url) -> bool {
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    matches!(
        parsed.host_str().map(str::to_ascii_lowercase).as_deref(),
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
    )
}

/// K30 / B5: Validate cloud API base URL under strict default-official-HTTPS allowlist.
pub fn validate_cloud_api_url_with_policy(
    raw: &str,
    allow_custom_api_url: bool,
    allow_loopback_dev: bool,
) -> Result<String, CommandError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(invalid_params("云端 API 地址不能为空"));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| invalid_params(&format!("无效的云端 API 地址 `{trimmed}`: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CommandError {
            code: ErrorCode::AuthScopeViolation,
            message: "云端 API 地址禁止内嵌用户名或密码凭据".to_string(),
            hint: "请提供不带内嵌凭据的纯净官方 HTTPS 地址。".to_string(),
            retryable: false,
        });
    }
    if is_official_cloud_api_base(trimmed) {
        return Ok(OFFICIAL_CLOUD_API_BASE_URL.to_string());
    }
    if is_loopback_http_api_url(&parsed) {
        if allow_loopback_dev || allow_custom_api_url {
            return Ok(trimmed.to_string());
        }
        return Err(CommandError {
            code: ErrorCode::AuthScopeViolation,
            message: format!("当前模式禁止连接本地回环云端 API `{trimmed}`"),
            hint: "请使用官方 HTTPS 地址 `https://api.wpmmcc.dev`，或在开发者模式下显式启用自定义 API 开关。".to_string(),
            retryable: false,
        });
    }
    if !allow_custom_api_url {
        return Err(CommandError {
            code: ErrorCode::AuthScopeViolation,
            message: format!(
                "默认仅放行官方 HTTPS 云端 API（{OFFICIAL_CLOUD_API_BASE_URL}），已拒绝非官方地址 `{trimmed}`"
            ),
            hint: "如需连接自建或自定义 HTTPS 实例，请显式启用 allow_custom_api_url 并确认目标地址。"
                .to_string(),
            retryable: false,
        });
    }
    if parsed.scheme() != "https" {
        return Err(CommandError {
            code: ErrorCode::AuthScopeViolation,
            message: format!(
                "自定义云端 API 地址 `{trimmed}` 必须使用 HTTPS 协议，拒绝明文 HTTP 登录"
            ),
            hint: "请将自定义云端 API 切换为有效的 HTTPS 端点。".to_string(),
            retryable: false,
        });
    }
    Ok(trimmed.to_string())
}

fn validate_cloud_api_url(raw: &str, allow_custom_api_url: bool) -> Result<String, CommandError> {
    let allow_loopback_dev = cfg!(test)
        || cfg!(debug_assertions)
        || std::env::var("WPMMCC_ALLOW_LOCAL_API_URL").ok().as_deref() == Some("1");
    validate_cloud_api_url_with_policy(raw, allow_custom_api_url, allow_loopback_dev)
}

fn local_sync_tombstones_path(project_root: &Path) -> PathBuf {
    project_root.join(".wpmmcc-dev/sync-tombstones.json")
}

fn sync_tombstones_path(project_root: &Path, clean_proj_id: &str) -> PathBuf {
    project_root
        .join(".wpmmcc-dev")
        .join(format!("sync-tombstones-{clean_proj_id}.json"))
}

fn prune_p2p_pull_cache(cache_dir: &Path, max_age_secs: u64, max_total_bytes: u64) {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let mut kept: Vec<(PathBuf, std::time::SystemTime, u64)> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let modified = meta.modified().unwrap_or(now);
        let expired = now
            .duration_since(modified)
            .map(|d| d.as_secs() > max_age_secs)
            .unwrap_or(false);
        if expired {
            let _ = fs::remove_file(&p);
        } else {
            kept.push((p, modified, meta.len()));
        }
    }
    let mut total: u64 = kept.iter().map(|(_, _, sz)| *sz).sum();
    if total > max_total_bytes {
        kept.sort_by_key(|(_, m, _)| *m);
        for (p, _, sz) in kept {
            if total <= max_total_bytes {
                break;
            }
            if fs::remove_file(&p).is_ok() {
                total = total.saturating_sub(sz);
            }
        }
    }
}

/// A11: Ensure `.wpmmcc-dev/.gitignore` excludes local-only transient/recovery/sync state files.
fn ensure_wpmmcc_dev_gitignore(project_root: &Path) -> std::io::Result<()> {
    let dot_dir = project_root.join(".wpmmcc-dev");
    fs::create_dir_all(&dot_dir)?;
    let gi_path = dot_dir.join(".gitignore");
    let content = "\
# Managed by wpmmcc-dev (local-only runtime, recovery, and sync metadata)
checkpoints/
write.lock
restore-in-progress.json
needs-recovery.json
sync-baseline*.json
sync-tombstones*.json
prepare-pending.json
prepare-fingerprint.json
worktrees/
pids/
logs/
artifacts/
";
    sandbox::atomic_write_str(&gi_path, content)
}

/// B1 / B2: Render project `AGENTS.md` with preview telemetry, external browser MCP, and `manage_operation` guidance.
fn render_project_agents_md(project_name: &str, profile: ProjectProfile) -> String {
    let base = wpmmcc_pm_engine::render_agents_md(project_name, profile, None);
    format!(
        "{base}\n\
         ## 运行遥测、浏览器验证与长耗时操作规范\n\
         - `get_project_brief` 与 `env_control(action=\"status\")` 会返回 `preview_telemetry`（本地 `preview-proxy` 捕获的浏览器 `console_error` / `window_error` / `unhandled_rejection` / 失败 `fetch` 遥测摘要）。\n\
         - **wpmmcc-dev 不内置浏览器自动化引擎**：如需交互点击、截图或端到端 DOM 验证，请使用外部 Agent 自带的浏览器 MCP（如 Playwright / Chrome DevTools MCP）访问本地预览地址，切勿尝试在控制面中启动无头浏览器。\n\
         - 遇到长耗时操作（如 `env_control(prepare|up)`、`prepare_release_artifacts`）返回 `pending: true` 与 `operation_id` 时，请调用 `manage_operation(action=\"wait\", operation_id=\"...\")`（单次最多等待 45 秒）或 `action=\"get\"` / `action=\"cancel\"` 继续跟进，切勿重复盲目重发。\n"
    )
}

/// B1 / B2: Render project `.agents/skills/wpmmcc-workflow/SKILL.md` with preview telemetry & `manage_operation` steps.
fn render_project_skill_md() -> String {
    let base = wpmmcc_pm_engine::render_default_skill_md();
    format!(
        "{base}\
         6. 排查前端/预览异常时先读取 `get_project_brief` 或 `env_control(status)` 中的 `preview_telemetry`；若需页面交互验证请使用自身外部浏览器 MCP（wpmmcc-dev 不内置 CDP）。\n\
         7. 若长耗时工具返回 `pending: true` + `operation_id`，请调用 `manage_operation(action=\"wait\"|\"get\"|\"cancel\", operation_id=...)` 轮询或取消。\n"
    )
}

/// I01: Invalidate all local and per-shared-project P2P sync baselines & tombstone logs after a checkpoint restore.
/// Returns the list of shared project IDs whose baselines were cleared (for best-effort rendezvous re-report).
fn invalidate_sync_baselines_after_restore(project_root: &Path) -> Vec<String> {
    let mut cleared_shared_ids = Vec::new();
    let local_base = local_sync_baseline_path(project_root);
    if local_base.exists() {
        let _ = fs::remove_file(&local_base);
    }
    let local_tomb = project_root.join(".wpmmcc-dev/sync-tombstones.json");
    if local_tomb.exists() {
        let _ = fs::remove_file(&local_tomb);
    }
    let baselines_dir = project_root.join(".wpmmcc-dev/sync-baselines");
    if baselines_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&baselines_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                    && !stem.is_empty()
                {
                    cleared_shared_ids.push(stem.to_string());
                }
                let _ = fs::remove_file(&p);
            }
        }
    }
    let dot_dir = project_root.join(".wpmmcc-dev");
    if let Ok(entries) = fs::read_dir(&dot_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Some(fname) = p.file_name().and_then(|s| s.to_str())
                && fname.starts_with("sync-tombstones-")
                && fname.ends_with(".json")
            {
                let _ = fs::remove_file(&p);
            }
        }
    }
    cleared_shared_ids
}

fn load_project(root: &Path) -> Result<WpmmccProject, CommandError> {
    let raw = fs::read_to_string(root.join("wpmmcc.json")).map_err(|e| CommandError {
        code: ErrorCode::ProjectNotFound,
        message: format!("读取 wpmmcc.json 失败: {e}"),
        hint: "请确认项目配置文件未损坏。".to_string(),
        retryable: false,
    })?;
    let project: WpmmccProject = serde_json::from_str(&raw).map_err(|e| CommandError {
        code: ErrorCode::ValidationFailed,
        message: format!("解析 wpmmcc.json 失败: {e}"),
        hint: "请检查 wpmmcc.json JSON 格式。".to_string(),
        retryable: false,
    })?;
    if project.schema_version.trim() != "1.0" {
        return Err(CommandError {
            code: ErrorCode::ValidationFailed,
            message: format!(
                "不支持的 wpmmcc.json schema_version `{}`，当前仅支持 \"1.0\"",
                project.schema_version
            ),
            hint: "请升级 wpmmcc-dev 或将 wpmmcc.json 中的 schema_version 修正为 \"1.0\"。"
                .to_string(),
            retryable: false,
        });
    }
    Ok(project)
}

fn read_json_optional<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_dir_json<T: for<'de> Deserialize<'de>>(dir: &Path) -> Vec<T> {
    let Ok(entries) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json")
            && let Some(item) = read_json_optional::<T>(&p)
        {
            out.push(item);
        }
    }
    out
}

fn slugify(name: &str) -> String {
    let s: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = s.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "wpmmcc-project".to_string()
    } else {
        trimmed
    }
}

fn render_workspace_toml(profile: ProjectProfile, slug: &str) -> String {
    match profile {
        ProjectProfile::Web => format!(
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web 前端服务\"\nprovider = \"mise\"\nworkdir = \".\"\nport = 18310\nhealth_url = \"https://{slug}.localhost/health\"\n\n[[services]]\nid = \"api\"\nlabel = \"后端 API 服务\"\nprovider = \"uv\"\nworkdir = \".\"\nport = 18311\n\n[[services]]\nid = \"edge\"\nlabel = \"Caddy 反代网关\"\nprovider = \"caddy\"\nworkdir = \".\"\nport = 18312\noptional = true\n"
        ),
        ProjectProfile::Script => {
            "schema_version = \"1.0\"\nprofile = \"script\"\n\n[[services]]\nid = \"worker\"\nlabel = \"Python 脚本运行时\"\nprovider = \"uv\"\nworkdir = \".\"\n"
                .to_string()
        }
        ProjectProfile::AiLlm => {
            "schema_version = \"1.0\"\nprofile = \"ai-llm\"\n\n[[services]]\nid = \"ai-app\"\nlabel = \"AI 应用运行时\"\nprovider = \"uv\"\nworkdir = \".\"\nport = 18320\n\n[[services]]\nid = \"local-llm\"\nlabel = \"Ollama 本地模型\"\nprovider = \"ollama\"\nworkdir = \".\"\nmodels = [\"qwen2.5:7b-instruct-q4_K_M\"]\noptional = true\n"
                .to_string()
        }
        ProjectProfile::Monorepo => {
            "schema_version = \"1.0\"\nprofile = \"monorepo\"\n\n[[services]]\nid = \"web\"\nlabel = \"前端应用 (Web)\"\nprovider = \"mise\"\nworkdir = \".\"\nport = 18330\n\n[[services]]\nid = \"api\"\nlabel = \"核心 API 服务\"\nprovider = \"uv\"\nworkdir = \".\"\nport = 18331\n\n[[services]]\nid = \"db\"\nlabel = \"Podman 数据库容器\"\nprovider = \"podman-compose\"\nworkdir = \".\"\nport = 18332\noptional = true\n"
                .to_string()
        }
        ProjectProfile::App => {
            "schema_version = \"1.0\"\nprofile = \"app\"\n\n[[services]]\nid = \"app\"\nlabel = \"Flutter 客户端引擎\"\nprovider = \"flutter\"\nworkdir = \".\"\n\n[[services]]\nid = \"android\"\nlabel = \"Android Gradle / ADB\"\nprovider = \"gradle-android\"\nworkdir = \".\"\noptional = true\n"
                .to_string()
        }
        ProjectProfile::Hardware => {
            "schema_version = \"1.0\"\nprofile = \"hardware\"\n\n[[services]]\nid = \"firmware\"\nlabel = \"PlatformIO 固件引擎\"\nprovider = \"platformio\"\nworkdir = \".\"\n\n[[services]]\nid = \"arduino\"\nlabel = \"Arduino CLI 工具链\"\nprovider = \"arduino-cli\"\nworkdir = \".\"\noptional = true\n"
                .to_string()
        }
    }
}

fn render_default_run_json(profile: ProjectProfile) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": "1.0",
        "targets": [
            {
                "id": "smoke_demo",
                "label": format!("{} 示例自检任务", profile.as_str()),
                "description": "无需输入参数即可直接验证环境执行能力",
                "command": "echo wpmmcc-dev smoke check ok",
                "inputs": [],
                "smoke_command": "echo ok"
            }
        ]
    }))
    .unwrap()
        + "\n"
}

fn render_constitution_md(profile: ProjectProfile, name: &str) -> String {
    wpmmcc_pm_engine::render_constitution_md(name, profile)
}

fn check_executable_in_dir(dir: &Path, bin: &str) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        for ext in ["exe", "cmd", "bat"] {
            let candidate = dir.join(format!("{bin}.{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        None
    }
}

const BRIEF_MARKDOWN_MAX_CHARS: usize = 16_384;

fn resolve_sandboxed_regular_file(root: &Path, rel_path: &str) -> Option<PathBuf> {
    let canonical_root = fs::canonicalize(root).ok()?;
    let target = sandbox::safe_join_in_sandbox(&canonical_root, rel_path).ok()?;
    let rel = target.strip_prefix(&canonical_root).ok()?;
    let mut cur = canonical_root;
    let comps: Vec<_> = rel.components().collect();
    if comps.is_empty() {
        return None;
    }
    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if idx + 1 == comps.len() {
            if !meta.file_type().is_file() {
                return None;
            }
        } else if !meta.file_type().is_dir() {
            return None;
        }
    }
    Some(cur)
}

fn read_sandboxed_markdown(root: &Path, rel_path: &str) -> Option<String> {
    let target = resolve_sandboxed_regular_file(root, rel_path)?;
    let raw = fs::read_to_string(target).ok()?;
    if raw.trim().is_empty() {
        return None;
    }
    let redacted = redact_secrets(&raw);
    Some(redacted.chars().take(BRIEF_MARKDOWN_MAX_CHARS).collect())
}

fn sanitize_agent_display_label(agent_id: Option<&str>) -> Option<String> {
    let raw = agent_id?.trim();
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '[' && *c != ']')
        .take(64)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn format_mcp_claimed_by(session_id: &str, agent_id: Option<&str>) -> String {
    if let Some(lbl) = sanitize_agent_display_label(agent_id)
        && lbl != session_id
    {
        let short_sid: String = session_id.chars().take(12).collect();
        return format!("{lbl} [{short_sid}]");
    }
    session_id.to_string()
}

fn issue_claim_owner_key(rec: &IssueRecord) -> Option<&str> {
    rec.claimed_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            rec.claimed_by
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

const BOARD_CARD_LEASE_TTL_SECS: i64 = 1800;

fn effective_board_card_lease_ttl_secs() -> i64 {
    std::env::var("WPMMCC_BOARD_CARD_LEASE_TTL_SECS")
        .or_else(|_| std::env::var("WPMMCC_ISSUE_CLAIM_LEASE_SECS"))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&v| v >= 0)
        .unwrap_or(BOARD_CARD_LEASE_TTL_SECS)
}

fn preserved_lease_expires_at_for_human_edit(card: &BoardCard) -> Option<String> {
    if let Some(exp) = card
        .lease_expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(exp.to_string());
    }
    // For legacy cards with owner_session_id but no lease_expires_at, freeze the legacy expiry
    // derived from the pre-edit updated_at so human edits never extend an Agent lease.
    if card
        .owner_session_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        && let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(card.updated_at.trim())
    {
        let legacy_exp = parsed.with_timezone(&Utc)
            + chrono::Duration::seconds(effective_board_card_lease_ttl_secs());
        return Some(legacy_exp.to_rfc3339());
    }
    None
}

fn is_board_card_lease_active(card: &BoardCard, now: chrono::DateTime<Utc>) -> bool {
    if card
        .owner_session_id
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        return false;
    }
    if let Some(exp_str) = card
        .lease_expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Ok(exp) = chrono::DateTime::parse_from_rfc3339(exp_str) else {
            return false;
        };
        return now < exp.with_timezone(&Utc);
    }
    // Legacy fallback ONLY for older on-disk cards where lease_expires_at is None AND owner_session_id is Some.
    let lease_secs = effective_board_card_lease_ttl_secs();
    if lease_secs <= 0 {
        return false;
    }
    let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(card.updated_at.trim()) else {
        return false;
    };
    let age_secs = now
        .signed_duration_since(parsed.with_timezone(&Utc))
        .num_seconds();
    age_secs < lease_secs
}

const CARD_CHANGED_FILES_LIMIT: usize = 20;
const CARD_CHANGED_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".wpmmcc-dev",
    "board",
    "issues",
    "decisions",
    "changes",
    "node_modules",
    "target",
    "releases",
];

fn is_card_changed_file_excluded(rel_posix: &str) -> bool {
    let trimmed = rel_posix.trim().trim_start_matches("./");
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains("..") {
        return true;
    }
    let mut parts = trimmed.split('/');
    let Some(first) = parts.next() else {
        return true;
    };
    if CARD_CHANGED_EXCLUDED_DIRS.contains(&first) {
        return true;
    }
    for part in parts {
        if matches!(part, ".git" | ".wpmmcc-dev" | "node_modules" | "target") {
            return true;
        }
    }
    false
}

async fn get_git_head_short_async(root: PathBuf) -> Option<String> {
    if !root.join(".git").exists() {
        return None;
    }
    let child = tokio::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .current_dir(&root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let out = tokio::time::timeout(Duration::from_secs(1), child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let rev = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !rev.is_empty() && rev.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(rev)
    } else {
        None
    }
}

const GIT_ATTRIBUTION_SCAN_LIMIT: usize = 5000;

async fn run_git_capture_bounded_bytes(
    root: &Path,
    args: &[&str],
    timeout_dur: Duration,
) -> Option<Vec<u8>> {
    let child = tokio::process::Command::new("git")
        .arg("-c")
        .arg("core.quotePath=false")
        .args(args)
        .current_dir(root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let out = tokio::time::timeout(timeout_dur, child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(out.stdout)
}

/// Parse NUL-delimited `git -c core.quotePath=false diff --name-only -z` output (`R-17`).
/// Returns `(paths, truncated)` where `truncated == true` if more than `limit` paths exist.
fn parse_git_diff_name_only_z(bytes: &[u8], limit: usize) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    for seg in bytes.split(|&b| b == 0) {
        if seg.is_empty() {
            continue;
        }
        if out.len() >= limit {
            return (out, true);
        }
        let raw = String::from_utf8_lossy(seg).replace('\\', "/");
        let clean = raw.strip_prefix("./").unwrap_or(&raw).to_string();
        if !clean.is_empty() {
            out.push(clean);
        }
    }
    (out, false)
}

type GitStatusEntry = ([u8; 2], String, Option<String>);

/// Parse NUL-delimited `git -c core.quotePath=false status --porcelain=v1 -z` output (`R-17`).
/// Properly consumes BOTH NUL-terminated paths (`dest\0orig\0`) on `R` (rename) / `C` (copy) entries,
/// and returns `(entries, truncated)` where `truncated == true` if more than `limit` entries exist.
fn parse_git_status_porcelain_v1_z(bytes: &[u8], limit: usize) -> (Vec<GitStatusEntry>, bool) {
    let mut out = Vec::new();
    let mut parts = bytes.split(|&b| b == 0);
    while let Some(rec) = parts.next() {
        if rec.is_empty() {
            continue;
        }
        if rec.len() < 4 || rec[2] != b' ' {
            continue;
        }
        let xy = [rec[0], rec[1]];
        let is_rename_or_copy = matches!(xy[0], b'R' | b'C') || matches!(xy[1], b'R' | b'C');
        let orig_path = if is_rename_or_copy {
            parts.next().map(|orig| {
                let raw = String::from_utf8_lossy(orig).replace('\\', "/");
                raw.strip_prefix("./").unwrap_or(&raw).to_string()
            })
        } else {
            None
        };
        if out.len() >= limit {
            return (out, true);
        }
        let raw = String::from_utf8_lossy(&rec[3..]).replace('\\', "/");
        let clean = raw.strip_prefix("./").unwrap_or(&raw).to_string();
        if !clean.is_empty() {
            out.push((xy, clean, orig_path));
        }
    }
    (out, false)
}

#[derive(Debug, Clone, Default)]
struct CardAttributionResult {
    changed_files: Vec<String>,
    attributed_files: Vec<String>,
    heuristic_mtime_files: Vec<String>,
    unattributed_dirty_count: u32,
    unattributed_dirty_files: Vec<String>,
    truncated: bool,
    incomplete_reason: Option<String>,
}

async fn collect_git_worktree_attributed_files(
    wt_root: &Path,
    baseline_commit: Option<&str>,
) -> (BTreeSet<String>, bool, Option<String>) {
    let mut found = BTreeSet::new();
    let mut truncated = false;
    let mut incomplete_reason: Option<String> = None;
    if !wt_root.join(".git").exists() {
        return (found, false, None);
    }
    if let Some(base) = baseline_commit
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit()))
    {
        let diff_range = format!("{base}..HEAD");
        if let Some(diff_bytes) = run_git_capture_bounded_bytes(
            wt_root,
            &["diff", "--name-only", "-z", &diff_range],
            Duration::from_secs(3),
        )
        .await
        {
            let (paths, was_trunc) =
                parse_git_diff_name_only_z(&diff_bytes, GIT_ATTRIBUTION_SCAN_LIMIT);
            if was_trunc {
                truncated = true;
            }
            for clean in paths {
                if !is_card_changed_file_excluded(&clean) {
                    found.insert(clean);
                }
            }
        }
    }
    if let Some(status_bytes) = run_git_capture_bounded_bytes(
        wt_root,
        &["status", "--porcelain=v1", "-z", "-uall"],
        Duration::from_secs(3),
    )
    .await
    {
        let (entries, was_trunc) =
            parse_git_status_porcelain_v1_z(&status_bytes, GIT_ATTRIBUTION_SCAN_LIMIT);
        if was_trunc {
            truncated = true;
        }
        for (_xy, clean, _orig) in entries {
            if !is_card_changed_file_excluded(&clean) {
                found.insert(clean);
            }
        }
    } else {
        truncated = true;
        incomplete_reason = Some(
            "读取工作树 Git 状态超时或失败，卡片文件归属可能不完整".to_string(),
        );
    }
    (found, truncated, incomplete_reason)
}

async fn collect_card_changed_files_async(
    root: PathBuf,
    card_id: Option<String>,
    created_at: Option<String>,
    baseline_commit: Option<String>,
    agent_worktree_path: Option<PathBuf>,
) -> CardAttributionResult {
    let threshold: Option<SystemTime> = created_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|dt| {
            let secs = dt.timestamp().max(0) as u64;
            let adjusted = secs.saturating_sub(2);
            SystemTime::UNIX_EPOCH + Duration::from_secs(adjusted)
        });

    // 1. Check verified isolated worktree attribution (either `root` itself is a card worktree,
    //    `AgentRun.worktree_path`, or `<root>/.wpmmcc-dev/worktrees/<card_id>`).
    let root_wt_ctx = detect_card_worktree_context(&root);
    let verified_wt_dir: Option<PathBuf> = if let Some((ref wt_cid, _)) = root_wt_ctx
        && card_id.as_deref().is_none_or(|cid| cid == wt_cid)
    {
        Some(root.clone())
    } else if let Some(ref wt_p) = agent_worktree_path
        && wt_p.is_dir()
    {
        Some(wt_p.clone())
    } else if let Some(ref cid) = card_id {
        let cand = root.join(".wpmmcc-dev/worktrees").join(cid);
        if cand.is_dir() { Some(cand) } else { None }
    } else {
        None
    };

    let (attributed_set, mut truncated, mut incomplete_reason) =
        if let Some(ref wt_dir) = verified_wt_dir {
            collect_git_worktree_attributed_files(wt_dir, baseline_commit.as_deref()).await
        } else {
            (BTreeSet::new(), false, None)
        };

    // If `root` itself IS the isolated card worktree, all worktree changes are verified attributed.
    if verified_wt_dir.as_ref().is_some_and(|w| w == &root) {
        if attributed_set.len() > CARD_CHANGED_FILES_LIMIT {
            truncated = true;
        }
        let attributed_files: Vec<String> = attributed_set
            .into_iter()
            .take(CARD_CHANGED_FILES_LIMIT)
            .collect();
        return CardAttributionResult {
            changed_files: attributed_files.clone(),
            attributed_files,
            heuristic_mtime_files: Vec::new(),
            unattributed_dirty_count: 0,
            unattributed_dirty_files: Vec::new(),
            truncated,
            incomplete_reason,
        };
    }

    // 2. Main-repo attribution: `mtime`-windowed heuristic goes strictly to `heuristic_mtime_files`
    //    (NEVER labeled as verified `attributed_files`); older dirty files go to `unattributed_dirty_*`.
    let mut heuristic_set = BTreeSet::new();
    let mut unattributed_dirty_files = Vec::new();
    let mut unattributed_dirty_count = 0u32;

    if root.join(".git").exists() {
        if let Some(base) = baseline_commit
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit()))
        {
            let diff_range = format!("{base}..HEAD");
            if let Some(diff_bytes) = run_git_capture_bounded_bytes(
                &root,
                &["diff", "--name-only", "-z", &diff_range],
                Duration::from_secs(3),
            )
            .await
            {
                let (paths, was_trunc) =
                    parse_git_diff_name_only_z(&diff_bytes, GIT_ATTRIBUTION_SCAN_LIMIT);
                if was_trunc {
                    truncated = true;
                }
                for clean in paths {
                    if !is_card_changed_file_excluded(&clean) && !attributed_set.contains(&clean) {
                        heuristic_set.insert(clean);
                    }
                }
            }
        }

        if let Some(status_bytes) = run_git_capture_bounded_bytes(
            &root,
            &["status", "--porcelain=v1", "-z", "-uall"],
            Duration::from_secs(3),
        )
        .await
        {
            let root_for_meta = root.clone();
            let heuristic_clone = heuristic_set.clone();
            let attributed_clone = attributed_set.clone();
            let analyzed = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::task::spawn_blocking(move || {
                    let mut found_heuristic = heuristic_clone;
                    let mut unattr_count = 0u32;
                    let mut unattr_files = BTreeSet::new();
                    let (entries, was_trunc) = parse_git_status_porcelain_v1_z(
                        &status_bytes,
                        GIT_ATTRIBUTION_SCAN_LIMIT,
                    );

                    for (xy, clean, _orig) in entries {
                        if is_card_changed_file_excluded(&clean)
                            || attributed_clone.contains(&clean)
                            || found_heuristic.contains(&clean)
                        {
                            continue;
                        }
                        let abs_path = root_for_meta.join(&clean);
                        match fs::metadata(&abs_path).and_then(|m| m.modified()) {
                            Ok(mtime) => {
                                let within_card_window = match threshold {
                                    Some(t) => mtime >= t,
                                    None => true,
                                };
                                if within_card_window {
                                    found_heuristic.insert(clean);
                                } else {
                                    unattr_count = unattr_count.saturating_add(1);
                                    if unattr_files.len() < CARD_CHANGED_FILES_LIMIT {
                                        unattr_files.insert(clean);
                                    }
                                }
                            }
                            Err(_) => {
                                // Deleted file (no longer on disk) -> heuristic deleted after creation.
                                if xy[0] == b'D' || xy[1] == b'D' {
                                    found_heuristic.insert(clean);
                                }
                            }
                        }
                    }

                    (found_heuristic, unattr_count, unattr_files, was_trunc)
                }),
            )
            .await;

            match analyzed {
                Ok(Ok((h, uc, uf, was_trunc))) => {
                    heuristic_set = h;
                    unattributed_dirty_count = uc;
                    unattributed_dirty_files = uf.into_iter().collect();
                    if was_trunc {
                        truncated = true;
                    }
                }
                _ => {
                    truncated = true;
                    if incomplete_reason.is_none() {
                        incomplete_reason = Some(
                            "分析 Git 变更文件元数据超时，卡片文件归属可能不完整".to_string(),
                        );
                    }
                }
            }
        } else {
            truncated = true;
            if incomplete_reason.is_none() {
                incomplete_reason = Some(
                    "读取 Git 状态超时或失败，卡片文件归属可能不完整".to_string(),
                );
            }
        }
    } else {
        let walk_res = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::task::spawn_blocking(move || {
                let mut found = BTreeSet::new();

                fn walk_modified_files(
                    root: &Path,
                    dir: &Path,
                    threshold: Option<SystemTime>,
                    out: &mut BTreeSet<String>,
                ) {
                    if out.len() >= CARD_CHANGED_FILES_LIMIT {
                        return;
                    }
                    let Ok(entries) = fs::read_dir(dir) else {
                        return;
                    };
                    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                    paths.sort();
                    for p in paths {
                        if out.len() >= CARD_CHANGED_FILES_LIMIT {
                            break;
                        }
                        let Ok(meta) = fs::symlink_metadata(&p) else {
                            continue;
                        };
                        if meta.file_type().is_symlink() {
                            continue;
                        }
                        let Ok(rel) = p.strip_prefix(root) else {
                            continue;
                        };
                        let rel_posix = rel.to_string_lossy().replace('\\', "/");
                        if is_card_changed_file_excluded(&rel_posix) {
                            continue;
                        }
                        if meta.file_type().is_dir() {
                            walk_modified_files(root, &p, threshold, out);
                        } else if meta.file_type().is_file() {
                            let matches_time = match (threshold, meta.modified().ok()) {
                                (Some(t), Some(m)) => m >= t,
                                (None, _) => true,
                                (Some(_), None) => false,
                            };
                            if matches_time {
                                out.insert(rel_posix);
                            }
                        }
                    }
                }

                walk_modified_files(&root, &root, threshold, &mut found);
                found
            }),
        )
        .await;

        if let Ok(Ok(found)) = walk_res {
            for item in found {
                if !attributed_set.contains(&item) {
                    heuristic_set.insert(item);
                }
            }
        }
    }

    if attributed_set.len() > CARD_CHANGED_FILES_LIMIT
        || heuristic_set.len() > CARD_CHANGED_FILES_LIMIT
    {
        truncated = true;
    }
    let attributed_files: Vec<String> = attributed_set
        .into_iter()
        .take(CARD_CHANGED_FILES_LIMIT)
        .collect();
    let heuristic_mtime_files: Vec<String> = heuristic_set
        .into_iter()
        .take(CARD_CHANGED_FILES_LIMIT)
        .collect();
    let mut changed_files = Vec::new();
    let mut seen = BTreeSet::new();
    for f in attributed_files.iter().chain(heuristic_mtime_files.iter()) {
        if changed_files.len() >= CARD_CHANGED_FILES_LIMIT {
            truncated = true;
            break;
        }
        if seen.insert(f.clone()) {
            changed_files.push(f.clone());
        }
    }

    CardAttributionResult {
        changed_files,
        attributed_files,
        heuristic_mtime_files,
        unattributed_dirty_count,
        unattributed_dirty_files,
        truncated,
        incomplete_reason,
    }
}

fn preflight_advisory_warnings(
    report: &wpmmcc_protocol::ReleasePreflightReport,
) -> Vec<AdvisoryWarning> {
    report
        .findings
        .iter()
        .filter(|f| f.severity == "warning")
        .map(|f| AdvisoryWarning {
            code: f.rule.clone(),
            message: if f.file.is_empty() {
                f.message.clone()
            } else {
                format!("{}: {}", f.file, f.message)
            },
        })
        .collect()
}

fn is_strict_release_gate(explicit_strict: bool) -> bool {
    explicit_strict
        || std::env::var("WPMMCC_STRICT_RELEASE_GATE")
            .ok()
            .is_some_and(|v| v.trim() == "1")
}

fn strict_release_gate_err(report: &wpmmcc_protocol::ReleasePreflightReport) -> CommandError {
    let rules: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.severity == "warning")
        .map(|f| format!("{}({})", f.rule, f.file))
        .take(5)
        .collect();
    CommandError {
        code: ErrorCode::InvalidParams,
        message: format!(
            "严格发版门禁拦截：发现 {} 项未关闭告警（{}），请先完成验收并关闭未决问题后再发布",
            report.warning_count,
            rules.join(", ")
        ),
        hint: "请先完成所有看板卡片验收、关闭未决 Issue 并清理预检告警，或取消 --strict / WPMMCC_STRICT_RELEASE_GATE=1 后重试。".to_string(),
        retryable: false,
    }
}

const MCP_HANDSHAKE_NEG_CACHE_TTL: Duration = Duration::from_secs(5);

async fn verify_mcp_binary_handshake(mcp_bin: &Path, extra_args: &[String]) -> bool {
    verify_mcp_binary_handshake_with_neg_ttl(mcp_bin, extra_args, MCP_HANDSHAKE_NEG_CACHE_TTL).await
}

async fn verify_mcp_binary_handshake_with_neg_ttl(
    mcp_bin: &Path,
    extra_args: &[String],
    neg_ttl: Duration,
) -> bool {
    type CacheKey = (PathBuf, Vec<String>, Option<SystemTime>);
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, (bool, Instant)>>> = OnceLock::new();

    if !mcp_bin.is_file() {
        return false;
    }
    let mtime = fs::metadata(mcp_bin).ok().and_then(|m| m.modified().ok());
    let key = (mcp_bin.to_path_buf(), extra_args.to_vec(), mtime);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(&(cached_ok, cached_at)) = guard.get(&key)
    {
        if cached_ok {
            return true;
        }
        if cached_at.elapsed() < neg_ttl {
            return false;
        }
    }

    let ok = match tokio::process::Command::new(mcp_bin)
        .args(extra_args)
        .arg("--self-check")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => match tokio::time::timeout(Duration::from_secs(15), child.wait_with_output()).await
        {
            Ok(Ok(out)) if out.status.success() => {
                let expected_mcp_tools: u64 = wpmmcc_protocol::ALL_COMMAND_DESCRIPTORS
                    .iter()
                    .filter(|d| d.permission != PermissionLevel::L3HumanOnly)
                    .filter_map(|d| d.mcp_tool_name)
                    .collect::<BTreeSet<_>>()
                    .len() as u64;
                serde_json::from_slice::<serde_json::Value>(&out.stdout)
                    .ok()
                    .is_some_and(|val| {
                        val["ok"].as_bool() == Some(true)
                            && val["l3_exposed"].as_bool() != Some(true)
                            && val["tool_count"].as_u64() == Some(expected_mcp_tools)
                    })
            }
            _ => false,
        },
        Err(_) => false,
    };

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(key, (ok, Instant::now()));
    }
    ok
}

fn clean_optional_str(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn normalize_legacy_checklist_steps(checklist: &mut [ChecklistItem]) {
    let mut seen = std::collections::BTreeSet::new();
    let has_dup_or_zero = checklist.iter().any(|c| c.step == 0 || !seen.insert(c.step));
    if !has_dup_or_zero {
        return;
    }
    let mut next_step = checklist
        .iter()
        .map(|c| c.step)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
        .max(1);
    let mut used = std::collections::BTreeSet::new();
    for item in checklist.iter_mut() {
        if item.step == 0 || !used.insert(item.step) {
            while !used.insert(next_step) {
                next_step = next_step.saturating_add(1);
            }
            item.step = next_step;
            next_step = next_step.saturating_add(1);
        }
    }
}

const ISSUE_CLAIM_LEASE_SECS: i64 = 1800;

fn effective_issue_claim_lease_secs() -> i64 {
    std::env::var("WPMMCC_ISSUE_CLAIM_LEASE_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&v| v >= 0)
        .unwrap_or(ISSUE_CLAIM_LEASE_SECS)
}

fn is_claim_lease_active(rec: &IssueRecord, now: chrono::DateTime<Utc>) -> bool {
    is_claim_lease_active_with_ttl(rec, now, effective_issue_claim_lease_secs())
}

fn is_claim_lease_active_with_ttl(
    rec: &IssueRecord,
    now: chrono::DateTime<Utc>,
    lease_secs: i64,
) -> bool {
    if issue_claim_owner_key(rec).is_none() {
        return false;
    }
    match rec.status {
        IssueStatus::ReadyForRetest => true,
        IssueStatus::InProgress => {
            if lease_secs <= 0 {
                return false;
            }
            let ts_str = rec
                .claimed_at
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(rec.updated_at.as_str());
            let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(ts_str) else {
                return false;
            };
            let age_secs = now
                .signed_duration_since(parsed.with_timezone(&Utc))
                .num_seconds();
            age_secs < lease_secs
        }
        _ => false,
    }
}

const P2P_MEMBER_CACHE_TTL_SECS: i64 = 900;

fn effective_p2p_cache_ttl_secs() -> i64 {
    std::env::var("WPMMCC_P2P_MEMBER_CACHE_TTL_SECS")
        .or_else(|_| std::env::var("WPMMCC_P2P_CACHE_TTL_SECS"))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&v| v >= 0)
        .unwrap_or(P2P_MEMBER_CACHE_TTL_SECS)
}

fn is_p2p_member_cache_fresh(
    updated_at: &str,
    now: chrono::DateTime<Utc>,
    ttl_secs: i64,
) -> bool {
    if ttl_secs <= 0 {
        return false;
    }
    let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(updated_at.trim()) else {
        return false;
    };
    let age = now.signed_duration_since(parsed.with_timezone(&Utc));
    age >= chrono::Duration::zero() && age <= chrono::Duration::seconds(ttl_secs)
}

fn ok_json<T: Serialize>(
    command_id: &str,
    project_id: Option<String>,
    data: &T,
    warnings: Vec<AdvisoryWarning>,
    started: Instant,
) -> CommandEnvelope<serde_json::Value> {
    CommandEnvelope::success(
        command_id,
        project_id,
        serde_json::to_value(data).unwrap_or(serde_json::Value::Null),
        warnings,
        meta_elapsed(started),
    )
}

fn meta_elapsed(started: Instant) -> ResponseMeta {
    ResponseMeta {
        duration_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
        ..ResponseMeta::default()
    }
}

fn read_change_deltas(root: &Path) -> Vec<ChangeDeltaCard> {
    let Ok(entries) = fs::read_dir(root.join("changes")) else {
        return vec![];
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path().join("delta.json");
        if let Some(item) = read_json_optional::<ChangeDeltaCard>(&p) {
            out.push(item);
        }
    }
    out
}

fn is_mutating_command_id(command_id: &str) -> bool {
    matches!(
        command_id,
        "project.init"
            | "project.reindex"
            | "project.delete"
            | "spec.propose"
            | "spec.freeze"
            | "change.delta.create"
            | "decision.create"
            | "decision.resolve"
            | "board.upsert"
            | "board.checklist.toggle"
            | "board.complete"
            | "board.release_lease"
            | "test.submit"
            | "issue.create"
            | "issue.claim"
            | "issue.resolve"
            | "issue.verify"
            | "asset.upsert"
            | "secret.set"
            | "vcs.checkpoint.create"
            | "vcs.checkpoint.restore"
            | "release.prepare"
            | "release.export"
            | "template.import"
            | "template.upgrade"
            | "template.upgrade_with_migrations"
            | "template.adopt"
            | "template.instantiate.official"
            | "hw.storage.migrate"
            | "runtime.install"
            | "cloud.login"
            | "cloud.logout"
            | "cloud.template.install"
            | "p2p.sync.apply"
            | "p2p.net.pull"
            | "p2p.assist.propose"
            | "p2p.assist.approve"
    )
}

const DIAGNOSTICS_LOG_DIR_CAP_BYTES: usize = 96 * 1024;
const DIAGNOSTICS_LOG_FILE_CAP_BYTES: usize = 16 * 1024;
const DIAGNOSTICS_LOG_HEAD_BYTES: usize = 4 * 1024;
const DIAGNOSTICS_LOG_TAIL_BYTES: usize = 12 * 1024;
const DIAGNOSTICS_LOG_FULL_READ_LIMIT: u64 = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiagnosticsLogEntryMeta {
    source: String,
    file: String,
    original_bytes: u64,
    included_bytes: usize,
    truncated: bool,
    priority: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DiagnosticsLogsManifest {
    included: Vec<DiagnosticsLogEntryMeta>,
    truncated: Vec<DiagnosticsLogEntryMeta>,
    omitted: Vec<DiagnosticsLogEntryMeta>,
}

impl DiagnosticsLogsManifest {
    fn extend_from(&mut self, other: Self) {
        self.included.extend(other.included);
        self.truncated.extend(other.truncated);
        self.omitted.extend(other.omitted);
    }
}

struct PrioritizedLogsCollection {
    combined_text: String,
    manifest: DiagnosticsLogsManifest,
    redacted_files: u32,
}

fn contains_log_error_marker(text: &str) -> bool {
    text.contains("ERROR")
        || text.contains("FATAL")
        || text.contains("panic")
        || text.contains("Traceback")
        || text.contains("exit_code")
}

fn is_priority_log_name(rel_name: &str) -> bool {
    let fname = rel_name
        .rsplit('/')
        .next()
        .unwrap_or(rel_name)
        .to_ascii_lowercase();
    fname.starts_with("run-")
        || fname.starts_with("exec-")
        || fname.starts_with("service-")
        || fname.starts_with("desktop-shell.log")
}

/// Read file content safely (bounding huge files to 64 KiB head + 64 KiB tail so we never OOM).
/// A10: Reads wider overlap windows (+4 KiB margin) and redacts secrets BEFORE trimming to the
/// 64 KiB boundary so secrets straddling the cut boundary are never bisected unredacted!
/// Returns `(redacted_text, was_redacted, was_pre_windowed)`.
fn read_and_redact_log_bounded(path: &Path, original_bytes: u64) -> Option<(String, bool, bool)> {
    if original_bytes <= DIAGNOSTICS_LOG_FULL_READ_LIMIT {
        let raw_bytes = fs::read(path).ok()?;
        let raw = String::from_utf8_lossy(&raw_bytes).into_owned();
        let redacted = redact_secrets(&raw);
        let was_redacted = redacted != raw;
        return Some((redacted, was_redacted, false));
    }

    let mut f = fs::File::open(path).ok()?;
    let target_window = 64 * 1024usize;
    let overlap_margin = 4 * 1024usize;
    let read_window = target_window + overlap_margin;

    let mut head_buf = vec![0u8; read_window];
    let n_head = f.read(&mut head_buf).ok()?;
    head_buf.truncate(n_head);

    let tail_offset = original_bytes.saturating_sub(read_window as u64);
    f.seek(SeekFrom::Start(tail_offset)).ok()?;
    let mut tail_buf = Vec::new();
    f.read_to_end(&mut tail_buf).ok()?;

    let head_raw = String::from_utf8_lossy(&head_buf).into_owned();
    let tail_raw = String::from_utf8_lossy(&tail_buf).into_owned();
    // Redact the full wider overlap windows FIRST before trimming!
    let head_clean_full = redact_secrets(&head_raw);
    let tail_clean_full = redact_secrets(&tail_raw);
    let was_redacted = head_clean_full != head_raw || tail_clean_full != tail_raw;

    let head_trimmed = if head_clean_full.len() > target_window {
        let mut end = target_window.min(head_clean_full.len());
        while end > 0 && !head_clean_full.is_char_boundary(end) {
            end -= 1;
        }
        // Prefer cutting on a newline inside the last 4 KiB to avoid splitting a redacted token.
        let cut = head_clean_full[..end]
            .rfind('\n')
            .filter(|&nl| end.saturating_sub(nl) <= overlap_margin)
            .unwrap_or(end);
        &head_clean_full[..cut]
    } else {
        head_clean_full.as_str()
    };

    let tail_trimmed = if tail_clean_full.len() > target_window {
        let mut start = tail_clean_full.len().saturating_sub(target_window);
        while start < tail_clean_full.len() && !tail_clean_full.is_char_boundary(start) {
            start += 1;
        }
        let cut = tail_clean_full[start..]
            .find('\n')
            .filter(|&off| off <= overlap_margin)
            .map(|off| start + off + 1)
            .unwrap_or(start);
        &tail_clean_full[cut..]
    } else {
        tail_clean_full.as_str()
    };

    let combined = format!("{head_trimmed}\n{tail_trimmed}");
    Some((combined, was_redacted, true))
}

fn truncate_head_tail_utf8(
    redacted: &str,
    original_bytes: u64,
    was_pre_windowed: bool,
    head_cap: usize,
    tail_cap: usize,
) -> (String, bool) {
    let per_file_cap = head_cap.saturating_add(tail_cap);
    if !was_pre_windowed && redacted.len() <= per_file_cap {
        return (redacted.to_string(), false);
    }

    let mut head_end = head_cap.min(redacted.len());
    while head_end > 0 && !redacted.is_char_boundary(head_end) {
        head_end -= 1;
    }

    let mut tail_start = redacted.len().saturating_sub(tail_cap).max(head_end);
    while tail_start < redacted.len() && !redacted.is_char_boundary(tail_start) {
        tail_start += 1;
    }

    let omitted_bytes: u64 = if was_pre_windowed {
        let kept = (head_end + (redacted.len() - tail_start)) as u64;
        original_bytes.saturating_sub(kept)
    } else {
        tail_start.saturating_sub(head_end) as u64
    };

    if omitted_bytes == 0 && !was_pre_windowed {
        return (redacted.to_string(), false);
    }

    let out = format!(
        "{}\n... [TRUNCATED {} BYTES] ...\n{}",
        &redacted[..head_end],
        omitted_bytes,
        &redacted[tail_start..]
    );
    (out, true)
}

fn collect_prioritized_logs_capped(
    dir: &Path,
    source: &str,
    max_total_bytes: usize,
    per_file_cap: usize,
) -> PrioritizedLogsCollection {
    struct LogCandidate {
        is_priority: bool,
        mtime: SystemTime,
        size: u64,
        rel_name: String,
        redacted: String,
        was_redacted: bool,
        was_pre_windowed: bool,
    }

    fn walk_logs(base: &Path, cur: &Path, depth: usize, out: &mut Vec<(String, PathBuf, SystemTime, u64)>) {
        if depth > 4 {
            return;
        }
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                walk_logs(base, &path, depth + 1, out);
            } else if meta.file_type().is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                out.push((rel, path, mtime, meta.len()));
            }
        }
    }

    let mut raw_files = Vec::new();
    if dir.is_dir() {
        walk_logs(dir, dir, 0, &mut raw_files);
    }

    let mut candidates = Vec::with_capacity(raw_files.len());
    for (rel_name, path, mtime, size) in raw_files {
        let Some((redacted, was_redacted, was_pre_windowed)) =
            read_and_redact_log_bounded(&path, size)
        else {
            continue;
        };
        let is_priority = is_priority_log_name(&rel_name) || contains_log_error_marker(&redacted);
        candidates.push(LogCandidate {
            is_priority,
            mtime,
            size,
            rel_name,
            redacted,
            was_redacted,
            was_pre_windowed,
        });
    }

    // IL-05: Sort by (mtime descending, is_priority descending) so newest & active error logs come first!
    candidates.sort_by(|a, b| {
        b.mtime
            .cmp(&a.mtime)
            .then_with(|| b.is_priority.cmp(&a.is_priority))
            .then_with(|| a.rel_name.cmp(&b.rel_name))
    });

    let head_cap = DIAGNOSTICS_LOG_HEAD_BYTES.min(per_file_cap / 4);
    let tail_cap = per_file_cap.saturating_sub(head_cap).min(DIAGNOSTICS_LOG_TAIL_BYTES);

    let mut combined_text = String::new();
    let mut manifest = DiagnosticsLogsManifest::default();
    let mut redacted_files = 0u32;

    for cand in candidates {
        let header = format!("=== {} ===\n", cand.rel_name);
        let remaining_budget = max_total_bytes.saturating_sub(combined_text.len());
        if remaining_budget <= header.len().saturating_add(128) {
            manifest.omitted.push(DiagnosticsLogEntryMeta {
                source: source.to_string(),
                file: cand.rel_name,
                original_bytes: cand.size,
                included_bytes: 0,
                truncated: false,
                priority: cand.is_priority,
            });
            continue;
        }

        let content_budget = remaining_budget.saturating_sub(header.len() + 1);
        let (body, was_truncated) = if content_budget >= per_file_cap {
            truncate_head_tail_utf8(
                &cand.redacted,
                cand.size,
                cand.was_pre_windowed,
                head_cap,
                tail_cap,
            )
        } else {
            let marker_reserve = 64usize;
            let usable = content_budget.saturating_sub(marker_reserve);
            if usable < 64 {
                manifest.omitted.push(DiagnosticsLogEntryMeta {
                    source: source.to_string(),
                    file: cand.rel_name,
                    original_bytes: cand.size,
                    included_bytes: 0,
                    truncated: false,
                    priority: cand.is_priority,
                });
                continue;
            }
            let h = usable / 4;
            let t = usable.saturating_sub(h);
            truncate_head_tail_utf8(&cand.redacted, cand.size, cand.was_pre_windowed, h, t)
        };

        if cand.was_redacted {
            redacted_files = redacted_files.saturating_add(1);
        }

        combined_text.push_str(&header);
        combined_text.push_str(&body);
        if !body.ends_with('\n') {
            combined_text.push('\n');
        }

        let meta = DiagnosticsLogEntryMeta {
            source: source.to_string(),
            file: cand.rel_name,
            original_bytes: cand.size,
            included_bytes: body.len(),
            truncated: was_truncated,
            priority: cand.is_priority,
        };
        if was_truncated {
            manifest.truncated.push(meta.clone());
        }
        manifest.included.push(meta);
    }

    PrioritizedLogsCollection {
        combined_text,
        manifest,
        redacted_files,
    }
}

fn p2p_err_to_cmd_err(err: P2pError) -> CommandError {
    match err {
        P2pError::Security(msg) => CommandError {
            code: ErrorCode::GuardrailPathOutOfSandbox,
            message: msg,
            hint: "远程协助与同步包严格禁止路径越界或触碰 .env/钥匙串明文。".to_string(),
            retryable: false,
        },
        P2pError::QuotaExhausted(msg) => CommandError {
            code: ErrorCode::EnvUnavailable,
            message: msg,
            hint: "中转流量配额不足或单次预留已耗尽，请在官网查看/加购流量包或改用直连模式。"
                .to_string(),
            retryable: true,
        },
        P2pError::InvalidParam(msg) | P2pError::SyncBundle(msg) => invalid_params(&msg),
        P2pError::Pm(e) => pm_err_to_cmd_err(e),
        other => internal_err(&other.to_string()),
    }
}

fn git_remote_get(root: &Path, name: &str) -> Result<serde_json::Value, PmError> {
    let remote = name.trim();
    if remote.is_empty() {
        return Err(PmError::InvalidParam("remote 名称不能为空".to_string()));
    }
    let out = std::process::Command::new("git")
        .args(["-C", &root.display().to_string(), "remote", "get-url", remote])
        .output()
        .map_err(|e| PmError::CommandFailed(format!("git remote get-url 失败: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Ok(serde_json::json!({
            "name": remote,
            "url": null,
            "configured": false,
            "detail": stderr.trim(),
        }));
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(serde_json::json!({
        "name": remote,
        "url": url,
        "configured": true,
    }))
}

fn git_remote_set(root: &Path, name: &str, url: &str) -> Result<serde_json::Value, PmError> {
    let remote = name.trim();
    let url = url.trim();
    if remote.is_empty() || url.is_empty() {
        return Err(PmError::InvalidParam(
            "remote 名称与 URL 均不能为空".to_string(),
        ));
    }
    if !(url.starts_with("https://")
        || url.starts_with("http://")
        || url.starts_with("git@")
        || url.starts_with("ssh://"))
    {
        return Err(PmError::InvalidParam(
            "仅支持 http(s)/git@/ssh:// remote URL".to_string(),
        ));
    }
    // Ensure we are inside a git work tree (or init soft? — require existing .git)
    if !root.join(".git").exists() {
        return Err(PmError::InvalidParam(
            "项目目录不是 Git 仓库（缺少 .git）；请先 git init 或 clone".to_string(),
        ));
    }
    let existing = std::process::Command::new("git")
        .args(["-C", &root.display().to_string(), "remote", "get-url", remote])
        .output();
    let has_remote = existing
        .as_ref()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let mut cmd = std::process::Command::new("git");
    cmd.args(["-C", &root.display().to_string(), "remote"]);
    if has_remote {
        cmd.args(["set-url", remote, url]);
    } else {
        cmd.args(["add", remote, url]);
    }
    let out = cmd
        .output()
        .map_err(|e| PmError::CommandFailed(format!("git remote 写入失败: {e}")))?;
    if !out.status.success() {
        return Err(PmError::CommandFailed(format!(
            "git remote 写入失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(serde_json::json!({
        "name": remote,
        "url": url,
        "configured": true,
        "action": if has_remote { "set-url" } else { "add" },
    }))
}

fn handle_github_soft_scan(
    repo_url: Option<&str>,
    branch: Option<&str>,
    base_dir: &str,
    local_path: Option<&str>,
    dest_dir: Option<&str>,
    ensure_governance: bool,
    project_name: Option<&str>,
) -> Result<serde_json::Value, PmError> {
    let report = if let Some(local) = local_path.map(str::trim).filter(|s| !s.is_empty()) {
        detect_workspace_layout(Path::new(local), base_dir, repo_url, branch)
    } else {
        let Some(url) = repo_url.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(PmError::InvalidParam(
                "github.soft_scan 需要 --url 或 --local-path".to_string(),
            ));
        };
        soft_scan_public_git(url, branch, base_dir, dest_dir.map(Path::new))?
    };

    let gov = if ensure_governance {
        let root = local_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                dest_dir
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });
        let Some(root) = root else {
            return Err(PmError::InvalidParam(
                "--ensure-governance 需要 --local-path 或 --dest-dir 指向可写检出目录".to_string(),
            ));
        };
        let name = project_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Imported Project");
        Some(ensure_missing_governance_files(
            &root,
            name,
            wpmmcc_protocol::ProjectProfile::Web,
            &report,
        )?)
    } else {
        None
    };

    Ok(serde_json::json!({
        "detection": report,
        "governance": gov,
    }))
}

fn pm_err_to_cmd_err(err: PmError) -> CommandError {
    match err {
        PmError::SecurityBlocked(msg) => CommandError {
            code: ErrorCode::GuardrailPathOutOfSandbox,
            message: msg,
            hint: "请检查归档包是否包含路径越界或危险符号链接。".to_string(),
            retryable: false,
        },
        PmError::SecretDetected(msg) => CommandError {
            code: ErrorCode::GuardrailSecretDetected,
            message: msg,
            hint: "请移除代码中的硬编码密钥后再执行打包操作。".to_string(),
            retryable: false,
        },
        PmError::KeyringUnavailable(msg) => CommandError {
            code: ErrorCode::KeyringUnavailable,
            message: msg,
            hint: "请先解锁系统钥匙串；若在无桌面/CI 环境中明确接受本地文件回退，请显式设置 WPMMCC_SECRET_BACKEND=file。"
                .to_string(),
            retryable: false,
        },
        PmError::RecoveryRequired(msg) => CommandError {
            code: ErrorCode::RecoveryRequired,
            message: msg,
            hint: "工作区处于待恢复状态，请先执行检查点恢复 (`vcs.checkpoint.restore`) 解除锁定。"
                .to_string(),
            retryable: false,
        },
        PmError::ExternalSync(msg) => CommandError {
            code: ErrorCode::EnvUnavailable,
            message: format!("外部看板同步失败: {msg}"),
            hint: "请检查外部平台 API 地址、仓库名称、访问令牌权限及网络连通性后重试。"
                .to_string(),
            retryable: true,
        },
        PmError::CommandFailed(msg) => CommandError {
            code: ErrorCode::EnvUnavailable,
            message: format!("外部工具命令执行失败: {msg}"),
            hint: "请检查本地 Git / 工具链安装状态与工作区状态后重试。".to_string(),
            retryable: false,
        },
        PmError::Storage(msg) => CommandError {
            code: ErrorCode::InternalError,
            message: format!("本地存储读写或格式校验失败: {msg}"),
            hint: "请检查本地配置文件完整性、目录权限与磁盘空间（损坏配置已保护未覆盖）。"
                .to_string(),
            retryable: false,
        },
        PmError::InvalidParam(msg) | PmError::NotFound(msg) => invalid_params(&msg),
        PmError::LockBusy(msg) => {
            let code = if msg.contains("端口") {
                ErrorCode::LeaseConflict
            } else {
                ErrorCode::ResourceBusy
            };
            CommandError {
                code,
                message: msg,
                hint: "请稍候重试。".to_string(),
                retryable: true,
            }
        }
        other => internal_err(&other.to_string()),
    }
}

const HARD_REJECTED_MCP_EXEC: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "sudo",
    "su",
    "rm",
    "del",
    "rmdir",
    "mv",
    "chmod",
    "chown",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "env",
    "printenv",
    "export",
    "dd",
    "kill",
    "pkill",
    "killall",
    "docker",
    "podman",
    "uvx",
    "pipx",
    "bunx",
    "pnpx",
];

const SAFE_TOOLCHAIN_MCP_EXEC: &[&str] = &[
    "python",
    "python3",
    "pytest",
    "uv",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "cargo",
    "rustc",
    "go",
    "php",
    "composer",
    "wp",
];

const SAFE_PYTHON_MODULES: &[&str] = &[
    "pytest",
    "unittest",
    "py_compile",
    "json.tool",
    "compileall",
];

const UV_GLOBAL_BOOL_FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "-v",
    "-vv",
    "-vvv",
    "--verbose",
    "--offline",
    "--no-progress",
    "--native-tls",
    "--no-cache",
    "-n",
    "--no-config",
    "--preview",
    "--no-preview",
    "--no-python-downloads",
];

const UV_GLOBAL_VALUE_FLAGS: &[&str] = &[
    "--directory",
    "--project",
    "--config-file",
    "--cache-dir",
    "--color",
    "--python-preference",
    "--allow-insecure-host",
];

const UV_PATH_VALUE_FLAGS: &[&str] = &[
    "--env-file",
    "--config-file",
    "--directory",
    "--project",
];

const UV_RUN_BOOL_FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "-v",
    "-vv",
    "-vvv",
    "--verbose",
    "--offline",
    "--no-progress",
    "--native-tls",
    "--no-cache",
    "-n",
    "--no-config",
    "--preview",
    "--no-preview",
    "--no-python-downloads",
    "--isolated",
    "--no-project",
    "--no-sync",
    "--locked",
    "--frozen",
    "--no-dev",
    "--all-extras",
    "--no-default-groups",
    "--all-groups",
    "--no-editable",
    "--exact",
    "--active",
    "--no-active",
    "--gui-script",
    "--refresh",
    "--no-binary",
    "--no-build",
    "--no-build-isolation",
    "--no-deps",
    "--no-env-file",
    "--managed-python",
    "--no-managed-python",
    "--show-resolution",
];

const UV_RUN_VALUE_FLAGS: &[&str] = &[
    "--with",
    "--with-editable",
    "--with-requirements",
    "--python",
    "-p",
    "--package",
    "--directory",
    "--project",
    "--env-file",
    "--index",
    "--default-index",
    "--extra-index-url",
    "--index-url",
    "-i",
    "-f",
    "--find-links",
    "--group",
    "--only-group",
    "--no-group",
    "--extra",
    "--color",
    "--cache-dir",
    "--config-file",
    "--index-strategy",
    "--keyring-provider",
    "--resolution",
    "--prerelease",
    "--fork-strategy",
    "--exclude-newer",
    "--link-mode",
    "--python-preference",
    "--python-platform",
    "--refresh-package",
    "--no-binary-package",
    "--no-build-package",
    "--allow-insecure-host",
    "--reinstall-package",
];

const JS_PKG_MGR_VALUE_FLAGS: &[&str] = &[
    "--prefix",
    "-C",
    "--dir",
    "--cwd",
    "--filter",
    "-F",
    "--workspace",
    "-w",
    "--loglevel",
    "--registry",
    "--userconfig",
];

const DANGEROUS_INLINE_EVAL_PATTERNS: &[&str] = &[
    "os.environ",
    "os.system",
    "subprocess",
    "pty",
    "shutil.rmtree",
    "os.remove",
    "os.unlink",
    "socket",
    "urllib",
    "http.client",
    "child_process",
    "process.env",
    "fs.rm",
    "shell_exec",
    "passthru",
    "proc_open",
    "popen",
    "eval(",
];

fn mcp_env_exec_blocked_err() -> CommandError {
    CommandError {
        code: ErrorCode::AuthHumanApprovalRequired,
        message: "MCP Agent 调用 env_control(exec) 被安全防火墙拦截：仅允许执行白名单内的受控构建/诊断命令"
            .to_string(),
        hint: "请改用 run.json 受控测试目标，或在 workspace.toml 的 exec_allowlist 显式声明，高危命令需由人类在桌面端执行。"
            .to_string(),
        retryable: false,
    }
}

fn parse_mcp_exec_argv(cmd: &str) -> Result<Vec<String>, ()> {
    let trimmed = cmd.trim();
    if trimmed.is_empty()
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.contains('\0')
        || trimmed.contains('`')
        || trimmed.contains("$(")
    {
        return Err(());
    }

    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = trimmed.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\' | '$' | '`') {
                        chars.next();
                        current.push(next);
                    } else {
                        current.push('\\');
                    }
                } else {
                    return Err(());
                }
            } else {
                current.push(ch);
            }
        } else {
            if matches!(ch, ';' | '|' | '&' | '>' | '<' | '`') {
                return Err(());
            }
            if ch == '$' && chars.peek() == Some(&'(') {
                return Err(());
            }
            if ch.is_whitespace() {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            } else if ch == '\'' {
                in_single = true;
                in_token = true;
            } else if ch == '"' {
                in_double = true;
                in_token = true;
            } else if ch == '\\' {
                in_token = true;
                if let Some(&next) = chars.peek()
                    && (next.is_whitespace() || matches!(next, '"' | '\'' | '\\'))
                {
                    chars.next();
                    current.push(next);
                } else {
                    current.push(ch);
                }
            } else {
                current.push(ch);
                in_token = true;
            }
        }
    }

    if in_single || in_double {
        return Err(());
    }
    if in_token {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(());
    }
    Ok(tokens)
}

fn extract_executable_basename(token: &str) -> String {
    let trimmed = token.trim();
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    base
}

fn collect_project_mcp_exec_allowlist(root: &Path) -> std::collections::BTreeSet<String> {
    let mut allowed: std::collections::BTreeSet<String> = SAFE_TOOLCHAIN_MCP_EXEC
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    // 1. Pull command prefixes from `run.json` targets
    if let Ok(raw) = fs::read_to_string(root.join("run.json"))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(targets) = val["targets"].as_array()
    {
        for t in targets {
            for field in ["command", "smoke_command"] {
                if let Some(cmd_str) = t[field].as_str()
                    && let Ok(toks) = parse_mcp_exec_argv(cmd_str)
                    && let Some(first) = toks.first()
                {
                    let base = extract_executable_basename(first);
                    if !base.is_empty() && !HARD_REJECTED_MCP_EXEC.contains(&base.as_str()) {
                        allowed.insert(base);
                    }
                }
            }
        }
    }

    // 2. Pull optional `exec_allowlist` arrays from `workspace.toml` safely via `toml::Value`
    if let Ok(raw) = fs::read_to_string(root.join("workspace.toml"))
        && let Ok(val) = toml::from_str::<toml::Value>(&raw)
    {
        let mut raw_entries: Vec<String> = Vec::new();
        if let Some(arr) = val.get("exec_allowlist").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    raw_entries.push(s.to_string());
                }
            }
        }
        if let Some(services) = val.get("services").and_then(|v| v.as_array()) {
            for svc in services {
                if let Some(arr) = svc.get("exec_allowlist").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            raw_entries.push(s.to_string());
                        }
                    }
                }
            }
        }
        for entry in raw_entries {
            if let Some(first) = entry.split_whitespace().next() {
                let base = extract_executable_basename(first);
                if !base.is_empty() && !HARD_REJECTED_MCP_EXEC.contains(&base.as_str()) {
                    allowed.insert(base);
                }
            }
        }
    }

    allowed
}

fn contains_dangerous_inline_eval(payload: &str) -> bool {
    let lower = payload.to_ascii_lowercase();
    DANGEROUS_INLINE_EVAL_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

fn is_versioned_python_exe(exe_base: &str) -> bool {
    if exe_base == "python" || exe_base == "python3" {
        return true;
    }
    if let Some(rest) = exe_base.strip_prefix("python3.") {
        return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
    }
    false
}

fn is_versioned_php_exe(exe_base: &str) -> bool {
    if exe_base == "php" {
        return true;
    }
    if let Some(rest) = exe_base.strip_prefix("php") {
        return !rest.is_empty()
            && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
            && rest.chars().all(|c| c.is_ascii_digit() || c == '.');
    }
    false
}

fn is_safe_python_module(mod_name: &str) -> bool {
    let lower = mod_name.trim().to_ascii_lowercase();
    !lower.is_empty() && SAFE_PYTHON_MODULES.contains(&lower.as_str())
}

fn is_project_relative_py_script(root: &Path, tok: &str) -> bool {
    let trimmed = tok.trim();
    if !trimmed.to_ascii_lowercase().ends_with(".py") {
        return false;
    }
    let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains("..")
        || Path::new(rel).is_absolute()
    {
        return false;
    }
    sandbox::safe_join_in_sandbox(root, rel).is_ok()
}

fn check_js_pkg_mgr_args(exe_base: &str, args: &[String]) -> bool {
    if !matches!(exe_base, "npm" | "pnpm" | "yarn") {
        return true;
    }
    for arg in args {
        if matches!(arg.as_str(), "-c" | "--call") || arg.starts_with("--call=") {
            return false;
        }
    }
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            break;
        }
        if JS_PKG_MGR_VALUE_FLAGS.contains(&tok) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        let sub = tok.to_ascii_lowercase();
        if matches!(sub.as_str(), "exec" | "x" | "dlx" | "create") {
            return false;
        }
        break;
    }
    true
}

fn check_interpreter_inline_eval(exe_base: &str, args: &[String]) -> bool {
    if is_versioned_python_exe(exe_base) {
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                break;
            }
            if arg == "-c" {
                let Some(payload) = args.get(i + 1) else {
                    return false;
                };
                if contains_dangerous_inline_eval(payload) {
                    return false;
                }
                i += 2;
                continue;
            }
            if arg == "-m" {
                let Some(mod_name) = args.get(i + 1) else {
                    return false;
                };
                if !is_safe_python_module(mod_name) {
                    return false;
                }
                i += 2;
                continue;
            }
            if arg.len() > 2 && !arg.starts_with("--") {
                if let Some(rest) = arg.strip_prefix("-c") {
                    if contains_dangerous_inline_eval(rest) {
                        return false;
                    }
                } else if let Some(rest) = arg.strip_prefix("-m")
                    && !is_safe_python_module(rest)
                {
                    return false;
                }
            }
            i += 1;
        }
        return true;
    }

    if exe_base == "node" {
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                break;
            }
            if matches!(
                arg,
                "--import" | "--require" | "-r" | "--loader" | "--experimental-loader"
            ) || arg.starts_with("--import=")
                || arg.starts_with("--require=")
                || arg.starts_with("--loader=")
                || arg.starts_with("--experimental-loader=")
                || (arg.len() > 2 && !arg.starts_with("--") && arg.starts_with("-r"))
            {
                return false;
            }
            if matches!(arg, "-e" | "--eval" | "-p" | "--print") {
                let Some(payload) = args.get(i + 1) else {
                    return false;
                };
                if contains_dangerous_inline_eval(payload) {
                    return false;
                }
                i += 2;
                continue;
            }
            if let Some(rest) = arg
                .strip_prefix("--eval=")
                .or_else(|| arg.strip_prefix("--print="))
            {
                if contains_dangerous_inline_eval(rest) {
                    return false;
                }
            } else if arg.len() > 2
                && !arg.starts_with("--")
                && (arg.starts_with("-e") || arg.starts_with("-p"))
                && contains_dangerous_inline_eval(&arg[2..])
            {
                return false;
            }
            i += 1;
        }
        return true;
    }

    if is_versioned_php_exe(exe_base) {
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                break;
            }
            if arg == "-r" {
                let Some(payload) = args.get(i + 1) else {
                    return false;
                };
                if contains_dangerous_inline_eval(payload) {
                    return false;
                }
                i += 2;
                continue;
            }
            if arg.len() > 2
                && !arg.starts_with("--")
                && let Some(rest) = arg.strip_prefix("-r")
                && contains_dangerous_inline_eval(rest)
            {
                return false;
            }
            i += 1;
        }
        return true;
    }

    true
}

fn is_safe_uv_path_arg(root: &Path, raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    let p = Path::new(trimmed);
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if p.is_absolute() {
        let Ok(canon_root) = fs::canonicalize(root) else {
            return false;
        };
        if let Ok(canon_target) = fs::canonicalize(p) {
            return canon_target.starts_with(&canon_root);
        }
        return p.starts_with(&canon_root);
    }
    let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
    if rel.is_empty() || rel == "." {
        return true;
    }
    sandbox::safe_join_in_sandbox(root, rel).is_ok()
}

fn check_uv_path_flags_in_args(root: &Path, args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            break;
        }
        if UV_PATH_VALUE_FLAGS.contains(&tok) {
            let Some(val) = args.get(i + 1) else {
                return false;
            };
            if !is_safe_uv_path_arg(root, val) {
                return false;
            }
            i += 2;
            continue;
        }
        if let Some((flag, val)) = tok.split_once('=')
            && UV_PATH_VALUE_FLAGS.contains(&flag)
            && !is_safe_uv_path_arg(root, val)
        {
            return false;
        }
        i += 1;
    }
    true
}

fn validate_uv_subcommand(
    root: &Path,
    allowlist: &std::collections::BTreeSet<String>,
    args: &[String],
) -> bool {
    // 1. Parse leading global `uv` flags strictly.
    let mut idx = 0usize;
    while idx < args.len() {
        let tok = args[idx].as_str();
        if !tok.starts_with('-') {
            break;
        }
        if UV_GLOBAL_BOOL_FLAGS.contains(&tok) {
            idx += 1;
            continue;
        }
        if UV_GLOBAL_VALUE_FLAGS.contains(&tok) {
            let Some(val) = args.get(idx + 1) else {
                return false;
            };
            if UV_PATH_VALUE_FLAGS.contains(&tok) && !is_safe_uv_path_arg(root, val) {
                return false;
            }
            idx += 2;
            continue;
        }
        if let Some((flag, val)) = tok.split_once('=')
            && UV_GLOBAL_VALUE_FLAGS.contains(&flag)
        {
            if val.is_empty() {
                return false;
            }
            if UV_PATH_VALUE_FLAGS.contains(&flag) && !is_safe_uv_path_arg(root, val) {
                return false;
            }
            idx += 1;
            continue;
        }
        // Any unrecognized `-*` token before the subcommand is rejected.
        return false;
    }

    let Some(subcmd) = args.get(idx).map(String::as_str) else {
        return false;
    };
    let rest = &args[idx + 1..];

    // 2. Allow only strictly enumerated safe subcommands.
    match subcmd {
        "sync" | "lock" | "venv" | "version" | "tree" | "export" => {
            return check_uv_path_flags_in_args(root, rest);
        }
        "pip" => {
            let Some(pip_action) = rest.first().map(String::as_str) else {
                return false;
            };
            return matches!(
                pip_action,
                "install" | "list" | "check" | "freeze" | "show" | "compile" | "sync"
            ) && check_uv_path_flags_in_args(root, &rest[1..]);
        }
        "run" => {}
        // Explicitly reject `tool`, `python`, `self`, `auth`, `publish`, `init`, and any unlisted subcommand.
        _ => return false,
    }

    // 3. Strictly parse `uv run` flags until target command or `--`.
    let mut i = 0usize;
    while i < rest.len() {
        let tok = rest[i].as_str();
        if tok == "--" {
            i += 1;
            break;
        }
        if !tok.starts_with('-') {
            break;
        }
        if tok == "-m" || tok == "--module" {
            let Some(mod_name) = rest.get(i + 1) else {
                return false;
            };
            return is_safe_python_module(mod_name);
        }
        if let Some(mod_name) = tok.strip_prefix("--module=") {
            return is_safe_python_module(mod_name);
        }
        if tok.len() > 2
            && !tok.starts_with("--")
            && let Some(mod_name) = tok.strip_prefix("-m")
        {
            return is_safe_python_module(mod_name);
        }
        if tok == "--script" || tok == "-s" {
            let Some(script_path) = rest.get(i + 1) else {
                return false;
            };
            return is_project_relative_py_script(root, script_path);
        }
        if let Some(script_path) = tok.strip_prefix("--script=") {
            return is_project_relative_py_script(root, script_path);
        }
        if UV_RUN_BOOL_FLAGS.contains(&tok) {
            i += 1;
            continue;
        }
        if UV_RUN_VALUE_FLAGS.contains(&tok) {
            let Some(val) = rest.get(i + 1) else {
                return false;
            };
            if UV_PATH_VALUE_FLAGS.contains(&tok) && !is_safe_uv_path_arg(root, val) {
                return false;
            }
            i += 2;
            continue;
        }
        if let Some((flag, val)) = tok.split_once('=')
            && UV_RUN_VALUE_FLAGS.contains(&flag)
        {
            if val.is_empty() {
                return false;
            }
            if UV_PATH_VALUE_FLAGS.contains(&flag) && !is_safe_uv_path_arg(root, val) {
                return false;
            }
            i += 1;
            continue;
        }
        // Reject any unrecognized `-*` flag before target command!
        return false;
    }

    let Some(sub_tok) = rest.get(i) else {
        return false;
    };
    if is_project_relative_py_script(root, sub_tok) {
        return true;
    }
    let sub_base = extract_executable_basename(sub_tok);
    if sub_base.is_empty()
        || HARD_REJECTED_MCP_EXEC.contains(&sub_base.as_str())
        || sub_base == "uv"
    {
        return false;
    }
    let sub_allowed = allowlist.contains(&sub_base)
        || (is_versioned_python_exe(&sub_base) && allowlist.contains("python3"))
        || (is_versioned_php_exe(&sub_base) && allowlist.contains("php"));
    if !sub_allowed {
        return false;
    }
    let sub_args = &rest[i + 1..];
    check_interpreter_inline_eval(&sub_base, sub_args) && check_js_pkg_mgr_args(&sub_base, sub_args)
}

fn validate_mcp_env_exec_command(root: &Path, cmd: &str) -> Result<(), CommandError> {
    let tokens = parse_mcp_exec_argv(cmd).map_err(|_| mcp_env_exec_blocked_err())?;
    let exe_base = extract_executable_basename(&tokens[0]);
    if exe_base.is_empty() || HARD_REJECTED_MCP_EXEC.contains(&exe_base.as_str()) {
        return Err(mcp_env_exec_blocked_err());
    }

    let allowlist = collect_project_mcp_exec_allowlist(root);
    let allowed = allowlist.contains(&exe_base)
        || (is_versioned_python_exe(&exe_base) && allowlist.contains("python3"))
        || (is_versioned_php_exe(&exe_base) && allowlist.contains("php"));
    if !allowed {
        return Err(mcp_env_exec_blocked_err());
    }

    if !check_interpreter_inline_eval(&exe_base, &tokens[1..]) {
        return Err(mcp_env_exec_blocked_err());
    }

    if !check_js_pkg_mgr_args(&exe_base, &tokens[1..]) {
        return Err(mcp_env_exec_blocked_err());
    }

    if exe_base == "uv" && !validate_uv_subcommand(root, &allowlist, &tokens[1..]) {
        return Err(mcp_env_exec_blocked_err());
    }

    Ok(())
}

fn env_err_to_cmd_err(err: wpmmcc_env_providers::EnvError) -> CommandError {
    let msg = err.to_string();
    match err {
        wpmmcc_env_providers::EnvError::Recipe(_) => invalid_params(&msg),
        wpmmcc_env_providers::EnvError::Unavailable(_) => CommandError {
            code: ErrorCode::EnvUnavailable,
            message: msg,
            hint: "目标运行环境或容器引擎当前不可用，请检查安装状态或通过桌面端托管安装后重试。"
                .to_string(),
            retryable: true,
        },
        wpmmcc_env_providers::EnvError::RuntimeMissing(_) => CommandError {
            code: ErrorCode::EnvUnavailable,
            message: msg,
            hint: "缺少项目所需运行时，请通过桌面端「环境与运行时」或 `wpmmcc-dev runtime install` 安装对应托管运行时后重试。"
                .to_string(),
            retryable: true,
        },
        wpmmcc_env_providers::EnvError::Exec(_)
            if msg.to_ascii_lowercase().contains("runtime missing:") =>
        {
            CommandError {
                code: ErrorCode::EnvUnavailable,
                message: msg,
                hint: "缺少项目所需运行时，请通过桌面端「环境与运行时」或 `wpmmcc-dev runtime install` 安装对应托管运行时后重试。"
                    .to_string(),
                retryable: true,
            }
        }
        wpmmcc_env_providers::EnvError::Cancelled(msg) => cancelled_cmd_err(&msg),
        wpmmcc_env_providers::EnvError::Exec(_) | wpmmcc_env_providers::EnvError::Io(_) => {
            internal_err(&msg)
        }
    }
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = ring_digest::digest(&ring_digest::SHA256, bytes);
    digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

fn caller_audit_identity(caller: &CallerContext) -> (&'static str, String) {
    match caller {
        CallerContext::HumanUi => ("human_ui", "desktop-ui".to_string()),
        CallerContext::LocalCli {
            interactive_tty,
            ui_nonce,
        } => {
            let cid = if ui_nonce.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                "cli-ui-ticket"
            } else if *interactive_tty {
                "cli-tty"
            } else {
                "cli-noninteractive"
            };
            ("local_cli", cid.to_string())
        }
        CallerContext::AgentMcp {
            session_project_id,
            session_id,
        } => {
            let sid = if session_id.trim().is_empty() {
                "mcp-session"
            } else {
                session_id.trim()
            };
            let scope = session_project_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            ("agent_mcp", format!("{sid}@{scope}"))
        }
    }
}

fn permission_level_str(level: PermissionLevel) -> &'static str {
    match level {
        PermissionLevel::L0Read => "l0_read",
        PermissionLevel::L1LocalSoftWrite => "l1_local_soft_write",
        PermissionLevel::L2ControlledEnv => "l2_controlled_env",
        PermissionLevel::L3HumanOnly => "l3_human_only",
    }
}

fn error_code_str(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::AuthScopeViolation => "AUTH_SCOPE_VIOLATION",
        ErrorCode::AuthHumanApprovalRequired => "AUTH_HUMAN_APPROVAL_REQUIRED",
        ErrorCode::GuardrailPathOutOfSandbox => "GUARDRAIL_PATH_OUT_OF_SANDBOX",
        ErrorCode::GuardrailReadOnlyAsset => "GUARDRAIL_READ_ONLY_ASSET",
        ErrorCode::GuardrailSecretDetected => "GUARDRAIL_SECRET_DETECTED",
        ErrorCode::ProjectNotFound => "PROJECT_NOT_FOUND",
        ErrorCode::InvalidParams => "INVALID_PARAMS",
        ErrorCode::EnvUnavailable => "ENV_UNAVAILABLE",
        ErrorCode::InternalError => "INTERNAL_ERROR",
        ErrorCode::VersionConflict => "VERSION_CONFLICT",
        ErrorCode::LeaseConflict => "LEASE_CONFLICT",
        ErrorCode::ResourceBusy => "RESOURCE_BUSY",
        ErrorCode::OwnerUnavailable => "OWNER_UNAVAILABLE",
        ErrorCode::UnsupportedProtocolVersion => "UNSUPPORTED_PROTOCOL_VERSION",
        ErrorCode::CorruptTrustStore => "CORRUPT_TRUST_STORE",
        ErrorCode::ValidationFailed => "VALIDATION_FAILED",
        ErrorCode::UntrustedProject => "UNTRUSTED_PROJECT",
        ErrorCode::RecoveryRequired => "RECOVERY_REQUIRED",
        ErrorCode::KeyringUnavailable => "KEYRING_UNAVAILABLE",
    }
}

fn version_conflict_err(msg: &str) -> CommandError {
    CommandError {
        code: ErrorCode::VersionConflict,
        message: msg.to_string(),
        hint: "请刷新最新看板卡片版本号 expected_revision 后重试。".to_string(),
        retryable: true,
    }
}

fn cancelled_cmd_err(msg: &str) -> CommandError {
    CommandError {
        code: ErrorCode::InternalError,
        message: msg.to_string(),
        hint: "操作已被用户主动取消。".to_string(),
        retryable: false,
    }
}

/// Validate that `project_dir` points to a real directory containing a non-escaping `wpmmcc.json`.
pub fn validate_registered_or_valid_project_dir(project_dir: &str) -> Option<PathBuf> {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        return None;
    }
    let canon = fs::canonicalize(Path::new(trimmed)).ok()?;
    if !canon.is_dir() {
        return None;
    }
    let manifest = canon.join("wpmmcc.json");
    if !manifest.is_file() {
        return None;
    }
    let canon_manifest = fs::canonicalize(&manifest).ok()?;
    if !canon_manifest.starts_with(&canon) || !canon_manifest.is_file() {
        return None;
    }
    Some(canon)
}

fn normalize_preview_key(project_dir: Option<&str>, raw: &str) -> String {
    let t = raw.trim();
    let svc = if t.is_empty() { "default" } else { t };
    let Some(raw_proj) = project_dir.map(str::trim).filter(|s| !s.is_empty()) else {
        return svc.to_string();
    };
    let normalized_proj = fs::canonicalize(Path::new(raw_proj))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| raw_proj.to_string());
    format!("{normalized_proj}::{svc}")
}

fn invalid_params(msg: &str) -> CommandError {
    CommandError {
        code: ErrorCode::InvalidParams,
        message: msg.to_string(),
        hint: "请检查命令参数格式或前置依赖状态。".to_string(),
        retryable: false,
    }
}

fn internal_err(msg: &str) -> CommandError {
    CommandError {
        code: ErrorCode::InternalError,
        message: msg.to_string(),
        hint: "请检查本地磁盘权限与路径状态后重试。".to_string(),
        retryable: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wpmmcc_p2p_sync::sync_bundle::{
        pack_incremental_sync_bundle, pack_incremental_sync_bundle_with_manifest,
    };
    use wpmmcc_pm_engine::checkpoint::list_checkpoints;
    use wpmmcc_pm_engine::template::pack_template;
    use wpmmcc_protocol::{ALL_COMMAND_DESCRIPTORS, DeployHistoryRecord, DeployHistoryReport};

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-test-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Seed a persisted local cloud session directly when testing offline/unreachable-server recovery
    /// (since K30 `CloudLogin` now rejects unreachable `/v1/me` endpoints before persisting).
    fn seed_offline_cloud_session_for_test(
        bus: &CommandBus,
        api_base: &str,
        email: &str,
        token: &str,
    ) {
        let meta = CloudSessionMeta {
            api_base_url: api_base.trim().trim_end_matches('/').to_string(),
            email: email.to_string(),
            updated_at: Utc::now().to_rfc3339(),
            device_id: Some("dev_test_offline".to_string()),
            user_id: Some("user_test_offline".to_string()),
        };
        let key = ProfileConfig::membership_key_for_user_id("user_test_offline");
        bus.activate_membership(&key).unwrap();
        sandbox::atomic_write_json(&bus.cloud_session_path(), &meta).unwrap();
        bus.set_cloud_access_token(token).unwrap();
    }

    #[test]
    fn profile_isolation_separates_default_and_dev() {
        let home = temp_dir("profile");
        let default_cfg = ProfileConfig::resolve_with_home(&home, None);
        let dev_cfg = ProfileConfig::resolve_with_home(&home, Some("dev"));
        assert_ne!(default_cfg.data_dir, dev_cfg.data_dir);
        assert_ne!(default_cfg.instance_id, dev_cfg.instance_id);
        assert!(default_cfg.data_dir.ends_with(".wpmmcc-dev"));
        assert!(dev_cfg.data_dir.ends_with(".wpmmcc-dev-dev"));
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn l3_commands_blocked_for_mcp_and_non_interactive_cli() {
        let home = temp_dir("l3");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("test")));
        let proj = temp_dir("l3-proj");

        let init_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "L3 Audit App".to_string(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init_res.ok);

        let l3_requests = vec![
            CommandRequest::AgentInstall {
                agent_id: "claude-code".into(),
                scope: "global".into(),
            },
            CommandRequest::AgentUninstall {
                agent_id: "claude-code".into(),
                scope: "global".into(),
            },
            CommandRequest::SpecFreeze,
            CommandRequest::DecisionResolve {
                decision_id: "DEC-1".into(),
                option_id: "opt1".into(),
            },
            CommandRequest::BoardComplete {
                card_id: "TASK-1".into(),
                force: false,
                expected_revision: None,
            },
            CommandRequest::BoardChecklistToggle {
                card_id: "TASK-1".into(),
                step: 1,
                passed: true,
                expected_revision: None,
            },
            CommandRequest::IssueVerify {
                issue_id: "ISS-1".into(),
                approved: true,
            },
            CommandRequest::SecretSet {
                key: "API_KEY".into(),
                value: "secret".into(),
                env_profile: "dev".into(),
            },
            CommandRequest::VcsCheckpointRestore {
                checkpoint_id: "CP-1".into(),
            },
            CommandRequest::ReleaseExport {
                version: "1.0.0".into(),
                strict: false,
            },
            CommandRequest::ProjectDelete {
                project_id: "proj_1".into(),
                purge_files: false,
                delete_volumes: false,
            },
            CommandRequest::TemplateImport {
                template_path: "/tmp/nonexistent.tplpkg".into(),
                dest_dir: proj.to_string_lossy().to_string(),
                project_name: "Demo".into(),
                overwrite: false,
                allow_unsigned: false,
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::TemplateUpgrade {
                template_path: "/tmp/nonexistent.tplpkg".into(),
                accept_conflicts: vec![],
                accept_new_managed_paths: vec![],
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::CloudLogin {
                api_base_url: "http://127.0.0.1:8787".into(),
                email: "u@test.com".into(),
                access_token: "tok".into(),
            },
            CommandRequest::CloudLogout,
            CommandRequest::P2pSyncApply {
                bundle_path: "/tmp/nonexistent.tar.zst".into(),
            },
            CommandRequest::P2pAssistApprove {
                request_id: "AST-1".into(),
                approved: true,
            },
            CommandRequest::HwMigrateStorage {
                target_dir: home.join("ext").to_string_lossy().to_string(),
            },
            CommandRequest::HwWslAssist { execute: false },
            CommandRequest::RuntimeInstall {
                tool_id: "uv".into(),
                preset: "auto".into(),
                source_url: None,
                expected_sha256: None,
                offline_archive: None,
            },
            CommandRequest::TemplateInstantiateOfficial {
                template_id: "official-script-python-uv".into(),
                dest_dir: home.join("tpl-dest").to_string_lossy().to_string(),
                project_name: "Demo".into(),
                overwrite: false,
            },
            CommandRequest::RegistryRefresh {
                url: home.join("nonexistent-registry.json").to_string_lossy().to_string(),
                public_key_b64: "invalid-pubkey".into(),
            },
            CommandRequest::BoardSyncExternal {
                provider: "github".into(),
                api_base: "http://127.0.0.1:9".into(),
                repo_or_workspace: "acme/web".into(),
                token: "tok".into(),
                direction: "both".into(),
            },
            CommandRequest::WorktreeCreate {
                card_id: "TASK-1".into(),
                branch_name: None,
            },
            CommandRequest::WorktreeRemove {
                card_id: "TASK-1".into(),
                force: false,
            },
            CommandRequest::CloudTemplateInstall {
                api_base_url: Some("http://127.0.0.1:8787".into()),
                template_id: "tpl_demo".into(),
                dest_dir: home.join("cloud-tpl-dest").to_string_lossy().to_string(),
                project_name: "Cloud Demo".into(),
                overwrite: false,
            },
            CommandRequest::P2pNetPull {
                shared_project_id: "shr_1".into(),
                relay_url: "http://127.0.0.1:8788".into(),
                transfer_id: "xfer_1".into(),
                total_chunks: 1,
                expected_blake3: "0".repeat(64),
                apply_now: true,
                e2ee_key: None,
                direct_addr: None,
            },
            CommandRequest::TemplateUpgradeWithMigrations {
                template_path: home.join("missing.tplpkg").to_string_lossy().to_string(),
                accept_conflicts: vec![],
                accept_new_managed_paths: vec![],
                accept_delete_paths: vec![],
                accept_renames: vec![],
                wizard_answers: BTreeMap::new(),
            },
            CommandRequest::TemplateTrustReset { registry_url: None },
            CommandRequest::CloudAuthExchangeCode {
                api_base_url: "https://api.wpmmcc.dev".into(),
                code: "dc_test".into(),
                code_verifier: Some("ver".into()),
                device_name: Some("Test".into()),
                allow_custom_api_url: false,
            },
            CommandRequest::CloudInvitationRespond {
                invitation_id: "inv_1".into(),
                accept: true,
            },
            CommandRequest::CloudSharedProjectInvite {
                shared_project_id: "shr_1".into(),
                email: "peer@example.com".into(),
                role: None,
            },
            CommandRequest::ProjectSetExecTrusted {
                project_id: "prj_1".into(),
                trusted: true,
            },
        ];

        let l3_count = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter(|d| d.permission == PermissionLevel::L3HumanOnly)
            .count();
        assert_eq!(l3_requests.len(), l3_count);

        let mcp_caller = CallerContext::AgentMcp {
            session_project_id: None,
            session_id: "test-mcp-session".to_string(),
        };
        let cli_non_tty = CallerContext::LocalCli {
            interactive_tty: false,
            ui_nonce: None,
        };

        for req in l3_requests {
            let mcp_env = bus.dispatch(&mcp_caller, Some(&proj), req.clone()).await;
            assert!(!mcp_env.ok, "MCP MUST reject {}", req.command_id());
            assert_eq!(
                mcp_env.error.unwrap().code,
                ErrorCode::AuthHumanApprovalRequired
            );

            let cli_env = bus.dispatch(&cli_non_tty, Some(&proj), req.clone()).await;
            assert!(
                !cli_env.ok,
                "Non-interactive CLI MUST reject {}",
                req.command_id()
            );
            assert_eq!(
                cli_env.error.unwrap().code,
                ErrorCode::AuthHumanApprovalRequired
            );
        }

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(proj);
    }

    #[tokio::test]
    async fn blocks_path_traversal_and_protected_constitution_writes() {
        let home = temp_dir("sandbox");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("test")));
        let proj = temp_dir("sandbox-proj");

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Sandbox Test".to_string(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "test-mcp-session".to_string(),
        };

        let traversal = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::AssetUpsert {
                    asset_type: AssetType::Doc,
                    id: "../../outside".to_string(),
                    title: "Evil".to_string(),
                    content: "nope".to_string(),
                },
            )
            .await;
        assert!(!traversal.ok);
        assert_eq!(
            traversal.error.unwrap().code,
            ErrorCode::GuardrailPathOutOfSandbox
        );

        let constitution = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::AssetUpsert {
                    asset_type: AssetType::Doc,
                    id: "standards/constitution.md".to_string(),
                    title: "Bypass".to_string(),
                    content: "nope".to_string(),
                },
            )
            .await;
        assert!(!constitution.ok);
        assert_eq!(
            constitution.error.unwrap().code,
            ErrorCode::GuardrailReadOnlyAsset
        );

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(proj);
    }

    #[tokio::test]
    async fn end_to_end_soft_governance_flow_and_phase1_engines_work() {
        let home = temp_dir("flow");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("test")));
        let proj = temp_dir("flow-proj");

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Co-Create Demo".to_string(),
                    profile: ProjectProfile::AiLlm,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.clone().unwrap();

        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "test-mcp-session".to_string(),
        };

        let brief = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BriefGet {
                    include_standards: true,
                    include_open_issues: true,
                },
            )
            .await;
        assert!(brief.ok);

        let dec = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::DecisionCreate {
                    question_plain: "模型运行方式选择？".to_string(),
                    context_plain: "本机内存检测完成".to_string(),
                    options: vec![
                        DecisionOption {
                            id: "local".to_string(),
                            label: "使用本地 Ollama".to_string(),
                            tradeoff: Some("免费离线".to_string()),
                        },
                        DecisionOption {
                            id: "cloud".to_string(),
                            label: "对接云端 API".to_string(),
                            tradeoff: Some("响应更快".to_string()),
                        },
                    ],
                },
            )
            .await;
        assert!(dec.ok);

        let card = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-001".to_string()),
                    title: "搭建检索原型".to_string(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(card.ok);
        assert!(
            card.advisory_warnings
                .iter()
                .any(|w| w.code == "SOFT_SPEC_NOT_FROZEN")
        );

        let submit = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-001".to_string(),
                    summary_plain: "请点开表单跑一次问答评测".to_string(),
                    checklist: vec![ChecklistItem {
                        step: 1,
                        action: "点击运行测试".to_string(),
                        expected: "返回回答摘要".to_string(),
                        passed: false,
                    }],
                    expected_revision: Some(1),
                },
            )
            .await;
        assert!(submit.ok);

        // Execute real run.json target & prepare release bundle via Phase 1 engines
        let run_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::TestRun {
                    target_id: "smoke_demo".to_string(),
                    inputs: BTreeMap::new(),
                },
            )
            .await;
        assert!(run_res.ok);

        // Provide a minimal runnable entrypoint so ISS-10 release packaging verifies real app code
        fs::write(proj.join("main.py"), "print('co-create demo ready')\n").unwrap();

        let pre = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ReleasePreflight,
            )
            .await;
        assert!(pre.ok);

        let rel = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::ReleasePrepare {
                    version: "1.0.0".into(),
                    strict: false,
                },
            )
            .await;
        assert!(rel.ok, "ReleasePrepare failed: {:?}", rel.error);
        assert!(proj.join("releases/v1.0.0/DEPLOY.md").is_file());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(proj);
    }

    #[tokio::test]
    async fn phase1b_persistence_templates_secrets_and_daemon_roundtrip() {
        let home = temp_dir("p1b-home");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("p1b")));
        let proj = temp_dir("p1b-proj");
        let tpl_pkg = home.join("starter.tplpkg");
        let dest = temp_dir("p1b-dest");

        let mut daemon = bus.start_daemon().unwrap();
        assert!(bus.profile.daemon_file.is_file());
        let mut rx = bus.subscribe();

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Phase1B Shop".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        // Listed in SQLite LocalIndex
        let listed = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
            .await;
        assert!(listed.ok);
        assert_eq!(listed.data.unwrap()["projects"].as_array().unwrap().len(), 1);

        // OpenSpec change delta + FTS5 search
        let chg = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ChangeDeltaCreate {
                    title: "支持会员积分兑换".into(),
                    summary_plain: "新增积分扣减与 webhook-v2 通知".into(),
                    impacted_specs: vec!["specs/baseline.json".into()],
                },
            )
            .await;
        assert!(chg.ok);

        let search = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ProjectSearch {
                    query: "webhook-v2".into(),
                },
            )
            .await;
        assert!(search.ok);
        assert!(
            !search.data.unwrap()["hits"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // L3 SecretSet + L0 SecretListKeys (key name only, no raw secret value!)
        let sec_val = "sk_live_p1b_secret_999";
        let set_sec = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::SecretSet {
                    key: "PAYMENT_SECRET".into(),
                    value: sec_val.into(),
                    env_profile: "dev".into(),
                },
            )
            .await;
        assert!(set_sec.ok);

        let keys_res = bus
            .dispatch(
                &CallerContext::AgentMcp {
                    session_project_id: Some(pid.clone()),
                    session_id: "test-mcp-session".to_string(),
                },
                Some(&proj),
                CommandRequest::SecretListKeys {
                    env_profile: Some("dev".into()),
                },
            )
            .await;
        assert!(keys_res.ok);
        let keys_json = keys_res.data.unwrap().to_string();
        assert!(keys_json.contains("PAYMENT_SECRET"));
        assert!(!keys_json.contains(sec_val));

        // Shadow Time-Machine checkpoint -> modify -> restore
        fs::write(proj.join("README_USER.txt"), "original v1 content\n").unwrap();
        let cp = bus
            .dispatch(
                &CallerContext::AgentMcp {
                    session_project_id: Some(pid),
                    session_id: "test-mcp-session".to_string(),
                },
                Some(&proj),
                CommandRequest::VcsCheckpointCreate {
                    note: "Before refactor".into(),
                },
            )
            .await;
        assert!(cp.ok);
        let cp_id = cp.data.unwrap()["checkpoint_id"].as_str().unwrap().to_string();

        fs::write(proj.join("README_USER.txt"), "mutated content\n").unwrap();
        let rest = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::VcsCheckpointRestore {
                    checkpoint_id: cp_id,
                },
            )
            .await;
        assert!(rest.ok);
        assert_eq!(
            fs::read_to_string(proj.join("README_USER.txt")).unwrap(),
            "original v1 content\n"
        );

        // Living Template Pack -> Preview -> Import -> Upgrade preserving user code
        let pack = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::TemplatePack {
                    output_path: tpl_pkg.to_string_lossy().to_string(),
                    template_id: "shop-tpl".into(),
                    name: "Shop Starter".into(),
                    version: "1.0.0".into(),
                    description: "Demo starter".into(),
                    clean_skeleton: true,
                    extra_managed_paths: vec![],
                    migrations: None,
                },
            )
            .await;
        assert!(pack.ok);

        let prev = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplatePreview {
                    template_path: tpl_pkg.to_string_lossy().to_string(),
                },
            )
            .await;
        assert!(prev.ok);
        assert_eq!(prev.data.unwrap()["safe_to_import"], true);

        let imp = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateImport {
                    template_path: tpl_pkg.to_string_lossy().to_string(),
                    dest_dir: dest.to_string_lossy().to_string(),
                    project_name: "Imported Shop".into(),
                    overwrite: false,
                    allow_unsigned: false,
                    wizard_answers: BTreeMap::new(),
                },
            )
            .await;
        assert!(imp.ok);
        fs::write(dest.join("src_custom.ts"), "export const keepMe = true;\n").unwrap();

        let upg = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&dest),
                CommandRequest::TemplateUpgrade {
                    template_path: tpl_pkg.to_string_lossy().to_string(),
                    accept_conflicts: vec![],
                    accept_new_managed_paths: vec![],
                    wizard_answers: BTreeMap::new(),
                },
            )
            .await;
        assert!(upg.ok);
        assert_eq!(
            fs::read_to_string(dest.join("src_custom.ts")).unwrap(),
            "export const keepMe = true;\n"
        );

        // Daemon HTTP notifier relays external events into subscriber channel
        daemon::notify_daemon_best_effort(
            &bus.profile,
            &BusEvent {
                event_id: "evt-cli-ping".into(),
                epoch: bus.epoch().to_string(),
                seq: 0,
                event: "cli.external.ping".into(),
                project_id: None,
                env_id: None,
                execution_id: None,
                detail: serde_json::Value::String("ok".into()),
                resync_required: false,
            },
        )
        .await;
        let mut saw_external = false;
        for _ in 0..16 {
            if let Ok(evt) = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                rx.recv(),
            )
            .await
                && let Ok(e) = evt
                && e.event == "cli.external.ping"
            {
                saw_external = true;
                break;
            }
        }
        assert!(saw_external);

        daemon.shutdown();
        assert!(!bus.profile.daemon_file.exists());
        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(proj);
        let _ = fs::remove_dir_all(dest);
    }

    #[tokio::test]
    async fn diagnostics_export_strips_secrets_and_never_includes_env_files() {
        let home = temp_dir("diag-home");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("diag")));
        let proj = temp_dir("diag-proj");

        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateInstantiateOfficial {
                    template_id: "official-script-python-uv".into(),
                    dest_dir: proj.to_string_lossy().to_string(),
                    project_name: "DiagScript".into(),
                overwrite: false,
                },
            )
            .await
            .ok
        );

        // Create both a .env with a raw secret and a log line containing a secret token.
        let env_secret = "RAW_ENV_MUST_NOT_BE_INCLUDED_999";
        let log_secret = "sk-diagSecretToken1234567890";
        fs::write(proj.join(".env"), format!("API_KEY={env_secret}\n")).unwrap();
        fs::create_dir_all(proj.join(".wpmmcc-dev/logs")).unwrap();
        fs::write(
            proj.join(".wpmmcc-dev/logs/app.log"),
            format!("connecting with Bearer {log_secret}\n"),
        )
        .unwrap();

        let bundle_path = home.join("diagnostics.tar.gz");
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::DiagnosticsExport {
                    output_path: bundle_path.to_string_lossy().to_string(),
                },
            )
            .await;
        assert!(res.ok);
        let rep = res.data.unwrap();
        assert!(rep["redacted_entries"].as_u64().unwrap() >= 1);
        assert!(bundle_path.is_file());

        let unpack_dir = home.join("diag-unpack");
        let extracted = wpmmcc_runtime_mgr::import_offline_tar_gz(&bundle_path, &unpack_dir, None).unwrap();
        assert!(!extracted.iter().any(|p| p.contains(".env")));
        let log_text = fs::read_to_string(unpack_dir.join("project/project-logs.txt")).unwrap();
        assert!(!log_text.contains(log_secret));
        assert!(log_text.contains("***REDACTED***"));

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(proj);
    }

    #[tokio::test]
    async fn beta0_decision_list_prepare_six_profiles_and_worktree_port_isolation() {
        let home = temp_dir("beta0-home");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("beta0")));

        // Verify all 6 profiles render specialized workspace.toml recipes
        for (idx, profile) in [
            ProjectProfile::Web,
            ProjectProfile::Script,
            ProjectProfile::AiLlm,
            ProjectProfile::Monorepo,
            ProjectProfile::App,
            ProjectProfile::Hardware,
        ]
        .into_iter()
        .enumerate()
        {
            let pdir = home.join(format!("p-{idx}"));
            let res = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: pdir.to_string_lossy().to_string(),
                        name: format!("Demo {idx}"),
                        profile,
                        overwrite: false,
                    },
                )
                .await;
            assert!(res.ok);
            let recipe = load_workspace_recipe(&pdir).unwrap();
            assert!(!recipe.services.is_empty());
            match profile {
                ProjectProfile::App => assert_eq!(recipe.services[0].provider, "flutter"),
                ProjectProfile::Hardware => assert_eq!(recipe.services[0].provider, "platformio"),
                ProjectProfile::Monorepo => assert!(recipe.services.len() >= 3),
                _ => {}
            }
        }

        // Test DecisionList + EnvAction::Prepare on project 0
        let proj = home.join("p-0");
        let proj_pid = load_project(&proj).unwrap().project_id;
        let created = bus
            .dispatch(
                &CallerContext::AgentMcp {
                    session_project_id: Some(proj_pid),
                    session_id: "test-mcp-session".to_string(),
                },
                Some(&proj),
                CommandRequest::DecisionCreate {
                    question_plain: "选择前端 UI 风格".into(),
                    context_plain: "偏向高对比还是极简留白".into(),
                    options: vec![
                        DecisionOption {
                            id: "opt_clean".into(),
                            label: "极简留白".into(),
                            tradeoff: Some("更清晰".into()),
                        },
                        DecisionOption {
                            id: "opt_dense".into(),
                            label: "信息密度优先".into(),
                            tradeoff: None,
                        },
                    ],
                },
            )
            .await;
        assert!(created.ok);

        let listed = bus
            .dispatch(&CallerContext::HumanUi, Some(&proj), CommandRequest::DecisionList)
            .await;
        assert!(listed.ok);
        let items = listed.data.unwrap()["decisions"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1);
        let dec_id = items[0]["decision_id"].as_str().unwrap().to_string();

        let resolved = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::DecisionResolve {
                    decision_id: dec_id,
                    option_id: "opt_clean".into(),
                },
            )
            .await;
        assert!(resolved.ok);
        assert_eq!(resolved.data.unwrap()["status"], "resolved");

        let prep = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: Some("web".into()),
                    action: EnvAction::Prepare,
                    command: None,
                },
            )
            .await;
        assert!(prep.ok);

        // Git repo worktree isolated port allocation check
        let wt_proj = home.join("p-1");
        for args in [
            vec!["init"],
            vec!["config", "user.email", "beta0@wpmmcc.dev"],
            vec!["config", "user.name", "Beta0"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&wt_proj)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success());
        }
        let wt = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&wt_proj),
                CommandRequest::WorktreeCreate {
                    card_id: "TASK-PORT-1".into(),
                    branch_name: None,
                },
            )
            .await;
        assert!(wt.ok);
        let wt_data = wt.data.unwrap();
        let port = wt_data["allocated_port_base"].as_u64().unwrap();
        assert!((18100..=18999).contains(&port));
        assert!(
            fs::read_to_string(PathBuf::from(wt_data["path"].as_str().unwrap()).join(".wpmmcc-worktree.env"))
                .unwrap()
                .contains(&format!("PORT={port}"))
        );

        let _ = fs::remove_dir_all(home);
    }

    fn test_b64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3F) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 0x3F) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    #[tokio::test]
    async fn beta1_cloud_templates_list_and_install_relative_and_presigned_urls() {
        use axum::{
            Json, Router,
            extract::{Path as AxumPath, Query, State},
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::{get, post},
        };
        use std::collections::HashMap;
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;

        let home = temp_dir("cloud-tpl-home");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("cloud-tpl")));
        let mut events_rx = bus.subscribe();

        // Build a real .tplpkg archive from an initialized project
        let src_proj = home.join("tpl-source");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: src_proj.to_string_lossy().to_string(),
                    name: "Cloud Starter".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await
            .ok
        );
        fs::create_dir_all(src_proj.join("src")).unwrap();
        fs::write(src_proj.join("src/app.ts"), "export const hello = '{{project_name}}';\n")
            .unwrap();
        let pkg_path = home.join("cloud-starter.tplpkg");
        pack_template(
            &src_proj,
            &pkg_path,
            "cloud-web-starter",
            "Cloud Starter",
            "1.2.3",
            "Official cloud template",
        )
        .unwrap();
        let pkg_bytes = fs::read(&pkg_path).unwrap();

        #[derive(Clone)]
        struct MockTplState {
            pkg_bytes: Vec<u8>,
            pkg_sha256: String,
            registry_signer: Arc<DeviceIdentity>,
            s3_base_url: String,
            list_auth_headers: Arc<Mutex<Vec<Option<String>>>>,
            list_queries: Arc<Mutex<Vec<HashMap<String, String>>>>,
            s3_saw_auth_header: Arc<Mutex<bool>>,
        }

        let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s3_addr = s3_listener.local_addr().unwrap();
        let s3_base_url = format!("http://{s3_addr}");

        let state = MockTplState {
            pkg_sha256: sha256_hex_bytes(&pkg_bytes),
            pkg_bytes: pkg_bytes.clone(),
            registry_signer: Arc::new(DeviceIdentity::generate_ephemeral().unwrap()),
            s3_base_url: s3_base_url.clone(),
            list_auth_headers: Arc::new(Mutex::new(Vec::new())),
            list_queries: Arc::new(Mutex::new(Vec::new())),
            s3_saw_auth_header: Arc::new(Mutex::new(false)),
        };
        let state_ref = state.clone();

        let s3_router = Router::new()
            .route(
                "/presigned/tpl_s3.tplpkg",
                get(
                    |State(st): State<MockTplState>, headers: HeaderMap| async move {
                        if headers.contains_key(axum::http::header::AUTHORIZATION) {
                            *st.s3_saw_auth_header.lock().await = true;
                            return (StatusCode::FORBIDDEN, Vec::<u8>::new()).into_response();
                        }
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "application/zstd")],
                            st.pkg_bytes.clone(),
                        )
                            .into_response()
                    },
                ),
            )
            .with_state(state.clone());

        let s3_task = tokio::spawn(async move {
            let _ = axum::serve(s3_listener, s3_router).await;
        });

        let api_router = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_tpl_1",
                        "email": "tpl@wpmmcc.dev",
                        "is_paid_member": true,
                        "relay_remaining_bytes": 1000000
                    }))
                }),
            )
            .route(
                "/v1/templates",
                get(
                    |State(st): State<MockTplState>,
                     Query(query): Query<HashMap<String, String>>,
                     headers: HeaderMap| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        st.list_auth_headers.lock().await.push(auth);
                        st.list_queries.lock().await.push(query);
                        Json(serde_json::json!({
                            "ok": true,
                            "templates": [
                                {
                                    "id": "tpl_rel",
                                    "owner_user_id": "usr_owner",
                                    "slug": "cloud-web-starter",
                                    "name": "Cloud Starter CDN",
                                    "profile": "web",
                                    "visibility": "free_public",
                                    "latest_version": "1.2.3",
                                    "status": "active",
                                    "description": "Relative CDN download",
                                    "created_at": "2026-11-29T00:00:00Z",
                                    "is_official": true,
                                    "category": "cms",
                                    "tags": ["cms", "free"],
                                    "license": "MIT",
                                    "upstream_url": "https://example.com/upstream"
                                },
                                {
                                    "id": "tpl_s3",
                                    "owner_user_id": "usr_owner",
                                    "slug": "cloud-web-s3",
                                    "name": "Cloud Starter S3",
                                    "profile": "web",
                                    "visibility": "designated_paid",
                                    "latest_version": "1.2.3",
                                    "status": "active",
                                    "description": "Presigned S3 download",
                                    "created_at": "2026-11-29T00:00:00Z"
                                }
                            ]
                        }))
                    },
                ),
            )
            .route(
                "/v1/templates/{id}/acquire",
                post(
                    |State(st): State<MockTplState>, AxumPath(id): AxumPath<String>| async move {
                        let download_url = if id == "tpl_rel" {
                            "/v1/cdn/templates/tpl_rel/1.2.3?exp=9999999999&sig=ok".to_string()
                        } else {
                            format!("{}/presigned/tpl_s3.tplpkg?X-Amz-Signature=ok", st.s3_base_url)
                        };
                        let sign_msg = format!(
                            "wpmmcc-cloud-tpl-v1\n{id}\n1.2.3\n{}",
                            st.pkg_sha256.to_ascii_lowercase()
                        );
                        let sig = st.registry_signer.sign(sign_msg.as_bytes());
                        Json(serde_json::json!({
                            "ok": true,
                            "template_id": id,
                            "version": "1.2.3",
                            "package_sha256": st.pkg_sha256,
                            "package_signature_b64": test_b64_encode(&sig),
                            "registry_public_key_b64": st.registry_signer.public_key_b64,
                            "download_url": download_url
                        }))
                    },
                ),
            )
            .route(
                "/v1/cdn/templates/{id}/{version}",
                get(|State(st): State<MockTplState>| async move {
                    (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/zstd")],
                        st.pkg_bytes.clone(),
                    )
                }),
            )
            .with_state(state);

        let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = api_listener.local_addr().unwrap();
        let api_url = format!("http://{api_addr}");
        let api_task = tokio::spawn(async move {
            let _ = axum::serve(api_listener, api_router).await;
        });

        // 1) MCP must NEVER be able to call CloudTemplatesList
        let mcp_blocked = bus
            .dispatch(
                &CallerContext::AgentMcp {
                    session_project_id: None,
            session_id: "test-mcp-session".to_string(),
                },
                None,
                CommandRequest::CloudTemplatesList {
                    api_base_url: Some(api_url.clone()),
                    profile: None,
                    category: None,
                    source: None,
                },
            )
            .await;
        assert!(!mcp_blocked.ok);
        assert_eq!(
            mcp_blocked.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // 2) Anonymous listing using explicit api_base_url and query filters
        let anon_list = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplatesList {
                    api_base_url: Some(api_url.clone()),
                    profile: Some("web".into()),
                    category: Some("cms & docs".into()),
                    source: Some("official".into()),
                },
            )
            .await;
        assert!(anon_list.ok, "anon_list failed: {:?}", anon_list.error);
        let anon_data = anon_list.data.unwrap();
        assert_eq!(anon_data["api_base_url"], api_url);
        assert_eq!(anon_data["templates"].as_array().unwrap().len(), 2);
        assert_eq!(anon_data["templates"][0]["is_official"], true);
        assert_eq!(anon_data["templates"][0]["category"], "cms");
        assert_eq!(anon_data["templates"][0]["license"], "MIT");

        // 3) Install via relative `/v1/cdn/...` URL (A8/K30: non-official registry requires explicit trust pin first!)
        bus.pin_template_registry_pubkey(&api_url, &state_ref.registry_signer.public_key_b64)
            .unwrap();
        let dest_rel = home.join("installed-rel");
        let inst_rel = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplateInstall {
                    api_base_url: Some(api_url.clone()),
                    template_id: "tpl_rel".into(),
                    dest_dir: dest_rel.to_string_lossy().to_string(),
                    project_name: "Rel App".into(),
                overwrite: false,
                },
            )
            .await;
        assert!(inst_rel.ok, "inst_rel failed: {:?}", inst_rel.error);
        let rep_rel: TemplateImportReport = serde_json::from_value(inst_rel.data.unwrap()).unwrap();
        assert_eq!(rep_rel.template_id, "cloud-web-starter");
        assert!(
            fs::read_to_string(dest_rel.join("src/app.ts"))
                .unwrap()
                .contains("Rel App")
        );

        // Verify `project.imported` event emitted
        let mut saw_imported = false;
        while let Ok(evt) = events_rx.try_recv() {
            if evt.event == "project.imported" {
                saw_imported = true;
            }
        }
        assert!(saw_imported);

        // 4) Log in and verify CloudTemplatesList resolves saved api_base_url + sends Bearer token
        let login = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudLogin {
                    api_base_url: api_url.clone(),
                    email: "tpl@wpmmcc.dev".into(),
                    access_token: "tok_tpl_secret".into(),
                },
            )
            .await;
        assert!(login.ok);

        let authed_list = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplatesList {
                    api_base_url: None,
                    profile: None,
                    category: None,
                    source: None,
                },
            )
            .await;
        assert!(authed_list.ok);
        {
            let auths = state_ref.list_auth_headers.lock().await;
            assert_eq!(auths.len(), 2);
            assert_eq!(auths[0], None);
            assert_eq!(auths[1].as_deref(), Some("Bearer tok_tpl_secret"));
        }
        {
            let queries = state_ref.list_queries.lock().await;
            assert_eq!(queries.len(), 2);
            assert_eq!(queries[0].get("profile").map(String::as_str), Some("web"));
            assert_eq!(queries[0].get("category").map(String::as_str), Some("cms & docs"));
            assert_eq!(queries[0].get("source").map(String::as_str), Some("official"));
            assert!(queries[1].is_empty());
        }

        // 5) Install via full `http://127.0.0.1:...` presigned S3-style URL (must NOT forward Bearer)
        let dest_s3 = home.join("installed-s3");
        let inst_s3 = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplateInstall {
                    api_base_url: None,
                    template_id: "tpl_s3".into(),
                    dest_dir: dest_s3.to_string_lossy().to_string(),
                    project_name: "S3 App".into(),
                overwrite: false,
                },
            )
            .await;
        assert!(inst_s3.ok, "inst_s3 failed: {:?}", inst_s3.error);
        assert!(!*state_ref.s3_saw_auth_header.lock().await);
        assert!(
            fs::read_to_string(dest_s3.join("src/app.ts"))
                .unwrap()
                .contains("S3 App")
        );

        // Verify both imported projects are indexed
        let listed_projects = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
            .await;
        assert!(listed_projects.ok);
        let proj_names: Vec<String> = listed_projects.data.unwrap()["projects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_string())
            .collect();
        assert!(proj_names.contains(&"Rel App".to_string()));
        assert!(proj_names.contains(&"S3 App".to_string()));
        assert!(is_mutating_command_id("cloud.template.install"));

        api_task.abort();
        s3_task.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn beta1_cloud_shared_projects_and_p2p_net_push_pull_end_to_end() {
        use axum::{
            Json, Router,
            body::Bytes,
            extract::{Path as AxumPath, State},
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::{get, post},
        };
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;
        use wpmmcc_p2p_sync::{
            chunked::reassemble_verified_chunks,
            identity::verify_ed25519,
        };

        let home = temp_dir("cloud-p2p-home");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("cloud-p2p")));
        let mut events_rx = bus.subscribe();

        let cloud_signer = Arc::new(DeviceIdentity::generate_ephemeral().unwrap());

        type ChunkStore = Arc<Mutex<BTreeMap<(String, u32), (Vec<u8>, String)>>>;

        #[derive(Clone)]
        struct MockNetState {
            signer: Arc<DeviceIdentity>,
            peers: Arc<Mutex<Vec<serde_json::Value>>>,
            chunks: ChunkStore,
        }

        let state = MockNetState {
            signer: cloud_signer,
            peers: Arc::new(Mutex::new(Vec::new())),
            chunks: Arc::new(Mutex::new(BTreeMap::new())),
        };

        let router = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_p2p_1",
                        "email": "p2p@wpmmcc.dev",
                        "is_paid_member": true,
                        "relay_remaining_bytes": 50_000_000
                    }))
                }),
            )
            .route(
                "/v1/shared-projects",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer tok_p2p_ok" {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({ "ok": false, "error": "unauthorized" })),
                        )
                            .into_response();
                    }
                    Json(serde_json::json!({
                        "ok": true,
                        "shared_projects": [
                            {
                                "shared_project_id": "shr_beta1",
                                "owner_user_id": "usr_p2p_1",
                                "name": "Beta1 Sync Workspace",
                                "created_at": "2026-11-29T00:00:00Z",
                                "my_role": "owner"
                            }
                        ]
                    }))
                    .into_response()
                }),
            )
            .route(
                "/v1/shared-projects/{id}/rendezvous",
                post(
                    |State(st): State<MockNetState>,
                     headers: HeaderMap,
                     AxumPath(id): AxumPath<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bearer tok_p2p_ok" {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({ "ok": false, "error": "unauthorized" })),
                            )
                                .into_response();
                        }
                        let node_id = body["node_id"].as_str().unwrap_or("").to_string();
                        let public_key_b64 = body["public_key_b64"].as_str().unwrap_or("").to_string();
                        let mut peers = st.peers.lock().await;
                        peers.push(serde_json::json!({
                            "user_id": "usr_p2p_1",
                            "role": "owner",
                            "node_id": node_id,
                            "public_key_b64": public_key_b64,
                            "direct_addrs": [],
                            "last_seen_at": "2026-11-29T00:00:00Z"
                        }));
                        Json(serde_json::json!({
                            "ok": true,
                            "shared_project_id": id,
                            "peers": peers.clone()
                        }))
                        .into_response()
                    },
                ),
            )
            .route(
                "/v1/shared-projects/{id}/relay-ticket",
                post(
                    |State(st): State<MockNetState>,
                     headers: HeaderMap,
                     AxumPath(id): AxumPath<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bearer tok_p2p_ok" {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({ "ok": false, "error": "unauthorized" })),
                            )
                                .into_response();
                        }
                        let node_id = body["node_id"].as_str().unwrap_or("").to_string();
                        let mut ticket = RelayTicket {
                            version: wpmmcc_p2p_sync::transport::RELAY_TICKET_VERSION_V2,
                            ticket_id: "tkt_beta1".into(),
                            reservation_id: "rsv_beta1".into(),
                            relay_id: "relay-default".into(),
                            user_id: "usr_p2p_1".into(),
                            shared_project_id: id,
                            node_id,
                            max_bps: 10_000_000,
                            reserved_bytes: 50_000_000,
                            remaining_bytes: 50_000_000,
                            issued_used_bytes: 0,
                            expires_at: Utc::now().timestamp() + 600,
                            signature_b64: String::new(),
                        };
                        let sig = st
                            .signer
                            .sign(ticket.canonical_signing_message().as_bytes());
                        ticket.signature_b64 = test_b64_encode(&sig);
                        Json(serde_json::json!({
                            "ok": true,
                            "ticket": ticket
                        }))
                        .into_response()
                    },
                ),
            )
            .route(
                "/v1/relay/chunks/{tid}/status",
                get(
                    |State(st): State<MockNetState>,
                     headers: HeaderMap,
                     AxumPath(tid): AxumPath<String>| async move {
                        let raw_ticket = headers
                            .get("X-Relay-Ticket")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let Ok(ticket) = RelayTicket::from_header_b64(raw_ticket) else {
                            return (StatusCode::UNAUTHORIZED, "bad ticket").into_response();
                        };
                        if !verify_ed25519(
                            &st.signer.public_key_b64,
                            ticket.canonical_signing_message().as_bytes(),
                            &ticket.signature_b64,
                        ) {
                            return (StatusCode::UNAUTHORIZED, "bad ticket sig").into_response();
                        }
                        let guard = st.chunks.lock().await;
                        let indices: Vec<u32> = guard
                            .keys()
                            .filter(|(t, _)| t == &tid)
                            .map(|(_, idx)| *idx)
                            .collect();
                        Json(serde_json::json!({
                            "ok": true,
                            "received_chunks": indices
                        }))
                        .into_response()
                    },
                ),
            )
            .route(
                "/v1/relay/chunks/{tid}/{idx}",
                post(
                    |State(st): State<MockNetState>,
                     headers: HeaderMap,
                     AxumPath((tid, idx)): AxumPath<(String, u32)>,
                     body: Bytes| async move {
                        let raw_ticket = headers
                            .get("X-Relay-Ticket")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let Ok(ticket) = RelayTicket::from_header_b64(raw_ticket) else {
                            return (StatusCode::UNAUTHORIZED, "bad ticket").into_response();
                        };
                        if !verify_ed25519(
                            &st.signer.public_key_b64,
                            ticket.canonical_signing_message().as_bytes(),
                            &ticket.signature_b64,
                        ) {
                            return (StatusCode::UNAUTHORIZED, "bad ticket sig").into_response();
                        }
                        let chunk_hash = headers
                            .get("X-Chunk-Blake3")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let vec_body = body.to_vec();
                        if reassemble_verified_chunks(std::slice::from_ref(&vec_body), &chunk_hash)
                            .is_err()
                        {
                            return (StatusCode::BAD_REQUEST, "chunk blake3 mismatch")
                                .into_response();
                        }
                        st.chunks.lock().await.insert((tid, idx), (vec_body, chunk_hash));
                        Json(serde_json::json!({ "ok": true })).into_response()
                    },
                )
                .get(
                    |State(st): State<MockNetState>,
                     headers: HeaderMap,
                     AxumPath((tid, idx)): AxumPath<(String, u32)>| async move {
                        let raw_ticket = headers
                            .get("X-Relay-Ticket")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let Ok(ticket) = RelayTicket::from_header_b64(raw_ticket) else {
                            return (StatusCode::UNAUTHORIZED, "bad ticket").into_response();
                        };
                        if !verify_ed25519(
                            &st.signer.public_key_b64,
                            ticket.canonical_signing_message().as_bytes(),
                            &ticket.signature_b64,
                        ) {
                            return (StatusCode::UNAUTHORIZED, "bad ticket sig").into_response();
                        }
                        let guard = st.chunks.lock().await;
                        let Some((bytes, hash)) = guard.get(&(tid, idx)) else {
                            return (StatusCode::NOT_FOUND, "missing chunk").into_response();
                        };
                        (
                            StatusCode::OK,
                            [
                                (
                                    axum::http::header::CONTENT_TYPE,
                                    "application/octet-stream".to_string(),
                                ),
                                (
                                    axum::http::header::HeaderName::from_static("x-chunk-blake3"),
                                    hash.clone(),
                                ),
                            ],
                            bytes.clone(),
                        )
                            .into_response()
                    },
                ),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // Initialize sender & receiver projects
        let sender_dir = home.join("peer-sender");
        let receiver_dir = home.join("peer-receiver");
        for (dir, name) in [(&sender_dir, "Sender App"), (&receiver_dir, "Receiver App")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Web,
                    overwrite: false,
                    },
                )
                .await
                .ok
            );
        }

        // Before login: CloudSharedProjectsList & P2pNetPush must fail cleanly
        let unauth_shared = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudSharedProjectsList,
            )
            .await;
        assert!(!unauth_shared.ok);
        assert_eq!(
            unauth_shared.error.unwrap().code,
            ErrorCode::AuthScopeViolation
        );

        let unauth_push = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&sender_dir),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_beta1".into(),
                    relay_url: base_url.clone(),
                    transfer_id: None,
                    e2ee_key: None,
                    force_full: false,
                },
            )
            .await;
        assert!(!unauth_push.ok);
        assert_eq!(
            unauth_push.error.unwrap().code,
            ErrorCode::AuthScopeViolation
        );

        // Log in
        let login = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudLogin {
                    api_base_url: base_url.clone(),
                    email: "p2p@wpmmcc.dev".into(),
                    access_token: "tok_p2p_ok".into(),
                },
            )
            .await;
        assert!(login.ok);

        // List shared projects
        let shared = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudSharedProjectsList,
            )
            .await;
        assert!(shared.ok, "shared list failed: {:?}", shared.error);
        let shared_items: Vec<CloudSharedProjectItem> =
            serde_json::from_value(shared.data.unwrap()["shared_projects"].clone()).unwrap();
        assert_eq!(shared_items.len(), 1);
        assert_eq!(shared_items[0].shared_project_id, "shr_beta1");
        assert_eq!(shared_items[0].my_role, "owner");

        // Prepare sender changes (with CRLF normalization + forbidden .env that must NOT sync)
        fs::create_dir_all(sender_dir.join("src")).unwrap();
        fs::write(
            sender_dir.join("src/sync_feature.ts"),
            "export const synced = true;\r\n",
        )
        .unwrap();
        fs::write(sender_dir.join("README.md"), "# Sender App\n").unwrap();
        fs::write(sender_dir.join(".env"), "TOP_SECRET=do_not_sync\n").unwrap();
        // Create conflict on receiver README.md
        fs::write(receiver_dir.join("README.md"), "# Receiver local edit\n").unwrap();

        // Push via P2pNetPush
        let push_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&sender_dir),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_beta1".into(),
                    relay_url: base_url.clone(),
                    transfer_id: Some("xfer_beta1_e2e".into()),
                    e2ee_key: None,
                    force_full: false,
                },
            )
            .await;
        assert!(push_res.ok, "push failed: {:?}", push_res.error);
        let push_rep: CloudP2pSyncReport = serde_json::from_value(push_res.data.unwrap()).unwrap();
        assert_eq!(push_rep.direction, "push");
        assert_eq!(push_rep.shared_project_id, "shr_beta1");
        assert_eq!(push_rep.transfer_id, "xfer_beta1_e2e");
        assert!(push_rep.chunk_count >= 1);
        assert_eq!(push_rep.peer_count, 1);
        assert!(!push_rep.applied);
        assert!(push_rep.e2ee_encrypted);
        assert!(push_rep.signature_verified);
        assert_eq!(push_rep.transport, "relay");

        // Pull dry-run diff (`apply_now: false`)
        let diff_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&receiver_dir),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_beta1".into(),
                    relay_url: base_url.clone(),
                    transfer_id: push_rep.transfer_id.clone(),
                    total_chunks: push_rep.chunk_count,
                    expected_blake3: push_rep.bundle_blake3.clone(),
                    apply_now: false,
                    e2ee_key: None,
                    direct_addr: None,
                },
            )
            .await;
        assert!(diff_res.ok, "pull diff failed: {:?}", diff_res.error);
        let diff_rep: CloudP2pSyncReport = serde_json::from_value(diff_res.data.unwrap()).unwrap();
        assert_eq!(diff_rep.direction, "pull");
        assert!(!diff_rep.applied);
        assert!(diff_rep.apply_report.is_none());
        let diff = diff_rep.diff.unwrap();
        assert!(
            diff.entries
                .iter()
                .any(|e| e.path == "src/sync_feature.ts" && e.action == "add")
        );
        assert!(
            diff.entries
                .iter()
                .any(|e| e.path == "README.md" && e.conflict)
        );
        assert!(!receiver_dir.join("src/sync_feature.ts").exists());

        // Tampered expected_blake3 MUST be rejected
        let bad_hash_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&receiver_dir),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_beta1".into(),
                    relay_url: base_url.clone(),
                    transfer_id: push_rep.transfer_id.clone(),
                    total_chunks: push_rep.chunk_count,
                    expected_blake3: "0".repeat(64),
                    apply_now: false,
                    e2ee_key: None,
                    direct_addr: None,
                },
            )
            .await;
        assert!(!bad_hash_res.ok);

        // Pull and apply (`apply_now: true`)
        let apply_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&receiver_dir),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_beta1".into(),
                    relay_url: base_url.clone(),
                    transfer_id: push_rep.transfer_id.clone(),
                    total_chunks: push_rep.chunk_count,
                    expected_blake3: push_rep.bundle_blake3.clone(),
                    apply_now: true,
                    e2ee_key: None,
                    direct_addr: None,
                },
            )
            .await;
        assert!(apply_res.ok, "pull apply failed: {:?}", apply_res.error);
        let apply_rep: CloudP2pSyncReport = serde_json::from_value(apply_res.data.unwrap()).unwrap();
        assert_eq!(apply_rep.direction, "pull");
        assert!(apply_rep.applied);
        assert!(apply_rep.diff.is_none());
        let applied = apply_rep.apply_report.unwrap();
        assert!(applied.safety_checkpoint_id.starts_with("CP-"));
        assert!(
            applied
                .applied_files
                .contains(&"src/sync_feature.ts".to_string())
        );

        let synced_content = fs::read_to_string(receiver_dir.join("src/sync_feature.ts")).unwrap();
        assert_eq!(synced_content, "export const synced = true;\n");
        assert!(!receiver_dir.join(".env").exists());

        // Verify `p2p.synced` event was emitted and mutating command ID registered
        let mut saw_p2p_synced = false;
        while let Ok(evt) = events_rx.try_recv() {
            if evt.event == "p2p.synced" {
                saw_p2p_synced = true;
            }
        }
        assert!(saw_p2p_synced);
        assert!(is_mutating_command_id("p2p.net.pull"));

        srv_task.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn all_45_official_templates_instantiate_pass_preflight_and_offline_checks() {
        let home = temp_dir("official-45-preflight");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("official-45")));

        let cat_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateCatalogOfficial,
            )
            .await;
        assert!(cat_res.ok);
        let templates: Vec<wpmmcc_protocol::OfficialTemplateSummary> =
            serde_json::from_value(cat_res.data.unwrap()["templates"].clone()).unwrap();
        assert_eq!(templates.len(), 45);

        let has_python3 = ensure_test_python_runner(&bus.profile.bin_dir).is_some();

        for tpl in templates {
            let dest = home.join(&tpl.template_id);
            let inst_res = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::TemplateInstantiateOfficial {
                        template_id: tpl.template_id.clone(),
                        dest_dir: dest.to_string_lossy().to_string(),
                        project_name: format!("Test {}", tpl.template_id),
                        overwrite: false,
                    },
                )
                .await;
            assert!(
                inst_res.ok,
                "failed to instantiate {}: {:?}",
                tpl.template_id, inst_res.error
            );

            // workspace.toml must parse cleanly
            let recipe = load_workspace_recipe(&dest).expect("workspace.toml valid");
            assert_eq!(recipe.profile, tpl.profile);

            // Delivery release preflight must pass with 0 errors
            let preflight_res = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&dest),
                    CommandRequest::ReleasePreflight,
                )
                .await;
            assert!(preflight_res.ok);
            let preflight: wpmmcc_protocol::ReleasePreflightReport =
                serde_json::from_value(preflight_res.data.unwrap()).unwrap();
            assert!(
                preflight.passed && preflight.error_count == 0 && preflight.warning_count == 0,
                "preflight failed or warned for {}: {:?}",
                tpl.template_id, preflight.findings
            );

            if has_python3 {
                let targets = wpmmcc_preview_proxy::load_run_targets(&dest).unwrap();
                assert!(!targets.is_empty(), "run.json empty for {}", tpl.template_id);
                let first = &targets[0];
                let mut inputs = BTreeMap::new();
                for inp in &first.inputs {
                    if let Some(def) = &inp.default {
                        inputs.insert(inp.name.clone(), def.clone());
                    }
                }
                let run_res = bus
                    .dispatch(
                        &CallerContext::HumanUi,
                        Some(&dest),
                        CommandRequest::TestRun {
                            target_id: first.id.clone(),
                            inputs,
                        },
                    )
                    .await;
                assert!(
                    run_res.ok,
                    "test.run failed for {} ({}): {:?}",
                    tpl.template_id, first.id, run_res.error
                );
                let run_data: wpmmcc_protocol::RunExecutionResult =
                    serde_json::from_value(run_res.data.unwrap()).unwrap();
                assert_eq!(
                    run_data.exit_code, 0,
                    "non-zero exit for {}: stderr={}",
                    tpl.template_id, run_data.stderr_excerpt
                );
            }
        }

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn wordpress_cms_template_preflight_zero_warnings_php_shim_and_release_export_tar_gz() {
        let home = temp_dir("wp-cms-e2e");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("wp-e2e")));
        let mut events_rx = bus.subscribe();
        let dest = home.join("my-wp-site");

        let inst_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateInstantiateOfficial {
                    template_id: "official-web-wordpress-cms".into(),
                    dest_dir: dest.to_string_lossy().to_string(),
                    project_name: "Enterprise CMS".into(),
                overwrite: false,
                },
            )
            .await;
        assert!(inst_res.ok, "instantiate failed: {:?}", inst_res.error);

        // Verify workspace.toml has cms, theme-dev, and edge with {{port}} templates
        let recipe = load_workspace_recipe(&dest).unwrap();
        assert_eq!(recipe.services.len(), 3);
        let theme_dev = recipe.services.iter().find(|s| s.id == "theme-dev").unwrap();
        assert_eq!(theme_dev.port, Some(18342));
        assert_eq!(
            theme_dev.health_url.as_deref(),
            Some("http://127.0.0.1:{{port}}/health")
        );

        // ReleasePreflight must pass with ZERO errors AND ZERO warnings!
        let preflight_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&dest),
                CommandRequest::ReleasePreflight,
            )
            .await;
        assert!(preflight_res.ok);
        let preflight: wpmmcc_protocol::ReleasePreflightReport =
            serde_json::from_value(preflight_res.data.unwrap()).unwrap();
        assert!(
            preflight.passed && preflight.error_count == 0 && preflight.warning_count == 0,
            "expected zero errors and zero warnings for WordPress CMS template, got: {:?}",
            preflight.findings
        );

        // If php is available, verify wp_shim.php renders theme + auto-loaded plugin!
        let has_php = std::process::Command::new("php")
            .arg("-v")
            .output()
            .is_ok_and(|o| o.status.success());
        if has_php {
            let plugin_dir = dest.join("wp-content/plugins/demo-badge");
            fs::create_dir_all(&plugin_dir).unwrap();
            fs::write(
                plugin_dir.join("demo-badge.php"),
                "<?php\nadd_filter('the_content', function (string $c): string { return $c . '<p class=\"plugin-ok\">PLUGIN_HOOK_ACTIVE</p>'; });\n",
            )
            .unwrap();

            let shim_out = std::process::Command::new("php")
                .arg("scripts/wp_shim.php")
                .current_dir(&dest)
                .output()
                .unwrap();
            assert!(
                shim_out.status.success(),
                "wp_shim.php failed: {}",
                String::from_utf8_lossy(&shim_out.stderr)
            );
            let html = String::from_utf8_lossy(&shim_out.stdout);
            assert!(html.contains("Enterprise CMS"));
            assert!(html.contains("/style.css"));
            assert!(html.contains("PLUGIN_HOOK_ACTIVE"));
        }

        // Verify cms_check passes (including php -l across wp-content & scripts)
        let has_python3 = ensure_test_python_runner(&bus.profile.bin_dir).is_some();
        if has_python3 {
            let run_res = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&dest),
                    CommandRequest::TestRun {
                        target_id: "cms_check".into(),
                        inputs: BTreeMap::new(),
                    },
                )
                .await;
            assert!(run_res.ok, "cms_check failed: {:?}", run_res.error);
            let run_data: wpmmcc_protocol::RunExecutionResult =
                serde_json::from_value(run_res.data.unwrap()).unwrap();
            assert_eq!(run_data.exit_code, 0, "stderr={}", run_data.stderr_excerpt);

            // Verify broken PHP syntax fails cms_check with non-zero exit when php is installed
            if has_php {
                let broken_plugin = dest.join("wp-content/plugins/broken-test/broken.php");
                fs::create_dir_all(broken_plugin.parent().unwrap()).unwrap();
                fs::write(&broken_plugin, "<?php echo ;\n").unwrap();
                let bad_run = bus
                    .dispatch(
                        &CallerContext::HumanUi,
                        Some(&dest),
                        CommandRequest::TestRun {
                            target_id: "cms_check".into(),
                            inputs: BTreeMap::new(),
                        },
                    )
                    .await;
                assert!(bad_run.ok);
                let bad_data: wpmmcc_protocol::RunExecutionResult =
                    serde_json::from_value(bad_run.data.unwrap()).unwrap();
                assert_ne!(bad_data.exit_code, 0, "expected php syntax error to fail cms_check");
                let _ = fs::remove_dir_all(dest.join("wp-content/plugins/broken-test"));
            }

            // Exercise live wp_theme_dev_server.py on an ephemeral port
            let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let free_port = probe_listener.local_addr().unwrap().port();
            drop(probe_listener);

            let py_bin = ["python3", "python"]
                .into_iter()
                .find(|bin| {
                    std::process::Command::new(bin)
                        .arg("--version")
                        .output()
                        .is_ok_and(|o| o.status.success())
                })
                .unwrap_or("python3");
            let mut srv = tokio::process::Command::new(py_bin)
                .arg("scripts/wp_theme_dev_server.py")
                .current_dir(&dest)
                .env("PORT", free_port.to_string())
                .spawn()
                .unwrap();

            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let base = format!("http://127.0.0.1:{free_port}");
            let mut healthy = false;
            for _ in 0..25 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                if let Ok(r) = client.get(format!("{base}/health")).send().await
                    && r.status().is_success()
                {
                    let body: serde_json::Value = r.json().await.unwrap();
                    assert_eq!(body["ok"], true);
                    assert_eq!(body["service"], "wp-theme-dev");
                    healthy = true;
                    break;
                }
            }
            assert!(healthy, "wp_theme_dev_server.py did not become healthy");

            let css = client.get(format!("{base}/style.css")).send().await.unwrap();
            assert_eq!(css.status().as_u16(), 200);
            assert!(css.text().await.unwrap().contains("WPMMCC Starter"));

            let home_resp = client.get(format!("{base}/")).send().await.unwrap();
            assert_eq!(home_resp.status().as_u16(), 200);
            let home_html = home_resp.text().await.unwrap();
            assert!(home_html.contains("Enterprise CMS"));
            assert!(home_html.contains("/style.css"));

            let asset_resp = client.get(format!("{base}/assets/theme.json")).send().await.unwrap();
            assert_eq!(asset_resp.status().as_u16(), 200);

            let trav_resp = client.get(format!("{base}/assets/..%2F..%2Fwpmmcc.json")).send().await.unwrap();
            assert_eq!(trav_resp.status().as_u16(), 403);

            let _ = srv.kill().await;
            let _ = srv.wait().await;
        }

        // L3 ReleaseExport creates a real .tar.gz preserving WordPress/MariaDB compose
        let export_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&dest),
                CommandRequest::ReleaseExport {
                    version: "1.0.0".into(),
                    strict: false,
                },
            )
            .await;
        assert!(export_res.ok, "ReleaseExport failed: {:?}", export_res.error);
        let data = export_res.data.unwrap();
        assert_eq!(data["exported"], true);
        assert!(data["archive_bytes"].as_u64().unwrap() > 0);
        assert_eq!(data["sha256"].as_str().unwrap().len(), 64);
        let archive_path = PathBuf::from(data["archive_path"].as_str().unwrap());
        assert!(archive_path.is_file());

        let prod_compose = fs::read_to_string(
            dest.join("releases/v1.0.0/deploy/docker-compose.prod.yml"),
        )
        .unwrap();
        assert!(prod_compose.contains("docker.io/library/wordpress:php8.3-apache"));
        assert!(prod_compose.contains("wp-content/plugins"));

        let mut saw_exported = false;
        while let Ok(evt) = events_rx.try_recv() {
            if evt.event == "release.exported" {
                saw_exported = true;
            }
        }
        assert!(saw_exported);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn antigravity_scoped_project_install_scan_and_uninstall_via_command_bus() {
        let home = temp_dir("agy-bus-e2e");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("agy-e2e")));
        let proj = home.join("demo-ws");

        if !bus.resolve_effective_mcp_bin().is_file() {
            fs::create_dir_all(&bus.profile.bin_dir).unwrap();
            let mcp_bin = bus.profile.mcp_binary_path();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::write(
                    &mcp_bin,
                    "#!/bin/sh\necho '{\"ok\":true,\"tool_count\":11,\"l3_exposed\":false}'\n",
                )
                .unwrap();
                fs::set_permissions(&mcp_bin, fs::Permissions::from_mode(0o755)).unwrap();
            }
            #[cfg(windows)]
            {
                let stub_rs = home.join("mcp_self_check_stub.rs");
                fs::write(
                    &stub_rs,
                    "fn main() { println!(\"{\\\"ok\\\":true,\\\"tool_count\\\":11,\\\"l3_exposed\\\":false}\"); }\n",
                )
                .unwrap();
                let st = std::process::Command::new("rustc")
                    .arg(&stub_rs)
                    .arg("-o")
                    .arg(&mcp_bin)
                    .status()
                    .expect("compile windows mcp self-check stub");
                assert!(st.success(), "failed to compile windows mcp stub");
            }
        }

        let init_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "AGY Scoped Demo".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init_res.ok);

        let inst_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AgentInstall {
                    agent_id: "antigravity".into(),
                    scope: "project".into(),
                },
            )
            .await;
        assert!(inst_res.ok, "AgentInstall failed: {:?}", inst_res.error);
        let status: wpmmcc_protocol::AgentAdapterStatus =
            serde_json::from_value(inst_res.data.unwrap()).unwrap();
        assert_eq!(status.id, "antigravity");
        assert_eq!(status.status, "connected_healthy");
        assert!(status.skills_synced);

        let plugin_dir = proj.join(".agents/plugins/wpmmcc-dev");
        let mcp_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(plugin_dir.join("mcp_config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            mcp_json["mcpServers"]["wpmmcc-dev"]["args"],
            serde_json::json!(["--profile", "agy-e2e"])
        );

        let scan_res = bus
            .dispatch(&CallerContext::HumanUi, Some(&proj), CommandRequest::AgentScan)
            .await;
        assert!(scan_res.ok);
        let adapters: Vec<wpmmcc_protocol::AgentAdapterStatus> =
            serde_json::from_value(scan_res.data.unwrap()).unwrap();
        let agy = adapters.iter().find(|a| a.id == "antigravity").unwrap();
        assert_eq!(agy.status, "connected_healthy");
        assert!(agy.config_path.as_deref().unwrap().ends_with("mcp_config.json"));

        let uninst_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AgentUninstall {
                    agent_id: "antigravity".into(),
                    scope: "project".into(),
                },
            )
            .await;
        assert!(uninst_res.ok, "AgentUninstall failed: {:?}", uninst_res.error);
        assert!(!plugin_dir.exists());

        let _ = fs::remove_dir_all(home);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn compose_dev_local_auto_provisions_required_secrets_without_leaking_values() {
        use std::os::unix::fs::PermissionsExt;

        let home = temp_dir("compose-autosecret");
        let profile = ProfileConfig::resolve_with_home(&home, Some("autosecret"));
        let bus = CommandBus::new(profile.clone());

        // Stage a mock `podman` binary in profile.bin_dir so it wins PATH resolution safely.
        let capture_file = home.join("podman_capture.txt");
        let mock_podman = profile.bin_dir.join("podman");
        fs::write(
            &mock_podman,
            format!(
                "#!/bin/sh\necho \"PG_PASS=$PG_PASS PORT=$PORT APP_PORT=$APP_PORT ARGS=$*\" >> \"{}\"\necho \"mock-compose-ok\"\n",
                capture_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock_podman, fs::Permissions::from_mode(0o755)).unwrap();

        let dest = home.join("mono-proj");
        let inst = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateInstantiateOfficial {
                    template_id: "official-monorepo-fullstack".into(),
                    dest_dir: dest.to_string_lossy().to_string(),
                    project_name: "Mono Secret Test".into(),
                overwrite: false,
                },
            )
            .await;
        assert!(inst.ok, "instantiate failed: {:?}", inst.error);

        // First `env up --service db` must auto-provision PG_PASS and emit advisory warning.
        let up1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&dest),
                CommandRequest::EnvControl {
                    target_service: Some("db".into()),
                    action: EnvAction::Up,
                    command: None,
                },
            )
            .await;
        assert!(up1.ok, "env up failed: {:?}", up1.error);
        assert_eq!(up1.data.as_ref().unwrap()["port"], 18332);
        let warn = up1
            .advisory_warnings
            .iter()
            .find(|w| w.code == "ENV_DEV_SECRET_AUTO_PROVISIONED")
            .expect("expected ENV_DEV_SECRET_AUTO_PROVISIONED warning");
        assert!(warn.message.contains("PG_PASS"));

        // Verify persisted secret is 24-char alphanumeric and NEVER leaked into warning/data.
        let proj = load_project(&dest).unwrap();
        let resolved = resolve_runtime_secrets(&bus.secrets, &dest, &proj.project_id, "dev");
        let pg_pass = resolved.get("PG_PASS").expect("PG_PASS persisted in vault");
        assert_eq!(pg_pass.len(), 24);
        assert!(pg_pass.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(!warn.message.contains(pg_pass));
        assert!(!serde_json::to_string(&up1).unwrap().contains(pg_pass));

        let cap1 = fs::read_to_string(&capture_file).unwrap();
        assert!(cap1.contains(&format!("PG_PASS={pg_pass} PORT=18332 APP_PORT=18332")));

        // Second `env up --service db` must reuse existing PG_PASS and NOT re-warn.
        let up2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&dest),
                CommandRequest::EnvControl {
                    target_service: Some("db".into()),
                    action: EnvAction::Up,
                    command: None,
                },
            )
            .await;
        assert!(up2.ok);
        assert!(
            up2.advisory_warnings
                .iter()
                .all(|w| w.code != "ENV_DEV_SECRET_AUTO_PROVISIONED")
        );
        let resolved2 = resolve_runtime_secrets(&bus.secrets, &dest, &proj.project_id, "dev");
        assert_eq!(resolved2.get("PG_PASS"), Some(pg_pass));

        // `env down --service db` must also report port 18332.
        let down = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&dest),
                CommandRequest::EnvControl {
                    target_service: Some("db".into()),
                    action: EnvAction::Down,
                    command: None,
                },
            )
            .await;
        assert!(down.ok);
        assert_eq!(down.data.as_ref().unwrap()["port"], 18332);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn project_delete_supports_safe_unindex_and_sandboxed_purge() {
        let home = std::env::temp_dir().join(format!(
            "wpmmcc-proj-del-{}",
            Uuid::new_v4().simple()
        ));
        let proj = home.join("projects/demo-del");
        let profile = ProfileConfig::resolve_with_home(&home, Some("proj-del-test"));
        profile.ensure_dirs().unwrap();
        let bus = CommandBus::new(profile);

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Demo Delete".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok, "{:?}", init.error);
        let pid = init.project_id.unwrap();

        // 1. Default purge_files=false removes from index but preserves disk files.
        let unindex = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectDelete {
                    project_id: pid.clone(),
                    purge_files: false,
                    delete_volumes: false,
                },
            )
            .await;
        assert!(unindex.ok, "{:?}", unindex.error);
        assert_eq!(unindex.data.as_ref().unwrap()["files_purged"], false);
        assert!(proj.join("wpmmcc.json").is_file());

        let listed = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::ProjectList)
            .await;
        assert!(listed.ok);
        let arr = listed.data.as_ref().unwrap()["projects"].as_array().unwrap();
        assert!(arr.iter().all(|p| p["project_id"] != pid));

        // 2. Reindex brings it back, then purge_files=true deletes disk directory cleanly.
        let reidx = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ProjectReindex,
            )
            .await;
        assert!(reidx.ok, "{:?}", reidx.error);

        let purged = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectDelete {
                    project_id: pid.clone(),
                    purge_files: true,
                    delete_volumes: false,
                },
            )
            .await;
        assert!(purged.ok, "{:?}", purged.error);
        assert_eq!(purged.data.as_ref().unwrap()["files_purged"], true);
        assert!(!proj.exists());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn iss01_l3_ui_tickets_enforce_crypto_hmac_single_use_scope_params_and_expiry() {
        let home = temp_dir("iss01-tickets");
        let profile = ProfileConfig::resolve_with_home(&home, Some("iss01"));
        let bus = CommandBus::new(profile.clone());

        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        for (dir, name) in [(&proj_a, "Proj A"), (&proj_b, "Proj B")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                    overwrite: false,
                    },
                )
                .await
                .ok
            );
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    Some(dir),
                    CommandRequest::SpecPropose {
                        title: format!("{name} Spec"),
                        summary_plain: "Summary".into(),
                        acceptance_criteria: vec!["ok".into()],
                    },
                )
                .await
                .ok
            );
        }

        let req_secret_a = CommandRequest::SecretSet {
            key: "API_KEY".into(),
            value: "secret-a".into(),
            env_profile: "dev".into(),
        };
        let req_secret_tampered = CommandRequest::SecretSet {
            key: "API_KEY".into(),
            value: "secret-evil".into(),
            env_profile: "dev".into(),
        };

        // 1. Forged / arbitrary non-empty --ui-nonce MUST be rejected!
        for fake in ["not-issued-by-ui", "l3t_fake.AAAA", "   ", "abc.def.ghi"] {
            let res = bus
                .dispatch(
                    &CallerContext::LocalCli {
                        interactive_tty: false,
                        ui_nonce: Some(fake.to_string()),
                    },
                    Some(&proj_a),
                    req_secret_a.clone(),
                )
                .await;
            assert!(!res.ok, "forged nonce `{fake}` MUST be rejected");
            assert_eq!(res.error.unwrap().code, ErrorCode::AuthHumanApprovalRequired);
        }

        // 2. Bare interactive_tty=true without cryptographic ticket MUST also be rejected!
        let bare_tty = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: true,
                    ui_nonce: None,
                },
                Some(&proj_a),
                req_secret_a.clone(),
            )
            .await;
        assert!(!bare_tty.ok);
        assert_eq!(
            bare_tty.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // 3. Valid ticket issued for (proj_a, req_secret_a) MUST fail for swapped project OR swapped params!
        let valid_ticket = bus
            .issue_l3_ui_ticket(Some(&proj_a), &req_secret_a, 60)
            .unwrap();
        assert!(valid_ticket.contains('.'));
        assert!(profile.data_dir.join("l3-ticket.key").is_file());

        // Swapped project (proj_b) rejected without consuming ticket
        let wrong_proj = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(valid_ticket.clone()),
                },
                Some(&proj_b),
                req_secret_a.clone(),
            )
            .await;
        assert!(!wrong_proj.ok);
        assert_eq!(
            wrong_proj.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // Swapped params rejected without consuming ticket
        let wrong_params = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(valid_ticket.clone()),
                },
                Some(&proj_a),
                req_secret_tampered,
            )
            .await;
        assert!(!wrong_params.ok);
        assert_eq!(
            wrong_params.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // Exact matching (proj_a, req_secret_a) succeeds ONCE!
        let ok_once = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(valid_ticket.clone()),
                },
                Some(&proj_a),
                req_secret_a.clone(),
            )
            .await;
        assert!(ok_once.ok, "valid ticket should succeed once: {:?}", ok_once.error);

        // Replaying the same ticket a second time MUST fail!
        let replay = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(valid_ticket),
                },
                Some(&proj_a),
                req_secret_a.clone(),
            )
            .await;
        assert!(!replay.ok);
        assert_eq!(
            replay.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // 4. Expired ticket (ttl = 0s + sleep) MUST be rejected!
        let expired_ticket = bus
            .issue_l3_ui_ticket(Some(&proj_a), &CommandRequest::SpecFreeze, 0)
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        let expired_res = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(expired_ticket),
                },
                Some(&proj_a),
                CommandRequest::SpecFreeze,
            )
            .await;
        assert!(!expired_res.ok);
        assert_eq!(
            expired_res.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // 5. Cross-instance verification (simulating UI issuing ticket -> separate CLI process redeeming it)
        let bus_cli = CommandBus::new(profile);
        let cross_ticket = bus
            .issue_l3_ui_ticket(Some(&proj_a), &CommandRequest::SpecFreeze, 60)
            .unwrap();
        let cross_ok = bus_cli
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(cross_ticket),
                },
                Some(&proj_a),
                CommandRequest::SpecFreeze,
            )
            .await;
        assert!(cross_ok.ok, "cross-process ticket verify failed: {:?}", cross_ok.error);

        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn iss02_core_bus_sandbox_rejects_parent_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let home = temp_dir("iss02-bus");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("iss02-bus")));
        let proj = home.join("proj");
        let outside = home.join("outside");
        fs::create_dir_all(&outside).unwrap();

        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Sym Bus".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        // Replace `docs` with symlink to outside directory
        fs::remove_dir_all(proj.join("docs")).unwrap();
        symlink(&outside, proj.join("docs")).unwrap();

        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AssetUpsert {
                    asset_type: AssetType::Doc,
                    id: "escape".into(),
                    title: "Escape".into(),
                    content: "must not escape".into(),
                },
            )
            .await;
        assert!(!res.ok);
        assert_eq!(res.error.unwrap().code, ErrorCode::GuardrailPathOutOfSandbox);
        assert!(!outside.join("escape.md").exists());

        // Dangling symlink on target file inside `knowledge/`
        symlink(outside.join("dangling.md"), proj.join("knowledge/trap.md")).unwrap();
        let res2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AssetUpsert {
                    asset_type: AssetType::Knowledge,
                    id: "trap".into(),
                    title: "Trap".into(),
                    content: "must not follow dangling symlink".into(),
                },
            )
            .await;
        assert!(!res2.ok);
        assert_eq!(res2.error.unwrap().code, ErrorCode::GuardrailPathOutOfSandbox);
        assert!(!outside.join("dangling.md").exists());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn iss03_04_05_direct_p2p_zero_relay_quota_incremental_e2ee_and_inbox() {
        use axum::{
            Json, Router,
            body::Bytes,
            extract::{Path as AxumPath, State},
            http::HeaderMap,
            response::IntoResponse,
            routing::{get, post},
        };
        use std::sync::atomic::{AtomicU32, Ordering};
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;

        let home = temp_dir("iss030405");
        let bus_a = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("peer-a")));
        let bus_b = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("peer-b")));

        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        for (bus, dir, name) in [
            (&bus_a, &proj_a, "Shared Direct App"),
            (&bus_b, &proj_b, "Shared Direct App"),
        ] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                    overwrite: false,
                    },
                )
                .await
                .ok
            );
        }

        #[derive(Clone)]
        struct MockCloudRelay {
            signer: Arc<DeviceIdentity>,
            peers: Arc<Mutex<BTreeMap<String, serde_json::Value>>>,
            relay_ticket_calls: Arc<AtomicU32>,
            relay_chunks: Arc<Mutex<Vec<Vec<u8>>>>,
            mailbox: Arc<Mutex<Vec<(String, serde_json::Value)>>>,
        }

        let st = MockCloudRelay {
            signer: Arc::new(DeviceIdentity::generate_ephemeral().unwrap()),
            peers: Arc::new(Mutex::new(BTreeMap::new())),
            relay_ticket_calls: Arc::new(AtomicU32::new(0)),
            relay_chunks: Arc::new(Mutex::new(Vec::new())),
            mailbox: Arc::new(Mutex::new(Vec::new())),
        };
        let st_ref = st.clone();

        let app = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_zero_quota",
                        "email": "zero@wpmmcc.dev",
                        "is_paid_member": true,
                        "relay_remaining_bytes": 0
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/rendezvous",
                post(
                    |State(s): State<MockCloudRelay>,
                     AxumPath(id): AxumPath<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        let node_id = body["node_id"].as_str().unwrap_or("").to_string();
                        let direct_addrs = body["direct_addrs"].clone();
                        let public_key_b64 = body["public_key_b64"].as_str().map(ToString::to_string);
                        let manifest_b3 = body["workspace_manifest_blake3"]
                            .as_str()
                            .map(ToString::to_string);
                        let mut peers = s.peers.lock().await;
                        let prev = peers.get(&node_id).cloned();
                        let merged_pk = public_key_b64.or_else(|| {
                            prev.as_ref()
                                .and_then(|p| p["public_key_b64"].as_str())
                                .map(ToString::to_string)
                        });
                        let merged_b3 = manifest_b3.or_else(|| {
                            prev.as_ref()
                                .and_then(|p| p["workspace_manifest_blake3"].as_str())
                                .map(ToString::to_string)
                        });
                        peers.insert(
                            node_id.clone(),
                            serde_json::json!({
                                "node_id": node_id,
                                "direct_addrs": direct_addrs,
                                "public_key_b64": merged_pk,
                                "workspace_manifest_blake3": merged_b3
                            }),
                        );
                        let list: Vec<serde_json::Value> = peers.values().cloned().collect();
                        Json(serde_json::json!({
                            "ok": true,
                            "shared_project_id": id,
                            "peers": list
                        }))
                    },
                ),
            )
            .route(
                "/v1/shared-projects/{id}/relay-ticket",
                post(
                    |State(s): State<MockCloudRelay>,
                     AxumPath(id): AxumPath<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        s.relay_ticket_calls.fetch_add(1, Ordering::SeqCst);
                        let node_id = body["node_id"].as_str().unwrap_or("").to_string();
                        let mut ticket = RelayTicket {
                            version: wpmmcc_p2p_sync::transport::RELAY_TICKET_VERSION_V2,
                            ticket_id: "tkt_r1".into(),
                            reservation_id: "rsv_r1".into(),
                            relay_id: "relay-default".into(),
                            user_id: "usr_zero_quota".into(),
                            shared_project_id: id,
                            node_id,
                            max_bps: 10_000_000,
                            reserved_bytes: 10_000_000,
                            remaining_bytes: 10_000_000,
                            issued_used_bytes: 0,
                            expires_at: Utc::now().timestamp() + 600,
                            signature_b64: String::new(),
                        };
                        let sig = s.signer.sign(ticket.canonical_signing_message().as_bytes());
                        ticket.signature_b64 = test_b64_encode(&sig);
                        Json(serde_json::json!({ "ok": true, "ticket": ticket })).into_response()
                    },
                ),
            )
            .route(
                "/v1/relay/chunks/{tid}/status",
                get(|| async {
                    Json(serde_json::json!({
                        "ok": true,
                        "received_chunks": Vec::<u32>::new(),
                        "chunk_digests": BTreeMap::<u32, String>::new()
                    }))
                }),
            )
            .route(
                "/v1/relay/chunks/{tid}/{idx}",
                post(|State(s): State<MockCloudRelay>, body: Bytes| async move {
                    s.relay_chunks.lock().await.push(body.to_vec());
                    Json(serde_json::json!({ "ok": true }))
                }),
            )
            .route(
                "/v1/relay/send",
                post(
                    |State(s): State<MockCloudRelay>, Json(env): Json<serde_json::Value>| async move {
                        let eid = format!("env_{}", Uuid::new_v4().simple());
                        s.mailbox.lock().await.push((eid.clone(), env));
                        Json(serde_json::json!({ "ok": true, "envelope_id": eid }))
                    },
                ),
            )
            .route(
                "/v1/relay/poll",
                get(|State(s): State<MockCloudRelay>, _headers: HeaderMap| async move {
                    let guard = s.mailbox.lock().await;
                    let items: Vec<serde_json::Value> = guard
                        .iter()
                        .map(|(id, env)| {
                            serde_json::json!({
                                "envelope_id": id,
                                "envelope": env
                            })
                        })
                        .collect();
                    Json(serde_json::json!({ "items": items }))
                }),
            )
            .route(
                "/v1/relay/ack",
                post(
                    |State(s): State<MockCloudRelay>, Json(req): Json<serde_json::Value>| async move {
                        let ids: Vec<String> = req["envelope_ids"]
                            .as_array()
                            .unwrap_or(&vec![])
                            .iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect();
                        let mut guard = s.mailbox.lock().await;
                        let before = guard.len();
                        guard.retain(|(id, _)| !ids.contains(id));
                        Json(serde_json::json!({ "ok": true, "acked_count": before - guard.len() }))
                    },
                ),
            )
            .with_state(st);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for bus in [&bus_a, &bus_b] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::CloudLogin {
                        api_base_url: base_url.clone(),
                        email: "zero@wpmmcc.dev".into(),
                        access_token: "tok_ok".into(),
                    },
                )
                .await
                .ok
            );
        }

        let shared_key = encode_e2ee_key_b64(&generate_project_e2ee_key().unwrap());
        let wrong_key = encode_e2ee_key_b64(&generate_project_e2ee_key().unwrap());

        // Peer B opens inbox -> binds DirectSyncListener & registers direct_addrs in rendezvous!
        let inbox_init = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::P2pSyncInbox {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: String::new(),
                },
            )
            .await;
        assert!(inbox_init.ok, "{:?}", inbox_init.error);

        // Peer A writes secret business file & pushes -> MUST use direct_p2p with 0 relay-ticket calls!
        fs::create_dir_all(proj_a.join("src")).unwrap();
        fs::write(proj_a.join("src/secret_algo.rs"), "pub const FORMULA: u32 = 424242;\n").unwrap();
        fs::write(proj_a.join("src/static_file.rs"), "pub const UNCHANGED: u32 = 1;\n").unwrap();

        let push1 = bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: base_url.clone(),
                    transfer_id: None,
                    e2ee_key: Some(shared_key.clone()),
                    force_full: false,
                },
            )
            .await;
        assert!(push1.ok, "push1 failed: {:?}", push1.error);
        let rep1: CloudP2pSyncReport = serde_json::from_value(push1.data.unwrap()).unwrap();
        assert_eq!(rep1.transport, "direct_p2p");
        assert!(rep1.e2ee_encrypted);
        assert!(rep1.signature_verified);
        assert!(!rep1.incremental);
        assert!(rep1.files_packed >= 2);
        assert_eq!(
            st_ref.relay_ticket_calls.load(Ordering::SeqCst),
            0,
            "Direct P2P MUST NOT request any relay ticket!"
        );

        // Peer B checks inbox -> discovers incoming direct transfer WITHOUT copy-pasting!
        let inbox_b = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::P2pSyncInbox {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: String::new(),
                },
            )
            .await;
        assert!(inbox_b.ok);
        let inbox_items: Vec<P2pInboxItem> =
            serde_json::from_value(inbox_b.data.unwrap()["items"].clone()).unwrap();
        assert_eq!(inbox_items.len(), 1);
        assert_eq!(inbox_items[0].source, "direct_p2p");
        assert_eq!(inbox_items[0].transfer_id, rep1.transfer_id);

        // Peer B pulling with WRONG E2EE key MUST fail!
        let wrong_pull = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: "direct".into(),
                    transfer_id: rep1.transfer_id.clone(),
                    total_chunks: 1,
                    expected_blake3: rep1.bundle_blake3.clone(),
                    apply_now: false,
                    e2ee_key: Some(wrong_key),
                    direct_addr: None,
                },
            )
            .await;
        assert!(!wrong_pull.ok, "wrong E2EE key MUST fail decryption");

        // Peer B pulls & applies with correct E2EE key -> ZERO relay calls!
        let pull1 = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: "direct".into(),
                    transfer_id: rep1.transfer_id.clone(),
                    total_chunks: 1,
                    expected_blake3: rep1.bundle_blake3.clone(),
                    apply_now: true,
                    e2ee_key: Some(shared_key.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(pull1.ok, "direct pull1 failed: {:?}", pull1.error);
        let pull_rep: CloudP2pSyncReport = serde_json::from_value(pull1.data.unwrap()).unwrap();
        assert_eq!(pull_rep.transport, "direct_p2p");
        assert!(pull_rep.e2ee_encrypted && pull_rep.signature_verified);
        assert_eq!(
            fs::read_to_string(proj_b.join("src/secret_algo.rs")).unwrap(),
            "pub const FORMULA: u32 = 424242;\n"
        );
        assert_eq!(st_ref.relay_ticket_calls.load(Ordering::SeqCst), 0);

        // Incremental Push 2: Peer A modifies ONLY 1 file -> files_packed MUST be 1 and incremental == true!
        fs::write(proj_a.join("src/secret_algo.rs"), "pub const FORMULA: u32 = 999999;\n").unwrap();
        let push2 = bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: base_url.clone(),
                    transfer_id: None,
                    e2ee_key: Some(shared_key.clone()),
                    force_full: false,
                },
            )
            .await;
        assert!(push2.ok, "push2 failed: {:?}", push2.error);
        let rep2: CloudP2pSyncReport = serde_json::from_value(push2.data.unwrap()).unwrap();
        assert!(rep2.incremental);
        assert_eq!(rep2.files_packed, 1);
        assert_ne!(rep2.transfer_id, rep1.transfer_id);

        // Peer B pulls & applies push2 so Peer B advances to v2 baseline before push3
        let pull2 = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: "direct".into(),
                    transfer_id: rep2.transfer_id.clone(),
                    total_chunks: 1,
                    expected_blake3: rep2.bundle_blake3.clone(),
                    apply_now: true,
                    e2ee_key: Some(shared_key.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(pull2.ok, "direct pull2 failed: {:?}", pull2.error);

        // Now force Relay fallback (overwrite Peer B's rendezvous addr with unreachable port, preserving baseline & pubkey)
        // and verify Relay chunks contain ZERO plaintext AND mailbox notification reaches Peer B's inbox!
        {
            let mut peers = st_ref.peers.lock().await;
            if let Some(peer_b) = peers.get_mut(&bus_b.identity.node_id) {
                peer_b["direct_addrs"] = serde_json::json!(["127.0.0.1:1"]);
            }
        }
        fs::write(
            proj_a.join("src/secret_algo.rs"),
            "pub const ULTRA_CONFIDENTIAL_MARKER: &str = \"SECRET_PLAINTEXT_MUST_NOT_APPEAR\";\n",
        )
        .unwrap();
        let push3 = bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: base_url.clone(),
                    transfer_id: None,
                    e2ee_key: Some(shared_key),
                    force_full: false,
                },
            )
            .await;
        assert!(push3.ok, "relay fallback push3 failed: {:?}", push3.error);
        let rep3: CloudP2pSyncReport = serde_json::from_value(push3.data.unwrap()).unwrap();
        assert_eq!(rep3.transport, "relay");
        assert!(rep3.e2ee_encrypted && rep3.signature_verified);
        assert_eq!(rep3.files_packed, 1);

        // Inspect raw Relay chunks: MUST start with WPME2EE1 and contain ZERO plaintext substring!
        let chunks_uploaded = st_ref.relay_chunks.lock().await;
        assert!(!chunks_uploaded.is_empty());
        assert!(chunks_uploaded[0].starts_with(b"WPME2EE1"));
        for ch in chunks_uploaded.iter() {
            assert!(
                !ch.windows(b"SECRET_PLAINTEXT_MUST_NOT_APPEAR".len())
                    .any(|w| w == b"SECRET_PLAINTEXT_MUST_NOT_APPEAR"),
                "Relay MUST NEVER see plaintext source code!"
            );
        }
        drop(chunks_uploaded);

        // Peer B polls inbox with relay_url -> discovers the Relay transfer notification automatically!
        let inbox_relay = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::P2pSyncInbox {
                    shared_project_id: "shr_direct_e2e".into(),
                    relay_url: base_url.clone(),
                },
            )
            .await;
        assert!(inbox_relay.ok);
        let relay_items: Vec<P2pInboxItem> =
            serde_json::from_value(inbox_relay.data.unwrap()["items"].clone()).unwrap();
        assert!(
            relay_items
                .iter()
                .any(|i| i.source == "relay" && i.transfer_id == rep3.transfer_id),
            "Expected relay mailbox notification in inbox, got {relay_items:?}"
        );

        srv_task.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn iss21_multi_project_and_worktree_env_control_allocate_isolated_ports() {
        let home = temp_dir("iss21-ports");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("iss21")));

        let p1 = home.join("web-1");
        let p2 = home.join("web-2");
        for (dir, name) in [(&p1, "Web One"), (&p2, "Web Two")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Web,
                    overwrite: false,
                    },
                )
                .await
                .ok
            );
        }

        // Both projects declare port = 18310/18311/18312 in workspace.toml -> MUST receive distinct allocated_ports!
        let st1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&p1),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Status,
                    command: None,
                },
            )
            .await;
        assert!(st1.ok);
        let ports1 = st1.data.unwrap()["allocated_ports"].as_object().unwrap().clone();

        let st2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&p2),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Status,
                    command: None,
                },
            )
            .await;
        assert!(st2.ok);
        let ports2 = st2.data.unwrap()["allocated_ports"].as_object().unwrap().clone();

        let p1_web = ports1["web"].as_u64().unwrap();
        let p2_web = ports2["web"].as_u64().unwrap();
        let p1_api = ports1["api"].as_u64().unwrap();
        let p2_api = ports2["api"].as_u64().unwrap();
        assert_ne!(p1_web, p2_web, "Two projects MUST NOT share the same web port");
        assert_ne!(p1_api, p2_api, "Two projects MUST NOT share the same api port");

        // Initialize git repo on p1 and create a card worktree -> worktree MUST get distinct isolated ports!
        for args in [
            vec!["init"],
            vec!["config", "user.email", "iss21@wpmmcc.dev"],
            vec!["config", "user.name", "ISS21"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&p1)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success());
        }
        let wt = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&p1),
                CommandRequest::WorktreeCreate {
                    card_id: "TASK-WT-PORT".into(),
                    branch_name: None,
                },
            )
            .await;
        assert!(wt.ok, "worktree create failed: {:?}", wt.error);
        let wt_data = wt.data.unwrap();
        let wt_path = PathBuf::from(wt_data["path"].as_str().unwrap());
        let wt_port_base = wt_data["allocated_port_base"].as_u64().unwrap();

        let st_wt = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&wt_path),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Status,
                    command: None,
                },
            )
            .await;
        assert!(st_wt.ok, "worktree env status failed: {:?}", st_wt.error);
        let wt_ports = st_wt.data.unwrap()["allocated_ports"].as_object().unwrap().clone();
        let wt_web = wt_ports["web"].as_u64().unwrap();
        let wt_api = wt_ports["api"].as_u64().unwrap();
        assert_eq!(wt_web, wt_port_base);
        assert_ne!(wt_web, p1_web);
        assert_ne!(wt_api, p1_api);
        assert_ne!(wt_web, wt_api);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r01_s09_cli_l3_queues_pending_request_and_requires_human_ui_approval() {
        let home = temp_dir("r01-s09-queue");
        let profile = ProfileConfig::resolve_with_home(&home, Some("r01-s09"));
        let bus = CommandBus::new(profile);

        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Queue Guard App".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        let req = CommandRequest::SecretSet {
            key: "PROD_API_TOKEN".into(),
            value: "super-secret-value-999".into(),
            env_profile: "prod".into(),
        };

        // 1. Even with interactive_tty: true, LocalCli without a Desktop ticket MUST fail & enqueue a pending request!
        let denied = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: true,
                    ui_nonce: None,
                },
                Some(&proj),
                req.clone(),
            )
            .await;
        assert!(!denied.ok);
        let err = denied.error.unwrap();
        assert_eq!(err.code, ErrorCode::AuthHumanApprovalRequired);
        assert!(err.hint.contains("l3req_"), "hint must contain request_id: {}", err.hint);
        assert!(err.hint.contains("--ui-ticket"), "hint must instruct --ui-ticket: {}", err.hint);

        let pending = bus.list_pending_l3_requests().unwrap();
        assert_eq!(pending.len(), 1);
        let entry = &pending[0];
        assert_eq!(entry.command_id, "secret.set");
        assert_eq!(entry.status, "pending");
        assert!(
            !entry.request_json.contains("super-secret-value-999"),
            "pending queue request_json must redact raw secret values"
        );

        // 2. LocalCli and AgentMcp MUST NEVER be allowed to approve pending requests or self-mint tickets!
        let cli_approve = bus.approve_pending_l3_request(
            &CallerContext::LocalCli {
                interactive_tty: true,
                ui_nonce: None,
            },
            &entry.request_id,
            60,
        );
        assert_eq!(
            cli_approve.unwrap_err().code,
            ErrorCode::AuthHumanApprovalRequired
        );
        let mcp_approve = bus.approve_pending_l3_request(
            &CallerContext::AgentMcp {
                session_project_id: None,
            session_id: "test-mcp-session".to_string(),
            },
            &entry.request_id,
            60,
        );
        assert_eq!(
            mcp_approve.unwrap_err().code,
            ErrorCode::AuthHumanApprovalRequired
        );
        let cli_mint = bus.issue_l3_ui_ticket_for_caller(
            &CallerContext::LocalCli {
                interactive_tty: true,
                ui_nonce: None,
            },
            Some(&proj),
            &req,
            60,
        );
        assert_eq!(cli_mint.unwrap_err().code, ErrorCode::AuthHumanApprovalRequired);

        // 3. HumanUi approval succeeds atomically ONCE and returns a single-use cryptographic ticket!
        let ticket = bus
            .approve_pending_l3_request(&CallerContext::HumanUi, &entry.request_id, 60)
            .unwrap();
        assert!(ticket.contains('.'));
        assert!(bus.list_pending_l3_requests().unwrap().is_empty());

        // Second approval of the same request_id MUST fail!
        let double_approve =
            bus.approve_pending_l3_request(&CallerContext::HumanUi, &entry.request_id, 60);
        assert_eq!(
            double_approve.unwrap_err().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // 4. Redeeming ticket via LocalCli executes the EXACT command ONCE, then fails on replay!
        let ok_once = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(ticket.clone()),
                },
                Some(&proj),
                req.clone(),
            )
            .await;
        assert!(ok_once.ok, "approved ticket should execute once: {:?}", ok_once.error);

        let replay = bus
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(ticket),
                },
                Some(&proj),
                req,
            )
            .await;
        assert!(!replay.ok);
        assert_eq!(replay.error.unwrap().code, ErrorCode::AuthHumanApprovalRequired);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r02_s05_peer_verified_incremental_baseline_and_new_member_full_fallback() {
        use axum::{
            Json, Router,
            extract::{Path as AxumPath, State},
            routing::{get, post},
        };
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;

        let home = temp_dir("r02-s05");
        let bus_a = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r02-a")));
        let bus_b = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r02-b")));
        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        for (bus, dir, name) in [
            (&bus_a, &proj_a, "Shared R02 App"),
            (&bus_b, &proj_b, "Shared R02 App"),
        ] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                    overwrite: false,
                    },
                )
                .await
                .ok
            );
        }

        #[derive(Clone, Default)]
        struct MockRdv {
            peers: Arc<Mutex<BTreeMap<String, serde_json::Value>>>,
        }
        let st = MockRdv::default();
        let app = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_r02",
                        "email": "r02@wpmmcc.dev",
                        "is_paid_member": true,
                        "relay_remaining_bytes": 1_000_000
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/rendezvous",
                post(
                    |State(s): State<MockRdv>,
                     AxumPath(id): AxumPath<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        let nid = body["node_id"].as_str().unwrap_or("").to_string();
                        let mut peers = s.peers.lock().await;
                        let prev = peers.get(&nid).cloned();
                        let b3 = body["workspace_manifest_blake3"]
                            .as_str()
                            .map(ToString::to_string)
                            .or_else(|| {
                                prev.as_ref()
                                    .and_then(|p| p["workspace_manifest_blake3"].as_str())
                                    .map(ToString::to_string)
                            });
                        let pk = body["public_key_b64"]
                            .as_str()
                            .map(ToString::to_string)
                            .or_else(|| {
                                prev.as_ref()
                                    .and_then(|p| p["public_key_b64"].as_str())
                                    .map(ToString::to_string)
                            });
                        peers.insert(
                            nid.clone(),
                            serde_json::json!({
                                "node_id": nid,
                                "direct_addrs": body["direct_addrs"],
                                "public_key_b64": pk,
                                "workspace_manifest_blake3": b3
                            }),
                        );
                        let list: Vec<serde_json::Value> = peers.values().cloned().collect();
                        Json(serde_json::json!({ "ok": true, "shared_project_id": id, "peers": list }))
                    },
                ),
            )
            .with_state(st);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for bus in [&bus_a, &bus_b] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::CloudLogin {
                        api_base_url: base_url.clone(),
                        email: "r02@wpmmcc.dev".into(),
                        access_token: "tok_r02".into(),
                    },
                )
                .await
                .ok
            );
        }

        let shared_key = encode_e2ee_key_b64(&generate_project_e2ee_key().unwrap());
        fs::create_dir_all(proj_a.join("src")).unwrap();
        fs::write(proj_a.join("src/unchanged.txt"), "keep-me-forever\n").unwrap();
        fs::write(proj_a.join("src/changed.txt"), "v1\n").unwrap();

        // Seed Peer A with a pre-existing local baseline while Peer B has NO baseline yet (new member!)
        let seed_bundle = home.join("seed.tar.zst");
        let (_, seed_manifest) =
            pack_incremental_sync_bundle_with_manifest(&proj_a, &seed_bundle, None).unwrap();
        sandbox::atomic_write_json(&sync_baseline_path(&proj_a, "shr_r02"), &seed_manifest).unwrap();

        // Peer B joins with NO workspace_manifest_blake3 yet
        assert!(
            bus_b
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::P2pSyncInbox {
                        shared_project_id: "shr_r02".into(),
                        relay_url: String::new(),
                    },
                )
                .await
                .ok
        );

        // Peer A edits ONLY changed.txt and pushes -> MUST automatically pack FULL because Peer B has no baseline!
        fs::write(proj_a.join("src/changed.txt"), "v2\n").unwrap();
        let push_for_new_peer = bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_r02".into(),
                    relay_url: "direct".into(),
                    transfer_id: None,
                    e2ee_key: Some(shared_key.clone()),
                    force_full: false,
                },
            )
            .await;
        assert!(push_for_new_peer.ok, "{:?}", push_for_new_peer.error);
        let rep1: CloudP2pSyncReport =
            serde_json::from_value(push_for_new_peer.data.unwrap()).unwrap();
        assert!(!rep1.incremental, "new peer with no baseline MUST receive FULL bundle");
        assert!(rep1.files_packed >= 2);

        // Peer B pulls & applies -> gets BOTH unchanged.txt AND changed.txt, and reports its baseline to rendezvous!
        let pull_b1 = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_r02".into(),
                    relay_url: "direct".into(),
                    transfer_id: rep1.transfer_id.clone(),
                    total_chunks: 1,
                    expected_blake3: rep1.bundle_blake3.clone(),
                    apply_now: true,
                    e2ee_key: Some(shared_key.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(pull_b1.ok, "{:?}", pull_b1.error);
        assert_eq!(
            fs::read_to_string(proj_b.join("src/unchanged.txt")).unwrap(),
            "keep-me-forever\n"
        );
        assert_eq!(fs::read_to_string(proj_b.join("src/changed.txt")).unwrap(), "v2\n");

        // Now Peer A edits ONLY changed.txt -> ALL remote peers match baseline -> strictly 1-file incremental!
        fs::write(proj_a.join("src/changed.txt"), "v3\n").unwrap();
        let push_inc = bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_r02".into(),
                    relay_url: "direct".into(),
                    transfer_id: None,
                    e2ee_key: Some(shared_key.clone()),
                    force_full: false,
                },
            )
            .await;
        assert!(push_inc.ok, "{:?}", push_inc.error);
        let rep2: CloudP2pSyncReport = serde_json::from_value(push_inc.data.unwrap()).unwrap();
        assert!(rep2.incremental, "synchronized peer MUST receive incremental delta");
        assert_eq!(rep2.files_packed, 1);

        // Peer B pulls & applies incremental v3 cleanly!
        let pull_b2 = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_r02".into(),
                    relay_url: "direct".into(),
                    transfer_id: rep2.transfer_id.clone(),
                    total_chunks: 1,
                    expected_blake3: rep2.bundle_blake3.clone(),
                    apply_now: true,
                    e2ee_key: Some(shared_key.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(pull_b2.ok, "{:?}", pull_b2.error);
        assert_eq!(fs::read_to_string(proj_b.join("src/changed.txt")).unwrap(), "v3\n");

        // force_full: true overrides incremental even when peers are synchronized!
        fs::write(proj_a.join("src/changed.txt"), "v4\n").unwrap();
        let push_forced = bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_r02".into(),
                    relay_url: "direct".into(),
                    transfer_id: None,
                    e2ee_key: Some(shared_key),
                    force_full: true,
                },
            )
            .await;
        assert!(push_forced.ok, "{:?}", push_forced.error);
        let rep3: CloudP2pSyncReport = serde_json::from_value(push_forced.data.unwrap()).unwrap();
        assert!(!rep3.incremental);
        assert!(rep3.files_packed >= 2);

        srv_task.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r09_p2p_net_pull_rejects_unregistered_or_removed_sender_pubkey() {
        use axum::{
            Json, Router,
            routing::get,
        };
        use tokio::net::TcpListener;

        let home = temp_dir("r09-pubkey");
        let bus_a = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r09-a")));
        let bus_b = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r09-b")));
        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        for (bus, dir, name) in [(&bus_a, &proj_a, "Active A"), (&bus_b, &proj_b, "Active B")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                    overwrite: false,
                    },
                )
                .await
                .ok
            );
        }

        let pk_a = bus_a.identity.public_key_b64.clone();
        let pk_b = bus_b.identity.public_key_b64.clone();
        let rogue_id = DeviceIdentity::generate_ephemeral().unwrap();
        let pk_rogue = rogue_id.public_key_b64.clone();

        let app = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_b",
                        "email": "b@wpmmcc.dev",
                        "is_paid_member": true,
                        "relay_remaining_bytes": 1_000_000
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/members",
                get(move || {
                    let pk_a = pk_a.clone();
                    let pk_b = pk_b.clone();
                    let pk_rogue = pk_rogue.clone();
                    async move {
                        Json(serde_json::json!({
                            "ok": true,
                            "key_rotation_required": true,
                            "key_epoch": 2,
                            "members": [
                                { "user_id": "usr_a", "public_key_b64": pk_a, "status": "active" },
                                { "user_id": "usr_b", "public_key_b64": pk_b, "status": "active" },
                                { "user_id": "usr_removed", "public_key_b64": pk_rogue, "status": "removed" }
                            ]
                        }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        assert!(
            bus_b
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::CloudLogin {
                        api_base_url: base_url.clone(),
                        email: "b@wpmmcc.dev".into(),
                        access_token: "tok_r09".into(),
                    },
                )
                .await
                .ok
        );

        let key = generate_project_e2ee_key().unwrap();
        let key_b64 = encode_e2ee_key_b64(&key);
        fs::create_dir_all(proj_a.join("src")).unwrap();
        fs::write(proj_a.join("src/legit.rs"), "pub const OK: bool = true;\n").unwrap();
        let bundle_path = home.join("r09.tar.zst");
        pack_incremental_sync_bundle(&proj_a, &bundle_path, None).unwrap();
        let plain = fs::read(&bundle_path).unwrap();

        let b_listener = bus_b.ensure_direct_sync_listener().await.unwrap();
        let b_dial = format!("127.0.0.1:{}", b_listener.port());

        // 1. Removed member encrypts with REAL project key & signs with rogue Ed25519 key -> MUST BE REJECTED!
        let rogue_wire =
            seal_e2ee_bundle(&plain, &key, &rogue_id, "shr_r09", "xfer_rogue").unwrap();
        let rogue_hash = direct_push_bundle(&b_dial, "shr_r09", "xfer_rogue", 1, &rogue_wire)
            .await
            .unwrap();
        let rogue_pull = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_r09".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_rogue".into(),
                    total_chunks: 1,
                    expected_blake3: rogue_hash,
                    apply_now: true,
                    e2ee_key: Some(key_b64.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(!rogue_pull.ok, "removed/unregistered Ed25519 sender MUST be rejected");
        assert_eq!(rogue_pull.error.unwrap().code, ErrorCode::AuthScopeViolation);
        assert!(!proj_b.join("src/legit.rs").exists());

        // 2. Active member bus_a signs with whitelisted Ed25519 key -> ACCEPTED + key_rotation advisory warning!
        let legit_wire =
            seal_e2ee_bundle(&plain, &key, &bus_a.identity, "shr_r09", "xfer_legit").unwrap();
        let legit_hash = direct_push_bundle(&b_dial, "shr_r09", "xfer_legit", 1, &legit_wire)
            .await
            .unwrap();
        let legit_pull = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_r09".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_legit".into(),
                    total_chunks: 1,
                    expected_blake3: legit_hash,
                    apply_now: true,
                    e2ee_key: Some(key_b64),
                    direct_addr: None,
                },
            )
            .await;
        assert!(legit_pull.ok, "active member should be accepted: {:?}", legit_pull.error);
        assert!(
            legit_pull
                .advisory_warnings
                .iter()
                .any(|w| w.code == "P2P_E2EE_KEY_ROTATION_REQUIRED"),
            "expected key rotation advisory warning"
        );
        assert!(proj_b.join("src/legit.rs").is_file());

        srv_task.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r05_p2p_net_push_resumes_from_staging_cache_with_identical_blake3_and_rejects_completed_reuse() {
        use axum::{
            Json, Router,
            body::Bytes,
            extract::{Path as AxumPath, State},
            http::{HeaderMap, StatusCode},
            response::IntoResponse,
            routing::{get, post},
        };
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;

        let home = temp_dir("r05-resume");
        let profile = ProfileConfig::resolve_with_home(&home, Some("r05-resume"));
        let bus = CommandBus::new(profile.clone());
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Resume App".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        // Write ~380 KB incompressible data so the E2EE tar.zst splits into >= 2 chunks (> 262,144B).
        fs::create_dir_all(proj.join("assets")).unwrap();
        let mut blob = Vec::with_capacity(380_000);
        let mut seed = [0u8; 32];
        while blob.len() < 380_000 {
            seed = *blake3::hash(&seed).as_bytes();
            blob.extend_from_slice(&seed);
        }
        fs::write(proj.join("assets/blob.dat"), &blob).unwrap();

        #[derive(Clone)]
        struct ResumeMock {
            signer: Arc<DeviceIdentity>,
            fail_chunk1_once: Arc<AtomicBool>,
            chunk0_uploads: Arc<AtomicU32>,
            chunk1_uploads: Arc<AtomicU32>,
            bundle_b3: Arc<Mutex<Option<String>>>,
            total_chunks: Arc<Mutex<Option<u32>>>,
            digests: Arc<Mutex<BTreeMap<u32, String>>>,
        }
        let st = ResumeMock {
            signer: Arc::new(DeviceIdentity::generate_ephemeral().unwrap()),
            fail_chunk1_once: Arc::new(AtomicBool::new(true)),
            chunk0_uploads: Arc::new(AtomicU32::new(0)),
            chunk1_uploads: Arc::new(AtomicU32::new(0)),
            bundle_b3: Arc::new(Mutex::new(None)),
            total_chunks: Arc::new(Mutex::new(None)),
            digests: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let st_ref = st.clone();

        let app = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_r05",
                        "email": "r05@wpmmcc.dev",
                        "is_paid_member": true,
                        "relay_remaining_bytes": 50_000_000
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/rendezvous",
                post(|AxumPath(id): AxumPath<String>| async move {
                    Json(serde_json::json!({ "ok": true, "shared_project_id": id, "peers": [] }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/relay-ticket",
                post(
                    |State(s): State<ResumeMock>,
                     AxumPath(id): AxumPath<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        let mut t = RelayTicket {
                            version: wpmmcc_p2p_sync::transport::RELAY_TICKET_VERSION_V2,
                            ticket_id: "tkt_r05".into(),
                            reservation_id: "rsv_r05".into(),
                            relay_id: "relay-default".into(),
                            user_id: "usr_r05".into(),
                            shared_project_id: id,
                            node_id: body["node_id"].as_str().unwrap_or("").to_string(),
                            max_bps: 10_000_000,
                            reserved_bytes: 50_000_000,
                            remaining_bytes: 50_000_000,
                            issued_used_bytes: 0,
                            expires_at: Utc::now().timestamp() + 600,
                            signature_b64: String::new(),
                        };
                        let sig = s.signer.sign(t.canonical_signing_message().as_bytes());
                        t.signature_b64 = test_b64_encode(&sig);
                        Json(serde_json::json!({ "ok": true, "ticket": t }))
                    },
                ),
            )
            .route(
                "/v1/relay/chunks/{tid}/status",
                get(|State(s): State<ResumeMock>| async move {
                    let b3 = s.bundle_b3.lock().await.clone();
                    let tc = *s.total_chunks.lock().await;
                    let digs = s.digests.lock().await.clone();
                    let recv: Vec<u32> = digs.keys().copied().collect();
                    Json(serde_json::json!({
                        "ok": true,
                        "bundle_blake3": b3,
                        "total_chunks": tc,
                        "received_chunks": recv,
                        "chunk_digests": digs
                    }))
                }),
            )
            .route(
                "/v1/relay/chunks/{tid}/{idx}",
                post(
                    |State(s): State<ResumeMock>,
                     headers: HeaderMap,
                     AxumPath((_tid, idx)): AxumPath<(String, u32)>,
                     body: Bytes| async move {
                        let req_b3 = headers
                            .get("X-Bundle-Blake3")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let req_tc = headers
                            .get("X-Total-Chunks")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.parse::<u32>().ok())
                            .unwrap_or(0);
                        {
                            let mut guard = s.bundle_b3.lock().await;
                            if let Some(ref existing) = *guard {
                                if existing != &req_b3 {
                                    return (StatusCode::CONFLICT, "bundle_blake3 conflict")
                                        .into_response();
                                }
                            } else {
                                *guard = Some(req_b3);
                            }
                        }
                        *s.total_chunks.lock().await = Some(req_tc);

                        if idx == 0 {
                            s.chunk0_uploads.fetch_add(1, Ordering::SeqCst);
                        } else if idx == 1 {
                            s.chunk1_uploads.fetch_add(1, Ordering::SeqCst);
                            if s.fail_chunk1_once.swap(false, Ordering::SeqCst) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, "simulated mid-transfer drop")
                                    .into_response();
                            }
                        }
                        let ch_hash = blake3::hash(&body).to_hex().to_string();
                        s.digests.lock().await.insert(idx, ch_hash);
                        Json(serde_json::json!({ "ok": true })).into_response()
                    },
                ),
            )
            .with_state(st);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudLogin {
                    api_base_url: base_url.clone(),
                    email: "r05@wpmmcc.dev".into(),
                    access_token: "tok_r05".into(),
                },
            )
            .await
            .ok
        );

        let shared_key = encode_e2ee_key_b64(&generate_project_e2ee_key().unwrap());

        // Attempt 1: uploads chunk 0, fails on chunk 1 -> staging .wire & .json { completed: false } kept!
        let attempt1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_r05".into(),
                    relay_url: base_url.clone(),
                    transfer_id: Some("xfer_r05_resumable".into()),
                    e2ee_key: Some(shared_key.clone()),
                    force_full: false,
                },
            )
            .await;
        assert!(!attempt1.ok, "attempt 1 should fail mid-way on chunk 1");
        assert_eq!(st_ref.chunk0_uploads.load(Ordering::SeqCst), 1);
        assert_eq!(st_ref.chunk1_uploads.load(Ordering::SeqCst), 1);
        let staged_wire = profile
            .data_dir
            .join("p2p-staging/shr_r05_xfer_r05_resumable.wire");
        assert!(staged_wire.is_file(), "staging .wire must persist on failure");
        let first_bundle_b3 = st_ref.bundle_b3.lock().await.clone().unwrap();

        // Attempt 2: retry SAME transfer_id -> MUST reuse exact .wire, skip chunk 0, upload chunk 1, succeed!
        let attempt2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_r05".into(),
                    relay_url: base_url.clone(),
                    transfer_id: Some("xfer_r05_resumable".into()),
                    e2ee_key: Some(shared_key.clone()),
                    force_full: false,
                },
            )
            .await;
        assert!(attempt2.ok, "resumed attempt 2 must succeed: {:?}", attempt2.error);
        let rep2: CloudP2pSyncReport = serde_json::from_value(attempt2.data.unwrap()).unwrap();
        assert_eq!(rep2.bundle_blake3, first_bundle_b3, "must reuse identical wire_blake3");
        assert!(rep2.chunk_count >= 2);
        assert_eq!(
            st_ref.chunk0_uploads.load(Ordering::SeqCst),
            1,
            "chunk 0 MUST be skipped via digest match on resume"
        );
        assert_eq!(st_ref.chunk1_uploads.load(Ordering::SeqCst), 2);
        assert!(!staged_wire.exists(), "staging .wire must be cleaned up after completion");

        // Attempt 3: reusing COMPLETED transfer_id MUST be rejected with InvalidParams!
        let attempt3 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_r05".into(),
                    relay_url: base_url,
                    transfer_id: Some("xfer_r05_resumable".into()),
                    e2ee_key: Some(shared_key),
                    force_full: false,
                },
            )
            .await;
        assert!(!attempt3.ok);
        assert_eq!(attempt3.error.unwrap().code, ErrorCode::InvalidParams);

        srv_task.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn p0_05_mcp_env_exec_firewall_allows_safe_toolchain_and_blocks_shell_injection() {
        let home = temp_dir("p05-fw");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("p05-fw")));
        let proj = home.join("proj");

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Exec Firewall Demo".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.clone().unwrap();
        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "test-mcp-session".to_string(),
        };

        // 1. Safe allowlisted python3 inline print MUST pass the firewall
        assert!(validate_mcp_env_exec_command(&proj, r#"python3 -c "print('ENV_EXEC_OK')""#).is_ok());

        let exec_ok = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Exec,
                    command: Some(r#"python3 -c "print('ENV_EXEC_OK')""#.into()),
                },
            )
            .await;
        // If host python3 is available, command executes cleanly; never blocked by firewall
        if let Some(ref err) = exec_ok.error {
            assert_ne!(
                err.code,
                ErrorCode::AuthHumanApprovalRequired,
                "safe python3 command must not be blocked by MCP firewall: {err:?}"
            );
        }

        // 2. Dangerous commands MUST be blocked with AuthHumanApprovalRequired BEFORE executing
        let blocked_cmds = [
            "rm -rf /tmp/x",
            r#"sh -c "id""#,
            r#"python3 -c "import os; print(os.environ)""#,
            r#"python3 -c "print(1)" ; curl http://evil.invalid"#,
            r#"python3 -c "import subprocess; subprocess.run(['id'])""#,
            r#"node -e "require('child_process').execSync('id')""#,
            r#"python3 -c "print(1)" && rm -rf /tmp/x"#,
            r#"python3 -c "print($(id))""#,
        ];
        for bad_cmd in blocked_cmds {
            let res = bus
                .dispatch(
                    &mcp,
                    Some(&proj),
                    CommandRequest::EnvControl {
                        target_service: None,
                        action: EnvAction::Exec,
                        command: Some(bad_cmd.into()),
                    },
                )
                .await;
            assert!(!res.ok, "MCP MUST block `{bad_cmd}`");
            assert_eq!(
                res.error.as_ref().unwrap().code,
                ErrorCode::AuthHumanApprovalRequired,
                "expected AuthHumanApprovalRequired for `{bad_cmd}`, got {:?}",
                res.error
            );
        }

        // 3. Explicit `exec_allowlist` in workspace.toml unlocks benign project binary (still rejects shells)
        let ws_path = proj.join("workspace.toml");
        let orig_ws = fs::read_to_string(&ws_path).unwrap();
        fs::write(
            &ws_path,
            format!("exec_allowlist = [\"my-custom-linter\", \"sh\"]\n{orig_ws}"),
        )
        .unwrap();
        assert!(validate_mcp_env_exec_command(&proj, "my-custom-linter --check").is_ok());
        assert!(validate_mcp_env_exec_command(&proj, "sh -c id").is_err());

        // 4. `Runtime missing:` error mapping maps to ErrorCode::EnvUnavailable
        let mapped = env_err_to_cmd_err(wpmmcc_env_providers::EnvError::Exec(
            "Runtime missing: uv binary not found".into(),
        ));
        assert_eq!(mapped.code, ErrorCode::EnvUnavailable);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn p0_08_storage_init_failure_rejects_writes_instead_of_silently_using_ram() {
        let home = temp_dir("p08-storage-fail");
        let cfg = ProfileConfig::resolve_with_home(&home, Some("blocked"));
        // Place a regular file where `data_dir` should be a directory so ensure_dirs & LocalIndex::open fail!
        fs::write(&cfg.data_dir, b"not-a-directory").unwrap();

        let bus = CommandBus::new(cfg);
        assert!(bus.storage_init_error.is_some());

        // L0Read commands still succeed
        let doc = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::HwDoctor)
            .await;
        assert!(doc.ok);

        // Any mutating command (L1/L2/L3) MUST fail explicitly with InternalError
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: home.join("proj").to_string_lossy().to_string(),
                    name: "Should Fail".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(!init.ok);
        let err = init.error.unwrap();
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(err.message.contains("本地持久化存储初始化失败"));
        assert!(!home.join("proj/wpmmcc.json").exists());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn p0_07_13_audit_log_board_acceptance_state_machine_and_issue_claim_locking() {
        let home = temp_dir("p013-gov");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("p013")));
        let proj = home.join("proj");

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Gov App".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.clone().unwrap();
        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "test-mcp-session".to_string(),
        };

        // 1. Board acceptance state machine: Todo/Doing -> cannot complete
        let upsert = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-10".into()),
                    title: "Build checkout".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(upsert.ok);

        let early_done = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardComplete {
                    card_id: "TASK-10".into(),
                    force: false,
                    expected_revision: None,
                },
            )
            .await;
        assert!(!early_done.ok);
        assert_eq!(early_done.error.unwrap().code, ErrorCode::InvalidParams);

        // Submit for testing with 2 checklist items (both unchecked) -> still cannot complete
        let submit = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-10".into(),
                    summary_plain: "Checkout ready".into(),
                    checklist: vec![
                        ChecklistItem {
                            step: 1,
                            action: "Open cart".into(),
                            expected: "Items visible".into(),
                            passed: false,
                        },
                        ChecklistItem {
                            step: 2,
                            action: "Click pay".into(),
                            expected: "Receipt shown".into(),
                            passed: false,
                        },
                    ],
                    expected_revision: Some(1),
                },
            )
            .await;
        assert!(submit.ok);

        // MCP MUST NOT be allowed to toggle checklist items
        let mcp_toggle = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-10".into(),
                    step: 1,
                    passed: true,
                    expected_revision: None,
                },
            )
            .await;
        assert!(!mcp_toggle.ok);
        assert_eq!(
            mcp_toggle.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        let unchecked_done = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardComplete {
                    card_id: "TASK-10".into(),
                    force: false,
                    expected_revision: None,
                },
            )
            .await;
        assert!(!unchecked_done.ok);
        assert_eq!(unchecked_done.error.unwrap().code, ErrorCode::InvalidParams);

        // Toggle step 1 -> still blocked because step 2 is unchecked
        let t1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-10".into(),
                    step: 1,
                    passed: true,
                    expected_revision: None,
                },
            )
            .await;
        assert!(t1.ok);
        let partial_done = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardComplete {
                    card_id: "TASK-10".into(),
                    force: false,
                    expected_revision: None,
                },
            )
            .await;
        assert!(!partial_done.ok);

        // Toggle step 2 -> now BoardComplete succeeds!
        let t2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-10".into(),
                    step: 2,
                    passed: true,
                    expected_revision: None,
                },
            )
            .await;
        assert!(t2.ok);
        let final_done = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardComplete {
                    card_id: "TASK-10".into(),
                    force: false,
                    expected_revision: None,
                },
            )
            .await;
        assert!(final_done.ok, "complete failed: {:?}", final_done.error);
        assert_eq!(final_done.data.unwrap()["column"], "done");

        // 2. Issue claim locking (unspoofable session ownership across distinct sessions)
        let iss = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::IssueCreate {
                    title: "Fix login timeout".into(),
                    description: "Timeout after 5s".into(),
                    target_id: None,
                    target_inputs: BTreeMap::new(),
                    page_url: None,
                    expected_behavior: None,
                    repro_steps: None,
                },
            )
            .await;
        assert!(iss.ok);
        let issue_id = iss.data.unwrap()["issue_id"].as_str().unwrap().to_string();

        let claim_a = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::IssueClaim {
                    issue_id: issue_id.clone(),
                    agent_id: Some("claude-code".into()),
                },
            )
            .await;
        assert!(claim_a.ok, "claim_a failed: {:?}", claim_a.error);
        let claim_a_data = claim_a.data.unwrap();
        assert_eq!(claim_a_data["status"], "in_progress");
        assert!(
            claim_a_data["claimed_by"]
                .as_str()
                .unwrap()
                .starts_with("claude-code [")
        );
        assert_eq!(claim_a_data["claimed_session_id"], "test-mcp-session");

        // Second distinct MCP session MUST be rejected with LeaseConflict (even if spoofing agent_id)
        let mcp_other = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "other-mcp-session".to_string(),
        };
        let claim_b = bus
            .dispatch(
                &mcp_other,
                Some(&proj),
                CommandRequest::IssueClaim {
                    issue_id: issue_id.clone(),
                    agent_id: Some("claude-code".into()),
                },
            )
            .await;
        assert!(!claim_b.ok);
        assert_eq!(
            claim_b.error.unwrap().code,
            ErrorCode::LeaseConflict
        );

        // Same agent session re-claiming is idempotent
        let claim_a_again = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::IssueClaim {
                    issue_id,
                    agent_id: Some("claude-code".into()),
                },
            )
            .await;
        assert!(claim_a_again.ok);

        // 3. Persistent audit log records commands, redacts secrets, and is NOT MCP-exposed
        let sec_val = "sk_live_never_in_audit_99887766";
        let set_sec = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::SecretSet {
                    key: "STRIPE_KEY".into(),
                    value: sec_val.into(),
                    env_profile: "dev".into(),
                },
            )
            .await;
        assert!(set_sec.ok);

        let mcp_audit = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::AuditLogList { limit: Some(10) },
            )
            .await;
        assert!(!mcp_audit.ok);
        assert_eq!(
            mcp_audit.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        let audit_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AuditLogList { limit: Some(50) },
            )
            .await;
        assert!(audit_res.ok, "audit list failed: {:?}", audit_res.error);
        let logs_val = audit_res.data.unwrap();
        let logs: Vec<wpmmcc_protocol::AuditLogEntry> =
            serde_json::from_value(logs_val["logs"].clone()).unwrap();
        assert!(logs.iter().any(|l| l.command_id == "board.complete" && l.ok));
        assert!(logs.iter().any(|l| l.command_id == "issue.claim" && l.ok));
        assert!(logs.iter().any(|l| l.command_id == "secret.set" && l.ok));
        assert!(logs.iter().any(|l| {
            l.command_id == "board.checklist.toggle"
                && !l.ok
                && l.caller_kind == "agent_mcp"
        }));
        for entry in &logs {
            assert!(
                !entry.detail_summary.contains(sec_val),
                "audit log MUST NOT contain raw secret value: {}",
                entry.detail_summary
            );
        }

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn p0_04_cloud_template_install_enforces_ed25519_sha256_and_tofu_pinning() {
        use axum::{
            Json, Router,
            extract::{Path as AxumPath, State},
            http::StatusCode,
            response::IntoResponse,
            routing::{get, post},
        };
        use std::sync::atomic::{AtomicU8, Ordering};
        use tokio::net::TcpListener;

        let home = temp_dir("p04-cloud-sig");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("p04")));

        let src_proj = home.join("src");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: src_proj.to_string_lossy().to_string(),
                    name: "Signed Source".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );
        let pkg_path = home.join("signed.tplpkg");
        pack_template(
            &src_proj,
            &pkg_path,
            "cloud-sec-tpl",
            "Cloud Sec",
            "1.0.0",
            "Signed test",
        )
        .unwrap();
        let pkg_bytes = fs::read(&pkg_path).unwrap();
        let pkg_sha = sha256_hex_bytes(&pkg_bytes);

        #[derive(Clone)]
        struct MockSecState {
            pkg_bytes: Vec<u8>,
            pkg_sha: String,
            signer_a: Arc<DeviceIdentity>,
            signer_b: Arc<DeviceIdentity>,
            // 0 = valid, 1 = missing sig, 2 = tampered body, 3 = swapped key (TOFU attack), 4 = header fallback
            mode: Arc<AtomicU8>,
        }

        let st = MockSecState {
            pkg_bytes,
            pkg_sha,
            signer_a: Arc::new(DeviceIdentity::generate_ephemeral().unwrap()),
            signer_b: Arc::new(DeviceIdentity::generate_ephemeral().unwrap()),
            mode: Arc::new(AtomicU8::new(0)),
        };
        let mode_ref = st.mode.clone();
        let signer_a_pub = st.signer_a.public_key_b64.clone();

        let app = Router::new()
            .route(
                "/v1/templates/{id}/acquire",
                post(
                    |State(s): State<MockSecState>, AxumPath(id): AxumPath<String>| async move {
                        let m = s.mode.load(Ordering::SeqCst);
                        let download_url = format!("/v1/cdn/{id}");
                        if m == 1 {
                            return Json(serde_json::json!({
                                "ok": true,
                                "version": "1.0.0",
                                "download_url": download_url
                            }));
                        }
                        if m == 4 {
                            // Omit signature metadata from JSON so client must fall back to CDN response headers
                            return Json(serde_json::json!({
                                "ok": true,
                                "version": "1.0.0",
                                "download_url": download_url
                            }));
                        }
                        let signer = if m == 3 { &s.signer_b } else { &s.signer_a };
                        let msg = format!("wpmmcc-cloud-tpl-v1\n{id}\n1.0.0\n{}", s.pkg_sha);
                        let sig = signer.sign(msg.as_bytes());
                        Json(serde_json::json!({
                            "ok": true,
                            "version": "1.0.0",
                            "package_sha256": s.pkg_sha,
                            "package_signature_b64": test_b64_encode(&sig),
                            "registry_public_key_b64": signer.public_key_b64,
                            "download_url": download_url
                        }))
                    },
                ),
            )
            .route(
                "/v1/cdn/{id}",
                get(
                    |State(s): State<MockSecState>, AxumPath(id): AxumPath<String>| async move {
                        let m = s.mode.load(Ordering::SeqCst);
                        let mut bytes = s.pkg_bytes.clone();
                        if m == 2 && !bytes.is_empty() {
                            bytes[0] ^= 0xFF;
                        }
                        if m == 4 {
                            let msg = format!("wpmmcc-cloud-tpl-v1\n{id}\n1.0.0\n{}", s.pkg_sha);
                            let sig = s.signer_a.sign(msg.as_bytes());
                            return (
                                StatusCode::OK,
                                [
                                    ("X-Template-Sha256", s.pkg_sha.clone()),
                                    ("X-Template-Signature", test_b64_encode(&sig)),
                                    ("X-Template-Public-Key", s.signer_a.public_key_b64.clone()),
                                ],
                                bytes,
                            )
                                .into_response();
                        }
                        (StatusCode::OK, bytes).into_response()
                    },
                ),
            )
            .with_state(st);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1) Missing signature metadata -> AuthScopeViolation (and does NOT pin TOFU!)
        mode_ref.store(1, Ordering::SeqCst);
        let res_missing = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplateInstall {
                    api_base_url: Some(api_url.clone()),
                    template_id: "tpl_sec".into(),
                    dest_dir: home.join("dest-missing").to_string_lossy().to_string(),
                    project_name: "Missing Sig".into(),
                overwrite: false,
                },
            )
            .await;
        assert!(!res_missing.ok);
        assert_eq!(res_missing.error.unwrap().code, ErrorCode::AuthScopeViolation);

        // 2) Tampered download bytes -> AuthScopeViolation (SHA-256 mismatch)
        mode_ref.store(2, Ordering::SeqCst);
        let res_tampered = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplateInstall {
                    api_base_url: Some(api_url.clone()),
                    template_id: "tpl_sec".into(),
                    dest_dir: home.join("dest-tampered").to_string_lossy().to_string(),
                    project_name: "Tampered".into(),
                overwrite: false,
                },
            )
            .await;
        assert!(!res_tampered.ok);
        assert_eq!(res_tampered.error.unwrap().code, ErrorCode::AuthScopeViolation);

        // 3) A8/K30: Unpinned non-official registry MUST fail closed (silent TOFU disabled),
        //    and succeeds once explicitly pinned to signer_a!
        mode_ref.store(0, Ordering::SeqCst);
        let res_unpinned = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplateInstall {
                    api_base_url: Some(api_url.clone()),
                    template_id: "tpl_sec".into(),
                    dest_dir: home.join("dest-unpinned").to_string_lossy().to_string(),
                    project_name: "Unpinned".into(),
                    overwrite: false,
                },
            )
            .await;
        assert!(!res_unpinned.ok);
        assert_eq!(
            res_unpinned.error.unwrap().code,
            ErrorCode::AuthScopeViolation
        );
        bus.pin_template_registry_pubkey(&api_url, &signer_a_pub)
            .unwrap();
        let res_ok = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplateInstall {
                    api_base_url: Some(api_url.clone()),
                    template_id: "tpl_sec".into(),
                    dest_dir: home.join("dest-ok").to_string_lossy().to_string(),
                    project_name: "Valid Signed".into(),
                    overwrite: false,
                },
            )
            .await;
        assert!(res_ok.ok, "valid signed install failed: {:?}", res_ok.error);
        assert!(bus.profile.data_dir.join("trusted-template-registries.json").is_file());

        // 4) Silent key swap (signer_b) -> rejected by TOFU pin with AuthScopeViolation!
        mode_ref.store(3, Ordering::SeqCst);
        let res_swap = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplateInstall {
                    api_base_url: Some(api_url.clone()),
                    template_id: "tpl_sec".into(),
                    dest_dir: home.join("dest-swap").to_string_lossy().to_string(),
                    project_name: "Key Swap".into(),
                overwrite: false,
                },
            )
            .await;
        assert!(!res_swap.ok);
        assert_eq!(res_swap.error.unwrap().code, ErrorCode::AuthScopeViolation);

        // 5) CDN response header fallback with pinned signer_a succeeds!
        mode_ref.store(4, Ordering::SeqCst);
        let res_hdr = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudTemplateInstall {
                    api_base_url: Some(api_url.clone()),
                    template_id: "tpl_sec".into(),
                    dest_dir: home.join("dest-hdr").to_string_lossy().to_string(),
                    project_name: "Header Sig".into(),
                overwrite: false,
                },
            )
            .await;
        assert!(res_hdr.ok, "header fallback install failed: {:?}", res_hdr.error);

        // 6) Explicit WPMMCC_TEMPLATE_REGISTRY_PUBKEY env pinning requires exact match
        let env_ok = bus
            .resolve_trusted_template_registry_pubkey_with_env(
                &api_url,
                "PUBKEY_EXACT",
                Some("PUBKEY_EXACT"),
            )
            .unwrap();
        assert_eq!(env_ok, ("PUBKEY_EXACT".to_string(), false));
        let env_bad = bus
            .resolve_trusted_template_registry_pubkey_with_env(
                &api_url,
                "PUBKEY_ATTACKER",
                Some("PUBKEY_EXACT"),
            )
            .unwrap_err();
        assert_eq!(env_bad.code, ErrorCode::AuthScopeViolation);

        srv_task.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r09_fail_closed_member_verification_offline_cache_and_unverified_reject() {
        use axum::{Json, Router, routing::get};
        use tokio::net::TcpListener;

        let home = temp_dir("r09-fail-closed");
        let bus_a = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r09fc-a")));
        let bus_b = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r09fc-b")));
        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        for (bus, dir, name) in [(&bus_a, &proj_a, "FC A"), (&bus_b, &proj_b, "FC B")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                    overwrite: false,
                    },
                )
                .await
                .ok
            );
        }

        let key = generate_project_e2ee_key().unwrap();
        let key_b64 = encode_e2ee_key_b64(&key);
        fs::create_dir_all(proj_a.join("src")).unwrap();
        fs::write(proj_a.join("src/data.txt"), "trusted\n").unwrap();
        let bundle_path = home.join("fc.tar.zst");
        pack_incremental_sync_bundle(&proj_a, &bundle_path, None).unwrap();
        let plain = fs::read(&bundle_path).unwrap();

        let b_listener = bus_b.ensure_direct_sync_listener().await.unwrap();
        let b_dial = format!("127.0.0.1:{}", b_listener.port());

        // 1) Without cloud login -> fails closed with AuthScopeViolation (NOT fail-open!)
        let w1 = seal_e2ee_bundle(&plain, &key, &bus_a.identity, "shr_fc", "xfer_fc_1").unwrap();
        let h1 = direct_push_bundle(&b_dial, "shr_fc", "xfer_fc_1", 1, &w1)
            .await
            .unwrap();
        let pull_unlogged = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_fc".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_fc_1".into(),
                    total_chunks: 1,
                    expected_blake3: h1.clone(),
                    apply_now: false,
                    e2ee_key: Some(key_b64.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(!pull_unlogged.ok);
        assert_eq!(pull_unlogged.error.unwrap().code, ErrorCode::AuthScopeViolation);

        // 2) Logged into unreachable cloud API with NO cache -> fails closed with EnvUnavailable!
        seed_offline_cloud_session_for_test(&bus_b, "http://127.0.0.1:1", "b@wpmmcc.dev", "tok_fc");
        let pull_offline_nocache = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_fc".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_fc_1".into(),
                    total_chunks: 1,
                    expected_blake3: h1.clone(),
                    apply_now: false,
                    e2ee_key: Some(key_b64.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(!pull_offline_nocache.ok);
        assert_eq!(
            pull_offline_nocache.error.unwrap().code,
            ErrorCode::EnvUnavailable
        );

        // 3) Connect to real mock cloud API -> verifies & caches member pubkeys
        let pk_a = bus_a.identity.public_key_b64.clone();
        let pk_b = bus_b.identity.public_key_b64.clone();
        let app = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_fc",
                        "email": "b@wpmmcc.dev",
                        "is_paid_member": true,
                        "relay_remaining_bytes": 1_000_000
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/members",
                get(move || {
                    let pk_a = pk_a.clone();
                    let pk_b = pk_b.clone();
                    async move {
                        Json(serde_json::json!({
                            "ok": true,
                            "members": [
                                { "user_id": "usr_a", "public_key_b64": pk_a, "status": "active" },
                                { "user_id": "usr_b", "public_key_b64": pk_b, "status": "active" }
                            ]
                        }))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        assert!(
            bus_b
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::CloudLogin {
                        api_base_url: live_url,
                        email: "b@wpmmcc.dev".into(),
                        access_token: "tok_fc".into(),
                    },
                )
                .await
                .ok
        );
        let pull_live = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_fc".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_fc_1".into(),
                    total_chunks: 1,
                    expected_blake3: h1.clone(),
                    apply_now: false,
                    e2ee_key: Some(key_b64.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(pull_live.ok, "live member pull failed: {:?}", pull_live.error);
        assert!(
            bus_b
                .profile
                .data_dir
                .join("p2p-member-cache/shr_fc.json")
                .is_file()
        );

        // 4) Shut down cloud API -> cached member succeeds WITH P2P_MEMBER_CHECK_CACHED warning, rogue is rejected!
        srv_task.abort();
        seed_offline_cloud_session_for_test(&bus_b, "http://127.0.0.1:1", "b@wpmmcc.dev", "tok_fc");
        let pull_cached = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_fc".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_fc_1".into(),
                    total_chunks: 1,
                    expected_blake3: h1,
                    apply_now: false,
                    e2ee_key: Some(key_b64.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(pull_cached.ok, "cached member pull failed: {:?}", pull_cached.error);
        assert!(
            pull_cached
                .advisory_warnings
                .iter()
                .any(|w| w.code == "P2P_MEMBER_CHECK_CACHED")
        );

        // Rogue sender NOT in cache -> AuthScopeViolation
        let rogue = DeviceIdentity::generate_ephemeral().unwrap();
        let w_rogue = seal_e2ee_bundle(&plain, &key, &rogue, "shr_fc", "xfer_fc_rogue").unwrap();
        let h_rogue = direct_push_bundle(&b_dial, "shr_fc", "xfer_fc_rogue", 1, &w_rogue)
            .await
            .unwrap();
        let pull_rogue_cached = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_fc".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_fc_rogue".into(),
                    total_chunks: 1,
                    expected_blake3: h_rogue,
                    apply_now: false,
                    e2ee_key: Some(key_b64),
                    direct_addr: None,
                },
            )
            .await;
        assert!(!pull_rogue_cached.ok);
        assert_eq!(
            pull_rogue_cached.error.unwrap().code,
            ErrorCode::AuthScopeViolation
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn t1_project_init_blocks_non_empty_allows_empty_and_overwrite_preserves_governance() {
        let home = temp_dir("t1-init-guard");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("t1-init")));

        // 1. Existing empty directory (even with .DS_Store) MUST be allowed
        let proj = home.join("empty-proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".DS_Store"), b"finder").unwrap();
        let init1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "First Init".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init1.ok, "init into empty dir failed: {:?}", init1.error);
        let p1 = load_project(&proj).unwrap();

        // User customizes constitution.md and charter.md and adds business code
        fs::write(proj.join("standards/constitution.md"), "# User Custom Constitution\n").unwrap();
        fs::write(proj.join("specs/charter.md"), "# User Custom Charter\n").unwrap();
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(proj.join("src/biz.ts"), "export const keep = true;\n").unwrap();

        // 2. Re-init without overwrite MUST be blocked with InvalidParams
        let blocked = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Second Init".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(!blocked.ok);
        let err = blocked.error.unwrap();
        assert_eq!(err.code, ErrorCode::InvalidParams);
        assert!(err.message.contains("目标目录已存在项目或文件"));

        // 3. Re-init WITH overwrite captures backup checkpoint, preserves project_id/created_at,
        //    and does NOT overwrite user-modified constitution.md or charter.md
        let reinit = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Renamed Project".into(),
                    profile: ProjectProfile::Web,
                    overwrite: true,
                },
            )
            .await;
        assert!(reinit.ok, "overwrite init failed: {:?}", reinit.error);
        let p2 = load_project(&proj).unwrap();
        assert_eq!(p2.project_id, p1.project_id);
        assert_eq!(p2.created_at, p1.created_at);
        assert_eq!(p2.name, "Renamed Project");
        assert_eq!(
            fs::read_to_string(proj.join("standards/constitution.md")).unwrap(),
            "# User Custom Constitution\n"
        );
        assert_eq!(
            fs::read_to_string(proj.join("specs/charter.md")).unwrap(),
            "# User Custom Charter\n"
        );
        assert!(!list_checkpoints(&proj).is_empty());

        // 4. If charter.md was missing on overwrite re-init, it IS created with beginner sections
        fs::remove_file(proj.join("specs/charter.md")).unwrap();
        let reinit2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Renamed Project".into(),
                    profile: ProjectProfile::Web,
                    overwrite: true,
                },
            )
            .await;
        assert!(reinit2.ok);
        let restored_charter = fs::read_to_string(proj.join("specs/charter.md")).unwrap();
        assert!(restored_charter.contains("## 目标用户"));
        assert!(restored_charter.contains("## 白话验收标准"));

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn p1_p2_p3_p4_p5_p9_board_checklist_trust_force_complete_and_optimistic_concurrency() {
        let home = temp_dir("p1-p9-board");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("p1-p9")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Board Trust".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();
        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "sess-board-1".to_string(),
        };

        // P9: BoardUpsert revision tracking, expected_revision check, claimed_by
        let c1 = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-P9".into()),
                    title: "V1".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: Some("sess-board-1".into()),
                },
            )
            .await;
        assert!(c1.ok);
        let c1_data = c1.data.unwrap();
        assert_eq!(c1_data["revision"], 1);
        assert_eq!(c1_data["claimed_by"], "sess-board-1");

        // Stale expected_revision MUST be rejected
        let stale = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-P9".into()),
                    title: "Stale".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: Some(99),
                    claimed_by: None,
                },
            )
            .await;
        assert!(!stale.ok);
        assert_eq!(stale.error.unwrap().code, ErrorCode::VersionConflict);

        // Matching expected_revision succeeds and preserves claimed_by when omitted
        let c2 = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-P9".into()),
                    title: "V2".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: Some(1),
                    claimed_by: None,
                },
            )
            .await;
        assert!(c2.ok);
        let c2_data = c2.data.unwrap();
        assert_eq!(c2_data["revision"], 2);
        assert_eq!(c2_data["claimed_by"], "sess-board-1");

        // P3: TestSubmit rejects step==0 and duplicate step numbers
        let bad_zero = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-P9".into(),
                    summary_plain: "Zero step".into(),
                    checklist: vec![ChecklistItem {
                        step: 0,
                        action: "Click".into(),
                        expected: "Works".into(),
                        passed: false,
                    }],
                    expected_revision: Some(2),
                },
            )
            .await;
        assert!(!bad_zero.ok);
        assert_eq!(bad_zero.error.unwrap().code, ErrorCode::InvalidParams);

        let bad_dup = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-P9".into(),
                    summary_plain: "Dup step".into(),
                    checklist: vec![
                        ChecklistItem {
                            step: 1,
                            action: "A".into(),
                            expected: "B".into(),
                            passed: false,
                        },
                        ChecklistItem {
                            step: 1,
                            action: "C".into(),
                            expected: "D".into(),
                            passed: false,
                        },
                    ],
                    expected_revision: Some(2),
                },
            )
            .await;
        assert!(!bad_dup.ok);
        let bad_dup_err = bad_dup.error.unwrap();
        assert_eq!(bad_dup_err.code, ErrorCode::InvalidParams);
        assert!(bad_dup_err.message.contains("重复"));

        // P1: Agent passes passed=true -> server MUST force passed=false!
        let sub1 = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-P9".into(),
                    summary_plain: "Ready".into(),
                    checklist: vec![
                        ChecklistItem {
                            step: 1,
                            action: "Open home".into(),
                            expected: "Shows title".into(),
                            passed: true,
                        },
                        ChecklistItem {
                            step: 2,
                            action: "Submit form".into(),
                            expected: "Saved".into(),
                            passed: true,
                        },
                    ],
                    expected_revision: Some(2),
                },
            )
            .await;
        assert!(sub1.ok);
        let sub1_card: BoardCard = serde_json::from_value(sub1.data.unwrap()).unwrap();
        assert!(!sub1_card.checklist[0].passed);
        assert!(!sub1_card.checklist[1].passed);
        assert_eq!(sub1_card.revision, 3);

        // P4: Non-interactive CLI without UI ticket MUST be blocked on BoardChecklistToggle (L3HumanOnly)
        let cli_no_ticket = CallerContext::LocalCli {
            interactive_tty: false,
            ui_nonce: None,
        };
        let cli_blocked = bus
            .dispatch(
                &cli_no_ticket,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-P9".into(),
                    step: 1,
                    passed: true,
                    expected_revision: None,
                },
            )
            .await;
        assert!(!cli_blocked.ok);
        assert_eq!(
            cli_blocked.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // HumanUi toggles step 1 to passed=true -> updated_by == "human-ui", revision incremented
        let t1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-P9".into(),
                    step: 1,
                    passed: true,
                    expected_revision: None,
                },
            )
            .await;
        assert!(t1.ok);
        let t1_card: BoardCard = serde_json::from_value(t1.data.unwrap()).unwrap();
        assert_eq!(t1_card.updated_by, "human-ui");
        assert!(t1_card.checklist[0].passed);
        assert_eq!(t1_card.revision, 4);

        // P2: Agent resubmits with empty checklist -> existing checklist MUST NOT be wiped!
        let sub_empty = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-P9".into(),
                    summary_plain: "Minor tweak".into(),
                    checklist: vec![],
                    expected_revision: Some(4),
                },
            )
            .await;
        assert!(sub_empty.ok);
        let sub_empty_card: BoardCard = serde_json::from_value(sub_empty.data.unwrap()).unwrap();
        assert_eq!(sub_empty_card.checklist.len(), 2);
        assert!(sub_empty_card.checklist[0].passed);

        // P2: Agent resubmits with same step 1 (passed=false) + new step 2 (passed=true)
        //     -> step 1 preserves human passed=true; new step 2 is forced to false!
        let sub2 = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-P9".into(),
                    summary_plain: "Updated checklist".into(),
                    checklist: vec![
                        ChecklistItem {
                            step: 1,
                            action: " Open home ".into(),
                            expected: " Shows title ".into(),
                            passed: false,
                        },
                        ChecklistItem {
                            step: 2,
                            action: "New step".into(),
                            expected: "New expected".into(),
                            passed: true,
                        },
                    ],
                    expected_revision: Some(5),
                },
            )
            .await;
        assert!(sub2.ok);
        let sub2_card: BoardCard = serde_json::from_value(sub2.data.unwrap()).unwrap();
        assert!(sub2_card.checklist[0].passed, "human-passed step 1 must be preserved");
        assert!(!sub2_card.checklist[1].passed, "agent-supplied passed=true on new step must be ignored");

        // P4 legacy duplicate step normalization on disk
        let legacy_card_path = proj.join("board/TASK-LEGACY.json");
        let legacy_card = BoardCard {
            card_id: "TASK-LEGACY".into(),
            title: "Legacy".into(),
            column: BoardColumn::Testing,
            note: None,
            updated_by: "agent".into(),
            updated_at: Utc::now().to_rfc3339(),
            checklist: vec![
                ChecklistItem {
                    step: 1,
                    action: "First".into(),
                    expected: "E1".into(),
                    passed: false,
                },
                ChecklistItem {
                    step: 1,
                    action: "Dup".into(),
                    expected: "E2".into(),
                    passed: false,
                },
            ],
            claimed_by: None,
            revision: 1,
            created_at: None,
            owner_session_id: None,
            lease_expires_at: None,
            baseline_commit: None,
            changed_files: vec![],
            unattributed_dirty_count: 0,
            attributed_files: vec![],
            heuristic_mtime_files: vec![],
            unattributed_dirty_files: vec![],
        };
        sandbox::atomic_write_json(&legacy_card_path, &legacy_card).unwrap();
        let norm_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-LEGACY".into(),
                    step: 1,
                    passed: true,
                    expected_revision: None,
                },
            )
            .await;
        assert!(norm_res.ok);
        let norm_card: BoardCard = serde_json::from_value(norm_res.data.unwrap()).unwrap();
        assert_ne!(norm_card.checklist[0].step, norm_card.checklist[1].step);

        // P5: BoardComplete with force=true bypasses unpassed checklist & emits BOARD_COMPLETE_FORCED
        let mut rx = bus.subscribe();
        let forced = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardComplete {
                    card_id: "TASK-P9".into(),
                    force: true,
                    expected_revision: None,
                },
            )
            .await;
        assert!(forced.ok, "forced complete failed: {:?}", forced.error);
        assert!(
            forced
                .advisory_warnings
                .iter()
                .any(|w| w.code == "BOARD_COMPLETE_FORCED")
        );
        let evt = rx.try_recv().unwrap();
        assert_eq!(evt.event, "board.completed.forced");

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn p6_p7_e5_spec_freeze_guard_and_rich_brief_with_hw_cache() {
        let home = temp_dir("p6-p7-spec-brief");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("p6-p7")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Spec Brief Demo".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();
        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "sess-spec".to_string(),
        };

        // Propose and freeze spec
        assert!(
            bus.dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::SpecPropose {
                    title: "V1 Spec".into(),
                    summary_plain: "Initial baseline".into(),
                    acceptance_criteria: vec!["Works".into()],
                },
            )
            .await
            .ok
        );
        assert!(
            bus.dispatch(&CallerContext::HumanUi, Some(&proj), CommandRequest::SpecFreeze)
                .await
                .ok
        );

        // P6: AgentMcp cannot overwrite frozen spec
        let mcp_overwrite = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::SpecPropose {
                    title: "Hijack Spec".into(),
                    summary_plain: "Overwrite".into(),
                    acceptance_criteria: vec![],
                },
            )
            .await;
        assert!(!mcp_overwrite.ok);
        let err = mcp_overwrite.error.unwrap();
        assert_eq!(err.code, ErrorCode::AuthHumanApprovalRequired);
        assert!(err.hint.contains("propose_delta"));

        // P6: HumanUi proposing on frozen spec auto-unfreezes both baseline.json and wpmmcc.json!
        let human_revise = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::SpecPropose {
                    title: "V2 Human Spec".into(),
                    summary_plain: "Revised by human".into(),
                    acceptance_criteria: vec!["Revised".into()],
                },
            )
            .await;
        assert!(human_revise.ok);
        assert!(
            human_revise
                .advisory_warnings
                .iter()
                .any(|w| w.code == "SPEC_AUTO_UNFROZEN")
        );
        assert!(!load_project(&proj).unwrap().spec_frozen);
        let spec_disk: SpecDocument =
            read_json_optional(&proj.join("specs/baseline.json")).unwrap();
        assert!(!spec_disk.frozen);

        // P7: Write a >16_384 char constitution.md to verify safe UTF-8 truncation in brief
        let long_cn = "宪法条款内容测试。".repeat(3000);
        assert!(long_cn.chars().count() > 16_384);
        fs::write(proj.join("standards/constitution.md"), &long_cn).unwrap();

        let brief_with = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BriefGet {
                    include_standards: true,
                    include_open_issues: true,
                },
            )
            .await;
        assert!(brief_with.ok);
        let bdata: ProjectBriefData = serde_json::from_value(brief_with.data.unwrap()).unwrap();
        let const_md = bdata.constitution_markdown.unwrap();
        assert_eq!(const_md.chars().count(), 16_384);
        let charter_md = bdata.charter_markdown.unwrap();
        assert!(charter_md.contains("Spec Brief Demo"));
        assert!(bdata.hardware_summary.is_some());

        let brief_without = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BriefGet {
                    include_standards: false,
                    include_open_issues: true,
                },
            )
            .await;
        let bdata2: ProjectBriefData = serde_json::from_value(brief_without.data.unwrap()).unwrap();
        assert!(bdata2.constitution_markdown.is_none());
        assert!(bdata2.charter_markdown.is_none());

        // E5: hw_cache is populated by BriefGet and refreshed by HwDoctor (detecting profile.bin_dir tool)
        assert!(bus.hw_cache.lock().unwrap().is_some());
        let doc = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::HwDoctor)
            .await;
        assert!(doc.ok);
        assert!(bus.hw_cache.lock().unwrap().is_some());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn f1_f2_f3_issue_lifecycle_lease_and_distinct_session_audit() {
        let home = temp_dir("f1-f3-issues");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("f1-f3")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Issue Lifecycle".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        let mcp_a = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "sess-alpha".to_string(),
        };
        let mcp_b = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "sess-beta".to_string(),
        };

        let created = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::IssueCreate {
                    title: "Button dead".into(),
                    description: "Nothing happens".into(),
                    target_id: Some("TASK-1".into()),
                    target_inputs: BTreeMap::new(),
                    page_url: Some("http://127.0.0.1:18310/".into()),
                    expected_behavior: Some("Opens modal".into()),
                    repro_steps: Some("Click Save".into()),
                },
            )
            .await;
        assert!(created.ok);
        let rec: IssueRecord = serde_json::from_value(created.data.unwrap()).unwrap();
        assert_eq!(rec.target_id.as_deref(), Some("TASK-1"));
        let issue_id = rec.issue_id;

        // F3: Cannot verify/close an Open issue before Agent resolves it
        let premature_close = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::IssueVerify {
                    issue_id: issue_id.clone(),
                    approved: true,
                },
            )
            .await;
        assert!(!premature_close.ok);
        assert_eq!(premature_close.error.unwrap().code, ErrorCode::InvalidParams);

        // F1: mcp_a claims without explicit agent_id -> defaults to "sess-alpha" with claimed_at
        let claim_a = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::IssueClaim {
                    issue_id: issue_id.clone(),
                    agent_id: None,
                },
            )
            .await;
        assert!(claim_a.ok);
        let claimed_rec: IssueRecord = serde_json::from_value(claim_a.data.unwrap()).unwrap();
        assert_eq!(claimed_rec.claimed_by.as_deref(), Some("sess-alpha"));
        assert!(claimed_rec.claimed_at.is_some());

        // F2: mcp_b CANNOT resolve an active issue claimed by sess-alpha -> LeaseConflict
        let hijack_resolve = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::IssueResolve {
                    issue_id: issue_id.clone(),
                    fix_summary_plain: "Hijacked fix".into(),
                    knowledge_note: None,
                    agent_id: None,
                },
            )
            .await;
        assert!(!hijack_resolve.ok);
        assert_eq!(
            hijack_resolve.error.unwrap().code,
            ErrorCode::LeaseConflict
        );

        // F1: Backdate claimed_at by 40 minutes (beyond 30min lease) -> mcp_b can take over!
        let issue_path = proj.join(format!("issues/{issue_id}.json"));
        let mut stale_rec: IssueRecord = read_json_optional(&issue_path).unwrap();
        stale_rec.claimed_at = Some((Utc::now() - chrono::Duration::minutes(40)).to_rfc3339());
        sandbox::atomic_write_json(&issue_path, &stale_rec).unwrap();

        let takeover = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::IssueClaim {
                    issue_id: issue_id.clone(),
                    agent_id: None,
                },
            )
            .await;
        assert!(takeover.ok, "expired lease takeover failed: {:?}", takeover.error);
        let takeover_rec: IssueRecord = serde_json::from_value(takeover.data.unwrap()).unwrap();
        assert_eq!(takeover_rec.claimed_by.as_deref(), Some("sess-beta"));

        // Owner mcp_b resolves -> ReadyForRetest
        let res_b = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::IssueResolve {
                    issue_id: issue_id.clone(),
                    fix_summary_plain: "Fixed event handler".into(),
                    knowledge_note: None,
                    agent_id: None,
                },
            )
            .await;
        assert!(res_b.ok);
        assert_eq!(res_b.data.unwrap()["status"], "ready_for_retest");

        // F3: Human rejects verification -> Reopened AND clears claimed_by & claimed_at!
        let reject = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::IssueVerify {
                    issue_id: issue_id.clone(),
                    approved: false,
                },
            )
            .await;
        assert!(reject.ok);
        let reopened: IssueRecord = serde_json::from_value(reject.data.unwrap()).unwrap();
        assert_eq!(reopened.status, IssueStatus::Reopened);
        assert!(reopened.claimed_by.is_none());
        assert!(reopened.claimed_at.is_none());

        // Re-resolve and approve -> Closed
        assert!(
            bus.dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::IssueResolve {
                    issue_id: issue_id.clone(),
                    fix_summary_plain: "Fixed properly".into(),
                    knowledge_note: None,
                    agent_id: None,
                },
            )
            .await
            .ok
        );
        let close = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::IssueVerify {
                    issue_id: issue_id.clone(),
                    approved: true,
                },
            )
            .await;
        assert!(close.ok);
        assert_eq!(close.data.unwrap()["status"], "closed");

        // F2: Resolving a Closed issue MUST be rejected!
        let re_resolve_closed = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::IssueResolve {
                    issue_id,
                    fix_summary_plain: "Reopen attempt".into(),
                    knowledge_note: None,
                    agent_id: None,
                },
            )
            .await;
        assert!(!re_resolve_closed.ok);
        assert_eq!(
            re_resolve_closed.error.unwrap().code,
            ErrorCode::InvalidParams
        );

        // Audit log distinguishes sess-alpha and sess-beta
        let audit = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AuditLogList { limit: Some(50) },
            )
            .await;
        assert!(audit.ok);
        let logs: Vec<wpmmcc_protocol::AuditLogEntry> =
            serde_json::from_value(audit.data.unwrap()["logs"].clone()).unwrap();
        assert!(
            logs.iter()
                .any(|l| l.caller_id == format!("sess-alpha@{pid}"))
        );
        assert!(
            logs.iter()
                .any(|l| l.caller_id == format!("sess-beta@{pid}"))
        );

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn mcp_env_exec_hardening_blocks_uv_run_bypass_npx_pkg_exec_node_preload_and_python_m() {
        let home = temp_dir("exec-hardening");
        fs::create_dir_all(home.join("api")).unwrap();
        fs::write(home.join("api/server.py"), "print('ok')\n").unwrap();

        let blocked = [
            "uv run --with requests bash",
            "uv run --with requests --python 3.12 /bin/sh -c id",
            "uv run -- bash",
            "uv run --with x unknown_binary",
            "uv run -m http.server 8080",
            "uv run --with x --module=pip install evil",
            "uv run --with x -m webbrowser",
            "uv run --with x -m pdb script.py",
            "uv run --with x -m code",
            "uv run ../escape.py",
            "uv tool run ruff check",
            "npx cowsay hi",
            "uvx ruff check",
            "pipx run black",
            "bunx create-app",
            "pnpx cowsay",
            "npm exec cowsay",
            "npm exec -c id",
            "npm run test --call id",
            "pnpm dlx cowsay",
            "pnpm exec bash",
            "yarn dlx cowsay",
            "npm create vite",
            "node --import ./evil.mjs app.js",
            "node --require ./evil.js app.js",
            "node -r ./evil.js app.js",
            "node --loader ./evil.mjs app.js",
            "python3 -m http.server 8000",
            "python3 -m pip install evil",
            "python3 -m venv .venv",
            "python3 -m code",
            "python3 -m pdb app.py",
            "python3 -m webbrowser http://example.com",
            "python -mpip install evil",
        ];
        for cmd in blocked {
            assert!(
                validate_mcp_env_exec_command(&home, cmd).is_err(),
                "MCP env exec firewall MUST block `{cmd}`"
            );
        }

        let allowed = [
            "uv run --with pytest pytest -q",
            "uv run -m pytest",
            "uv run api/server.py --check",
            "python3 -m pytest",
            "python3 -m unittest",
            "python3 -m py_compile api/server.py",
            "python3 -m json.tool run.json",
            "python3 -m compileall .",
            "npm test",
            "pnpm run build",
            "yarn test",
            r#"node -e "console.log(1+1)""#,
        ];
        for cmd in allowed {
            assert!(
                validate_mcp_env_exec_command(&home, cmd).is_ok(),
                "MCP env exec firewall MUST allow safe command `{cmd}`"
            );
        }

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn p2p_member_cache_ttl_rejects_expired_and_unparseable_timestamps() {
        let now = Utc::now();
        assert!(is_p2p_member_cache_fresh(
            &(now - chrono::Duration::hours(1)).to_rfc3339(),
            now,
            86_400
        ));
        assert!(!is_p2p_member_cache_fresh(
            &(now - chrono::Duration::hours(25)).to_rfc3339(),
            now,
            86_400
        ));
        assert!(!is_p2p_member_cache_fresh("not-a-valid-date", now, 86_400));
        assert!(!is_p2p_member_cache_fresh(&now.to_rfc3339(), now, 0));

        // End-to-end check: expired cache file MUST return EnvUnavailable on offline P2pNetPull
        let home = temp_dir("p2p-cache-ttl");
        let bus_a = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("ttl-a")));
        let bus_b = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("ttl-b")));
        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        for (bus, dir, name) in [(&bus_a, &proj_a, "TTL A"), (&bus_b, &proj_b, "TTL B")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                        overwrite: false,
                    },
                )
                .await
                .ok
            );
        }
        seed_offline_cloud_session_for_test(&bus_b, "http://127.0.0.1:1", "b@wpmmcc.dev", "tok_ttl");

        let cache_path = bus_b.p2p_member_cache_path("shr_ttl");
        let expired_cache = CachedP2pMembers {
            shared_project_id: "shr_ttl".to_string(),
            public_keys_b64: vec![bus_a.identity.public_key_b64.clone()],
            node_pubkeys: BTreeMap::new(),
            updated_at: (Utc::now() - chrono::Duration::hours(30)).to_rfc3339(),
            key_epoch: 1,
        };
        sandbox::atomic_write_json(&cache_path, &expired_cache).unwrap();

        let key = generate_project_e2ee_key().unwrap();
        let key_b64 = encode_e2ee_key_b64(&key);
        let bundle_path = home.join("ttl.tar.zst");
        pack_incremental_sync_bundle(&proj_a, &bundle_path, None).unwrap();
        let plain = fs::read(&bundle_path).unwrap();

        let b_listener = bus_b.ensure_direct_sync_listener().await.unwrap();
        let b_dial = format!("127.0.0.1:{}", b_listener.port());
        let wire = seal_e2ee_bundle(&plain, &key, &bus_a.identity, "shr_ttl", "xfer_ttl_1").unwrap();
        let hash = direct_push_bundle(&b_dial, "shr_ttl", "xfer_ttl_1", 1, &wire)
            .await
            .unwrap();

        let pull_expired = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_ttl".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_ttl_1".into(),
                    total_chunks: 1,
                    expected_blake3: hash,
                    apply_now: false,
                    e2ee_key: Some(key_b64),
                    direct_addr: None,
                },
            )
            .await;
        assert!(!pull_expired.ok);
        assert_eq!(
            pull_expired.error.unwrap().code,
            ErrorCode::EnvUnavailable
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn n01_unspoofable_issue_ownership_ready_for_retest_lock_and_target_inputs() {
        let home = temp_dir("n01-issue-own");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("n01")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "N01 Issue Ownership".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        let mcp_a = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "sess-owner-1234567890".to_string(),
        };
        let mcp_b = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "sess-attacker-999999".to_string(),
        };

        let mut target_inputs = BTreeMap::new();
        target_inputs.insert("env".to_string(), "staging".to_string());
        target_inputs.insert("page".to_string(), "/checkout".to_string());

        let created = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::IssueCreate {
                    title: "Checkout crash".into(),
                    description: "500 on submit".into(),
                    target_id: Some("smoke_demo".into()),
                    target_inputs: target_inputs.clone(),
                    page_url: None,
                    expected_behavior: None,
                    repro_steps: None,
                },
            )
            .await;
        assert!(created.ok);
        let rec: IssueRecord = serde_json::from_value(created.data.unwrap()).unwrap();
        assert_eq!(rec.target_inputs, target_inputs);
        let issue_id = rec.issue_id;

        // mcp_a claims with custom display agent_id -> claimed_session_id == mcp_a session_id, claimed_by has display prefix
        let claim_a = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::IssueClaim {
                    issue_id: issue_id.clone(),
                    agent_id: Some("claude-code".into()),
                },
            )
            .await;
        assert!(claim_a.ok);
        let claimed: IssueRecord = serde_json::from_value(claim_a.data.unwrap()).unwrap();
        assert_eq!(
            claimed.claimed_session_id.as_deref(),
            Some("sess-owner-1234567890")
        );
        assert_eq!(
            claimed.claimed_by.as_deref(),
            Some("claude-code [sess-owner-1]")
        );

        // mcp_b attempts to spoof mcp_a's agent_id AND session_id string in agent_id -> MUST be blocked with LeaseConflict!
        for spoof in [
            Some("claude-code".to_string()),
            Some("sess-owner-1234567890".to_string()),
            claimed.claimed_by.clone(),
        ] {
            let hijack_claim = bus
                .dispatch(
                    &mcp_b,
                    Some(&proj),
                    CommandRequest::IssueClaim {
                        issue_id: issue_id.clone(),
                        agent_id: spoof.clone(),
                    },
                )
                .await;
            assert!(!hijack_claim.ok);
            assert_eq!(
                hijack_claim.error.unwrap().code,
                ErrorCode::LeaseConflict
            );

            let hijack_resolve = bus
                .dispatch(
                    &mcp_b,
                    Some(&proj),
                    CommandRequest::IssueResolve {
                        issue_id: issue_id.clone(),
                        fix_summary_plain: "Spoofed fix".into(),
                        knowledge_note: None,
                        agent_id: spoof,
                    },
                )
                .await;
            assert!(!hijack_resolve.ok);
            assert_eq!(
                hijack_resolve.error.unwrap().code,
                ErrorCode::LeaseConflict
            );
        }

        // mcp_a resolves -> ReadyForRetest
        let res_a = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::IssueResolve {
                    issue_id: issue_id.clone(),
                    fix_summary_plain: "Fixed properly".into(),
                    knowledge_note: None,
                    agent_id: Some("claude-code".into()),
                },
            )
            .await;
        assert!(res_a.ok);
        let resolved: IssueRecord = serde_json::from_value(res_a.data.unwrap()).unwrap();
        assert_eq!(resolved.status, IssueStatus::ReadyForRetest);
        assert!(resolved.claimed_at.is_some());

        // Backdate claimed_at by 10 hours: ReadyForRetest MUST stay locked regardless of lease TTL!
        let issue_path = proj.join(format!("issues/{issue_id}.json"));
        let mut aged: IssueRecord = read_json_optional(&issue_path).unwrap();
        aged.claimed_at = Some((Utc::now() - chrono::Duration::hours(10)).to_rfc3339());
        sandbox::atomic_write_json(&issue_path, &aged).unwrap();
        assert!(is_claim_lease_active_with_ttl(&aged, Utc::now(), 1));

        let hijack_retest = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::IssueClaim {
                    issue_id: issue_id.clone(),
                    agent_id: None,
                },
            )
            .await;
        assert!(!hijack_retest.ok);
        assert_eq!(
            hijack_retest.error.unwrap().code,
            ErrorCode::LeaseConflict
        );

        // Human rejects verification -> Reopened AND clears claimed_by, claimed_session_id, claimed_at
        let reopen = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::IssueVerify {
                    issue_id: issue_id.clone(),
                    approved: false,
                },
            )
            .await;
        assert!(reopen.ok);
        let reopened: IssueRecord = serde_json::from_value(reopen.data.unwrap()).unwrap();
        assert_eq!(reopened.status, IssueStatus::Reopened);
        assert!(reopened.claimed_by.is_none());
        assert!(reopened.claimed_session_id.is_none());
        assert!(reopened.claimed_at.is_none());

        // Now mcp_b can directly resolve unclaimed Reopened issue, binding claimed_session_id
        let res_b = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::IssueResolve {
                    issue_id,
                    fix_summary_plain: "Taken over after reopen".into(),
                    knowledge_note: None,
                    agent_id: None,
                },
            )
            .await;
        assert!(res_b.ok);
        let rec_b: IssueRecord = serde_json::from_value(res_b.data.unwrap()).unwrap();
        assert_eq!(
            rec_b.claimed_session_id.as_deref(),
            Some("sess-attacker-999999")
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn n02_n20_n21_p10_board_done_immutability_revision_lease_telemetry_and_errors() {
        let home = temp_dir("n02-n20-n21-p10");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("n02")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Board Hardening".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        let mcp_a = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "sess-board-a".to_string(),
        };
        let mcp_b = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "sess-board-b".to_string(),
        };

        // N-21: Agent attempting BoardUpsert(Done) gets accurate human-acceptance message & submit_for_testing hint
        let mcp_done = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-N02".into()),
                    title: "Bypass".into(),
                    column: BoardColumn::Done,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(!mcp_done.ok);
        let done_err = mcp_done.error.unwrap();
        assert_eq!(done_err.code, ErrorCode::AuthHumanApprovalRequired);
        assert!(done_err.message.contains("只有人类验收确认后才能将任务卡片标记为已完成 (done)"));
        assert!(done_err.hint.contains("submit_for_testing"));

        // Brand-new card succeeds without expected_revision and captures created_at + owner_session_id
        let c1 = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-N02".into()),
                    title: "Implement feature".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(c1.ok);
        let card1: BoardCard = serde_json::from_value(c1.data.unwrap()).unwrap();
        assert_eq!(card1.revision, 1);
        assert!(card1.created_at.is_some());
        assert_eq!(card1.owner_session_id.as_deref(), Some("sess-board-a"));

        // Create a workspace file after card creation so P10 collects changed_files (excluding board/ and issues/)
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(proj.join("src/feature.py"), "print('hi')\n").unwrap();

        // N-02: Agent updating existing card WITHOUT expected_revision MUST be rejected with VersionConflict
        let no_rev = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-N02".into()),
                    title: "Missing rev".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(!no_rev.ok);
        let no_rev_err = no_rev.error.unwrap();
        assert_eq!(no_rev_err.code, ErrorCode::VersionConflict);
        assert!(no_rev_err.message.contains("expected_revision=1"));

        // N-02: Distinct session mcp_b with matching expected_revision MUST be rejected with LeaseConflict (active owner lease)
        let cross_sess = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-N02".into()),
                    title: "Hijack card".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: Some(1),
                    claimed_by: None,
                },
            )
            .await;
        assert!(!cross_sess.ok);
        assert_eq!(cross_sess.error.unwrap().code, ErrorCode::LeaseConflict);

        // N-02: Distinct session mcp_b calling TestSubmit on mcp_a's active card -> LeaseConflict
        let cross_sub = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-N02".into(),
                    summary_plain: "Hijack submit".into(),
                    checklist: vec![],
                    expected_revision: Some(1),
                },
            )
            .await;
        assert!(!cross_sub.ok);
        assert_eq!(cross_sub.error.unwrap().code, ErrorCode::LeaseConflict);

        // Owner mcp_a submits for testing with matching expected_revision -> succeeds, preserves created_at, records changed_files
        let sub_a = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-N02".into(),
                    summary_plain: "Feature done".into(),
                    checklist: vec![ChecklistItem {
                        step: 1,
                        action: "Run script".into(),
                        expected: "Prints hi".into(),
                        passed: false,
                    }],
                    expected_revision: Some(1),
                },
            )
            .await;
        assert!(sub_a.ok, "submit failed: {:?}", sub_a.error);
        let card2: BoardCard = serde_json::from_value(sub_a.data.unwrap()).unwrap();
        assert_eq!(card2.revision, 2);
        assert_eq!(card2.created_at, card1.created_at);
        assert!(
            card2.changed_files.iter().any(|f| f == "src/feature.py"),
            "expected src/feature.py in changed_files, got: {:?}",
            card2.changed_files
        );
        assert!(
            card2
                .changed_files
                .iter()
                .all(|f| !f.starts_with("board/") && !f.starts_with("issues/"))
        );

        // N-20: Stale expected_revision on BoardChecklistToggle & BoardComplete rejected with VersionConflict
        let stale_toggle = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-N02".into(),
                    step: 1,
                    passed: true,
                    expected_revision: Some(1),
                },
            )
            .await;
        assert!(!stale_toggle.ok);
        assert_eq!(stale_toggle.error.unwrap().code, ErrorCode::VersionConflict);

        let ok_toggle = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-N02".into(),
                    step: 1,
                    passed: true,
                    expected_revision: Some(2),
                },
            )
            .await;
        assert!(ok_toggle.ok);

        let stale_complete = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardComplete {
                    card_id: "TASK-N02".into(),
                    force: false,
                    expected_revision: Some(2),
                },
            )
            .await;
        assert!(!stale_complete.ok);
        assert_eq!(stale_complete.error.unwrap().code, ErrorCode::VersionConflict);

        let ok_complete = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardComplete {
                    card_id: "TASK-N02".into(),
                    force: false,
                    expected_revision: Some(3),
                },
            )
            .await;
        assert!(ok_complete.ok);
        let done_card: BoardCard = serde_json::from_value(ok_complete.data.unwrap()).unwrap();
        assert_eq!(done_card.column, BoardColumn::Done);
        assert_eq!(done_card.revision, 4);

        // N-02: Once Done, even the original owning Agent MUST NOT modify or resubmit it!
        let mut_done = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-N02".into()),
                    title: "Rollback done card".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: Some(4),
                    claimed_by: None,
                },
            )
            .await;
        assert!(!mut_done.ok);
        assert_eq!(
            mut_done.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        let sub_done = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-N02".into(),
                    summary_plain: "Resubmit done card".into(),
                    checklist: vec![],
                    expected_revision: Some(4),
                },
            )
            .await;
        assert!(!sub_done.ok);
        assert_eq!(
            sub_done.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // P10: Audit logs persisted with duration_ms field cleanly deserializable
        let aud = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AuditLogList { limit: Some(20) },
            )
            .await;
        assert!(aud.ok);
        let logs: Vec<wpmmcc_protocol::AuditLogEntry> =
            serde_json::from_value(aud.data.unwrap()["logs"].clone()).unwrap();
        assert!(!logs.is_empty());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn n03_brief_rejects_symlinks_and_redacts_secrets() {
        let home = temp_dir("n03-brief-sec");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("n03")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Brief Sec".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);

        // Secret inside charter.md MUST be redacted before returning in brief.get!
        fs::write(
            proj.join("specs/charter.md"),
            "# Charter\nDo not leak sk-live-secret-1234567890abcdef token.\n",
        )
        .unwrap();
        let b1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BriefGet {
                    include_standards: true,
                    include_open_issues: false,
                },
            )
            .await;
        assert!(b1.ok);
        let b1_data: ProjectBriefData = serde_json::from_value(b1.data.unwrap()).unwrap();
        let charter_md = b1_data.charter_markdown.expect("charter_markdown present");
        assert!(
            !charter_md.contains("sk-live-secret-1234567890abcdef"),
            "secret leaked in brief.get charter_markdown: {charter_md}"
        );

        #[cfg(unix)]
        {
            let outside_secret = home.join("outside.txt");
            fs::write(&outside_secret, "TOP_SECRET_OUTSIDE_SANDBOX\n").unwrap();
            let const_path = proj.join("standards/constitution.md");
            let _ = fs::remove_file(&const_path);
            std::os::unix::fs::symlink(&outside_secret, &const_path).unwrap();

            let b2 = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::BriefGet {
                        include_standards: true,
                        include_open_issues: false,
                    },
                )
                .await;
            assert!(b2.ok);
            let b2_data: ProjectBriefData = serde_json::from_value(b2.data.unwrap()).unwrap();
            assert!(
                b2_data.constitution_markdown.is_none(),
                "symlinked constitution.md MUST return None"
            );
            assert!(
                !b2_data
                    .advisory_notes
                    .iter()
                    .any(|n| n.contains("standards/constitution.md")),
                "symlinked constitution.md MUST NOT advertise constitution_exists note"
            );
        }

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn n08_spec_propose_rechecks_disk_baseline_freeze_inside_lock() {
        let home = temp_dir("n08-spec-lock");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("n08")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Spec Lock".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "sess-spec".to_string(),
        };

        // Simulate baseline.json frozen on disk even if wpmmcc.json has spec_frozen=false
        let frozen_spec = SpecDocument {
            title: "Frozen Baseline".into(),
            summary_plain: "Locked".into(),
            acceptance_criteria: vec!["C1".into()],
            frozen: true,
            updated_at: Utc::now().to_rfc3339(),
        };
        sandbox::atomic_write_json(&proj.join("specs/baseline.json"), &frozen_spec).unwrap();

        let mcp_propose = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::SpecPropose {
                    title: "Overwrite".into(),
                    summary_plain: "Sneak".into(),
                    acceptance_criteria: vec![],
                },
            )
            .await;
        assert!(!mcp_propose.ok);
        assert_eq!(
            mcp_propose.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // HumanUi propose unfreezes both baseline.json and wpmmcc.json inside lock
        let human_propose = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::SpecPropose {
                    title: "Human Redraft".into(),
                    summary_plain: "Updated".into(),
                    acceptance_criteria: vec!["C2".into()],
                },
            )
            .await;
        assert!(human_propose.ok);
        assert!(
            human_propose
                .advisory_warnings
                .iter()
                .any(|w| w.code == "SPEC_AUTO_UNFROZEN")
        );
        let disk_spec: SpecDocument =
            read_json_optional(&proj.join("specs/baseline.json")).unwrap();
        assert!(!disk_spec.frozen);
        assert!(!load_project(&proj).unwrap().spec_frozen);

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn n24_strict_uv_global_and_subcommand_flag_parser() {
        let home = temp_dir("n24-uv-parser");
        fs::create_dir_all(home.join("api")).unwrap();
        fs::write(home.join("api/server.py"), "print('ok')\n").unwrap();
        fs::write(home.join(".env.test"), "FOO=1\n").unwrap();

        let blocked = [
            // Leading global flag bypasses
            "uv --color never run bash",
            "uv --cache-dir /tmp/c run sh -c id",
            "uv --directory /tmp run pytest",
            "uv --project ../outside sync",
            "uv --config-file /etc/uv.toml sync",
            "uv --unknown-flag run pytest",
            "uv -Z sync",
            // Rejected subcommands
            "uv tool run ruff check",
            "uv tool install evil",
            "uv python install 3.12",
            "uv self update",
            "uv auth login",
            "uv publish",
            "uv init",
            "uv pip uninstall requests",
            "uv pip",
            "uv",
            // `uv run` strict flags & path escapes
            "uv run --color never bash",
            "uv run --index-strategy unsafe-best-match /bin/sh",
            "uv run --env-file ../.env pytest",
            "uv run --config-file /etc/uv.toml pytest",
            "uv run --directory /tmp pytest",
            "uv run --project ../other pytest",
            "uv run --unknown-flag pytest",
            "uv run --python 3.12 python3 -c \"import os; os.system('id')\"",
        ];
        for cmd in blocked {
            assert!(
                validate_mcp_env_exec_command(&home, cmd).is_err(),
                "N-24 MUST block `{cmd}`"
            );
        }

        let allowed = [
            "uv sync",
            "uv -q --offline sync",
            "uv --color never lock",
            "uv --color=never venv",
            "uv version",
            "uv tree",
            "uv export",
            "uv pip list",
            "uv pip check",
            "uv pip freeze",
            "uv pip install -r requirements.txt",
            "uv -q --no-progress run --no-sync --color never pytest -q",
            "uv --directory . run --env-file .env.test api/server.py --check",
            "uv run --with pytest -- pytest -q",
            "uv run --python 3.12 python3 -c \"print(42)\"",
        ];
        for cmd in allowed {
            assert!(
                validate_mcp_env_exec_command(&home, cmd).is_ok(),
                "N-24 MUST allow safe command `{cmd}`"
            );
        }

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn t6_template_import_blocks_unsigned_by_default_and_allows_with_flag() {
        let home = temp_dir("t6-unsigned");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("t6")));

        // Build an unsigned .tplpkg manually
        let unsigned_pkg = home.join("unsigned.tplpkg");
        {
            let out = fs::File::create(&unsigned_pkg).unwrap();
            let enc = zstd::stream::Encoder::new(out, 3).unwrap();
            let mut builder = tar::Builder::new(enc);
            let manifest = serde_json::json!({
                "schema_version": "1.0",
                "template_id": "tpl-unsigned-t6",
                "name": "Unsigned T6",
                "version": "1.0.0",
                "profile": "script",
                "description": "unsigned test",
                "author": "test",
                "managed_paths": ["AGENTS.md"],
                "created_at": Utc::now().to_rfc3339(),
            });
            let m_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(m_bytes.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            builder.append_data(&mut h1, "template.json", m_bytes.as_slice()).unwrap();

            let readme = b"# Unsigned {{project_name}}\n";
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(readme.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            builder.append_data(&mut h2, "scaffold/README.md", &readme[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        // Default allow_unsigned=false MUST reject with InvalidParams mentioning unsigned & allow_unsigned
        let dest1 = home.join("dest-blocked");
        let blocked = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateImport {
                    template_path: unsigned_pkg.to_string_lossy().to_string(),
                    dest_dir: dest1.to_string_lossy().to_string(),
                    project_name: "Blocked Unsigned".into(),
                    overwrite: false,
                    allow_unsigned: false,
                    wizard_answers: BTreeMap::new(),
                },
            )
            .await;
        assert!(!blocked.ok);
        let err = blocked.error.unwrap();
        assert_eq!(err.code, ErrorCode::InvalidParams);
        assert!(err.message.contains("unsigned"));
        assert!(err.message.contains("allow_unsigned") || err.message.contains("--allow-unsigned"));

        // Explicit allow_unsigned=true imports cleanly
        let dest2 = home.join("dest-allowed");
        let allowed = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateImport {
                    template_path: unsigned_pkg.to_string_lossy().to_string(),
                    dest_dir: dest2.to_string_lossy().to_string(),
                    project_name: "Allowed Unsigned".into(),
                    overwrite: false,
                    allow_unsigned: true,
                    wizard_answers: BTreeMap::new(),
                },
            )
            .await;
        assert!(allowed.ok, "allow_unsigned=true failed: {:?}", allowed.error);
        assert!(dest2.join("README.md").is_file());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn s1_p2p_member_cache_900s_ttl_and_key_epoch_rotation_warning() {
        assert_eq!(P2P_MEMBER_CACHE_TTL_SECS, 900);
        let now = Utc::now();
        assert!(is_p2p_member_cache_fresh(
            &(now - chrono::Duration::minutes(10)).to_rfc3339(),
            now,
            P2P_MEMBER_CACHE_TTL_SECS
        ));
        assert!(!is_p2p_member_cache_fresh(
            &(now - chrono::Duration::minutes(20)).to_rfc3339(),
            now,
            P2P_MEMBER_CACHE_TTL_SECS
        ));

        let home = temp_dir("s1-p2p-epoch");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("s1-epoch")));
        let sender_pk = bus.identity.public_key_b64.clone();

        // Seed previous local member cache at key_epoch = 1
        let cache_path = bus.p2p_member_cache_path("shr_epoch");
        let prev = CachedP2pMembers {
            shared_project_id: "shr_epoch".to_string(),
            public_keys_b64: vec![sender_pk.clone()],
            node_pubkeys: BTreeMap::new(),
            updated_at: Utc::now().to_rfc3339(),
            key_epoch: 1,
        };
        sandbox::atomic_write_json(&cache_path, &prev).unwrap();

        // Mock online /v1/shared-projects/shr_epoch/members returning key_epoch = 2 (without key_rotation_required flag)
        let pk_for_srv = sender_pk.clone();
        let app = axum::Router::new()
            .route(
                "/v1/me",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "user_id": "usr_s1",
                        "email": "s1@wpmmcc.dev",
                        "is_paid_member": true
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/shr_epoch/members",
            axum::routing::get(move || {
                let pk = pk_for_srv.clone();
                async move {
                    axum::Json(serde_json::json!({
                        "key_epoch": 2,
                        "members": [
                            { "public_key_b64": pk, "status": "active" }
                        ]
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudLogin {
                    api_base_url: format!("http://{addr}"),
                    email: "s1@wpmmcc.dev".into(),
                    access_token: "tok_s1".into(),
                },
            )
            .await
            .ok
        );

        let warnings = bus
            .verify_sender_in_cloud_members("shr_epoch", &sender_pk, None)
            .await
            .unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "P2P_E2EE_KEY_ROTATION_REQUIRED"),
            "expected P2P_E2EE_KEY_ROTATION_REQUIRED when key_epoch advanced 1 -> 2, got: {warnings:?}"
        );

        let updated_cache: CachedP2pMembers = read_json_optional(&cache_path).unwrap();
        assert_eq!(updated_cache.key_epoch, 2);

        srv_handle.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn n31_deploy_history_list_reads_local_export_history_and_recovers_corrupt_file() {
        let home = temp_dir("n31-deploy-hist");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("n31")));
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Deploy Hist".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        // Initially empty -> suggested_next_version == "1.0.0"
        let empty = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::DeployHistoryList,
            )
            .await;
        assert!(empty.ok);
        let empty_rep: DeployHistoryReport = serde_json::from_value(empty.data.unwrap()).unwrap();
        assert!(empty_rep.history.is_empty());
        assert!(empty_rep.existing_versions.is_empty());
        assert_eq!(empty_rep.suggested_next_version, "1.0.0");
        assert!(empty_rep.corrupt_backup_warning.is_none());

        // Create release dirs (including non-SemVer dirs that MUST be ignored) + export-history.json
        fs::create_dir_all(proj.join("releases/v1.0.2")).unwrap();
        fs::create_dir_all(proj.join("releases/v1.0.10")).unwrap();
        fs::create_dir_all(proj.join("releases/v1.0.0")).unwrap();
        fs::create_dir_all(proj.join("releases/vendor-tools")).unwrap();
        fs::create_dir_all(proj.join("releases/v1.2")).unwrap();
        let rec = DeployHistoryRecord {
            timestamp: "2026-12-01T00:00:00Z".into(),
            version: "1.0.10".into(),
            archive_path: proj
                .join("releases/deploy-hist-v1.0.10-delivery.tar.gz")
                .to_string_lossy()
                .to_string(),
            sha256: "deadbeef".into(),
            bundle_dir: proj.join("releases/v1.0.10").to_string_lossy().to_string(),
            compose_project_name: "deploy-hist-12345678".into(),
        };
        wpmmcc_delivery::append_export_history(&proj, &rec).unwrap();

        let populated = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::DeployHistoryList,
            )
            .await;
        assert!(populated.ok);
        assert!(populated.advisory_warnings.is_empty());
        let rep: DeployHistoryReport = serde_json::from_value(populated.data.unwrap()).unwrap();
        assert_eq!(rep.existing_versions, vec!["1.0.0", "1.0.2", "1.0.10"]);
        assert_eq!(rep.suggested_next_version, "1.0.11");
        assert_eq!(rep.history.len(), 1);
        assert_eq!(rep.history[0].version, "1.0.10");

        // R4-13: Corrupt export-history.json is backed up to .bak and surfaces EXPORT_HISTORY_CORRUPT_BACKUP warning
        fs::write(proj.join(".wpmmcc-dev/export-history.json"), "{not-valid-json").unwrap();
        let recovered = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::DeployHistoryList,
            )
            .await;
        assert!(recovered.ok);
        assert!(
            recovered
                .advisory_warnings
                .iter()
                .any(|w| w.code == "EXPORT_HISTORY_CORRUPT_BACKUP"),
            "expected EXPORT_HISTORY_CORRUPT_BACKUP advisory warning: {:?}",
            recovered.advisory_warnings
        );
        let rec_rep: DeployHistoryReport = serde_json::from_value(recovered.data.unwrap()).unwrap();
        assert!(rec_rep.corrupt_backup_warning.is_some());
        assert!(rec_rep.history.is_empty());
        let has_bak = fs::read_dir(proj.join(".wpmmcc-dev"))
            .unwrap()
            .flatten()
            .any(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.starts_with("export-history.corrupt-") && n.ends_with(".bak")
            });
        assert!(has_bak, "corrupt export-history.json backup file missing");

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn n27_r4_12_13_release_advisory_warnings_strict_gate_and_offline_export_slug() {
        let home = temp_dir("n27-r4-12-rel");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("n27")));
        let proj = home.join("proj");

        // Chinese-only name falls back to slug "wpmmcc-project" -> tests deterministic effective_deploy_slug!
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "纯中文项目".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let meta = load_project(&proj).unwrap();
        assert_eq!(meta.slug, "wpmmcc-project");

        // Provide runnable entrypoint + .env.prod.example + an open issue to generate warning
        fs::write(proj.join("main.py"), "print('ready')\n").unwrap();
        fs::write(proj.join(".env.prod.example"), "APP_ENV=production\n").unwrap();
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::IssueCreate {
                    title: "Open blocker".into(),
                    description: "Must warn".into(),
                    target_id: None,
                    target_inputs: BTreeMap::new(),
                    page_url: None,
                    expected_behavior: None,
                    repro_steps: None,
                },
            )
            .await
            .ok
        );

        // N-27: ReleasePreflight populates advisory_warnings from warning findings
        let pre = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ReleasePreflight,
            )
            .await;
        assert!(pre.ok);
        assert!(
            pre.advisory_warnings
                .iter()
                .any(|w| w.code == "OPEN_ISSUES_REMAINING"),
            "expected OPEN_ISSUES_REMAINING in advisory_warnings: {:?}",
            pre.advisory_warnings
        );

        // N-27: strict=true blocks ReleasePrepare & ReleaseExport with InvalidParams
        let strict_prep = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ReleasePrepare {
                    version: "1.0.0".into(),
                    strict: true,
                },
            )
            .await;
        assert!(!strict_prep.ok);
        assert_eq!(strict_prep.error.unwrap().code, ErrorCode::InvalidParams);

        let strict_exp = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ReleaseExport {
                    version: "1.0.0".into(),
                    strict: true,
                },
            )
            .await;
        assert!(!strict_exp.ok);
        assert_eq!(strict_exp.error.unwrap().code, ErrorCode::InvalidParams);

        // Non-strict ReleasePrepare succeeds and carries advisory_warnings + qualified deploy_slug
        let expected_slug = wpmmcc_delivery::effective_deploy_slug(&meta);
        assert_ne!(expected_slug, "wpmmcc-project");
        let soft_prep = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ReleasePrepare {
                    version: "1.0.0".into(),
                    strict: false,
                },
            )
            .await;
        assert!(soft_prep.ok);
        assert!(
            soft_prep
                .advisory_warnings
                .iter()
                .any(|w| w.code == "OPEN_ISSUES_REMAINING")
        );
        let prep_data = soft_prep.data.unwrap();
        assert_eq!(prep_data["deploy_slug"], expected_slug);

        // R4-12/R4-13: Offline ReleaseExport writes archive with effective_deploy_slug & records export-history.json
        let exp = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ReleaseExport {
                    version: "1.0.0".into(),
                    strict: false,
                },
            )
            .await;
        assert!(exp.ok, "offline ReleaseExport failed: {:?}", exp.error);
        let exp_data = exp.data.unwrap();
        assert_eq!(exp_data["deploy_slug"], expected_slug);
        assert_eq!(exp_data["compose_project_name"], expected_slug);
        let archive_path = exp_data["archive_path"].as_str().unwrap();
        assert!(archive_path.contains(&expected_slug));
        assert!(Path::new(archive_path).is_file());

        let hist = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::DeployHistoryList,
            )
            .await;
        assert!(hist.ok);
        let hist_rep: DeployHistoryReport = serde_json::from_value(hist.data.unwrap()).unwrap();
        assert_eq!(hist_rep.history.len(), 1);
        assert_eq!(hist_rep.history[0].version, "1.0.0");
        assert_eq!(hist_rep.history[0].compose_project_name, expected_slug);
        assert_eq!(hist_rep.existing_versions, vec!["1.0.0"]);
        assert_eq!(hist_rep.suggested_next_version, "1.0.1");

        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn n39_agent_scan_and_install_verify_mcp_binary_self_check_handshake() {
        use std::os::unix::fs::PermissionsExt;

        let home = temp_dir("n39-self-check");
        let profile = ProfileConfig::resolve_with_home(&home, Some("n39"));
        let bus = CommandBus::new(profile.clone());
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "N39 SelfCheck".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        let mcp_bin = profile.mcp_binary_path();
        fs::create_dir_all(mcp_bin.parent().unwrap()).unwrap();

        // 1. Failing fake binary (tool_count != 10) -> AgentInstall & AgentScan downgrade to
        //    connected_needs_update with mcp_binary_exists=true and mcp_handshake_ok=false (R4-10)
        fs::write(
            &mcp_bin,
            "#!/bin/sh\necho '{\"ok\":true,\"tool_count\":3}'\n",
        )
        .unwrap();
        fs::set_permissions(&mcp_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let bad_inst = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AgentInstall {
                    agent_id: "antigravity".into(),
                    scope: "project".into(),
                },
            )
            .await;
        assert!(bad_inst.ok);
        let bad_st: AgentAdapterStatus = serde_json::from_value(bad_inst.data.unwrap()).unwrap();
        assert_eq!(bad_st.status, "connected_needs_update");
        assert!(bad_st.mcp_binary_exists);
        assert!(!bad_st.mcp_handshake_ok);

        let bad_scan = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AgentScan,
            )
            .await;
        assert!(bad_scan.ok);
        let bad_list: Vec<AgentAdapterStatus> =
            serde_json::from_value(bad_scan.data.unwrap()).unwrap();
        let bad_agy = bad_list.iter().find(|a| a.id == "antigravity").unwrap();
        assert_eq!(bad_agy.status, "connected_needs_update");
        assert!(bad_agy.mcp_binary_exists);
        assert!(!bad_agy.mcp_handshake_ok);

        // 2. Replace with healthy --self-check binary (different mtime) -> cache invalidates & reports connected_healthy!
        fs::write(
            &mcp_bin,
            "#!/bin/sh\necho '{\"ok\":true,\"tool_count\":11,\"l3_exposed\":false}'\n",
        )
        .unwrap();
        fs::set_permissions(&mcp_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::OpenOptions::new()
            .write(true)
            .open(&mcp_bin)
            .and_then(|f| f.set_modified(SystemTime::now() + Duration::from_secs(2)));

        let ok_scan = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AgentScan,
            )
            .await;
        assert!(ok_scan.ok);
        let ok_list: Vec<AgentAdapterStatus> =
            serde_json::from_value(ok_scan.data.unwrap()).unwrap();
        let ok_agy = ok_list.iter().find(|a| a.id == "antigravity").unwrap();
        assert_eq!(ok_agy.status, "connected_healthy");
        assert!(ok_agy.mcp_binary_exists);
        assert!(ok_agy.mcp_handshake_ok);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn sa04_load_project_rejects_unsupported_future_schema_version() {
        let home = temp_dir("sa04-schema");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("sa04")));
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Schema Guard".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        let mut meta: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(proj.join("wpmmcc.json")).unwrap()).unwrap();
        meta["schema_version"] = serde_json::Value::String("99.0".to_string());
        fs::write(
            proj.join("wpmmcc.json"),
            serde_json::to_string_pretty(&meta).unwrap(),
        )
        .unwrap();

        let err = load_project(&proj).expect_err("future schema_version 99.0 must be rejected");
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert!(err.message.contains("99.0"));

        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardList,
            )
            .await;
        assert!(!res.ok);
        assert_eq!(res.error.unwrap().code, ErrorCode::ValidationFailed);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn sa01_sa02_worktree_compose_project_isolation_and_run_target_context() {
        let home = temp_dir("sa01-wt-iso");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("sa01")));
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Worktree Compose".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        let meta = load_project(&proj).unwrap();
        // Verify derive_env_project_id constraints: lowercase [a-z0-9_-], <= 52 chars, collision-free
        assert_eq!(derive_env_project_id(&meta.project_id, None), meta.project_id);
        let id_a = derive_env_project_id(&meta.project_id, Some("TASK-ALPHA"));
        let id_b = derive_env_project_id(&meta.project_id, Some("TASK-BETA"));
        let id_long_1 = derive_env_project_id(
            &meta.project_id,
            Some("TASK-VERY-LONG-WORKTREE-CARD-IDENTIFIER-NUMBER-ONE"),
        );
        let id_long_2 = derive_env_project_id(
            &meta.project_id,
            Some("TASK-VERY-LONG-WORKTREE-CARD-IDENTIFIER-NUMBER-TWO"),
        );
        for tok in [&id_a, &id_b, &id_long_1, &id_long_2] {
            assert!(tok.len() <= 52, "env_project_id too long: {tok}");
            assert!(
                tok.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'),
                "invalid compose project id chars: {tok}"
            );
            assert!(tok.contains("-wt-"), "missing -wt- marker: {tok}");
        }
        assert_ne!(id_a, meta.project_id);
        assert_ne!(id_a, id_b);
        assert_ne!(id_long_1, id_long_2);

        // Configure a run.json target echoing WPMMCC_PORT to verify SA-02 worktree context propagation
        fs::write(
            proj.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [
                    {
                        "id": "echo_port",
                        "label": "Echo Allocated Port",
                        "command": if cfg!(target_os = "windows") { "echo PORT=%WPMMCC_PORT%" } else { "echo PORT=$WPMMCC_PORT" },
                        "inputs": []
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        for args in [
            vec!["init"],
            vec!["config", "user.email", "sa01@wpmmcc.dev"],
            vec!["config", "user.name", "SA01"],
            vec!["add", "."],
            vec!["commit", "-m", "init"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(&proj)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        let wt_a = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::WorktreeCreate {
                    card_id: "TASK-ALPHA".into(),
                    branch_name: None,
                },
            )
            .await;
        assert!(wt_a.ok, "wt_a failed: {:?}", wt_a.error);
        let wt_a_data = wt_a.data.unwrap();
        let wt_a_path = PathBuf::from(wt_a_data["path"].as_str().unwrap());
        let wt_a_port = wt_a_data["allocated_port_base"].as_u64().unwrap();

        let wt_b = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::WorktreeCreate {
                    card_id: "TASK-BETA".into(),
                    branch_name: None,
                },
            )
            .await;
        assert!(wt_b.ok, "wt_b failed: {:?}", wt_b.error);
        let wt_b_path = PathBuf::from(wt_b.data.unwrap()["path"].as_str().unwrap());

        let st_main = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Status,
                    command: None,
                },
            )
            .await;
        let st_a = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&wt_a_path),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Status,
                    command: None,
                },
            )
            .await;
        let st_b = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&wt_b_path),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Status,
                    command: None,
                },
            )
            .await;
        assert!(st_main.ok && st_a.ok && st_b.ok);

        let main_env_id = st_main.data.unwrap()["env_project_id"]
            .as_str()
            .unwrap()
            .to_string();
        let a_data = st_a.data.unwrap();
        let b_data = st_b.data.unwrap();
        let a_env_id = a_data["env_project_id"].as_str().unwrap().to_string();
        let b_env_id = b_data["env_project_id"].as_str().unwrap().to_string();
        assert_eq!(main_env_id, meta.project_id);
        assert_eq!(a_env_id, id_a);
        assert_eq!(b_env_id, id_b);
        assert_ne!(a_env_id, main_env_id);
        assert_ne!(a_env_id, b_env_id);
        assert_eq!(
            a_data["compose_project_name"].as_str().unwrap(),
            format!("wpmmcc-{a_env_id}")
        );

        // SA-02: TestRun inside worktree receives worktree's isolated EnvContext & allocated port
        let run_wt = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&wt_a_path),
                CommandRequest::TestRun {
                    target_id: "echo_port".into(),
                    inputs: BTreeMap::new(),
                },
            )
            .await;
        assert!(run_wt.ok, "worktree TestRun failed: {:?}", run_wt.error);
        let run_out = run_wt.data.unwrap();
        assert_eq!(run_out["exit_code"], 0);
        let stdout_excerpt = run_out["stdout_excerpt"].as_str().unwrap();
        assert!(
            stdout_excerpt.contains(&format!("PORT={wt_a_port}")),
            "expected worktree port {wt_a_port} in TestRun stdout, got: {stdout_excerpt}"
        );

        // SA-01: docker-compose alias triggers compose dev secret auto-provisioning (via is_compose_provider)
        fs::write(
            proj.join("docker-compose.yml"),
            "services:\n  db:\n    environment:\n      DB_PASS: ${DB_PASS:?required}\n",
        )
        .unwrap();
        let compose_svc = ServiceSpec {
            id: "db".into(),
            label: "DB".into(),
            provider: "docker-compose".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: Some("docker-compose.yml".into()),
            compose_service: Some("db".into()),
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: vec![],
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let mut ctx = bus.build_env_context(&proj, &meta, None, None);
        let mut warns = Vec::new();
        bus.provision_compose_dev_secrets_if_needed(&proj, &meta, &compose_svc, &mut ctx, &mut warns);
        assert!(ctx.scoped_env.contains_key("DB_PASS"));
        assert!(
            warns
                .iter()
                .any(|w| w.code == "ENV_DEV_SECRET_AUTO_PROVISIONED")
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn il01_strict_service_resolution_and_all_batch_up_down_with_compose_dedup() {
        let home = temp_dir("il01-env");
        let profile = ProfileConfig::resolve_with_home(&home, Some("il01"));
        let bus = CommandBus::new(profile.clone());
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "IL01 MultiSvc".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );
        let meta = load_project(&proj).unwrap();

        // Configure two mise services with benign commands (no external runtime required)
        let sleep_cmd = if cfg!(target_os = "windows") {
            "ping -n 30 127.0.0.1"
        } else {
            "sleep 30"
        };
        fs::write(
            proj.join("workspace.toml"),
            format!(
                "schema_version = \"1.0\"\nprofile = \"web\"\n\n\
                 [[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\nport = 18410\nstart_cmd = \"{sleep_cmd}\"\n\n\
                 [[services]]\nid = \"api\"\nlabel = \"API\"\nprovider = \"mise\"\nworkdir = \".\"\nport = 18411\nstart_cmd = \"{sleep_cmd}\"\n"
            ),
        )
        .unwrap();

        // 1. Unknown service name MUST fail immediately with InvalidParams BEFORE allocating any ports!
        let _ = bus.index.release_port_leases(&meta.project_id);
        for action in [
            EnvAction::Up,
            EnvAction::Down,
            EnvAction::Logs,
            EnvAction::Prepare,
        ] {
            let bad = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::EnvControl {
                        target_service: Some("nonexistent-svc".into()),
                        action,
                        command: None,
                    },
                )
                .await;
            assert!(!bad.ok, "expected failure for unknown service on {action:?}");
            let err = bad.error.unwrap();
            assert_eq!(err.code, ErrorCode::InvalidParams);
            assert!(err.message.contains("nonexistent-svc"));
            assert!(err.message.contains("web") && err.message.contains("api"));
        }
        assert!(
            bus.index
                .list_port_leases(&meta.project_id)
                .unwrap()
                .is_empty(),
            "invalid target_service must not leave side-effect port leases"
        );

        // 2. Verify EnvError::Unavailable -> EnvUnavailable and EnvError::Recipe -> InvalidParams
        assert_eq!(
            env_err_to_cmd_err(wpmmcc_env_providers::EnvError::Unavailable("no docker".into())).code,
            ErrorCode::EnvUnavailable
        );
        assert_eq!(
            env_err_to_cmd_err(wpmmcc_env_providers::EnvError::Recipe("bad provider".into())).code,
            ErrorCode::InvalidParams
        );

        // 3. True "all" batch Up & Down starts and stops every declared service
        let up_all = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: Some("all".into()),
                    action: EnvAction::Up,
                    command: None,
                },
            )
            .await;
        assert!(up_all.ok, "env up all failed: {:?}", up_all.error);
        let up_data = up_all.data.unwrap();
        assert_eq!(up_data["action"], "up");
        assert_eq!(up_data["target"], "all");
        assert_eq!(up_data["all_succeeded"], true);
        let up_svcs = up_data["services"].as_array().unwrap();
        assert_eq!(up_svcs.len(), 2);
        assert_eq!(up_svcs[0]["service_id"], "web");
        assert_eq!(up_svcs[1]["service_id"], "api");

        let down_all = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: Some("all".into()),
                    action: EnvAction::Down,
                    command: None,
                },
            )
            .await;
        assert!(down_all.ok, "env down all failed: {:?}", down_all.error);
        let down_data = down_all.data.unwrap();
        assert_eq!(down_data["action"], "down");
        assert_eq!(down_data["target"], "all");
        assert_eq!(down_data["all_succeeded"], true);
        assert_eq!(down_data["services"].as_array().unwrap().len(), 2);

        // 4. On Unix, verify Down "all" deduplicates shared compose files when compose_service is None
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let invoke_log = home.join("compose-invocations.log");
            let podman_stub = profile.bin_dir.join("podman");
            fs::create_dir_all(&profile.bin_dir).unwrap();
            fs::write(
                &podman_stub,
                format!(
                    "#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 0\n",
                    invoke_log.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&podman_stub, fs::Permissions::from_mode(0o755)).unwrap();

            fs::write(
                proj.join("docker-compose.yml"),
                "services:\n  db:\n    image: postgres:16\n  cache:\n    image: redis:7\n",
            )
            .unwrap();
            fs::write(
                proj.join("workspace.toml"),
                "schema_version = \"1.0\"\nprofile = \"monorepo\"\n\n\
                 [[services]]\nid = \"stack_a\"\nlabel = \"Stack A\"\nprovider = \"docker-compose\"\nworkdir = \".\"\ncompose_file = \"docker-compose.yml\"\n\n\
                 [[services]]\nid = \"stack_b\"\nlabel = \"Stack B\"\nprovider = \"podman-compose\"\nworkdir = \".\"\ncompose_file = \"docker-compose.yml\"\n",
            )
            .unwrap();

            let dedup_down = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::EnvControl {
                        target_service: Some("all".into()),
                        action: EnvAction::Down,
                        command: None,
                    },
                )
                .await;
            assert!(dedup_down.ok, "compose dedup down failed: {:?}", dedup_down.error);
            let dd = dedup_down.data.unwrap();
            let svcs = dd["services"].as_array().unwrap();
            assert_eq!(svcs.len(), 2);
            assert_eq!(svcs[0]["service_id"], "stack_a");
            assert!(svcs[0].get("skipped").is_none());
            assert_eq!(svcs[1]["service_id"], "stack_b");
            assert_eq!(svcs[1]["skipped"], true);

            let logged = fs::read_to_string(&invoke_log).unwrap_or_default();
            let teardown_lines: Vec<&str> = logged
                .lines()
                .filter(|l| l.contains(" down") || l.contains(" stop "))
                .collect();
            assert_eq!(
                teardown_lines.len(),
                1,
                "shared compose file with compose_service=None must only invoke teardown once, got: {logged}"
            );
            assert!(
                !logged.contains("stack_b"),
                "deduplicated second compose entry must not invoke engine again: {logged}"
            );

            // Contrast: explicit distinct compose_service entries MUST BOTH be stopped (not deduplicated)
            let _ = fs::remove_file(&invoke_log);
            fs::write(
                proj.join("workspace.toml"),
                "schema_version = \"1.0\"\nprofile = \"monorepo\"\n\n\
                 [[services]]\nid = \"db\"\nlabel = \"DB\"\nprovider = \"docker-compose\"\nworkdir = \".\"\ncompose_file = \"docker-compose.yml\"\ncompose_service = \"db\"\n\n\
                 [[services]]\nid = \"cache\"\nlabel = \"Cache\"\nprovider = \"podman-compose\"\nworkdir = \".\"\ncompose_file = \"docker-compose.yml\"\ncompose_service = \"cache\"\n",
            )
            .unwrap();
            let scoped_down = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::EnvControl {
                        target_service: Some("all".into()),
                        action: EnvAction::Down,
                        command: None,
                    },
                )
                .await;
            assert!(scoped_down.ok, "scoped compose down failed: {:?}", scoped_down.error);
            let sd = scoped_down.data.unwrap();
            let s_svcs = sd["services"].as_array().unwrap();
            assert_eq!(s_svcs.len(), 2);
            assert!(s_svcs[0].get("skipped").is_none());
            assert!(s_svcs[1].get("skipped").is_none());
            let scoped_logged = fs::read_to_string(&invoke_log).unwrap_or_default();
            assert!(scoped_logged.contains("stop db") && scoped_logged.contains("stop cache"));
        }

        bus.shutdown_managed_services().await;
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn il05_diagnostics_log_prioritization_head_tail_utf8_and_manifest() {
        let home = temp_dir("il05-diag");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("il05")));
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "IL05 Diag".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        let logs_dir = proj.join(".wpmmcc-dev/logs");
        fs::create_dir_all(&logs_dir).unwrap();

        // Create 8 older bulky noise logs (20 KB each = 160 KB > 96 KB cap) with older mtime
        let old_time = SystemTime::now() - Duration::from_secs(600);
        for i in 0..8 {
            let p = logs_dir.join(format!("aaa-old-noise-{i}.log"));
            let body = format!("noise-file-{i}\n").repeat(1400);
            fs::write(&p, body).unwrap();
            let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
            let _ = f.set_modified(old_time + Duration::from_secs(i as u64));
        }

        // Create a 70 KB newest error log containing UTF-8 Chinese characters, a secret, and a tail crash stack
        let crash_path = logs_dir.join("run-crash.log");
        let mut crash_content = String::from("HEAD_START_MARKER: 开始运行测试任务\n");
        crash_content.push_str(&"中文日志填充内容_OK_\n".repeat(2500)); // > 60 KB UTF-8
        crash_content.push_str("Authorization: Bearer sk-super-secret-tail-999999999999\n");
        crash_content.push_str("FATAL: TAIL_CRASH_MARKER_70KB panic at main.rs:42\n");
        assert!(crash_content.len() > 65 * 1024);
        fs::write(&crash_path, &crash_content).unwrap();

        let bundle_path = home.join("il05-diag.tar.gz");
        let res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::DiagnosticsExport {
                    output_path: bundle_path.to_string_lossy().to_string(),
                },
            )
            .await;
        assert!(res.ok, "diagnostics export failed: {:?}", res.error);
        let rep = res.data.unwrap();
        assert!(rep["redacted_entries"].as_u64().unwrap() >= 1);

        let unpack_dir = home.join("il05-unpack");
        let _ = wpmmcc_runtime_mgr::import_offline_tar_gz(&bundle_path, &unpack_dir, None).unwrap();

        let proj_logs = fs::read_to_string(unpack_dir.join("project/project-logs.txt")).unwrap();
        assert!(
            proj_logs.starts_with("=== run-crash.log ===\n"),
            "newest priority log must be collected first, got prefix: {}",
            &proj_logs[..proj_logs.len().min(80)]
        );
        assert!(proj_logs.contains("HEAD_START_MARKER"));
        assert!(proj_logs.contains("... [TRUNCATED "));
        assert!(proj_logs.contains("TAIL_CRASH_MARKER_70KB"));
        assert!(!proj_logs.contains("sk-super-secret-tail-999999999999"));
        assert!(proj_logs.contains("***REDACTED***"));

        let manifest_raw = fs::read_to_string(unpack_dir.join("logs-manifest.json")).unwrap();
        let manifest: DiagnosticsLogsManifest = serde_json::from_str(&manifest_raw).unwrap();
        assert!(
            manifest
                .included
                .iter()
                .any(|e| e.file == "run-crash.log" && e.truncated && e.priority)
        );
        assert!(
            manifest
                .truncated
                .iter()
                .any(|e| e.file == "run-crash.log" && e.original_bytes > 65_000)
        );
        assert!(
            !manifest.omitted.is_empty(),
            "older overflow noise logs must be recorded in logs-manifest.json omitted list"
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r4_07_r4_08_honest_card_changed_files_attribution_and_limit() {
        let home = temp_dir("r4-07-08");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r407")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "R407 Attribution".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        for args in [
            vec!["init"],
            vec!["config", "user.email", "r407@wpmmcc.dev"],
            vec!["config", "user.name", "R407"],
            vec!["add", "."],
            vec!["commit", "-m", "initial"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(&proj)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        // Pre-existing dirty file modified 120 seconds BEFORE card creation
        let old_dirty = proj.join("preexisting_dirty.txt");
        fs::write(&old_dirty, "stale uncommitted work\n").unwrap();
        {
            let f = fs::OpenOptions::new().write(true).open(&old_dirty).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(120))
                .unwrap();
        }

        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "sess-r407".into(),
        };
        let c1 = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-R407".into()),
                    title: "Fix feature".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(c1.ok, "upsert failed: {:?}", c1.error);
        let card1: BoardCard = serde_json::from_value(c1.data.unwrap()).unwrap();
        assert!(
            card1.baseline_commit.is_some(),
            "baseline_commit must be captured on Doing card creation"
        );
        assert!(
            !card1.changed_files.iter().any(|f| f == "preexisting_dirty.txt"),
            "pre-existing dirty file must NOT be dumped into changed_files: {:?}",
            card1.changed_files
        );
        assert_eq!(card1.unattributed_dirty_count, 1);

        // Now create both a committed fix AND a new dirty fix AFTER card creation
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(proj.join("src/committed_fix.py"), "print('committed')\n").unwrap();
        for args in [
            vec!["add", "src/committed_fix.py"],
            vec!["commit", "-m", "card fix"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(&proj)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        fs::write(proj.join("src/dirty_fix.py"), "print('dirty')\n").unwrap();

        let sub = bus
            .dispatch(
                &mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-R407".into(),
                    summary_plain: "Ready for review".into(),
                    checklist: vec![],
                    expected_revision: Some(card1.revision),
                },
            )
            .await;
        assert!(sub.ok, "submit failed: {:?}", sub.error);
        let card2: BoardCard = serde_json::from_value(sub.data.unwrap()).unwrap();
        assert!(
            card2.changed_files.iter().any(|f| f == "src/committed_fix.py"),
            "committed fix since baseline_commit must be included: {:?}",
            card2.changed_files
        );
        assert!(
            card2.changed_files.iter().any(|f| f == "src/dirty_fix.py"),
            "fresh dirty fix after creation must be included: {:?}",
            card2.changed_files
        );
        assert!(
            !card2.changed_files.iter().any(|f| f == "preexisting_dirty.txt"),
            "pre-existing dirty file must stay excluded"
        );
        assert_eq!(card2.unattributed_dirty_count, 1);

        // Verify CARD_CHANGED_FILES_LIMIT cap cleanly bounds output
        for i in 0..25 {
            fs::write(proj.join(format!("src/extra_{i:02}.py")), "x = 1\n").unwrap();
        }
        let attr = collect_card_changed_files_async(
            proj.clone(),
            Some("TASK-R407".into()),
            card1.created_at.clone(),
            card1.baseline_commit.clone(),
            None,
        )
        .await;
        assert_eq!(attr.changed_files.len(), CARD_CHANGED_FILES_LIMIT);
        assert_eq!(attr.unattributed_dirty_count, 1);
        assert_eq!(attr.unattributed_dirty_files, vec!["preexisting_dirty.txt".to_string()]);
        assert!(attr.attributed_files.is_empty(), "main-repo mtime matches must NOT be labeled attributed_files");
        assert_eq!(attr.heuristic_mtime_files.len(), CARD_CHANGED_FILES_LIMIT);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r4_11_dedicated_agent_lease_human_preservation_complete_clear_and_release_lease() {
        let home = temp_dir("r4-11-lease");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("r411")));
        let proj = home.join("proj");
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "R411 Lease".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        let mcp_a = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "sess-lease-a".into(),
        };
        let mcp_b = CallerContext::AgentMcp {
            session_project_id: Some(pid),
            session_id: "sess-lease-b".into(),
        };

        // 1. Agent creates card -> sets owner_session_id + lease_expires_at
        let c1 = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-LEASE".into()),
                    title: "Lease Test".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: Some("claude-code".into()),
                },
            )
            .await;
        assert!(c1.ok);
        let card1: BoardCard = serde_json::from_value(c1.data.unwrap()).unwrap();
        assert_eq!(card1.owner_session_id.as_deref(), Some("sess-lease-a"));
        let orig_lease = card1
            .lease_expires_at
            .clone()
            .expect("AgentMcp must set lease_expires_at");

        // 2. Human UI edits card -> MUST preserve lease_expires_at WITHOUT extending it!
        tokio::time::sleep(Duration::from_millis(15)).await;
        let h_edit = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-LEASE".into()),
                    title: "Lease Test (human note)".into(),
                    column: BoardColumn::Testing,
                    note: Some("Human checked".into()),
                    expected_revision: Some(card1.revision),
                    claimed_by: None,
                },
            )
            .await;
        assert!(h_edit.ok);
        let card2: BoardCard = serde_json::from_value(h_edit.data.unwrap()).unwrap();
        assert_eq!(
            card2.lease_expires_at,
            Some(orig_lease.clone()),
            "Human UI upsert must not extend Agent lease_expires_at"
        );

        // Add checklist item via mcp_a, then toggle via HumanUi -> lease_expires_at stays identical
        let sub_a = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-LEASE".into(),
                    summary_plain: "Ready".into(),
                    checklist: vec![ChecklistItem {
                        step: 1,
                        action: "Check UI".into(),
                        expected: "Works".into(),
                        passed: false,
                    }],
                    expected_revision: Some(card2.revision),
                },
            )
            .await;
        assert!(sub_a.ok);
        let card3: BoardCard = serde_json::from_value(sub_a.data.unwrap()).unwrap();
        let renewed_lease = card3.lease_expires_at.clone().unwrap();

        tokio::time::sleep(Duration::from_millis(15)).await;
        let toggle = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardChecklistToggle {
                    card_id: "TASK-LEASE".into(),
                    step: 1,
                    passed: true,
                    expected_revision: Some(card3.revision),
                },
            )
            .await;
        assert!(toggle.ok);
        let card4: BoardCard = serde_json::from_value(toggle.data.unwrap()).unwrap();
        assert_eq!(
            card4.lease_expires_at,
            Some(renewed_lease),
            "Human checklist toggle must not extend Agent lease_expires_at"
        );

        // 3. mcp_b is blocked while lease is active
        let blocked = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-LEASE".into()),
                    title: "Hijack".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: Some(card4.revision),
                    claimed_by: None,
                },
            )
            .await;
        assert!(!blocked.ok);
        assert_eq!(blocked.error.unwrap().code, ErrorCode::LeaseConflict);

        // 4. BoardReleaseLease is blocked for AgentMcp
        let mcp_rel = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::BoardReleaseLease {
                    card_id: "TASK-LEASE".into(),
                },
            )
            .await;
        assert!(!mcp_rel.ok);
        assert_eq!(
            mcp_rel.error.unwrap().code,
            ErrorCode::AuthHumanApprovalRequired
        );

        // 5. Human releases lease -> clears owner_session_id, lease_expires_at, claimed_by, bumps rev & emits event
        let mut rx = bus.subscribe();
        let rel = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardReleaseLease {
                    card_id: "TASK-LEASE".into(),
                },
            )
            .await;
        assert!(rel.ok, "BoardReleaseLease failed: {:?}", rel.error);
        let card5: BoardCard = serde_json::from_value(rel.data.unwrap()).unwrap();
        assert_eq!(card5.owner_session_id, None);
        assert_eq!(card5.lease_expires_at, None);
        assert_eq!(card5.claimed_by, None);
        assert_eq!(card5.revision, card4.revision + 1);
        let evt = rx.try_recv().unwrap();
        assert_eq!(evt.event, "board.lease_released");

        // 6. Now mcp_b can claim & update card, and Human BoardComplete clears owner_session_id & lease_expires_at
        let takeover = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-LEASE".into()),
                    title: "Taken over by B".into(),
                    column: BoardColumn::Testing,
                    note: None,
                    expected_revision: Some(card5.revision),
                    claimed_by: Some("agent-b".into()),
                },
            )
            .await;
        assert!(takeover.ok);
        let card6: BoardCard = serde_json::from_value(takeover.data.unwrap()).unwrap();
        assert_eq!(card6.owner_session_id.as_deref(), Some("sess-lease-b"));
        assert!(card6.lease_expires_at.is_some());

        let done = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardComplete {
                    card_id: "TASK-LEASE".into(),
                    force: false,
                    expected_revision: Some(card6.revision),
                },
            )
            .await;
        assert!(done.ok, "BoardComplete failed: {:?}", done.error);
        let card7: BoardCard = serde_json::from_value(done.data.unwrap()).unwrap();
        assert_eq!(card7.column, BoardColumn::Done);
        assert_eq!(card7.owner_session_id, None);
        assert_eq!(card7.lease_expires_at, None);

        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r4_10_mcp_handshake_cache_separates_extra_args_and_expires_negative_entries() {
        use std::os::unix::fs::PermissionsExt;

        let home = temp_dir("r4-10-cache");
        let counter_file = home.join("probe-count.txt");
        let bin = home.join("fake-mcp");
        // Script: if "--profile" "ok" is passed, always succeeds;
        // otherwise fails on 1st call and succeeds on 2nd call WITHOUT changing binary mtime!
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"--profile\" ] && [ \"$2\" = \"good\" ]; then\n\
               echo '{{\"ok\":true,\"tool_count\":11}}'\n\
               exit 0\n\
             fi\n\
             if [ ! -f \"{}\" ]; then\n\
               echo 1 > \"{}\"\n\
               echo '{{\"ok\":false,\"tool_count\":0}}'\n\
               exit 0\n\
             fi\n\
             echo '{{\"ok\":true,\"tool_count\":11}}'\n",
            counter_file.display(),
            counter_file.display()
        );
        fs::write(&bin, script).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

        let args_flaky = vec!["--profile".to_string(), "flaky".to_string()];
        let args_good = vec!["--profile".to_string(), "good".to_string()];

        // 1st probe with flaky args fails
        assert!(!verify_mcp_binary_handshake_with_neg_ttl(&bin, &args_flaky, Duration::from_millis(80)).await);
        // Same binary with DIFFERENT extra_args MUST NOT hit the negative cache!
        assert!(verify_mcp_binary_handshake_with_neg_ttl(&bin, &args_good, Duration::from_millis(80)).await);
        // Immediate retry with flaky args hits negative cache (returns false)
        assert!(!verify_mcp_binary_handshake_with_neg_ttl(&bin, &args_flaky, Duration::from_millis(80)).await);
        // After neg TTL expires, re-probes and succeeds even with identical file mtime!
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(verify_mcp_binary_handshake_with_neg_ttl(&bin, &args_flaky, Duration::from_millis(80)).await);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn tl06_to_tl09_persistent_signer_clean_skeleton_wizard_and_living_upgrade() {
        let home = temp_dir("tl-phase2");
        let profile = ProfileConfig::resolve_with_home(&home, Some("tl-p2"));
        let bus = CommandBus::new(profile.clone());
        let src_proj = home.join("src-proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: src_proj.to_string_lossy().to_string(),
                    name: "Template Author App".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        // Add workspace artifacts that clean_skeleton must strip, plus wizard schema & deploy config
        fs::write(
            src_proj.join("board/TASK-LOCAL.json"),
            r#"{"card_id":"TASK-LOCAL","title":"Local","column":"todo","note":null,"updated_by":"human","updated_at":"2026-01-01T00:00:00Z","checklist":[]}"#,
        )
        .unwrap();
        fs::write(
            src_proj.join("issues/ISS-LOCAL.json"),
            r#"{"issue_id":"ISS-LOCAL","status":"open","title":"Bug","description":"Local","fix_summary_plain":null,"claimed_by":null,"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        fs::create_dir_all(src_proj.join("deploy")).unwrap();
        fs::write(
            src_proj.join("deploy/Caddyfile"),
            ":{{app_port}} {\n  respond \"v1 {{project_name}}\"\n}\n",
        )
        .unwrap();
        fs::write(
            src_proj.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "fields": [
                    {
                        "key": "app_port",
                        "title": "App Port",
                        "field_type": "string",
                        "default_value": "8080",
                        "required": true
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let pkg_v1 = home.join("demo-v1.tplpkg");
        let pack1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&src_proj),
                CommandRequest::TemplatePack {
                    output_path: pkg_v1.to_string_lossy().to_string(),
                    template_id: "phase2-tpl".into(),
                    name: "Phase 2 Template".into(),
                    version: "1.0.0".into(),
                    description: "v1".into(),
                    clean_skeleton: true,
                    extra_managed_paths: vec!["deploy/Caddyfile".into()],
                    migrations: None,
                },
            )
            .await;
        assert!(pack1.ok, "pack v1 failed: {:?}", pack1.error);
        let m1: wpmmcc_protocol::TemplateManifest =
            serde_json::from_value(pack1.data.unwrap()).unwrap();
        let signer_key_1 = m1
            .signer_public_key_b64
            .clone()
            .expect("persistent signer public key must be set");
        let key_path = profile.data_dir.join("template-author-ed25519.pk8");
        assert!(key_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Pack v2 after modifying deploy/Caddyfile -> MUST reuse identical signer_public_key_b64!
        fs::write(
            src_proj.join("deploy/Caddyfile"),
            ":{{app_port}} {\n  respond \"v2 {{project_name}}\"\n}\n",
        )
        .unwrap();
        let pkg_v2 = home.join("demo-v2.tplpkg");
        let pack2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&src_proj),
                CommandRequest::TemplatePack {
                    output_path: pkg_v2.to_string_lossy().to_string(),
                    template_id: "phase2-tpl".into(),
                    name: "Phase 2 Template".into(),
                    version: "1.1.0".into(),
                    description: "v2".into(),
                    clean_skeleton: true,
                    extra_managed_paths: vec!["deploy/Caddyfile".into()],
                    migrations: None,
                },
            )
            .await;
        assert!(pack2.ok, "pack v2 failed: {:?}", pack2.error);
        let m2: wpmmcc_protocol::TemplateManifest =
            serde_json::from_value(pack2.data.unwrap()).unwrap();
        assert_eq!(
            m2.signer_public_key_b64.as_deref(),
            Some(signer_key_1.as_str()),
            "repeated template packs by same profile must share signer_public_key_b64"
        );

        // Preview v1 confirms clean_skeleton stripped board/issues and discovered wizard fields
        let prev = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplatePreview {
                    template_path: pkg_v1.to_string_lossy().to_string(),
                },
            )
            .await;
        assert!(prev.ok);
        let prev_rep: wpmmcc_protocol::TemplatePreviewReport =
            serde_json::from_value(prev.data.unwrap()).unwrap();
        assert!(prev_rep.safe_to_import);
        assert!(prev_rep.signature_verified);
        assert!(
            !prev_rep.files.iter().any(|f| f.contains("TASK-LOCAL.json") || f.contains("ISS-LOCAL.json")),
            "clean_skeleton must strip board/issues state: {:?}",
            prev_rep.files
        );
        assert!(prev_rep.managed_paths.iter().any(|p| p == "deploy/Caddyfile"));
        assert!(prev_rep.wizard_fields.iter().any(|f| f.key == "app_port"));

        // Import v1 with custom wizard_answers
        let dest = home.join("imported-app");
        let mut answers = BTreeMap::new();
        answers.insert("app_port".to_string(), "9090".to_string());
        let imp = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateImport {
                    template_path: pkg_v1.to_string_lossy().to_string(),
                    dest_dir: dest.to_string_lossy().to_string(),
                    project_name: "My New Site".into(),
                    overwrite: false,
                    allow_unsigned: false,
                    wizard_answers: answers,
                },
            )
            .await;
        assert!(imp.ok, "template import failed: {:?}", imp.error);
        let caddy_v1 = fs::read_to_string(dest.join("deploy/Caddyfile")).unwrap();
        assert!(caddy_v1.contains(":9090"), "wizard answer not rendered: {caddy_v1}");
        assert!(caddy_v1.contains("My New Site"), "project_name not rendered: {caddy_v1}");

        // Locally edit managed deploy/Caddyfile -> upgrade v2 detects conflict, then accept_conflicts resolves it!
        fs::write(dest.join("deploy/Caddyfile"), "# user local edit\n").unwrap();
        let upg_conflict = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&dest),
                CommandRequest::TemplateUpgrade {
                    template_path: pkg_v2.to_string_lossy().to_string(),
                    accept_conflicts: vec![],
                    accept_new_managed_paths: vec![],
                    wizard_answers: BTreeMap::new(),
                },
            )
            .await;
        assert!(upg_conflict.ok, "upgrade v2 failed: {:?}", upg_conflict.error);
        let rep_c: wpmmcc_protocol::TemplateUpgradeReport =
            serde_json::from_value(upg_conflict.data.unwrap()).unwrap();
        assert!(!rep_c.fully_applied);
        assert!(
            rep_c
                .conflicted_files
                .iter()
                .any(|c| c.path == "deploy/Caddyfile")
        );

        let mut next_answers = BTreeMap::new();
        next_answers.insert("app_port".to_string(), "9191".to_string());
        let upg_accept = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&dest),
                CommandRequest::TemplateUpgrade {
                    template_path: pkg_v2.to_string_lossy().to_string(),
                    accept_conflicts: vec!["deploy/Caddyfile".into()],
                    accept_new_managed_paths: vec![],
                    wizard_answers: next_answers,
                },
            )
            .await;
        assert!(upg_accept.ok, "upgrade accept failed: {:?}", upg_accept.error);
        let rep_a: wpmmcc_protocol::TemplateUpgradeReport =
            serde_json::from_value(upg_accept.data.unwrap()).unwrap();
        assert!(rep_a.fully_applied);
        let caddy_v2 = fs::read_to_string(dest.join("deploy/Caddyfile")).unwrap();
        assert!(caddy_v2.contains(":9191") && caddy_v2.contains("v2 My New Site"));

        let _ = fs::remove_dir_all(home);
    }

    fn ensure_test_python_runner(bin_dir: &Path) -> Option<&'static str> {
        let mut found: Option<(&'static str, String)> = None;
        for bin in ["python3", "python"] {
            if let Ok(out) = std::process::Command::new(bin).arg("--version").output()
                && out.status.success()
            {
                let ver = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                found = Some((bin, ver));
                break;
            }
        }
        let (py_bin, ver_str) = found?;
        let has_uv_or_mise = ["uv", "mise"].iter().any(|tool| {
            std::process::Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        });
        if has_uv_or_mise || ver_str.contains("Python 3.12") {
            return Some(py_bin);
        }

        let _ = fs::create_dir_all(bin_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let uv_stub = bin_dir.join("uv");
            let script = format!(
                "#!/bin/sh\nif [ \"$1\" = \"run\" ]; then\n  shift\n  while [ \"$1\" = \"--python\" ] || [ \"$1\" = \"-p\" ]; do\n    shift 2\n  done\n  if [ \"$1\" = \"python\" ] || [ \"$1\" = \"python3\" ]; then\n    shift\n  fi\n  exec {py_bin} \"$@\"\nfi\nexec \"$@\"\n"
            );
            let _ = fs::write(&uv_stub, script);
            let _ = fs::set_permissions(&uv_stub, fs::Permissions::from_mode(0o755));
        }
        #[cfg(windows)]
        {
            let uv_stub = bin_dir.join("uv.cmd");
            let script = format!(
                "@echo off\r\nif \"%~1\"==\"run\" (\r\n  shift\r\n  if \"%~1\"==\"--python\" (\r\n    shift\r\n    shift\r\n  )\r\n  if \"%~1\"==\"python\" shift\r\n  if \"%~1\"==\"python3\" shift\r\n  {py_bin} %1 %2 %3 %4 %5 %6 %7 %8 %9\r\n  exit /b %ERRORLEVEL%\r\n)\r\n%*\r\n"
            );
            let _ = fs::write(&uv_stub, script);
        }
        Some(py_bin)
    }

    #[tokio::test]
    async fn m02_p2p_member_cache_rejects_future_updated_at_and_clock_rollback() {
        let now = Utc::now();
        assert!(is_p2p_member_cache_fresh(
            &now.to_rfc3339(),
            now,
            P2P_MEMBER_CACHE_TTL_SECS
        ));
        assert!(is_p2p_member_cache_fresh(
            &(now - chrono::Duration::seconds(P2P_MEMBER_CACHE_TTL_SECS)).to_rfc3339(),
            now,
            P2P_MEMBER_CACHE_TTL_SECS
        ));
        assert!(!is_p2p_member_cache_fresh(
            &(now - chrono::Duration::seconds(P2P_MEMBER_CACHE_TTL_SECS)
                - chrono::Duration::milliseconds(1))
            .to_rfc3339(),
            now,
            P2P_MEMBER_CACHE_TTL_SECS
        ));
        assert!(
            !is_p2p_member_cache_fresh(
                &(now + chrono::Duration::days(30)).to_rfc3339(),
                now,
                P2P_MEMBER_CACHE_TTL_SECS
            ),
            "M-02 breach: future updated_at (+30d) was treated as fresh"
        );
        assert!(
            !is_p2p_member_cache_fresh(
                &(now + chrono::Duration::seconds(1)).to_rfc3339(),
                now,
                P2P_MEMBER_CACHE_TTL_SECS
            ),
            "M-02 breach: future updated_at (+1s) was treated as fresh"
        );
        assert!(
            !is_p2p_member_cache_fresh(
                &(now + chrono::Duration::milliseconds(500)).to_rfc3339(),
                now,
                P2P_MEMBER_CACHE_TTL_SECS
            ),
            "M-02 breach: future updated_at (+500ms) was treated as fresh"
        );

        // End-to-end offline P2pNetPull with future updated_at MUST fail closed with EnvUnavailable.
        let home = temp_dir("m02-future-e2e");
        let bus_a = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("m02-a")));
        let bus_b = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("m02-b")));
        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        for (bus, dir, name) in [(&bus_a, &proj_a, "M02 A"), (&bus_b, &proj_b, "M02 B")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                        overwrite: false,
                    },
                )
                .await
                .ok
            );
        }
        seed_offline_cloud_session_for_test(&bus_b, "http://127.0.0.1:1", "m02b@wpmmcc.dev", "tok_m02");

        let cache_path = bus_b.p2p_member_cache_path("shr_m02_future");
        let future_cache = CachedP2pMembers {
            shared_project_id: "shr_m02_future".to_string(),
            public_keys_b64: vec![bus_a.identity.public_key_b64.clone()],
            node_pubkeys: BTreeMap::new(),
            updated_at: (Utc::now() + chrono::Duration::hours(2)).to_rfc3339(),
            key_epoch: 1,
        };
        sandbox::atomic_write_json(&cache_path, &future_cache).unwrap();

        let key = generate_project_e2ee_key().unwrap();
        let key_b64 = encode_e2ee_key_b64(&key);
        let bundle_path = home.join("m02.tar.zst");
        pack_incremental_sync_bundle(&proj_a, &bundle_path, None).unwrap();
        let plain = fs::read(&bundle_path).unwrap();

        let b_listener = bus_b.ensure_direct_sync_listener().await.unwrap();
        let b_dial = format!("127.0.0.1:{}", b_listener.port());
        let wire =
            seal_e2ee_bundle(&plain, &key, &bus_a.identity, "shr_m02_future", "xfer_m02_1")
                .unwrap();
        let hash = direct_push_bundle(&b_dial, "shr_m02_future", "xfer_m02_1", 1, &wire)
            .await
            .unwrap();

        let pull_future = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_m02_future".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_m02_1".into(),
                    total_chunks: 1,
                    expected_blake3: hash,
                    apply_now: false,
                    e2ee_key: Some(key_b64),
                    direct_addr: None,
                },
            )
            .await;
        assert!(!pull_future.ok);
        assert_eq!(
            pull_future.error.unwrap().code,
            ErrorCode::EnvUnavailable
        );

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn m04_corrupt_or_unreadable_tofu_pin_store_fails_closed_without_overwrite() {
        let home = temp_dir("m04-corrupt-tofu");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("m04")));
        fs::create_dir_all(&bus.profile.data_dir).unwrap();
        let trust_path = bus.trusted_template_registries_path();

        for (label, raw) in [
            ("corrupt_json", "{corrupt-json"),
            ("wrong_json_type_array", "[]"),
            ("wrong_json_type_null", "null"),
            ("wrong_value_type", "{\"https://api.example.test\": 123}"),
            ("empty_whitespace", "   \n"),
            ("blank_pubkey", "{\"https://api.example.test\": \"  \"}"),
            ("blank_key", "{\"\": \"PUBKEY_A\"}"),
        ] {
            fs::write(&trust_path, raw).unwrap();
            let err = bus
                .resolve_trusted_template_registry_pubkey_with_env(
                    "https://api.example.test",
                    "NEW_KEY_B64",
                    None,
                )
                .expect_err(&format!(
                    "M-04 breach: {label} trust store silently fell back to TOFU!"
                ));
            assert_eq!(err.code, ErrorCode::CorruptTrustStore);
            assert!(
                err.message.contains("trusted-template-registries.json"),
                "diagnostic should name file path: {}",
                err.message
            );
            assert!(
                err.hint.contains("WPMMCC_TEMPLATE_REGISTRY_PUBKEY"),
                "hint should provide explicit recovery options: {}",
                err.hint
            );

            // pin_template_registry_pubkey MUST also fail closed and NOT overwrite corrupt bytes.
            let pin_err = bus
                .pin_template_registry_pubkey("https://api.example.test", "NEW_KEY_B64")
                .expect_err("pin_template_registry_pubkey must fail closed on corrupt store");
            assert_eq!(pin_err.code, ErrorCode::CorruptTrustStore);
            assert_eq!(fs::read_to_string(&trust_path).unwrap(), raw);
        }

        // Explicit WPMMCC_TEMPLATE_REGISTRY_PUBKEY env override still pins & verifies independently.
        let env_res = bus
            .resolve_trusted_template_registry_pubkey_with_env(
                "https://api.example.test",
                "ENV_EXACT_KEY",
                Some("ENV_EXACT_KEY"),
            )
            .unwrap();
        assert_eq!(env_res, ("ENV_EXACT_KEY".to_string(), false));

        // Explicit backup-and-reset recovery preserves forensic backup and restores clean TOFU.
        fs::write(&trust_path, "{corrupt-forensic").unwrap();
        let backup_path = bus
            .reset_trusted_template_registry_pins_with_backup()
            .unwrap()
            .expect("backup path should be created");
        assert!(backup_path.is_file());
        assert_eq!(
            fs::read_to_string(&backup_path).unwrap(),
            "{corrupt-forensic"
        );
        assert!(!trust_path.exists());

        // A8 / K30: Non-official registry without explicit pin MUST fail closed (silent TOFU disabled),
        // and succeeds once explicitly pinned!
        let unpinned_err = bus
            .resolve_trusted_template_registry_pubkey_with_env(
                "https://api.example.test",
                "CLEAN_KEY_1",
                None,
            )
            .unwrap_err();
        assert_eq!(unpinned_err.code, ErrorCode::AuthScopeViolation);
        assert!(unpinned_err.message.contains("CLEAN_KEY_1"));
        bus.pin_template_registry_pubkey("https://api.example.test", "CLEAN_KEY_1")
            .unwrap();
        assert_eq!(
            bus.resolve_trusted_template_registry_pubkey_with_env(
                "https://api.example.test",
                "CLEAN_KEY_1",
                None,
            )
            .unwrap(),
            ("CLEAN_KEY_1".to_string(), false)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            // Symlink rejection
            let _ = fs::remove_file(&trust_path);
            let sym_target = home.join("outside-target.json");
            fs::write(&sym_target, "{}").unwrap();
            symlink(&sym_target, &trust_path).unwrap();
            let sym_err = bus
                .resolve_trusted_template_registry_pubkey_with_env(
                    "https://api.example.test",
                    "NEW_KEY_B64",
                    None,
                )
                .unwrap_err();
            assert_eq!(sym_err.code, ErrorCode::CorruptTrustStore);
            let _ = fs::remove_file(&trust_path);

            // Permission denied (0o000) rejection when not running as root
            fs::write(&trust_path, "{\"https://api.example.test\":\"OLD_KEY\"}").unwrap();
            fs::set_permissions(&trust_path, fs::Permissions::from_mode(0o000)).unwrap();
            let is_readable_anyway = fs::read_to_string(&trust_path).is_ok();
            if !is_readable_anyway {
                let perm_err = bus
                    .resolve_trusted_template_registry_pubkey_with_env(
                        "https://api.example.test",
                        "NEW_KEY_B64",
                        None,
                    )
                    .unwrap_err();
                assert_eq!(perm_err.code, ErrorCode::CorruptTrustStore);
            }
            let _ = fs::set_permissions(&trust_path, fs::Permissions::from_mode(0o600));
        }

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn m03_core_bus_direct_pull_v2_auth_e2e() {
        use axum::{Json, Router, http::HeaderMap, routing::get};
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use tokio::net::TcpListener;

        let home = temp_dir("m03-bus-e2e");
        let bus_a = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("m03-a")));
        let bus_b = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("m03-b")));
        let bus_outsider =
            CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("m03-outsider")));

        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        let proj_c = home.join("proj-c");
        for (bus, dir, name) in [
            (&bus_a, &proj_a, "M03 A"),
            (&bus_b, &proj_b, "M03 B"),
            (&bus_outsider, &proj_c, "M03 C"),
        ] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                        overwrite: false,
                    },
                )
                .await
                .ok
            );
        }
        fs::write(proj_a.join("hello.txt"), "secret-m03-content\n").unwrap();

        let b_revoked = Arc::new(AtomicBool::new(false));
        let epoch = Arc::new(AtomicU64::new(1));
        let rev_ref = b_revoked.clone();
        let ep_ref = epoch.clone();
        let a_pk = bus_a.identity.public_key_b64.clone();
        let a_nid = bus_a.identity.node_id.clone();
        let b_pk = bus_b.identity.public_key_b64.clone();
        let b_nid = bus_b.identity.node_id.clone();

        let app = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_m03",
                        "email": "u@wpmmcc.dev",
                        "is_paid_member": true
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/shr_m03_bus/members",
            get(move |headers: HeaderMap| {
                let rev = rev_ref.load(Ordering::SeqCst);
                let ep = ep_ref.load(Ordering::SeqCst);
                let a_pk = a_pk.clone();
                let a_nid = a_nid.clone();
                let b_pk = b_pk.clone();
                let b_nid = b_nid.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer tok_outsider" || (rev && auth == "Bearer tok_b") {
                        return (
                            axum::http::StatusCode::FORBIDDEN,
                            Json(serde_json::json!({ "ok": false })),
                        );
                    }
                    let mut members = vec![serde_json::json!({
                        "node_id": a_nid,
                        "public_key_b64": a_pk,
                        "status": "active"
                    })];
                    if !rev {
                        members.push(serde_json::json!({
                            "node_id": b_nid,
                            "public_key_b64": b_pk,
                            "status": "active"
                        }));
                    }
                    (
                        axum::http::StatusCode::OK,
                        Json(serde_json::json!({
                            "ok": true,
                            "key_epoch": ep,
                            "members": members
                        })),
                    )
                }
            }),
        );
        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(srv, app).await;
        });
        let api_base = format!("http://{srv_addr}");

        for (bus, tok) in [
            (&bus_a, "tok_a"),
            (&bus_b, "tok_b"),
            (&bus_outsider, "tok_outsider"),
        ] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::CloudLogin {
                        api_base_url: api_base.clone(),
                        email: "u@wpmmcc.dev".into(),
                        access_token: tok.into(),
                    },
                )
                .await
                .ok
            );
        }

        let key = generate_project_e2ee_key().unwrap();
        let key_b64 = encode_e2ee_key_b64(&key);
        let bundle_path = home.join("m03-bus.tar.zst");
        pack_incremental_sync_bundle(&proj_a, &bundle_path, None).unwrap();
        let plain = fs::read(&bundle_path).unwrap();
        let wire =
            seal_e2ee_bundle(&plain, &key, &bus_a.identity, "shr_m03_bus", "xfer_m03_bus")
                .unwrap();
        let wire_hash = blake3::hash(&wire).to_hex().to_string();

        let a_listener = bus_a.ensure_direct_sync_listener().await.unwrap();
        a_listener
            .stage_outgoing("shr_m03_bus", "xfer_m03_bus", wire, 1, None)
            .await;
        let a_dial = format!("127.0.0.1:{}", a_listener.port());

        // 1) Legacy unauthenticated direct_pull_bundle MUST fail with AUTH_REQUIRED.
        let legacy_err =
            wpmmcc_p2p_sync::transport::direct_pull_bundle(&a_dial, "shr_m03_bus", "xfer_m03_bus")
                .await
                .unwrap_err()
                .to_string();
        assert!(legacy_err.contains("AUTH_REQUIRED"), "got: {legacy_err}");

        // 2) Outsider (403 from cloud) fails closed before/without pulling bundle.
        let outsider_res = bus_outsider
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_c),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_m03_bus".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_m03_bus".into(),
                    total_chunks: 1,
                    expected_blake3: wire_hash.clone(),
                    apply_now: false,
                    e2ee_key: Some(key_b64.clone()),
                    direct_addr: Some(a_dial.clone()),
                },
            )
            .await;
        assert!(!outsider_res.ok);

        // 3) Valid member bus_b pulls via PULL_V2 and verifies diff!
        let ok_res = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_m03_bus".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_m03_bus".into(),
                    total_chunks: 1,
                    expected_blake3: wire_hash.clone(),
                    apply_now: false,
                    e2ee_key: Some(key_b64.clone()),
                    direct_addr: Some(a_dial.clone()),
                },
            )
            .await;
        assert!(ok_res.ok, "valid member PULL_V2 failed: {:?}", ok_res.error);

        // 4) Revoke bus_b on cloud & bump key_epoch -> both direct_pull_bundle_v2 and bus_b pull MUST fail!
        b_revoked.store(true, Ordering::SeqCst);
        epoch.store(2, Ordering::SeqCst);
        let revoked_direct = direct_pull_bundle_v2(
            &a_dial,
            "shr_m03_bus",
            "xfer_m03_bus",
            &bus_b.identity,
            1,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            revoked_direct.contains("NOT_MEMBER"),
            "revoked member must be rejected with NOT_MEMBER, got: {revoked_direct}"
        );

        let revoked_bus = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_m03_bus".into(),
                    relay_url: "direct".into(),
                    transfer_id: "xfer_m03_bus".into(),
                    total_chunks: 1,
                    expected_blake3: wire_hash,
                    apply_now: false,
                    e2ee_key: Some(key_b64),
                    direct_addr: Some(a_dial),
                },
            )
            .await;
        assert!(!revoked_bus.ok);

        srv_handle.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn m06_bus_test_run_and_prepare_all_isolate_second_service_regardless_of_order() {
        let home = temp_dir("m06-bus");
        let profile = ProfileConfig::resolve_with_home(&home, Some("m06bus"));
        let bus = CommandBus::new(profile);
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "M06 Bus".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        fs::write(
            proj.join("workspace.toml"),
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

        fs::write(
            proj.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [
                    {
                        "id": "api_probe",
                        "label": "API Probe",
                        "service_id": "api",
                        "command": "echo \"PORT=$PORT WPMMCC_PORT=$WPMMCC_PORT WPMMCC_PORT_API=$WPMMCC_PORT_API WPMMCC_SERVICE_ID=$WPMMCC_SERVICE_ID\"",
                        "inputs": []
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let status = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Status,
                    command: None,
                },
            )
            .await;
        assert!(status.ok, "status failed: {:?}", status.error);
        let alloc = status.data.unwrap()["allocated_ports"].clone();
        let web_port = alloc["web"].as_u64().unwrap();
        let api_port = alloc["api"].as_u64().unwrap();
        assert_ne!(web_port, api_port);

        let run_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::TestRun {
                    target_id: "api_probe".into(),
                    inputs: BTreeMap::new(),
                },
            )
            .await;
        assert!(run_res.ok, "test.run failed: {:?}", run_res.error);
        let out = run_res.data.unwrap()["stdout_excerpt"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(
            out.contains(&format!("PORT={api_port}"))
                && out.contains(&format!("WPMMCC_PORT={api_port}"))
                && out.contains("WPMMCC_SERVICE_ID=api"),
            "expected api_probe to receive api_port={api_port} and WPMMCC_SERVICE_ID=api, got: {out}"
        );

        let prep = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: Some("all".into()),
                    action: EnvAction::Prepare,
                    command: None,
                },
            )
            .await;
        assert!(prep.ok, "prepare all failed: {:?}", prep.error);
        let prep_results = prep.data.unwrap()["results"].as_array().unwrap().clone();
        let web_prep = prep_results[0]["stdout"]["excerpt"].as_str().unwrap_or("");
        let api_prep = prep_results[1]["stdout"]["excerpt"].as_str().unwrap_or("");
        assert!(
            web_prep.contains(&format!("web:{web_port}:{web_port}:web")),
            "web_prep={web_prep}"
        );
        assert!(
            api_prep.contains(&format!("api:{api_port}:{api_port}:api")),
            "api_prep={api_prep}"
        );

        // Swap service order (api first, web second) and add unknown-service target
        fs::write(
            proj.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "api"
label = "API"
provider = "mise"
workdir = "."
port = 41002
prepare_cmd = "echo \"api:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""

[[services]]
id = "web"
label = "Web"
provider = "mise"
workdir = "."
port = 41001
prepare_cmd = "echo \"web:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""
"#,
        )
        .unwrap();
        fs::write(
            proj.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [
                    {
                        "id": "api_probe",
                        "label": "API Probe",
                        "service_id": "api",
                        "command": "echo \"PORT=$PORT WPMMCC_PORT=$WPMMCC_PORT WPMMCC_SERVICE_ID=$WPMMCC_SERVICE_ID\"",
                        "inputs": []
                    },
                    {
                        "id": "bad_svc_probe",
                        "label": "Bad Svc",
                        "service_id": "missing_svc",
                        "command": "echo hi",
                        "inputs": []
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let swapped_run = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::TestRun {
                    target_id: "api_probe".into(),
                    inputs: BTreeMap::new(),
                },
            )
            .await;
        assert!(swapped_run.ok);
        let swapped_out = swapped_run.data.unwrap()["stdout_excerpt"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(
            swapped_out.contains(&format!("PORT={api_port}"))
                && swapped_out.contains("WPMMCC_SERVICE_ID=api"),
            "swapped_out={swapped_out}"
        );

        let bad_run = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::TestRun {
                    target_id: "bad_svc_probe".into(),
                    inputs: BTreeMap::new(),
                },
            )
            .await;
        assert!(!bad_run.ok);
        assert_eq!(bad_run.error.unwrap().code, ErrorCode::InvalidParams);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn m14_test_submit_enforces_expected_revision_for_agent_mcp_preserving_human_and_lease_boundaries()
    {
        let home = temp_dir("m14-submit-rev");
        let profile = ProfileConfig::resolve_with_home(&home, Some("m14"));
        let bus = CommandBus::new(profile);
        let proj = home.join("proj");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "M14 Rev".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );
        let meta = load_project(&proj).unwrap();
        let mcp_a = CallerContext::AgentMcp {
            session_project_id: Some(meta.project_id.clone()),
            session_id: "sess-a".into(),
        };
        let mcp_b = CallerContext::AgentMcp {
            session_project_id: Some(meta.project_id.clone()),
            session_id: "sess-b".into(),
        };

        // 1. AgentMcp creates TASK-M14 (rev=1)
        let c1 = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-M14".into()),
                    title: "Initial".into(),
                    column: BoardColumn::Todo,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(c1.ok);
        assert_eq!(c1.data.unwrap()["revision"], 1);

        // 2. HumanUi edits TASK-M14 (rev=2)
        let c2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-M14".into()),
                    title: "Human Edit".into(),
                    column: BoardColumn::Doing,
                    note: Some("Human note".into()),
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(c2.ok);
        assert_eq!(c2.data.unwrap()["revision"], 2);

        // 3. Same-session AgentMcp calling TestSubmit with expected_revision: None MUST be rejected!
        let missing_rev = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-M14".into(),
                    summary_plain: "Silent overwrite".into(),
                    checklist: vec![],
                    expected_revision: None,
                },
            )
            .await;
        assert!(
            !missing_rev.ok,
            "AgentMcp TestSubmit with expected_revision: None on existing card must fail!"
        );
        let err = missing_rev.error.unwrap();
        assert_eq!(err.code, ErrorCode::VersionConflict);
        assert!(err.message.contains("expected_revision=2"), "msg={}", err.message);

        // Disk remains at rev=2
        let on_disk: BoardCard = read_json_optional(&proj.join("board/TASK-M14.json")).unwrap();
        assert_eq!(on_disk.revision, 2);
        assert_eq!(on_disk.note.as_deref(), Some("Human note"));

        // 4. Stale expected_revision: Some(1) rejected
        let stale = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-M14".into(),
                    summary_plain: "Stale".into(),
                    checklist: vec![],
                    expected_revision: Some(1),
                },
            )
            .await;
        assert!(!stale.ok);
        assert_eq!(stale.error.unwrap().code, ErrorCode::VersionConflict);

        // 5. Cross-session mcp_b rejected with LeaseConflict even with expected_revision: Some(2)
        let cross = bus
            .dispatch(
                &mcp_b,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-M14".into(),
                    summary_plain: "Cross session".into(),
                    checklist: vec![],
                    expected_revision: Some(2),
                },
            )
            .await;
        assert!(!cross.ok);
        assert_eq!(cross.error.unwrap().code, ErrorCode::LeaseConflict);

        // 6. Correct expected_revision: Some(2) by mcp_a succeeds (rev=3)
        let ok_sub = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-M14".into(),
                    summary_plain: "Valid submit".into(),
                    checklist: vec![],
                    expected_revision: Some(2),
                },
            )
            .await;
        assert!(ok_sub.ok, "valid TestSubmit failed: {:?}", ok_sub.error);
        assert_eq!(ok_sub.data.unwrap()["revision"], 3);

        // 7. Brand-new card with AgentMcp expected_revision: None succeeds (rev=1); Some(5) fails
        let bad_new = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-M14-BAD".into(),
                    summary_plain: "Bad rev on new".into(),
                    checklist: vec![],
                    expected_revision: Some(5),
                },
            )
            .await;
        assert!(!bad_new.ok);
        assert_eq!(bad_new.error.unwrap().code, ErrorCode::VersionConflict);

        let ok_new = bus
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-M14-NEW".into(),
                    summary_plain: "New card".into(),
                    checklist: vec![],
                    expected_revision: None,
                },
            )
            .await;
        assert!(ok_new.ok);
        assert_eq!(ok_new.data.unwrap()["revision"], 1);

        // 8. HumanUi with expected_revision: None on existing card succeeds (rev=4)
        let human_sub = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-M14".into(),
                    summary_plain: "Human submit".into(),
                    checklist: vec![],
                    expected_revision: None,
                },
            )
            .await;
        assert!(human_sub.ok);
        assert_eq!(human_sub.data.unwrap()["revision"], 4);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn a01_a02_a03_scope_jail_run_manifest_validation_env_instances_preview_and_delete_leases()
    {
        let home = temp_dir("a01-a02-a03-bus");
        let profile = ProfileConfig::resolve_with_home(&home, Some("buscov"));
        let bus = CommandBus::new(profile.clone());
        let proj = home.join("proj");

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Bus Coverage".into(),
                    profile: ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();
        assert!(!bus.index().list_port_leases(&pid).unwrap().is_empty());
        assert!(profile.index_db_file.is_file());
        assert!(profile.control_db_file.is_file());

        // 1. AgentMcp { session_project_id: None } MUST reject project-scoped read & mutating commands.
        let unbound = CallerContext::AgentMcp {
            session_project_id: None,
            session_id: "sess-unbound".into(),
        };
        for req in [
            CommandRequest::BoardList,
            CommandRequest::BoardUpsert {
                card_id: Some("TASK-UNBOUND".into()),
                title: "Blocked".into(),
                column: BoardColumn::Doing,
                note: None,
                expected_revision: None,
                claimed_by: None,
            },
        ] {
            let res = bus.dispatch(&unbound, Some(&proj), req).await;
            assert!(!res.ok);
            assert_eq!(res.error.unwrap().code, ErrorCode::AuthScopeViolation);
        }

        // 2. asset.upsert(RunManifest) rejects invalid run.json with ValidationFailed before writing disk.
        let orig_run = fs::read_to_string(proj.join("run.json")).unwrap();
        let bad_run = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AssetUpsert {
                    asset_type: AssetType::RunManifest,
                    id: "run.json".into(),
                    title: "Invalid Run".into(),
                    content: r#"{"schema_version":"1.0","targets":[{"id":"x","label":"X","command":"echo 1","service_idd":"web"}]}"#.into(),
                },
            )
            .await;
        assert!(!bad_run.ok);
        assert_eq!(bad_run.error.unwrap().code, ErrorCode::ValidationFailed);
        assert_eq!(fs::read_to_string(proj.join("run.json")).unwrap(), orig_run);

        // 3. EnvControl(Status) persists environment_instances in control.sqlite.
        let status = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Status,
                    command: None,
                },
            )
            .await;
        assert!(status.ok);
        let env_inst = bus.index().get_environment_instance(&pid).unwrap().unwrap();
        assert_eq!(env_inst.project_id, pid);
        assert_eq!(env_inst.compose_project_name, format!("wpmmcc-{pid}"));

        // 4. PreviewProxyServer lifecycle + env down tears down project proxies.
        let upstream = axum::Router::new().route(
            "/",
            axum::routing::get(|| async { "<html><body>ok</body></html>" }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });
        let pinfo = bus
            .start_service_preview_proxy(
                "web",
                format!("http://{addr}"),
                Some(&proj.to_string_lossy()),
            )
            .await;
        assert!(pinfo.running);
        let proxy_url = pinfo.proxy_url.unwrap();

        let down = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: Some("all".into()),
                    action: EnvAction::Down,
                    command: None,
                },
            )
            .await;
        assert!(down.ok, "env down failed: {:?}", down.error);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            client.get(&proxy_url).send().await.is_err(),
            "env down must tear down project preview proxies"
        );
        srv_task.abort();

        // 5. project.delete explicitly releases port_leases and environment_instances in control.sqlite.
        let del = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ProjectDelete {
                    project_id: pid.clone(),
                    purge_files: false,
                    delete_volumes: false,
                },
            )
            .await;
        assert!(del.ok);
        assert!(bus.index().list_port_leases(&pid).unwrap().is_empty());
        assert!(bus.index().get_environment_instance(&pid).unwrap().is_none());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn m3b_attribution_separates_worktree_from_mtime_heuristic_and_preexisting_dirty() {
        let home = temp_dir("m3b-attr-wt");
        let bus = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("m3battr")));
        let proj = home.join("proj");

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "M3B Attr".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let project: WpmmccProject =
            serde_json::from_value(init.data.unwrap()["project"].clone()).unwrap();

        // Seed a git repo with an old pre-existing dirty file in main repo
        let git_ok = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&proj)
            .status()
            .is_ok_and(|s| s.success());
        if !git_ok {
            let _ = fs::remove_dir_all(home);
            return;
        }
        let _ = std::process::Command::new("git")
            .args(["config", "user.email", "test@wpmmcc.dev"])
            .current_dir(&proj)
            .status();
        let _ = std::process::Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(&proj)
            .status();
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(proj.join("src/main.py"), "print('init')\n").unwrap();
        let _ = std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&proj)
            .status();
        let _ = std::process::Command::new("git")
            .args(["commit", "-m", "init", "-q"])
            .current_dir(&proj)
            .status();
        fs::write(proj.join("old_dirty.txt"), "preexisting\n").unwrap();
        {
            let f = fs::File::options()
                .write(true)
                .open(proj.join("old_dirty.txt"))
                .unwrap();
            f.set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
                .unwrap();
        }

        // 1. Create a card and its isolated git worktree
        let up1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-WT1".into()),
                    title: "Worktree feature".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(up1.ok, "up1={:?}", up1.error);

        let wt_res = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::WorktreeCreate {
                    card_id: "TASK-WT1".into(),
                    branch_name: None,
                },
            )
            .await;
        assert!(wt_res.ok, "wt_res={:?}", wt_res.error);
        let wt_path = proj.join(".wpmmcc-dev/worktrees/TASK-WT1");
        fs::write(wt_path.join("src/wt_feature.py"), "print('wt')\n").unwrap();
        fs::write(proj.join("src/main_heuristic.py"), "print('main')\n").unwrap();

        // 2. Agent submits from MCP with session -> records AgentRun + separates worktree vs mtime vs dirty
        let caller_mcp = CallerContext::AgentMcp {
            session_project_id: Some(project.project_id.clone()),
            session_id: "claude-99-aabbccdd".into(),
        };
        let sub = bus
            .dispatch(
                &caller_mcp,
                Some(&proj),
                CommandRequest::TestSubmit {
                    card_id: "TASK-WT1".into(),
                    summary_plain: "Done in worktree".into(),
                    checklist: vec![ChecklistItem {
                        step: 1,
                        action: "Run".into(),
                        expected: "OK".into(),
                        passed: false,
                    }],
                    expected_revision: Some(1),
                },
            )
            .await;
        assert!(sub.ok, "sub={:?}", sub.error);
        let card: BoardCard = serde_json::from_value(sub.data.unwrap()).unwrap();
        assert!(
            card.attributed_files.iter().any(|f| f == "src/wt_feature.py"),
            "worktree change must be in attributed_files: {:?}",
            card.attributed_files
        );
        assert!(
            !card.attributed_files.iter().any(|f| f == "src/main_heuristic.py"),
            "main-repo mtime match must NEVER be in attributed_files: {:?}",
            card.attributed_files
        );
        assert!(
            card.heuristic_mtime_files
                .iter()
                .any(|f| f == "src/main_heuristic.py"),
            "main-repo mtime match must be in heuristic_mtime_files: {:?}",
            card.heuristic_mtime_files
        );
        assert_eq!(card.unattributed_dirty_count, 1);
        assert_eq!(card.unattributed_dirty_files, vec!["old_dirty.txt".to_string()]);

        // 3. AgentRunList returns completed AgentRun with strictly L0 non-MCP access
        let runs_env = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AgentRunList {
                    limit: Some(10),
                    status: Some(AgentRunStatus::Completed),
                },
            )
            .await;
        assert!(runs_env.ok, "runs_env={:?}", runs_env.error);
        let runs: Vec<wpmmcc_protocol::AgentRunRecord> =
            serde_json::from_value(runs_env.data.unwrap()["runs"].clone()).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].agent_id, "claude");
        assert_eq!(runs[0].card_id.as_deref(), Some("TASK-WT1"));
        assert_eq!(runs[0].status, AgentRunStatus::Completed);

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn m3b_diagnostics_export_prioritizes_and_redacts_desktop_shell_log() {
        let home = temp_dir("m3b-diag-shell-log");
        let profile = ProfileConfig::resolve_with_home(&home, Some("diaglog"));
        profile.ensure_dirs().unwrap();
        fs::write(
            profile.logs_dir.join("desktop-shell.log"),
            "[2026-12-01T00:00:00Z] [ERROR] [updater] failed with Bearer super_secret_token_999\n",
        )
        .unwrap();

        let bus = CommandBus::new(profile);
        let out_tar = home.join("diag.tar.gz");
        let env = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::DiagnosticsExport {
                    output_path: out_tar.to_string_lossy().to_string(),
                },
            )
            .await;
        assert!(env.ok, "diag failed: {:?}", env.error);
        let rep: wpmmcc_protocol::DiagnosticBundleReport =
            serde_json::from_value(env.data.unwrap()).unwrap();
        assert!(rep.files_included.iter().any(|f| f == "profile-logs.txt"));

        let unpack_dir = home.join("unpack");
        let _ = wpmmcc_runtime_mgr::import_offline_tar_gz(&out_tar, &unpack_dir, None).unwrap();
        let profile_logs = fs::read_to_string(unpack_dir.join("profile-logs.txt")).unwrap();
        assert!(profile_logs.contains("desktop-shell.log"));
        assert!(!profile_logs.contains("super_secret_token_999"));
        let manifest_raw = fs::read_to_string(unpack_dir.join("logs-manifest.json")).unwrap();
        let manifest: DiagnosticsLogsManifest = serde_json::from_str(&manifest_raw).unwrap();
        assert!(
            manifest
                .included
                .iter()
                .any(|e| e.file == "desktop-shell.log" && e.priority)
        );

        let _ = fs::remove_dir_all(home);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn r05_bus_explicit_port_secret_preserved_across_all_and_targeted_env_ops() {
        let home = temp_dir("r05-bus-port");
        let proj = home.join("proj");
        let profile = ProfileConfig::resolve_with_home(&home, Some("r05bus"));
        let bus = CommandBus::new(profile);

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "R05 Demo".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok, "init failed: {:?}", init.error);

        let up_log = proj.join("up-capture.log");
        fs::write(
            proj.join("workspace.toml"),
            format!(
                r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "web"
label = "Web"
provider = "mise"
workdir = "."
port = 43101
prepare_cmd = "echo \"web:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""
start_cmd = "echo \"up-web:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\" >> \"{}\""

[[services]]
id = "api"
label = "API"
provider = "mise"
workdir = "."
port = 43102
prepare_cmd = "echo \"api:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""
"#,
                up_log.display()
            ),
        )
        .unwrap();

        // 1. Without explicit PORT secret, prepare all MUST isolate web vs api ports.
        let prep_def = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    action: EnvAction::Prepare,
                    target_service: Some("all".into()),
                    command: None,
                },
            )
            .await;
        assert!(prep_def.ok, "prep_def failed: {:?}", prep_def.error);
        let def_results = prep_def.data.unwrap();
        let def_web = def_results["results"][0]["stdout"]["excerpt"].as_str().unwrap_or("");
        let def_api = def_results["results"][1]["stdout"]["excerpt"].as_str().unwrap_or("");
        assert_ne!(
            def_web.split(':').nth(1),
            def_api.split(':').nth(1),
            "default allocated ports must stay isolated per service: web={def_web}, api={def_api}"
        );

        // 2. User sets explicit PORT=9099 and WPMMCC_PORT=9199 -> MUST be preserved identically across ALL & targeted prepare/exec/up!
        for (k, v) in [("PORT", "9099"), ("WPMMCC_PORT", "9199")] {
            let s = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::SecretSet {
                        key: k.into(),
                        value: v.into(),
                        env_profile: "dev".into(),
                    },
                )
                .await;
            assert!(s.ok, "secret_set {k} failed: {:?}", s.error);
        }

        let prep_all = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    action: EnvAction::Prepare,
                    target_service: Some("all".into()),
                    command: None,
                },
            )
            .await;
        assert!(prep_all.ok, "prep_all failed: {:?}", prep_all.error);
        let all_data = prep_all.data.unwrap();
        assert!(
            all_data["results"][0]["stdout"]["excerpt"]
                .as_str()
                .unwrap_or("")
                .contains("web:9099:9199:web"),
            "all web: {all_data}"
        );
        assert!(
            all_data["results"][1]["stdout"]["excerpt"]
                .as_str()
                .unwrap_or("")
                .contains("api:9099:9199:api"),
            "all api: {all_data}"
        );

        let prep_targeted = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    action: EnvAction::Prepare,
                    target_service: Some("api".into()),
                    command: None,
                },
            )
            .await;
        assert!(prep_targeted.ok, "prep_targeted failed: {:?}", prep_targeted.error);
        assert!(
            prep_targeted.data.unwrap()["results"][0]["stdout"]["excerpt"]
                .as_str()
                .unwrap_or("")
                .contains("api:9099:9199:api")
        );

        let exec_none = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    action: EnvAction::Exec,
                    target_service: None,
                    command: Some("echo \"$PORT:$WPMMCC_PORT\"".into()),
                },
            )
            .await;
        let exec_api = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    action: EnvAction::Exec,
                    target_service: Some("api".into()),
                    command: Some("echo \"$PORT:$WPMMCC_PORT\"".into()),
                },
            )
            .await;
        assert!(exec_none.ok && exec_api.ok);
        assert!(
            exec_none.data.unwrap()["stdout"]["excerpt"]
                .as_str()
                .unwrap_or("")
                .contains("9099:9199")
        );
        assert!(
            exec_api.data.unwrap()["stdout"]["excerpt"]
                .as_str()
                .unwrap_or("")
                .contains("9099:9199")
        );

        let up_all = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    action: EnvAction::Up,
                    target_service: Some("all".into()),
                    command: None,
                },
            )
            .await;
        assert!(up_all.ok, "up_all failed: {:?}", up_all.error);
        for _ in 0..40 {
            if up_log.is_file() && fs::read_to_string(&up_log).unwrap_or_default().contains("up-web:") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            fs::read_to_string(&up_log)
                .unwrap_or_default()
                .contains("up-web:9099:9199:web")
        );
        let _ = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    action: EnvAction::Down,
                    target_service: Some("all".into()),
                    command: None,
                },
            )
            .await;

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r10_bus_template_pack_validates_and_carries_migrations_into_upgrade() {
        let home = temp_dir("r10-bus-mig");
        let src = home.join("src");
        let consumer = home.join("consumer");
        let pkg_v1 = home.join("v1.tplpkg");
        let pkg_v2 = home.join("v2.tplpkg");
        let profile = ProfileConfig::resolve_with_home(&home, Some("r10bus"));
        let bus = CommandBus::new(profile);

        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: src.to_string_lossy().to_string(),
                    name: "MigSrc".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );
        fs::create_dir_all(src.join("deploy")).unwrap();
        fs::write(src.join("deploy/old.yml"), "k: 1\n").unwrap();

        // Invalid migrations (from == to, traversal, duplicate from) MUST fail closed
        let bad_same = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&src),
                CommandRequest::TemplatePack {
                    output_path: pkg_v1.to_string_lossy().to_string(),
                    template_id: "mig-bus".into(),
                    name: "Mig Bus".into(),
                    version: "1.0.0".into(),
                    description: "v1".into(),
                    clean_skeleton: true,
                    extra_managed_paths: vec!["deploy/old.yml".into()],
                    migrations: Some(TemplateMigrationManifest {
                        renames: vec![wpmmcc_protocol::TemplateRenameRule {
                            from: "deploy/old.yml".into(),
                            to: "deploy/old.yml".into(),
                        }],
                    }),
                },
            )
            .await;
        assert!(!bad_same.ok);
        assert_eq!(bad_same.error.unwrap().code, ErrorCode::InvalidParams);

        let bad_trav = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&src),
                CommandRequest::TemplatePack {
                    output_path: pkg_v1.to_string_lossy().to_string(),
                    template_id: "mig-bus".into(),
                    name: "Mig Bus".into(),
                    version: "1.0.0".into(),
                    description: "v1".into(),
                    clean_skeleton: true,
                    extra_managed_paths: vec!["deploy/old.yml".into()],
                    migrations: Some(TemplateMigrationManifest {
                        renames: vec![wpmmcc_protocol::TemplateRenameRule {
                            from: "../escape.yml".into(),
                            to: "deploy/new.yml".into(),
                        }],
                    }),
                },
            )
            .await;
        assert!(!bad_trav.ok);

        // Pack v1 -> Import -> Pack v2 with valid rename migration -> UpgradeWithMigrations
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                Some(&src),
                CommandRequest::TemplatePack {
                    output_path: pkg_v1.to_string_lossy().to_string(),
                    template_id: "mig-bus".into(),
                    name: "Mig Bus".into(),
                    version: "1.0.0".into(),
                    description: "v1".into(),
                    clean_skeleton: true,
                    extra_managed_paths: vec!["deploy/old.yml".into()],
                    migrations: None,
                },
            )
            .await
            .ok
        );
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateImport {
                    template_path: pkg_v1.to_string_lossy().to_string(),
                    dest_dir: consumer.to_string_lossy().to_string(),
                    project_name: "Consumer".into(),
                    overwrite: false,
                    allow_unsigned: false,
                    wizard_answers: BTreeMap::new(),
                },
            )
            .await
            .ok
        );
        fs::remove_file(src.join("deploy/old.yml")).unwrap();
        fs::write(src.join("deploy/new.yml"), "k: 2\n").unwrap();
        let pack2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&src),
                CommandRequest::TemplatePack {
                    output_path: pkg_v2.to_string_lossy().to_string(),
                    template_id: "mig-bus".into(),
                    name: "Mig Bus".into(),
                    version: "2.0.0".into(),
                    description: "v2".into(),
                    clean_skeleton: true,
                    extra_managed_paths: vec!["deploy/new.yml".into()],
                    migrations: Some(TemplateMigrationManifest {
                        renames: vec![wpmmcc_protocol::TemplateRenameRule {
                            from: "deploy/old.yml".into(),
                            to: "deploy/new.yml".into(),
                        }],
                    }),
                },
            )
            .await;
        assert!(pack2.ok, "pack2 failed: {:?}", pack2.error);
        let manifest2: wpmmcc_protocol::TemplateManifest =
            serde_json::from_value(pack2.data.unwrap()).unwrap();
        assert_eq!(manifest2.migrations.as_ref().unwrap().renames.len(), 1);

        let upg = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&consumer),
                CommandRequest::TemplateUpgradeWithMigrations {
                    template_path: pkg_v2.to_string_lossy().to_string(),
                    accept_conflicts: vec![],
                    accept_new_managed_paths: vec![],
                    accept_delete_paths: vec![],
                    accept_renames: vec!["deploy/old.yml->deploy/new.yml".into()],
                    wizard_answers: BTreeMap::new(),
                },
            )
            .await;
        assert!(upg.ok, "upg failed: {:?}", upg.error);
        let upg_rep: wpmmcc_protocol::TemplateUpgradeReport =
            serde_json::from_value(upg.data.unwrap()).unwrap();
        assert!(upg_rep.fully_applied);
        assert!(!consumer.join("deploy/old.yml").exists());
        assert_eq!(fs::read_to_string(consumer.join("deploy/new.yml")).unwrap(), "k: 2\n");

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r14_bus_p2p_sync_apply_preserves_unbased_conflicts_across_two_rounds() {
        let home = temp_dir("r14-bus-sync");
        let peer_a = home.join("peer-a");
        let peer_b = home.join("peer-b");
        let profile = ProfileConfig::resolve_with_home(&home, Some("r14bus"));
        let bus = CommandBus::new(profile);

        for (dir, name) in [(&peer_a, "PeerA"), (&peer_b, "PeerB")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                        overwrite: false,
                    },
                )
                .await
                .ok
            );
        }

        // Divergent local file on peer_b with NO `.wpmmcc-dev/sync-baseline.json` yet
        fs::create_dir_all(peer_a.join("src")).unwrap();
        fs::create_dir_all(peer_b.join("src")).unwrap();
        fs::write(peer_b.join("src/notes.txt"), "local-b-must-survive\n").unwrap();
        fs::write(peer_a.join("src/notes.txt"), "remote-a-round1\n").unwrap();
        fs::write(peer_a.join("src/clean.txt"), "clean-round1\n").unwrap();

        let b1 = home.join("bundle-r1.tar.zst");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                Some(&peer_a),
                CommandRequest::P2pSyncPack {
                    output_path: b1.to_string_lossy().to_string(),
                    base_manifest_path: None,
                    use_baseline: Some(true),
                },
            )
            .await
            .ok
        );

        // Round 1 apply on peer_b MUST NOT overwrite `src/notes.txt`, MUST write `.sync-conflict-peer`,
        // MUST apply `src/clean.txt`, and MUST record ONLY `src/clean.txt` (not conflicted `src/notes.txt`) in `.wpmmcc-dev/sync-baseline.json`!
        let app1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&peer_b),
                CommandRequest::P2pSyncApply {
                    bundle_path: b1.to_string_lossy().to_string(),
                },
            )
            .await;
        assert!(app1.ok, "app1 failed: {:?}", app1.error);
        assert!(
            app1.advisory_warnings
                .iter()
                .any(|w| w.code == "P2P_SYNC_CONFLICTS_PRESERVED")
        );
        let rep1: wpmmcc_protocol::SyncApplyReport =
            serde_json::from_value(app1.data.unwrap()).unwrap();
        assert!(rep1.conflict_files.contains(&"src/notes.txt".to_string()));
        assert!(rep1.applied_files.contains(&"src/clean.txt".to_string()));
        assert_eq!(
            fs::read_to_string(peer_b.join("src/notes.txt")).unwrap(),
            "local-b-must-survive\n"
        );
        assert_eq!(
            fs::read_to_string(peer_b.join("src/notes.txt.sync-conflict-peer")).unwrap(),
            "remote-a-round1\n"
        );
        assert_eq!(
            fs::read_to_string(peer_b.join("src/clean.txt")).unwrap(),
            "clean-round1\n"
        );
        let base1: SyncManifest =
            read_json_optional(&local_sync_baseline_path(&peer_b)).expect("baseline must be written");
        assert!(base1.files.contains_key("src/clean.txt"));
        assert!(!base1.files.contains_key("src/notes.txt"));

        // Round 2: peer_a updates BOTH files and packs against peer_b's selective Round 1 baseline
        // so I01 causal lineage matches `base1` (`src/clean.txt` fast-forwards while unresolved `src/notes.txt`
        // — absent from `base1` — STILL conflicts and writes `.sync-conflict-peer-2`)!
        fs::write(peer_a.join("src/notes.txt"), "remote-a-round2\n").unwrap();
        fs::write(peer_a.join("src/clean.txt"), "clean-round2\n").unwrap();
        let b2 = home.join("bundle-r2.tar.zst");
        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                Some(&peer_a),
                CommandRequest::P2pSyncPack {
                    output_path: b2.to_string_lossy().to_string(),
                    base_manifest_path: Some(
                        local_sync_baseline_path(&peer_b)
                            .to_string_lossy()
                            .to_string(),
                    ),
                    use_baseline: None,
                },
            )
            .await
            .ok
        );

        let app2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&peer_b),
                CommandRequest::P2pSyncApply {
                    bundle_path: b2.to_string_lossy().to_string(),
                },
            )
            .await;
        assert!(app2.ok, "app2 failed: {:?}", app2.error);
        let rep2: wpmmcc_protocol::SyncApplyReport =
            serde_json::from_value(app2.data.unwrap()).unwrap();
        assert!(rep2.conflict_files.contains(&"src/notes.txt".to_string()));
        assert!(rep2.applied_files.contains(&"src/clean.txt".to_string()));
        assert_eq!(
            fs::read_to_string(peer_b.join("src/notes.txt")).unwrap(),
            "local-b-must-survive\n"
        );
        assert_eq!(
            fs::read_to_string(peer_b.join("src/notes.txt.sync-conflict-peer-2")).unwrap(),
            "remote-a-round2\n"
        );
        assert_eq!(
            fs::read_to_string(peer_b.join("src/clean.txt")).unwrap(),
            "clean-round2\n"
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn r17_bus_git_nul_parsing_chinese_filenames_git_mv_and_truncation_warning() {
        // 1. Unit check NUL parser with R/C dual paths + >5000 truncation flag
        let mut synthetic_status = Vec::new();
        synthetic_status.extend_from_slice("R  src/新中文.txt\0src/旧中文.txt\0".as_bytes());
        synthetic_status.extend_from_slice("?? 中文.txt\0".as_bytes());
        let (parsed, trunc_small) = parse_git_status_porcelain_v1_z(&synthetic_status, 5000);
        assert!(!trunc_small);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].1, "src/新中文.txt");
        assert_eq!(parsed[0].2.as_deref(), Some("src/旧中文.txt"));
        assert_eq!(parsed[1].1, "中文.txt");

        let mut big_status = Vec::new();
        for i in 0..5005 {
            big_status.extend_from_slice(format!("?? f{i}.txt\0").as_bytes());
        }
        let (parsed_big, trunc_big) = parse_git_status_porcelain_v1_z(&big_status, 5000);
        assert!(trunc_big, "expected truncation flag when >5000 dirty entries exist");
        assert_eq!(parsed_big.len(), 5000);

        let mut big_diff = Vec::new();
        for i in 0..5003 {
            big_diff.extend_from_slice(format!("src/d{i}.txt\0").as_bytes());
        }
        let (diff_paths, diff_trunc) = parse_git_diff_name_only_z(&big_diff, 5000);
        assert!(diff_trunc);
        assert_eq!(diff_paths.len(), 5000);

        // 2. Real git repo (core.quotePath=true explicitly set!) + real Chinese filename + real `git mv` via CommandBus
        let home = temp_dir("r17-bus-git-zh");
        let proj = home.join("proj");
        let profile = ProfileConfig::resolve_with_home(&home, Some("r17bus"));
        let bus = CommandBus::new(profile);

        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "R17 Git".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .ok
        );

        let run_git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .args(args)
                .current_dir(&proj)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["config", "core.quotePath", "true"]);
        fs::write(proj.join("旧中文.txt"), "initial\n").unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "init"]);

        // Create card first so baseline_commit & created_at are established
        let c1 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-R17".into()),
                    title: "Chinese & Rename".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(c1.ok, "c1 failed: {:?}", c1.error);

        // Perform real `git mv` of Chinese filename AND create untracked `中文.txt`
        run_git(&["mv", "旧中文.txt", "新中文.txt"]);
        fs::write(proj.join("中文.txt"), "hello zh\n").unwrap();

        let c2 = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-R17".into()),
                    title: "Chinese & Rename Updated".into(),
                    column: BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(c2.ok, "c2 failed: {:?}", c2.error);
        let card: BoardCard = serde_json::from_value(c2.data.unwrap()).unwrap();
        assert!(
            card.heuristic_mtime_files.contains(&"中文.txt".to_string()),
            "expected 中文.txt in heuristic_mtime_files, got: {:?}",
            card.heuristic_mtime_files
        );
        assert!(
            card.heuristic_mtime_files.contains(&"新中文.txt".to_string()),
            "expected 新中文.txt in heuristic_mtime_files, got: {:?}",
            card.heuristic_mtime_files
        );
        assert!(
            !card
                .heuristic_mtime_files
                .iter()
                .any(|p| p.contains("\\344") || p.contains("/344")),
            "must never contain octal escaped paths: {:?}",
            card.heuristic_mtime_files
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn m04_bus_template_trust_reset_l3_recovers_corrupt_and_rotated_pins() {
        let home = temp_dir("m04-trust-reset");
        let profile = ProfileConfig::resolve_with_home(&home, Some("m04reset"));
        profile.ensure_dirs().unwrap();
        let bus = CommandBus::new(profile.clone());

        let trust_path = bus.trusted_template_registries_path();
        fs::write(&trust_path, "{corrupt json").unwrap();

        // 1. Corrupt store MUST fail closed on resolve
        let err = bus
            .resolve_trusted_template_registry_pubkey_with_env(
                "https://cloud.example.com",
                "pub_new",
                None,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CorruptTrustStore);

        // 2. MCP & non-ticket CLI MUST be rejected with AuthHumanApprovalRequired
        let mcp_res = bus
            .dispatch(
                &CallerContext::AgentMcp {
                    session_project_id: None,
                    session_id: "s1".into(),
                },
                None,
                CommandRequest::TemplateTrustReset { registry_url: None },
            )
            .await;
        assert!(!mcp_res.ok);
        assert_eq!(mcp_res.error.unwrap().code, ErrorCode::AuthHumanApprovalRequired);

        // 3. HumanUi L3 TemplateTrustReset backs up corrupt file & clears store cleanly
        let reset_corrupt = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateTrustReset { registry_url: None },
            )
            .await;
        assert!(reset_corrupt.ok, "reset_corrupt failed: {:?}", reset_corrupt.error);
        let rep1: TemplateTrustResetReport =
            serde_json::from_value(reset_corrupt.data.unwrap()).unwrap();
        assert!(rep1.reset);
        assert!(Path::new(rep1.backup_path.as_deref().unwrap()).is_file());
        assert!(!trust_path.exists());

        // 4. Pin two registries, then reset ONLY one rotated registry URL
        bus.pin_template_registry_pubkey("https://cloud-a.example.com", "pub_a_v1")
            .unwrap();
        bus.pin_template_registry_pubkey("https://cloud-b.example.com", "pub_b_v1")
            .unwrap();

        let reset_one = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::TemplateTrustReset {
                    registry_url: Some("https://cloud-a.example.com/".into()),
                },
            )
            .await;
        assert!(reset_one.ok, "reset_one failed: {:?}", reset_one.error);
        let rep2: TemplateTrustResetReport =
            serde_json::from_value(reset_one.data.unwrap()).unwrap();
        assert!(rep2.reset);
        assert_eq!(rep2.cleared_entries, 1);
        assert_eq!(
            rep2.registry_url.as_deref(),
            Some("https://cloud-a.example.com")
        );

        let pins_after = bus.load_trusted_template_registries().unwrap();
        assert!(!pins_after.contains_key("https://cloud-a.example.com"));
        assert_eq!(
            pins_after.get("https://cloud-b.example.com").map(String::as_str),
            Some("pub_b_v1")
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn m05_bus_hw_doctor_surfaces_sidecar_staging_failure_advisory() {
        let home = temp_dir("m05-doctor-staging");
        let profile = ProfileConfig::resolve_with_home(&home, Some("m05doc"));
        let mut bus = CommandBus::new(profile);
        // Simulate a captured sidecar staging diagnostic error on CommandBus
        bus.staging_error = Some("failed to stage wpmmcc-dev into bin_dir: permission denied".into());

        let env = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::HwDoctor)
            .await;
        assert!(env.ok, "hw.doctor failed: {:?}", env.error);
        assert!(
            env.advisory_warnings
                .iter()
                .any(|w| w.code == "SIDECAR_STAGING_FAILED" && w.message.contains("permission denied")),
            "expected SIDECAR_STAGING_FAILED advisory, got: {:?}",
            env.advisory_warnings
        );
        let hw: wpmmcc_protocol::HardwareReport = serde_json::from_value(env.data.unwrap()).unwrap();
        assert!(
            hw.recommendations
                .iter()
                .any(|r| r.contains("permission denied")),
            "expected staging error in recommendations: {:?}",
            hw.recommendations
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn wave2_j02_a7_b4_a11_damaged_project_recovery_cas_checkpoint_and_needs_recovery_gate() {
        let home = temp_dir("wave2-j02-a7-b4");
        let proj = home.join("proj");
        let profile = ProfileConfig::resolve_with_home(&home, Some("w2j02"));
        let bus = CommandBus::new(profile);

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "RecoveryDemo".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok, "init failed: {:?}", init.error);

        // A11 + B1/B2: `.wpmmcc-dev/.gitignore`, `AGENTS.md`, and `SKILL.md` contain Wave 2 guidance
        let gi = fs::read_to_string(proj.join(".wpmmcc-dev/.gitignore")).unwrap();
        assert!(gi.contains("needs-recovery.json"));
        assert!(gi.contains("sync-tombstones*.json"));
        let agents_md = fs::read_to_string(proj.join("AGENTS.md")).unwrap();
        assert!(agents_md.contains("preview_telemetry"));
        assert!(agents_md.contains("manage_operation"));
        let skill_md =
            fs::read_to_string(proj.join(".agents/skills/wpmmcc-workflow/SKILL.md")).unwrap();
        assert!(skill_md.contains("preview_telemetry"));
        assert!(skill_md.contains("manage_operation"));

        // B4: Create CAS checkpoint & verify CheckpointRestorePreview (`A7`)
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(proj.join("src/main.py"), "print('v1')\n").unwrap();
        let cp = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::VcsCheckpointCreate {
                    note: "cas-v1".into(),
                },
            )
            .await;
        assert!(cp.ok, "cp create failed: {:?}", cp.error);
        let cp_id = cp.data.unwrap()["checkpoint_id"]
            .as_str()
            .unwrap()
            .to_string();

        fs::write(proj.join("src/main.py"), "print('v2')\n").unwrap();
        let preview = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::CheckpointRestorePreview {
                    checkpoint_id: cp_id.clone(),
                },
            )
            .await;
        assert!(preview.ok, "restore preview failed: {:?}", preview.error);

        // Seed a sync baseline so we can verify I01 invalidation after restore
        let base_path = local_sync_baseline_path(&proj);
        fs::create_dir_all(base_path.parent().unwrap()).unwrap();
        fs::write(&base_path, "{}").unwrap();
        assert!(base_path.exists());

        // A7: `needs-recovery.json` blocks mutating commands with RecoveryRequired
        let needs_rec = proj.join(".wpmmcc-dev/needs-recovery.json");
        fs::write(&needs_rec, r#"{"reason":"interrupted_restore"}"#).unwrap();
        let blocked = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-REC".into()),
                    title: "Blocked".into(),
                    column: BoardColumn::Todo,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(!blocked.ok);
        assert_eq!(blocked.error.unwrap().code, ErrorCode::RecoveryRequired);

        // J02: Corrupt `wpmmcc.json` completely -> VcsCheckpointStatus & VcsCheckpointRestore STILL succeed!
        fs::write(proj.join("wpmmcc.json"), "{corrupted-json").unwrap();
        let status_damaged = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::VcsCheckpointStatus,
            )
            .await;
        assert!(
            status_damaged.ok,
            "checkpoint status on damaged project failed: {:?}",
            status_damaged.error
        );

        let restore_damaged = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::VcsCheckpointRestore {
                    checkpoint_id: cp_id,
                },
            )
            .await;
        assert!(
            restore_damaged.ok,
            "checkpoint restore on damaged project failed: {:?}",
            restore_damaged.error
        );
        // Verify restored `wpmmcc.json`, `src/main.py`, cleared `needs-recovery.json`, and invalidated sync baseline!
        assert!(load_project(&proj).is_ok());
        assert_eq!(
            fs::read_to_string(proj.join("src/main.py")).unwrap(),
            "print('v1')\n"
        );
        assert!(!needs_rec.exists());
        assert!(!base_path.exists());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn wave2_k30_b5_k28_k29_a8_cloud_auth_allowlist_exchange_logout_invitations_and_root_pubkey() {
        use axum::{
            Json, Router,
            extract::Path as AxumPath,
            http::{HeaderMap, StatusCode},
            routing::{get, post},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        // 1. K30: URL allowlist policy checks
        assert_eq!(
            validate_cloud_api_url_with_policy("https://api.wpmmcc.dev/", false, false).unwrap(),
            OFFICIAL_CLOUD_API_BASE_URL
        );
        assert_eq!(
            validate_cloud_api_url_with_policy("https://evil.example.com", false, false)
                .unwrap_err()
                .code,
            ErrorCode::AuthScopeViolation
        );
        assert_eq!(
            validate_cloud_api_url_with_policy("http://selfhost.example.com", true, false)
                .unwrap_err()
                .code,
            ErrorCode::AuthScopeViolation
        );
        assert_eq!(
            validate_cloud_api_url_with_policy("https://selfhost.example.com/", true, false)
                .unwrap(),
            "https://selfhost.example.com"
        );
        assert_eq!(
            validate_cloud_api_url_with_policy("http://127.0.0.1:8787", false, false)
                .unwrap_err()
                .code,
            ErrorCode::AuthScopeViolation
        );

        let home = temp_dir("wave2-cloud-auth");
        let profile = ProfileConfig::resolve_with_home(&home, Some("w2cloud"));
        let bus = CommandBus::new(profile);

        // 2. A8: Official template registry enforces compiled-in root pubkey (never silent TOFU)
        assert_eq!(
            bus.resolve_trusted_template_registry_pubkey_with_env(
                OFFICIAL_CLOUD_API_BASE_URL,
                OFFICIAL_TEMPLATE_REGISTRY_ROOT_PUBKEY_B64,
                None,
            )
            .unwrap(),
            (OFFICIAL_TEMPLATE_REGISTRY_ROOT_PUBKEY_B64.to_string(), false)
        );
        let bad_official = bus
            .resolve_trusted_template_registry_pubkey_with_env(
                OFFICIAL_CLOUD_API_BASE_URL,
                "ATTACKER_KEY_B64",
                None,
            )
            .unwrap_err();
        assert_eq!(bad_official.code, ErrorCode::AuthScopeViolation);

        // 3. Spin up mock cloud server covering /v1/me, /v1/auth/desktop-exchange, /v1/auth/logout, and K29 invitations
        let logout_calls = Arc::new(AtomicUsize::new(0));
        let logout_calls_ref = logout_calls.clone();
        let app = Router::new()
            .route(
                "/v1/me",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer tok_exchanged_1" {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "user_id": "usr_real",
                                "email": "real@wpmmcc.dev",
                                "is_paid_member": true,
                                "device_id": "dev_mac_1",
                                "relay_remaining_bytes": 1024
                            })),
                        )
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({ "error": "invalid token" })),
                        )
                    }
                }),
            )
            .route(
                "/v1/auth/desktop-exchange",
                post(|Json(body): Json<serde_json::Value>| async move {
                    if body["code"].as_str() == Some("code_valid_pkce")
                        && body["code_verifier"].as_str() == Some("verifier_abc")
                    {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "ok": true,
                                "access_token": "tok_exchanged_1",
                                "device_id": "dev_mac_1",
                                "user_id": "usr_real",
                                "email": "real@wpmmcc.dev"
                            })),
                        )
                    } else {
                        (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "bad code" })),
                        )
                    }
                }),
            )
            .route(
                "/v1/auth/logout",
                post(move || {
                    let calls = logout_calls_ref.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({ "ok": true, "logged_out": true }))
                    }
                }),
            )
            .route(
                "/v1/shared-projects/invitations",
                get(|| async {
                    Json(serde_json::json!({
                        "ok": true,
                        "invitations": [{
                            "invitation_id": "inv_1",
                            "shared_project_id": "shr_1",
                            "project_name": "Shared App",
                            "inviter_user_id": "usr_owner",
                            "inviter_email": "owner@wpmmcc.dev",
                            "status": "pending",
                            "created_at": "2026-12-01T00:00:00Z",
                            "expires_at": "2026-12-08T00:00:00Z"
                        }]
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/invitations/{id}/{action}",
                post(
                    |AxumPath((id, action)): AxumPath<(String, String)>| async move {
                        Json(serde_json::json!({
                            "ok": true,
                            "invitation_id": id,
                            "action": action
                        }))
                    },
                ),
            )
            .route(
                "/v1/shared-projects/{id}/invitations",
                post(
                    |AxumPath(id): AxumPath<String>, Json(body): Json<serde_json::Value>| async move {
                        assert_eq!(body["email_or_id"].as_str(), Some("friend@wpmmcc.dev"));
                        Json(serde_json::json!({
                            "ok": true,
                            "shared_project_id": id,
                            "invited": body["email_or_id"]
                        }))
                    },
                ),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // K30: Bad token on CloudLogin fails BEFORE persisting anything!
        let bad_login = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudLogin {
                    api_base_url: api_url.clone(),
                    email: "spoof@wpmmcc.dev".into(),
                    access_token: "bad_tok".into(),
                },
            )
            .await;
        assert!(!bad_login.ok);
        assert_eq!(bad_login.error.unwrap().code, ErrorCode::AuthScopeViolation);
        assert!(!bus.cloud_session_path().exists());

        // B5 / K30: Exchange one-time PKCE code -> verifies /v1/me, persists session + device_id
        let ex = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudAuthExchangeCode {
                    api_base_url: api_url.clone(),
                    code: "code_valid_pkce".into(),
                    code_verifier: Some("verifier_abc".into()),
                    device_name: Some("DevMac".into()),
                    allow_custom_api_url: false,
                },
            )
            .await;
        assert!(ex.ok, "exchange failed: {:?}", ex.error);
        let info: CloudSessionInfo = serde_json::from_value(ex.data.unwrap()).unwrap();
        assert!(info.logged_in);
        assert_eq!(info.email.as_deref(), Some("real@wpmmcc.dev"));
        assert_eq!(info.device_id.as_deref(), Some("dev_mac_1"));

        // K28: optional_cloud_token returns Some ONLY for matching api_base_url
        assert_eq!(
            bus.optional_cloud_token(&api_url).as_deref(),
            Some("tok_exchanged_1")
        );
        assert!(bus.optional_cloud_token("https://other.example.com").is_none());

        // K29: Invitations list / invite / respond
        let inv_list = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudInvitationList,
            )
            .await;
        assert!(inv_list.ok, "inv_list failed: {:?}", inv_list.error);
        assert_eq!(
            inv_list.data.unwrap()["invitations"][0]["invitation_id"],
            "inv_1"
        );

        let inv_create = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudSharedProjectInvite {
                    shared_project_id: "shr_1".into(),
                    email: "friend@wpmmcc.dev".into(),
                    role: Some("collaborator".into()),
                },
            )
            .await;
        assert!(inv_create.ok, "inv_create failed: {:?}", inv_create.error);

        let inv_resp = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::CloudInvitationRespond {
                    invitation_id: "inv_1".into(),
                    accept: false,
                },
            )
            .await;
        assert!(inv_resp.ok, "inv_resp failed: {:?}", inv_resp.error);
        assert_eq!(inv_resp.data.unwrap()["action"], "decline");

        // K28: Online logout calls POST /v1/auth/logout AND removes local session + secret!
        let lo = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::CloudLogout)
            .await;
        assert!(lo.ok, "logout failed: {:?}", lo.error);
        assert_eq!(logout_calls.load(Ordering::SeqCst), 1);
        assert!(!bus.cloud_session_path().exists());
        assert!(bus.optional_cloud_token(&api_url).is_none());

        // K28: Offline logout clears local credentials AND emits CLOUD_LOGOUT_SERVER_UNREACHABLE warning!
        srv.abort();
        seed_offline_cloud_session_for_test(&bus, "http://127.0.0.1:1", "real@wpmmcc.dev", "tok_off");
        let lo_off = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::CloudLogout)
            .await;
        assert!(lo_off.ok, "offline logout failed: {:?}", lo_off.error);
        assert!(
            lo_off
                .advisory_warnings
                .iter()
                .any(|w| w.code == "CLOUD_LOGOUT_SERVER_UNREACHABLE")
        );
        assert!(!bus.cloud_session_path().exists());

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn wave2_i01_f03_g04_f05_p2p_lineage_tombstones_pull_cache_and_402_rollover() {
        use axum::{
            Json, Router,
            body::Bytes,
            extract::{Path as AxumPath, State},
            http::StatusCode,
            routing::{get, post},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let home = temp_dir("wave2-p2p-suite");
        let peer_a = home.join("peer-a");
        let peer_b = home.join("peer-b");
        let bus_a = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("w2p2p-a")));
        let bus_b = CommandBus::new(ProfileConfig::resolve_with_home(&home, Some("w2p2p-b")));

        for (bus, dir, name) in [(&bus_a, &peer_a, "P2PA"), (&bus_b, &peer_b, "P2PB")] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: ProjectProfile::Script,
                        overwrite: false,
                    },
                )
                .await
                .ok
            );
        }

        // 1. I01 + F03 扩展 + F-03: Unbased rollback bundle never overwrites v1, and full pack (`use_baseline: Some(false)`) preserves tombstones!
        fs::create_dir_all(peer_a.join("src")).unwrap();
        fs::write(peer_a.join("src/app.txt"), "v1\n").unwrap();
        fs::write(peer_a.join("src/obsolete.txt"), "delete-me\n").unwrap();

        let b_init = home.join("b-init.tar.zst");
        assert!(
            bus_a
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&peer_a),
                    CommandRequest::P2pSyncPack {
                        output_path: b_init.to_string_lossy().to_string(),
                        base_manifest_path: None,
                        use_baseline: Some(true),
                    },
                )
                .await
                .ok
        );
        assert!(local_sync_baseline_path(&peer_a).is_file());
        assert!(
            bus_b
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&peer_b),
                    CommandRequest::P2pSyncApply {
                        bundle_path: b_init.to_string_lossy().to_string(),
                    },
                )
                .await
                .ok
        );
        assert_eq!(fs::read_to_string(peer_b.join("src/app.txt")).unwrap(), "v1\n");

        // Unbased rollback bundle packed with `use_baseline: None` MUST NOT overwrite peer_b's `src/app.txt` (I01)
        fs::write(peer_a.join("src/app.txt"), "stale-rollback\n").unwrap();
        let b_unbased = home.join("b-unbased.tar.zst");
        assert!(
            bus_a
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&peer_a),
                    CommandRequest::P2pSyncPack {
                        output_path: b_unbased.to_string_lossy().to_string(),
                        base_manifest_path: None,
                        use_baseline: None,
                    },
                )
                .await
                .ok
        );
        let rollback_apply = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&peer_b),
                CommandRequest::P2pSyncApply {
                    bundle_path: b_unbased.to_string_lossy().to_string(),
                },
            )
            .await;
        assert!(rollback_apply.ok);
        assert_eq!(
            fs::read_to_string(peer_b.join("src/app.txt")).unwrap(),
            "v1\n",
            "I01 breach: unbased bundle overwrote peer_b v1!"
        );
        assert!(peer_b.join("src/app.txt.sync-conflict-peer").is_file());

        // F-03 + F03 扩展: Delete `src/obsolete.txt` on peer_a and pack FULL (`use_baseline: Some(false)`) -> tombstones preserved!
        fs::write(peer_a.join("src/app.txt"), "v1\n").unwrap();
        fs::remove_file(peer_a.join("src/obsolete.txt")).unwrap();
        let b_full_tomb = home.join("b-full-tomb.tar.zst");
        let pack_full = bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&peer_a),
                CommandRequest::P2pSyncPack {
                    output_path: b_full_tomb.to_string_lossy().to_string(),
                    base_manifest_path: None,
                    use_baseline: Some(false),
                },
            )
            .await;
        assert!(pack_full.ok, "full pack with tombstones failed: {:?}", pack_full.error);
        let tomb_log = load_tombstone_log(&local_sync_tombstones_path(&peer_a));
        assert!(
            tomb_log.iter().any(|t| t.path == "src/obsolete.txt"),
            "tombstone log must record src/obsolete.txt: {tomb_log:?}"
        );

        // 2. F-05 (402 reservation release + ticket rollover) + G04 (pull cache avoids second relay download!)
        type MockChunkStore = Arc<tokio::sync::Mutex<BTreeMap<(String, u32), Vec<u8>>>>;
        #[derive(Clone, Default)]
        struct MockRelayCloudState {
            ticket_reqs: Arc<AtomicUsize>,
            release_calls: Arc<AtomicUsize>,
            chunk_puts: Arc<AtomicUsize>,
            chunk_gets: Arc<AtomicUsize>,
            last_requested_bytes: Arc<tokio::sync::Mutex<Option<u64>>>,
            chunks: MockChunkStore,
            pk_a: String,
            pk_b: String,
            nid_a: String,
            nid_b: String,
        }
        let st = MockRelayCloudState {
            pk_a: bus_a.identity.public_key_b64.clone(),
            pk_b: bus_b.identity.public_key_b64.clone(),
            nid_a: bus_a.identity.node_id.clone(),
            nid_b: bus_b.identity.node_id.clone(),
            ..Default::default()
        };
        let st_ref = st.clone();

        let app = Router::new()
            .route(
                "/v1/me",
                get(|| async {
                    Json(serde_json::json!({
                        "user_id": "usr_f05",
                        "email": "f05@wpmmcc.dev",
                        "is_paid_member": true,
                        "relay_remaining_bytes": 100_000_000
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/rendezvous",
                post(|State(s): State<MockRelayCloudState>| async move {
                    Json(serde_json::json!({
                        "ok": true,
                        "peers": [
                            { "node_id": s.nid_a, "direct_addrs": [] },
                            { "node_id": s.nid_b, "direct_addrs": [] }
                        ]
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/members",
                get(|State(s): State<MockRelayCloudState>| async move {
                    Json(serde_json::json!({
                        "ok": true,
                        "key_epoch": 1,
                        "members": [
                            { "node_id": s.nid_a, "public_key_b64": s.pk_a, "status": "active" },
                            { "node_id": s.nid_b, "public_key_b64": s.pk_b, "status": "active" }
                        ]
                    }))
                }),
            )
            .route(
                "/v1/shared-projects/{id}/relay-ticket",
                post(
                    |State(s): State<MockRelayCloudState>, Json(body): Json<serde_json::Value>| async move {
                        let n = s.ticket_reqs.fetch_add(1, Ordering::SeqCst) + 1;
                        *s.last_requested_bytes.lock().await = body["requested_bytes"].as_u64();
                        Json(serde_json::json!({
                            "ok": true,
                            "ticket": {
                                "ticket_id": format!("tkt_{n}"),
                                "user_id": "usr_f05",
                                "shared_project_id": "shr_f05",
                                "node_id": body["node_id"].as_str().unwrap_or("n"),
                                "relay_id": "relay_test",
                                "reservation_id": format!("rsv_{n}"),
                                "reserved_bytes": 10_000_000u64,
                                "issued_used_bytes": 0u64,
                                "remaining_bytes": 100_000_000u64,
                                "max_bps": 10_000_000u64,
                                "expires_at": Utc::now().timestamp() + 3600,
                                "signature_b64": "sig"
                            }
                        }))
                    },
                ),
            )
            .route(
                "/health",
                get(|| async { Json(serde_json::json!({ "ok": true, "relay_id": "relay_test" })) }),
            )
            .route(
                "/v1/relay/reservations/release",
                post(|State(s): State<MockRelayCloudState>| async move {
                    s.release_calls.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({ "ok": true, "finalized": true }))
                }),
            )
            .route(
                "/v1/relay/chunks/{tid}/status",
                get(|| async {
                    Json(serde_json::json!({ "received_chunks": [], "chunk_digests": {} }))
                }),
            )
            .route(
                "/v1/relay/chunks/{tid}/{idx}",
                post(
                    |State(s): State<MockRelayCloudState>,
                     AxumPath((tid, idx)): AxumPath<(String, u32)>,
                     body: Bytes| async move {
                        let attempt = s.chunk_puts.fetch_add(1, Ordering::SeqCst) + 1;
                        if attempt == 1 {
                            // First attempt hits 402 QuotaExhausted -> triggers F-05 release + rollover!
                            return (
                                StatusCode::PAYMENT_REQUIRED,
                                Json(serde_json::json!({ "error": "reservation exhausted" })),
                            );
                        }
                        s.chunks.lock().await.insert((tid, idx), body.to_vec());
                        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                    },
                )
                .get(
                    |State(s): State<MockRelayCloudState>,
                     AxumPath((tid, idx)): AxumPath<(String, u32)>| async move {
                        s.chunk_gets.fetch_add(1, Ordering::SeqCst);
                        let data = s
                            .chunks
                            .lock()
                            .await
                            .get(&(tid, idx))
                            .cloned()
                            .unwrap_or_default();
                        (StatusCode::OK, data)
                    },
                ),
            )
            .route(
                "/v1/relay/envelopes",
                post(|| async { Json(serde_json::json!({ "ok": true })) }),
            )
            .with_state(st);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for bus in [&bus_a, &bus_b] {
            assert!(
                bus.dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::CloudLogin {
                        api_base_url: base_url.clone(),
                        email: "f05@wpmmcc.dev".into(),
                        access_token: "tok_f05".into(),
                    },
                )
                .await
                .ok
            );
        }

        let key_b64 = encode_e2ee_key_b64(&generate_project_e2ee_key().unwrap());
        let push = bus_a
            .dispatch(
                &CallerContext::HumanUi,
                Some(&peer_a),
                CommandRequest::P2pNetPush {
                    shared_project_id: "shr_f05".into(),
                    relay_url: base_url.clone(),
                    transfer_id: None,
                    e2ee_key: Some(key_b64.clone()),
                    force_full: true,
                },
            )
            .await;
        assert!(push.ok, "F-05 push with 402 rollover failed: {:?}", push.error);
        let push_rep: CloudP2pSyncReport = serde_json::from_value(push.data.unwrap()).unwrap();
        assert_eq!(st_ref.release_calls.load(Ordering::SeqCst), 1, "must release exhausted reservation on 402");
        assert!(st_ref.ticket_reqs.load(Ordering::SeqCst) >= 2, "must rollover to a fresh relay ticket");
        assert!(st_ref.last_requested_bytes.lock().await.unwrap_or(0) > 0, "must send requested_bytes");

        // G04: Pull preview (`apply_now: false`) downloads once and populates local pull cache
        let pull_preview = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&peer_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_f05".into(),
                    relay_url: base_url.clone(),
                    transfer_id: push_rep.transfer_id.clone(),
                    total_chunks: push_rep.chunk_count,
                    expected_blake3: push_rep.bundle_blake3.clone(),
                    apply_now: false,
                    e2ee_key: Some(key_b64.clone()),
                    direct_addr: None,
                },
            )
            .await;
        assert!(pull_preview.ok, "pull preview failed: {:?}", pull_preview.error);
        let gets_after_preview = st_ref.chunk_gets.load(Ordering::SeqCst);
        assert!(gets_after_preview >= 1);

        // G04: Follow-up `apply_now: true` MUST reuse verified ciphertext cache with 0 extra relay GETs!
        let pull_apply = bus_b
            .dispatch(
                &CallerContext::HumanUi,
                Some(&peer_b),
                CommandRequest::P2pNetPull {
                    shared_project_id: "shr_f05".into(),
                    relay_url: base_url.clone(),
                    transfer_id: push_rep.transfer_id.clone(),
                    total_chunks: push_rep.chunk_count,
                    expected_blake3: push_rep.bundle_blake3.clone(),
                    apply_now: true,
                    e2ee_key: Some(key_b64),
                    direct_addr: None,
                },
            )
            .await;
        assert!(pull_apply.ok, "pull apply failed: {:?}", pull_apply.error);
        assert_eq!(
            st_ref.chunk_gets.load(Ordering::SeqCst),
            gets_after_preview,
            "G04 breach: apply_now=true re-downloaded chunks from relay instead of reusing pull cache!"
        );

        srv.abort();
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn wave2_k15_k19_a10_b1_b6_a11_hardening_and_new_commands() {
        let home = temp_dir("wave2-misc");
        let proj = home.join("proj");
        let profile = ProfileConfig::resolve_with_home(&home, Some("w2misc"));
        let bus = CommandBus::new(profile);

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "MiscDemo".into(),
                    profile: ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.clone().unwrap();

        // A10: Secret spanning the exact 64 KiB head/tail cut boundary (>256 KiB) MUST still be redacted!
        let log_file = home.join("boundary-secret.log");
        let head_pad = "A".repeat(64 * 1024 - 10);
        let mid_pad = "B".repeat(160 * 1024);
        let tail_pad = "C".repeat(64 * 1024 - 10);
        let secret = "Authorization: Bearer supersecret_boundary_token_1234567890";
        let payload = format!("{head_pad} {secret} {mid_pad} {secret} {tail_pad}\n");
        let total_len = payload.len() as u64;
        fs::write(&log_file, &payload).unwrap();
        let (clean, was_redacted, truncated) =
            read_and_redact_log_bounded(&log_file, total_len)
                .expect("bounded log read must return Some");
        assert!(truncated, "oversized log must be truncated");
        assert!(was_redacted, "boundary secret must trigger redaction");
        assert!(
            !clean.contains("supersecret_boundary_token_1234567890"),
            "secret leaked across head/tail cut boundary!"
        );

        // K19: Worktree issue resolve MUST NOT inherit worktree card_id
        let wt_dir = proj.join(".wpmmcc-dev/worktrees/TASK-99");
        fs::create_dir_all(&wt_dir).unwrap();
        let mcp_caller = CallerContext::AgentMcp {
            session_project_id: Some(pid.clone()),
            session_id: "codex-1".into(),
        };
        let issue_hook = bus
            .extract_agent_run_hook(
                &mcp_caller,
                &wt_dir,
                &CommandRequest::IssueResolve {
                    issue_id: "ISS-7".into(),
                    fix_summary_plain: "Fixed".into(),
                    knowledge_note: None,
                    agent_id: None,
                },
            )
            .expect("issue hook must be created");
        assert_eq!(issue_hook.issue_id.as_deref(), Some("ISS-7"));
        assert!(
            issue_hook.card_id.is_none(),
            "K19 breach: IssueResolve inside card worktree inherited card_id!"
        );

        // B1: ProjectBriefData includes preview_telemetry field cleanly
        let brief = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BriefGet {
                    include_standards: true,
                    include_open_issues: true,
                },
            )
            .await;
        assert!(brief.ok);
        let brief_data: ProjectBriefData = serde_json::from_value(brief.data.unwrap()).unwrap();
        assert!(brief_data.preview_telemetry.is_none());

        // B6: RunningServicesList & RunningServicesStopAll
        let running = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::RunningServicesList,
            )
            .await;
        assert!(running.ok);
        let stop_all = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::RunningServicesStopAll,
            )
            .await;
        assert!(stop_all.ok);

        // A11: AdapterPreview (read-only), ReleaseExportManifest, SchemasExport
        let adp = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::AdapterPreview {
                    agent_id: "codex".into(),
                    scope: "project".into(),
                    uninstall: false,
                },
            )
            .await;
        assert!(adp.ok, "adapter preview failed: {:?}", adp.error);

        let man = bus
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::ReleaseExportManifest,
            )
            .await;
        assert!(man.ok, "release export manifest failed: {:?}", man.error);

        let sch = bus
            .dispatch(&CallerContext::HumanUi, None, CommandRequest::SchemasExport)
            .await;
        assert!(sch.ok, "schemas export failed: {:?}", sch.error);
        let sch_val = sch.data.unwrap();
        assert!(sch_val["schemas"]["wpmmcc.json"].is_object());
        assert!(sch_val["schemas"]["run.json"].is_object());
        assert!(sch_val["schemas"]["board"].is_object());
        assert!(sch_val["schemas"]["issues"].is_object());
        assert!(sch_val["schemas"]["specs"].is_object());

        // K15: ProjectDelete(purge_files=true) rejects non-project dir BEFORE deleting SQLite index entry!
        fs::remove_file(proj.join("wpmmcc.json")).unwrap();
        let bad_del = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectDelete {
                    project_id: pid.clone(),
                    purge_files: true,
                    delete_volumes: false,
                },
            )
            .await;
        assert!(!bad_del.ok);
        assert!(
            bus.index.get_project(&pid).unwrap().is_some(),
            "K15 breach: SQLite record was deleted despite purge guardrail failure!"
        );

        let _ = fs::remove_dir_all(home);
    }
}
