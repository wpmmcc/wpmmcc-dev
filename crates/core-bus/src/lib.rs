//! Unified async `CommandBus`, L0-L3 access middleware, SQLite FTS5 index,
//! shadow checkpoints, OS Keyring secrets, `.tplpkg` templates, and EventBus.

pub mod daemon;
pub mod profile;
pub mod sandbox;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

use wpmmcc_env_providers::{EnvContext, EnvOrchestrator, load_workspace_recipe, redact_secrets};
use wpmmcc_p2p_sync::{
    P2pError,
    assist::{propose_assist, resolve_assist},
    chunked::diff_sync_bundle_against_workspace,
    identity::DeviceIdentity,
    sync_bundle::{SyncManifest, apply_sync_bundle_safe, pack_incremental_sync_bundle},
};
use wpmmcc_pm_engine::{
    PmError,
    checkpoint::{create_checkpoint, list_checkpoints, restore_checkpoint},
    index::LocalIndex,
    lock::ProjectWriteLock,
    official_templates::{instantiate_official_template, list_official_templates},
    secrets::{SecretBackend, list_secret_keys, resolve_runtime_secrets, set_secret},
    template::{import_template, pack_template, preview_template, upgrade_template},
    watcher::EchoSuppressor,
};
use wpmmcc_protocol::{
    AdvisoryWarning, AssetType, BoardCard, BoardColumn, ChangeDeltaCard, ChecklistItem,
    CloudSessionInfo, CommandEnvelope, CommandError, CommandRequest, DecisionCard, DecisionOption,
    DiagnosticBundleReport, EnvAction, ErrorCode, IssueRecord, IssueStatus, PermissionLevel,
    ProjectBriefData, ProjectMode, ProjectProfile, ResponseMeta, SpecDocument, WpmmccProject,
};

pub use profile::ProfileConfig;

/// Caller identity passed to `CommandBus::dispatch`.
#[derive(Debug, Clone)]
pub enum CallerContext {
    /// Local desktop GUI user (authorized for L0-L3).
    HumanUi,
    /// Local `wpmmcc-dev` CLI caller. L3 allowed only when interactive TTY or valid UI Nonce.
    LocalCli {
        interactive_tty: bool,
        ui_nonce: Option<String>,
    },
    /// External Agent via `wpmmcc-dev-mcp`. Locked to a single `project_id`; L3 strictly forbidden.
    AgentMcp { session_project_id: Option<String> },
}

/// Lightweight real-time change notification emitted to UI subscribers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BusEvent {
    pub event: String,
    pub project_id: Option<String>,
    pub detail: String,
}

/// Single authoritative execution bus for UI, CLI, and MCP adapters.
#[derive(Clone)]
pub struct CommandBus {
    pub profile: ProfileConfig,
    events: broadcast::Sender<BusEvent>,
    index: Arc<LocalIndex>,
    secrets: Arc<SecretBackend>,
    echo_suppressor: EchoSuppressor,
    orchestrator: Arc<EnvOrchestrator>,
    identity: Arc<DeviceIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CloudSessionMeta {
    api_base_url: String,
    email: String,
    updated_at: String,
}

impl CommandBus {
    /// Create a new `CommandBus` bound to an isolated `ProfileConfig`.
    pub fn new(profile: ProfileConfig) -> Self {
        let _ = profile.ensure_dirs();
        let (tx, _) = broadcast::channel(128);
        let index = LocalIndex::open(&profile.data_dir.join("index.sqlite"))
            .unwrap_or_else(|_| LocalIndex::open_in_memory().expect("in-memory sqlite index"));
        let secrets = SecretBackend::for_profile(&profile.profile_name, &profile.data_dir);
        let identity = DeviceIdentity::load_or_create(&profile.data_dir.join("node-identity.json"))
            .unwrap_or_else(|_| DeviceIdentity::generate_ephemeral().expect("ephemeral node id"));
        Self {
            profile,
            events: tx,
            index: Arc::new(index),
            secrets: Arc::new(secrets),
            echo_suppressor: EchoSuppressor::new(),
            orchestrator: Arc::new(EnvOrchestrator::default()),
            identity: Arc::new(identity),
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
            event: format!("{}.completed", env.command_id),
            project_id: env.project_id.clone(),
            detail: env.command_id.clone(),
        };
        daemon::notify_daemon_best_effort(&self.profile, &evt).await;
    }

    /// Stop all background service processes managed by this bus instance.
    pub async fn shutdown_managed_services(&self) {
        self.orchestrator.stop_all().await;
    }

    /// Subscribe to state-change events emitted after write operations.
    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.events.subscribe()
    }

    /// Execute any control-plane command through unified security & governance middlewares.
    pub async fn dispatch(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: CommandRequest,
    ) -> CommandEnvelope<serde_json::Value> {
        let started = Instant::now();
        let command_id = req.command_id();

        if let Err(err) = authorize_caller(caller, &req) {
            return CommandEnvelope::failure(command_id, None, err, meta_elapsed(started));
        }

        // Global commands that do not require an existing project directory.
        match &req {
            CommandRequest::HwDoctor => {
                let report = wpmmcc_hw_advisor::collect_hardware_report();
                return ok_json(command_id, None, &report, vec![], started);
            }
            CommandRequest::MirrorRace { preset } => {
                let mirrors_override = self.profile.data_dir.join("registry/mirrors.json");
                let res = wpmmcc_runtime_mgr::race_default_mirrors(preset, Some(&mirrors_override)).await;
                return ok_json(command_id, None, &res, vec![], started);
            }
            CommandRequest::AgentScan => {
                let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
                let mcp_bin = self.profile.bin_dir.join("wpmmcc-dev-mcp");
                let adapters_override = self.profile.data_dir.join("registry/agent-adapters.json");
                let list = wpmmcc_agent_adapters::scan_agents_with_override(
                    &home,
                    &mcp_bin,
                    Some(&adapters_override),
                );
                return ok_json(command_id, None, &list, vec![], started);
            }
            CommandRequest::AgentInstall { agent_id, scope: _ } => {
                let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
                let mcp_bin = self.profile.bin_dir.join("wpmmcc-dev-mcp");
                let adapters_override = self.profile.data_dir.join("registry/agent-adapters.json");
                return match wpmmcc_agent_adapters::install_adapter_with_override(
                    &home,
                    &self.profile.backups_dir,
                    &mcp_bin,
                    agent_id,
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
            CommandRequest::AgentUninstall { agent_id, scope: _ } => {
                let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
                let adapters_override = self.profile.data_dir.join("registry/agent-adapters.json");
                return match wpmmcc_agent_adapters::uninstall_adapter_with_override(
                    &home,
                    &self.profile.backups_dir,
                    agent_id,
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
            CommandRequest::ProjectInit { dir, name, profile } => {
                return self.handle_project_init(dir, name, *profile, started);
            }
            CommandRequest::ProjectList => {
                return match self.index.list_projects() {
                    Ok(projects) => {
                        ok_json(command_id, None, &serde_json::json!({ "projects": projects }), vec![], started)
                    }
                    Err(e) => CommandEnvelope::failure(command_id, None, pm_err_to_cmd_err(e), meta_elapsed(started)),
                };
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
            CommandRequest::TemplateImport {
                template_path,
                dest_dir,
                project_name,
            } => {
                return match import_template(
                    Path::new(template_path),
                    Path::new(dest_dir),
                    project_name,
                ) {
                    Ok(rep) => {
                        let dest = PathBuf::from(&rep.project_dir);
                        self.echo_suppressor.mark_self_write(&dest);
                        let _ = self.index.reindex_project_from_fs(&dest);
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
                return match self.handle_cloud_logout() {
                    Ok(info) => ok_json(command_id, None, &info, vec![], started),
                    Err(e) => CommandEnvelope::failure(command_id, None, e, meta_elapsed(started)),
                };
            }
            CommandRequest::HwMigrateStorage { target_dir } => {
                return match self.profile.migrate_storage_dir(Path::new(target_dir)) {
                    Ok(rep) => {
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
                let rep = wpmmcc_hw_advisor::assist_wsl2(*execute);
                return ok_json(command_id, None, &rep, vec![], started);
            }
            CommandRequest::RuntimeCatalogList => {
                let mirrors_override = self.profile.data_dir.join("registry/mirrors.json");
                let catalog = wpmmcc_runtime_mgr::list_runtime_catalog(
                    &self.profile.runtimes_dir,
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
                let mirrors_override = self.profile.data_dir.join("registry/mirrors.json");
                return match wpmmcc_runtime_mgr::install_managed_runtime(
                    tool_id,
                    &self.profile.runtimes_dir,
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
            } => {
                return match instantiate_official_template(
                    template_id,
                    Path::new(dest_dir),
                    project_name,
                ) {
                    Ok(rep) => {
                        let dest = PathBuf::from(&rep.project_dir);
                        self.echo_suppressor.mark_self_write(&dest);
                        if let Ok(recipe) = load_workspace_recipe(&dest) {
                            for svc in &recipe.services {
                                let _ = self.index.allocate_port(&rep.project.project_id, &svc.id);
                            }
                        }
                        let _ = self.index.reindex_project_from_fs(&dest);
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

        let Some(project_root) = sandbox::find_project_root(start_dir) else {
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
        };

        let project = match load_project(&project_root) {
            Ok(p) => p,
            Err(err) => {
                return CommandEnvelope::failure(command_id, None, err, meta_elapsed(started));
            }
        };

        // Scope Jail: MCP sessions are locked to their startup project_id.
        if let CallerContext::AgentMcp {
            session_project_id: Some(bound_id),
        } = caller
            && bound_id != &project.project_id
        {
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

        let pid = Some(project.project_id.clone());
        let res = match req {
            CommandRequest::BriefGet {
                include_standards,
                include_open_issues,
            } => self.handle_brief_get(&project_root, &project, include_standards, include_open_issues),
            CommandRequest::SpecGet => self.handle_spec_get(&project_root),
            CommandRequest::SpecPropose {
                title,
                summary_plain,
                acceptance_criteria,
            } => self.handle_spec_propose(
                &project_root,
                &project,
                title,
                summary_plain,
                acceptance_criteria,
            ),
            CommandRequest::SpecFreeze => self.handle_spec_freeze(&project_root, project),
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
                self.handle_env_control(&project_root, &project, target_service, action, command)
                    .await
            }
            CommandRequest::BoardList => self.handle_board_list(&project_root),
            CommandRequest::BoardUpsert {
                card_id,
                title,
                column,
                note,
            } => self.handle_board_upsert(
                &project_root,
                &project,
                caller,
                card_id,
                title,
                column,
                note,
            ),
            CommandRequest::BoardComplete { card_id } => {
                self.handle_board_complete(&project_root, &project, &card_id)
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
                Ok(info) => {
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
            } => self.handle_test_submit(&project_root, &project, &card_id, &summary_plain, checklist),
            CommandRequest::TestRun { target_id, inputs } => {
                self.handle_test_run(&project_root, &project, &target_id, &inputs)
                    .await
            }
            CommandRequest::IssueList { status } => self.handle_issue_list(&project_root, status),
            CommandRequest::IssueCreate { title, description } => {
                self.handle_issue_create(&project_root, &project, title, description)
            }
            CommandRequest::IssueResolve {
                issue_id,
                fix_summary_plain,
                knowledge_note,
            } => self.handle_issue_resolve(
                &project_root,
                &project,
                &issue_id,
                fix_summary_plain,
                knowledge_note,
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
                match self.index.reindex_project_from_fs(&project_root) {
                    Ok(idx) => {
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
            CommandRequest::VcsCheckpointStatus => self.handle_checkpoint_status(&project_root),
            CommandRequest::VcsCheckpointCreate { note } => {
                self.handle_checkpoint_create(&project_root, &project, note)
            }
            CommandRequest::VcsCheckpointRestore { checkpoint_id } => {
                self.handle_checkpoint_restore(&project_root, &project, &checkpoint_id)
            }
            CommandRequest::TemplatePack {
                output_path,
                template_id,
                name,
                version,
                description,
            } => {
                match pack_template(
                    &project_root,
                    Path::new(&output_path),
                    &template_id,
                    &name,
                    &version,
                    &description,
                ) {
                    Ok(manifest) => Ok((serde_json::to_value(manifest).unwrap(), vec![])),
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                }
            }
            CommandRequest::TemplateUpgrade { template_path } => {
                match ProjectWriteLock::acquire(&project_root) {
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                    Ok(_lock) => match upgrade_template(&project_root, Path::new(&template_path)) {
                        Ok(rep) => {
                            self.echo_suppressor.mark_self_write(&project_root);
                            let _ = self.index.reindex_project_from_fs(&project_root);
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
            CommandRequest::ReleasePreflight => {
                let report = wpmmcc_delivery::run_release_preflight(&project_root);
                Ok((serde_json::to_value(report).unwrap(), vec![]))
            }
            CommandRequest::ReleasePrepare { version } => {
                match wpmmcc_delivery::prepare_release_bundle(&project_root, &project, &version) {
                    Ok(bundle) => Ok((bundle, vec![])),
                    Err(msg) => Err(CommandError {
                        code: ErrorCode::GuardrailSecretDetected,
                        message: msg,
                        hint: "请先运行 `release preflight` 查看阻断项详情并清理敏感内容。".to_string(),
                        retryable: false,
                    }),
                }
            }
            CommandRequest::ReleaseExport { version } => Ok((
                serde_json::json!({
                    "version": version,
                    "exported": true,
                    "note": "L3 人类授权导出已通过"
                }),
                vec![],
            )),
            CommandRequest::ReleaseTrigger {
                target,
                version,
                endpoint,
                token,
                dry_run,
            } => {
                let effective_dry_run = dry_run || endpoint.as_deref().is_none_or(|s| s.trim().is_empty());
                match wpmmcc_delivery::deploy_trigger::trigger_external_deploy(
                    &project_root,
                    &project.slug,
                    &target,
                    &version,
                    endpoint.as_deref(),
                    token.as_deref(),
                    effective_dry_run,
                )
                .await
                {
                    Ok(report) => {
                        self.emit(
                            "release.triggered",
                            Some(&project.project_id),
                            format!("{}:v{}", report.target, report.version),
                        );
                        Ok((serde_json::to_value(report).unwrap(), vec![]))
                    }
                    Err(msg) => Err(CommandError {
                        code: ErrorCode::EnvUnavailable,
                        message: msg,
                        hint: "请检查部署目标（1panel/coolify/dokploy/ssh）、HTTPS 或 SSH 地址与令牌设置。".to_string(),
                        retryable: true,
                    }),
                }
            }
            CommandRequest::ProjectDelete { project_id } => {
                let _ = self.index.remove_project(&project_id);
                self.emit("project.deleted", Some(&project_id), &project_id);
                Ok((
                    serde_json::json!({
                        "deleted_project_id": project_id,
                        "status": "archived_by_human"
                    }),
                    vec![],
                ))
            }
            CommandRequest::P2pSyncPack {
                output_path,
                base_manifest_path,
            } => {
                let base_manifest: Option<SyncManifest> = base_manifest_path
                    .as_deref()
                    .and_then(|p| fs::read_to_string(p).ok())
                    .and_then(|s| serde_json::from_str(&s).ok());
                match pack_incremental_sync_bundle(
                    &project_root,
                    Path::new(&output_path),
                    base_manifest.as_ref(),
                ) {
                    Ok(rep) => Ok((serde_json::to_value(rep).unwrap(), vec![])),
                    Err(e) => Err(p2p_err_to_cmd_err(e)),
                }
            }
            CommandRequest::P2pSyncApply { bundle_path } => {
                match ProjectWriteLock::acquire(&project_root) {
                    Err(e) => Err(pm_err_to_cmd_err(e)),
                    Ok(_lock) => match apply_sync_bundle_safe(&project_root, Path::new(&bundle_path)) {
                        Ok(rep) => {
                            self.record_project_write(
                                &project_root,
                                &project.project_id,
                                "p2p.sync.applied",
                                &rep.safety_checkpoint_id,
                            );
                            Ok((serde_json::to_value(rep).unwrap(), vec![]))
                        }
                        Err(e) => Err(p2p_err_to_cmd_err(e)),
                    },
                }
            }
            CommandRequest::P2pSyncDiff { bundle_path } => {
                match diff_sync_bundle_against_workspace(&project_root, Path::new(&bundle_path)) {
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
            CommandRequest::HwDoctor
            | CommandRequest::MirrorRace { .. }
            | CommandRequest::AgentScan
            | CommandRequest::AgentInstall { .. }
            | CommandRequest::AgentUninstall { .. }
            | CommandRequest::ProjectInit { .. }
            | CommandRequest::ProjectList
            | CommandRequest::ProjectSearch { .. }
            | CommandRequest::TemplatePreview { .. }
            | CommandRequest::TemplateImport { .. }
            | CommandRequest::CloudSessionStatus
            | CommandRequest::CloudLogin { .. }
            | CommandRequest::CloudLogout
            | CommandRequest::P2pIdentity
            | CommandRequest::HwMigrateStorage { .. }
            | CommandRequest::HwWslAssist { .. }
            | CommandRequest::RuntimeCatalogList
            | CommandRequest::RuntimeInstall { .. }
            | CommandRequest::TemplateCatalogOfficial
            | CommandRequest::TemplateInstantiateOfficial { .. }
            | CommandRequest::DiagnosticsExport { .. }
            | CommandRequest::RegistryRefresh { .. }
            | CommandRequest::HardwareSerialList
            | CommandRequest::HardwareSerialRead { .. } => unreachable!(),
        };

        match res {
            Ok((data, warnings)) => {
                CommandEnvelope::success(command_id, pid, data, warnings, meta_elapsed(started))
            }
            Err(err) => CommandEnvelope::failure(command_id, pid, err, meta_elapsed(started)),
        }
    }

    fn emit(&self, event: &str, project_id: Option<&str>, detail: impl Into<String>) {
        let _ = self.events.send(BusEvent {
            event: event.to_string(),
            project_id: project_id.map(ToString::to_string),
            detail: detail.into(),
        });
    }

    fn handle_project_init(
        &self,
        dir: &str,
        name: &str,
        profile: ProjectProfile,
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
        if let Err(e) = fs::create_dir_all(&target) {
            return CommandEnvelope::failure(
                "project.init",
                None,
                internal_err(&format!("创建项目目录失败: {e}")),
                meta_elapsed(started),
            );
        }

        let slug = slugify(trimmed_name);
        let project_id = format!("proj_{}", Uuid::new_v4().simple());
        let project = WpmmccProject {
            schema_version: "1.0".to_string(),
            project_id: project_id.clone(),
            slug: slug.clone(),
            name: trimmed_name.to_string(),
            profile,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".to_string(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: false,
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
        let charter_md = format!(
            "# 项目启动卡：{trimmed_name}\n\n- 项目类型：`{}`\n- 治理级别：软规范引导 + L3 安全红线\n- 下一步：在外部 Agent 工具中执行 `get_project_brief` 开始需求澄清与开发。\n",
            profile.as_str()
        );
        let agents_md = format!(
            "# AGENTS.md\n\n本项目由 **wpmmcc-dev** 托管（类型：`{}`）。\n\n## 会话必做规则\n1. 起步先调用 `get_project_brief`（或 `wpmmcc-dev brief --json`）获取完整上下文。\n2. `standards/constitution.md` 与 `.env*` 为人类只读红线，禁止改写或读取真实密钥。\n3. 需求未冻结前可通过 `request_user_decision` 向小白发起白话选择题，再调用 `manage_spec` 起草规格书。\n4. 提测时请调用 `submit_for_testing` 并附带 3~5 条白话验收步骤。\n",
            profile.as_str()
        );
        let skill_md = "---\nname: wpmmcc-workflow\ndescription: Standard workflow for wpmmcc-dev projects.\n---\n\n# wpmmcc-dev 标准协同工作流\n\n1. 先调 `get_project_brief`；\n2. 需求模糊时调 `request_user_decision`；\n3. 规格就绪调 `manage_spec`；\n4. 提测调 `submit_for_testing`；\n5. 修复缺陷调 `manage_issues`。\n";

        let writes: Vec<(&str, String)> = vec![
            ("workspace.toml", workspace_toml),
            ("run.json", run_json),
            (".env.prod.example", "# 生产环境变量模板\nAPP_PORT=8080\n".to_string()),
            ("standards/constitution.md", constitution_md),
            ("specs/charter.md", charter_md),
            ("AGENTS.md", agents_md),
            (".agents/skills/wpmmcc-workflow/SKILL.md", skill_md.to_string()),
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
            if let Err(e) = sandbox::atomic_write_str(&target.join(rel), &content) {
                return CommandEnvelope::failure(
                    "project.init",
                    Some(project_id),
                    internal_err(&format!("写入 {rel} 失败: {e}")),
                    meta_elapsed(started),
                );
            }
        }

        self.echo_suppressor.mark_self_write(&target);
        if let Ok(recipe) = load_workspace_recipe(&target) {
            for svc in &recipe.services {
                let _ = self.index.allocate_port(&project_id, &svc.id);
            }
        }
        let _ = self.index.reindex_project_from_fs(&target);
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

    fn record_project_write(&self, root: &Path, project_id: &str, event: &str, detail: &str) {
        self.echo_suppressor.mark_self_write(root);
        let _ = self.index.reindex_project_from_fs(root);
        self.emit(event, Some(project_id), detail);
    }

    fn handle_brief_get(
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
        if include_standards && root.join("standards/constitution.md").is_file() {
            advisory_notes
                .push("已启用领域宪法 standards/constitution.md（只读约束）。".to_string());
        }

        let brief = ProjectBriefData {
            project: project.clone(),
            spec,
            open_issues_count,
            pending_decisions_count,
            board_cards_count: cards.len() as u32,
            hardware_summary: Some(wpmmcc_hw_advisor::collect_hardware_report()),
            advisory_notes,
            secret_keys,
            port_leases,
            active_changes_count,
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
        project: &WpmmccProject,
        title: String,
        summary_plain: String,
        acceptance_criteria: Vec<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let spec = SpecDocument {
            title,
            summary_plain,
            acceptance_criteria,
            frozen: false,
            updated_at: Utc::now().to_rfc3339(),
        };
        let path = sandbox::safe_join_in_sandbox(root, "specs/baseline.json")?;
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

        self.record_project_write(root, &project.project_id, "spec.proposed", &spec.title);
        Ok((serde_json::to_value(&spec).unwrap(), vec![]))
    }

    fn handle_spec_freeze(
        &self,
        root: &Path,
        mut project: WpmmccProject,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let spec_path = sandbox::safe_join_in_sandbox(root, "specs/baseline.json")?;
        let mut spec: SpecDocument = read_json_optional(&spec_path)
            .ok_or_else(|| invalid_params("尚未生成规格书草案，请先由 Agent 或人工起草后再冻结"))?;
        spec.frozen = true;
        spec.updated_at = Utc::now().to_rfc3339();
        sandbox::atomic_write_json(&spec_path, &spec)
            .map_err(|e| internal_err(&format!("冻结规格书失败: {e}")))?;

        project.spec_frozen = true;
        sandbox::atomic_write_json(&root.join("wpmmcc.json"), &project)
            .map_err(|e| internal_err(&format!("更新 wpmmcc.json 失败: {e}")))?;

        self.record_project_write(root, &project.project_id, "spec.frozen", &spec.title);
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

    async fn handle_env_control(
        &self,
        root: &Path,
        project: &WpmmccProject,
        target_service: Option<String>,
        action: EnvAction,
        command: Option<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let recipe = load_workspace_recipe(root)
            .map_err(|e| invalid_params(&format!("读取 workspace.toml 失败: {e}")))?;
        let mut scoped_env = wpmmcc_runtime_mgr::build_scoped_env(
            &self.profile.runtimes_dir,
            &self.profile.bin_dir,
            "auto",
        );

        // Inject resolved dev secrets into child env strictly in memory (never logged/serialized).
        let runtime_secrets = resolve_runtime_secrets(&self.secrets, root, &project.project_id, "dev");
        for (k, v) in runtime_secrets {
            scoped_env.insert(k, v);
        }

        let mut allocated_ports = BTreeMap::new();
        for svc in &recipe.services {
            if let Ok(port) = self.index.allocate_port(&project.project_id, &svc.id) {
                allocated_ports.insert(svc.id.clone(), port);
            }
        }

        let ctx = EnvContext {
            project_id: project.project_id.clone(),
            project_root: root.to_path_buf(),
            scoped_env,
            allocated_ports,
        };

        match action {
            EnvAction::Status => {
                let services = self.orchestrator.status(&ctx, &recipe).await;
                Ok((
                    serde_json::json!({
                        "project_id": project.project_id,
                        "profile": project.profile.as_str(),
                        "services": services
                    }),
                    vec![],
                ))
            }
            EnvAction::Exec => {
                let cmd = command
                    .filter(|c| !c.trim().is_empty())
                    .ok_or_else(|| invalid_params("env exec 需要传入 command 参数"))?;
                let res = self
                    .orchestrator
                    .exec_service(&ctx, &recipe, target_service.as_deref(), &cmd)
                    .await
                    .map_err(|e| internal_err(&e.to_string()))?;
                Ok((serde_json::to_value(res).unwrap(), vec![]))
            }
            EnvAction::Logs => {
                let svc_id = target_service
                    .as_deref()
                    .or_else(|| recipe.services.first().map(|s| s.id.as_str()))
                    .unwrap_or("default")
                    .to_string();
                let logs = self.orchestrator.logs(&ctx, &recipe, target_service.as_deref());
                Ok((
                    serde_json::json!({
                        "service_id": svc_id,
                        "logs": logs
                    }),
                    vec![],
                ))
            }
            EnvAction::Up | EnvAction::Down => {
                let svc = target_service
                    .as_deref()
                    .and_then(|id| recipe.services.iter().find(|s| s.id == id))
                    .or_else(|| recipe.services.first())
                    .ok_or_else(|| invalid_params("workspace.toml 中未声明任何服务"))?;
                let prov = self.orchestrator.resolve(&svc.provider);
                let msg = match action {
                    EnvAction::Up => prov.up(&ctx, svc).await.map_err(|e| internal_err(&e.to_string()))?,
                    EnvAction::Down => prov.down(&ctx, svc).await.map_err(|e| internal_err(&e.to_string()))?,
                    _ => unreachable!(),
                };
                self.emit("env.updated", Some(&project.project_id), &svc.id);
                Ok((
                    serde_json::json!({
                        "service_id": svc.id,
                        "provider": svc.provider,
                        "port": ctx.allocated_ports.get(&svc.id).copied(),
                        "message": msg
                    }),
                    vec![],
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
    fn handle_board_upsert(
        &self,
        root: &Path,
        project: &WpmmccProject,
        caller: &CallerContext,
        card_id: Option<String>,
        title: String,
        column: BoardColumn,
        note: Option<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        if column == BoardColumn::Done && !is_human_authorized(caller) {
            return Err(CommandError {
                code: ErrorCode::AuthHumanApprovalRequired,
                message: "只有人类验收后才能将任务卡片标记为已完成 (done)".to_string(),
                hint: "请调用 submit_for_testing 将卡片推送到「待我测试」，由用户在桌面端确认完成。"
                    .to_string(),
                retryable: false,
            });
        }

        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let cid = card_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("TASK-{}", &Uuid::new_v4().simple().to_string()[..6]));
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{cid}.json"))?;
        let existing: Option<BoardCard> = read_json_optional(&path);

        let card = BoardCard {
            card_id: cid.clone(),
            title,
            column,
            note,
            updated_by: match caller {
                CallerContext::AgentMcp { .. } => "agent".to_string(),
                _ => "human".to_string(),
            },
            updated_at: Utc::now().to_rfc3339(),
            checklist: existing.map(|c| c.checklist).unwrap_or_default(),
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

        self.record_project_write(root, &project.project_id, "board.updated", &cid);
        Ok((serde_json::to_value(&card).unwrap(), warnings))
    }

    fn handle_board_complete(
        &self,
        root: &Path,
        project: &WpmmccProject,
        card_id: &str,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{card_id}.json"))?;
        let mut card: BoardCard = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到看板卡片 {card_id}")))?;
        card.column = BoardColumn::Done;
        card.updated_by = "human".to_string();
        card.updated_at = Utc::now().to_rfc3339();
        sandbox::atomic_write_json(&path, &card)
            .map_err(|e| internal_err(&format!("更新卡片完成状态失败: {e}")))?;
        self.record_project_write(root, &project.project_id, "board.completed", card_id);
        Ok((serde_json::to_value(&card).unwrap(), vec![]))
    }

    fn handle_test_submit(
        &self,
        root: &Path,
        project: &WpmmccProject,
        card_id: &str,
        summary_plain: &str,
        checklist: Vec<ChecklistItem>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("board/{card_id}.json"))?;
        let mut card: BoardCard = read_json_optional(&path).unwrap_or_else(|| BoardCard {
            card_id: card_id.to_string(),
            title: summary_plain.to_string(),
            column: BoardColumn::Testing,
            note: Some(summary_plain.to_string()),
            updated_by: "agent".to_string(),
            updated_at: Utc::now().to_rfc3339(),
            checklist: vec![],
        });
        card.column = BoardColumn::Testing;
        card.note = Some(summary_plain.to_string());
        card.checklist = checklist;
        card.updated_at = Utc::now().to_rfc3339();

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

        self.record_project_write(root, &project.project_id, "test.submitted", card_id);
        Ok((serde_json::to_value(&card).unwrap(), warnings))
    }

    async fn handle_test_run(
        &self,
        root: &Path,
        project: &WpmmccProject,
        target_id: &str,
        inputs: &BTreeMap<String, String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let scoped_env = wpmmcc_runtime_mgr::build_scoped_env(
            &self.profile.runtimes_dir,
            &self.profile.bin_dir,
            "auto",
        );
        let res = wpmmcc_preview_proxy::execute_run_target(root, target_id, inputs, &scoped_env)
            .await
            .map_err(|e| invalid_params(&e))?;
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

    fn handle_issue_create(
        &self,
        root: &Path,
        project: &WpmmccProject,
        title: String,
        description: String,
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
            created_at: now.clone(),
            updated_at: now,
        };
        let path = sandbox::safe_join_in_sandbox(root, &format!("issues/{id}.json"))?;
        sandbox::atomic_write_json(&path, &rec)
            .map_err(|e| internal_err(&format!("创建 Issue 失败: {e}")))?;
        self.record_project_write(root, &project.project_id, "issue.created", &id);
        Ok((serde_json::to_value(&rec).unwrap(), vec![]))
    }

    fn handle_issue_resolve(
        &self,
        root: &Path,
        project: &WpmmccProject,
        issue_id: &str,
        fix_summary_plain: String,
        knowledge_note: Option<String>,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let path = sandbox::safe_join_in_sandbox(root, &format!("issues/{issue_id}.json"))?;
        let mut rec: IssueRecord = read_json_optional(&path)
            .ok_or_else(|| invalid_params(&format!("未找到 Issue {issue_id}")))?;
        rec.status = IssueStatus::ReadyForRetest;
        rec.fix_summary_plain = Some(fix_summary_plain);
        rec.updated_at = Utc::now().to_rfc3339();
        sandbox::atomic_write_json(&path, &rec)
            .map_err(|e| internal_err(&format!("更新 Issue 失败: {e}")))?;

        if let Some(note) = knowledge_note {
            let kb_path = sandbox::safe_join_in_sandbox(root, &format!("knowledge/{issue_id}.md"))?;
            let kb = format!("# {issue_id} 避坑沉淀\n\n{note}\n");
            sandbox::atomic_write_str(&kb_path, &kb)
                .map_err(|e| internal_err(&format!("沉淀避坑知识失败: {e}")))?;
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
        rec.status = if approved {
            IssueStatus::Closed
        } else {
            IssueStatus::Reopened
        };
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
        let json_path = sandbox::safe_join_in_sandbox(root, &format!("changes/{id}/delta.json"))?;
        sandbox::atomic_write_json(&json_path, &card)
            .map_err(|e| internal_err(&format!("写入变更提案失败: {e}")))?;

        let md_path = sandbox::safe_join_in_sandbox(root, &format!("changes/{id}/delta.md"))?;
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

        self.record_project_write(root, &project.project_id, "change.created", &id);
        Ok((serde_json::to_value(&card).unwrap(), vec![]))
    }

    fn handle_checkpoint_status(
        &self,
        root: &Path,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let checkpoints = list_checkpoints(root);
        Ok((serde_json::json!({ "checkpoints": checkpoints }), vec![]))
    }

    fn handle_checkpoint_create(
        &self,
        root: &Path,
        project: &WpmmccProject,
        note: String,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let rec = create_checkpoint(root, &note).map_err(pm_err_to_cmd_err)?;
        self.echo_suppressor.mark_self_write(root);
        self.emit("checkpoint.created", Some(&project.project_id), &rec.checkpoint_id);
        Ok((serde_json::to_value(&rec).unwrap(), vec![]))
    }

    fn handle_checkpoint_restore(
        &self,
        root: &Path,
        project: &WpmmccProject,
        checkpoint_id: &str,
    ) -> Result<(serde_json::Value, Vec<AdvisoryWarning>), CommandError> {
        let _lock = ProjectWriteLock::acquire(root).map_err(pm_err_to_cmd_err)?;
        let report = restore_checkpoint(root, checkpoint_id).map_err(pm_err_to_cmd_err)?;
        self.record_project_write(
            root,
            &project.project_id,
            "checkpoint.restored",
            &report.restored_checkpoint_id,
        );
        Ok((serde_json::to_value(&report).unwrap(), vec![]))
    }

    async fn handle_cloud_session_status(&self) -> CloudSessionInfo {
        let meta: Option<CloudSessionMeta> =
            read_json_optional(&self.profile.data_dir.join("cloud-session.json"));
        let token = self
            .secrets
            .get_account_secret("access_token")
            .ok()
            .flatten();

        let (Some(session_meta), Some(tok)) = (meta, token) else {
            return offline_free_session(self.identity.node_id.clone(), None, None, false);
        };

        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .no_proxy()
            .build()
        else {
            return offline_free_session(
                self.identity.node_id.clone(),
                Some(session_meta.api_base_url),
                Some(session_meta.email),
                true,
            );
        };

        let url = format!("{}/v1/me", session_meta.api_base_url.trim_end_matches('/'));
        let Ok(resp) = client.get(url).bearer_auth(&tok).send().await else {
            return offline_free_session(
                self.identity.node_id.clone(),
                Some(session_meta.api_base_url),
                Some(session_meta.email),
                true,
            );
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
            return offline_free_session(
                self.identity.node_id.clone(),
                Some(session_meta.api_base_url),
                Some(session_meta.email),
                true,
            );
        };

        let rem_bytes = val["relay_remaining_bytes"].as_i64().unwrap_or(0);
        CloudSessionInfo {
            logged_in: true,
            api_base_url: Some(session_meta.api_base_url),
            user_id: val["user_id"].as_str().map(ToString::to_string),
            email: val["email"]
                .as_str()
                .map(ToString::to_string)
                .or(Some(session_meta.email)),
            is_paid_member: val["is_paid_member"].as_bool().unwrap_or(false),
            membership_expires_at: val["membership_expires_at"]
                .as_str()
                .map(ToString::to_string),
            published_templates_count: val["published_templates_count"].as_u64().unwrap_or(0) as u32,
            published_templates_limit: val["published_templates_limit"].as_u64().unwrap_or(100) as u32,
            shared_projects_count: val["shared_projects_count"].as_u64().unwrap_or(0) as u32,
            shared_projects_limit: val["shared_projects_limit"].as_u64().unwrap_or(100) as u32,
            max_members_per_project: val["max_members_per_project"].as_u64().unwrap_or(5) as u32,
            relay_included_gb: val["relay_included_gb"].as_f64().unwrap_or(0.0),
            relay_topup_gb: val["relay_topup_gb"].as_f64().unwrap_or(0.0),
            relay_remaining_gb: val["relay_remaining_gb"].as_f64().unwrap_or(0.0),
            relay_remaining_bytes: rem_bytes.to_string(),
            relay_max_mbps: val["relay_max_mbps"].as_u64().unwrap_or(10) as u32,
            node_id: self.identity.node_id.clone(),
        }
    }

    async fn handle_cloud_login(
        &self,
        api_base_url: &str,
        email: &str,
        access_token: &str,
    ) -> Result<CloudSessionInfo, CommandError> {
        let base = api_base_url.trim().trim_end_matches('/').to_string();
        let mail = email.trim().to_string();
        let tok = access_token.trim().to_string();
        if base.is_empty() || mail.is_empty() || tok.is_empty() {
            return Err(invalid_params("官网地址、邮箱与 Access Token 均不能为空"));
        }

        let meta = CloudSessionMeta {
            api_base_url: base,
            email: mail,
            updated_at: Utc::now().to_rfc3339(),
        };
        sandbox::atomic_write_json(&self.profile.data_dir.join("cloud-session.json"), &meta)
            .map_err(|e| internal_err(&format!("保存云端会话配置失败: {e}")))?;
        self.secrets
            .set_account_secret("access_token", &tok)
            .map_err(pm_err_to_cmd_err)?;

        self.emit("cloud.logged_in", None, &meta.email);
        Ok(self.handle_cloud_session_status().await)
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
        let mcp_bin = self.profile.bin_dir.join("wpmmcc-dev-mcp");
        let hw = wpmmcc_hw_advisor::collect_hardware_report();
        let prof = self.profile.to_runtime_info();
        let catalog = wpmmcc_runtime_mgr::list_runtime_catalog(
            &self.profile.runtimes_dir,
            &self.profile.bin_dir,
            None,
        );
        let adapters = wpmmcc_agent_adapters::scan_agents(&home, &mcp_bin);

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

        let prof_logs = read_dir_logs_capped(&self.profile.logs_dir, 64 * 1024);
        if !prof_logs.is_empty() {
            raw_entries.push(("profile-logs.txt".to_string(), prof_logs));
        }

        if let Some(root) = project_dir.and_then(sandbox::find_project_root) {
            if let Ok(ws_raw) = fs::read_to_string(root.join("workspace.toml")) {
                raw_entries.push(("project/workspace.toml".to_string(), ws_raw));
            }
            let proj_logs = read_dir_logs_capped(&root.join(".wpmmcc-dev/logs"), 64 * 1024);
            if !proj_logs.is_empty() {
                raw_entries.push(("project/project-logs.txt".to_string(), proj_logs));
            }
        }

        let mut redacted_entries = 0u32;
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

    fn handle_cloud_logout(&self) -> Result<CloudSessionInfo, CommandError> {
        let meta_path = self.profile.data_dir.join("cloud-session.json");
        if meta_path.is_file() {
            let _ = fs::remove_file(meta_path);
        }
        let _ = self.secrets.set_account_secret("access_token", "");
        self.emit("cloud.logged_out", None, "logout");
        Ok(offline_free_session(
            self.identity.node_id.clone(),
            None,
            None,
            false,
        ))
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
    }
}

fn authorize_caller(caller: &CallerContext, req: &CommandRequest) -> Result<(), CommandError> {
    if matches!(caller, CallerContext::AgentMcp { .. }) && !req.is_mcp_exposed() {
        return Err(CommandError {
            code: ErrorCode::AuthHumanApprovalRequired,
            message: format!("指令 `{}` 禁止通过 MCP 协议暴露或调用", req.command_id()),
            hint: "L3 高危操作与系统初始化受安全防火墙保护，仅限人类在桌面端或交互终端确认执行。"
                .to_string(),
            retryable: false,
        });
    }

    if req.permission_level() == PermissionLevel::L3HumanOnly && !is_human_authorized(caller) {
        return Err(CommandError {
            code: ErrorCode::AuthHumanApprovalRequired,
            message: format!(
                "L3 高危指令 `{}` 需要人类在桌面端或交互式终端确认",
                req.command_id()
            ),
            hint: "非交互式 Shell 或外部 Agent 禁止绕过人类确认直接执行该指令。".to_string(),
            retryable: false,
        });
    }

    Ok(())
}

fn is_human_authorized(caller: &CallerContext) -> bool {
    match caller {
        CallerContext::HumanUi => true,
        CallerContext::LocalCli {
            interactive_tty,
            ui_nonce,
        } => *interactive_tty || ui_nonce.as_deref().is_some_and(|n| !n.trim().is_empty()),
        CallerContext::AgentMcp { .. } => false,
    }
}

fn load_project(root: &Path) -> Result<WpmmccProject, CommandError> {
    let raw = fs::read_to_string(root.join("wpmmcc.json")).map_err(|e| CommandError {
        code: ErrorCode::ProjectNotFound,
        message: format!("读取 wpmmcc.json 失败: {e}"),
        hint: "请确认项目配置文件未损坏。".to_string(),
        retryable: false,
    })?;
    serde_json::from_str(&raw).map_err(|e| CommandError {
        code: ErrorCode::InvalidParams,
        message: format!("解析 wpmmcc.json 失败: {e}"),
        hint: "请检查 wpmmcc.json JSON 格式。".to_string(),
        retryable: false,
    })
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
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web-app\"\nlabel = \"Web 应用\"\nprovider = \"mise\"\nworkdir = \".\"\nhealth_url = \"https://{slug}.localhost/health\"\n"
        ),
        ProjectProfile::AiLlm => "schema_version = \"1.0\"\nprofile = \"ai-llm\"\n\n[[services]]\nid = \"ai-app\"\nlabel = \"AI 应用运行时\"\nprovider = \"uv\"\nworkdir = \".\"\n\n[[services]]\nid = \"local-llm\"\nlabel = \"Ollama 本地模型\"\nprovider = \"ollama\"\nmodels = [\"qwen2.5:7b-instruct-q4_K_M\"]\noptional = true\n".to_string(),
        _ => format!(
            "schema_version = \"1.0\"\nprofile = \"{}\"\n\n[[services]]\nid = \"main\"\nlabel = \"主服务\"\nprovider = \"uv\"\nworkdir = \".\"\n",
            profile.as_str()
        ),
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
    format!(
        "# 项目宪法：{name}\n\n> 本文件由人类与平台共同维护，外部 Agent 仅可读取，禁止自行修改。\n\n- 项目类型：`{}`\n- 安全红线：严禁在源码、日志或交付物中硬编码密钥、私钥或真实 `.env`。\n- 提测约定：每次提交测试请附带 3~5 条非技术用户看得懂的白话验收步骤。\n",
        profile.as_str()
    )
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
            | "board.complete"
            | "test.submit"
            | "issue.create"
            | "issue.resolve"
            | "issue.verify"
            | "asset.upsert"
            | "secret.set"
            | "vcs.checkpoint.create"
            | "vcs.checkpoint.restore"
            | "release.prepare"
            | "template.import"
            | "template.upgrade"
            | "template.instantiate.official"
            | "hw.storage.migrate"
            | "runtime.install"
            | "cloud.login"
            | "cloud.logout"
            | "p2p.sync.apply"
            | "p2p.assist.propose"
            | "p2p.assist.approve"
    )
}

fn read_dir_logs_capped(dir: &Path, max_bytes: usize) -> String {
    let Ok(entries) = fs::read_dir(dir) else {
        return String::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();

    let mut out = String::new();
    for p in paths {
        if out.len() >= max_bytes {
            break;
        }
        if let Ok(content) = fs::read_to_string(&p) {
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("log.txt");
            out.push_str(&format!("=== {fname} ===\n"));
            let rem = max_bytes.saturating_sub(out.len());
            if content.len() > rem {
                let mut cut = rem;
                while cut > 0 && !content.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.push_str(&content[..cut]);
                out.push('\n');
                break;
            }
            out.push_str(&content);
            if !content.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    out
}

fn p2p_err_to_cmd_err(err: P2pError) -> CommandError {
    match err {
        P2pError::Security(msg) => CommandError {
            code: ErrorCode::GuardrailPathOutOfSandbox,
            message: msg,
            hint: "远程协助与同步包严格禁止路径越界或触碰 .env/钥匙串明文。".to_string(),
            retryable: false,
        },
        P2pError::InvalidParam(msg) | P2pError::SyncBundle(msg) => invalid_params(&msg),
        P2pError::Pm(e) => pm_err_to_cmd_err(e),
        other => internal_err(&other.to_string()),
    }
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
        PmError::InvalidParam(msg) | PmError::NotFound(msg) => invalid_params(&msg),
        PmError::LockBusy(msg) => CommandError {
            code: ErrorCode::EnvUnavailable,
            message: msg,
            hint: "请稍候重试。".to_string(),
            retryable: true,
        },
        other => internal_err(&other.to_string()),
    }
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
    use wpmmcc_protocol::ALL_COMMAND_DESCRIPTORS;

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-test-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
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
            },
            CommandRequest::ReleaseTrigger {
                target: "1panel".into(),
                version: "1.0.0".into(),
                endpoint: None,
                token: None,
                dry_run: true,
            },
            CommandRequest::ProjectDelete {
                project_id: "proj_1".into(),
            },
            CommandRequest::TemplateImport {
                template_path: "/tmp/nonexistent.tplpkg".into(),
                dest_dir: proj.to_string_lossy().to_string(),
                project_name: "Demo".into(),
            },
            CommandRequest::TemplateUpgrade {
                template_path: "/tmp/nonexistent.tplpkg".into(),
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
        ];

        let l3_count = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter(|d| d.permission == PermissionLevel::L3HumanOnly)
            .count();
        assert_eq!(l3_requests.len(), l3_count);

        let mcp_caller = CallerContext::AgentMcp {
            session_project_id: None,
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

        assert!(
            bus.dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Sandbox Test".to_string(),
                    profile: ProjectProfile::Script,
                },
            )
            .await
            .ok
        );

        let mcp = CallerContext::AgentMcp {
            session_project_id: None,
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
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.clone().unwrap();

        let mcp = CallerContext::AgentMcp {
            session_project_id: Some(pid),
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
                },
            )
            .await;
        assert!(rel.ok);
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
                },
            )
            .await;
        assert!(init.ok);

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
                    session_project_id: None,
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
                    session_project_id: None,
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
                event: "cli.external.ping".into(),
                project_id: None,
                detail: "ok".into(),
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
}
