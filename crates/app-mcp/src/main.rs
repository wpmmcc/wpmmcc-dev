//! Thin `rmcp` MCP Server (`wpmmcc-dev-mcp`) locked to the startup project via `cwd`.
//! Exposes strictly the 11 L0-L2 tools defined in DOC-05 / MCP contract 2.1 (zero L3 high-risk tools).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
    transport::io::stdio,
};
use serde::Deserialize;
use wpmmcc_core_bus::{
    CallerContext, CommandBus, ProfileConfig,
    owner::{OwnerClient, OwnerDispatchOutcome},
    sandbox,
};
use wpmmcc_protocol::{
    AssetType, BoardCard, BoardColumn, ChecklistItem, CommandEnvelope, CommandError,
    CommandRequest, DecisionOption, EnvAction, ErrorCode, IdempotencyMode, IssueStatus,
    MCP_CONTRACT_VERSION, PermissionLevel, ResponseMeta, WpmmccProject,
};

#[derive(Parser)]
#[command(name = "wpmmcc-dev-mcp", version)]
struct McpCli {
    #[arg(long)]
    profile: Option<String>,
    #[arg(long)]
    project_dir: Option<PathBuf>,
    /// Verify registered MCP tools and L3 firewall invariants without waiting on stdio.
    #[arg(long)]
    self_check: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct BriefParams {
    #[serde(default = "default_true")]
    pub include_standards: bool,
    #[serde(default = "default_true")]
    pub include_open_issues: bool,
    /// T10: include associated-resources narrow projection (template/container/server).
    #[serde(default = "default_true")]
    pub include_associated_resources: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ManageSpecParams {
    /// Allowed actions: "get", "propose", "list_deltas", or "propose_delta" (freeze is L3 human-only).
    pub action: String,
    pub title: Option<String>,
    pub summary_plain: Option<String>,
    pub acceptance_criteria: Option<Vec<String>>,
    #[serde(default)]
    pub impacted_specs: Vec<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DecisionParams {
    pub question_plain: String,
    #[serde(default)]
    pub context_plain: String,
    pub options: Vec<DecisionOption>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct EnvControlParams {
    pub target_service: Option<String>,
    pub action: EnvAction,
    pub command: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct BoardCardParams {
    /// "list" or "upsert" ("done" completion is blocked by L3 guardrail).
    #[serde(default = "default_upsert")]
    pub action: String,
    pub card_id: Option<String>,
    pub title: Option<String>,
    pub column: Option<BoardColumn>,
    pub note: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<u32>,
    #[serde(default)]
    pub claimed_by: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SubmitTestingParams {
    pub card_id: String,
    pub summary_plain: String,
    #[serde(default)]
    pub checklist: Vec<ChecklistItem>,
    #[serde(default)]
    pub expected_revision: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ManageIssuesParams {
    /// Allowed actions: "list", "create", "claim", or "resolve" (verify/close is L3 human-only).
    pub action: String,
    pub status: Option<IssueStatus>,
    pub issue_id: Option<String>,
    pub agent_id: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub target_inputs: BTreeMap<String, String>,
    #[serde(default)]
    pub page_url: Option<String>,
    #[serde(default)]
    pub expected_behavior: Option<String>,
    #[serde(default)]
    pub repro_steps: Option<String>,
    #[serde(default)]
    pub source_card_id: Option<String>,
    #[serde(default)]
    pub source_step: Option<u32>,
    #[serde(default)]
    pub fix_baseline_commit: Option<String>,
    pub fix_summary_plain: Option<String>,
    pub knowledge_note: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SyncAssetsParams {
    pub asset_type: AssetType,
    pub id: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct VcsCheckpointParams {
    /// Allowed actions: "status" or "create" (restore is L3 human-only).
    pub action: String,
    pub note: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct PrepareReleaseParams {
    pub version: String,
    #[serde(default)]
    pub strict: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ManageOperationParams {
    /// Allowed actions: "get", "wait" (clamped <= 45000ms), or "cancel".
    pub action: String,
    pub operation_id: String,
    #[serde(default)]
    pub wait_ms: Option<u32>,
}

/// Default bounded wait window (ms) for long-running MCP tools (`A6` / `B2`) so external Agent
/// clients with ~60s tool timeouts receive a clean `pending: true` + `operation_id` instead of hanging.
const MCP_BOUNDED_WAIT_MS: u32 = 45_000;

fn is_long_running_mcp_request(req: &CommandRequest) -> bool {
    matches!(
        req,
        CommandRequest::EnvControl {
            action: EnvAction::Prepare | EnvAction::Up | EnvAction::Exec,
            ..
        } | CommandRequest::ReleasePrepare { .. }
            | CommandRequest::TestSubmit { .. }
    )
}

#[derive(Clone)]
pub enum BusExecutor {
    /// In-process bus retained strictly for unit tests (`WpmmccMcpServer::new`).
    InProcess(Box<CommandBus>),
    /// Single runtime execution owner client used by live `wpmmcc-dev-mcp`.
    Remote(Arc<tokio::sync::RwLock<OwnerClient>>),
    /// Fail-closed state when runtime execution owner is unavailable at startup.
    Unavailable(CommandError),
}

#[derive(Clone)]
pub struct WpmmccMcpServer {
    executor: BusExecutor,
    project_dir: PathBuf,
    caller: CallerContext,
    tool_router: ToolRouter<Self>,
}

impl WpmmccMcpServer {
    pub fn new(bus: CommandBus, project_dir: PathBuf) -> Self {
        Self::with_executor(BusExecutor::InProcess(Box::new(bus)), project_dir)
    }

    pub fn with_executor(executor: BusExecutor, project_dir: PathBuf) -> Self {
        let session_project_id = sandbox::find_project_root(&project_dir)
            .and_then(|root| fs::read_to_string(root.join("wpmmcc.json")).ok())
            .and_then(|raw| serde_json::from_str::<WpmmccProject>(&raw).ok())
            .map(|p| p.project_id);

        let agent_prefix = std::env::var("WPMMCC_AGENT_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "mcp".to_string());
        let short_uuid = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let session_id = format!("{agent_prefix}-{}-{short_uuid}", std::process::id());

        Self {
            executor,
            project_dir,
            caller: CallerContext::AgentMcp {
                session_project_id,
                session_id,
            },
            tool_router: Self::tool_router(),
        }
    }

    #[cfg(test)]
    pub fn session_id(&self) -> &str {
        match &self.caller {
            CallerContext::AgentMcp { session_id, .. } => session_id.as_str(),
            _ => "",
        }
    }

    fn session_project_id(&self) -> Option<String> {
        match &self.caller {
            CallerContext::AgentMcp {
                session_project_id, ..
            } => session_project_id.clone(),
            _ => None,
        }
    }

    async fn dispatch_json(&self, req: CommandRequest) -> String {
        self.dispatch_json_with_wait_ms(req, MCP_BOUNDED_WAIT_MS).await
    }

    async fn dispatch_json_with_wait_ms(&self, req: CommandRequest, bounded_wait_ms: u32) -> String {
        let command_id = req.command_id().to_string();
        let env = match &self.executor {
            BusExecutor::InProcess(bus) => {
                let env = bus.dispatch(&self.caller, Some(&self.project_dir), req).await;
                bus.notify_daemon_for_envelope(&env).await;
                env
            }
            BusExecutor::Remote(client_lock) => {
                let is_pure_read = req.permission_level() == PermissionLevel::L0Read
                    && req.descriptor().idempotency_mode == IdempotencyMode::PureRead;
                let use_bounded_wait = is_long_running_mcp_request(&req);
                let (client_snapshot, prev_instance_id) = {
                    let guard = client_lock.read().await;
                    (guard.clone(), guard.daemon_info().instance_id.clone())
                };
                let dispatch_res: Result<CommandEnvelope<serde_json::Value>, CommandError> =
                    if use_bounded_wait {
                        let idem_key = format!("mcp_{}", uuid::Uuid::new_v4().simple());
                        match client_snapshot
                            .dispatch_with_wait(
                                &self.caller,
                                Some(&self.project_dir),
                                req.clone(),
                                Some(&idem_key),
                                bounded_wait_ms,
                            )
                            .await
                        {
                            Ok(OwnerDispatchOutcome::Completed(resp)) => Ok(resp.envelope),
                            Ok(OwnerDispatchOutcome::Pending(pending)) => {
                                Ok(CommandEnvelope::success(
                                    command_id.clone(),
                                    self.session_project_id(),
                                    serde_json::json!({
                                        "pending": true,
                                        "operation_id": pending.operation_id,
                                        "state": pending.state,
                                        "idempotency_key": pending.idempotency_key,
                                        "command_id": pending.command_id,
                                        "hint": "该长耗时操作仍在后台执行。请调用 manage_operation(action=\"wait\", operation_id=\"...\") 继续等待（单次最多 45 秒），或调用 action=\"get\" 查询进度 / action=\"cancel\" 取消，切勿盲目重复重发。"
                                    }),
                                    vec![],
                                    ResponseMeta::default(),
                                ))
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        client_snapshot
                            .dispatch(&self.caller, Some(&self.project_dir), req.clone())
                            .await
                    };
                match dispatch_res {
                    Ok(env) => env,
                    Err(err) if err.code == ErrorCode::OwnerUnavailable => {
                        let refreshed = {
                            let mut guard = client_lock.write().await;
                            if guard.daemon_info().instance_id == prev_instance_id {
                                match OwnerClient::connect_or_spawn(guard.profile(), None, None)
                                    .await
                                {
                                    Ok(new_client) => {
                                        *guard = new_client.clone();
                                        Ok(new_client)
                                    }
                                    Err(reconnect_err) => Err(reconnect_err),
                                }
                            } else {
                                Ok(guard.clone())
                            }
                        };
                        match refreshed {
                            Ok(new_client) if is_pure_read => {
                                match new_client
                                    .dispatch(&self.caller, Some(&self.project_dir), req)
                                    .await
                                {
                                    Ok(env) => env,
                                    Err(retry_err) => CommandEnvelope::failure(
                                        command_id.clone(),
                                        self.session_project_id(),
                                        retry_err,
                                        ResponseMeta::default(),
                                    ),
                                }
                            }
                            Ok(_) => CommandEnvelope::failure(
                                command_id.clone(),
                                self.session_project_id(),
                                err,
                                ResponseMeta::default(),
                            ),
                            Err(reconnect_err) => CommandEnvelope::failure(
                                command_id.clone(),
                                self.session_project_id(),
                                reconnect_err,
                                ResponseMeta::default(),
                            ),
                        }
                    }
                    Err(err) => CommandEnvelope::failure(
                        command_id.clone(),
                        self.session_project_id(),
                        err,
                        ResponseMeta::default(),
                    ),
                }
            }
            BusExecutor::Unavailable(err) => CommandEnvelope::failure(
                command_id.clone(),
                self.session_project_id(),
                err.clone(),
                ResponseMeta::default(),
            ),
        };
        serde_json::to_string(&env).unwrap_or_else(|e| {
            self.invalid_action_envelope(
                &command_id,
                ErrorCode::InternalError,
                format!("Failed to serialize CommandEnvelope: {e}"),
                "请重试该命令或检查本地控制面日志。",
            )
        })
    }

    fn invalid_action_envelope(
        &self,
        command_id: &str,
        code: ErrorCode,
        message: String,
        hint: &str,
    ) -> String {
        let project_id = match &self.caller {
            CallerContext::AgentMcp {
                session_project_id, ..
            } => session_project_id.clone(),
            _ => None,
        };
        let env: CommandEnvelope<serde_json::Value> = CommandEnvelope::failure(
            command_id,
            project_id,
            CommandError {
                code,
                message,
                hint: hint.to_string(),
                retryable: false,
            },
            ResponseMeta::default(),
        );
        serde_json::to_string(&env).unwrap_or_else(|_| {
            format!(
                "{{\"protocol_version\":\"{}\",\"ok\":false,\"command_id\":\"{command_id}\",\"project_id\":null,\"advisory_warnings\":[],\"data\":null,\"error\":{{\"code\":\"INVALID_PARAMS\",\"message\":\"invalid action\",\"hint\":\"\",\"retryable\":false}},\"meta\":{{\"duration_ms\":0,\"truncated\":false,\"untrusted_log_excerpt\":null,\"full_log_path\":null}}}}",
                wpmmcc_protocol::PROTOCOL_VERSION
            )
        })
    }
}

#[tool_router(router = tool_router)]
impl WpmmccMcpServer {
    #[tool(description = "1. Session start: retrieve project charter, environment status, standards summary, secret key names (never values), open work counts, and associated_resources (template/container/server narrow projection).")]
    async fn get_project_brief(&self, Parameters(p): Parameters<BriefParams>) -> String {
        self.dispatch_json(CommandRequest::BriefGet {
            include_standards: p.include_standards,
            include_open_issues: p.include_open_issues,
            include_associated_resources: p.include_associated_resources,
        })
        .await
    }

    #[tool(description = "2. Read/propose project specifications or OpenSpec change deltas (human freeze remains L3 UI-only).")]
    async fn manage_spec(&self, Parameters(p): Parameters<ManageSpecParams>) -> String {
        match p.action.as_str() {
            "get" => self.dispatch_json(CommandRequest::SpecGet).await,
            "propose" => {
                self.dispatch_json(CommandRequest::SpecPropose {
                    title: p.title.unwrap_or_else(|| "项目规格书草案".to_string()),
                    summary_plain: p.summary_plain.unwrap_or_default(),
                    acceptance_criteria: p.acceptance_criteria.unwrap_or_default(),
                })
                .await
            }
            "list_deltas" => self.dispatch_json(CommandRequest::ChangeDeltaList).await,
            "propose_delta" => {
                self.dispatch_json(CommandRequest::ChangeDeltaCreate {
                    title: p.title.unwrap_or_else(|| "需求变更提案".to_string()),
                    summary_plain: p.summary_plain.unwrap_or_default(),
                    impacted_specs: p.impacted_specs,
                })
                .await
            }
            other => self.invalid_action_envelope(
                "manage_spec",
                ErrorCode::InvalidParams,
                format!(
                    "Unsupported manage_spec action '{other}'. Allowed: get, propose, list_deltas, propose_delta."
                ),
                "请传入合法的 action：get、propose、list_deltas 或 propose_delta（冻结规格书仅限人类 L3 桌面端确认）。",
            ),
        }
    }

    #[tool(description = "3. Ask the human user a plain-language clarification or architecture choice question.")]
    async fn request_user_decision(&self, Parameters(p): Parameters<DecisionParams>) -> String {
        self.dispatch_json(CommandRequest::DecisionCreate {
            question_plain: p.question_plain,
            context_plain: p.context_plain,
            options: p.options,
        })
        .await
    }

    #[tool(description = "4. Inspect or operate multi-engine project environment providers (status/prepare/up/down/exec/logs).")]
    async fn env_control(&self, Parameters(p): Parameters<EnvControlParams>) -> String {
        self.dispatch_json(CommandRequest::EnvControl {
            target_service: p.target_service,
            action: p.action,
            command: p.command,
        })
        .await
    }

    #[tool(description = "5. List or update Kanban task cards (cannot move directly to done without user acceptance).")]
    async fn update_board_card(&self, Parameters(p): Parameters<BoardCardParams>) -> String {
        match p.action.as_str() {
            "list" => self.dispatch_json(CommandRequest::BoardList).await,
            "upsert" => {
                let existing: Option<BoardCard> = if p.title.is_none() || p.column.is_none() {
                    p.card_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|cid| {
                            let root = sandbox::find_project_root(&self.project_dir)?;
                            let path =
                                sandbox::safe_join_in_sandbox(&root, &format!("board/{cid}.json"))
                                    .ok()?;
                            let raw = fs::read_to_string(path).ok()?;
                            serde_json::from_str(&raw).ok()
                        })
                } else {
                    None
                };
                let title = p
                    .title
                    .or_else(|| existing.as_ref().map(|c| c.title.clone()))
                    .unwrap_or_else(|| "未命名任务".to_string());
                let column = p
                    .column
                    .or_else(|| existing.as_ref().map(|c| c.column))
                    .unwrap_or(BoardColumn::Todo);
                self.dispatch_json(CommandRequest::BoardUpsert {
                    card_id: p.card_id,
                    title,
                    column,
                    note: p.note,
                    expected_revision: p.expected_revision,
                    claimed_by: p.claimed_by,
                })
                .await
            }
            other => self.invalid_action_envelope(
                "update_board_card",
                ErrorCode::InvalidParams,
                format!("Unsupported update_board_card action '{other}'. Allowed: list, upsert."),
                "请传入合法的 action：list 或 upsert（提交待测试验收请调用 submit_for_testing）。",
            ),
        }
    }

    #[tool(description = "6. Submit completed work for user acceptance testing with plain-language checklist steps.")]
    async fn submit_for_testing(&self, Parameters(p): Parameters<SubmitTestingParams>) -> String {
        self.dispatch_json(CommandRequest::TestSubmit {
            card_id: p.card_id,
            summary_plain: p.summary_plain,
            checklist: p.checklist,
            expected_revision: p.expected_revision,
        })
        .await
    }

    #[tool(description = "7. List, create, claim, or resolve issues (human retest verification remains L3 UI-only).")]
    async fn manage_issues(&self, Parameters(p): Parameters<ManageIssuesParams>) -> String {
        match p.action.as_str() {
            "list" => self.dispatch_json(CommandRequest::IssueList { status: p.status }).await,
            "create" => {
                self.dispatch_json(CommandRequest::IssueCreate {
                    title: p.title.unwrap_or_else(|| "未命名问题".to_string()),
                    description: p.description.unwrap_or_default(),
                    target_id: p.target_id,
                    target_inputs: p.target_inputs,
                    page_url: p.page_url,
                    expected_behavior: p.expected_behavior,
                    repro_steps: p.repro_steps,
                    source_card_id: p.source_card_id,
                    source_step: p.source_step,
                    fix_baseline_commit: p.fix_baseline_commit,
                })
                .await
            }
            "claim" => {
                self.dispatch_json(CommandRequest::IssueClaim {
                    issue_id: p.issue_id.unwrap_or_default(),
                    agent_id: p.agent_id,
                })
                .await
            }
            "resolve" => {
                self.dispatch_json(CommandRequest::IssueResolve {
                    issue_id: p.issue_id.unwrap_or_default(),
                    fix_summary_plain: p.fix_summary_plain.unwrap_or_default(),
                    knowledge_note: p.knowledge_note,
                    agent_id: p.agent_id,
                })
                .await
            }
            other => self.invalid_action_envelope(
                "manage_issues",
                ErrorCode::InvalidParams,
                format!(
                    "Unsupported manage_issues action '{other}'. Allowed: list, create, claim, resolve."
                ),
                "请传入合法的 action：list、create、claim 或 resolve（复测关闭问题仅限人类 L3 桌面端确认）。",
            ),
        }
    }

    #[tool(description = "8. Sync project docs, requirements, knowledge notes, or run.json manifest (constitution and .env are read-only).")]
    async fn sync_project_assets(&self, Parameters(p): Parameters<SyncAssetsParams>) -> String {
        self.dispatch_json(CommandRequest::AssetUpsert {
            asset_type: p.asset_type,
            id: p.id,
            title: p.title,
            content: p.content,
            expected_sha256: p.expected_sha256,
        })
        .await
    }

    #[tool(description = "9. Inspect shadow VCS status or create a checkpoint before major edits (restore is L3 human-only).")]
    async fn vcs_checkpoint(&self, Parameters(p): Parameters<VcsCheckpointParams>) -> String {
        match p.action.as_str() {
            "status" => self.dispatch_json(CommandRequest::VcsCheckpointStatus).await,
            "create" => {
                self.dispatch_json(CommandRequest::VcsCheckpointCreate {
                    note: p.note.unwrap_or_else(|| "Agent checkpoint".to_string()),
                })
                .await
            }
            other => self.invalid_action_envelope(
                "vcs_checkpoint",
                ErrorCode::InvalidParams,
                format!("Unsupported vcs_checkpoint action '{other}'. Allowed: status, create."),
                "请传入合法的 action：status 或 create（检查点回滚仅限人类 L3 操作）。",
            ),
        }
    }

    #[tool(description = "10. Prepare offline delivery package manifests and configurations (`release.export` remains L3 human-only; check `remote_deploy_summary` in `get_project_brief` for secret-brokered remote deployment via `wpmmcc-dev remote`).")]
    async fn prepare_release_artifacts(&self, Parameters(p): Parameters<PrepareReleaseParams>) -> String {
        self.dispatch_json(CommandRequest::ReleasePrepare {
            version: p.version,
            strict: p.strict,
        })
        .await
    }

    #[tool(description = "11. Inspect, wait (<= 45s), or cancel an in-flight long-running operation returned with pending=true (`get`, `wait`, or `cancel`).")]
    async fn manage_operation(&self, Parameters(p): Parameters<ManageOperationParams>) -> String {
        match p.action.trim() {
            "get" | "wait" | "cancel" => {
                self.dispatch_json(CommandRequest::ManageOperation {
                    action: p.action.trim().to_string(),
                    operation_id: p.operation_id,
                    wait_ms: p.wait_ms.map(|ms| ms.min(MCP_BOUNDED_WAIT_MS)),
                })
                .await
            }
            other => self.invalid_action_envelope(
                "manage_operation",
                ErrorCode::InvalidParams,
                format!(
                    "Unsupported manage_operation action '{other}'. Allowed: get, wait, cancel."
                ),
                "请传入合法的 action：get、wait（最多 45000ms）或 cancel。",
            ),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for WpmmccMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(format!(
                "wpmmcc-dev MCP Server (contract v{MCP_CONTRACT_VERSION}): call get_project_brief first. \
                 Read associated_resources in get_project_brief for template/container/server narrow projections (IDs only; never invent). \
                 Inspect preview_telemetry in get_project_brief or env_control(status) for browser console/error/fetch telemetry; \
                 use your external browser MCP (Playwright / Chrome DevTools) for interactive DOM verification (wpmmcc-dev has no built-in CDP). \
                 If a long-running tool returns pending=true with operation_id, call manage_operation(action=\"wait\"|\"get\"|\"cancel\", operation_id=...). \
                 Check remote_deploy_summary in get_project_brief: use `wpmmcc-dev remote probe|logs|plan propose|deploy` CLI via UI-brokered Vault credentials/tickets (zero plaintext secrets). \
                 High-risk L3 actions remain human-only."
            ))
    }
}

fn default_true() -> bool {
    true
}

fn default_upsert() -> String {
    "upsert".to_string()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = McpCli::parse();
    let profile_cfg = ProfileConfig::resolve(cli.profile.as_deref());

    if cli.self_check {
        let tools: Vec<String> = WpmmccMcpServer::tool_router()
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        let l3_exposed = wpmmcc_protocol::ALL_COMMAND_DESCRIPTORS.iter().any(|d| {
            d.permission == wpmmcc_protocol::PermissionLevel::L3HumanOnly
                && (d.mcp_tool_name.is_some() || tools.iter().any(|t| t == d.command_id))
        });
        println!(
            "{}",
            serde_json::json!({
                "ok": tools.len() == 11 && !l3_exposed,
                "mcp_contract_version": MCP_CONTRACT_VERSION,
                "profile": profile_cfg.profile_name,
                "tool_count": tools.len(),
                "tools": tools,
                "l3_exposed": l3_exposed
            })
        );
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter("info")
        .init();

    let project_dir = cli
        .project_dir
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let executor = match OwnerClient::connect_or_spawn(&profile_cfg, None, None).await {
        Ok(client) => BusExecutor::Remote(Arc::new(tokio::sync::RwLock::new(client))),
        Err(err) => {
            tracing::error!(
                error_code = ?err.code,
                message = %err.message,
                hint = %err.hint,
                "Failed to connect to single runtime execution owner; failing all MCP tool calls closed without local CommandBus fallback"
            );
            BusExecutor::Unavailable(err)
        }
    };

    let server = WpmmccMcpServer::with_executor(executor, project_dir);

    let running = server.serve(stdio()).await?;
    running.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use wpmmcc_protocol::{ALL_COMMAND_DESCRIPTORS, PermissionLevel};

    #[test]
    fn mcp_registers_exactly_eleven_tools_and_zero_l3_tools() {
        let profile = ProfileConfig::resolve_with_home(&std::env::temp_dir(), Some("mcp-audit"));
        let server = WpmmccMcpServer::new(CommandBus::new(profile), std::env::temp_dir());

        let registered: BTreeSet<String> = server
            .tool_router
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();

        let expected: BTreeSet<String> = [
            "get_project_brief",
            "manage_spec",
            "request_user_decision",
            "env_control",
            "update_board_card",
            "submit_for_testing",
            "manage_issues",
            "sync_project_assets",
            "vcs_checkpoint",
            "prepare_release_artifacts",
            "manage_operation",
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();

        assert_eq!(registered.len(), 11);
        assert_eq!(registered, expected);

        for desc in ALL_COMMAND_DESCRIPTORS {
            if desc.permission == PermissionLevel::L3HumanOnly {
                assert!(desc.mcp_tool_name.is_none());
                assert!(!registered.contains(desc.command_id));
            }
        }

        let forbidden_keywords = [
            "freeze", "secret", "trigger", "export", "delete", "restore", "verify", "complete",
            "install", "uninstall",
        ];
        for tool in &registered {
            for kw in forbidden_keywords {
                assert!(
                    !tool.contains(kw),
                    "Registered MCP tool `{tool}` contains forbidden L3 keyword `{kw}`"
                );
            }
        }
    }

    #[tokio::test]
    async fn mcp_manage_issues_supports_claim_action_and_enforces_lock() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-claim-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("mcp-claim"));
        let bus = CommandBus::new(profile);
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "MCP Claim Demo".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);

        let server_a = WpmmccMcpServer::new(bus.clone(), proj.clone());
        let server_b = WpmmccMcpServer::new(bus, proj);
        let mut t_inputs = BTreeMap::new();
        t_inputs.insert("env".to_string(), "staging".to_string());
        let created_raw = server_a
            .manage_issues(Parameters(ManageIssuesParams {
                action: "create".into(),
                status: None,
                issue_id: None,
                agent_id: None,
                title: Some("Broken build".into()),
                description: Some("Fix cargo build".into()),
                target_id: Some("TASK-1".into()),
                target_inputs: t_inputs,
                page_url: Some("http://127.0.0.1:18310/".into()),
                expected_behavior: Some("Should compile".into()),
                repro_steps: Some("Run cargo build".into()),
                fix_summary_plain: None,
                knowledge_note: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            }))
            .await;
        let created: serde_json::Value = serde_json::from_str(&created_raw).unwrap();
        assert_eq!(created["ok"], true);
        assert_eq!(created["data"]["target_id"], "TASK-1");
        assert_eq!(created["data"]["target_inputs"]["env"], "staging");
        let issue_id = created["data"]["issue_id"].as_str().unwrap().to_string();

        let claim1_raw = server_a
            .manage_issues(Parameters(ManageIssuesParams {
                action: "claim".into(),
                status: None,
                issue_id: Some(issue_id.clone()),
                agent_id: Some("agent-alpha".into()),
                title: None,
                description: None,
                target_id: None,
                target_inputs: BTreeMap::new(),
                page_url: None,
                expected_behavior: None,
                repro_steps: None,
                fix_summary_plain: None,
                knowledge_note: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            }))
            .await;
        let claim1: serde_json::Value = serde_json::from_str(&claim1_raw).unwrap();
        assert_eq!(claim1["ok"], true);
        assert_eq!(claim1["data"]["status"], "in_progress");
        assert_eq!(claim1["data"]["claimed_session_id"], server_a.session_id());
        let short_a: String = server_a.session_id().chars().take(12).collect();
        assert_eq!(
            claim1["data"]["claimed_by"],
            format!("agent-alpha [{short_a}]")
        );

        // N-01: distinct session MUST NOT hijack claim even if spoofing the same agent_id label!
        let claim2_raw = server_b
            .manage_issues(Parameters(ManageIssuesParams {
                action: "claim".into(),
                status: None,
                issue_id: Some(issue_id),
                agent_id: Some("agent-alpha".into()),
                title: None,
                description: None,
                target_id: None,
                target_inputs: BTreeMap::new(),
                page_url: None,
                expected_behavior: None,
                repro_steps: None,
                fix_summary_plain: None,
                knowledge_note: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            }))
            .await;
        let claim2: serde_json::Value = serde_json::from_str(&claim2_raw).unwrap();
        assert_eq!(claim2["ok"], false);
        assert_eq!(claim2["error"]["code"], "LEASE_CONFLICT");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn mcp_dual_servers_have_distinct_session_ids_and_block_cross_session_hijack() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-dual-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("mcp-dual"));
        let bus = CommandBus::new(profile);
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Dual MCP".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);

        let srv_a = WpmmccMcpServer::new(bus.clone(), proj.clone());
        let srv_b = WpmmccMcpServer::new(bus, proj);
        assert!(!srv_a.session_id().is_empty());
        assert!(!srv_b.session_id().is_empty());
        assert_ne!(srv_a.session_id(), srv_b.session_id());

        let created_raw = srv_a
            .manage_issues(Parameters(ManageIssuesParams {
                action: "create".into(),
                status: None,
                issue_id: None,
                agent_id: None,
                title: Some("Race bug".into()),
                description: Some("Two sessions".into()),
                target_id: None,
                target_inputs: BTreeMap::new(),
                page_url: None,
                expected_behavior: None,
                repro_steps: None,
                fix_summary_plain: None,
                knowledge_note: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            }))
            .await;
        let created: serde_json::Value = serde_json::from_str(&created_raw).unwrap();
        let issue_id = created["data"]["issue_id"].as_str().unwrap().to_string();

        // srv_a claims without explicit agent_id -> defaults to srv_a's unique session_id!
        let claim_a_raw = srv_a
            .manage_issues(Parameters(ManageIssuesParams {
                action: "claim".into(),
                status: None,
                issue_id: Some(issue_id.clone()),
                agent_id: None,
                title: None,
                description: None,
                target_id: None,
                target_inputs: BTreeMap::new(),
                page_url: None,
                expected_behavior: None,
                repro_steps: None,
                fix_summary_plain: None,
                knowledge_note: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            }))
            .await;
        let claim_a: serde_json::Value = serde_json::from_str(&claim_a_raw).unwrap();
        assert_eq!(claim_a["ok"], true);
        assert_eq!(claim_a["data"]["claimed_by"], srv_a.session_id());
        assert_eq!(claim_a["data"]["claimed_session_id"], srv_a.session_id());

        // srv_b without explicit agent_id MUST NOT hijack claim or resolve!
        let hijack_resolve_raw = srv_b
            .manage_issues(Parameters(ManageIssuesParams {
                action: "resolve".into(),
                status: None,
                issue_id: Some(issue_id.clone()),
                agent_id: None,
                title: None,
                description: None,
                target_id: None,
                target_inputs: BTreeMap::new(),
                page_url: None,
                expected_behavior: None,
                repro_steps: None,
                fix_summary_plain: Some("Unauthorized fix".into()),
                knowledge_note: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            }))
            .await;
        let hijack_resolve: serde_json::Value = serde_json::from_str(&hijack_resolve_raw).unwrap();
        assert_eq!(hijack_resolve["ok"], false);
        assert_eq!(hijack_resolve["error"]["code"], "LEASE_CONFLICT");

        // srv_a resolves cleanly
        let ok_resolve_raw = srv_a
            .manage_issues(Parameters(ManageIssuesParams {
                action: "resolve".into(),
                status: None,
                issue_id: Some(issue_id),
                agent_id: None,
                title: None,
                description: None,
                target_id: None,
                target_inputs: BTreeMap::new(),
                page_url: None,
                expected_behavior: None,
                repro_steps: None,
                fix_summary_plain: Some("Fixed by owner session".into()),
                knowledge_note: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            }))
            .await;
        let ok_resolve: serde_json::Value = serde_json::from_str(&ok_resolve_raw).unwrap();
        assert_eq!(ok_resolve["ok"], true);
        assert_eq!(ok_resolve["data"]["status"], "ready_for_retest");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn mcp_update_board_card_preserves_title_column_and_checks_submit_revision() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-board-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("mcp-board"));
        let bus = CommandBus::new(profile);
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "MCP Board Demo".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);

        let srv = WpmmccMcpServer::new(bus, proj);

        // Brand-new card succeeds without expected_revision
        let c1_raw = srv
            .update_board_card(Parameters(BoardCardParams {
                action: "upsert".into(),
                card_id: Some("TASK-KEEP".into()),
                title: Some("Original Title".into()),
                column: Some(BoardColumn::Doing),
                note: Some("Step 1".into()),
                expected_revision: None,
                claimed_by: None,
            }))
            .await;
        let c1: serde_json::Value = serde_json::from_str(&c1_raw).unwrap();
        assert_eq!(c1["ok"], true);
        assert_eq!(c1["data"]["revision"], 1);

        // Partial update omitting title & column MUST preserve existing title & column!
        let c2_raw = srv
            .update_board_card(Parameters(BoardCardParams {
                action: "upsert".into(),
                card_id: Some("TASK-KEEP".into()),
                title: None,
                column: None,
                note: Some("Updated note only".into()),
                expected_revision: Some(1),
                claimed_by: None,
            }))
            .await;
        let c2: serde_json::Value = serde_json::from_str(&c2_raw).unwrap();
        assert_eq!(c2["ok"], true, "partial update failed: {c2}");
        assert_eq!(c2["data"]["title"], "Original Title");
        assert_eq!(c2["data"]["column"], "doing");
        assert_eq!(c2["data"]["note"], "Updated note only");
        assert_eq!(c2["data"]["revision"], 2);

        // Submit for testing with wrong expected_revision MUST be rejected
        let bad_sub_raw = srv
            .submit_for_testing(Parameters(SubmitTestingParams {
                card_id: "TASK-KEEP".into(),
                summary_plain: "Ready".into(),
                checklist: vec![],
                expected_revision: Some(1),
            }))
            .await;
        let bad_sub: serde_json::Value = serde_json::from_str(&bad_sub_raw).unwrap();
        assert_eq!(bad_sub["ok"], false);
        assert_eq!(bad_sub["error"]["code"], "VERSION_CONFLICT");

        // Submit for testing with matching expected_revision succeeds
        let ok_sub_raw = srv
            .submit_for_testing(Parameters(SubmitTestingParams {
                card_id: "TASK-KEEP".into(),
                summary_plain: "Ready".into(),
                checklist: vec![],
                expected_revision: Some(2),
            }))
            .await;
        let ok_sub: serde_json::Value = serde_json::from_str(&ok_sub_raw).unwrap();
        assert_eq!(ok_sub["ok"], true);
        assert_eq!(ok_sub["data"]["column"], "testing");
        assert_eq!(ok_sub["data"]["revision"], 3);

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn sa06_mcp_unsupported_actions_return_canonical_command_envelope() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-sa06-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("mcp-sa06"));
        let bus = CommandBus::new(profile);
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "SA06 MCP".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let expected_pid = init.project_id.clone();

        let srv = WpmmccMcpServer::new(bus, proj);

        let spec_raw = srv
            .manage_spec(Parameters(ManageSpecParams {
                action: "freeze".into(),
                title: None,
                summary_plain: None,
                acceptance_criteria: None,
                impacted_specs: vec![],
            }))
            .await;
        let board_raw = srv
            .update_board_card(Parameters(BoardCardParams {
                action: "delete".into(),
                card_id: Some("TASK-1".into()),
                title: None,
                column: None,
                note: None,
                expected_revision: None,
                claimed_by: None,
            }))
            .await;
        let issue_raw = srv
            .manage_issues(Parameters(ManageIssuesParams {
                action: "verify".into(),
                status: None,
                issue_id: None,
                agent_id: None,
                title: None,
                description: None,
                target_id: None,
                target_inputs: BTreeMap::new(),
                page_url: None,
                expected_behavior: None,
                repro_steps: None,
                fix_summary_plain: None,
                knowledge_note: None,
                source_card_id: None,
                source_step: None,
                fix_baseline_commit: None,
            }))
            .await;
        let vcs_raw = srv
            .vcs_checkpoint(Parameters(VcsCheckpointParams {
                action: "restore".into(),
                note: None,
            }))
            .await;

        for (raw, expected_cmd, bad_action) in [
            (spec_raw, "manage_spec", "freeze"),
            (board_raw, "update_board_card", "delete"),
            (issue_raw, "manage_issues", "verify"),
            (vcs_raw, "vcs_checkpoint", "restore"),
        ] {
            let env: CommandEnvelope<serde_json::Value> = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("not a canonical CommandEnvelope ({expected_cmd}): {e}\nraw={raw}"));
            assert_eq!(env.protocol_version, wpmmcc_protocol::PROTOCOL_VERSION);
            assert!(!env.ok);
            assert_eq!(env.command_id, expected_cmd);
            assert_eq!(env.project_id, expected_pid);
            assert!(env.data.is_none());
            let err = env.error.expect("canonical CommandError must be present");
            assert_eq!(err.code, ErrorCode::InvalidParams);
            assert!(err.message.contains(bad_action));
            assert!(!err.hint.is_empty());
            assert!(!err.retryable);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mcp_tool_descriptions_and_instructions_omit_retired_remote_deploy_promises() {
        let profile = ProfileConfig::resolve_with_home(&std::env::temp_dir(), Some("mcp-desc-audit"));
        let server = WpmmccMcpServer::new(CommandBus::new(profile), std::env::temp_dir());

        let forbidden_phrases = [
            "deployment trigger",
            "deploy trigger",
            "release.trigger",
            "release trigger",
        ];

        let instructions = server
            .get_info()
            .instructions
            .unwrap_or_default()
            .to_lowercase();
        for phrase in forbidden_phrases {
            assert!(
                !instructions.contains(phrase),
                "MCP server instructions contain retired phrase `{phrase}`: {instructions}"
            );
        }
        assert!(instructions.contains("remote_deploy_summary"));
        assert!(instructions.contains("wpmmcc-dev remote"));

        let tools = server.tool_router.list_all();
        assert_eq!(tools.len(), 11);
        let mut saw_prepare_release = false;
        for tool in tools {
            let desc = tool.description.as_deref().unwrap_or("").to_lowercase();
            for phrase in forbidden_phrases {
                assert!(
                    !desc.contains(phrase),
                    "MCP tool `{}` description contains retired phrase `{phrase}`: {desc}",
                    tool.name
                );
            }
            if tool.name == "prepare_release_artifacts" {
                saw_prepare_release = true;
                assert!(desc.contains("release.export"));
                assert!(desc.contains("l3 human-only"));
                assert!(desc.contains("remote_deploy_summary"));
                assert!(desc.contains("wpmmcc-dev remote"));
                assert!(!desc.contains("trigger"));
            }
        }
        assert!(saw_prepare_release);
    }

    #[tokio::test]
    async fn mcp_fails_closed_with_owner_unavailable_when_owner_lock_held_and_dead() {
        use wpmmcc_core_bus::daemon::{DaemonInfo, write_daemon_info_atomic};
        use wpmmcc_core_bus::owner::OwnerLockGuard;

        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-owner-unavail-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("mcp-locked"));
        profile.ensure_dirs().unwrap();

        let guard = OwnerLockGuard::try_acquire(&profile.owner_lock_file).unwrap();
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        write_daemon_info_atomic(
            &profile.daemon_file,
            &DaemonInfo {
                pid: 999_999,
                profile: profile.profile_name.clone(),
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

        let err = OwnerClient::connect_or_spawn(&profile, None, None)
            .await
            .err()
            .expect("must fail closed with OwnerUnavailable");
        assert_eq!(err.code, ErrorCode::OwnerUnavailable);

        let srv = WpmmccMcpServer::with_executor(BusExecutor::Unavailable(err), proj);
        let raw = srv
            .get_project_brief(Parameters(BriefParams {
                include_standards: true,
                include_open_issues: true,
                include_associated_resources: true,
            }))
            .await;
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["code"], "OWNER_UNAVAILABLE");

        drop(guard);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn mcp_remote_executor_reconnects_after_owner_replacement_and_never_retries_mutations_or_bypasses_lock() {
        use wpmmcc_core_bus::daemon::{DaemonInfo, write_daemon_info_atomic};
        use wpmmcc_core_bus::owner::{OwnerLockGuard, OwnerServer};

        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-reconnect-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();

        let profile = ProfileConfig::resolve_with_home(&root, Some("mcp-reconnect"));
        profile.ensure_dirs().unwrap();
        let bus = CommandBus::new(profile.clone());
        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "McpReconnect".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok, "init failed: {:?}", init.error);
        drop(bus);

        // 1. Start Owner #1 and attach BusExecutor::Remote
        let mut owner1 = OwnerServer::start(profile.clone(), None).unwrap();
        let client1 = OwnerClient::connect_existing(&profile, None).await.unwrap();
        let srv = WpmmccMcpServer::with_executor(
            BusExecutor::Remote(Arc::new(tokio::sync::RwLock::new(client1))),
            proj.clone(),
        );

        let brief1_raw = srv
            .get_project_brief(Parameters(BriefParams {
                include_standards: true,
                include_open_issues: true,
                include_associated_resources: true,
            }))
            .await;
        let brief1: serde_json::Value = serde_json::from_str(&brief1_raw).unwrap();
        assert_eq!(brief1["ok"], true, "brief1 failed: {brief1}");

        // 2. Simulate Desktop idle handoff: shut down Owner #1 and start Owner #2
        owner1.shutdown().await;
        let mut owner2 = OwnerServer::start(profile.clone(), Some("ui-sec".into())).unwrap();

        // 3. PureRead tool auto-reconnects to Owner #2 and succeeds
        let brief2_raw = srv
            .get_project_brief(Parameters(BriefParams {
                include_standards: true,
                include_open_issues: true,
                include_associated_resources: true,
            }))
            .await;
        let brief2: serde_json::Value = serde_json::from_str(&brief2_raw).unwrap();
        assert_eq!(brief2["ok"], true, "PureRead must auto-reconnect: {brief2}");

        // 4. Replace Owner #2 with Owner #3, then invoke a mutating tool:
        //    must refresh client to Owner #3 but MUST NOT auto-retry the mutation.
        owner2.shutdown().await;
        let mut owner3 = OwnerServer::start(profile.clone(), Some("ui-sec-3".into())).unwrap();

        let mut_raw = srv
            .update_board_card(Parameters(BoardCardParams {
                action: "upsert".into(),
                card_id: Some("TASK-NO-RETRY".into()),
                title: Some("Should not auto-retry".into()),
                column: Some(BoardColumn::Doing),
                note: None,
                expected_revision: None,
                claimed_by: None,
            }))
            .await;
        let mut_val: serde_json::Value = serde_json::from_str(&mut_raw).unwrap();
        assert_eq!(mut_val["ok"], false);
        assert_eq!(mut_val["error"]["code"], "OWNER_UNAVAILABLE");

        // Verify TASK-NO-RETRY was NOT created on Owner #3
        let list_raw = srv
            .update_board_card(Parameters(BoardCardParams {
                action: "list".into(),
                card_id: None,
                title: None,
                column: None,
                note: None,
                expected_revision: None,
                claimed_by: None,
            }))
            .await;
        let list_val: serde_json::Value = serde_json::from_str(&list_raw).unwrap();
        assert_eq!(list_val["ok"], true, "refreshed client must work: {list_val}");
        let cards = list_val["data"]["cards"].as_array().unwrap();
        assert!(
            !cards.iter().any(|c| c["card_id"] == "TASK-NO-RETRY"),
            "mutating command must never be auto-retried on reconnect: {list_val}"
        );

        // 5. Shut down Owner #3, hold owner.lock with dead daemon.json -> must still fail closed
        owner3.shutdown().await;
        let guard = OwnerLockGuard::try_acquire(&profile.owner_lock_file).unwrap();
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        write_daemon_info_atomic(
            &profile.daemon_file,
            &DaemonInfo {
                pid: 999_999,
                profile: profile.profile_name.clone(),
                instance_id: "own_dead_reconnect".into(),
                protocol_version: wpmmcc_protocol::PROTOCOL_VERSION.into(),
                min_supported_version: wpmmcc_protocol::MIN_SUPPORTED_PROTOCOL_VERSION.into(),
                listen_addr: dead_addr.to_string(),
                token: "dead-tok".into(),
                epoch: "ep-dead".into(),
                started_at: "2026-12-01T00:00:00Z".into(),
            },
        )
        .unwrap();

        let locked_raw = srv
            .get_project_brief(Parameters(BriefParams {
                include_standards: true,
                include_open_issues: true,
                include_associated_resources: true,
            }))
            .await;
        let locked_val: serde_json::Value = serde_json::from_str(&locked_raw).unwrap();
        assert_eq!(locked_val["ok"], false);
        assert_eq!(locked_val["error"]["code"], "OWNER_UNAVAILABLE");

        drop(guard);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn wave2_mcp_manage_operation_get_wait_cancel_and_cross_project_jail() {
        use wpmmcc_core_bus::owner::OwnerServer;

        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-op-jail-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let proj_a = root.join("proj-a");
        let proj_b = root.join("proj-b");
        fs::create_dir_all(&root).unwrap();

        let profile = ProfileConfig::resolve_with_home(&root, Some("mcp-op-jail"));
        profile.ensure_dirs().unwrap();
        let mut owner = OwnerServer::start(profile.clone(), Some("ui-op".into())).unwrap();
        let client = OwnerClient::connect_existing(&profile, Some("ui-op"))
            .await
            .unwrap();

        for (dir, name) in [(&proj_a, "OpProjA"), (&proj_b, "OpProjB")] {
            let init = client
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: wpmmcc_protocol::ProjectProfile::Script,
                        overwrite: false,
                    },
                )
                .await
                .unwrap();
            assert!(init.ok, "init failed: {:?}", init.error);
        }

        // Create one operation on proj_a and one on proj_b via OwnerServer
        let idem_a = format!("op_a_{}", uuid::Uuid::new_v4().simple());
        let idem_b = format!("op_b_{}", uuid::Uuid::new_v4().simple());
        assert!(
            client
                .dispatch_with_idempotency(
                    &CallerContext::HumanUi,
                    Some(&proj_a),
                    CommandRequest::BoardUpsert {
                        card_id: Some("TASK-A".into()),
                        title: "Card A".into(),
                        column: BoardColumn::Todo,
                        note: None,
                        expected_revision: None,
                        claimed_by: None,
                    },
                    Some(&idem_a),
                )
                .await
                .unwrap()
                .envelope
                .ok
        );
        assert!(
            client
                .dispatch_with_idempotency(
                    &CallerContext::HumanUi,
                    Some(&proj_b),
                    CommandRequest::BoardUpsert {
                        card_id: Some("TASK-B".into()),
                        title: "Card B".into(),
                        column: BoardColumn::Todo,
                        note: None,
                        expected_revision: None,
                        claimed_by: None,
                    },
                    Some(&idem_b),
                )
                .await
                .unwrap()
                .envelope
                .ok
        );

        let op_a = client
            .get_operation_by_idempotency_key(&idem_a)
            .await
            .unwrap()
            .expect("op_a must exist");
        let op_b = client
            .get_operation_by_idempotency_key(&idem_b)
            .await
            .unwrap()
            .expect("op_b must exist");

        let mcp_client = OwnerClient::connect_existing(&profile, None).await.unwrap();
        let srv_a = WpmmccMcpServer::with_executor(
            BusExecutor::Remote(Arc::new(tokio::sync::RwLock::new(mcp_client))),
            proj_a.clone(),
        );

        // Same-project get & wait succeed
        let get_a_raw = srv_a
            .manage_operation(Parameters(ManageOperationParams {
                action: "get".into(),
                operation_id: op_a.operation_id.clone(),
                wait_ms: None,
            }))
            .await;
        let get_a: serde_json::Value = serde_json::from_str(&get_a_raw).unwrap();
        assert_eq!(get_a["ok"], true, "get_a failed: {get_a}");
        assert_eq!(get_a["data"]["operation"]["operation_id"], op_a.operation_id);

        let wait_a_raw = srv_a
            .manage_operation(Parameters(ManageOperationParams {
                action: "wait".into(),
                operation_id: op_a.operation_id.clone(),
                wait_ms: Some(1_000),
            }))
            .await;
        let wait_a: serde_json::Value = serde_json::from_str(&wait_a_raw).unwrap();
        assert_eq!(wait_a["ok"], true, "wait_a failed: {wait_a}");
        assert_eq!(wait_a["data"]["completed"], true);

        // Cross-project operation MUST be rejected by MCP cwd jail!
        let cross_raw = srv_a
            .manage_operation(Parameters(ManageOperationParams {
                action: "get".into(),
                operation_id: op_b.operation_id.clone(),
                wait_ms: None,
            }))
            .await;
        let cross: serde_json::Value = serde_json::from_str(&cross_raw).unwrap();
        assert_eq!(cross["ok"], false);
        assert_eq!(cross["error"]["code"], "AUTH_SCOPE_VIOLATION");

        // Invalid action returns canonical CommandEnvelope
        let bad_raw = srv_a
            .manage_operation(Parameters(ManageOperationParams {
                action: "destroy".into(),
                operation_id: op_a.operation_id,
                wait_ms: None,
            }))
            .await;
        let bad: serde_json::Value = serde_json::from_str(&bad_raw).unwrap();
        assert_eq!(bad["ok"], false);
        assert_eq!(bad["error"]["code"], "INVALID_PARAMS");

        owner.shutdown().await;
        let _ = fs::remove_dir_all(&root);
    }

    /// T10 · wrong-window / cross-project scope: MCP session bound to project A must not
    /// dispatch against project B's directory (AUTH_SCOPE_VIOLATION). Complements the
    /// manage_operation operation-id jail above; does not add MCP tools.
    #[tokio::test]
    async fn t10_mcp_wrong_window_rejects_cross_project_dir() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-t10-window-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let proj_a = root.join("proj-a");
        let proj_b = root.join("proj-b");
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("mcp-t10-window"));
        let bus = CommandBus::new(profile);

        let mut pids = Vec::new();
        for (dir, name) in [(&proj_a, "T10WinA"), (&proj_b, "T10WinB")] {
            let init = bus
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectInit {
                        dir: dir.to_string_lossy().to_string(),
                        name: name.into(),
                        profile: wpmmcc_protocol::ProjectProfile::Script,
                        overwrite: false,
                    },
                )
                .await;
            assert!(init.ok, "init {name} failed: {:?}", init.error);
            pids.push(init.project_id.expect("project_id"));
        }
        let pid_a = &pids[0];

        // Same-window brief via MCP server bound to A succeeds.
        let srv_a = WpmmccMcpServer::new(bus.clone(), proj_a.clone());
        assert_eq!(srv_a.session_project_id().as_deref(), Some(pid_a.as_str()));
        let brief_raw = srv_a
            .get_project_brief(Parameters(BriefParams {
                include_standards: false,
                include_open_issues: false,
                include_associated_resources: true,
            }))
            .await;
        let brief: serde_json::Value = serde_json::from_str(&brief_raw).unwrap();
        assert_eq!(brief["ok"], true, "same-window brief failed: {brief}");
        assert_eq!(brief["project_id"], *pid_a);

        // Wrong window: session locked to A, cwd/project_dir is B → AUTH_SCOPE_VIOLATION.
        let mcp_a = CallerContext::AgentMcp {
            session_project_id: Some(pid_a.clone()),
            session_id: "t10-wrong-window".into(),
        };
        let cross = bus
            .dispatch(
                &mcp_a,
                Some(&proj_b),
                CommandRequest::BriefGet {
                    include_standards: false,
                    include_open_issues: false,
                    include_associated_resources: true,
                },
            )
            .await;
        assert!(!cross.ok, "wrong-window brief must fail: {cross:?}");
        let err = cross.error.expect("CommandError");
        assert_eq!(err.code, ErrorCode::AuthScopeViolation);
        assert!(
            err.message.contains("跨项目") || err.message.contains("不一致"),
            "unexpected message: {}",
            err.message
        );

        // Board write against B under A's session must also fail closed.
        let board_cross = bus
            .dispatch(
                &mcp_a,
                Some(&proj_b),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-EVIL".into()),
                    title: "should not land in B".into(),
                    column: BoardColumn::Todo,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await;
        assert!(!board_cross.ok);
        assert_eq!(
            board_cross.error.expect("err").code,
            ErrorCode::AuthScopeViolation
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn wave2_mcp_b3_untrusted_project_blocks_env_control_and_allows_after_trust() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-b3-trust-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let proj = root.join("proj");
        fs::create_dir_all(&home).unwrap();
        let profile = ProfileConfig::resolve_with_home(&home, Some("mcp-b3"));
        let bus = CommandBus::new(profile);

        let init = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Untrusted MCP".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await;
        assert!(init.ok);
        let pid = init.project_id.unwrap();

        // Mark project untrusted (simulating external opened_existing / template_import / p2p_sync)
        let untrust = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectSetExecTrusted {
                    project_id: pid.clone(),
                    trusted: false,
                    release_quarantine: false,
                },
            )
            .await;
        assert!(untrust.ok);

        let srv = WpmmccMcpServer::new(bus.clone(), proj.clone());
        let blocked_raw = srv
            .env_control(Parameters(EnvControlParams {
                target_service: None,
                action: EnvAction::Up,
                command: None,
            }))
            .await;
        let blocked: serde_json::Value = serde_json::from_str(&blocked_raw).unwrap();
        assert_eq!(blocked["ok"], false);
        assert_eq!(blocked["error"]["code"], "UNTRUSTED_PROJECT");

        // After human marks trusted, env_control(status) works and Up is no longer blocked by trust gate
        let trust = bus
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectSetExecTrusted {
                    project_id: pid,
                    trusted: true,
                    release_quarantine: false,
                },
            )
            .await;
        assert!(trust.ok);

        let status_raw = srv
            .env_control(Parameters(EnvControlParams {
                target_service: None,
                action: EnvAction::Status,
                command: None,
            }))
            .await;
        let status: serde_json::Value = serde_json::from_str(&status_raw).unwrap();
        assert_eq!(status["ok"], true, "status after trust failed: {status}");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn wave2_mcp_a6_bounded_wait_returns_pending_and_completes_via_manage_operation() {
        use wpmmcc_core_bus::owner::OwnerServer;

        let root = std::env::temp_dir().join(format!(
            "wpmmcc-mcp-a6-wait-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let proj = root.join("proj");
        fs::create_dir_all(&root).unwrap();
        let profile = ProfileConfig::resolve_with_home(&root, Some("mcp-a6"));
        profile.ensure_dirs().unwrap();
        let mut owner = OwnerServer::start(profile.clone(), Some("ui-a6".into())).unwrap();
        let ui_client = OwnerClient::connect_existing(&profile, Some("ui-a6"))
            .await
            .unwrap();

        let init = ui_client
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "SlowExec".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(init.ok);

        let mcp_client = OwnerClient::connect_existing(&profile, None).await.unwrap();
        let srv = WpmmccMcpServer::with_executor(
            BusExecutor::Remote(Arc::new(tokio::sync::RwLock::new(mcp_client))),
            proj.clone(),
        );

        // Execute a ~700ms allowlisted python3 command with a tiny 120ms bounded wait window
        let slow_raw = srv
            .dispatch_json_with_wait_ms(
                CommandRequest::EnvControl {
                    target_service: None,
                    action: EnvAction::Exec,
                    command: Some("python3 -c 'import time; time.sleep(0.7); print(\"ok\")'".into()),
                },
                120,
            )
            .await;
        let slow: serde_json::Value = serde_json::from_str(&slow_raw).unwrap();
        assert_eq!(slow["ok"], true, "bounded wait must return ok envelope: {slow}");
        if slow["data"]["pending"] == true {
            let op_id = slow["data"]["operation_id"]
                .as_str()
                .expect("pending response must include operation_id")
                .to_string();
            let wait_raw = srv
                .manage_operation(Parameters(ManageOperationParams {
                    action: "wait".into(),
                    operation_id: op_id,
                    wait_ms: Some(10_000),
                }))
                .await;
            let wait_val: serde_json::Value = serde_json::from_str(&wait_raw).unwrap();
            assert_eq!(wait_val["ok"], true, "manage_operation wait failed: {wait_val}");
            assert_eq!(wait_val["data"]["completed"], true);
            assert_eq!(wait_val["data"]["operation"]["state"], "succeeded");
        }

        owner.shutdown().await;
        let _ = fs::remove_dir_all(&root);
    }
}
