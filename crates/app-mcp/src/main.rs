//! Thin `rmcp` MCP Server (`wpmmcc-dev-mcp`) locked to the startup project via `cwd`.
//! Exposes strictly the 10 L0-L2 tools defined in DOC-05 (zero L3 high-risk tools).

use std::fs;
use std::path::PathBuf;

use clap::Parser;
use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
    transport::io::stdio,
};
use serde::Deserialize;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig, sandbox};
use wpmmcc_protocol::{
    AssetType, BoardColumn, ChecklistItem, CommandRequest, DecisionOption, EnvAction, IssueStatus,
    WpmmccProject,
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
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SubmitTestingParams {
    pub card_id: String,
    pub summary_plain: String,
    #[serde(default)]
    pub checklist: Vec<ChecklistItem>,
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
    pub fix_summary_plain: Option<String>,
    pub knowledge_note: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SyncAssetsParams {
    pub asset_type: AssetType,
    pub id: String,
    pub title: String,
    pub content: String,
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
}

#[derive(Clone)]
pub struct WpmmccMcpServer {
    bus: CommandBus,
    project_dir: PathBuf,
    caller: CallerContext,
    tool_router: ToolRouter<Self>,
}

impl WpmmccMcpServer {
    pub fn new(bus: CommandBus, project_dir: PathBuf) -> Self {
        let session_project_id = sandbox::find_project_root(&project_dir)
            .and_then(|root| fs::read_to_string(root.join("wpmmcc.json")).ok())
            .and_then(|raw| serde_json::from_str::<WpmmccProject>(&raw).ok())
            .map(|p| p.project_id);

        Self {
            bus,
            project_dir,
            caller: CallerContext::AgentMcp { session_project_id },
            tool_router: Self::tool_router(),
        }
    }

    async fn dispatch_json(&self, req: CommandRequest) -> String {
        let env = self.bus.dispatch(&self.caller, Some(&self.project_dir), req).await;
        self.bus.notify_daemon_for_envelope(&env).await;
        serde_json::to_string(&env).unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"{e}\"}}"))
    }
}

#[tool_router(router = tool_router)]
impl WpmmccMcpServer {
    #[tool(description = "1. Session start: retrieve project charter, environment status, standards summary, secret key names (never values), and open work counts.")]
    async fn get_project_brief(&self, Parameters(p): Parameters<BriefParams>) -> String {
        self.dispatch_json(CommandRequest::BriefGet {
            include_standards: p.include_standards,
            include_open_issues: p.include_open_issues,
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
            other => serde_json::json!({
                "ok": false,
                "error": format!("Unsupported manage_spec action '{other}'. Allowed: get, propose, list_deltas, propose_delta.")
            })
            .to_string(),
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
            _ => {
                self.dispatch_json(CommandRequest::BoardUpsert {
                    card_id: p.card_id,
                    title: p.title.unwrap_or_else(|| "未命名任务".to_string()),
                    column: p.column.unwrap_or(BoardColumn::Todo),
                    note: p.note,
                })
                .await
            }
        }
    }

    #[tool(description = "6. Submit completed work for user acceptance testing with plain-language checklist steps.")]
    async fn submit_for_testing(&self, Parameters(p): Parameters<SubmitTestingParams>) -> String {
        self.dispatch_json(CommandRequest::TestSubmit {
            card_id: p.card_id,
            summary_plain: p.summary_plain,
            checklist: p.checklist,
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
                })
                .await
            }
            other => serde_json::json!({
                "ok": false,
                "error": format!("Unsupported manage_issues action '{other}'. Allowed: list, create, claim, resolve.")
            })
            .to_string(),
        }
    }

    #[tool(description = "8. Sync project docs, requirements, knowledge notes, or run.json manifest (constitution and .env are read-only).")]
    async fn sync_project_assets(&self, Parameters(p): Parameters<SyncAssetsParams>) -> String {
        self.dispatch_json(CommandRequest::AssetUpsert {
            asset_type: p.asset_type,
            id: p.id,
            title: p.title,
            content: p.content,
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
            other => serde_json::json!({
                "ok": false,
                "error": format!("Unsupported vcs_checkpoint action '{other}'. Allowed: status, create.")
            })
            .to_string(),
        }
    }

    #[tool(description = "10. Prepare delivery package manifests and configurations (export and panel deployment triggers remain L3 human-only).")]
    async fn prepare_release_artifacts(&self, Parameters(p): Parameters<PrepareReleaseParams>) -> String {
        self.dispatch_json(CommandRequest::ReleasePrepare { version: p.version })
            .await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for WpmmccMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(
                "wpmmcc-dev MCP Server: call get_project_brief first. High-risk L3 actions remain human-only.",
            )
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
    let bus = CommandBus::new(profile_cfg.clone());
    let project_dir = cli
        .project_dir
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let server = WpmmccMcpServer::new(bus, project_dir);

    if cli.self_check {
        let tools: Vec<String> = server
            .tool_router
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "profile": profile_cfg.profile_name,
                "tool_count": tools.len(),
                "tools": tools,
                "l3_exposed": false
            })
        );
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter("info")
        .init();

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
    fn mcp_registers_exactly_ten_tools_and_zero_l3_tools() {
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
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect();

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
                },
            )
            .await;
        assert!(init.ok);

        let server = WpmmccMcpServer::new(bus, proj);
        let created_raw = server
            .manage_issues(Parameters(ManageIssuesParams {
                action: "create".into(),
                status: None,
                issue_id: None,
                agent_id: None,
                title: Some("Broken build".into()),
                description: Some("Fix cargo build".into()),
                fix_summary_plain: None,
                knowledge_note: None,
            }))
            .await;
        let created: serde_json::Value = serde_json::from_str(&created_raw).unwrap();
        assert_eq!(created["ok"], true);
        let issue_id = created["data"]["issue_id"].as_str().unwrap().to_string();

        let claim1_raw = server
            .manage_issues(Parameters(ManageIssuesParams {
                action: "claim".into(),
                status: None,
                issue_id: Some(issue_id.clone()),
                agent_id: Some("agent-alpha".into()),
                title: None,
                description: None,
                fix_summary_plain: None,
                knowledge_note: None,
            }))
            .await;
        let claim1: serde_json::Value = serde_json::from_str(&claim1_raw).unwrap();
        assert_eq!(claim1["ok"], true);
        assert_eq!(claim1["data"]["status"], "in_progress");
        assert_eq!(claim1["data"]["claimed_by"], "agent-alpha");

        let claim2_raw = server
            .manage_issues(Parameters(ManageIssuesParams {
                action: "claim".into(),
                status: None,
                issue_id: Some(issue_id),
                agent_id: Some("agent-beta".into()),
                title: None,
                description: None,
                fix_summary_plain: None,
                knowledge_note: None,
            }))
            .await;
        let claim2: serde_json::Value = serde_json::from_str(&claim2_raw).unwrap();
        assert_eq!(claim2["ok"], false);
        assert_eq!(claim2["error"]["code"], "INVALID_PARAMS");

        let _ = fs::remove_dir_all(&root);
    }
}
