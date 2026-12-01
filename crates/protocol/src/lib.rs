//! Pure data contracts, L0-L3 permission labels, and single-source command descriptors
//! shared across `core-bus`, `app-cli`, `app-mcp`, and Tauri desktop (`tauri-specta`).

use std::collections::BTreeMap;
use std::path::{Component, Path};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use specta::Type;

/// Protocol version emitted by every `CommandEnvelope`.
pub const PROTOCOL_VERSION: &str = "1.0";

/// L0-L3 access control tier enforced uniformly by `CommandBus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PermissionLevel {
    /// Read-only query. Safe for UI, CLI, and MCP without interactive confirmation.
    L0Read,
    /// Local soft-governed write inside project sandbox. Allowed for UI, CLI, and MCP.
    L1LocalSoftWrite,
    /// Controlled environment/runtime operation inside project scope. Allowed for UI, CLI, and MCP.
    L2ControlledEnv,
    /// Human-only high-risk action. NEVER exposed in MCP; blocked for non-interactive CLI.
    L3HumanOnly,
}

/// Supported project domain profiles (DOC-04 / DOC-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectProfile {
    Web,
    Script,
    AiLlm,
    App,
    Hardware,
    Monorepo,
}

impl ProjectProfile {
    /// Canonical lowercase slug identifier used in `wpmmcc.json` and `workspace.toml`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Script => "script",
            Self::AiLlm => "ai-llm",
            Self::App => "app",
            Self::Hardware => "hardware",
            Self::Monorepo => "monorepo",
        }
    }
}

/// Lifecycle mode controlling operational guardrails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProjectMode {
    DevLocal,
    ContentLocal,
    DeployProd,
}

/// Standardized machine-readable error codes for frontend i18n and Agent self-healing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    AuthScopeViolation,
    AuthHumanApprovalRequired,
    GuardrailPathOutOfSandbox,
    GuardrailReadOnlyAsset,
    GuardrailSecretDetected,
    ProjectNotFound,
    InvalidParams,
    EnvUnavailable,
    InternalError,
}

/// Non-blocking soft governance warning emitted by `CommandBus` (DOC-01 / DOC-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AdvisoryWarning {
    pub code: String,
    pub message: String,
}

/// Structured command failure payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CommandError {
    pub code: ErrorCode,
    pub message: String,
    pub hint: String,
    pub retryable: bool,
}

/// Execution metadata attached to every response envelope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ResponseMeta {
    pub duration_ms: u32,
    pub truncated: bool,
    pub untrusted_log_excerpt: Option<String>,
    pub full_log_path: Option<String>,
}

/// Unified response envelope returned across Tauri IPC, CLI `--json`, and MCP tools.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CommandEnvelope<T> {
    pub protocol_version: String,
    pub ok: bool,
    pub command_id: String,
    pub project_id: Option<String>,
    pub advisory_warnings: Vec<AdvisoryWarning>,
    pub data: Option<T>,
    pub error: Option<CommandError>,
    pub meta: ResponseMeta,
}

impl<T> CommandEnvelope<T> {
    /// Construct a successful response envelope.
    pub fn success(
        command_id: impl Into<String>,
        project_id: Option<String>,
        data: T,
        advisory_warnings: Vec<AdvisoryWarning>,
        meta: ResponseMeta,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            ok: true,
            command_id: command_id.into(),
            project_id,
            advisory_warnings,
            data: Some(data),
            error: None,
            meta,
        }
    }

    /// Construct a failed response envelope.
    pub fn failure(
        command_id: impl Into<String>,
        project_id: Option<String>,
        error: CommandError,
        meta: ResponseMeta,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION.to_string(),
            ok: false,
            command_id: command_id.into(),
            project_id,
            advisory_warnings: Vec::new(),
            data: None,
            error: Some(error),
            meta,
        }
    }
}

/// Per-disk capacity summary collected by `hw-advisor`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DiskSummary {
    pub name: String,
    pub mount_point: String,
    pub total_gb: f64,
    pub available_gb: f64,
    pub low_space_warning: bool,
}

/// Presence probe result for a host tool or container runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ToolPresence {
    pub name: String,
    pub installed: bool,
    pub resolved_path: Option<String>,
}

/// Active proxy environment variables detected on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProxySummary {
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub no_proxy: Option<String>,
}

/// Detected local GPU or unified-memory compute accelerator (`hw-advisor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GpuSummary {
    pub vendor: String,
    pub name: String,
    pub vram_mb: u32,
    pub unified_memory: bool,
}

/// Complete cross-platform hardware & host system report (`hw-advisor`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct HardwareReport {
    pub os: String,
    pub arch: String,
    pub os_version: String,
    pub hostname: String,
    pub cpu_brand: String,
    pub cpu_physical_cores: u32,
    pub cpu_logical_cores: u32,
    pub ram_total_mb: u32,
    pub ram_available_mb: u32,
    pub disks: Vec<DiskSummary>,
    pub tools: Vec<ToolPresence>,
    pub proxy: ProxySummary,
    #[serde(default)]
    pub gpus: Vec<GpuSummary>,
    #[serde(default)]
    pub wsl2_status: Option<String>,
    pub recommendations: Vec<String>,
}

/// Resolved runtime profile & isolated path summary (`--profile <name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProfileRuntimeInfo {
    pub profile_name: String,
    pub instance_id: String,
    pub data_dir: String,
    pub bin_dir: String,
    pub runtimes_dir: String,
    pub logs_dir: String,
    pub daemon_file: String,
    pub app_version: String,
    #[serde(default)]
    pub default_projects_dir: String,
}

/// Probe result for a single mirror candidate (`runtime-mgr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorProbe {
    pub name: String,
    pub url: String,
    pub ok: bool,
    pub latency_ms: u32,
    pub error: Option<String>,
}

/// Result of a concurrent mirror race (`runtime-mgr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MirrorRaceResult {
    pub preset: String,
    pub winner_url: Option<String>,
    pub latency_ms: u32,
    pub tested: Vec<MirrorProbe>,
}

fn default_true_bool() -> bool {
    true
}

/// External AI Agent adapter status (`agent-adapters`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AgentAdapterStatus {
    pub id: String,
    pub name: String,
    pub region: String,
    pub status: String,
    pub install_mode: String,
    pub config_path: Option<String>,
    pub guided_snippet: Option<String>,
    #[serde(default)]
    pub skills_synced: bool,
    #[serde(default)]
    pub skills_path: Option<String>,
    #[serde(default)]
    pub mcp_binary_exists: bool,
    #[serde(default = "default_true_bool")]
    pub mcp_handshake_ok: bool,
    #[serde(default)]
    pub supported_scopes: String,
    #[serde(default)]
    pub recommended: bool,
}

/// Single finding emitted by the release preflight gate (`delivery`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PreflightFinding {
    pub severity: String,
    pub rule: String,
    pub file: String,
    pub line: Option<u32>,
    pub message: String,
}

/// Result of the 5-check offline release preflight gate (`delivery`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ReleasePreflightReport {
    pub passed: bool,
    pub error_count: u32,
    pub warning_count: u32,
    pub findings: Vec<PreflightFinding>,
}

/// Input field schema inside declarative `run.json` (`preview-proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunTargetInputDef {
    pub name: String,
    pub label: String,
    #[serde(rename = "type", default = "default_input_type")]
    pub input_type: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
}

fn default_input_type() -> String {
    "string".to_string()
}

/// Target task declaration inside `run.json` (`preview-proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunTargetDef {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: Option<String>,
    pub command: String,
    #[serde(default)]
    pub inputs: Vec<RunTargetInputDef>,
    #[serde(default)]
    pub smoke_command: Option<String>,
    #[serde(default)]
    pub service_id: Option<String>,
    #[serde(default, alias = "cwd")]
    pub workdir: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RunTargetInputDefRaw {
    name: String,
    label: String,
    #[serde(rename = "type", alias = "input_type", default = "default_input_type")]
    input_type: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    default: Option<String>,
    #[serde(default)]
    options: Vec<String>,
    #[serde(flatten)]
    unknown_fields: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RunTargetDefRaw {
    id: String,
    label: String,
    #[serde(default)]
    description: Option<String>,
    command: String,
    #[serde(default)]
    inputs: Vec<RunTargetInputDefRaw>,
    #[serde(default)]
    smoke_command: Option<String>,
    #[serde(default)]
    service_id: Option<String>,
    #[serde(default, alias = "cwd")]
    workdir: Option<String>,
    #[serde(flatten)]
    unknown_fields: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RunManifestFileRaw {
    #[serde(default)]
    schema_version: Option<String>,
    #[serde(default)]
    targets: Vec<RunTargetDefRaw>,
    #[serde(flatten)]
    unknown_fields: BTreeMap<String, serde_json::Value>,
}

/// Validate that a declarative `run.json` `workdir` is relative and stays inside the project root.
pub fn validate_relative_workdir_str(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
    {
        return Err(format!("run.json workdir 禁止使用绝对路径: {trimmed}"));
    }
    let p = Path::new(trimmed);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(format!("run.json workdir 禁止越界路径片段 `..`: {trimmed}"));
    }
    Ok(())
}

/// Parse and strictly validate declarative `run.json` manifest content across all crates.
/// Rejects unknown top-level, target-level, and input-level fields (other than `"extensions"`),
/// validates `schema_version`, and enforces relative sandbox `workdir`.
pub fn parse_and_validate_run_manifest(raw: &str) -> Result<Vec<RunTargetDef>, String> {
    let parsed: RunManifestFileRaw =
        serde_json::from_str(raw).map_err(|e| format!("解析 run.json 失败: {e}"))?;
    if let Some(ref ver) = parsed.schema_version
        && ver.trim() != "1.0"
    {
        return Err(format!(
            "不支持的 run.json schema_version `{ver}`，当前仅支持 \"1.0\""
        ));
    }
    let bad_top_keys: Vec<&str> = parsed
        .unknown_fields
        .keys()
        .map(String::as_str)
        .filter(|k| *k != "extensions")
        .collect();
    if !bad_top_keys.is_empty() {
        return Err(format!(
            "run.json 包含不支持的顶级字段: {}（扩展字段请放入 \"extensions\"）",
            bad_top_keys.join(", ")
        ));
    }

    let mut targets = Vec::with_capacity(parsed.targets.len());
    for target in parsed.targets {
        let bad_target_keys: Vec<&str> = target
            .unknown_fields
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "extensions")
            .collect();
        if !bad_target_keys.is_empty() {
            return Err(format!(
                "run.json 目标 `{}` 包含不支持的字段: {}（扩展字段请放入 \"extensions\"）",
                target.id,
                bad_target_keys.join(", ")
            ));
        }
        if let Some(ref wd) = target.workdir {
            validate_relative_workdir_str(wd)?;
        }
        let mut inputs = Vec::with_capacity(target.inputs.len());
        for input in target.inputs {
            let bad_input_keys: Vec<&str> = input
                .unknown_fields
                .keys()
                .map(String::as_str)
                .filter(|k| *k != "extensions")
                .collect();
            if !bad_input_keys.is_empty() {
                return Err(format!(
                    "run.json 目标 `{}` 参数 `{}` 包含不支持的字段: {}（扩展字段请放入 \"extensions\"）",
                    target.id,
                    input.name,
                    bad_input_keys.join(", ")
                ));
            }
            inputs.push(RunTargetInputDef {
                name: input.name,
                label: input.label,
                input_type: input.input_type,
                required: input.required,
                default: input.default,
                options: input.options,
            });
        }
        targets.push(RunTargetDef {
            id: target.id,
            label: target.label,
            description: target.description,
            command: target.command,
            inputs,
            smoke_command: target.smoke_command,
            service_id: target.service_id,
            workdir: target.workdir,
        });
    }
    Ok(targets)
}

/// Output of executing a `run.json` target safely (`preview-proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RunExecutionResult {
    pub target_id: String,
    pub exit_code: i32,
    pub duration_ms: u32,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
    pub truncated: bool,
    pub full_log_path: Option<String>,
    #[serde(default)]
    pub stderr_log_path: Option<String>,
}

/// Redacted browser telemetry event captured by the Axum preview proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PreviewTelemetryEvent {
    pub timestamp: String,
    pub kind: String,
    pub message: String,
    pub url: Option<String>,
    pub status: Option<u32>,
}

/// Live status of the local Axum reverse-proxy preview server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PreviewProxyInfo {
    pub running: bool,
    pub proxy_url: Option<String>,
    pub upstream_url: Option<String>,
    pub telemetry_count: u32,
}

/// On-disk workspace metadata (`wpmmcc.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WpmmccProject {
    pub schema_version: String,
    pub project_id: String,
    pub slug: String,
    pub name: String,
    pub profile: ProjectProfile,
    pub mode: ProjectMode,
    pub governance_level: String,
    pub created_at: String,
    pub spec_frozen: bool,
}

/// Kanban column state (strictly 4 columns for non-technical clarity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BoardColumn {
    Todo,
    Doing,
    Testing,
    Done,
}

/// Plain acceptance step attached to a testing submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChecklistItem {
    pub step: u32,
    pub action: String,
    pub expected: String,
    pub passed: bool,
}

/// Kanban task card (`board/TASK-xxx.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BoardCard {
    pub card_id: String,
    pub title: String,
    pub column: BoardColumn,
    pub note: Option<String>,
    pub updated_by: String,
    pub updated_at: String,
    pub checklist: Vec<ChecklistItem>,
    #[serde(default)]
    pub claimed_by: Option<String>,
    #[serde(default)]
    pub revision: u32,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub owner_session_id: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<String>,
    #[serde(default)]
    pub baseline_commit: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub unattributed_dirty_count: u32,
}

/// Human-in-the-loop clarification or architecture choice option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DecisionOption {
    pub id: String,
    pub label: String,
    pub tradeoff: Option<String>,
}

/// Clarification or decision card (`decisions/DEC-xxx.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DecisionCard {
    pub decision_id: String,
    pub status: String,
    pub question_plain: String,
    pub context_plain: String,
    pub options: Vec<DecisionOption>,
    pub chosen_option_id: Option<String>,
    pub created_at: String,
}

/// Issue lifecycle state (`DOC-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IssueStatus {
    Open,
    InProgress,
    ReadyForRetest,
    Closed,
    Reopened,
}

/// Standardized defect report (`issues/ISS-xxx.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IssueRecord {
    pub issue_id: String,
    pub status: IssueStatus,
    pub title: String,
    pub description: String,
    pub fix_summary_plain: Option<String>,
    pub claimed_by: Option<String>,
    #[serde(default)]
    pub claimed_session_id: Option<String>,
    #[serde(default)]
    pub claimed_at: Option<String>,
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
    pub created_at: String,
    pub updated_at: String,
}

/// Project specification status document (`specs/baseline.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SpecDocument {
    pub title: String,
    pub summary_plain: String,
    pub acceptance_criteria: Vec<String>,
    pub frozen: bool,
    pub updated_at: String,
}

/// Asset categories editable via `asset.upsert` (never includes `constitution.md` or `.env*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssetType {
    Requirement,
    Doc,
    Knowledge,
    RunManifest,
}

/// Environment provider action (`env.control`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnvAction {
    Status,
    Prepare,
    Up,
    Down,
    Exec,
    Logs,
}

/// VCS shadow checkpoint record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct VcsCheckpointRecord {
    pub checkpoint_id: String,
    pub note: String,
    pub created_at: String,
    #[serde(default)]
    pub file_count: u32,
    #[serde(default)]
    pub archive_bytes: u32,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Locally indexed project entry stored in SQLite (`LocalIndex`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IndexedProject {
    pub project_id: String,
    pub slug: String,
    pub name: String,
    pub profile: ProjectProfile,
    pub mode: ProjectMode,
    pub root_path: String,
    pub spec_frozen: bool,
    pub exists_on_disk: bool,
    pub updated_at: String,
}

/// Full-text search hit across indexed workspace assets (FTS5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SearchHit {
    pub project_id: String,
    pub kind: String,
    pub item_id: String,
    pub title: String,
    pub snippet: String,
}

/// Persisted local loopback port allocation (`18100-18999`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct PortLease {
    pub project_id: String,
    pub service_id: String,
    pub port: u32,
    pub updated_at: String,
}

/// Redacted secret key inventory item (never carries the raw secret value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SecretKeyStatus {
    pub key: String,
    pub env_profile: String,
    pub configured: bool,
    pub revision: u32,
    pub updated_at: String,
}

/// OpenSpec-style change delta proposal (`changes/CHG-xxx/delta.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ChangeDeltaCard {
    pub change_id: String,
    pub title: String,
    pub summary_plain: String,
    pub impacted_specs: Vec<String>,
    pub status: String,
    pub created_at: String,
}

/// Output of L3 shadow checkpoint restore operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CheckpointRestoreReport {
    pub restored_checkpoint_id: String,
    pub safety_checkpoint_id: String,
    pub restored_files_count: u32,
}

/// Metadata stored inside `.tplpkg` (`template.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateManifest {
    pub schema_version: String,
    pub template_id: String,
    pub name: String,
    pub version: String,
    pub profile: ProjectProfile,
    pub description: String,
    pub author: String,
    pub managed_paths: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub content_blake3: Option<String>,
    #[serde(default)]
    pub signer_public_key_b64: Option<String>,
    #[serde(default)]
    pub signature_b64: Option<String>,
}

/// Parameter definition extracted from a template's `wizard.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateWizardField {
    pub key: String,
    pub title: String,
    #[serde(default = "default_input_type")]
    pub field_type: String,
    #[serde(default)]
    pub default_value: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub required: bool,
}

/// User-modified managed file conflict preserved during template upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateConflictItem {
    pub path: String,
    pub new_file_path: String,
    pub diff_preview: String,
}

/// Dry-run security and contents inspection of a `.tplpkg` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplatePreviewReport {
    pub manifest: TemplateManifest,
    pub file_count: u32,
    pub files: Vec<String>,
    pub managed_paths: Vec<String>,
    pub safety_warnings: Vec<String>,
    pub safe_to_import: bool,
    #[serde(default)]
    pub signature_verified: bool,
    #[serde(default)]
    pub signer_public_key_b64: Option<String>,
    #[serde(default)]
    pub signature_trust_level: String,
    #[serde(default)]
    pub wizard_fields: Vec<TemplateWizardField>,
    #[serde(default = "default_true_bool")]
    pub recipe_valid: bool,
}

/// Persistent local command execution audit trail record (`command_audit_logs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AuditLogEntry {
    pub id: i64,
    pub timestamp_ms: i64,
    pub caller_kind: String,
    pub caller_id: String,
    pub command_id: String,
    pub permission_level: String,
    pub project_scope: String,
    pub ok: bool,
    pub error_code: Option<String>,
    pub detail_summary: String,
    #[serde(default)]
    pub duration_ms: u32,
}

/// Result of importing a `.tplpkg` into a new local project directory (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateImportReport {
    pub project: WpmmccProject,
    pub project_dir: String,
    pub template_id: String,
    pub template_version: String,
    pub imported_files_count: u32,
    pub managed_files_count: u32,
}

/// Result of upgrading an existing project from a newer `.tplpkg` without touching user business code (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateUpgradeReport {
    pub template_id: String,
    pub from_version: String,
    pub to_version: String,
    pub safety_checkpoint_id: String,
    pub updated_files: Vec<String>,
    pub preserved_user_files: Vec<String>,
    pub conflict_warnings: Vec<String>,
    #[serde(default)]
    pub conflicted_files: Vec<TemplateConflictItem>,
    #[serde(default)]
    pub pending_managed_paths: Vec<String>,
    #[serde(default = "default_true_bool")]
    pub fully_applied: bool,
}

/// Optional commercial cloud account & relay quota snapshot (`free` stays offline & login-free).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudSessionInfo {
    pub logged_in: bool,
    pub api_base_url: Option<String>,
    pub user_id: Option<String>,
    pub email: Option<String>,
    pub is_paid_member: bool,
    pub membership_expires_at: Option<String>,
    pub published_templates_count: u32,
    pub published_templates_limit: u32,
    pub shared_projects_count: u32,
    pub shared_projects_limit: u32,
    pub max_members_per_project: u32,
    pub relay_included_gb: f64,
    pub relay_topup_gb: f64,
    pub relay_remaining_gb: f64,
    pub relay_remaining_bytes: String,
    pub relay_max_mbps: u32,
    pub node_id: String,
}

/// Cloud template marketplace catalog entry returned by `GET /v1/templates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudTemplateItem {
    pub id: String,
    pub owner_user_id: String,
    pub slug: String,
    pub name: String,
    pub profile: String,
    pub visibility: String,
    pub latest_version: String,
    pub status: String,
    pub description: String,
    pub created_at: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub is_official: bool,
    #[serde(default, deserialize_with = "de_null_default")]
    pub category: String,
    #[serde(default, deserialize_with = "de_null_default")]
    pub tags: Vec<String>,
    #[serde(default, deserialize_with = "de_null_default")]
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_url: Option<String>,
}

fn de_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Cloud shared project membership entry returned by `GET /v1/shared-projects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudSharedProjectItem {
    pub shared_project_id: String,
    pub owner_user_id: String,
    pub name: String,
    pub created_at: String,
    pub my_role: String,
}

/// Local Ed25519 user-space P2P identity (`NodeId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct P2pIdentityInfo {
    pub node_id: String,
    pub public_key_b64: String,
    pub preferred_mode: String,
}

/// Tracked workspace file entry normalized to LF with BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncFileEntry {
    pub path: String,
    pub blake3: String,
    pub bytes: u32,
}

/// Summary of packing an incremental E2EE-ready P2P sync bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncPackReport {
    pub bundle_path: String,
    pub bundle_blake3: String,
    pub files_packed: u32,
    pub deleted_count: u32,
    pub bundle_bytes: u32,
    pub lf_normalized_files: u32,
    pub ignored_count: u32,
}

/// Summary of safely applying an incoming P2P sync bundle after auto shadow backup (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncApplyReport {
    pub safety_checkpoint_id: String,
    pub applied_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub skipped_protected_files: Vec<String>,
}

/// Single entry inside a read-only dry-run P2P diff preview (`p2p.sync.diff`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncDiffEntry {
    pub path: String,
    pub action: String,
    pub conflict: bool,
    pub local_bytes: Option<u32>,
    pub incoming_bytes: Option<u32>,
    pub local_blake3: Option<String>,
    pub incoming_blake3: Option<String>,
}

/// Dry-run conflict & change summary before L3 human apply of an incoming sync bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SyncDiffReport {
    pub bundle_blake3: String,
    pub added_count: u32,
    pub modified_count: u32,
    pub deleted_count: u32,
    pub conflict_count: u32,
    pub skipped_protected_files: Vec<String>,
    pub entries: Vec<SyncDiffEntry>,
}

/// Summary of networked chunked P2P sync push/pull via cloud rendezvous + direct P2P / official relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudP2pSyncReport {
    pub direction: String,
    pub shared_project_id: String,
    pub relay_url: String,
    pub transfer_id: String,
    pub chunk_count: u32,
    pub bundle_blake3: String,
    pub peer_count: u32,
    pub applied: bool,
    pub diff: Option<SyncDiffReport>,
    pub apply_report: Option<SyncApplyReport>,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub e2ee_encrypted: bool,
    #[serde(default)]
    pub signature_verified: bool,
    #[serde(default)]
    pub sender_node_id: Option<String>,
    #[serde(default)]
    pub e2ee_key_fingerprint: Option<String>,
    #[serde(default)]
    pub files_packed: u32,
    #[serde(default)]
    pub incremental: bool,
    #[serde(default)]
    pub direct_addr: Option<String>,
}

/// Incoming P2P sync package notification discovered via direct P2P listener or relay mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct P2pInboxItem {
    pub source: String,
    pub shared_project_id: String,
    pub transfer_id: String,
    pub chunk_count: u32,
    pub bundle_blake3: String,
    pub sender_node_id: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addr: Option<String>,
    #[serde(default)]
    pub e2ee_key_fingerprint: Option<String>,
    #[serde(default)]
    pub files_packed: u32,
    pub created_at: String,
}

/// Granular permission levels for P2P Live Assist (`DOC-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AssistPermissionTier {
    ReadOnlyDiag,
    ConfigAssist,
    ControlledAssist,
}

/// Persisted Live Assist request requiring L3 human on-device approval for controlled execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AssistApprovalRecord {
    pub request_id: String,
    pub peer_node_id: String,
    pub tier: AssistPermissionTier,
    pub summary_plain: String,
    pub proposed_command: Option<String>,
    pub status: String,
    pub created_at: String,
}

/// Summary of migrating local managed runtimes/models storage directory (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct StorageMigrationReport {
    pub previous_dir: String,
    pub new_runtimes_dir: String,
    pub migrated_files: u32,
    pub migrated_kb: u32,
    pub config_path: String,
}

/// Windows WSL2 host readiness & guided enablement report (L3 when executing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WslAssistReport {
    pub os: String,
    pub wsl_status: String,
    pub command_to_run: String,
    pub executed: bool,
    pub output_summary: String,
}

/// Catalog entry describing an optional managed runtime/container engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RuntimeCatalogItem {
    pub tool_id: String,
    pub display_name: String,
    pub version: String,
    pub installed: bool,
    pub managed_path: Option<String>,
    pub system_path: Option<String>,
    pub archive_format: String,
    pub download_url_official: String,
    pub download_url_cn: String,
    pub install_strategy: String,
}

/// Result of installing or importing a managed runtime binary/archive into the profile directory (L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RuntimeInstallReport {
    pub tool_id: String,
    pub version: String,
    pub source_url: String,
    pub installed_path: String,
    pub sha256: String,
    pub bytes_written: u32,
    pub reused_existing: bool,
}

/// Built-in login-free official starter template metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OfficialTemplateSummary {
    pub template_id: String,
    pub name: String,
    pub version: String,
    pub profile: ProjectProfile,
    #[serde(default)]
    pub category: String,
    pub description: String,
    pub tags: Vec<String>,
    pub requires_login: bool,
}

/// Output of exporting a secret-redacted diagnostic `.tar.gz` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DiagnosticBundleReport {
    pub output_path: String,
    pub archive_bytes: u32,
    pub files_included: Vec<String>,
    pub redacted_entries: u32,
}

/// Output of verifying & hot-reloading an Ed25519-signed Track-B registry asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RegistryRefreshReport {
    pub asset_kind: String,
    pub version: String,
    pub installed_path: String,
    pub sha256: String,
    pub verified_ed25519: bool,
}

/// Persisted local offline delivery archive export record (`.wpmmcc-dev/export-history.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DeployHistoryRecord {
    pub timestamp: String,
    pub version: String,
    #[serde(default)]
    pub archive_path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub bundle_dir: String,
    #[serde(default)]
    pub compose_project_name: String,
}

/// Persisted local export history & existing release versions summary (`deploy.history.list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DeployHistoryReport {
    pub history: Vec<DeployHistoryRecord>,
    pub existing_versions: Vec<String>,
    pub suggested_next_version: String,
    #[serde(default)]
    pub corrupt_backup_warning: Option<String>,
}

/// Discovered host serial/UART port for embedded hardware workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SerialPortInfo {
    pub port_name: String,
    pub kind: String,
    pub description: String,
    pub available: bool,
}

/// Output of bidirectional board sync against GitHub, Gitee, Forgejo, or Plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IssueSyncReport {
    pub provider: String,
    pub direction: String,
    pub pulled_count: u32,
    pub updated_count: u32,
    pub pushed_count: u32,
    pub skipped_count: u32,
    pub synced_at: String,
}

/// Parallel per-card isolated Git worktree metadata (`.wpmmcc-dev/worktrees/<card_id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorktreeInfo {
    pub card_id: String,
    pub branch: String,
    pub path: String,
    pub exists_on_disk: bool,
    pub dirty: bool,
    pub created_at: String,
    #[serde(default)]
    pub allocated_port_base: Option<u32>,
}

/// Brief payload returned to external Agents on session start (`brief.get`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectBriefData {
    pub project: WpmmccProject,
    pub spec: Option<SpecDocument>,
    pub open_issues_count: u32,
    pub pending_decisions_count: u32,
    pub board_cards_count: u32,
    pub hardware_summary: Option<HardwareReport>,
    pub advisory_notes: Vec<String>,
    #[serde(default)]
    pub secret_keys: Vec<SecretKeyStatus>,
    #[serde(default)]
    pub port_leases: Vec<PortLease>,
    #[serde(default)]
    pub active_changes_count: u32,
    #[serde(default)]
    pub constitution_markdown: Option<String>,
    #[serde(default)]
    pub charter_markdown: Option<String>,
}

/// Strongly-typed command union routed through `CommandBus::dispatch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(tag = "command", content = "params", rename_all = "snake_case")]
pub enum CommandRequest {
    HwDoctor,
    MirrorRace {
        preset: String,
    },
    AgentScan,
    AgentInstall {
        agent_id: String,
        scope: String,
    },
    AgentUninstall {
        agent_id: String,
        scope: String,
    },
    ProjectInit {
        dir: String,
        name: String,
        profile: ProjectProfile,
        #[serde(default)]
        overwrite: bool,
    },
    BriefGet {
        include_standards: bool,
        include_open_issues: bool,
    },
    SpecGet,
    SpecPropose {
        title: String,
        summary_plain: String,
        acceptance_criteria: Vec<String>,
    },
    SpecFreeze,
    DecisionList,
    DecisionCreate {
        question_plain: String,
        context_plain: String,
        options: Vec<DecisionOption>,
    },
    DecisionResolve {
        decision_id: String,
        option_id: String,
    },
    EnvControl {
        target_service: Option<String>,
        action: EnvAction,
        command: Option<String>,
    },
    BoardList,
    BoardUpsert {
        card_id: Option<String>,
        title: String,
        column: BoardColumn,
        note: Option<String>,
        #[serde(default)]
        expected_revision: Option<u32>,
        #[serde(default)]
        claimed_by: Option<String>,
    },
    BoardComplete {
        card_id: String,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        expected_revision: Option<u32>,
    },
    TestSubmit {
        card_id: String,
        summary_plain: String,
        checklist: Vec<ChecklistItem>,
        #[serde(default)]
        expected_revision: Option<u32>,
    },
    TestRun {
        target_id: String,
        inputs: BTreeMap<String, String>,
    },
    IssueList {
        status: Option<IssueStatus>,
    },
    IssueCreate {
        title: String,
        description: String,
        #[serde(default)]
        target_id: Option<String>,
        #[serde(default)]
        target_inputs: BTreeMap<String, String>,
        #[serde(default)]
        page_url: Option<String>,
        #[serde(default)]
        expected_behavior: Option<String>,
        #[serde(default)]
        repro_steps: Option<String>,
    },
    IssueResolve {
        issue_id: String,
        fix_summary_plain: String,
        knowledge_note: Option<String>,
        #[serde(default)]
        agent_id: Option<String>,
    },
    IssueVerify {
        issue_id: String,
        approved: bool,
    },
    AssetUpsert {
        asset_type: AssetType,
        id: String,
        title: String,
        content: String,
    },
    SecretSet {
        key: String,
        value: String,
        env_profile: String,
    },
    VcsCheckpointStatus,
    VcsCheckpointCreate {
        note: String,
    },
    VcsCheckpointRestore {
        checkpoint_id: String,
    },
    ReleasePreflight,
    ReleasePrepare {
        version: String,
        #[serde(default)]
        strict: bool,
    },
    ReleaseExport {
        version: String,
        #[serde(default)]
        strict: bool,
    },
    DeployHistoryList,
    ProjectDelete {
        project_id: String,
        #[serde(default)]
        purge_files: bool,
    },
    ProjectList,
    ProjectReindex,
    ProjectSearch {
        query: String,
    },
    ChangeDeltaList,
    ChangeDeltaCreate {
        title: String,
        summary_plain: String,
        impacted_specs: Vec<String>,
    },
    SecretListKeys {
        env_profile: Option<String>,
    },
    TemplatePack {
        output_path: String,
        template_id: String,
        name: String,
        version: String,
        description: String,
        #[serde(default = "default_true_bool")]
        clean_skeleton: bool,
        #[serde(default)]
        extra_managed_paths: Vec<String>,
    },
    TemplatePreview {
        template_path: String,
    },
    TemplateImport {
        template_path: String,
        dest_dir: String,
        project_name: String,
        #[serde(default)]
        overwrite: bool,
        #[serde(default)]
        allow_unsigned: bool,
        #[serde(default)]
        wizard_answers: BTreeMap<String, String>,
    },
    TemplateUpgrade {
        template_path: String,
        #[serde(default)]
        accept_conflicts: Vec<String>,
        #[serde(default)]
        accept_new_managed_paths: Vec<String>,
        #[serde(default)]
        wizard_answers: BTreeMap<String, String>,
    },
    CloudSessionStatus,
    CloudLogin {
        api_base_url: String,
        email: String,
        access_token: String,
    },
    CloudLogout,
    P2pIdentity,
    P2pSyncPack {
        output_path: String,
        base_manifest_path: Option<String>,
    },
    P2pSyncApply {
        bundle_path: String,
    },
    P2pSyncDiff {
        bundle_path: String,
    },
    P2pAssistPropose {
        peer_node_id: String,
        tier: AssistPermissionTier,
        summary_plain: String,
        proposed_command: Option<String>,
    },
    P2pAssistApprove {
        request_id: String,
        approved: bool,
    },
    HwMigrateStorage {
        target_dir: String,
    },
    HwWslAssist {
        execute: bool,
    },
    RuntimeCatalogList,
    RuntimeInstall {
        tool_id: String,
        preset: String,
        source_url: Option<String>,
        expected_sha256: Option<String>,
        offline_archive: Option<String>,
    },
    TemplateCatalogOfficial,
    TemplateInstantiateOfficial {
        template_id: String,
        dest_dir: String,
        project_name: String,
        #[serde(default)]
        overwrite: bool,
    },
    DiagnosticsExport {
        output_path: String,
    },
    RegistryRefresh {
        url: String,
        public_key_b64: String,
    },
    HardwareSerialList,
    HardwareSerialRead {
        port: String,
        #[serde(default)]
        max_lines: Option<u32>,
    },
    BoardSyncExternal {
        provider: String,
        api_base: String,
        repo_or_workspace: String,
        token: String,
        direction: String,
    },
    WorktreeList,
    WorktreeCreate {
        card_id: String,
        #[serde(default)]
        branch_name: Option<String>,
    },
    WorktreeRemove {
        card_id: String,
        #[serde(default)]
        force: bool,
    },
    CloudTemplatesList {
        #[serde(default)]
        api_base_url: Option<String>,
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        source: Option<String>,
    },
    CloudTemplateInstall {
        #[serde(default)]
        api_base_url: Option<String>,
        template_id: String,
        dest_dir: String,
        project_name: String,
        #[serde(default)]
        overwrite: bool,
    },
    CloudSharedProjectsList,
    P2pNetPush {
        shared_project_id: String,
        relay_url: String,
        #[serde(default)]
        transfer_id: Option<String>,
        #[serde(default)]
        e2ee_key: Option<String>,
        #[serde(default)]
        force_full: bool,
    },
    P2pNetPull {
        shared_project_id: String,
        relay_url: String,
        transfer_id: String,
        total_chunks: u32,
        expected_blake3: String,
        apply_now: bool,
        #[serde(default)]
        e2ee_key: Option<String>,
        #[serde(default)]
        direct_addr: Option<String>,
    },
    P2pSyncInbox {
        shared_project_id: String,
        #[serde(default)]
        relay_url: String,
    },
    BoardChecklistToggle {
        card_id: String,
        step: u32,
        passed: bool,
        #[serde(default)]
        expected_revision: Option<u32>,
    },
    AuditLogList {
        #[serde(default)]
        limit: Option<u32>,
    },
    IssueClaim {
        issue_id: String,
        #[serde(default)]
        agent_id: Option<String>,
    },
    BoardReleaseLease {
        card_id: String,
    },
}

/// Static descriptor for exhaustive L0-L3 security and contract audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandDescriptor {
    pub command_id: &'static str,
    pub permission: PermissionLevel,
    pub mcp_tool_name: Option<&'static str>,
}

/// Complete registry of all control-plane commands and their security classifications.
pub const ALL_COMMAND_DESCRIPTORS: &[CommandDescriptor] = &[
    CommandDescriptor { command_id: "hw.doctor", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "runtime.mirror_race", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "adapter.scan", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "adapter.install", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "adapter.uninstall", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "project.init", permission: PermissionLevel::L2ControlledEnv, mcp_tool_name: None },
    CommandDescriptor { command_id: "brief.get", permission: PermissionLevel::L0Read, mcp_tool_name: Some("get_project_brief") },
    CommandDescriptor { command_id: "spec.get", permission: PermissionLevel::L0Read, mcp_tool_name: Some("manage_spec") },
    CommandDescriptor { command_id: "spec.propose", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("manage_spec") },
    CommandDescriptor { command_id: "spec.freeze", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "decision.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "decision.create", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("request_user_decision") },
    CommandDescriptor { command_id: "decision.resolve", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "env.control", permission: PermissionLevel::L2ControlledEnv, mcp_tool_name: Some("env_control") },
    CommandDescriptor { command_id: "board.list", permission: PermissionLevel::L0Read, mcp_tool_name: Some("update_board_card") },
    CommandDescriptor { command_id: "board.upsert", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("update_board_card") },
    CommandDescriptor { command_id: "board.complete", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "test.submit", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("submit_for_testing") },
    CommandDescriptor { command_id: "test.run", permission: PermissionLevel::L2ControlledEnv, mcp_tool_name: None },
    CommandDescriptor { command_id: "issue.list", permission: PermissionLevel::L0Read, mcp_tool_name: Some("manage_issues") },
    CommandDescriptor { command_id: "issue.create", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("manage_issues") },
    CommandDescriptor { command_id: "issue.resolve", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("manage_issues") },
    CommandDescriptor { command_id: "issue.verify", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "asset.upsert", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("sync_project_assets") },
    CommandDescriptor { command_id: "secret.set", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "vcs.checkpoint.status", permission: PermissionLevel::L0Read, mcp_tool_name: Some("vcs_checkpoint") },
    CommandDescriptor { command_id: "vcs.checkpoint.create", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("vcs_checkpoint") },
    CommandDescriptor { command_id: "vcs.checkpoint.restore", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "release.preflight", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "release.prepare", permission: PermissionLevel::L2ControlledEnv, mcp_tool_name: Some("prepare_release_artifacts") },
    CommandDescriptor { command_id: "release.export", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "deploy.history.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "project.delete", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "project.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "project.reindex", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: None },
    CommandDescriptor { command_id: "project.search", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "change.delta.list", permission: PermissionLevel::L0Read, mcp_tool_name: Some("manage_spec") },
    CommandDescriptor { command_id: "change.delta.create", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("manage_spec") },
    CommandDescriptor { command_id: "secret.list_keys", permission: PermissionLevel::L0Read, mcp_tool_name: Some("get_project_brief") },
    CommandDescriptor { command_id: "template.pack", permission: PermissionLevel::L2ControlledEnv, mcp_tool_name: None },
    CommandDescriptor { command_id: "template.preview", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "template.import", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "template.upgrade", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "cloud.session.status", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "cloud.login", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "cloud.logout", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.identity", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.sync.pack", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.sync.apply", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.sync.diff", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.assist.propose", permission: PermissionLevel::L2ControlledEnv, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.assist.approve", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "hw.storage.migrate", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "hw.wsl.assist", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "runtime.catalog.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "runtime.install", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "template.catalog.official", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "template.instantiate.official", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "diagnostics.export", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: None },
    CommandDescriptor { command_id: "registry.refresh", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "hw.serial.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "hw.serial.read", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "board.sync.external", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "worktree.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "worktree.create", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "worktree.remove", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "cloud.templates.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "cloud.template.install", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "cloud.shared_projects.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.net.push", permission: PermissionLevel::L2ControlledEnv, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.net.pull", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "p2p.sync.inbox", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "board.checklist.toggle", permission: PermissionLevel::L3HumanOnly, mcp_tool_name: None },
    CommandDescriptor { command_id: "audit.log.list", permission: PermissionLevel::L0Read, mcp_tool_name: None },
    CommandDescriptor { command_id: "issue.claim", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: Some("manage_issues") },
    CommandDescriptor { command_id: "board.release_lease", permission: PermissionLevel::L1LocalSoftWrite, mcp_tool_name: None },
];

impl CommandRequest {
    /// Canonical dot-separated command identifier.
    pub fn command_id(&self) -> &'static str {
        match self {
            Self::HwDoctor => "hw.doctor",
            Self::MirrorRace { .. } => "runtime.mirror_race",
            Self::AgentScan => "adapter.scan",
            Self::AgentInstall { .. } => "adapter.install",
            Self::AgentUninstall { .. } => "adapter.uninstall",
            Self::ProjectInit { .. } => "project.init",
            Self::BriefGet { .. } => "brief.get",
            Self::SpecGet => "spec.get",
            Self::SpecPropose { .. } => "spec.propose",
            Self::SpecFreeze => "spec.freeze",
            Self::DecisionList => "decision.list",
            Self::DecisionCreate { .. } => "decision.create",
            Self::DecisionResolve { .. } => "decision.resolve",
            Self::EnvControl { .. } => "env.control",
            Self::BoardList => "board.list",
            Self::BoardUpsert { .. } => "board.upsert",
            Self::BoardComplete { .. } => "board.complete",
            Self::TestSubmit { .. } => "test.submit",
            Self::TestRun { .. } => "test.run",
            Self::IssueList { .. } => "issue.list",
            Self::IssueCreate { .. } => "issue.create",
            Self::IssueResolve { .. } => "issue.resolve",
            Self::IssueVerify { .. } => "issue.verify",
            Self::AssetUpsert { .. } => "asset.upsert",
            Self::SecretSet { .. } => "secret.set",
            Self::VcsCheckpointStatus => "vcs.checkpoint.status",
            Self::VcsCheckpointCreate { .. } => "vcs.checkpoint.create",
            Self::VcsCheckpointRestore { .. } => "vcs.checkpoint.restore",
            Self::ReleasePreflight => "release.preflight",
            Self::ReleasePrepare { .. } => "release.prepare",
            Self::ReleaseExport { .. } => "release.export",
            Self::DeployHistoryList => "deploy.history.list",
            Self::ProjectDelete { .. } => "project.delete",
            Self::ProjectList => "project.list",
            Self::ProjectReindex => "project.reindex",
            Self::ProjectSearch { .. } => "project.search",
            Self::ChangeDeltaList => "change.delta.list",
            Self::ChangeDeltaCreate { .. } => "change.delta.create",
            Self::SecretListKeys { .. } => "secret.list_keys",
            Self::TemplatePack { .. } => "template.pack",
            Self::TemplatePreview { .. } => "template.preview",
            Self::TemplateImport { .. } => "template.import",
            Self::TemplateUpgrade { .. } => "template.upgrade",
            Self::CloudSessionStatus => "cloud.session.status",
            Self::CloudLogin { .. } => "cloud.login",
            Self::CloudLogout => "cloud.logout",
            Self::P2pIdentity => "p2p.identity",
            Self::P2pSyncPack { .. } => "p2p.sync.pack",
            Self::P2pSyncApply { .. } => "p2p.sync.apply",
            Self::P2pSyncDiff { .. } => "p2p.sync.diff",
            Self::P2pAssistPropose { .. } => "p2p.assist.propose",
            Self::P2pAssistApprove { .. } => "p2p.assist.approve",
            Self::HwMigrateStorage { .. } => "hw.storage.migrate",
            Self::HwWslAssist { .. } => "hw.wsl.assist",
            Self::RuntimeCatalogList => "runtime.catalog.list",
            Self::RuntimeInstall { .. } => "runtime.install",
            Self::TemplateCatalogOfficial => "template.catalog.official",
            Self::TemplateInstantiateOfficial { .. } => "template.instantiate.official",
            Self::DiagnosticsExport { .. } => "diagnostics.export",
            Self::RegistryRefresh { .. } => "registry.refresh",
            Self::HardwareSerialList => "hw.serial.list",
            Self::HardwareSerialRead { .. } => "hw.serial.read",
            Self::BoardSyncExternal { .. } => "board.sync.external",
            Self::WorktreeList => "worktree.list",
            Self::WorktreeCreate { .. } => "worktree.create",
            Self::WorktreeRemove { .. } => "worktree.remove",
            Self::CloudTemplatesList { .. } => "cloud.templates.list",
            Self::CloudTemplateInstall { .. } => "cloud.template.install",
            Self::CloudSharedProjectsList => "cloud.shared_projects.list",
            Self::P2pNetPush { .. } => "p2p.net.push",
            Self::P2pNetPull { .. } => "p2p.net.pull",
            Self::P2pSyncInbox { .. } => "p2p.sync.inbox",
            Self::BoardChecklistToggle { .. } => "board.checklist.toggle",
            Self::AuditLogList { .. } => "audit.log.list",
            Self::IssueClaim { .. } => "issue.claim",
            Self::BoardReleaseLease { .. } => "board.release_lease",
        }
    }

    /// Required L0-L3 authorization tier for this command.
    pub fn permission_level(&self) -> PermissionLevel {
        match self {
            Self::HwDoctor
            | Self::MirrorRace { .. }
            | Self::AgentScan
            | Self::BriefGet { .. }
            | Self::SpecGet
            | Self::BoardList
            | Self::IssueList { .. }
            | Self::VcsCheckpointStatus
            | Self::ReleasePreflight
            | Self::ProjectList
            | Self::ProjectSearch { .. }
            | Self::ChangeDeltaList
            | Self::SecretListKeys { .. }
            | Self::TemplatePreview { .. }
            | Self::CloudSessionStatus
            | Self::CloudTemplatesList { .. }
            | Self::CloudSharedProjectsList
            | Self::P2pIdentity
            | Self::P2pSyncInbox { .. }
            | Self::RuntimeCatalogList
            | Self::TemplateCatalogOfficial
            | Self::P2pSyncDiff { .. }
            | Self::HardwareSerialList
            | Self::HardwareSerialRead { .. }
            | Self::DecisionList
            | Self::WorktreeList
            | Self::AuditLogList { .. }
            | Self::DeployHistoryList => PermissionLevel::L0Read,
            Self::EnvControl {
                action: EnvAction::Status,
                ..
            } => PermissionLevel::L0Read,
            Self::SpecPropose { .. }
            | Self::DecisionCreate { .. }
            | Self::BoardUpsert { .. }
            | Self::TestSubmit { .. }
            | Self::IssueCreate { .. }
            | Self::IssueClaim { .. }
            | Self::IssueResolve { .. }
            | Self::AssetUpsert { .. }
            | Self::VcsCheckpointCreate { .. }
            | Self::ProjectReindex
            | Self::ChangeDeltaCreate { .. }
            | Self::P2pSyncPack { .. }
            | Self::DiagnosticsExport { .. }
            | Self::BoardReleaseLease { .. } => PermissionLevel::L1LocalSoftWrite,
            Self::ProjectInit { .. }
            | Self::EnvControl { .. }
            | Self::TestRun { .. }
            | Self::ReleasePrepare { .. }
            | Self::TemplatePack { .. }
            | Self::P2pAssistPropose { .. }
            | Self::P2pNetPush { .. } => PermissionLevel::L2ControlledEnv,
            Self::AgentInstall { .. }
            | Self::AgentUninstall { .. }
            | Self::SpecFreeze
            | Self::DecisionResolve { .. }
            | Self::BoardComplete { .. }
            | Self::BoardChecklistToggle { .. }
            | Self::IssueVerify { .. }
            | Self::SecretSet { .. }
            | Self::VcsCheckpointRestore { .. }
            | Self::ReleaseExport { .. }
            | Self::ProjectDelete { .. }
            | Self::TemplateImport { .. }
            | Self::TemplateUpgrade { .. }
            | Self::CloudLogin { .. }
            | Self::CloudLogout
            | Self::CloudTemplateInstall { .. }
            | Self::P2pSyncApply { .. }
            | Self::P2pAssistApprove { .. }
            | Self::P2pNetPull { .. }
            | Self::HwMigrateStorage { .. }
            | Self::HwWslAssist { .. }
            | Self::RuntimeInstall { .. }
            | Self::TemplateInstantiateOfficial { .. }
            | Self::RegistryRefresh { .. }
            | Self::BoardSyncExternal { .. }
            | Self::WorktreeCreate { .. }
            | Self::WorktreeRemove { .. } => PermissionLevel::L3HumanOnly,
        }
    }

    /// Whether this command is permitted to be invoked via `wpmmcc-dev-mcp`.
    pub fn is_mcp_exposed(&self) -> bool {
        !matches!(self.permission_level(), PermissionLevel::L3HumanOnly)
            && !matches!(
                self,
                Self::HwDoctor
                    | Self::MirrorRace { .. }
                    | Self::AgentScan
                    | Self::ProjectInit { .. }
                    | Self::TestRun { .. }
                    | Self::ReleasePreflight
                    | Self::ProjectList
                    | Self::ProjectReindex
                    | Self::ProjectSearch { .. }
                    | Self::TemplatePack { .. }
                    | Self::TemplatePreview { .. }
                    | Self::CloudSessionStatus
                    | Self::CloudTemplatesList { .. }
                    | Self::CloudSharedProjectsList
                    | Self::P2pIdentity
                    | Self::P2pSyncPack { .. }
                    | Self::P2pAssistPropose { .. }
                    | Self::P2pNetPush { .. }
                    | Self::P2pSyncInbox { .. }
                    | Self::RuntimeCatalogList
                    | Self::TemplateCatalogOfficial
                    | Self::DiagnosticsExport { .. }
                    | Self::P2pSyncDiff { .. }
                    | Self::HardwareSerialList
                    | Self::HardwareSerialRead { .. }
                    | Self::DecisionList
                    | Self::WorktreeList
                    | Self::BoardChecklistToggle { .. }
                    | Self::AuditLogList { .. }
                    | Self::DeployHistoryList
                    | Self::BoardReleaseLease { .. }
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn all_l3_descriptors_never_expose_mcp_tools() {
        for desc in ALL_COMMAND_DESCRIPTORS {
            if desc.permission == PermissionLevel::L3HumanOnly {
                assert!(
                    desc.mcp_tool_name.is_none(),
                    "L3 command {} MUST NOT expose an MCP tool",
                    desc.command_id
                );
            }
        }
    }

    #[test]
    fn beta1_cloud_and_p2p_net_commands_have_valid_descriptors_and_no_mcp_exposure() {
        let ids: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS.iter().map(|d| d.command_id).collect();
        assert_eq!(ids.len(), ALL_COMMAND_DESCRIPTORS.len());

        let requests = [
            CommandRequest::CloudTemplatesList {
                api_base_url: None,
                profile: None,
                category: None,
                source: None,
            },
            CommandRequest::CloudTemplateInstall {
                api_base_url: None,
                template_id: "tpl_1".into(),
                dest_dir: "/tmp/demo".into(),
                project_name: "Demo".into(),
                overwrite: false,
            },
            CommandRequest::CloudSharedProjectsList,
            CommandRequest::P2pNetPush {
                shared_project_id: "shr_1".into(),
                relay_url: "http://127.0.0.1:8788".into(),
                transfer_id: None,
                e2ee_key: None,
                force_full: false,
            },
            CommandRequest::P2pNetPull {
                shared_project_id: "shr_1".into(),
                relay_url: "http://127.0.0.1:8788".into(),
                transfer_id: "xfer_1".into(),
                total_chunks: 1,
                expected_blake3: "abc".into(),
                apply_now: false,
                e2ee_key: None,
                direct_addr: None,
            },
            CommandRequest::P2pSyncInbox {
                shared_project_id: "shr_1".into(),
                relay_url: "http://127.0.0.1:8788".into(),
            },
        ];

        for req in requests {
            assert!(!req.is_mcp_exposed(), "{} must not expose MCP", req.command_id());
            let desc = ALL_COMMAND_DESCRIPTORS
                .iter()
                .find(|d| d.command_id == req.command_id())
                .expect("descriptor exists");
            assert_eq!(desc.permission, req.permission_level());
            assert!(desc.mcp_tool_name.is_none());
        }
    }

    #[test]
    fn error_codes_serialize_in_screaming_snake_case() {
        let raw = serde_json::to_string(&ErrorCode::AuthHumanApprovalRequired).unwrap();
        assert_eq!(raw, "\"AUTH_HUMAN_APPROVAL_REQUIRED\"");
    }

    #[test]
    fn cloud_templates_list_and_items_support_default_and_extended_fields() {
        let legacy_req: CommandRequest =
            serde_json::from_str(r#"{"command":"cloud_templates_list","params":{}}"#).unwrap();
        assert_eq!(
            legacy_req,
            CommandRequest::CloudTemplatesList {
                api_base_url: None,
                profile: None,
                category: None,
                source: None,
            }
        );

        let filtered_req: CommandRequest = serde_json::from_str(
            r#"{"command":"cloud_templates_list","params":{"api_base_url":"https://api.wpmmcc.dev","profile":"web","category":"cms","source":"official"}}"#,
        )
        .unwrap();
        assert_eq!(
            filtered_req,
            CommandRequest::CloudTemplatesList {
                api_base_url: Some("https://api.wpmmcc.dev".into()),
                profile: Some("web".into()),
                category: Some("cms".into()),
                source: Some("official".into()),
            }
        );

        let item: CloudTemplateItem = serde_json::from_str(
            r#"{"id":"t1","owner_user_id":"u1","slug":"wp","name":"WP","profile":"web","visibility":"free_public","latest_version":"1.0.0","status":"active","description":"desc","created_at":"2026-01-01T00:00:00Z","is_official":true,"category":"cms","tags":["wp"],"license":"MIT","upstream_url":null}"#,
        )
        .unwrap();
        assert!(item.is_official);
        assert_eq!(item.category, "cms");
        assert_eq!(item.tags, vec!["wp".to_string()]);
        assert_eq!(item.license, "MIT");
        assert_eq!(item.upstream_url, None);
    }

    #[test]
    fn template_signature_fields_and_new_governance_commands_preserve_wire_compat() {
        let legacy_manifest: TemplateManifest = serde_json::from_str(
            r#"{"schema_version":"1.0","template_id":"t1","name":"T","version":"1.0.0","profile":"web","description":"d","author":"a","managed_paths":[],"created_at":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert_eq!(legacy_manifest.content_blake3, None);
        assert_eq!(legacy_manifest.signer_public_key_b64, None);
        assert_eq!(legacy_manifest.signature_b64, None);

        let legacy_preview: TemplatePreviewReport = serde_json::from_str(
            r#"{"manifest":{"schema_version":"1.0","template_id":"t1","name":"T","version":"1.0.0","profile":"web","description":"d","author":"a","managed_paths":[],"created_at":"2026-01-01T00:00:00Z"},"file_count":0,"files":[],"managed_paths":[],"safety_warnings":[],"safe_to_import":true}"#,
        )
        .unwrap();
        assert!(!legacy_preview.signature_verified);
        assert_eq!(legacy_preview.signer_public_key_b64, None);

        let toggle = CommandRequest::BoardChecklistToggle {
            card_id: "TASK-1".into(),
            step: 1,
            passed: true,
            expected_revision: None,
        };
        assert_eq!(toggle.command_id(), "board.checklist.toggle");
        assert_eq!(toggle.permission_level(), PermissionLevel::L3HumanOnly);
        assert!(!toggle.is_mcp_exposed());

        let dep_hist = CommandRequest::DeployHistoryList;
        assert_eq!(dep_hist.command_id(), "deploy.history.list");
        assert_eq!(dep_hist.permission_level(), PermissionLevel::L0Read);
        assert!(!dep_hist.is_mcp_exposed());

        let audit = CommandRequest::AuditLogList { limit: Some(25) };
        assert_eq!(audit.command_id(), "audit.log.list");
        assert_eq!(audit.permission_level(), PermissionLevel::L0Read);
        assert!(!audit.is_mcp_exposed());

        let claim = CommandRequest::IssueClaim {
            issue_id: "ISS-1".into(),
            agent_id: Some("claude-code".into()),
        };
        assert_eq!(claim.command_id(), "issue.claim");
        assert_eq!(claim.permission_level(), PermissionLevel::L1LocalSoftWrite);
        assert!(claim.is_mcp_exposed());

        let mcp_tools: BTreeSet<&str> = ALL_COMMAND_DESCRIPTORS
            .iter()
            .filter_map(|d| d.mcp_tool_name)
            .collect();
        assert_eq!(mcp_tools.len(), 10);
    }

    #[test]
    fn m08_rejects_unknown_run_target_and_input_fields() {
        let typo_service =
            r#"{"id":"t","label":"T","command":"pwd","service_idd":"api"}"#;
        assert!(
            serde_json::from_str::<RunTargetDef>(typo_service).is_err(),
            "RunTargetDef must reject unknown field `service_idd`"
        );

        let typo_workdir =
            r#"{"id":"t","label":"T","command":"pwd","work_dir":"sub"}"#;
        assert!(
            serde_json::from_str::<RunTargetDef>(typo_workdir).is_err(),
            "RunTargetDef must reject unknown field `work_dir`"
        );

        let typo_input =
            r#"{"name":"env","label":"Env","type":"string","requried":true}"#;
        assert!(
            serde_json::from_str::<RunTargetInputDef>(typo_input).is_err(),
            "RunTargetInputDef must reject unknown field `requried`"
        );

        let err_manifest = parse_and_validate_run_manifest(
            r#"{"schema_version":"1.0","targets":[{"id":"t","label":"T","command":"pwd","service_idd":"api"}]}"#,
        )
        .unwrap_err();
        assert!(err_manifest.contains("service_idd"), "err={err_manifest}");

        let ok_ext = parse_and_validate_run_manifest(
            r#"{"schema_version":"1.0","extensions":{"owner":"qa"},"targets":[{"id":"t","label":"T","command":"pwd","cwd":"sub","service_id":"api","extensions":{"tier":"smoke"},"inputs":[{"name":"env","label":"Env","type":"string","extensions":{"ui":"select"}}]}]}"#,
        )
        .unwrap();
        assert_eq!(ok_ext.len(), 1);
        assert_eq!(ok_ext[0].workdir.as_deref(), Some("sub"));
        assert_eq!(ok_ext[0].service_id.as_deref(), Some("api"));
    }
}
