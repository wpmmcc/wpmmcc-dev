import { listen } from "@tauri-apps/api/event";
import {
  commands,
  type AdvisoryWarning,
  type CommandRequest_Deserialize,
  type DeeplinkAuthPayload,
  type DynamicCommandResponse_Serialize,
  type GpuSummary,
  type HardwareDoctorResponse_Serialize,
  type HardwareReport_Serialize,
  type L3ApprovalTicketDto_Serialize,
  type L3PendingRequestDto_Serialize,
  type PreviewProxyInfo_Serialize,
  type PreviewTelemetryEvent_Serialize,
  type ProfileRuntimeInfo,
  type RunTargetDef_Serialize,
  type UpdateCheckDto,
  type UpdateInstallDto_Serialize,
  type WorkspaceServiceBrief_Serialize,
} from "../bindings";

export type {
  AdvisoryWarning,
  DeeplinkAuthPayload,
  GpuSummary,
  L3ApprovalTicketDto_Serialize as L3ApprovalTicketDto,
  L3PendingRequestDto_Serialize as L3PendingRequestDto,
  UpdateCheckDto,
  UpdateInstallDto_Serialize as UpdateInstallDto,
  WorkspaceServiceBrief_Serialize,
};

export interface BoardCardDto {
  card_id: string;
  title: string;
  column: "todo" | "doing" | "testing" | "done";
  note: string | null;
  updated_by: string;
  updated_at: string;
  checklist: Array<{ step: number; action: string; expected: string; passed: boolean }>;
  claimed_by?: string | null;
  revision?: number;
  created_at?: string | null;
  owner_session_id?: string | null;
  lease_expires_at?: string | null;
  baseline_commit?: string | null;
  changed_files?: string[];
  unattributed_dirty_count?: number;
}

export interface AuditLogEntryDto {
  id: number;
  timestamp_ms: number;
  caller_kind: string;
  caller_id: string;
  command_id: string;
  permission_level: string;
  project_scope: string;
  ok: boolean;
  error_code: string | null;
  detail_summary: string;
  duration_ms?: number;
}

export interface IssueRecordDto {
  issue_id: string;
  status: "open" | "in_progress" | "ready_for_retest" | "closed" | "reopened";
  title: string;
  description: string;
  fix_summary_plain: string | null;
  claimed_by: string | null;
  claimed_session_id?: string | null;
  claimed_at?: string | null;
  target_id?: string | null;
  target_inputs?: Record<string, string>;
  page_url?: string | null;
  expected_behavior?: string | null;
  repro_steps?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AgentAdapterDto {
  id: string;
  name: string;
  region: string;
  status: string;
  install_mode: string;
  config_path: string | null;
  guided_snippet: string | null;
  skills_synced?: boolean;
  skills_path?: string | null;
  mcp_binary_exists?: boolean;
  mcp_handshake_ok?: boolean;
  supported_scopes?: string;
  recommended?: boolean;
}

export type AgentAdapterStatusDto = AgentAdapterDto;

export interface PreflightReportDto {
  passed: boolean;
  error_count: number;
  warning_count: number;
  findings: Array<{
    severity: string;
    rule: string;
    file: string;
    line: number | null;
    message: string;
  }>;
}

export interface MirrorRaceDto {
  preset: string;
  winner_url: string | null;
  latency_ms: number;
  tested: Array<{
    name: string;
    url: string;
    ok: boolean;
    latency_ms: number;
    error: string | null;
  }>;
}

export interface RunExecutionDto {
  target_id: string;
  exit_code: number;
  duration_ms: number;
  stdout_excerpt: string;
  stderr_excerpt: string;
  truncated: boolean;
  full_log_path: string | null;
  stderr_log_path?: string | null;
}

export interface IndexedProjectDto {
  project_id: string;
  slug: string;
  name: string;
  profile: string;
  mode: string;
  root_path: string;
  spec_frozen: boolean;
  exists_on_disk: boolean;
  updated_at: string;
}

export interface SearchHitDto {
  project_id: string;
  kind: string;
  item_id: string;
  title: string;
  snippet: string;
}

export interface PortLeaseDto {
  project_id: string;
  service_id: string;
  port: number;
  updated_at: string;
}

export interface SecretKeyStatusDto {
  key: string;
  env_profile: string;
  configured: boolean;
  revision: number;
  updated_at: string;
}

export interface ChangeDeltaDto {
  change_id: string;
  title: string;
  summary_plain: string;
  impacted_specs: string[];
  status: string;
  created_at: string;
}

export interface CheckpointDto {
  checkpoint_id: string;
  note: string;
  created_at: string;
  file_count: number;
  archive_bytes: number;
  sha256: string | null;
}

export interface TemplateWizardFieldDto {
  key: string;
  title: string;
  field_type: string;
  default_value: string | null;
  options: string[];
  required: boolean;
}

export interface TemplateConflictItemDto {
  path: string;
  new_file_path: string;
  diff_preview: string;
}

export interface TemplatePreviewDto {
  manifest: {
    template_id: string;
    name: string;
    version: string;
    profile: string;
    description: string;
  };
  file_count: number;
  files: string[];
  managed_paths: string[];
  safety_warnings: string[];
  safe_to_import: boolean;
  signature_verified?: boolean;
  signer_public_key_b64?: string | null;
  signature_trust_level?: string;
  wizard_fields?: TemplateWizardFieldDto[];
  recipe_valid?: boolean;
}

export type TemplatePreviewReportDto = TemplatePreviewDto;

export interface TemplateUpgradeDto {
  template_id: string;
  from_version: string;
  to_version: string;
  safety_checkpoint_id: string;
  updated_files: string[];
  preserved_user_files: string[];
  conflict_warnings: string[];
  conflicted_files?: TemplateConflictItemDto[];
  pending_managed_paths?: string[];
  fully_applied?: boolean;
}

export type TemplateUpgradeReportDto = TemplateUpgradeDto;

export interface BusEventDto {
  event: string;
  project_id: string | null;
  detail: string;
}

export interface CloudSessionInfoDto {
  logged_in: boolean;
  api_base_url: string | null;
  user_id: string | null;
  email: string | null;
  is_paid_member: boolean;
  membership_expires_at: string | null;
  published_templates_count: number;
  published_templates_limit: number;
  shared_projects_count: number;
  shared_projects_limit: number;
  max_members_per_project: number;
  relay_included_gb: number;
  relay_topup_gb: number;
  relay_remaining_gb: number;
  relay_remaining_bytes: string;
  relay_max_mbps: number;
  node_id: string;
}

export interface P2pIdentityDto {
  node_id: string;
  public_key_b64: string;
  preferred_mode: string;
}

export interface SyncPackReportDto {
  bundle_path: string;
  bundle_blake3: string;
  files_packed: number;
  deleted_count: number;
  bundle_bytes: number;
  lf_normalized_files: number;
  ignored_count: number;
}

export interface SyncApplyReportDto {
  safety_checkpoint_id: string;
  applied_files: string[];
  deleted_files: string[];
  skipped_protected_files: string[];
}

export interface SyncDiffEntryDto {
  path: string;
  action: string;
  conflict: boolean;
  local_bytes: number | null;
  incoming_bytes: number | null;
  local_blake3: string | null;
  incoming_blake3: string | null;
}

export interface SyncDiffReportDto {
  bundle_blake3: string;
  added_count: number;
  modified_count: number;
  deleted_count: number;
  conflict_count: number;
  skipped_protected_files: string[];
  entries: SyncDiffEntryDto[];
}

export interface AssistApprovalDto {
  request_id: string;
  peer_node_id: string;
  tier: "read_only_diag" | "config_assist" | "controlled_assist";
  summary_plain: string;
  proposed_command: string | null;
  status: string;
  created_at: string;
}

export interface StorageMigrationReportDto {
  previous_dir: string;
  new_runtimes_dir: string;
  migrated_files: number;
  migrated_kb: number;
  config_path: string;
}

export interface WslAssistReportDto {
  os: string;
  wsl_status: string;
  command_to_run: string;
  executed: boolean;
  output_summary: string;
}

export interface RuntimeCatalogItemDto {
  tool_id: string;
  display_name: string;
  version: string;
  installed: boolean;
  managed_path: string | null;
  system_path: string | null;
  archive_format: string;
  download_url_official: string;
  download_url_cn: string;
  install_strategy: string;
  expected_sha256?: string | null;
  platform_supported?: boolean;
  install_kind?: string;
}

export interface RuntimeInstallReportDto {
  tool_id: string;
  version: string;
  source_url: string;
  installed_path: string;
  sha256: string;
  bytes_written: number;
  reused_existing: boolean;
}

export interface OfficialTemplateSummaryDto {
  template_id: string;
  name: string;
  version: string;
  profile: string;
  category?: string;
  description: string;
  tags: string[];
  requires_login: boolean;
}

export interface DiagnosticBundleReportDto {
  output_path: string;
  archive_bytes: number;
  files_included: string[];
  redacted_entries: number;
}

export interface DeployHistoryRecordDto {
  timestamp: string;
  version: string;
  archive_path: string;
  sha256: string;
  bundle_dir: string;
  compose_project_name: string;
}

export interface DeployHistoryReportDto {
  history: DeployHistoryRecordDto[];
  existing_versions: string[];
  suggested_next_version: string;
  corrupt_backup_warning?: string | null;
}

export interface SerialPortInfoDto {
  port_name: string;
  kind: string;
  description: string;
  available: boolean;
}

export interface IssueSyncReportDto {
  provider: string;
  direction: string;
  pulled_count: number;
  updated_count: number;
  pushed_count: number;
  skipped_count: number;
  synced_at: string;
}

export interface WorktreeInfoDto {
  card_id: string;
  branch: string;
  path: string;
  exists_on_disk: boolean;
  dirty: boolean;
  created_at: string;
  allocated_port_base?: number | null;
}

export interface DecisionOptionDto {
  id: string;
  label: string;
  tradeoff: string | null;
}

export interface DecisionCardDto {
  decision_id: string;
  status: string;
  question_plain: string;
  context_plain: string;
  options: DecisionOptionDto[];
  chosen_option_id: string | null;
  created_at: string;
}

export interface EnvServiceHealthDto {
  service_id: string;
  provider: string;
  healthy: boolean;
  detail: string;
  port?: number | null;
}

export interface EnvLogsDto {
  service_id: string;
  logs: {
    excerpt: string;
    truncated: boolean;
    full_log_path: string | null;
  };
}

export interface SpecDocumentDto {
  title: string;
  summary_plain: string;
  acceptance_criteria: string[];
  frozen: boolean;
  updated_at: string;
}

export interface ProjectBriefDto {
  project: {
    project_id: string;
    slug: string;
    name: string;
    profile: string;
    mode: string;
    governance_level: string;
    created_at: string;
    spec_frozen: boolean;
  };
  spec: SpecDocumentDto | null;
  open_issues_count: number;
  pending_decisions_count: number;
  board_cards_count: number;
  advisory_notes: string[];
  secret_keys: SecretKeyStatusDto[];
  port_leases: PortLeaseDto[];
  active_changes_count: number;
  constitution_markdown?: string | null;
  charter_markdown?: string | null;
}

export interface CloudTemplateItemDto {
  id: string;
  owner_user_id: string;
  slug: string;
  name: string;
  profile: string;
  visibility: string;
  latest_version: string;
  status: string;
  description: string;
  created_at: string;
  is_official?: boolean;
  category?: string;
  tags?: string[];
  license?: string;
  upstream_url?: string | null;
}

export interface CloudSharedProjectItemDto {
  shared_project_id: string;
  owner_user_id: string;
  name: string;
  created_at: string;
  my_role: string;
}

export interface CloudP2pSyncReportDto {
  direction: string;
  shared_project_id: string;
  relay_url: string;
  transfer_id: string;
  chunk_count: number;
  bundle_blake3: string;
  peer_count: number;
  applied: boolean;
  diff: SyncDiffReportDto | null;
  apply_report: SyncApplyReportDto | null;
  transport?: string;
  e2ee_encrypted?: boolean;
  signature_verified?: boolean;
  sender_node_id?: string | null;
  e2ee_key_fingerprint?: string | null;
  files_packed?: number;
  incremental?: boolean;
  direct_addr?: string | null;
}

export interface P2pInboxItemDto {
  source: string;
  shared_project_id: string;
  transfer_id: string;
  chunk_count: number;
  bundle_blake3: string;
  sender_node_id: string;
  relay_url: string | null;
  direct_addr: string | null;
  e2ee_key_fingerprint: string | null;
  files_packed: number;
  created_at: string;
}

export interface P2pSyncInboxResponseDto {
  shared_project_id: string;
  node_id: string;
  direct_addrs: string[];
  relay_warning: string | null;
  items: P2pInboxItemDto[];
}

interface WpmmccUiBridgeGlobal {
  token?: string;
}

declare global {
  interface Window {
    __WPMMCC_UI_BRIDGE__?: WpmmccUiBridgeGlobal;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function getUiBridgeToken(): string | null {
  if (typeof window === "undefined") return null;
  const token = window.__WPMMCC_UI_BRIDGE__?.token;
  return typeof token === "string" && token.trim().length > 0 ? token : null;
}

export function hasUiBridge(): boolean {
  return !isTauriRuntime() && getUiBridgeToken() !== null;
}

async function uiBridgeFetch<T>(
  path: string,
  method: "GET" | "POST",
  body?: unknown
): Promise<T> {
  const token = getUiBridgeToken();
  if (!token) {
    throw new Error("UI bridge session token missing");
  }
  const init: RequestInit = {
    method,
    headers: {
      "X-Wpmmcc-Ui-Token": token,
      "Content-Type": "application/json",
    },
  };
  if (body !== undefined) {
    init.body = JSON.stringify(body);
  }
  const resp = await fetch(path, init);
  if (!resp.ok) {
    let detail = "";
    try {
      const errBody = (await resp.json()) as {
        error?: { message?: string } | string;
      };
      if (typeof errBody?.error === "string" && errBody.error.trim()) {
        detail = `: ${errBody.error.trim()}`;
      } else if (
        errBody?.error &&
        typeof errBody.error === "object" &&
        typeof errBody.error.message === "string" &&
        errBody.error.message.trim()
      ) {
        detail = `: ${errBody.error.message.trim()}`;
      }
    } catch {
      // Ignore non-JSON error payloads.
    }
    throw new Error(`UI bridge ${method} ${path} failed with HTTP ${resp.status}${detail}`);
  }
  return (await resp.json()) as T;
}

export async function getProfileInfo(): Promise<ProfileRuntimeInfo> {
  if (isTauriRuntime()) {
    return commands.getProfileInfo();
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<ProfileRuntimeInfo>("/api/ui/profile-info", "GET");
  }
  return {
    profile_name: "browser-preview",
    instance_id: "dev.wpmmcc.app.preview",
    data_dir: "~/.wpmmcc-dev",
    bin_dir: "~/.wpmmcc-dev/bin",
    runtimes_dir: "~/.wpmmcc-dev/runtimes",
    logs_dir: "~/.wpmmcc-dev/logs",
    daemon_file: "~/.wpmmcc-dev/daemon.json",
    app_version: "0.1.0",
    default_projects_dir: "~/wpmmcc-projects",
  };
}

export async function runHardwareDoctor(): Promise<HardwareReport_Serialize | null> {
  if (isTauriRuntime()) {
    const res = await commands.runHardwareDoctor();
    return res.ok ? res.data : null;
  }
  if (hasUiBridge()) {
    const res = await uiBridgeFetch<HardwareDoctorResponse_Serialize>(
      "/api/ui/hardware-doctor",
      "POST",
      {}
    );
    return res.ok ? res.data : null;
  }
  return {
    os: "browser-preview",
    arch: "wasm-host",
    os_version: "Vite Preview Mode",
    hostname: "localhost",
    cpu_brand: "请在 Tauri 桌面端查看真实硬件探测",
    cpu_physical_cores: 8,
    cpu_logical_cores: 16,
    ram_total_mb: 16384,
    ram_available_mb: 8192,
    disks: [],
    tools: [],
    proxy: { http_proxy: null, https_proxy: null, no_proxy: null },
    gpus: [],
    wsl2_status: null,
    recommendations: ["纯浏览器预览模式，请在桌面端应用内查看真实硬件探测与本地开发环境。"],
  };
}

export async function dispatch(
  projectDir: string | null,
  request: CommandRequest_Deserialize
): Promise<DynamicCommandResponse_Serialize> {
  if (isTauriRuntime()) {
    return commands.dispatchCommand(projectDir, request);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<DynamicCommandResponse_Serialize>("/api/ui/dispatch", "POST", {
      project_dir: projectDir,
      request,
    });
  }
  return {
    protocol_version: "1.0",
    ok: false,
    command_id: request.command,
    project_id: null,
    advisory_warnings: [],
    data: null,
    error: {
      code: "ENV_UNAVAILABLE",
      message: "纯浏览器预览模式下无法调用桌面端本地服务，请在桌面端应用或终端命令行中执行。",
      hint: "在桌面端应用或本地桥接模式下会自动连接本机核心服务。",
      retryable: false,
    },
    meta: {
      duration_ms: 0,
      truncated: false,
      untrusted_log_excerpt: null,
      full_log_path: null,
    },
  };
}

export interface P2pNetPushParams {
  shared_project_id: string;
  relay_url: string;
  transfer_id?: string | null;
  e2ee_key?: string | null;
  force_full?: boolean;
}

export async function dispatchP2pNetPush(
  projectDir: string,
  params: P2pNetPushParams
): Promise<DynamicCommandResponse_Serialize> {
  return dispatch(projectDir, {
    command: "p2p_net_push",
    params: {
      shared_project_id: params.shared_project_id,
      relay_url: params.relay_url,
      transfer_id: params.transfer_id ?? null,
      e2ee_key: params.e2ee_key ?? null,
      force_full: params.force_full ?? false,
    },
  });
}

export async function listPendingL3CliRequests(): Promise<L3PendingRequestDto_Serialize[]> {
  if (isTauriRuntime()) {
    return commands.listPendingL3CliRequests();
  }
  if (hasUiBridge()) {
    const res = await uiBridgeFetch<{
      ok: boolean;
      requests?: L3PendingRequestDto_Serialize[];
    }>("/api/ui/l3-pending", "GET");
    return res.ok && Array.isArray(res.requests) ? res.requests : [];
  }
  return [];
}

export async function approvePendingL3CliRequest(
  requestId: string,
  ttlSecs?: number
): Promise<L3ApprovalTicketDto_Serialize> {
  const cleanId = requestId.trim();
  if (!cleanId) {
    throw new Error("request_id 不能为空");
  }
  if (isTauriRuntime()) {
    return commands.approvePendingL3CliRequest(cleanId, ttlSecs ?? null);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<L3ApprovalTicketDto_Serialize>(
      "/api/ui/approve-l3-request",
      "POST",
      {
        request_id: cleanId,
        ttl_secs: ttlSecs ?? null,
      }
    );
  }
  throw new Error(
    "纯浏览器预览模式下无法签发终端高危操作审批票据，请在桌面端或本地桥接模式下审批。"
  );
}

export async function listRunTargets(projectDir: string): Promise<RunTargetDef_Serialize[]> {
  if (!projectDir.trim()) return [];
  if (isTauriRuntime()) {
    return commands.listRunTargets(projectDir);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<RunTargetDef_Serialize[]>("/api/ui/run-targets", "POST", {
      project_dir: projectDir,
    });
  }
  return [];
}

export async function startPreviewProxy(upstreamUrl: string): Promise<PreviewProxyInfo_Serialize> {
  if (isTauriRuntime()) {
    return commands.startPreviewProxy(upstreamUrl);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<PreviewProxyInfo_Serialize>("/api/ui/preview/start", "POST", {
      service_id: null,
      upstream_url: upstreamUrl,
    });
  }
  return { running: false, proxy_url: null, upstream_url: null, telemetry_count: 0 };
}

export async function stopPreviewProxy(): Promise<PreviewProxyInfo_Serialize> {
  if (isTauriRuntime()) {
    return commands.stopPreviewProxy();
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<PreviewProxyInfo_Serialize>("/api/ui/preview/stop", "POST", {
      service_id: null,
    });
  }
  return { running: false, proxy_url: null, upstream_url: null, telemetry_count: 0 };
}

export async function getPreviewTelemetry(): Promise<PreviewTelemetryEvent_Serialize[]> {
  if (isTauriRuntime()) {
    return commands.getPreviewTelemetry();
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<PreviewTelemetryEvent_Serialize[]>("/api/ui/preview/telemetry", "POST", {
      service_id: null,
    });
  }
  return [];
}

export async function listWorkspaceServices(
  projectDir: string
): Promise<WorkspaceServiceBrief_Serialize[]> {
  if (!projectDir.trim()) return [];
  if (isTauriRuntime()) {
    return commands.listWorkspaceServices(projectDir);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<WorkspaceServiceBrief_Serialize[]>("/api/ui/workspace-services", "POST", {
      project_dir: projectDir,
    });
  }
  return [];
}

export async function pickDirectory(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return commands.pickDirectory();
}

export async function parseDeeplinkAuth(url: string): Promise<DeeplinkAuthPayload | null> {
  if (isTauriRuntime()) {
    return commands.parseDeeplinkAuth(url);
  }
  const trimmed = url.trim();
  const idx = trimmed.indexOf("?");
  if (
    (!trimmed.startsWith("wpmmcc://auth/callback") &&
      !trimmed.startsWith("wpmmcc-dev://auth/callback")) ||
    idx < 0
  ) {
    return null;
  }
  const qs = new URLSearchParams(trimmed.slice(idx + 1));
  const api_url = qs.get("api_url") ?? "http://127.0.0.1:8787";
  const email = qs.get("email");
  const token = qs.get("token");
  if (!email || !token) return null;
  return { api_url, email, token };
}

export async function startServicePreviewProxy(
  serviceId: string,
  upstreamUrl: string,
  projectDir?: string | null
): Promise<PreviewProxyInfo_Serialize> {
  const normalizedDir = projectDir?.trim() ? projectDir.trim() : null;
  if (isTauriRuntime()) {
    return commands.startServicePreviewProxy(serviceId, upstreamUrl, normalizedDir);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<PreviewProxyInfo_Serialize>("/api/ui/preview/start", "POST", {
      service_id: serviceId,
      upstream_url: upstreamUrl,
      project_dir: normalizedDir,
    });
  }
  return { running: false, proxy_url: null, upstream_url: null, telemetry_count: 0 };
}

export async function stopServicePreviewProxy(
  serviceId: string,
  projectDir?: string | null
): Promise<PreviewProxyInfo_Serialize> {
  const normalizedDir = projectDir?.trim() ? projectDir.trim() : null;
  if (isTauriRuntime()) {
    return commands.stopServicePreviewProxy(serviceId, normalizedDir);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<PreviewProxyInfo_Serialize>("/api/ui/preview/stop", "POST", {
      service_id: serviceId,
      project_dir: normalizedDir,
    });
  }
  return { running: false, proxy_url: null, upstream_url: null, telemetry_count: 0 };
}

export async function getServicePreviewTelemetry(
  serviceId: string,
  projectDir?: string | null
): Promise<PreviewTelemetryEvent_Serialize[]> {
  const normalizedDir = projectDir?.trim() ? projectDir.trim() : null;
  if (isTauriRuntime()) {
    return commands.getServicePreviewTelemetry(serviceId, normalizedDir);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<PreviewTelemetryEvent_Serialize[]>("/api/ui/preview/telemetry", "POST", {
      service_id: serviceId,
      project_dir: normalizedDir,
    });
  }
  return [];
}

export async function watchProject(projectDir: string): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return commands.watchProject(projectDir);
}

export async function checkDesktopUpdate(): Promise<UpdateCheckDto> {
  if (!isTauriRuntime()) {
    return {
      current_version: "0.1.0",
      update_available: false,
      latest_version: null,
      endpoint_configured: true,
      detail: "浏览器预览模式：请在 Tauri 桌面端内检测 Minisign 签名更新。",
    };
  }
  return commands.checkDesktopUpdate();
}

export async function installDesktopUpdate(): Promise<UpdateInstallDto_Serialize> {
  if (!isTauriRuntime()) {
    return {
      installed: false,
      version: null,
      detail: "浏览器预览模式：请在 Tauri 桌面端内下载并安装 Minisign 签名更新。",
    };
  }
  return commands.installDesktopUpdate();
}

export async function subscribeBusEvents(
  onEvent: (evt: BusEventDto) => void
): Promise<() => void> {
  if (isTauriRuntime()) {
    return listen<BusEventDto>("wpmmcc://bus-event", (event) => {
      onEvent(event.payload);
    });
  }
  if (hasUiBridge()) {
    let stopped = false;
    let seenTotal: number | null = null;
    const poll = async () => {
      if (stopped) return;
      try {
        const res = await uiBridgeFetch<{
          ok: boolean;
          events: BusEventDto[];
          total_count?: number;
        }>("/api/ui/events", "GET");
        if (stopped || !res.ok || !Array.isArray(res.events)) return;
        const total = typeof res.total_count === "number" ? res.total_count : res.events.length;
        if (seenTotal === null) {
          seenTotal = total;
          return;
        }
        if (total > seenTotal) {
          const delta = Math.min(total - seenTotal, res.events.length);
          const fresh = res.events.slice(res.events.length - delta);
          seenTotal = total;
          for (const evt of fresh) {
            onEvent(evt);
          }
        }
      } catch {
        // Ignore transient poll errors while server shuts down.
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 1500);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }
  return () => {};
}

export async function subscribeDeeplinkAuth(
  onPayload: (payload: DeeplinkAuthPayload) => void
): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<DeeplinkAuthPayload>("wpmmcc://deeplink-auth", (event) => {
    onPayload(event.payload);
  });
}
