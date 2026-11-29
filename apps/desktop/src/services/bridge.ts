import { listen } from "@tauri-apps/api/event";
import {
  commands,
  type CommandRequest_Deserialize,
  type DeeplinkAuthPayload,
  type DynamicCommandResponse_Serialize,
  type GpuSummary,
  type HardwareReport_Serialize,
  type PreviewProxyInfo_Serialize,
  type PreviewTelemetryEvent_Serialize,
  type ProfileRuntimeInfo,
  type RunTargetDef_Serialize,
  type UpdateCheckDto,
  type WorkspaceServiceBrief_Serialize,
} from "../bindings";

export type { DeeplinkAuthPayload, GpuSummary, UpdateCheckDto, WorkspaceServiceBrief_Serialize };

export interface BoardCardDto {
  card_id: string;
  title: string;
  column: "todo" | "doing" | "testing" | "done";
  note: string | null;
  updated_by: string;
  updated_at: string;
  checklist: Array<{ step: number; action: string; expected: string; passed: boolean }>;
}

export interface IssueRecordDto {
  issue_id: string;
  status: "open" | "in_progress" | "ready_for_retest" | "closed" | "reopened";
  title: string;
  description: string;
  fix_summary_plain: string | null;
  claimed_by: string | null;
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
}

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
}

export interface TemplateUpgradeDto {
  template_id: string;
  from_version: string;
  to_version: string;
  safety_checkpoint_id: string;
  updated_files: string[];
  preserved_user_files: string[];
  conflict_warnings: string[];
}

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

export interface DeployTriggerReportDto {
  target: string;
  version: string;
  endpoint: string | null;
  dry_run: boolean;
  triggered: boolean;
  token_configured: boolean;
  http_status: number | null;
  command_preview: string;
  response_excerpt: string;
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
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function getProfileInfo(): Promise<ProfileRuntimeInfo> {
  if (!isTauriRuntime()) {
    return {
      profile_name: "browser-preview",
      instance_id: "dev.wpmmcc.app.preview",
      data_dir: "~/.wpmmcc-dev",
      bin_dir: "~/.wpmmcc-dev/bin",
      runtimes_dir: "~/.wpmmcc-dev/runtimes",
      logs_dir: "~/.wpmmcc-dev/logs",
      daemon_file: "~/.wpmmcc-dev/daemon.json",
      app_version: "0.1.0",
    };
  }
  return commands.getProfileInfo();
}

export async function runHardwareDoctor(): Promise<HardwareReport_Serialize | null> {
  if (!isTauriRuntime()) {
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
      recommendations: ["纯浏览器预览模式，使用 `pnpm tauri:dev` 将启用真实 Rust 引擎。"],
    };
  }
  const res = await commands.runHardwareDoctor();
  return res.ok ? res.data : null;
}

export async function dispatch(
  projectDir: string | null,
  request: CommandRequest_Deserialize
): Promise<DynamicCommandResponse_Serialize> {
  if (!isTauriRuntime()) {
    return {
      protocol_version: "1.0",
      ok: false,
      command_id: request.command,
      project_id: null,
      advisory_warnings: [],
      data: null,
      error: {
        code: "ENV_UNAVAILABLE",
        message: "纯浏览器预览模式下无法调用桌面内核，请通过 `pnpm tauri:dev` 或 CLI 执行。",
        hint: "桌面端运行时会自动接通 CommandBus。",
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
  return commands.dispatchCommand(projectDir, request);
}

export async function listRunTargets(projectDir: string): Promise<RunTargetDef_Serialize[]> {
  if (!isTauriRuntime() || !projectDir.trim()) return [];
  return commands.listRunTargets(projectDir);
}

export async function startPreviewProxy(upstreamUrl: string): Promise<PreviewProxyInfo_Serialize> {
  if (!isTauriRuntime()) {
    return { running: false, proxy_url: null, upstream_url: null, telemetry_count: 0 };
  }
  return commands.startPreviewProxy(upstreamUrl);
}

export async function stopPreviewProxy(): Promise<PreviewProxyInfo_Serialize> {
  if (!isTauriRuntime()) {
    return { running: false, proxy_url: null, upstream_url: null, telemetry_count: 0 };
  }
  return commands.stopPreviewProxy();
}

export async function getPreviewTelemetry(): Promise<PreviewTelemetryEvent_Serialize[]> {
  if (!isTauriRuntime()) return [];
  return commands.getPreviewTelemetry();
}

export async function listWorkspaceServices(
  projectDir: string
): Promise<WorkspaceServiceBrief_Serialize[]> {
  if (!isTauriRuntime() || !projectDir.trim()) return [];
  return commands.listWorkspaceServices(projectDir);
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
  if (!trimmed.startsWith("wpmmcc://auth/callback") || idx < 0) return null;
  const qs = new URLSearchParams(trimmed.slice(idx + 1));
  const api_url = qs.get("api_url");
  const email = qs.get("email");
  const token = qs.get("token");
  if (!api_url || !email || !token) return null;
  return { api_url, email, token };
}

export async function startServicePreviewProxy(
  serviceId: string,
  upstreamUrl: string
): Promise<PreviewProxyInfo_Serialize> {
  if (!isTauriRuntime()) {
    return { running: false, proxy_url: null, upstream_url: null, telemetry_count: 0 };
  }
  return commands.startServicePreviewProxy(serviceId, upstreamUrl);
}

export async function stopServicePreviewProxy(
  serviceId: string
): Promise<PreviewProxyInfo_Serialize> {
  if (!isTauriRuntime()) {
    return { running: false, proxy_url: null, upstream_url: null, telemetry_count: 0 };
  }
  return commands.stopServicePreviewProxy(serviceId);
}

export async function getServicePreviewTelemetry(
  serviceId: string
): Promise<PreviewTelemetryEvent_Serialize[]> {
  if (!isTauriRuntime()) return [];
  return commands.getServicePreviewTelemetry(serviceId);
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

export async function subscribeBusEvents(
  onEvent: (evt: BusEventDto) => void
): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<BusEventDto>("wpmmcc://bus-event", (event) => {
    onEvent(event.payload);
  });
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
