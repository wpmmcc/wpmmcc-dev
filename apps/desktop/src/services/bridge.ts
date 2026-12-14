import { listen } from "@tauri-apps/api/event";
import {
  commands,
  type AdvisoryWarning,
  type AgentRunRecord_Serialize,
  type AgentRunStatus,
  type ArchetypePresetDto_Serialize,
  type BusEvent_Serialize,
  type CapabilityAtom_Serialize,
  type CapabilityCatalogReport_Serialize,
  type CloudAuthCallbackPayload,
  type CloudTemplatePublishReport_Serialize,
  type CommandDescriptorDto_Serialize,
  type CommandError,
  type CommandRequest_Deserialize,
  type CommandSurface,
  type ContainerRuleAdvisory,
  type ContainerSynthesisInput_Deserialize,
  type ContainerSynthesisPlan_Serialize,
  type DeeplinkAuthPayload_Serialize,
  type DesktopCloudAuthStartDto,
  type DockerAssistReport_Serialize,
  type DockerEngineStatus_Serialize,
  type DockerImageInfo,
  type DockerImagesListReport_Serialize,
  type DockerImagesPruneReport,
  type DynamicCommandResponse_Serialize,
  type ErrorCode,
  type EventsPollResponse_Serialize,
  type ExecutionRecord_Serialize,
  type GpuSummary,
  type HardwareDoctorResponse_Serialize,
  type HardwareReport_Serialize,
  type IdempotencyMode,
  type L3ApprovalTicketDto_Serialize,
  type L3PendingRequestDto_Serialize,
  type MirrorCompatIssueDto_Serialize,
  type MirrorCompatReport_Serialize,
  type MirrorEndpointHealthDto_Serialize,
  type MirrorPresetState_Serialize,
  type MirrorProviderSummaryDto_Serialize,
  type MirrorResolveCandidateDto_Serialize,
  type MirrorResolveReport_Serialize,
  type MirrorRouteStatusReport_Serialize,
  type OperationRecord_Serialize,
  type OperationState,
  type OwnerStatusDto_Serialize,
  type OwnerSupervisorPhase,
  type P2pEnvCheckReport_Serialize,
  type PreviewProxyInfo_Serialize,
  type PreviewTelemetryEvent_Serialize,
  type ProfileRuntimeInfo_Serialize,
  type ProtocolHandshake_Serialize,
  type RegistryOfficialSyncReport,
  type RegistryRefreshReport,
  type RemoteClusterSpecDto,
  type RemoteDeployBriefSummary,
  type RemoteDeployReportDto_Serialize,
  type RemoteDeployStepDto_Serialize,
  type RemoteLogsReportDto_Serialize,
  type RemoteNodeProbeDto_Serialize,
  type RemotePlanProfileDto_Serialize,
  type RemotePlanProposalSummaryDto_Serialize,
  type RemotePlanReportDto_Serialize,
  type RemoteProbeReportDto_Serialize,
  type RemoteServiceBindingDto_Serialize,
  type RemoteStagingLeaseDto_Serialize,
  type RemoteTargetPanelSummary_Serialize,
  type RemoteTargetSshSummary_Serialize,
  type RemoteTargetSummaryDto_Serialize,
  type RunTargetDef_Serialize,
  type SetupCheckItem_Serialize,
  type SetupCheckReport_Serialize,
  type TemplateLockSummary_Serialize,
  type UpdateCheckDto_Serialize,
  type UpdateInstallDto_Serialize,
  type WorkspaceServiceBrief_Serialize,
} from "../bindings";
import { getCurrentLocale, translate } from "../i18n";

export const OFFICIAL_CLOUD_API_BASE_URL = "https://api.wpmmcc.dev";
export const OFFICIAL_WEB_PORTAL_URL = "https://wpmmcc.dev";

export function isOfficialCloudApiUrl(url: string): boolean {
  return url.trim().replace(/\/+$/, "").toLowerCase() === OFFICIAL_CLOUD_API_BASE_URL;
}

export type {
  AdvisoryWarning,
  AgentRunRecord_Serialize as AgentRunRecordDto,
  AgentRunStatus,
  ArchetypePresetDto_Serialize as ArchetypePresetDto,
  BusEvent_Serialize as BusEvent,
  CapabilityAtom_Serialize as CapabilityAtomDto,
  CapabilityCatalogReport_Serialize as CapabilityCatalogReportDto,
  CloudAuthCallbackPayload,
  CloudTemplatePublishReport_Serialize as CloudTemplatePublishReportDto,
  CommandDescriptorDto_Serialize as CommandDescriptorDto,
  CommandError,
  CommandSurface,
  ContainerRuleAdvisory,
  ContainerSynthesisInput_Deserialize as ContainerSynthesisInputDto,
  ContainerSynthesisPlan_Serialize as ContainerSynthesisPlanDto,
  DeeplinkAuthPayload_Serialize as DeeplinkAuthPayload,
  DesktopCloudAuthStartDto,
  DockerAssistReport_Serialize as DockerAssistReportDto,
  DockerEngineStatus_Serialize as DockerEngineStatusDto,
  DockerImageInfo as DockerImageInfoDto,
  DockerImagesListReport_Serialize as DockerImagesListReportDto,
  DockerImagesPruneReport as DockerImagesPruneReportDto,
  ErrorCode,
  EventsPollResponse_Serialize as EventsPollResponse,
  ExecutionRecord_Serialize as ExecutionRecord,
  GpuSummary,
  IdempotencyMode,
  L3ApprovalTicketDto_Serialize as L3ApprovalTicketDto,
  L3PendingRequestDto_Serialize as L3PendingRequestDto,
  MirrorCompatIssueDto_Serialize as MirrorCompatIssueDto,
  MirrorCompatReport_Serialize as MirrorCompatReportDto,
  MirrorEndpointHealthDto_Serialize as MirrorEndpointHealthDto,
  MirrorPresetState_Serialize as MirrorPresetStateDto,
  MirrorProviderSummaryDto_Serialize as MirrorProviderSummaryDto,
  MirrorResolveCandidateDto_Serialize as MirrorResolveCandidateDto,
  MirrorResolveReport_Serialize as MirrorResolveReportDto,
  MirrorRouteStatusReport_Serialize as MirrorRouteStatusReportDto,
  OperationRecord_Serialize as OperationRecord,
  OperationState,
  OwnerStatusDto_Serialize as OwnerStatusDto,
  OwnerSupervisorPhase,
  P2pEnvCheckReport_Serialize as P2pEnvCheckReportDto,
  ProfileRuntimeInfo_Serialize as ProfileRuntimeInfo,
  ProtocolHandshake_Serialize as ProtocolHandshake,
  RegistryOfficialSyncReport as RegistryOfficialSyncReportDto,
  RegistryRefreshReport as RegistryRefreshReportDto,
  RemoteClusterSpecDto,
  RemoteDeployBriefSummary,
  RemoteDeployReportDto_Serialize as RemoteDeployReportDto,
  RemoteDeployStepDto_Serialize as RemoteDeployStepDto,
  RemoteLogsReportDto_Serialize as RemoteLogsReportDto,
  RemoteNodeProbeDto_Serialize as RemoteNodeProbeDto,
  RemotePlanProfileDto_Serialize as RemotePlanProfileDto,
  RemotePlanProposalSummaryDto_Serialize as RemotePlanProposalSummaryDto,
  RemotePlanReportDto_Serialize as RemotePlanReportDto,
  RemoteProbeReportDto_Serialize as RemoteProbeReportDto,
  RemoteServiceBindingDto_Serialize as RemoteServiceBindingDto,
  RemoteStagingLeaseDto_Serialize as RemoteStagingLeaseDto,
  RemoteTargetPanelSummary_Serialize as RemoteTargetPanelSummaryDto,
  RemoteTargetSshSummary_Serialize as RemoteTargetSshSummaryDto,
  RemoteTargetSummaryDto_Serialize as RemoteTargetSummaryDto,
  SetupCheckItem_Serialize as SetupCheckItemDto,
  SetupCheckReport_Serialize as SetupCheckReportDto,
  TemplateLockSummary_Serialize as TemplateLockSummaryDto,
  UpdateCheckDto_Serialize as UpdateCheckDto,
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
  attributed_files?: string[];
  heuristic_mtime_files?: string[];
  unattributed_dirty_files?: string[];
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
  source_card_id?: string | null;
  source_step?: number | null;
  fix_baseline_commit?: string | null;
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

export const MIRROR_PRESET_OPTIONS = [
  "auto",
  "china_mainland",
  "ap_east",
  "eu_west",
  "na_global",
  "global",
] as const;

export type MirrorPreset = (typeof MIRROR_PRESET_OPTIONS)[number];

export const MIRROR_PRESET_I18N_KEYS: ReadonlyArray<{
  value: MirrorPreset;
  key:
    | "mirrorPresetAuto"
    | "mirrorPresetCn"
    | "mirrorPresetApEast"
    | "mirrorPresetEuWest"
    | "mirrorPresetNaGlobal"
    | "mirrorPresetGlobal";
}> = [
  { value: "auto", key: "mirrorPresetAuto" },
  { value: "china_mainland", key: "mirrorPresetCn" },
  { value: "ap_east", key: "mirrorPresetApEast" },
  { value: "eu_west", key: "mirrorPresetEuWest" },
  { value: "na_global", key: "mirrorPresetNaGlobal" },
  { value: "global", key: "mirrorPresetGlobal" },
];

export function isMirrorPreset(raw: unknown): raw is MirrorPreset {
  return (
    typeof raw === "string" &&
    (MIRROR_PRESET_OPTIONS as readonly string[]).includes(raw)
  );
}

const MIRROR_PRESET_STORAGE_KEY = "wpmmcc.mirror_preset";
const MIRROR_PRESET_EVENT = "wpmmcc:mirror-preset-changed";

export function readMirrorPreset(): MirrorPreset {
  if (typeof window === "undefined") return "auto";
  try {
    const raw = window.localStorage.getItem(MIRROR_PRESET_STORAGE_KEY);
    if (isMirrorPreset(raw)) {
      return raw;
    }
  } catch {
    // Ignore storage access restriction in restricted webviews.
  }
  return "auto";
}

export function writeMirrorPreset(preset: MirrorPreset): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(MIRROR_PRESET_STORAGE_KEY, preset);
    window.dispatchEvent(new CustomEvent(MIRROR_PRESET_EVENT, { detail: preset }));
  } catch {
    // Ignore storage access restriction.
  }
}

export function subscribeMirrorPreset(onChange: (preset: MirrorPreset) => void): () => void {
  if (typeof window === "undefined") return () => {};
  const handler = (ev: Event) => {
    const val = (ev as CustomEvent<MirrorPreset>).detail;
    if (val === "auto" || val === "china_mainland" || val === "global") {
      onChange(val);
    }
  };
  window.addEventListener(MIRROR_PRESET_EVENT, handler);
  return () => window.removeEventListener(MIRROR_PRESET_EVENT, handler);
}

/** Update browser preset immediately and persist it into `core-bus` profile settings (`mirror-preset.json`). */
export async function persistMirrorPreset(preset: MirrorPreset): Promise<void> {
  writeMirrorPreset(preset);
  if (!isTauriRuntime() && !hasUiBridge()) {
    return;
  }
  try {
    await dispatch(null, {
      command: "mirror_preset_set",
      params: { preset },
    });
  } catch {
    // Keep local UI responsive even if owner daemon is temporarily restarting
  }
}

/** Sync active `mirror_preset` from backend profile (`mirror.preset.get`). */
export async function syncMirrorPresetFromBackend(): Promise<MirrorPreset> {
  if (!isTauriRuntime() && !hasUiBridge()) {
    return readMirrorPreset();
  }
  try {
    const res = await dispatch(null, { command: "mirror_preset_get" });
    if (res.ok && res.data && typeof res.data === "object") {
      const raw = (res.data as { preset?: unknown }).preset;
      if (isMirrorPreset(raw)) {
        writeMirrorPreset(raw);
        return raw;
      }
    }
  } catch {
    // Ignore transient owner offline errors
  }
  return readMirrorPreset();
}

/** Query live global mirror route selection and circuit-breaker telemetry (`mirror.route.status`). */
export async function fetchMirrorRouteStatus(
  probe = false
): Promise<MirrorRouteStatusReport_Serialize | null> {
  if (!isTauriRuntime() && !hasUiBridge()) {
    return null;
  }
  try {
    const res = await dispatch(null, {
      command: "mirror_route_status",
      params: { probe },
    });
    if (res.ok && res.data && typeof res.data === "object") {
      return res.data as MirrorRouteStatusReport_Serialize;
    }
  } catch {
    // Ignore transient owner offline errors
  }
  return null;
}

/** Resolve curated or dynamic package/runtime/model resources across healthy mirror hubs (`mirror.resolve`). */
export async function resolveMirrorResource(params: {
  kind: string;
  query: string;
  version?: string | null;
  preset?: string | null;
  target_os?: string | null;
  target_arch?: string | null;
  cuda?: string | null;
}): Promise<{ report: MirrorResolveReport_Serialize | null; error?: string | null }> {
  if (!isTauriRuntime() && !hasUiBridge()) {
    return { report: null, error: null };
  }
  try {
    const res = await dispatch(null, {
      command: "mirror_resolve",
      params: {
        kind: params.kind,
        query: params.query,
        version: params.version ?? null,
        preset: params.preset ?? null,
        target_os: params.target_os ?? null,
        target_arch: params.target_arch ?? null,
        cuda: params.cuda ?? null,
      },
    });
    if (res.ok && res.data && typeof res.data === "object") {
      return { report: res.data as MirrorResolveReport_Serialize, error: null };
    }
    return { report: null, error: res.error?.message ?? "mirror_resolve failed" };
  } catch (err) {
    return { report: null, error: String(err) };
  }
}

/** Check cross-mirror, GPU/CUDA, distro APT, and multi-config runtime compatibility (`mirror.compat.check`). */
export async function checkMirrorCompat(
  projectDir: string | null,
  options?: {
    checkRemote?: boolean;
    targetTool?: string | null;
    targetVersion?: string | null;
    preset?: string | null;
  }
): Promise<MirrorCompatReport_Serialize | null> {
  if (!isTauriRuntime() && !hasUiBridge()) {
    return null;
  }
  try {
    const res = await dispatch(projectDir && projectDir.trim() ? projectDir : null, {
      command: "mirror_compat_check",
      params: {
        check_remote: Boolean(options?.checkRemote),
        target_tool: options?.targetTool ?? null,
        target_version: options?.targetVersion ?? null,
        preset: options?.preset ?? null,
      },
    });
    if (res.ok && res.data && typeof res.data === "object") {
      return res.data as MirrorCompatReport_Serialize;
    }
  } catch {
    // Ignore transient owner offline errors
  }
  return null;
}

/** Sync official Track-B manifests (`mirrors.json`, `capability-catalog.json`, `agent-adapters.json`). */
export async function syncOfficialRegistry(
  apiBaseUrl: string | null = null,
  force = false
): Promise<DynamicCommandResponse_Serialize | null> {
  if (!isTauriRuntime() && !hasUiBridge()) {
    return null;
  }
  return dispatch(null, {
    command: "registry_sync_official",
    params: {
      api_base_url: apiBaseUrl,
      force,
    },
  });
}

/** Compare dotted/semver versions cleanly (`> 0` if `candidate` is strictly newer than `current`). */
export function compareDottedVersions(candidate: string, current: string): number {
  const parse = (raw: string) =>
    raw
      .trim()
      .replace(/^v/i, "")
      .split(/[.-]/)
      .slice(0, 3)
      .map((seg) => Number.parseInt(seg, 10));
  const a = parse(candidate);
  const b = parse(current);
  for (let i = 0; i < 3; i += 1) {
    const av = Number.isFinite(a[i]) ? a[i] : 0;
    const bv = Number.isFinite(b[i]) ? b[i] : 0;
    if (av !== bv) return av - bv;
  }
  return 0;
}

/** Find a newer Cloud Official template entry matching a built-in official template summary. */
export function findNewerCloudOfficialTemplate(
  builtin: { template_id: string; version: string },
  cloudTemplates: readonly CloudTemplateItemDto[]
): CloudTemplateItemDto | undefined {
  return cloudTemplates.find(
    (c) =>
      Boolean(c.is_official) &&
      (c.slug === builtin.template_id || builtin.template_id.endsWith(`-${c.slug}`)) &&
      compareDottedVersions(c.latest_version, builtin.version) > 0
  );
}

export interface OrphanVolumeTombstoneDto {
  id: string;
  project_id: string;
  compose_project: string;
  root_path: string | null;
  created_at: string;
  note: string;
}

export interface GitRemoteInfoDto {
  name: string;
  url: string | null;
  configured: boolean;
  detail?: string;
}

export interface MirrorRaceDto {
  preset: string;
  winner_url: string | null;
  latency_ms: number;
  layer_summary?: Record<string, boolean>;
  effective_region?: string | null;
  tested: Array<{
    name: string;
    url: string;
    ok: boolean;
    latency_ms: number;
    error: string | null;
    layer?: string | null;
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
  origin?: string;
  exec_trusted_by_human?: boolean;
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
  storage_backend?: string;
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

export interface TemplateRenameItemDto {
  from: string;
  to: string;
  local_modified?: boolean;
}

export interface TemplatePreviewDto {
  manifest: {
    template_id: string;
    name: string;
    version: string;
    profile: string;
    primary_category?: string;
    category?: string;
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

export interface TemplateValidationBundleDto {
  schema_version: string;
  template_id: string;
  version: string;
  package_sha256: string;
  package_blake3?: string | null;
  level: string;
  recipe_valid: boolean;
  warnings?: string[];
}

export interface TemplateValidateReportDto {
  bundle: TemplateValidationBundleDto;
  passed: boolean;
  errors?: string[];
}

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
  removed_managed_paths?: string[];
  pending_renames?: TemplateRenameItemDto[];
  signer_changed?: boolean;
  previous_signer_public_key_b64?: string | null;
  new_signer_public_key_b64?: string | null;
  fully_applied?: boolean;
}

export type TemplateUpgradeReportDto = TemplateUpgradeDto;

export type BusEventDto = BusEvent_Serialize;

export interface BridgeError extends Error {
  code?: ErrorCode | string;
  hint?: string;
  retryable?: boolean;
  status?: number;
}

export function formatBusEventDetail(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (detail === null || detail === undefined) return "";
  try {
    return JSON.stringify(detail);
  } catch {
    return String(detail);
  }
}

export function extractErrorCode(err: unknown): ErrorCode | string | null {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string" && code.trim()) {
      return code.trim();
    }
  }
  const msg = err instanceof Error ? err.message : typeof err === "string" ? err : String(err ?? "");
  const match = msg.match(
    /\b(OWNER_UNAVAILABLE|UNSUPPORTED_PROTOCOL_VERSION|VERSION_CONFLICT|LEASE_CONFLICT|RESOURCE_BUSY|AUTH_HUMAN_APPROVAL_REQUIRED|AUTH_SCOPE_VIOLATION|UNTRUSTED_PROJECT|RECOVERY_REQUIRED|KEYRING_UNAVAILABLE|CORRUPT_TRUST_STORE|VALIDATION_FAILED|REMOTE_HOST_KEY_MISMATCH|REMOTE_AUTH_FAILED|REMOTE_DOCKER_MISSING|PANEL_IP_WHITELIST_BLOCKED|TOPOLOGY_CYCLE_DETECTED|INTERNAL_ERROR|INVALID_PARAMS|GUARDRAIL_PATH_OUT_OF_SANDBOX|GUARDRAIL_READ_ONLY_ASSET|GUARDRAIL_SECRET_DETECTED|PROJECT_NOT_FOUND|ENV_UNAVAILABLE)\b/
  );
  return match ? match[1] : null;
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
  cleanup_hint?: string | null;
  restart_recommended?: boolean;
  skipped_symlinks?: number;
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

export interface WizardTemplatePrefill {
  mode: "none" | "official" | "cloud" | "local" | "git";
  profile?: string | null;
  primaryCategory?: string | null;
  category?: string | null;
  officialTemplateId?: string | null;
  cloudTemplateId?: string | null;
  cloudApiUrl?: string | null;
  cloudTemplateItem?: CloudTemplateItemDto | null;
}

export interface OfficialTemplateSummaryDto {
  template_id: string;
  name: string;
  version: string;
  profile: string;
  primary_category?: string;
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
  conflict_count?: number;
  conflicts?: string[];
}

export interface CloudInvitationItemDto {
  invitation_id: string;
  shared_project_id: string;
  project_name: string;
  inviter_user_id: string;
  inviter_email: string;
  role: string;
  status: string;
  created_at: string;
  expires_at?: string | null;
}

export interface RunningServiceSummaryDto {
  project_id: string;
  project_name: string;
  worktree_id?: string | null;
  service_id: string;
  pid: number | null;
  port: number | null;
  preview_proxy_url: string | null;
  compose?: {
    engine: string;
    state: "ready" | "running" | "starting" | "restarting" | "paused" | "unhealthy" | "degraded";
    published_ports: Array<{ host: string; host_port: number; container_port: number; protocol: string }>;
  } | null;
  /** `demo` | `project` */
  ownership_kind?: string;
  environment_label?: string | null;
}

export interface ReleaseExportManifestDto {
  total_files: number;
  total_bytes: number;
  largest_files: Array<{ path: string; bytes: number }>;
}

export interface AdapterChangePreviewDto {
  agent_id: string;
  scope: string;
  target_path: string;
  action: string;
  diff_preview: string;
}

export interface CheckpointRestoreConflictDto {
  path: string;
  reason: string;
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

export interface GitDetectionDto {
  clone_ok: boolean;
  scan_ok: boolean;
  compose_file?: string | null;
  dockerfile?: string | null;
  candidates: { kind: string; path: string }[];
  env_templates: string[];
  suggested_port?: number | null;
  warnings: string[];
  errors: string[];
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
  github_detection?: GitDetectionDto | null;
  template_lock?: TemplateLockSummary_Serialize | null;
  /** Redacted remote plan overview from brief.get (ARCH-18; zero credentials). */
  remote_deploy_summary?: RemoteDeployBriefSummary | null;
  docker_readiness?: string | null;
  project_asset_files?: string[];
  /** Recommended project-scope agents (S4-2); never auto-installed. */
  recommended_agents?: AgentAdapterDto[];
  /** Recent agent runs for this project (W4.3 read-only ledger). */
  agent_runs?: AgentRunRecord_Serialize[];
  /** T10: optional associated-resources narrow projection from brief.get. */
  associated_resources?: {
    project_id: string;
    rows: {
      kind: string;
      id: string;
      presence: string;
      label?: string | null;
      detail?: string | null;
    }[];
  } | null;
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
  primary_category?: string;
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
    let code: ErrorCode | string | undefined;
    let hint: string | undefined;
    let retryable: boolean | undefined;
    try {
      const errBody = (await resp.json()) as {
        error?: { code?: string; message?: string; hint?: string; retryable?: boolean } | string;
      };
      if (typeof errBody?.error === "string" && errBody.error.trim()) {
        detail = `: ${errBody.error.trim()}`;
      } else if (errBody?.error && typeof errBody.error === "object") {
        if (typeof errBody.error.code === "string" && errBody.error.code.trim()) {
          code = errBody.error.code.trim();
        }
        if (typeof errBody.error.hint === "string" && errBody.error.hint.trim()) {
          hint = errBody.error.hint.trim();
        }
        if (typeof errBody.error.retryable === "boolean") {
          retryable = errBody.error.retryable;
        }
        const msg =
          typeof errBody.error.message === "string" && errBody.error.message.trim()
            ? errBody.error.message.trim()
            : "";
        if (code && msg) {
          detail = `: [${code}] ${msg}`;
        } else if (msg) {
          detail = `: ${msg}`;
        } else if (code) {
          detail = `: [${code}]`;
        }
      }
    } catch {
      // Ignore non-JSON error payloads.
    }
    const err = new Error(
      `UI bridge ${method} ${path} failed with HTTP ${resp.status}${detail}`
    ) as BridgeError;
    if (code) err.code = code;
    if (hint) err.hint = hint;
    if (retryable !== undefined) err.retryable = retryable;
    err.status = resp.status;
    throw err;
  }
  return (await resp.json()) as T;
}

export async function getOwnerHandshake(): Promise<ProtocolHandshake_Serialize> {
  if (isTauriRuntime()) {
    return commands.getOwnerHandshake();
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<ProtocolHandshake_Serialize>("/api/ui/handshake", "GET");
  }
  return {
    protocol_version: "2.0",
    min_supported_version: "2.0",
    capabilities: ["browser-preview"],
    owner_instance_id: "browser-preview",
    epoch: "browser-preview",
    pid: 0,
    profile: "browser-preview",
    active_operations: 0,
    safe_mode: false,
  };
}

export async function getOwnerStatus(): Promise<OwnerStatusDto_Serialize> {
  if (isTauriRuntime()) {
    return commands.getOwnerStatus();
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<OwnerStatusDto_Serialize>("/api/ui/owner/status", "GET");
  }
  return {
    state: "ready",
    safe_mode: false,
    recent_restarts: 0,
    max_restarts_per_window: 2,
    last_error: null,
    instance_id: "browser-preview",
    epoch: "browser-preview",
  };
}

export async function restartOwner(safeMode: boolean): Promise<OwnerStatusDto_Serialize> {
  if (isTauriRuntime()) {
    return commands.restartOwner(safeMode);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<OwnerStatusDto_Serialize>("/api/ui/owner/restart", "POST", {
      safe_mode: safeMode,
    });
  }
  return {
    state: "ready",
    safe_mode: safeMode,
    recent_restarts: 0,
    max_restarts_per_window: 2,
    last_error: null,
    instance_id: "browser-preview",
    epoch: "browser-preview",
  };
}

export async function exportFallbackDiagnostics(): Promise<string> {
  if (isTauriRuntime()) {
    return commands.exportFallbackDiagnostics();
  }
  if (hasUiBridge()) {
    const res = await uiBridgeFetch<{ ok: boolean; path?: string; error?: string }>(
      "/api/ui/fallback-diagnostics",
      "POST",
      {}
    );
    if (res.ok && res.path) {
      return res.path;
    }
    throw new Error(res.error ?? "Fallback diagnostics export failed");
  }
  throw new Error(translate(getCurrentLocale(), "bridgePreviewDispatchMsg"));
}

export async function listOperations(
  projectDir?: string | null,
  activeOnly = true
): Promise<OperationRecord_Serialize[]> {
  const normalizedDir = projectDir?.trim() ? projectDir.trim() : null;
  if (isTauriRuntime()) {
    return commands.listOperations(normalizedDir, activeOnly);
  }
  if (hasUiBridge()) {
    const query = new URLSearchParams();
    if (normalizedDir) query.set("project_dir", normalizedDir);
    query.set("active_only", String(activeOnly));
    return uiBridgeFetch<OperationRecord_Serialize[]>(
      `/api/ui/operations?${query.toString()}`,
      "GET"
    );
  }
  return [];
}

export async function cancelOperation(
  operationId: string
): Promise<OperationRecord_Serialize> {
  if (isTauriRuntime()) {
    return commands.cancelOperation(operationId);
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<OperationRecord_Serialize>("/api/ui/operations/cancel", "POST", {
      operation_id: operationId,
    });
  }
  throw new Error("Operation cancellation is unavailable in browser preview mode");
}

export async function getProfileInfo(): Promise<ProfileRuntimeInfo_Serialize> {
  if (isTauriRuntime()) {
    return commands.getProfileInfo();
  }
  if (hasUiBridge()) {
    return uiBridgeFetch<ProfileRuntimeInfo_Serialize>("/api/ui/profile-info", "GET");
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
    membership_key: "local",
    membership_dir: "~/.wpmmcc-dev/memberships/local",
    plugins_dir: "~/.wpmmcc-dev/memberships/local/plugins",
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
    cpu_brand: translate(getCurrentLocale(), "bridgePreviewCpuHint"),
    cpu_physical_cores: 8,
    cpu_logical_cores: 16,
    ram_total_mb: 16384,
    ram_available_mb: 8192,
    disks: [],
    tools: [],
    proxy: { http_proxy: null, https_proxy: null, no_proxy: null },
    gpus: [],
    wsl2_status: null,
    docker_status: null,
    recommendations: [translate(getCurrentLocale(), "bridgePreviewRecommend")],
  };
}

const PURE_READ_REQUEST_COMMANDS = new Set<string>([
  "hw_doctor",
  "hw_setup_check",
  "host_profile_get",
  "host_fit_policy_get",
  "host_fit_evaluate",
  "skill_catalog",
  "mirror_race",
  "agent_scan",
  "brief_get",
  "spec_get",
  "decision_list",
  "board_list",
  "issue_list",
  "vcs_checkpoint_status",
  "checkpoint_restore_preview",
  "release_preflight",
  "release_export_manifest",
  "deploy_history_list",
  "project_list",
  "project_search",
  "project_git_remote_get",
  "project_git_identity_get",
  "project_orphan_volumes_list",
  "project_resources_list",
  "change_delta_list",
  "secret_list_keys",
  "template_preview",
  "cloud_session_status",
  "cloud_templates_list",
  "cloud_template_preview",
  "cloud_shared_projects_list",
  "cloud_org_list",
  "cloud_org_skill_catalog",
  "cloud_invitation_list",
  "p2p_identity",
  "p2p_env_check",
  "p2p_sync_diff",
  "p2p_sync_inbox",
  "runtime_catalog_list",
  "template_catalog_official",
  "env_contrast_build",
  "hardware_serial_list",
  "hardware_serial_read",
  "worktree_list",
  "audit_log_list",
  "agent_run_list",
  "running_services_list",
  "adapter_preview",
  "schemas_export",
  "container_capabilities_list",
  "container_images_list",
  "container_rules_synthesize",
  "mirror_preset_get",
  "settings_projects_dir_get",
  "mirror_route_status",
  "mirror_resolve",
  "mirror_compat_check",
  "remote_target_list",
  "remote_plan_get",
  "remote_plan_diff",
  "remote_probe",
  "remote_logs",
]);

export function createUserIntentIdempotencyKey(prefix = "ui"): string {
  const cleanPrefix = prefix.replace(/[^a-zA-Z0-9_-]/g, "") || "ui";
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${cleanPrefix}_${crypto.randomUUID().replace(/-/g, "")}`;
  }
  return `${cleanPrefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 12)}`;
}

export async function dispatch(
  projectDir: string | null,
  request: CommandRequest_Deserialize,
  idempotencyKey?: string | null
): Promise<DynamicCommandResponse_Serialize> {
  const resolvedIdemKey =
    idempotencyKey !== undefined
      ? idempotencyKey && idempotencyKey.trim()
        ? idempotencyKey.trim()
        : null
      : PURE_READ_REQUEST_COMMANDS.has(request.command)
        ? null
        : createUserIntentIdempotencyKey("ui");

  if (isTauriRuntime()) {
    return commands.dispatchCommand(projectDir, request, resolvedIdemKey);
  }
  if (hasUiBridge()) {
    const body: {
      project_dir: string | null;
      request: CommandRequest_Deserialize;
      idempotency_key?: string;
    } = {
      project_dir: projectDir,
      request,
    };
    if (resolvedIdemKey) {
      body.idempotency_key = resolvedIdemKey;
    }
    return uiBridgeFetch<DynamicCommandResponse_Serialize>("/api/ui/dispatch", "POST", body);
  }
  const locale = getCurrentLocale();
  return {
    protocol_version: "1.0",
    ok: false,
    command_id: request.command,
    project_id: null,
    advisory_warnings: [],
    data: null,
    error: {
      code: "ENV_UNAVAILABLE",
      message: translate(locale, "bridgePreviewDispatchMsg"),
      hint: translate(locale, "bridgePreviewDispatchHint"),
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

export interface AgentRunListOptions {
  status?: AgentRunStatus | null;
  limit?: number | null;
}

export interface AgentRunListResult {
  ok: boolean;
  runs: AgentRunRecord_Serialize[];
  errorMessage?: string;
}

export async function listAgentRuns(
  projectDir?: string | null,
  options?: AgentRunListOptions
): Promise<AgentRunListResult> {
  if (!isTauriRuntime() && !hasUiBridge()) {
    return { ok: true, runs: [] };
  }
  const normalizedDir = projectDir?.trim() ? projectDir.trim() : null;
  const res = await dispatch(normalizedDir, {
    command: "agent_run_list",
    params: {
      status: options?.status ?? null,
      limit: options?.limit ?? 50,
    },
  });
  if (!res.ok) {
    return {
      ok: false,
      runs: [],
      errorMessage: res.error?.message,
    };
  }
  const runs =
    res.data &&
    typeof res.data === "object" &&
    "runs" in res.data &&
    Array.isArray((res.data as { runs?: unknown }).runs)
      ? ((res.data as { runs: AgentRunRecord_Serialize[] }).runs)
      : [];
  return { ok: true, runs };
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
    throw new Error(translate(getCurrentLocale(), "bridgePreviewL3ReqIdRequired"));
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
  throw new Error(translate(getCurrentLocale(), "bridgePreviewL3ApproveMsg"));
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

export async function pickFile(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const pickFn = (commands as { pickFile?: () => Promise<string | null> }).pickFile;
  return typeof pickFn === "function" ? pickFn() : null;
}

export async function parseDeeplinkAuth(
  url: string
): Promise<DeeplinkAuthPayload_Serialize | null> {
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
  const api_url = qs.get("api_url")?.trim() || OFFICIAL_CLOUD_API_BASE_URL;
  const code = qs.get("code")?.trim() || null;
  const email = qs.get("email")?.trim() ?? "";
  const token = qs.get("token")?.trim() ?? "";
  if (code) {
    return { api_url, email, token: "", code };
  }
  if (!email || !token) return null;
  return { api_url, email, token, code: null };
}

export async function startDesktopCloudAuth(
  apiBaseUrl: string,
  allowCustomApiUrl: boolean,
  webPortalUrl?: string | null
): Promise<DesktopCloudAuthStartDto> {
  if (isTauriRuntime()) {
    return commands.startDesktopCloudAuth(
      apiBaseUrl,
      allowCustomApiUrl,
      webPortalUrl?.trim() ? webPortalUrl.trim() : null
    );
  }
  throw new Error(translate(getCurrentLocale(), "bridgePreviewDispatchMsg"));
}

export async function openExternalUrl(url: string): Promise<void> {
  const clean = url.trim();
  if (!clean) return;
  if (isTauriRuntime()) {
    const opener = await import("@tauri-apps/plugin-opener");
    await opener.openUrl(clean);
    return;
  }
  if (typeof window !== "undefined" && typeof window.open === "function") {
    window.open(clean, "_blank", "noopener,noreferrer");
  }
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

export async function touchPreviewProxyLease(
  serviceId: string,
  projectDir?: string | null
): Promise<boolean> {
  const normalizedDir = projectDir?.trim() ? projectDir.trim() : null;
  const svc = serviceId.trim() || "default";
  try {
    if (isTauriRuntime()) {
      return await commands.touchPreviewProxyLease(svc, normalizedDir);
    }
    if (hasUiBridge()) {
      const res = await uiBridgeFetch<{ ok: boolean; renewed?: boolean }>(
        "/api/ui/preview/lease",
        "POST",
        {
          service_id: svc,
          project_dir: normalizedDir,
        }
      );
      return Boolean(res.renewed);
    }
  } catch {
    return false;
  }
  return false;
}

export async function watchProject(projectDir: string): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return commands.watchProject(projectDir);
}

export async function unwatchProject(projectDir?: string | null): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  const normalizedDir = projectDir?.trim() ? projectDir.trim() : null;
  return commands.unwatchProject(normalizedDir);
}

export async function checkDesktopUpdate(): Promise<UpdateCheckDto_Serialize> {
  if (!isTauriRuntime()) {
    return {
      current_version: "0.1.0",
      update_available: false,
      latest_version: null,
      endpoint_configured: true,
      detail: translate(getCurrentLocale(), "bridgePreviewUpdateCheck"),
    };
  }
  return commands.checkDesktopUpdate();
}

export async function installDesktopUpdate(): Promise<UpdateInstallDto_Serialize> {
  if (!isTauriRuntime()) {
    return {
      installed: false,
      version: null,
      detail: translate(getCurrentLocale(), "bridgePreviewUpdateInstall"),
    };
  }
  return commands.installDesktopUpdate();
}

export function createBusEventCursorHandler(
  onEvent: (evt: BusEventDto) => void
): (payload: BusEventDto) => void {
  let lastEpoch: string | null = null;
  let lastSeq = 0;

  return (payload: BusEventDto) => {
    const seq = typeof payload.seq === "number" ? payload.seq : 0;
    const epoch = typeof payload.epoch === "string" ? payload.epoch : "";

    // Local sideband events (seq === 0: e2e.native.ping, fs.changed, sidecar.staging_failed)
    // must pass straight through without disrupting the owner event stream cursor.
    if (seq <= 0) {
      onEvent(payload);
      return;
    }

    if (payload.resync_required || payload.event === "bus.resync_required") {
      if (epoch) lastEpoch = epoch;
      lastSeq = Math.max(lastSeq, seq);
      onEvent(payload);
      return;
    }

    if (lastEpoch !== null && epoch && epoch !== lastEpoch) {
      onEvent({
        event_id: `resync_${epoch}_${seq}`,
        epoch,
        seq,
        event: "bus.resync_required",
        project_id: payload.project_id ?? null,
        env_id: payload.env_id ?? null,
        execution_id: payload.execution_id ?? null,
        detail: {
          reason: "owner_epoch_changed",
          prev_epoch: lastEpoch,
          epoch,
        },
        resync_required: true,
      });
      lastEpoch = epoch;
      lastSeq = seq;
      onEvent(payload);
      return;
    }

    if (lastEpoch !== null && seq > lastSeq + 1) {
      onEvent({
        event_id: `resync_${epoch || lastEpoch}_${seq}`,
        epoch: epoch || lastEpoch,
        seq,
        event: "bus.resync_required",
        project_id: payload.project_id ?? null,
        env_id: payload.env_id ?? null,
        execution_id: payload.execution_id ?? null,
        detail: {
          reason: "sequence_gap",
          expected_seq: lastSeq + 1,
          actual_seq: seq,
        },
        resync_required: true,
      });
      lastSeq = seq;
      onEvent(payload);
      return;
    }

    if (epoch) lastEpoch = epoch;
    lastSeq = seq;
    onEvent(payload);
  };
}

export async function subscribeBusEvents(
  onEvent: (evt: BusEventDto) => void,
  options?: { pollIntervalMs?: number }
): Promise<() => void> {
  if (isTauriRuntime()) {
    const handleEvent = createBusEventCursorHandler(onEvent);
    return listen<BusEventDto>("wpmmcc://bus-event", (event) => {
      handleEvent(event.payload);
    });
  }
  if (hasUiBridge()) {
    let stopped = false;
    let lastEpoch: string | null = null;
    let lastSeq: number | null = null;
    const pollIntervalMs =
      typeof options?.pollIntervalMs === "number" && options.pollIntervalMs > 0
        ? options.pollIntervalMs
        : 1500;

    const poll = async () => {
      if (stopped) return;
      try {
        const isInitial = lastSeq === null;
        let path = "/api/ui/events";
        if (!isInitial && lastSeq !== null) {
          const query = new URLSearchParams();
          query.set("since_seq", String(lastSeq));
          if (lastEpoch) query.set("epoch", lastEpoch);
          path = `/api/ui/events?${query.toString()}`;
        }
        const res = await uiBridgeFetch<{
          ok: boolean;
          epoch?: string;
          current_seq?: number | null;
          oldest_seq?: number | null;
          resync_required?: boolean;
          events: BusEventDto[];
          total_count?: number;
        }>(path, "GET");
        if (stopped || !res.ok || !Array.isArray(res.events)) return;

        const nextEpoch =
          typeof res.epoch === "string" && res.epoch.trim().length > 0 ? res.epoch.trim() : null;
        const currentSeq =
          typeof res.current_seq === "number"
            ? res.current_seq
            : typeof res.total_count === "number"
              ? res.total_count
              : 0;

        if (isInitial) {
          lastEpoch = nextEpoch;
          lastSeq = currentSeq;
          return;
        }

        const epochChanged =
          lastEpoch !== null && nextEpoch !== null && nextEpoch !== lastEpoch;
        const needResync = Boolean(res.resync_required) || epochChanged;
        const alreadyHasResyncEvent = res.events.some(
          (evt) => evt.resync_required || evt.event === "bus.resync_required"
        );

        if (needResync && !alreadyHasResyncEvent) {
          onEvent({
            event_id: `resync_${nextEpoch ?? lastEpoch ?? "unknown"}_${currentSeq}`,
            epoch: nextEpoch ?? lastEpoch ?? "",
            seq: currentSeq,
            event: "bus.resync_required",
            project_id: null,
            env_id: null,
            execution_id: null,
            detail: {
              reason: epochChanged ? "owner_epoch_changed" : "event_stream_resync_required",
              prev_epoch: lastEpoch,
              epoch: nextEpoch,
            },
            resync_required: true,
          });
        }

        if (nextEpoch !== null) {
          lastEpoch = nextEpoch;
        }
        lastSeq = currentSeq;

        for (const evt of res.events) {
          if (typeof evt.seq === "number" && evt.seq > 0) {
            lastSeq = Math.max(lastSeq ?? 0, evt.seq);
          }
          onEvent(evt);
        }
      } catch {
        // Ignore transient poll errors while server shuts down.
      }
    };
    void poll();
    const timer = globalThis.setInterval(() => {
      void poll();
    }, pollIntervalMs);
    return () => {
      stopped = true;
      globalThis.clearInterval(timer);
    };
  }
  return () => {};
}

export async function subscribeDeeplinkAuth(
  onPayload: (payload: DeeplinkAuthPayload_Serialize) => void
): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<DeeplinkAuthPayload_Serialize>("wpmmcc://deeplink-auth", (event) => {
    onPayload(event.payload);
  });
}

export async function subscribeCloudAuthCallback(
  onPayload: (payload: CloudAuthCallbackPayload) => void
): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<CloudAuthCallbackPayload>("wpmmcc://cloud-auth-callback", (event) => {
    onPayload(event.payload);
  });
}

export async function subscribeOwnerStatus(
  onStatus: (status: OwnerStatusDto_Serialize) => void
): Promise<() => void> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<OwnerStatusDto_Serialize>("wpmmcc://owner-status", (event) => {
    onStatus(event.payload);
  });
}

export interface PendingRemoteL3Summary {
  kind: string;
  profileName: string | null;
  targetId: string | null;
  proposalId: string | null;
  summaryPlain: string | null;
}

/** Parse redacted `request_json` for `remote.*` L3 requests so approval UI displays structured details. */
export function parsePendingRemoteL3Summary(
  commandId: string,
  requestJson: string
): PendingRemoteL3Summary | null {
  if (!commandId.startsWith("remote.")) return null;
  try {
    const parsed = JSON.parse(requestJson) as {
      params?: Record<string, unknown>;
    };
    const p = parsed?.params ?? (parsed as unknown as Record<string, unknown>);
    const str = (key: string) =>
      typeof p[key] === "string" && (p[key] as string).trim()
        ? (p[key] as string).trim()
        : null;
    const profObj = p.plan_profile as Record<string, unknown> | undefined;
    const profName =
      str("profile_name") ??
      str("activate_profile") ??
      (profObj && typeof profObj.profile_name === "string" ? profObj.profile_name : null);
    return {
      kind: commandId,
      profileName: profName,
      targetId: str("target_id"),
      proposalId: str("proposal_id"),
      summaryPlain: str("summary_plain"),
    };
  } catch {
    return null;
  }
}

export async function listRemoteTargets(): Promise<RemoteTargetSummaryDto_Serialize[]> {
  if (!isTauriRuntime() && !hasUiBridge()) return [];
  const res = await dispatch(null, { command: "remote_target_list" });
  if (res.ok && res.data && typeof res.data === "object") {
    const arr = (res.data as { targets?: unknown }).targets;
    return Array.isArray(arr) ? (arr as RemoteTargetSummaryDto_Serialize[]) : [];
  }
  return [];
}

export async function getRemotePlan(
  projectDir: string,
  profileName?: string | null
): Promise<RemotePlanReportDto_Serialize | null> {
  if (!projectDir.trim() || (!isTauriRuntime() && !hasUiBridge())) return null;
  const res = await dispatch(projectDir, {
    command: "remote_plan_get",
    params: { profile_name: profileName ?? null },
  });
  return res.ok && res.data && typeof res.data === "object"
    ? (res.data as RemotePlanReportDto_Serialize)
    : null;
}

export async function probeRemotePlan(
  projectDir: string,
  profileName?: string | null
): Promise<DynamicCommandResponse_Serialize> {
  return dispatch(projectDir, {
    command: "remote_probe",
    params: { profile_name: profileName ?? null },
  });
}

export async function diffRemotePlan(
  projectDir: string,
  options?: { profileName?: string | null; proposalId?: string | null }
): Promise<DynamicCommandResponse_Serialize> {
  return dispatch(projectDir, {
    command: "remote_plan_diff",
    params: {
      profile_name: options?.profileName ?? null,
      proposal_id: options?.proposalId ?? null,
    },
  });
}

export async function fetchRemoteLogs(
  projectDir: string,
  params: { profileName?: string | null; serviceId: string; tail?: number | null }
): Promise<DynamicCommandResponse_Serialize> {
  return dispatch(projectDir, {
    command: "remote_logs",
    params: {
      profile_name: params.profileName ?? null,
      service_id: params.serviceId,
      tail: params.tail ?? 80,
    },
  });
}
