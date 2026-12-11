import type {
  CommandRequest_Deserialize,
  DynamicCommandResponse_Serialize,
  ProfileRuntimeInfo,
} from "../bindings";
import { interpolate, translate, type MessageKey, type TranslateFn } from "../i18n";
import type {
  CheckpointDto,
  CloudTemplateItemDto,
  CloudTemplatePublishReportDto,
  L3ApprovalTicketDto,
  L3PendingRequestDto,
  OfficialTemplateSummaryDto,
  ProjectBriefDto,
  SecretKeyStatusDto,
  TemplateLockSummaryDto,
  TemplatePreviewDto,
  TemplateUpgradeDto,
  TemplateValidateReportDto,
  TemplateWizardFieldDto,
  UpdateCheckDto,
  UpdateInstallDto,
} from "../services/bridge";
import { inferPrimaryCategory } from "../utils/templateTaxonomy";
import { defaultBaseDir, joinOsPath } from "../utils/paths";
import { isNonEmptyDirError, isUnsignedTemplateError } from "../utils/templateHelpers";

export interface PendingL3Action {
  title: string;
  description: string;
  targetSummary?: string;
  confirmLabel?: string;
  danger?: boolean;
  targetProjectDir: string | null;
  sessionSeq: number;
  onConfirm: () => Promise<void>;
}

export interface IssuedL3TicketView {
  requestId: string | null;
  commandId: string;
  ticket: string;
  ttlSecs: number;
  issuedAtMs: number;
}

export interface WorkspaceSafetyBridge {
  dispatch(
    projectDir: string | null,
    request: CommandRequest_Deserialize
  ): Promise<DynamicCommandResponse_Serialize>;
  listPendingL3CliRequests(): Promise<L3PendingRequestDto[]>;
  approvePendingL3CliRequest(
    requestId: string,
    ttlSecs?: number
  ): Promise<L3ApprovalTicketDto>;
  checkDesktopUpdate(): Promise<UpdateCheckDto>;
  installDesktopUpdate(): Promise<UpdateInstallDto>;
  pickDirectory(): Promise<string | null>;
  pickFile?(): Promise<string | null>;
  copyToClipboard?(text: string): Promise<void>;
}

export interface PackWizardFieldDraft {
  key: string;
  title: string;
  field_type: string;
  default_value: string;
  options_csv: string;
  required: boolean;
}

export interface WorkspaceSafetyControllerOptions {
  initialProjectDir?: string;
  initialRefreshToken?: number;
  initialProfileInfo?: ProfileRuntimeInfo | null;
  onSelectProjectDir?: (dir: string) => void;
  onProjectsChanged?: () => void;
  t?: TranslateFn | ((key: MessageKey) => string);
  now?: () => number;
}

export interface WorkspaceSafetyState {
  projectDir: string;
  officialTpls: OfficialTemplateSummaryDto[];
  officialDestDir: string;
  officialProjName: string;
  checkpoints: CheckpointDto[];
  cpNote: string;
  cpFeedback: string | null;
  cpLoadError: string | null;
  envProfile: string;
  secretKeys: SecretKeyStatusDto[];
  secretKeyInput: string;
  secretValueInput: string;
  secretFeedback: string | null;
  secretLoadError: string | null;
  secretKeyringUnavailable: boolean;
  packOutput: string;
  packId: string;
  packName: string;
  packVersion: string;
  packDescription: string;
  packPrimaryCategory: string;
  packCategory: string;
  packWizardFields: PackWizardFieldDraft[];
  packCleanSkeleton: boolean;
  packExtraManagedPaths: string;
  packMigrationsJson: string;
  templateLock: TemplateLockSummaryDto | null;
  validateLevel: "static" | "instantiate" | "env_live";
  validating: boolean;
  validateReport: TemplateValidateReportDto | null;
  validateError: string | null;
  publishSlug: string;
  publishVisibility: "free_public" | "designated_paid" | "org";
  publishOrgId: string;
  publishTags: string;
  publishTargetId: string;
  publishChangelog: string;
  publishLicense: string;
  publishUpstreamUrl: string;
  /** Manual path or auto-bound validation bundle JSON; cleared when package identity changes (F04). */
  publishValidationPath: string;
  /** True when publishValidationPath was auto-filled from the last successful validate for this package. */
  publishValidationAutoBound: boolean;
  publishValidationBoundSha256: string;
  publishValidationBoundVersion: string;
  publishing: boolean;
  publishResult: CloudTemplatePublishReportDto | null;
  publishError: string | null;
  templateFile: string;
  importDestDir: string;
  importProjName: string;
  tplPreview: TemplatePreviewDto | null;
  wizardAnswers: Record<string, string>;
  tplUpgrade: TemplateUpgradeDto | null;
  upgradeWithMigrations: boolean;
  selectedAcceptConflicts: string[];
  selectedAcceptNewManaged: string[];
  selectedAcceptDeletes: string[];
  selectedAcceptRenames: string[];
  allowSignerChange: boolean;
  tplFeedback: string | null;
  updateCheck: UpdateCheckDto | null;
  updateInstall: UpdateInstallDto | null;
  installingUpdate: boolean;
  pendingL3: PendingL3Action | null;
  l3Busy: boolean;
  pendingCliL3Reqs: L3PendingRequestDto[];
  pendingCliL3Loading: boolean;
  pendingCliL3Error: string | null;
  issuedL3Ticket: IssuedL3TicketView | null;
  copiedL3Kind: "flag" | "token" | null;
  cloudApiUrl: string;
  cloudTemplates: CloudTemplateItemDto[];
  cloudLoading: boolean;
  cloudDestBase: string;
  cloudProjName: string;
  cloudMsg: string | null;
}

export function formatCountdownMs(remainingMs: number, expiredLabel: string): string {
  if (remainingMs <= 0) return expiredLabel;
  const totalSecs = Math.ceil(remainingMs / 1000);
  const mins = Math.floor(totalSecs / 60);
  const secs = totalSecs % 60;
  return mins > 0 ? `${mins}m ${secs}s` : `${secs}s`;
}

export function buildInitialWizardAnswers(
  fields?: TemplateWizardFieldDto[]
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!Array.isArray(fields)) return out;
  for (const field of fields) {
    if (field.default_value != null) {
      out[field.key] = field.default_value;
    } else if (Array.isArray(field.options) && field.options.length > 0) {
      out[field.key] = field.options[0];
    } else if (field.field_type === "boolean") {
      out[field.key] = "false";
    } else {
      out[field.key] = "";
    }
  }
  return out;
}

const defaultTranslator: TranslateFn = (key, vars) => translate("zh", key, vars);

export function createWorkspaceSafetyController(
  bridge: WorkspaceSafetyBridge,
  options: WorkspaceSafetyControllerOptions = {}
) {
  let translator: TranslateFn | ((key: MessageKey) => string) = options.t ?? defaultTranslator;
  const tr = (key: MessageKey, vars?: Record<string, string | number>): string =>
    interpolate((translator as TranslateFn)(key, vars), vars);
  let onSelectProjectDir = options.onSelectProjectDir ?? (() => {});
  let onProjectsChanged = options.onProjectsChanged ?? (() => {});
  const nowFn = options.now ?? (() => Date.now());

  const initialProfile = options.initialProfileInfo ?? null;
  let mounted = true;
  let activeProjectDir = options.initialProjectDir ?? "";
  let activeEnvProfile = "dev";
  let projectSessionSeq = 0;
  let envProfileSeq = 0;
  let secretWriteSeq = 0;
  let secretInputEpoch = 0;
  let l3RunSeq = 0;
  let safetyLoadSeq = 0;
  let officialLoadSeq = 0;
  let cliL3Seq = 0;
  let previewSeq = 0;
  let cloudLoadSeq = 0;
  let updateCheckSeq = 0;
  let updateInstallSeq = 0;
  let pickOfficialSeq = 0;
  let pickCloudSeq = 0;
  let copyResetTimer: ReturnType<typeof setTimeout> | null = null;

  let lastRefreshToken: number | undefined = options.initialRefreshToken;
  const packTouched = {
    id: false,
    name: false,
    version: false,
    output: false,
    primaryCategory: false,
    category: false,
    publishSlug: false,
  };
  let syncedInCurrentMount = false;
  let lastProfileInfo: ProfileRuntimeInfo | null = initialProfile;

  let state: WorkspaceSafetyState = {
    projectDir: activeProjectDir,
    officialTpls: [],
    officialDestDir: defaultBaseDir(initialProfile, "official"),
    officialProjName: tr("safetyCtrlDefaultOfficialName"),
    checkpoints: [],
    cpNote: tr("safetyCtrlDefaultCpNote"),
    cpFeedback: null,
    cpLoadError: null,
    envProfile: activeEnvProfile,
    secretKeys: [],
    secretKeyInput: "OPENAI_API_KEY",
    secretValueInput: "",
    secretFeedback: null,
    secretLoadError: null,
    secretKeyringUnavailable: false,
    packOutput: joinOsPath(defaultBaseDir(initialProfile), "my-starter.tplpkg"),
    packId: "my-starter",
    packName: tr("safetyCtrlDefaultPackName"),
    packVersion: "1.0.0",
    packDescription: "",
    packPrimaryCategory: "app-backend",
    packCategory: "fullstack",
    packWizardFields: [],
    packCleanSkeleton: true,
    packExtraManagedPaths: "",
    packMigrationsJson: "",
    templateLock: null,
    validateLevel: "instantiate",
    validating: false,
    validateReport: null,
    validateError: null,
    publishSlug: "my-starter",
    publishVisibility: "free_public",
    publishOrgId: "",
    publishTags: "",
    publishTargetId: "",
    publishChangelog: "",
    publishLicense: "",
    publishUpstreamUrl: "",
    publishValidationPath: "",
    publishValidationAutoBound: false,
    publishValidationBoundSha256: "",
    publishValidationBoundVersion: "",
    publishing: false,
    publishResult: null,
    publishError: null,
    templateFile: joinOsPath(defaultBaseDir(initialProfile), "my-starter.tplpkg"),
    importDestDir: defaultBaseDir(initialProfile, "from-tpl"),
    importProjName: tr("safetyCtrlDefaultImportName"),
    tplPreview: null,
    wizardAnswers: {},
    tplUpgrade: null,
    upgradeWithMigrations: false,
    selectedAcceptConflicts: [],
    selectedAcceptNewManaged: [],
    selectedAcceptDeletes: [],
    selectedAcceptRenames: [],
    allowSignerChange: false,
    tplFeedback: null,
    updateCheck: null,
    updateInstall: null,
    installingUpdate: false,
    pendingL3: null,
    l3Busy: false,
    pendingCliL3Reqs: [],
    pendingCliL3Loading: false,
    pendingCliL3Error: null,
    issuedL3Ticket: null,
    copiedL3Kind: null,
    cloudApiUrl: "https://api.wpmmcc.dev",
    cloudTemplates: [],
    cloudLoading: false,
    cloudDestBase: defaultBaseDir(initialProfile, "cloud"),
    cloudProjName: tr("safetyCtrlDefaultCloudName"),
    cloudMsg: null,
  };

  const listeners = new Set<() => void>();

  const emit = () => {
    if (!mounted) return;
    for (const listener of listeners) {
      listener();
    }
  };

  const updateState = (
    patch: Partial<WorkspaceSafetyState> | ((prev: WorkspaceSafetyState) => WorkspaceSafetyState)
  ) => {
    if (!mounted) return;
    state = typeof patch === "function" ? patch(state) : { ...state, ...patch };
    emit();
  };

  const isCurrentProjectSession = (targetDir: string, sessSeq: number): boolean =>
    mounted && activeProjectDir === targetDir && projectSessionSeq === sessSeq;

  const loadOfficialTemplates = async () => {
    const seq = ++officialLoadSeq;
    try {
      const res = await bridge.dispatch(null, { command: "template_catalog_official" });
      if (!mounted || seq !== officialLoadSeq) return;
      if (res.ok && res.data && typeof res.data === "object" && "templates" in res.data) {
        updateState({
          officialTpls: (res.data as { templates: OfficialTemplateSummaryDto[] }).templates,
        });
      }
    } catch {
      return;
    }
  };

  const loadSafetyData = async () => {
    const targetDir = activeProjectDir;
    const targetEnv = activeEnvProfile;
    const seq = ++safetyLoadSeq;
    const sessSeq = projectSessionSeq;

    if (!targetDir.trim()) {
      if (isCurrentProjectSession(targetDir, sessSeq)) {
        updateState({
          checkpoints: [],
          secretKeys: [],
          cpLoadError: null,
          secretLoadError: null,
          secretKeyringUnavailable: false,
        });
      }
      return;
    }

    try {
      const [cpRes, secRes] = await Promise.all([
        bridge.dispatch(targetDir, { command: "vcs_checkpoint_status" }),
        bridge.dispatch(targetDir, {
          command: "secret_list_keys",
          params: { env_profile: targetEnv },
        }),
      ]);

      if (
        !mounted ||
        seq !== safetyLoadSeq ||
        sessSeq !== projectSessionSeq ||
        activeProjectDir !== targetDir ||
        activeEnvProfile !== targetEnv
      ) {
        return;
      }

      let nextCheckpoints: CheckpointDto[] = [];
      let nextCpLoadError: string | null = null;
      if (cpRes.ok && cpRes.data && typeof cpRes.data === "object" && "checkpoints" in cpRes.data) {
        nextCheckpoints = (cpRes.data as { checkpoints: CheckpointDto[] }).checkpoints;
      } else {
        nextCpLoadError = cpRes.error?.message ?? tr("safetyCtrlCpLoadFail");
      }

      let nextSecretKeys: SecretKeyStatusDto[] = [];
      let nextSecretLoadError: string | null = null;
      let nextKeyringUnavailable = false;
      if (secRes.ok && secRes.data && typeof secRes.data === "object" && "keys" in secRes.data) {
        nextSecretKeys = (secRes.data as { keys: SecretKeyStatusDto[] }).keys;
      } else {
        nextSecretLoadError = secRes.error?.message ?? tr("safetyCtrlSecLoadFail");
        nextKeyringUnavailable =
          secRes.error?.code === "KEYRING_UNAVAILABLE" ||
          (secRes.error?.message ?? "").includes("KEYRING_UNAVAILABLE");
      }

      updateState({
        checkpoints: nextCheckpoints,
        cpLoadError: nextCpLoadError,
        secretKeys: nextSecretKeys,
        secretLoadError: nextSecretLoadError,
        secretKeyringUnavailable: nextKeyringUnavailable,
      });

      // Best-effort template lineage & smart prefill fetch (never blocks or fails checkpoints/secrets).
      void bridge
        .dispatch(targetDir, {
          command: "brief_get",
          params: { include_standards: false, include_open_issues: false },
        })
        .then((briefRes) => {
          if (
            !mounted ||
            seq !== safetyLoadSeq ||
            sessSeq !== projectSessionSeq ||
            activeProjectDir !== targetDir
          ) {
            return;
          }
          if (!briefRes?.ok || !briefRes.data || typeof briefRes.data !== "object") {
            return;
          }
          const brief = briefRes.data as Partial<ProjectBriefDto>;
          const lock = brief.template_lock ?? null;
          const proj = brief.project;
          if (!lock && !proj) return;

          const patch: Partial<WorkspaceSafetyState> = { templateLock: lock };
          const suggestedId = lock?.template_id || proj?.slug;
          const suggestedName = proj?.name || lock?.template_id;
          if (suggestedId && !packTouched.id) {
            patch.packId = suggestedId;
            if (!packTouched.publishSlug) patch.publishSlug = suggestedId;
          }
          if (suggestedName && !packTouched.name) {
            patch.packName = suggestedName;
          }
          if (lock?.template_version && !packTouched.version) {
            patch.packVersion = lock.template_version;
          }
          if (lock?.primary_category && !packTouched.primaryCategory) {
            patch.packPrimaryCategory = lock.primary_category;
          }
          if (lock?.category && !packTouched.category) {
            patch.packCategory = lock.category;
          }
          if (suggestedId && !packTouched.output) {
            patch.packOutput = joinOsPath(
              defaultBaseDir(lastProfileInfo),
              `${suggestedId}.tplpkg`
            );
          }
          updateState(patch);
        })
        .catch(() => {});
    } catch (err) {
      if (
        !mounted ||
        seq !== safetyLoadSeq ||
        sessSeq !== projectSessionSeq ||
        activeProjectDir !== targetDir ||
        activeEnvProfile !== targetEnv
      ) {
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      updateState({
        checkpoints: [],
        cpLoadError: msg,
        secretKeys: [],
        secretLoadError: msg,
      });
    }
  };

  const loadPendingCliL3 = async () => {
    const seq = ++cliL3Seq;
    updateState({ pendingCliL3Loading: true, pendingCliL3Error: null });
    try {
      const items = await bridge.listPendingL3CliRequests();
      if (!mounted || seq !== cliL3Seq) return;
      updateState({ pendingCliL3Reqs: items });
    } catch (err) {
      if (!mounted || seq !== cliL3Seq) return;
      updateState({
        pendingCliL3Error:
          err instanceof Error ? err.message : tr("l3QueueLoadFailed"),
      });
    } finally {
      if (mounted && seq === cliL3Seq) {
        updateState({ pendingCliL3Loading: false });
      }
    }
  };

  const syncProfileInfo = (profileInfo: ProfileRuntimeInfo | null) => {
    if (!profileInfo || profileInfo === lastProfileInfo) return;
    lastProfileInfo = profileInfo;
    updateState((prev) => ({
      ...prev,
      cloudDestBase: prev.cloudDestBase.startsWith("~/wpmmcc-projects")
        ? defaultBaseDir(profileInfo, "cloud")
        : prev.cloudDestBase,
      officialDestDir: prev.officialDestDir.startsWith("~/wpmmcc-projects")
        ? defaultBaseDir(profileInfo, "official")
        : prev.officialDestDir,
      packOutput: prev.packOutput.startsWith("~/wpmmcc-projects")
        ? joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
        : prev.packOutput,
      templateFile: prev.templateFile.startsWith("~/wpmmcc-projects")
        ? joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
        : prev.templateFile,
      importDestDir: prev.importDestDir.startsWith("~/wpmmcc-projects")
        ? defaultBaseDir(profileInfo, "from-tpl")
        : prev.importDestDir,
    }));
  };

  const syncProps = (
    nextProjectDir: string,
    nextRefreshToken?: number,
    profileInfo?: ProfileRuntimeInfo | null
  ) => {
    if (profileInfo !== undefined) {
      syncProfileInfo(profileInfo);
    }
    const projectChanged = nextProjectDir !== activeProjectDir;
    const isFirstSyncInMount = !syncedInCurrentMount;
    const refreshChanged = nextRefreshToken !== lastRefreshToken;
    if (!isFirstSyncInMount && !projectChanged && !refreshChanged) {
      return;
    }
    syncedInCurrentMount = true;
    lastRefreshToken = nextRefreshToken;

    if (projectChanged) {
      activeProjectDir = nextProjectDir;
      projectSessionSeq += 1;
      secretWriteSeq += 1;
      secretInputEpoch += 1;
      l3RunSeq += 1;
      safetyLoadSeq += 1;
      previewSeq += 1;
      updateState({
        projectDir: nextProjectDir,
        checkpoints: [],
        secretKeys: [],
        cpFeedback: null,
        cpLoadError: null,
        secretFeedback: null,
        secretLoadError: null,
        secretKeyringUnavailable: false,
        secretValueInput: "",
        tplUpgrade: null,
        templateLock: null,
        validateReport: null,
        validateError: null,
        publishResult: null,
        publishError: null,
        selectedAcceptConflicts: [],
        selectedAcceptNewManaged: [],
        selectedAcceptDeletes: [],
        selectedAcceptRenames: [],
        allowSignerChange: false,
        tplFeedback: null,
        pendingL3: null,
        l3Busy: false,
      });
      packTouched.id = false;
      packTouched.name = false;
      packTouched.version = false;
      packTouched.output = false;
      packTouched.primaryCategory = false;
      packTouched.category = false;
      packTouched.publishSlug = false;
    }

    void loadSafetyData();
    void loadPendingCliL3();
  };

  const setEnvProfile = (nextEnvProfile: string) => {
    if (nextEnvProfile === activeEnvProfile) return;
    activeEnvProfile = nextEnvProfile;
    envProfileSeq += 1;
    secretWriteSeq += 1;
    safetyLoadSeq += 1;
    updateState({
      envProfile: nextEnvProfile,
      secretKeys: [],
      secretFeedback: null,
      secretLoadError: null,
      secretKeyringUnavailable: false,
    });
    void loadSafetyData();
  };

  const handleApprovePendingCliL3 = (req: L3PendingRequestDto) => {
    const scopeLabel = req.project_dir || req.project_scope;
    const sessSeq = projectSessionSeq;
    updateState({
      pendingL3: {
        title: `${tr("l3QueueConfirmTitle")} (${req.request_id})`,
        description: `${tr("l3QueueConfirmDesc")} (${req.command_id})`,
        targetSummary: `${req.request_id} · ${req.command_id} · ${scopeLabel}`,
        danger: true,
        targetProjectDir: null,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          if (!mounted || sessSeq !== projectSessionSeq) return;
          updateState({ pendingCliL3Error: null });
          try {
            const minted = await bridge.approvePendingL3CliRequest(req.request_id, 60);
            if (!mounted || sessSeq !== projectSessionSeq) return;
            updateState({
              issuedL3Ticket: {
                requestId: minted.request_id ?? req.request_id,
                commandId: req.command_id,
                ticket: minted.ticket,
                ttlSecs: minted.ttl_secs,
                issuedAtMs: nowFn(),
              },
              copiedL3Kind: null,
            });
            await loadPendingCliL3();
          } catch (err) {
            if (!mounted || sessSeq !== projectSessionSeq) return;
            updateState({
              pendingCliL3Error:
                err instanceof Error ? err.message : tr("l3QueueApproveFailed"),
            });
            await loadPendingCliL3();
          }
        },
      },
    });
  };

  const handleCopyL3Ticket = async (kind: "flag" | "token") => {
    if (!state.issuedL3Ticket || !mounted) return;
    const text =
      kind === "flag"
        ? `--ui-ticket ${state.issuedL3Ticket.ticket}`
        : state.issuedL3Ticket.ticket;
    try {
      const copyFn =
        bridge.copyToClipboard ?? ((txt: string) => navigator.clipboard.writeText(txt));
      await copyFn(text);
      if (!mounted) return;
      if (copyResetTimer !== null) {
        clearTimeout(copyResetTimer);
        copyResetTimer = null;
      }
      updateState({ copiedL3Kind: kind });
      copyResetTimer = setTimeout(() => {
        copyResetTimer = null;
        if (!mounted) return;
        updateState((prev) => ({
          ...prev,
          copiedL3Kind: prev.copiedL3Kind === kind ? null : prev.copiedL3Kind,
        }));
      }, 2000);
    } catch {
      if (!mounted) return;
      updateState({
        pendingCliL3Error: tr("l3QueueCopyFailed"),
      });
    }
  };

  const runL3Confirmed = async () => {
    const current = state.pendingL3;
    if (!current || !mounted) return;
    if (
      current.sessionSeq !== projectSessionSeq ||
      (current.targetProjectDir !== null && current.targetProjectDir !== activeProjectDir)
    ) {
      updateState((prev) =>
        prev.pendingL3 === current ? { ...prev, pendingL3: null, l3Busy: false } : prev
      );
      return;
    }
    const runSeq = ++l3RunSeq;
    updateState({ l3Busy: true });
    try {
      await current.onConfirm();
    } catch (err) {
      if (mounted && runSeq === l3RunSeq && current.sessionSeq === projectSessionSeq) {
        updateState({
          pendingCliL3Error: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      if (mounted && runSeq === l3RunSeq && current.sessionSeq === projectSessionSeq) {
        updateState((prev) => ({
          ...prev,
          l3Busy: false,
          pendingL3: prev.pendingL3 === current ? null : prev.pendingL3,
        }));
      }
    }
  };

  const handleUseOfficialTemplate = async (templateId: string) => {
    const sessSeq = projectSessionSeq;
    const target = joinOsPath(state.officialDestDir.trim(), templateId);
    const projName = state.officialProjName.trim() || templateId;
    try {
      const res = await bridge.dispatch(null, {
        command: "template_instantiate_official",
        params: {
          template_id: templateId,
          dest_dir: target,
          project_name: projName,
          overwrite: false,
        },
      });
      if (!mounted || sessSeq !== projectSessionSeq) return;
      if (res.ok) {
        updateState({ tplFeedback: tr("safetyCtrlOfficialCreated", { target }) });
        onSelectProjectDir(target);
        onProjectsChanged();
      } else if (isNonEmptyDirError(res.error)) {
        updateState({
          pendingL3: {
            title: tr("safetyCtrlOverwriteTitle"),
            description: tr("safetyCtrlOverwriteOfficialDesc"),
            targetSummary: `${templateId} -> ${target}`,
            confirmLabel: tr("safetyCtrlOverwriteConfirmBtn"),
            danger: true,
            targetProjectDir: null,
            sessionSeq: sessSeq,
            onConfirm: async () => {
              if (!mounted || sessSeq !== projectSessionSeq) return;
              try {
                const retry = await bridge.dispatch(null, {
                  command: "template_instantiate_official",
                  params: {
                    template_id: templateId,
                    dest_dir: target,
                    project_name: projName,
                    overwrite: true,
                  },
                });
                if (!mounted || sessSeq !== projectSessionSeq) return;
                if (retry.ok) {
                  updateState({
                    tplFeedback: tr("safetyCtrlOfficialOverwriteCreated", { target }),
                  });
                  onSelectProjectDir(target);
                  onProjectsChanged();
                } else {
                  updateState({
                    tplFeedback: tr("wizardInitOverwriteFailed", {
                      message: retry.error?.message ?? "",
                    }),
                  });
                }
              } catch (err) {
                if (!mounted || sessSeq !== projectSessionSeq) return;
                updateState({
                  tplFeedback: tr("wizardInitOverwriteFailed", {
                    message: err instanceof Error ? err.message : String(err),
                  }),
                });
              }
            },
          },
        });
      } else {
        updateState({
          tplFeedback: tr("wizardOfficialFailed", {
            message: res.error?.message ?? "",
          }),
        });
      }
    } catch (err) {
      if (!mounted || sessSeq !== projectSessionSeq) return;
      updateState({
        tplFeedback: tr("wizardOfficialFailed", {
          message: err instanceof Error ? err.message : String(err),
        }),
      });
    }
  };

  const handleCreateCheckpoint = async () => {
    const targetDir = activeProjectDir;
    const sessSeq = projectSessionSeq;
    if (!targetDir.trim()) return;
    try {
      const res = await bridge.dispatch(targetDir, {
        command: "vcs_checkpoint_create",
        params: { note: state.cpNote.trim() || tr("safetyCtrlCpManualNote") },
      });
      if (!isCurrentProjectSession(targetDir, sessSeq)) return;
      updateState({
        cpFeedback: res.ok
          ? tr("safetyCtrlCpCreated")
          : tr("safetyCtrlCpCreateFail", { message: res.error?.message ?? "" }),
      });
      await loadSafetyData();
    } catch (err) {
      if (!isCurrentProjectSession(targetDir, sessSeq)) return;
      updateState({
        cpFeedback: tr("safetyCtrlCpCreateFail", {
          message: err instanceof Error ? err.message : String(err),
        }),
      });
    }
  };

  const handleRestoreCheckpoint = (checkpointId: string) => {
    const targetDir = activeProjectDir;
    const sessSeq = projectSessionSeq;
    if (!targetDir.trim()) return;
    updateState({
      pendingL3: {
        title: tr("safetyCtrlCpRestoreTitle", { id: checkpointId }),
        description: tr("safetyCtrlCpRestoreDesc"),
        targetSummary: `${targetDir} <- ${checkpointId}`,
        danger: true,
        targetProjectDir: targetDir,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          if (!isCurrentProjectSession(targetDir, sessSeq)) return;
          try {
            const res = await bridge.dispatch(targetDir, {
              command: "vcs_checkpoint_restore",
              params: { checkpoint_id: checkpointId },
            });
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            if (res.ok && res.data && typeof res.data === "object") {
              const rep = res.data as { safety_checkpoint_id: string; restored_files_count: number };
              updateState({
                cpFeedback: tr("safetyCtrlCpRestored", {
                  id: checkpointId,
                  count: rep.restored_files_count,
                  safetyId: rep.safety_checkpoint_id,
                }),
              });
              await loadSafetyData();
              if (isCurrentProjectSession(targetDir, sessSeq)) {
                onProjectsChanged();
              }
            } else {
              updateState({
                cpFeedback: tr("safetyCtrlCpRestoreFail", {
                  message: res.error?.message ?? "",
                }),
              });
            }
          } catch (err) {
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            updateState({
              cpFeedback: tr("safetyCtrlCpRestoreFail", {
                message: err instanceof Error ? err.message : String(err),
              }),
            });
          }
        },
      },
    });
  };

  const handleSetSecret = async () => {
    const targetDir = activeProjectDir;
    const targetEnv = activeEnvProfile;
    const sessSeq = projectSessionSeq;
    if (!targetDir.trim() || !state.secretKeyInput.trim() || !state.secretValueInput) return;
    const capturedEnvProfileSeq = envProfileSeq;
    const writeSeq = ++secretWriteSeq;
    const capturedInputEpoch = secretInputEpoch;
    const keyUpper = state.secretKeyInput.trim().toUpperCase();
    const isSameSecretWriteContext = () =>
      isCurrentProjectSession(targetDir, sessSeq) &&
      activeEnvProfile === targetEnv &&
      envProfileSeq === capturedEnvProfileSeq &&
      secretWriteSeq === writeSeq;
    try {
      const res = await bridge.dispatch(targetDir, {
        command: "secret_set",
        params: {
          key: keyUpper,
          value: state.secretValueInput,
          env_profile: targetEnv,
        },
      });
      if (!isSameSecretWriteContext()) {
        return;
      }
      if (res.ok) {
        const nextPatch: Partial<WorkspaceSafetyState> = {
          secretFeedback: tr("safetyCtrlSecretSaved", { key: keyUpper }),
          secretKeyringUnavailable: false,
        };
        if (secretInputEpoch === capturedInputEpoch) {
          nextPatch.secretValueInput = "";
        }
        updateState(nextPatch);
        await loadSafetyData();
      } else {
        const isKeyringErr =
          res.error?.code === "KEYRING_UNAVAILABLE" ||
          (res.error?.message ?? "").includes("KEYRING_UNAVAILABLE");
        updateState({
          secretFeedback: tr("safetyCtrlSecretSaveFail", {
            message: res.error?.message ?? "",
          }),
          secretKeyringUnavailable: isKeyringErr,
        });
      }
    } catch (err) {
      if (!isSameSecretWriteContext()) return;
      updateState({
        secretFeedback: tr("safetyCtrlSecretSaveFail", {
          message: err instanceof Error ? err.message : String(err),
        }),
      });
    }
  };

  const handlePackTemplate = async () => {
    const targetDir = activeProjectDir;
    const sessSeq = projectSessionSeq;
    if (!targetDir.trim()) return;
    const extraManaged = state.packExtraManagedPaths
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    let parsedMigrations: { renames: Array<{ from: string; to: string }> } | null = null;
    const rawMigrations = state.packMigrationsJson.trim();
    if (rawMigrations.length > 0) {
      try {
        const obj = JSON.parse(rawMigrations) as unknown;
        if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
          throw new Error("expected JSON object with renames array");
        }
        const renamesRaw = (obj as { renames?: unknown }).renames;
        if (renamesRaw !== undefined) {
          if (!Array.isArray(renamesRaw)) {
            throw new Error("renames must be an array");
          }
          const renames: Array<{ from: string; to: string }> = [];
          for (const item of renamesRaw) {
            if (
              !item ||
              typeof item !== "object" ||
              typeof (item as { from?: unknown }).from !== "string" ||
              typeof (item as { to?: unknown }).to !== "string"
            ) {
              throw new Error("each rename rule must have string from and to fields");
            }
            renames.push({
              from: (item as { from: string }).from,
              to: (item as { to: string }).to,
            });
          }
          parsedMigrations = { renames };
        } else {
          parsedMigrations = { renames: [] };
        }
      } catch (err) {
        updateState({
          tplFeedback: tr("safetyCtrlPackMigrationsInvalid", {
            message: err instanceof Error ? err.message : String(err),
          }),
        });
        return;
      }
    }
    const outPath = state.packOutput.trim();
    const wizardFields = state.packWizardFields
      .map((f) => ({
        key: f.key.trim(),
        title: f.title.trim() || f.key.trim(),
        field_type: f.field_type || "string",
        default_value: f.default_value.trim() ? f.default_value.trim() : null,
        options: f.options_csv
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        required: f.required,
      }))
      .filter((f) => f.key.length > 0);
    const primaryCat =
      state.packPrimaryCategory.trim() || inferPrimaryCategory(state.packCategory);
    const leafCat = state.packCategory.trim() || "general";
    try {
      const res = await bridge.dispatch(targetDir, {
        command: "template_pack",
        params: {
          output_path: outPath,
          template_id: state.packId.trim(),
          name: state.packName.trim(),
          version: state.packVersion.trim(),
          description: state.packDescription.trim() || tr("safetyCtrlPackDesc"),
          clean_skeleton: state.packCleanSkeleton,
          extra_managed_paths: extraManaged,
          migrations: parsedMigrations,
          primary_category: primaryCat,
          category: leafCat,
          wizard_fields: wizardFields,
        },
      });
      if (!isCurrentProjectSession(targetDir, sessSeq)) return;
      if (res.ok) {
        // F04: repack changes package identity — invalidate auto-bound (and stale) validation credentials.
        updateState({
          templateFile: outPath,
          tplPreview: null,
          wizardAnswers: {},
          tplFeedback: tr("safetyCtrlPackOk", { outPath }),
          publishValidationPath: "",
          publishValidationAutoBound: false,
          publishValidationBoundSha256: "",
          publishValidationBoundVersion: "",
          validateReport: null,
        });
      } else {
        updateState({
          tplFeedback: tr("safetyCtrlPackFail", { message: res.error?.message ?? "" }),
        });
      }
    } catch (err) {
      if (!isCurrentProjectSession(targetDir, sessSeq)) return;
      updateState({
        tplFeedback: tr("safetyCtrlPackFail", {
          message: err instanceof Error ? err.message : String(err),
        }),
      });
    }
  };

  const handleValidatePackage = async () => {
    const sessSeq = projectSessionSeq;
    const pkgPath = state.templateFile.trim() || state.packOutput.trim();
    if (!pkgPath) return;
    updateState({ validating: true, validateError: null, validateReport: null });
    const defaultAnswers: Record<string, string> = {};
    for (const f of state.packWizardFields) {
      const k = f.key.trim();
      if (!k) continue;
      const v = f.default_value.trim() || f.options_csv.split(",")[0]?.trim() || "";
      if (v) {
        defaultAnswers[k] = v;
      }
    }
    try {
      const res = await bridge.dispatch(null, {
        command: "template_validate",
        params: {
          template_path: pkgPath,
          level: state.validateLevel,
          wizard_answers: defaultAnswers,
        },
      });
      if (!mounted || sessSeq !== projectSessionSeq) return;
      if (res.ok && res.data) {
        const report = res.data as TemplateValidateReportDto;
        const patch: Partial<WorkspaceSafetyState> = {
          validating: false,
          validateReport: report,
          validateError: report.passed ? null : (report.errors ?? []).join("; "),
        };
        if (report.passed && report.bundle) {
          const sha = report.bundle.package_sha256 || "";
            const ver = report.bundle.version || state.packVersion.trim();
          const shouldReplaceAuto =
            state.publishValidationAutoBound ||
            !state.publishValidationPath.trim() ||
            (state.publishValidationBoundSha256 &&
              state.publishValidationBoundSha256 !== sha);
          if (shouldReplaceAuto) {
            patch.publishValidationPath = JSON.stringify(report.bundle);
            patch.publishValidationAutoBound = true;
            patch.publishValidationBoundSha256 = sha;
            patch.publishValidationBoundVersion = ver;
          }
        }
        updateState(patch);
      } else {
        updateState({
          validating: false,
          validateReport: null,
          validateError: res.error?.message ?? "",
        });
      }
    } catch (err) {
      if (!mounted || sessSeq !== projectSessionSeq) return;
      updateState({
        validating: false,
        validateReport: null,
        validateError: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const handlePublishToCloud = () => {
    const pkgPath = state.templateFile.trim() || state.packOutput.trim();
    if (!pkgPath) return;
    const sessSeq = projectSessionSeq;
    const slugVal = state.publishSlug.trim() || state.packId.trim();
    const nameVal = state.packName.trim() || slugVal;
    const verVal = state.packVersion.trim();
    const targetId = state.publishTargetId.trim() || null;
    const validationVal = state.publishValidationPath.trim() || null;
    const tags = state.publishTags
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    updateState({
      pendingL3: {
        title: tr("safetyTplPublishConfirmTitle"),
        description: tr("safetyTplPublishConfirmDesc"),
        targetSummary: targetId ? `${targetId} <= ${pkgPath}` : `${slugVal} <= ${pkgPath}`,
        confirmLabel: tr("safetyTplPublishBtn"),
        danger: false,
        targetProjectDir: activeProjectDir,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          updateState({ publishing: true, publishError: null, publishResult: null });
          try {
            // F04: refuse publish when auto-bound credentials disagree with current pack version.
            if (
              state.publishValidationAutoBound &&
              state.publishValidationBoundVersion &&
              verVal &&
              state.publishValidationBoundVersion !== verVal
            ) {
              updateState({
                publishing: false,
                publishError: tr("safetyTplPublishValidationVersionMismatch", {
                  bound: state.publishValidationBoundVersion,
                  current: verVal,
                }),
              });
              return;
            }
            const res = await bridge.dispatch(null, {
              command: "template_cloud_publish",
              params: {
                api_base_url: state.cloudApiUrl.trim() || null,
                template_path: pkgPath,
                validation_bundle_path: validationVal,
                target_template_id: targetId,
                slug: slugVal || null,
                name: nameVal || null,
                version: verVal || null,
                description: state.packDescription.trim() || null,
                primary_category: state.packPrimaryCategory || null,
                category: state.packCategory || null,
                visibility: state.publishVisibility,
                changelog: state.publishChangelog.trim() || null,
                tags,
                license: state.publishLicense.trim() || null,
                upstream_url: state.publishUpstreamUrl.trim() || null,
                org_id:
                  state.publishVisibility === "org"
                    ? state.publishOrgId.trim() || null
                    : null,
              },
            });
            if (!mounted || sessSeq !== projectSessionSeq) return;
            if (res.ok && res.data) {
              const rep = res.data as CloudTemplatePublishReportDto;
              updateState({
                publishing: false,
                publishResult: rep,
                publishTargetId: rep.template_id || state.publishTargetId,
              });
            } else {
              updateState({
                publishing: false,
                publishError: res.error?.message ?? "",
              });
            }
          } catch (err) {
            if (!mounted || sessSeq !== projectSessionSeq) return;
            updateState({
              publishing: false,
              publishError: err instanceof Error ? err.message : String(err),
            });
          }
        },
      },
    });
  };

  const handlePreviewTemplate = async () => {
    const seq = ++previewSeq;
    const sessSeq = projectSessionSeq;
    try {
      const res = await bridge.dispatch(null, {
        command: "template_preview",
        params: { template_path: state.templateFile.trim() },
      });
      if (!mounted || seq !== previewSeq || sessSeq !== projectSessionSeq) return;
      if (res.ok && res.data) {
        const preview = res.data as TemplatePreviewDto;
        updateState({
          tplPreview: preview,
          wizardAnswers: buildInitialWizardAnswers(preview.wizard_fields),
          tplFeedback: null,
        });
      } else {
        updateState({
          tplPreview: null,
          wizardAnswers: {},
          tplFeedback: tr("safetyCtrlPreviewFail", { message: res.error?.message ?? "" }),
        });
      }
    } catch (err) {
      if (!mounted || seq !== previewSeq || sessSeq !== projectSessionSeq) return;
      updateState({
        tplPreview: null,
        wizardAnswers: {},
        tplFeedback: tr("safetyCtrlPreviewFail", {
          message: err instanceof Error ? err.message : String(err),
        }),
      });
    }
  };

  const executeTemplateImportAttempt = async (
    tplPath: string,
    dest: string,
    projName: string,
    opts: { overwrite: boolean; allowUnsigned: boolean; answers: Record<string, string> },
    sessSeq: number
  ) => {
    if (!mounted || sessSeq !== projectSessionSeq) return;
    let res: DynamicCommandResponse_Serialize;
    try {
      res = await bridge.dispatch(null, {
        command: "template_import",
        params: {
          template_path: tplPath,
          dest_dir: dest,
          project_name: projName,
          overwrite: opts.overwrite,
          allow_unsigned: opts.allowUnsigned,
          wizard_answers: opts.answers,
        },
      });
    } catch (err) {
      if (!mounted || sessSeq !== projectSessionSeq) return;
      const errMsg = err instanceof Error ? err.message : String(err);
      updateState({
        tplFeedback: opts.overwrite
          ? tr("safetyCtrlImportOverwriteFail", { message: errMsg })
          : tr("safetyCtrlImportFail", { message: errMsg }),
      });
      return;
    }
    if (!mounted || sessSeq !== projectSessionSeq) return;
    if (res.ok) {
      updateState({
        tplFeedback: opts.overwrite
          ? tr("safetyCtrlImportOverwriteOk", { dest })
          : tr("safetyCtrlImportOk", { dest }),
      });
      onSelectProjectDir(dest);
      onProjectsChanged();
      return;
    }
    if (!opts.allowUnsigned && isUnsignedTemplateError(res.error)) {
      updateState({
        pendingL3: {
          title: tr("safetyCtrlUnsignedTitle"),
          description: tr("safetyCtrlUnsignedDesc"),
          targetSummary: tr("safetyCtrlUnsignedTarget", { tplPath, dest }),
          confirmLabel: tr("safetyCtrlUnsignedConfirmBtn"),
          danger: true,
          targetProjectDir: null,
          sessionSeq: sessSeq,
          onConfirm: async () => {
            await executeTemplateImportAttempt(
              tplPath,
              dest,
              projName,
              {
                overwrite: opts.overwrite,
                allowUnsigned: true,
                answers: opts.answers,
              },
              sessSeq
            );
          },
        },
      });
      return;
    }
    if (!opts.overwrite && isNonEmptyDirError(res.error)) {
      updateState({
        pendingL3: {
          title: tr("safetyCtrlOverwriteTitle"),
          description: tr("safetyCtrlOverwriteLocalDesc"),
          targetSummary: `${tplPath} -> ${dest}`,
          confirmLabel: tr("safetyCtrlOverwriteConfirmBtn"),
          danger: true,
          targetProjectDir: null,
          sessionSeq: sessSeq,
          onConfirm: async () => {
            await executeTemplateImportAttempt(
              tplPath,
              dest,
              projName,
              {
                overwrite: true,
                allowUnsigned: opts.allowUnsigned,
                answers: opts.answers,
              },
              sessSeq
            );
          },
        },
      });
      return;
    }
    const errMsg = res.error?.message ?? "";
    updateState({
      tplFeedback: opts.overwrite
        ? tr("safetyCtrlImportOverwriteFail", { message: errMsg })
        : tr("safetyCtrlImportFail", { message: errMsg }),
    });
  };

  const handleImportTemplate = () => {
    const sessSeq = projectSessionSeq;
    const tplPath = state.templateFile.trim();
    const dest = state.importDestDir.trim();
    const projName = state.importProjName.trim();
    if (state.tplPreview?.recipe_valid === false) {
      updateState({
        tplFeedback: tr("safetyCtrlRecipeInvalid"),
      });
      return;
    }
    const missingRequired = (state.tplPreview?.wizard_fields ?? []).filter(
      (f) => f.required && !(state.wizardAnswers[f.key] ?? "").trim()
    );
    if (missingRequired.length > 0) {
      updateState({
        tplFeedback: tr("wizardMissingRequiredParams", {
          fields: missingRequired.map((f) => f.title || f.key).join(", "),
        }),
      });
      return;
    }
    const answersSnapshot = { ...state.wizardAnswers };
    if (state.tplPreview?.signature_trust_level === "unsigned") {
      updateState({
        pendingL3: {
          title: tr("safetyCtrlUnsignedTitle"),
          description: tr("safetyCtrlUnsignedDesc"),
          targetSummary: tr("safetyCtrlUnsignedTarget", { tplPath, dest }),
          confirmLabel: tr("safetyCtrlUnsignedConfirmBtn"),
          danger: true,
          targetProjectDir: null,
          sessionSeq: sessSeq,
          onConfirm: async () => {
            await executeTemplateImportAttempt(
              tplPath,
              dest,
              projName,
              {
                overwrite: false,
                allowUnsigned: true,
                answers: answersSnapshot,
              },
              sessSeq
            );
          },
        },
      });
      return;
    }
    updateState({
      pendingL3: {
        title: tr("safetyCtrlImportConfirmTitle"),
        description: tr("safetyCtrlImportConfirmDesc"),
        targetSummary: `${tplPath} -> ${dest}`,
        targetProjectDir: null,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          await executeTemplateImportAttempt(
            tplPath,
            dest,
            projName,
            {
              overwrite: false,
              allowUnsigned: false,
              answers: answersSnapshot,
            },
            sessSeq
          );
        },
      },
    });
  };

  const requestTemplateUpgrade = (
    acceptConflicts: string[],
    acceptNewManaged: string[],
    acceptDeletes: string[] = [],
    acceptRenames: string[] = [],
    allowSignerChange = false
  ) => {
    const targetDir = activeProjectDir;
    const sessSeq = projectSessionSeq;
    if (!targetDir.trim()) return;
    const tplPath = state.templateFile.trim();
    const answersSnapshot = { ...state.wizardAnswers };
    const useMigrations =
      state.upgradeWithMigrations ||
      acceptDeletes.length > 0 ||
      acceptRenames.length > 0 ||
      allowSignerChange;
    const isFollowUpReview =
      acceptConflicts.length > 0 ||
      acceptNewManaged.length > 0 ||
      acceptDeletes.length > 0 ||
      acceptRenames.length > 0 ||
      allowSignerChange;
    updateState({
      pendingL3: {
        title: isFollowUpReview
          ? tr("safetyCtrlUpgradeReviewTitle")
          : tr("safetyCtrlUpgradeTitle"),
        description: isFollowUpReview
          ? tr("safetyCtrlUpgradeReviewDesc", {
              conflicts: acceptConflicts.length,
              newManaged: acceptNewManaged.length + acceptDeletes.length + acceptRenames.length,
            })
          : tr("safetyCtrlUpgradeDesc"),
        targetSummary: `${targetDir} <= ${tplPath}`,
        danger: isFollowUpReview,
        targetProjectDir: targetDir,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          if (!isCurrentProjectSession(targetDir, sessSeq)) return;
          try {
            const res = await bridge.dispatch(
              targetDir,
              useMigrations
                ? {
                    command: "template_upgrade_with_migrations",
                    params: {
                      template_path: tplPath,
                      accept_conflicts: acceptConflicts,
                      accept_new_managed_paths: acceptNewManaged,
                      accept_delete_paths: acceptDeletes,
                      accept_renames: acceptRenames,
                      wizard_answers: answersSnapshot,
                      allow_signer_change: allowSignerChange,
                    },
                  }
                : {
                    command: "template_upgrade",
                    params: {
                      template_path: tplPath,
                      accept_conflicts: acceptConflicts,
                      accept_new_managed_paths: acceptNewManaged,
                      wizard_answers: answersSnapshot,
                    },
                  }
            );
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            if (res.ok && res.data) {
              const rep = res.data as TemplateUpgradeDto;
              const fullyApplied =
                rep.fully_applied !== false &&
                (rep.conflicted_files?.length ?? 0) === 0 &&
                (rep.pending_managed_paths?.length ?? 0) === 0 &&
                (rep.removed_managed_paths?.length ?? 0) === 0 &&
                (rep.pending_renames?.length ?? 0) === 0;
              updateState({
                tplUpgrade: rep,
                selectedAcceptConflicts: [],
                selectedAcceptNewManaged: [],
                selectedAcceptDeletes: [],
                selectedAcceptRenames: [],
                allowSignerChange: false,
                tplFeedback: fullyApplied
                  ? tr("safetyCtrlUpgradeFullOk")
                  : tr("safetyCtrlUpgradePendingOk"),
              });
              await loadSafetyData();
            } else {
              updateState({
                tplFeedback: tr("safetyCtrlUpgradeFail", { message: res.error?.message ?? "" }),
              });
            }
          } catch (err) {
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            updateState({
              tplFeedback: tr("safetyCtrlUpgradeFail", {
                message: err instanceof Error ? err.message : String(err),
              }),
            });
          }
        },
      },
    });
  };

  const handleUpgradeTemplate = () => {
    requestTemplateUpgrade([], [], [], [], state.allowSignerChange);
  };

  const handleAdoptTemplate = () => {
    const targetDir = activeProjectDir;
    const sessSeq = projectSessionSeq;
    if (!targetDir.trim()) return;
    const tplPath = state.templateFile.trim();
    const answersSnapshot = { ...state.wizardAnswers };
    updateState({
      pendingL3: {
        title: tr("safetyTplAdoptConfirmTitle"),
        description: tr("safetyTplAdoptConfirmDesc"),
        targetSummary: `${targetDir} <= ${tplPath}`,
        targetProjectDir: targetDir,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          if (!isCurrentProjectSession(targetDir, sessSeq)) return;
          try {
            const res = await bridge.dispatch(targetDir, {
              command: "template_adopt",
              params: {
                template_path: tplPath,
                accept_conflicts: [],
                wizard_answers: answersSnapshot,
              },
            });
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            if (res.ok && res.data) {
              updateState({ tplFeedback: tr("safetyTplAdoptOk") });
              await loadSafetyData();
              onProjectsChanged();
            } else {
              updateState({
                tplFeedback: tr("safetyTplAdoptFail", { message: res.error?.message ?? "" }),
              });
            }
          } catch (err) {
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            updateState({
              tplFeedback: tr("safetyTplAdoptFail", {
                message: err instanceof Error ? err.message : String(err),
              }),
            });
          }
        },
      },
    });
  };

  const handleLoadCloudTemplates = async () => {
    const seq = ++cloudLoadSeq;
    updateState({ cloudLoading: true, cloudMsg: null });
    try {
      const res = await bridge.dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: state.cloudApiUrl.trim() || null,
          profile: null,
          category: null,
          source: null,
        },
      });
      if (!mounted || seq !== cloudLoadSeq) return;
      if (res.ok && res.data && typeof res.data === "object" && "templates" in res.data) {
        const list = (res.data as { templates: CloudTemplateItemDto[] }).templates;
        updateState({
          cloudTemplates: list,
          cloudMsg: tr("safetyCtrlCloudListOk", { count: list.length }),
        });
      } else {
        updateState({
          cloudMsg: tr("wizardCloudLoadFailed", {
            message: res.error?.message ?? tr("wizardCloudLoadFallbackHint"),
          }),
        });
      }
    } catch (err) {
      if (!mounted || seq !== cloudLoadSeq) return;
      updateState({
        cloudMsg: tr("wizardCloudLoadFailed", {
          message: err instanceof Error ? err.message : String(err),
        }),
      });
    } finally {
      if (mounted && seq === cloudLoadSeq) {
        updateState({ cloudLoading: false });
      }
    }
  };

  const handleInstallCloudTemplate = (tpl: CloudTemplateItemDto) => {
    const sessSeq = projectSessionSeq;
    const dest = joinOsPath(state.cloudDestBase.trim(), tpl.slug || tpl.id);
    const projName = state.cloudProjName.trim() || tpl.name;
    const apiBase = state.cloudApiUrl.trim() || null;
    updateState({
      pendingL3: {
        title: tr("safetyCtrlCloudMarketTitle", { name: tpl.name }),
        description: tr("wizardCloudInstallDesc", { version: tpl.latest_version }),
        targetSummary: `${tpl.id} -> ${dest}`,
        targetProjectDir: null,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          if (!mounted || sessSeq !== projectSessionSeq) return;
          try {
            const res = await bridge.dispatch(null, {
              command: "cloud_template_install",
              params: {
                api_base_url: apiBase,
                template_id: tpl.id,
                dest_dir: dest,
                project_name: projName,
                overwrite: false,
              },
            });
            if (!mounted || sessSeq !== projectSessionSeq) return;
            if (res.ok) {
              updateState({ cloudMsg: tr("wizardCloudInstalled", { dest }) });
              onSelectProjectDir(dest);
              onProjectsChanged();
            } else if (isNonEmptyDirError(res.error)) {
              updateState({
                pendingL3: {
                  title: tr("safetyCtrlOverwriteTitle"),
                  description: tr("safetyCtrlOverwriteCloudDesc"),
                  targetSummary: `${tpl.id} -> ${dest}`,
                  confirmLabel: tr("safetyCtrlOverwriteConfirmBtn"),
                  danger: true,
                  targetProjectDir: null,
                  sessionSeq: sessSeq,
                  onConfirm: async () => {
                    if (!mounted || sessSeq !== projectSessionSeq) return;
                    try {
                      const retry = await bridge.dispatch(null, {
                        command: "cloud_template_install",
                        params: {
                          api_base_url: apiBase,
                          template_id: tpl.id,
                          dest_dir: dest,
                          project_name: projName,
                          overwrite: true,
                        },
                      });
                      if (!mounted || sessSeq !== projectSessionSeq) return;
                      if (retry.ok) {
                        updateState({ cloudMsg: tr("wizardCloudOverwriteInstalled", { dest }) });
                        onSelectProjectDir(dest);
                        onProjectsChanged();
                      } else {
                        updateState({
                          cloudMsg: tr("wizardInitOverwriteFailed", {
                            message: retry.error?.message ?? "",
                          }),
                        });
                      }
                    } catch (err) {
                      if (!mounted || sessSeq !== projectSessionSeq) return;
                      updateState({
                        cloudMsg: tr("wizardInitOverwriteFailed", {
                          message: err instanceof Error ? err.message : String(err),
                        }),
                      });
                    }
                  },
                },
              });
            } else {
              updateState({
                cloudMsg: tr("wizardCloudInstallFailed", { message: res.error?.message ?? "" }),
              });
            }
          } catch (err) {
            if (!mounted || sessSeq !== projectSessionSeq) return;
            updateState({
              cloudMsg: tr("wizardCloudInstallFailed", {
                message: err instanceof Error ? err.message : String(err),
              }),
            });
          }
        },
      },
    });
  };

  const handleResetTemplateTrust = () => {
    const sessSeq = projectSessionSeq;
    const targetUrl = state.cloudApiUrl.trim() || null;
    updateState({
      pendingL3: {
        title: tr("safetyCloudResetTrustTitle"),
        description: tr("safetyCloudResetTrustDesc"),
        targetSummary: targetUrl ?? tr("safetyCloudResetTrustAllTarget"),
        danger: true,
        targetProjectDir: null,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          if (!mounted || sessSeq !== projectSessionSeq) return;
          try {
            const res = await bridge.dispatch(null, {
              command: "template_trust_reset",
              params: {
                registry_url: targetUrl,
              },
            });
            if (!mounted || sessSeq !== projectSessionSeq) return;
            if (res.ok && res.data && typeof res.data === "object") {
              const rep = res.data as {
                reset?: boolean;
                backup_path?: string | null;
                cleared_entries?: number;
              };
              updateState({
                cloudMsg: rep.reset
                  ? tr("safetyCloudResetTrustOk", {
                      count: rep.cleared_entries ?? 0,
                      backup: rep.backup_path ?? "-",
                    })
                  : tr("safetyCloudResetTrustNoop"),
              });
            } else {
              updateState({
                cloudMsg: tr("safetyCloudResetTrustFail", {
                  message: res.error?.message ?? "",
                }),
              });
            }
          } catch (err) {
            if (!mounted || sessSeq !== projectSessionSeq) return;
            updateState({
              cloudMsg: tr("safetyCloudResetTrustFail", {
                message: err instanceof Error ? err.message : String(err),
              }),
            });
          }
        },
      },
    });
  };

  const handleCheckUpdate = async () => {
    const seq = ++updateCheckSeq;
    updateState({ updateInstall: null });
    try {
      const res = await bridge.checkDesktopUpdate();
      if (!mounted || seq !== updateCheckSeq) return;
      updateState({ updateCheck: res });
    } catch (err) {
      if (!mounted || seq !== updateCheckSeq) return;
      updateState({
        updateCheck: {
          current_version: state.updateCheck?.current_version ?? "unknown",
          update_available: false,
          latest_version: null,
          endpoint_configured: state.updateCheck?.endpoint_configured ?? false,
          detail: err instanceof Error ? err.message : String(err),
        },
      });
    }
  };

  const handleInstallUpdate = async () => {
    const seq = ++updateInstallSeq;
    const latestVersion = state.updateCheck?.latest_version ?? null;
    updateState({ installingUpdate: true, updateInstall: null });
    try {
      const res = await bridge.installDesktopUpdate();
      if (!mounted || seq !== updateInstallSeq) return;
      updateState({ updateInstall: res });
    } catch (err) {
      if (!mounted || seq !== updateInstallSeq) return;
      updateState({
        updateInstall: {
          installed: false,
          version: latestVersion,
          detail: err instanceof Error ? err.message : String(err),
        },
      });
    } finally {
      if (mounted && seq === updateInstallSeq) {
        updateState({ installingUpdate: false });
      }
    }
  };

  const handlePickOfficialDestDir = async () => {
    const seq = ++pickOfficialSeq;
    try {
      const p = await bridge.pickDirectory();
      if (!mounted || seq !== pickOfficialSeq) return;
      if (p) updateState({ officialDestDir: p });
    } catch {
      return;
    }
  };

  const handlePickCloudDestBase = async () => {
    const seq = ++pickCloudSeq;
    try {
      const p = await bridge.pickDirectory();
      if (!mounted || seq !== pickCloudSeq) return;
      if (p) updateState({ cloudDestBase: p });
    } catch {
      return;
    }
  };

  return {
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getSnapshot: () => state,
    mount: () => {
      mounted = true;
    },
    unmount: () => {
      mounted = false;
      syncedInCurrentMount = false;
      projectSessionSeq += 1;
      envProfileSeq += 1;
      secretWriteSeq += 1;
      secretInputEpoch += 1;
      l3RunSeq += 1;
      safetyLoadSeq += 1;
      officialLoadSeq += 1;
      cliL3Seq += 1;
      previewSeq += 1;
      cloudLoadSeq += 1;
      updateCheckSeq += 1;
      updateInstallSeq += 1;
      pickOfficialSeq += 1;
      pickCloudSeq += 1;
      if (copyResetTimer !== null) {
        clearTimeout(copyResetTimer);
        copyResetTimer = null;
      }
      state = {
        ...state,
        cloudLoading: false,
        installingUpdate: false,
        l3Busy: false,
        pendingCliL3Loading: false,
      };
    },
    setCallbacks: (cbs: {
      onSelectProjectDir?: (dir: string) => void;
      onProjectsChanged?: () => void;
      t?: TranslateFn | ((key: MessageKey) => string);
    }) => {
      if (cbs.onSelectProjectDir) onSelectProjectDir = cbs.onSelectProjectDir;
      if (cbs.onProjectsChanged) onProjectsChanged = cbs.onProjectsChanged;
      if (cbs.t) translator = cbs.t;
    },
    syncProps,
    setEnvProfile,
    loadOfficialTemplates,
    loadSafetyData,
    loadPendingCliL3,
    setOfficialProjName: (v: string) => updateState({ officialProjName: v }),
    setOfficialDestDir: (v: string) => updateState({ officialDestDir: v }),
    setCloudApiUrl: (v: string) => updateState({ cloudApiUrl: v }),
    setCloudProjName: (v: string) => updateState({ cloudProjName: v }),
    setCloudDestBase: (v: string) => updateState({ cloudDestBase: v }),
    setCpNote: (v: string) => updateState({ cpNote: v }),
    setSecretKeyInput: (v: string) => {
      secretInputEpoch += 1;
      updateState({ secretKeyInput: v });
    },
    setSecretValueInput: (v: string) => {
      secretInputEpoch += 1;
      updateState({ secretValueInput: v });
    },
    clearIssuedL3Ticket: () => updateState({ issuedL3Ticket: null }),
    setPackId: (v: string) => {
      packTouched.id = true;
      const patch: Partial<WorkspaceSafetyState> = { packId: v };
      if (!packTouched.publishSlug) patch.publishSlug = v;
      updateState(patch);
    },
    setPackName: (v: string) => {
      packTouched.name = true;
      updateState({ packName: v });
    },
    setPackDescription: (v: string) => updateState({ packDescription: v }),
    setPackPrimaryCategory: (v: string) => {
      packTouched.primaryCategory = true;
      updateState({ packPrimaryCategory: v });
    },
    setPackCategory: (v: string) => {
      packTouched.category = true;
      updateState({ packCategory: v });
    },
    setPackWizardFields: (fields: PackWizardFieldDraft[]) => updateState({ packWizardFields: fields }),
    setPackCleanSkeleton: (v: boolean) => updateState({ packCleanSkeleton: v }),
    setPackExtraManagedPaths: (v: string) => updateState({ packExtraManagedPaths: v }),
    setPackMigrationsJson: (v: string) => updateState({ packMigrationsJson: v }),
    setPackOutput: (v: string) => {
      packTouched.output = true;
      updateState({ packOutput: v });
    },
    setValidateLevel: (v: "static" | "instantiate" | "env_live") => updateState({ validateLevel: v }),
    setPublishSlug: (v: string) => {
      packTouched.publishSlug = true;
      updateState({ publishSlug: v });
    },
    setPublishVisibility: (v: "free_public" | "designated_paid" | "org") =>
      updateState({ publishVisibility: v }),
    setPublishOrgId: (v: string) => updateState({ publishOrgId: v }),
    setPublishTags: (v: string) => updateState({ publishTags: v }),
    setPublishTargetId: (v: string) => updateState({ publishTargetId: v }),
    setPublishChangelog: (v: string) => updateState({ publishChangelog: v }),
    setPublishLicense: (v: string) => updateState({ publishLicense: v }),
    setPublishUpstreamUrl: (v: string) => updateState({ publishUpstreamUrl: v }),
    setPublishValidationPath: (v: string) =>
      updateState({
        publishValidationPath: v,
        publishValidationAutoBound: false,
        publishValidationBoundSha256: "",
        publishValidationBoundVersion: "",
      }),
    setPackVersion: (v: string) => {
      packTouched.version = true;
      const invalidate =
        state.publishValidationAutoBound &&
        state.publishValidationBoundVersion &&
        state.publishValidationBoundVersion !== v.trim();
      updateState({
        packVersion: v,
        ...(invalidate
          ? {
              publishValidationPath: "",
              publishValidationAutoBound: false,
              publishValidationBoundSha256: "",
              publishValidationBoundVersion: "",
            }
          : {}),
      });
    },
    handleValidatePackage,
    handlePublishToCloud,
    handlePickPackOutputDir: async () => {
      try {
        const picked = await bridge.pickDirectory();
        if (picked && mounted) {
          packTouched.output = true;
          const fileSlug = (state.packId.trim() || "my-starter").replace(/\.tplpkg$/i, "");
          updateState({ packOutput: joinOsPath(picked, `${fileSlug}.tplpkg`) });
        }
        return picked;
      } catch {
        return null;
      }
    },
    handlePickTemplateFile: async () => {
      if (typeof bridge.pickFile !== "function") return null;
      try {
        const picked = await bridge.pickFile();
        if (picked && mounted) {
          updateState({ templateFile: picked, tplPreview: null, wizardAnswers: {} });
        }
        return picked;
      } catch {
        return null;
      }
    },
    handlePickValidationFile: async () => {
      if (typeof bridge.pickFile !== "function") return null;
      try {
        const picked = await bridge.pickFile();
        if (picked && mounted) {
          updateState({
            publishValidationPath: picked,
            publishValidationAutoBound: false,
            publishValidationBoundSha256: "",
            publishValidationBoundVersion: "",
          });
        }
        return picked;
      } catch {
        return null;
      }
    },
    setTemplateFile: (v: string) =>
      updateState({ templateFile: v, tplPreview: null, wizardAnswers: {} }),
    setUpgradeWithMigrations: (v: boolean) => updateState({ upgradeWithMigrations: v }),
    setAllowSignerChange: (v: boolean) => updateState({ allowSignerChange: v }),
    setImportProjName: (v: string) => updateState({ importProjName: v }),
    setImportDestDir: (v: string) => updateState({ importDestDir: v }),
    setWizardAnswer: (key: string, value: string) =>
      updateState((prev) => ({
        ...prev,
        wizardAnswers: { ...prev.wizardAnswers, [key]: value },
      })),
    setSelectedAcceptConflicts: (
      updater: string[] | ((prev: string[]) => string[])
    ) =>
      updateState((prev) => ({
        ...prev,
        selectedAcceptConflicts:
          typeof updater === "function" ? updater(prev.selectedAcceptConflicts) : updater,
      })),
    setSelectedAcceptNewManaged: (
      updater: string[] | ((prev: string[]) => string[])
    ) =>
      updateState((prev) => ({
        ...prev,
        selectedAcceptNewManaged:
          typeof updater === "function" ? updater(prev.selectedAcceptNewManaged) : updater,
      })),
    setSelectedAcceptDeletes: (
      updater: string[] | ((prev: string[]) => string[])
    ) =>
      updateState((prev) => ({
        ...prev,
        selectedAcceptDeletes:
          typeof updater === "function" ? updater(prev.selectedAcceptDeletes) : updater,
      })),
    setSelectedAcceptRenames: (
      updater: string[] | ((prev: string[]) => string[])
    ) =>
      updateState((prev) => ({
        ...prev,
        selectedAcceptRenames:
          typeof updater === "function" ? updater(prev.selectedAcceptRenames) : updater,
      })),
    cancelPendingL3: () => {
      l3RunSeq += 1;
      updateState({ pendingL3: null, l3Busy: false });
    },
    handleApprovePendingCliL3,
    handleCopyL3Ticket,
    runL3Confirmed,
    handleUseOfficialTemplate,
    handleCreateCheckpoint,
    handleRestoreCheckpoint,
    handleSetSecret,
    handlePackTemplate,
    handlePreviewTemplate,
    handleImportTemplate,
    requestTemplateUpgrade,
    handleUpgradeTemplate,
    handleAdoptTemplate,
    handleLoadCloudTemplates,
    handleInstallCloudTemplate,
    handleResetTemplateTrust,
    handleCheckUpdate,
    handleInstallUpdate,
    handlePickOfficialDestDir,
    handlePickCloudDestBase,
  };
}

export type WorkspaceSafetyController = ReturnType<typeof createWorkspaceSafetyController>;
