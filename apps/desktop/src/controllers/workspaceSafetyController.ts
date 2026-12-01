import type {
  CommandRequest_Deserialize,
  DynamicCommandResponse_Serialize,
  ProfileRuntimeInfo,
} from "../bindings";
import type { MessageKey } from "../i18n";
import type {
  CheckpointDto,
  CloudTemplateItemDto,
  L3ApprovalTicketDto,
  L3PendingRequestDto,
  OfficialTemplateSummaryDto,
  SecretKeyStatusDto,
  TemplatePreviewDto,
  TemplateUpgradeDto,
  TemplateWizardFieldDto,
  UpdateCheckDto,
  UpdateInstallDto,
} from "../services/bridge";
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
  copyToClipboard?(text: string): Promise<void>;
}

export interface WorkspaceSafetyControllerOptions {
  initialProjectDir?: string;
  initialRefreshToken?: number;
  initialProfileInfo?: ProfileRuntimeInfo | null;
  onSelectProjectDir?: (dir: string) => void;
  onProjectsChanged?: () => void;
  t?: (key: MessageKey) => string;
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
  packOutput: string;
  packId: string;
  packName: string;
  packVersion: string;
  packCleanSkeleton: boolean;
  packExtraManagedPaths: string;
  templateFile: string;
  importDestDir: string;
  importProjName: string;
  tplPreview: TemplatePreviewDto | null;
  wizardAnswers: Record<string, string>;
  tplUpgrade: TemplateUpgradeDto | null;
  selectedAcceptConflicts: string[];
  selectedAcceptNewManaged: string[];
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

function defaultTranslator(key: MessageKey): string {
  switch (key) {
    case "l3QueueConfirmTitle":
      return "确认签发终端高危操作一次性审批票据";
    case "l3QueueConfirmDesc":
      return "终端 CLI 请求执行高危 L3 操作";
    default:
      return String(key);
  }
}

export function createWorkspaceSafetyController(
  bridge: WorkspaceSafetyBridge,
  options: WorkspaceSafetyControllerOptions = {}
) {
  let translator = options.t ?? defaultTranslator;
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
  let syncedInCurrentMount = false;
  let lastProfileInfo: ProfileRuntimeInfo | null = initialProfile;

  let state: WorkspaceSafetyState = {
    projectDir: activeProjectDir,
    officialTpls: [],
    officialDestDir: defaultBaseDir(initialProfile, "official"),
    officialProjName: "官方模板新建项目",
    checkpoints: [],
    cpNote: "阶段性安全备份",
    cpFeedback: null,
    cpLoadError: null,
    envProfile: activeEnvProfile,
    secretKeys: [],
    secretKeyInput: "OPENAI_API_KEY",
    secretValueInput: "",
    secretFeedback: null,
    secretLoadError: null,
    packOutput: joinOsPath(defaultBaseDir(initialProfile), "my-starter.tplpkg"),
    packId: "my-starter",
    packName: "我的标准模板",
    packVersion: "1.0.0",
    packCleanSkeleton: true,
    packExtraManagedPaths: "",
    templateFile: joinOsPath(defaultBaseDir(initialProfile), "my-starter.tplpkg"),
    importDestDir: defaultBaseDir(initialProfile, "from-tpl"),
    importProjName: "模板新建项目",
    tplPreview: null,
    wizardAnswers: {},
    tplUpgrade: null,
    selectedAcceptConflicts: [],
    selectedAcceptNewManaged: [],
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
    cloudProjName: "云端模板项目",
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
        nextCpLoadError = cpRes.error?.message ?? "加载快照列表失败";
      }

      let nextSecretKeys: SecretKeyStatusDto[] = [];
      let nextSecretLoadError: string | null = null;
      if (secRes.ok && secRes.data && typeof secRes.data === "object" && "keys" in secRes.data) {
        nextSecretKeys = (secRes.data as { keys: SecretKeyStatusDto[] }).keys;
      } else {
        nextSecretLoadError = secRes.error?.message ?? "加载密钥列表失败";
      }

      updateState({
        checkpoints: nextCheckpoints,
        cpLoadError: nextCpLoadError,
        secretKeys: nextSecretKeys,
        secretLoadError: nextSecretLoadError,
      });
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
          err instanceof Error ? err.message : "加载终端待审批队列失败",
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
        secretValueInput: "",
        tplUpgrade: null,
        selectedAcceptConflicts: [],
        selectedAcceptNewManaged: [],
        tplFeedback: null,
        pendingL3: null,
        l3Busy: false,
      });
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
    });
    void loadSafetyData();
  };

  const handleApprovePendingCliL3 = (req: L3PendingRequestDto) => {
    const scopeLabel = req.project_dir || req.project_scope;
    const sessSeq = projectSessionSeq;
    updateState({
      pendingL3: {
        title: `${translator("l3QueueConfirmTitle")} (${req.request_id})`,
        description: `${translator("l3QueueConfirmDesc")} (${req.command_id})`,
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
                err instanceof Error ? err.message : "审批并签发一次性票据失败",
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
        pendingCliL3Error: "写入剪贴板失败，请手动选中上方票据文本复制。",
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
        updateState({ tplFeedback: `已从官方免费模板创建项目至：${target}` });
        onSelectProjectDir(target);
        onProjectsChanged();
      } else if (isNonEmptyDirError(res.error)) {
        updateState({
          pendingL3: {
            title: "目标目录已有文件，是否先备份再覆盖？",
            description:
              "目标目录已有文件，是否先自动创建安全快照再覆盖？确认后将先自动保存保护快照再套用官方模板。",
            targetSummary: `${templateId} -> ${target}`,
            confirmLabel: "确认执行备份并覆盖",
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
                  updateState({ tplFeedback: `已自动备份并从官方免费模板覆盖创建项目至：${target}` });
                  onSelectProjectDir(target);
                  onProjectsChanged();
                } else {
                  updateState({ tplFeedback: `覆盖创建失败：${retry.error?.message ?? ""}` });
                }
              } catch (err) {
                if (!mounted || sessSeq !== projectSessionSeq) return;
                updateState({
                  tplFeedback: `覆盖创建失败：${err instanceof Error ? err.message : String(err)}`,
                });
              }
            },
          },
        });
      } else {
        updateState({ tplFeedback: `实例化官方模板失败：${res.error?.message ?? ""}` });
      }
    } catch (err) {
      if (!mounted || sessSeq !== projectSessionSeq) return;
      updateState({
        tplFeedback: `实例化官方模板失败：${err instanceof Error ? err.message : String(err)}`,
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
        params: { note: state.cpNote.trim() || "手动快照" },
      });
      if (!isCurrentProjectSession(targetDir, sessSeq)) return;
      updateState({
        cpFeedback: res.ok
          ? "已生成 .tar.zst 时光机快照。"
          : `快照失败：${res.error?.message ?? ""}`,
      });
      await loadSafetyData();
    } catch (err) {
      if (!isCurrentProjectSession(targetDir, sessSeq)) return;
      updateState({
        cpFeedback: `快照失败：${err instanceof Error ? err.message : String(err)}`,
      });
    }
  };

  const handleRestoreCheckpoint = (checkpointId: string) => {
    const targetDir = activeProjectDir;
    const sessSeq = projectSessionSeq;
    if (!targetDir.trim()) return;
    updateState({
      pendingL3: {
        title: `确认还原时光机快照 ${checkpointId}`,
        description:
          "恢复历史快照会改写当前工作区受控文件；执行前系统将自动为您另存一份当前态保护快照以供反悔。",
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
                cpFeedback: `已恢复 ${checkpointId}（${rep.restored_files_count} 个文件），并自动保留恢复前保护快照 ${rep.safety_checkpoint_id}。`,
              });
              await loadSafetyData();
              if (isCurrentProjectSession(targetDir, sessSeq)) {
                onProjectsChanged();
              }
            } else {
              updateState({ cpFeedback: `回滚失败：${res.error?.message ?? ""}` });
            }
          } catch (err) {
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            updateState({
              cpFeedback: `回滚失败：${err instanceof Error ? err.message : String(err)}`,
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
          secretFeedback: `已将 ${keyUpper} 安全存入本机系统钥匙串/隔离密钥库（项目目录零明文落地）。`,
        };
        if (secretInputEpoch === capturedInputEpoch) {
          nextPatch.secretValueInput = "";
        }
        updateState(nextPatch);
        await loadSafetyData();
      } else {
        updateState({ secretFeedback: `保存失败：${res.error?.message ?? ""}` });
      }
    } catch (err) {
      if (!isSameSecretWriteContext()) return;
      updateState({
        secretFeedback: `保存失败：${err instanceof Error ? err.message : String(err)}`,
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
    const outPath = state.packOutput.trim();
    try {
      const res = await bridge.dispatch(targetDir, {
        command: "template_pack",
        params: {
          output_path: outPath,
          template_id: state.packId.trim(),
          name: state.packName.trim(),
          version: state.packVersion.trim(),
          description: "由当前项目打包的可升级 .tplpkg 模板",
          clean_skeleton: state.packCleanSkeleton,
          extra_managed_paths: extraManaged,
        },
      });
      if (!isCurrentProjectSession(targetDir, sessSeq)) return;
      if (res.ok) {
        updateState({
          templateFile: outPath,
          tplPreview: null,
          wizardAnswers: {},
          tplFeedback: `已脱敏校验并生成模板包：${outPath}`,
        });
      } else {
        updateState({ tplFeedback: `打包拦截：${res.error?.message ?? ""}` });
      }
    } catch (err) {
      if (!isCurrentProjectSession(targetDir, sessSeq)) return;
      updateState({
        tplFeedback: `打包拦截：${err instanceof Error ? err.message : String(err)}`,
      });
    }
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
          tplFeedback: `预检失败：${res.error?.message ?? ""}`,
        });
      }
    } catch (err) {
      if (!mounted || seq !== previewSeq || sessSeq !== projectSessionSeq) return;
      updateState({
        tplPreview: null,
        wizardAnswers: {},
        tplFeedback: `预检失败：${err instanceof Error ? err.message : String(err)}`,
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
      updateState({
        tplFeedback: `${opts.overwrite ? "覆盖导入失败" : "导入失败"}：${err instanceof Error ? err.message : String(err)}`,
      });
      return;
    }
    if (!mounted || sessSeq !== projectSessionSeq) return;
    if (res.ok) {
      updateState({
        tplFeedback: opts.overwrite
          ? `已自动备份并安全导入项目至：${dest}`
          : `已通过安全确认并导入项目至：${dest}`,
      });
      onSelectProjectDir(dest);
      onProjectsChanged();
      return;
    }
    if (!opts.allowUnsigned && isUnsignedTemplateError(res.error)) {
      updateState({
        pendingL3: {
          title: "警告：模板包缺少数字签名，是否继续导入？",
          description:
            "该本地 .tplpkg 模板包没有数字签名，无法验证作者身份与内容完整性。请仅在确认文件来源完全可信时继续导入。",
          targetSummary: `${tplPath} -> ${dest}（未签名模板包）`,
          confirmLabel: "确认执行并允许未签名导入",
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
          title: "目标目录已有文件，是否先备份再覆盖？",
          description:
            "目标目录已有文件，是否先自动创建安全快照再覆盖？确认后将先自动生成时光机保护快照再导入该本地模板。",
          targetSummary: `${tplPath} -> ${dest}`,
          confirmLabel: "确认执行备份并覆盖",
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
    updateState({
      tplFeedback: `${opts.overwrite ? "覆盖导入失败" : "导入失败"}：${res.error?.message ?? ""}`,
    });
  };

  const handleImportTemplate = () => {
    const sessSeq = projectSessionSeq;
    const tplPath = state.templateFile.trim();
    const dest = state.importDestDir.trim();
    const projName = state.importProjName.trim();
    if (state.tplPreview?.recipe_valid === false) {
      updateState({
        tplFeedback: "模板环境配置语法校验失败（recipe_valid = false），禁止导入。",
      });
      return;
    }
    const missingRequired = (state.tplPreview?.wizard_fields ?? []).filter(
      (f) => f.required && !(state.wizardAnswers[f.key] ?? "").trim()
    );
    if (missingRequired.length > 0) {
      updateState({
        tplFeedback: `请先填写必填模板向导参数：${missingRequired.map((f) => f.title || f.key).join("、")}`,
      });
      return;
    }
    const answersSnapshot = { ...state.wizardAnswers };
    if (state.tplPreview?.signature_trust_level === "unsigned") {
      updateState({
        pendingL3: {
          title: "警告：模板包缺少数字签名，是否继续导入？",
          description:
            "安全预检显示该 .tplpkg 模板包没有数字签名，无法验证作者身份与文件完整性。请仅在确认文件来源完全可信时继续导入。",
          targetSummary: `${tplPath} -> ${dest}（未签名模板包）`,
          confirmLabel: "确认执行并允许未签名导入",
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
        title: "确认从 .tplpkg 安全导入新项目",
        description:
          "导入前将再次校验归档路径穿越与权限清单，并向目标目录写入项目骨架与受控文件。",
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

  const requestTemplateUpgrade = (acceptConflicts: string[], acceptNewManaged: string[]) => {
    const targetDir = activeProjectDir;
    const sessSeq = projectSessionSeq;
    if (!targetDir.trim()) return;
    const tplPath = state.templateFile.trim();
    const answersSnapshot = { ...state.wizardAnswers };
    const isFollowUpReview = acceptConflicts.length > 0 || acceptNewManaged.length > 0;
    updateState({
      pendingL3: {
        title: isFollowUpReview
          ? "确认应用已审核的模板冲突与新增受控路径"
          : "确认活体模板平滑升级",
        description: isFollowUpReview
          ? `本次将按您勾选的 ${acceptConflicts.length} 项冲突覆盖和 ${acceptNewManaged.length} 项新增受控路径重新执行升级，并自动生成保护快照；未勾选项仍保持安全保留。`
          : "升级将自动生成升级前时光机快照，仅更新模板 managed_paths 骨架文件，严格保留您的业务源码；如遇本地改动冲突或新增受控路径将暂停等待您逐项审核。",
        targetSummary: `${targetDir} <= ${tplPath}`,
        danger: isFollowUpReview,
        targetProjectDir: targetDir,
        sessionSeq: sessSeq,
        onConfirm: async () => {
          if (!isCurrentProjectSession(targetDir, sessSeq)) return;
          try {
            const res = await bridge.dispatch(targetDir, {
              command: "template_upgrade",
              params: {
                template_path: tplPath,
                accept_conflicts: acceptConflicts,
                accept_new_managed_paths: acceptNewManaged,
                wizard_answers: answersSnapshot,
              },
            });
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            if (res.ok && res.data) {
              const rep = res.data as TemplateUpgradeDto;
              const fullyApplied =
                rep.fully_applied !== false &&
                (rep.conflicted_files?.length ?? 0) === 0 &&
                (rep.pending_managed_paths?.length ?? 0) === 0;
              updateState({
                tplUpgrade: rep,
                selectedAcceptConflicts: [],
                selectedAcceptNewManaged: [],
                tplFeedback: fullyApplied
                  ? "平滑升级完成：已更新模板受控骨架并保留全部用户业务代码。"
                  : "升级暂挂待审核：检测到本地受控文件冲突或新增受控路径，当前项目模板锁仍保留原版本，请在下方勾选确认后继续应用。",
              });
              await loadSafetyData();
            } else {
              updateState({ tplFeedback: `升级失败：${res.error?.message ?? ""}` });
            }
          } catch (err) {
            if (!isCurrentProjectSession(targetDir, sessSeq)) return;
            updateState({
              tplFeedback: `升级失败：${err instanceof Error ? err.message : String(err)}`,
            });
          }
        },
      },
    });
  };

  const handleUpgradeTemplate = () => {
    requestTemplateUpgrade([], []);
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
          cloudMsg: `已拉取云端模板目录（共 ${list.length} 个：公开免费免登录 + 已获授权付费模板）。`,
        });
      } else {
        updateState({
          cloudMsg: `拉取云端模板失败：${res.error?.message ?? "请检查云端 API 地址或网络连接"}`,
        });
      }
    } catch (err) {
      if (!mounted || seq !== cloudLoadSeq) return;
      updateState({
        cloudMsg: `拉取云端模板失败：${err instanceof Error ? err.message : String(err)}`,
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
        title: `从云端模板市场安装「${tpl.name}」`,
        description: `将通过受签发的 CDN/S3 链接下载 .tplpkg（v${tpl.latest_version}）并在完成路径安全校验后实例化到本地目录。`,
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
              updateState({ cloudMsg: `云端模板安装成功：${dest}` });
              onSelectProjectDir(dest);
              onProjectsChanged();
            } else if (isNonEmptyDirError(res.error)) {
              updateState({
                pendingL3: {
                  title: "目标目录已有文件，是否先备份再覆盖？",
                  description:
                    "目标目录已有文件，是否先自动创建安全快照再覆盖？确认后将先自动生成时光机保护快照再安装云端模板。",
                  targetSummary: `${tpl.id} -> ${dest}`,
                  confirmLabel: "确认执行备份并覆盖",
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
                        updateState({ cloudMsg: `已自动备份并安装云端模板至：${dest}` });
                        onSelectProjectDir(dest);
                        onProjectsChanged();
                      } else {
                        updateState({ cloudMsg: `覆盖安装失败：${retry.error?.message ?? ""}` });
                      }
                    } catch (err) {
                      if (!mounted || sessSeq !== projectSessionSeq) return;
                      updateState({
                        cloudMsg: `覆盖安装失败：${err instanceof Error ? err.message : String(err)}`,
                      });
                    }
                  },
                },
              });
            } else {
              updateState({ cloudMsg: `安装失败：${res.error?.message ?? ""}` });
            }
          } catch (err) {
            if (!mounted || sessSeq !== projectSessionSeq) return;
            updateState({
              cloudMsg: `安装失败：${err instanceof Error ? err.message : String(err)}`,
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
      t?: (key: MessageKey) => string;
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
    setPackId: (v: string) => updateState({ packId: v }),
    setPackVersion: (v: string) => updateState({ packVersion: v }),
    setPackName: (v: string) => updateState({ packName: v }),
    setPackCleanSkeleton: (v: boolean) => updateState({ packCleanSkeleton: v }),
    setPackExtraManagedPaths: (v: string) => updateState({ packExtraManagedPaths: v }),
    setPackOutput: (v: string) => updateState({ packOutput: v }),
    setTemplateFile: (v: string) =>
      updateState({ templateFile: v, tplPreview: null, wizardAnswers: {} }),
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
    handleLoadCloudTemplates,
    handleInstallCloudTemplate,
    handleCheckUpdate,
    handleInstallUpdate,
    handlePickOfficialDestDir,
    handlePickCloudDestBase,
  };
}

export type WorkspaceSafetyController = ReturnType<typeof createWorkspaceSafetyController>;
