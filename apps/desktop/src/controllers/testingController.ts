import type {
  AdvisoryWarning,
  CommandRequest_Deserialize,
  DynamicCommandResponse_Serialize,
  PreviewProxyInfo_Serialize,
  PreviewTelemetryEvent_Serialize,
  RunTargetDef_Serialize,
} from "../bindings";
import { interpolate, translate, type MessageKey, type TranslateFn } from "../i18n";
import type {
  EnvLogsDto,
  EnvServiceHealthDto,
  RunExecutionDto,
  SerialPortInfoDto,
  WorkspaceServiceBrief_Serialize,
} from "../services/bridge";

export interface MissingSecretsPromptState {
  serviceId: string;
  keys: string[];
  targetProjectDir: string;
  promptSeq: number;
}

export interface TestingBridge {
  dispatch(
    projectDir: string | null,
    request: CommandRequest_Deserialize
  ): Promise<DynamicCommandResponse_Serialize>;
  listRunTargets(projectDir: string): Promise<RunTargetDef_Serialize[]>;
  listWorkspaceServices(projectDir: string): Promise<WorkspaceServiceBrief_Serialize[]>;
  startServicePreviewProxy(
    serviceId: string,
    upstreamUrl: string,
    projectDir?: string | null
  ): Promise<PreviewProxyInfo_Serialize>;
  stopServicePreviewProxy(
    serviceId: string,
    projectDir?: string | null
  ): Promise<PreviewProxyInfo_Serialize>;
  getServicePreviewTelemetry(
    serviceId: string,
    projectDir?: string | null
  ): Promise<PreviewTelemetryEvent_Serialize[]>;
}

export interface TestingControllerOptions {
  initialProjectDir?: string;
  initialRefreshToken?: number;
  t?: TranslateFn | ((key: MessageKey) => string);
}

export interface TestingState {
  projectDir: string;
  services: WorkspaceServiceBrief_Serialize[];
  activeServiceTab: string;
  upstreamMap: Record<string, string>;
  proxyMap: Record<string, PreviewProxyInfo_Serialize>;
  telemetryMap: Record<string, PreviewTelemetryEvent_Serialize[]>;
  targets: RunTargetDef_Serialize[];
  selectedTarget: string;
  paramValues: Record<string, string>;
  lastExecutedTarget: string | null;
  lastExecutedInputs: Record<string, string>;
  runResult: RunExecutionDto | null;
  runError: string | null;
  runningTarget: boolean;
  issueProblemDesc: string;
  issueExpected: string;
  issueReproSteps: string;
  issueNotice: string | null;
  creatingIssue: boolean;
  serialPorts: SerialPortInfoDto[];
  serialTarget: string;
  serialLines: string[];
  serialErr: string | null;
  envServices: EnvServiceHealthDto[];
  envLoading: boolean;
  envBusyId: string | null;
  envFeedback: string | null;
  envFeedbackIsError: boolean;
  envAdvisories: AdvisoryWarning[];
  missingSecretsPrompt: MissingSecretsPromptState | null;
  secretInputs: Record<string, string>;
  secretSaving: boolean;
  secretPanelError: string | null;
  envLogs: EnvLogsDto | null;
}

interface ProjectTestingSlice {
  services: WorkspaceServiceBrief_Serialize[];
  activeServiceTab: string;
  targets: RunTargetDef_Serialize[];
  selectedTarget: string;
  paramValues: Record<string, string>;
  lastExecutedTarget: string | null;
  lastExecutedInputs: Record<string, string>;
  runResult: RunExecutionDto | null;
  runError: string | null;
  runningTarget: boolean;
  issueProblemDesc: string;
  issueExpected: string;
  issueReproSteps: string;
  issueNotice: string | null;
  creatingIssue: boolean;
  draftEpoch: number;
  serialTarget: string;
  serialLines: string[];
  serialErr: string | null;
  envServices: EnvServiceHealthDto[];
  envLoading: boolean;
  envBusyId: string | null;
  envFeedback: string | null;
  envFeedbackIsError: boolean;
  envAdvisories: AdvisoryWarning[];
  missingSecretsPrompt: MissingSecretsPromptState | null;
  secretInputs: Record<string, string>;
  secretSaving: boolean;
  secretPanelError: string | null;
  envLogs: EnvLogsDto | null;
  metaLoadSeq: number;
  envLoadSeq: number;
  envActionSeq: number;
  runOpSeq: number;
  issueOpSeq: number;
  secretPromptSeq: number;
  secretOpSeq: number;
}

export const DEFAULT_PROXY: PreviewProxyInfo_Serialize = {
  running: false,
  proxy_url: null,
  upstream_url: null,
  telemetry_count: 0,
};

const SAFE_ALPHANUMERIC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

export function buildScopedPreviewKey(projectDir: string, serviceId: string): string {
  const dir = projectDir.trim();
  const svc = serviceId.trim() || "default";
  return `${dir}::${svc}`;
}

export function extractMissingComposeSecrets(message: string): string[] {
  const regex = /required variable ([A-Z0-9_]+) is missing|configure ([A-Z0-9_]+) in OS Keyring/g;
  const found = new Set<string>();
  let match: RegExpExecArray | null = regex.exec(message);
  while (match !== null) {
    const key = match[1] ?? match[2];
    if (key) {
      found.add(key);
    }
    match = regex.exec(message);
  }
  return Array.from(found);
}

export function generateSecureAlphanumericSecret(length = 24): string {
  const maxValid = Math.floor(256 / SAFE_ALPHANUMERIC.length) * SAFE_ALPHANUMERIC.length;
  const chars: string[] = [];
  const buf = new Uint8Array(length * 2);
  while (chars.length < length) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && chars.length < length; i += 1) {
      const byte = buf[i];
      if (byte < maxValid) {
        chars.push(SAFE_ALPHANUMERIC[byte % SAFE_ALPHANUMERIC.length]);
      }
    }
  }
  return chars.join("");
}

const defaultTranslator: TranslateFn = (key, vars) => translate("zh", key, vars);

function createEmptySlice(): ProjectTestingSlice {
  return {
    services: [],
    activeServiceTab: "default",
    targets: [],
    selectedTarget: "",
    paramValues: {},
    lastExecutedTarget: null,
    lastExecutedInputs: {},
    runResult: null,
    runError: null,
    runningTarget: false,
    issueProblemDesc: "",
    issueExpected: "",
    issueReproSteps: "",
    issueNotice: null,
    creatingIssue: false,
    draftEpoch: 0,
    serialTarget: "",
    serialLines: [],
    serialErr: null,
    envServices: [],
    envLoading: false,
    envBusyId: null,
    envFeedback: null,
    envFeedbackIsError: false,
    envAdvisories: [],
    missingSecretsPrompt: null,
    secretInputs: {},
    secretSaving: false,
    secretPanelError: null,
    envLogs: null,
    metaLoadSeq: 0,
    envLoadSeq: 0,
    envActionSeq: 0,
    runOpSeq: 0,
    issueOpSeq: 0,
    secretPromptSeq: 0,
    secretOpSeq: 0,
  };
}

function resetTransientOnSwitch(slice: ProjectTestingSlice): void {
  slice.services = [];
  slice.activeServiceTab = "default";
  slice.targets = [];
  slice.selectedTarget = "";
  slice.paramValues = {};
  slice.lastExecutedTarget = null;
  slice.lastExecutedInputs = {};
  slice.runResult = null;
  slice.runError = null;
  slice.runningTarget = false;
  slice.serialTarget = "";
  slice.serialLines = [];
  slice.serialErr = null;
  slice.envServices = [];
  slice.envLoading = false;
  slice.envBusyId = null;
  slice.envFeedback = null;
  slice.envFeedbackIsError = false;
  slice.envAdvisories = [];
  slice.missingSecretsPrompt = null;
  slice.secretInputs = {};
  slice.secretSaving = false;
  slice.secretPanelError = null;
  slice.envLogs = null;
  slice.metaLoadSeq += 1;
  slice.envLoadSeq += 1;
  slice.envActionSeq += 1;
  slice.runOpSeq += 1;
  slice.secretPromptSeq += 1;
  slice.secretOpSeq += 1;
}

export function createTestingController(
  bridge: TestingBridge,
  options: TestingControllerOptions = {}
) {
  let translator: TranslateFn | ((key: MessageKey) => string) = options.t ?? defaultTranslator;
  const tr = (key: MessageKey, vars?: Record<string, string | number>): string =>
    interpolate((translator as TranslateFn)(key, vars), vars);
  let mounted = true;
  let activeProject = options.initialProjectDir ?? "";
  let projectSessionSeq = 0;
  let syncedInCurrentMount = false;
  let lastRefreshToken: number | undefined = options.initialRefreshToken;

  let upstreamMap: Record<string, string> = {};
  let proxyMap: Record<string, PreviewProxyInfo_Serialize> = {};
  let telemetryMap: Record<string, PreviewTelemetryEvent_Serialize[]> = {};
  let serialPorts: SerialPortInfoDto[] = [];
  let serialListSeq = 0;
  let serialReadSeq = 0;

  const proxySeqByKey = new Map<string, number>();
  const telemetrySeqByKey = new Map<string, number>();
  const slices = new Map<string, ProjectTestingSlice>();

  const getSlice = (dir: string): ProjectTestingSlice => {
    let slice = slices.get(dir);
    if (!slice) {
      slice = createEmptySlice();
      slices.set(dir, slice);
    }
    return slice;
  };

  const buildSnapshot = (): TestingState => {
    const slice = getSlice(activeProject);
    return {
      projectDir: activeProject,
      services: slice.services,
      activeServiceTab: slice.activeServiceTab,
      upstreamMap,
      proxyMap,
      telemetryMap,
      targets: slice.targets,
      selectedTarget: slice.selectedTarget,
      paramValues: slice.paramValues,
      lastExecutedTarget: slice.lastExecutedTarget,
      lastExecutedInputs: slice.lastExecutedInputs,
      runResult: slice.runResult,
      runError: slice.runError,
      runningTarget: slice.runningTarget,
      issueProblemDesc: slice.issueProblemDesc,
      issueExpected: slice.issueExpected,
      issueReproSteps: slice.issueReproSteps,
      issueNotice: slice.issueNotice,
      creatingIssue: slice.creatingIssue,
      serialPorts,
      serialTarget: slice.serialTarget,
      serialLines: slice.serialLines,
      serialErr: slice.serialErr,
      envServices: slice.envServices,
      envLoading: slice.envLoading,
      envBusyId: slice.envBusyId,
      envFeedback: slice.envFeedback,
      envFeedbackIsError: slice.envFeedbackIsError,
      envAdvisories: slice.envAdvisories,
      missingSecretsPrompt: slice.missingSecretsPrompt,
      secretInputs: slice.secretInputs,
      secretSaving: slice.secretSaving,
      secretPanelError: slice.secretPanelError,
      envLogs: slice.envLogs,
    };
  };

  let state: TestingState = buildSnapshot();
  const listeners = new Set<() => void>();

  const publish = () => {
    if (!mounted) return;
    state = buildSnapshot();
    for (const listener of listeners) {
      listener();
    }
  };

  const publishIfCurrent = (targetDir: string) => {
    if (!mounted || activeProject !== targetDir) return;
    publish();
  };

  const buildCurrentMergedInputs = (slice: ProjectTestingSlice): Record<string, string> => {
    const activeTarget = slice.targets.find((tg) => tg.id === slice.selectedTarget);
    const mergedInputs: Record<string, string> = {};
    if (activeTarget?.inputs) {
      for (const inp of activeTarget.inputs) {
        mergedInputs[inp.name] = slice.paramValues[inp.name] ?? inp.default ?? "";
      }
    }
    for (const [k, v] of Object.entries(slice.paramValues)) {
      mergedInputs[k] = v;
    }
    return mergedInputs;
  };

  const loadEnvStatus = async (explicitDir?: string) => {
    const targetDir = explicitDir ?? activeProject;
    const slice = getSlice(targetDir);
    const capturedSession = projectSessionSeq;
    const seq = ++slice.envLoadSeq;

    if (!targetDir.trim()) {
      slice.envServices = [];
      slice.envLoading = false;
      publishIfCurrent(targetDir);
      return;
    }

    slice.envLoading = true;
    publishIfCurrent(targetDir);
    try {
      const res = await bridge.dispatch(targetDir, {
        command: "env_control",
        params: { target_service: null, action: "status", command: null },
      });
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== slice.envLoadSeq
      ) {
        return;
      }
      if (res.ok && res.data && typeof res.data === "object" && "services" in res.data) {
        slice.envServices = (res.data as { services: EnvServiceHealthDto[] }).services;
        publishIfCurrent(targetDir);
      }
    } catch (err) {
      if (
        mounted &&
        activeProject === targetDir &&
        capturedSession === projectSessionSeq &&
        seq === slice.envLoadSeq
      ) {
        slice.envFeedbackIsError = true;
        slice.envFeedback = err instanceof Error ? err.message : String(err);
        publishIfCurrent(targetDir);
      }
    } finally {
      if (
        mounted &&
        activeProject === targetDir &&
        capturedSession === projectSessionSeq &&
        seq === slice.envLoadSeq
      ) {
        slice.envLoading = false;
        publishIfCurrent(targetDir);
      }
    }
  };

  const loadProjectMetadata = async (targetDir: string) => {
    const slice = getSlice(targetDir);
    const capturedSession = projectSessionSeq;
    const seq = ++slice.metaLoadSeq;

    try {
      const [runList, svcList] = await Promise.all([
        bridge.listRunTargets(targetDir),
        bridge.listWorkspaceServices(targetDir),
      ]);
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== slice.metaLoadSeq
      ) {
        return;
      }

      slice.targets = runList;
      slice.selectedTarget =
        slice.selectedTarget && runList.some((tg) => tg.id === slice.selectedTarget)
          ? slice.selectedTarget
          : runList[0]?.id ?? "";
      slice.services = svcList;

      const nextUpstream = { ...upstreamMap };
      for (const svc of svcList) {
        const scoped = buildScopedPreviewKey(targetDir, svc.id);
        if (!nextUpstream[scoped]) {
          nextUpstream[scoped] =
            svc.health_url ??
            (svc.port ? `http://127.0.0.1:${svc.port}` : "http://127.0.0.1:8080");
        }
      }
      upstreamMap = nextUpstream;
      publishIfCurrent(targetDir);
    } catch (err) {
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== slice.metaLoadSeq
      ) {
        return;
      }
      slice.runError = err instanceof Error ? err.message : String(err);
      publishIfCurrent(targetDir);
    }
  };

  const syncProps = (nextProjectDir: string, nextRefreshToken?: number) => {
    const projectChanged = nextProjectDir !== activeProject;
    const isFirstSyncInMount = !syncedInCurrentMount;
    const refreshChanged = nextRefreshToken !== lastRefreshToken;
    if (!isFirstSyncInMount && !projectChanged && !refreshChanged) {
      return;
    }
    syncedInCurrentMount = true;
    lastRefreshToken = nextRefreshToken;

    if (projectChanged) {
      const prevSlice = getSlice(activeProject);
      resetTransientOnSwitch(prevSlice);

      activeProject = nextProjectDir;
      projectSessionSeq += 1;
      serialListSeq += 1;
      serialReadSeq += 1;

      const nextSlice = getSlice(nextProjectDir);
      resetTransientOnSwitch(nextSlice);
      publish();
    }

    const targetDir = nextProjectDir;
    if (!targetDir.trim()) {
      const slice = getSlice(targetDir);
      slice.services = [];
      slice.targets = [];
      slice.envServices = [];
      slice.envLoading = false;
      publishIfCurrent(targetDir);
      return;
    }
    void loadEnvStatus(targetDir);
    void loadProjectMetadata(targetDir);
  };

  const handleStartProxy = async () => {
    const targetDir = activeProject;
    const slice = getSlice(targetDir);
    const serviceId = slice.activeServiceTab;
    const key = buildScopedPreviewKey(targetDir, serviceId);
    const upstream = upstreamMap[key] ?? "http://127.0.0.1:5173";
    const capturedSession = projectSessionSeq;
    const seq = (proxySeqByKey.get(key) ?? 0) + 1;
    proxySeqByKey.set(key, seq);

    try {
      const info = await bridge.startServicePreviewProxy(
        serviceId,
        upstream,
        targetDir.trim() || null
      );
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== proxySeqByKey.get(key)
      ) {
        return;
      }
      proxyMap = { ...proxyMap, [key]: info };
      publish();
    } catch (err) {
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== proxySeqByKey.get(key)
      ) {
        return;
      }
      slice.runError = err instanceof Error ? err.message : String(err);
      publishIfCurrent(targetDir);
    }
  };

  const handleStopProxy = async () => {
    const targetDir = activeProject;
    const slice = getSlice(targetDir);
    const serviceId = slice.activeServiceTab;
    const key = buildScopedPreviewKey(targetDir, serviceId);
    const capturedSession = projectSessionSeq;
    const seq = (proxySeqByKey.get(key) ?? 0) + 1;
    proxySeqByKey.set(key, seq);

    try {
      const info = await bridge.stopServicePreviewProxy(serviceId, targetDir.trim() || null);
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== proxySeqByKey.get(key)
      ) {
        return;
      }
      proxyMap = { ...proxyMap, [key]: info };
      publish();
    } catch (err) {
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== proxySeqByKey.get(key)
      ) {
        return;
      }
      slice.runError = err instanceof Error ? err.message : String(err);
      publishIfCurrent(targetDir);
    }
  };

  const handleRefreshTelemetry = async () => {
    const targetDir = activeProject;
    const slice = getSlice(targetDir);
    const serviceId = slice.activeServiceTab;
    const key = buildScopedPreviewKey(targetDir, serviceId);
    const capturedSession = projectSessionSeq;
    const seq = (telemetrySeqByKey.get(key) ?? 0) + 1;
    telemetrySeqByKey.set(key, seq);

    try {
      const evs = await bridge.getServicePreviewTelemetry(serviceId, targetDir.trim() || null);
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== telemetrySeqByKey.get(key)
      ) {
        return;
      }
      telemetryMap = { ...telemetryMap, [key]: evs };
      publish();
    } catch (err) {
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== telemetrySeqByKey.get(key)
      ) {
        return;
      }
      slice.runError = err instanceof Error ? err.message : String(err);
      publishIfCurrent(targetDir);
    }
  };

  const handleExecuteTarget = async () => {
    const targetDir = activeProject;
    const slice = getSlice(targetDir);
    if (!slice.selectedTarget) return;

    const capturedSession = projectSessionSeq;
    const opSeq = ++slice.runOpSeq;
    const selectedTarget = slice.selectedTarget;
    const mergedInputs = buildCurrentMergedInputs(slice);

    slice.runningTarget = true;
    slice.runError = null;
    slice.runResult = null;
    slice.lastExecutedTarget = selectedTarget;
    slice.lastExecutedInputs = { ...mergedInputs };
    publishIfCurrent(targetDir);

    try {
      const res = await bridge.dispatch(targetDir, {
        command: "test_run",
        params: { target_id: selectedTarget, inputs: mergedInputs },
      });
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        opSeq !== slice.runOpSeq
      ) {
        return;
      }
      if (!res.ok) {
        const msg = res.error?.message ?? tr("testRunFailDefault");
        const hint = res.error?.hint ? tr("testRunHintWrap", { hint: res.error.hint }) : "";
        slice.runError = `${msg}${hint}`;
      } else if (res.data) {
        const exec = res.data as RunExecutionDto;
        slice.runResult = exec;
        slice.runError =
          exec.exit_code !== 0
            ? tr("testTargetExitErr", { id: exec.target_id, code: exec.exit_code })
            : null;
      } else {
        slice.runError = tr("testNoResultErr");
      }
      publishIfCurrent(targetDir);
    } catch (err) {
      if (
        mounted &&
        activeProject === targetDir &&
        capturedSession === projectSessionSeq &&
        opSeq === slice.runOpSeq
      ) {
        slice.runError = err instanceof Error ? err.message : String(err);
        publishIfCurrent(targetDir);
      }
    } finally {
      if (
        mounted &&
        activeProject === targetDir &&
        capturedSession === projectSessionSeq &&
        opSeq === slice.runOpSeq
      ) {
        slice.runningTarget = false;
        publishIfCurrent(targetDir);
      }
    }
  };

  const handleCreateIssueFromFailure = async () => {
    const targetDir = activeProject;
    const slice = getSlice(targetDir);
    const opSeq = ++slice.issueOpSeq;
    const submitDraftEpoch = slice.draftEpoch;

    const scopedKey = buildScopedPreviewKey(targetDir, slice.activeServiceTab);
    const currentUpstream = upstreamMap[scopedKey] ?? "http://127.0.0.1:5173";
    const currentTelemetry = telemetryMap[scopedKey] ?? [];

    const problemText = slice.issueProblemDesc.trim();
    const expectedText = slice.issueExpected.trim();
    const reproText = slice.issueReproSteps.trim();

    const parts: string[] = [];
    if (problemText) {
      parts.push(tr("testIssueUserFeedback", { text: problemText }));
    }
    if (slice.runResult) {
      const logExcerpt = [slice.runResult.stderr_excerpt, slice.runResult.stdout_excerpt]
        .filter((s) => Boolean(s && s.trim()))
        .join("\n");
      parts.push(
        tr("testIssueScriptOutput", {
          id: slice.runResult.target_id,
          code: slice.runResult.exit_code,
          logPart: logExcerpt ? `\n${logExcerpt}` : "",
        })
      );
    }
    if (slice.runError && (!slice.runResult || slice.runResult.exit_code === 0)) {
      parts.push(tr("testIssueRunError", { error: slice.runError }));
    }
    if (currentTelemetry.length > 0) {
      parts.push(
        currentTelemetry
          .map((ev) => `[${ev.kind}] ${ev.message}${ev.url ? ` (${ev.url})` : ""}`)
          .join("\n")
      );
    }

    const description = parts.join("\n\n") || tr("testIssueDefaultDesc");
    const title = problemText
      ? problemText.slice(0, 80)
      : tr("testIssueDefaultTitle", { tab: slice.activeServiceTab });

    const effectiveTargetId = slice.runResult?.target_id ?? (slice.selectedTarget || null);
    const effectiveTargetInputs =
      effectiveTargetId && slice.lastExecutedTarget === effectiveTargetId
        ? { ...slice.lastExecutedInputs }
        : effectiveTargetId
          ? buildCurrentMergedInputs(slice)
          : {};

    slice.creatingIssue = true;
    publishIfCurrent(targetDir);

    try {
      // Freeform Testing feedback has no board checklist step. R06 card/step/baseline
      // linkage is filled by BoardTab.handleReportChecklistIssue; keep these keys
      // explicit so the payload shape matches the bus contract.
      const res = await bridge.dispatch(targetDir, {
        command: "issue_create",
        params: {
          title,
          description,
          target_id: effectiveTargetId,
          target_inputs: effectiveTargetInputs,
          page_url: currentUpstream.trim() || null,
          expected_behavior: expectedText || null,
          repro_steps: reproText || null,
          source_card_id: null,
          source_step: null,
          fix_baseline_commit: null,
        },
      });
      if (!mounted || opSeq !== slice.issueOpSeq) {
        return;
      }
      if (res.ok) {
        if (slice.draftEpoch === submitDraftEpoch) {
          slice.issueProblemDesc = "";
          slice.issueExpected = "";
          slice.issueReproSteps = "";
        }
        slice.issueNotice = tr("testIssueCreatedNotice");
      } else {
        slice.issueNotice = tr("testIssueCreateFailedNotice", {
          message: res.error?.message ?? tr("issuesUnknownError"),
        });
      }
      publishIfCurrent(targetDir);
    } catch (err) {
      if (mounted && opSeq === slice.issueOpSeq) {
        slice.issueNotice = tr("testIssueCreateFailedNotice", {
          message: err instanceof Error ? err.message : String(err),
        });
        publishIfCurrent(targetDir);
      }
    } finally {
      if (mounted && opSeq === slice.issueOpSeq) {
        slice.creatingIssue = false;
        publishIfCurrent(targetDir);
      }
    }
  };

  const handleEnvAction = async (
    serviceId: string,
    action: "prepare" | "up" | "down" | "logs",
    actionOptions?: { explicitTargetDir?: string; expectedSessionSeq?: number }
  ) => {
    const targetDir = actionOptions?.explicitTargetDir ?? activeProject;
    if (!targetDir.trim()) return;
    const expectedSession = actionOptions?.expectedSessionSeq ?? projectSessionSeq;
    if (!mounted || activeProject !== targetDir || expectedSession !== projectSessionSeq) {
      return;
    }

    const slice = getSlice(targetDir);
    const actionSeq = ++slice.envActionSeq;

    slice.envBusyId = `${serviceId}:${action}`;
    slice.envFeedback = null;
    slice.envFeedbackIsError = false;
    slice.envAdvisories = [];
    slice.secretPanelError = null;
    publishIfCurrent(targetDir);

    try {
      const res = await bridge.dispatch(targetDir, {
        command: "env_control",
        params: { target_service: serviceId, action, command: null },
      });
      if (
        !mounted ||
        activeProject !== targetDir ||
        expectedSession !== projectSessionSeq ||
        actionSeq !== slice.envActionSeq
      ) {
        return;
      }

      if (!res.ok) {
        const errMessage = res.error?.message ?? tr("issuesUnknownError");
        slice.envFeedbackIsError = true;
        slice.envFeedback = tr("envActionFailed", {
          serviceId,
          action,
          message: errMessage,
        });
        if (action === "up") {
          const missingKeys = extractMissingComposeSecrets(errMessage);
          if (missingKeys.length > 0) {
            const promptSeq = ++slice.secretPromptSeq;
            const nextSecrets: Record<string, string> = {};
            for (const k of missingKeys) {
              nextSecrets[k] = slice.secretInputs[k] ?? "";
            }
            slice.missingSecretsPrompt = {
              serviceId,
              keys: missingKeys,
              targetProjectDir: targetDir,
              promptSeq,
            };
            slice.secretInputs = nextSecrets;
          }
        }
        publishIfCurrent(targetDir);
        return;
      }

      if (
        action === "up" &&
        slice.missingSecretsPrompt &&
        (serviceId === "all" || slice.missingSecretsPrompt.serviceId === serviceId)
      ) {
        slice.missingSecretsPrompt = null;
        slice.secretPromptSeq += 1;
      }
      if (res.advisory_warnings && res.advisory_warnings.length > 0) {
        slice.envAdvisories = res.advisory_warnings;
      }

      if (action === "logs" && res.data && typeof res.data === "object" && "logs" in res.data) {
        slice.envLogs = res.data as EnvLogsDto;
      } else if (res.data && typeof res.data === "object") {
        const msg =
          "message" in res.data && typeof res.data.message === "string"
            ? res.data.message
            : serviceId === "all"
              ? action === "up"
                ? tr("envAllStartDone")
                : action === "down"
                  ? tr("envAllStopDone")
                  : tr("envAllActionDone", { action })
              : tr("envServiceActionDone", { serviceId, action });
        slice.envFeedback = msg;
        if (
          action === "up" &&
          serviceId !== "all" &&
          "port" in res.data &&
          typeof res.data.port === "number"
        ) {
          const url = `http://127.0.0.1:${res.data.port}`;
          const svcKey = buildScopedPreviewKey(targetDir, serviceId);
          upstreamMap = { ...upstreamMap, [svcKey]: url };
          slice.activeServiceTab = serviceId;
        }
      }
      publishIfCurrent(targetDir);
      await loadEnvStatus(targetDir);
    } catch (err) {
      if (
        mounted &&
        activeProject === targetDir &&
        expectedSession === projectSessionSeq &&
        actionSeq === slice.envActionSeq
      ) {
        slice.envFeedbackIsError = true;
        slice.envFeedback = tr("envActionFailed", {
          serviceId,
          action,
          message: err instanceof Error ? err.message : String(err),
        });
        publishIfCurrent(targetDir);
      }
    } finally {
      if (
        mounted &&
        activeProject === targetDir &&
        expectedSession === projectSessionSeq &&
        actionSeq === slice.envActionSeq
      ) {
        slice.envBusyId = null;
        publishIfCurrent(targetDir);
      }
    }
  };

  const runSecretsLoopAndStart = async (mode: "auto" | "manual") => {
    const currentSlice = getSlice(activeProject);
    const prompt = currentSlice.missingSecretsPrompt;
    if (!prompt) return;

    const targetDir = prompt.targetProjectDir;
    if (!targetDir.trim() || activeProject !== targetDir) return;

    const slice = getSlice(targetDir);
    const capturedSession = projectSessionSeq;
    const promptSeq = prompt.promptSeq;
    const opSeq = ++slice.secretOpSeq;

    if (mode === "manual") {
      const missingEmpty = prompt.keys.some((k) => !(slice.secretInputs[k] ?? "").trim());
      if (missingEmpty) {
        slice.secretPanelError = translator("containerSecretsEmptyErr");
        publishIfCurrent(targetDir);
        return;
      }
    }

    const isStillValid = () =>
      mounted &&
      activeProject === targetDir &&
      capturedSession === projectSessionSeq &&
      promptSeq === slice.secretPromptSeq &&
      opSeq === slice.secretOpSeq &&
      slice.missingSecretsPrompt !== null;

    slice.secretSaving = true;
    slice.secretPanelError = null;
    publishIfCurrent(targetDir);

    try {
      for (const key of prompt.keys) {
        if (!isStillValid()) return;
        const value =
          mode === "auto"
            ? generateSecureAlphanumericSecret(24)
            : (slice.secretInputs[key] ?? "").trim();
        const res = await bridge.dispatch(targetDir, {
          command: "secret_set",
          params: { env_profile: "dev", key, value },
        });
        if (!isStillValid()) return;
        if (!res.ok) {
          slice.secretPanelError = `${key}: ${res.error?.message ?? tr("containerSecretsWriteFailed")}`;
          publishIfCurrent(targetDir);
          return;
        }
      }
      if (!isStillValid()) return;
      slice.missingSecretsPrompt = null;
      slice.secretInputs = {};
      slice.secretPromptSeq += 1;
      publishIfCurrent(targetDir);
      await handleEnvAction(prompt.serviceId, "up", {
        explicitTargetDir: targetDir,
        expectedSessionSeq: capturedSession,
      });
    } catch (err) {
      if (
        mounted &&
        activeProject === targetDir &&
        capturedSession === projectSessionSeq &&
        opSeq === slice.secretOpSeq
      ) {
        slice.secretPanelError = err instanceof Error ? err.message : String(err);
        publishIfCurrent(targetDir);
      }
    } finally {
      if (
        mounted &&
        activeProject === targetDir &&
        capturedSession === projectSessionSeq &&
        opSeq === slice.secretOpSeq
      ) {
        slice.secretSaving = false;
        publishIfCurrent(targetDir);
      }
    }
  };

  const handleAutoGenerateSecretsAndStart = () => runSecretsLoopAndStart("auto");
  const handleSaveManualSecretsAndStart = () => runSecretsLoopAndStart("manual");

  const scanSerialPorts = async () => {
    const targetDir = activeProject;
    const slice = getSlice(targetDir);
    const capturedSession = projectSessionSeq;
    const seq = ++serialListSeq;

    slice.serialErr = null;
    publishIfCurrent(targetDir);

    try {
      const res = await bridge.dispatch(null, { command: "hardware_serial_list" });
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== serialListSeq
      ) {
        return;
      }
      if (res.ok && res.data && typeof res.data === "object" && "ports" in res.data) {
        const list = (res.data as { ports: SerialPortInfoDto[] }).ports;
        serialPorts = list;
        if (list.length > 0 && !slice.serialTarget) {
          slice.serialTarget = list[0].port_name;
        }
        publishIfCurrent(targetDir);
      }
    } catch (err) {
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== serialListSeq
      ) {
        return;
      }
      slice.serialErr = err instanceof Error ? err.message : String(err);
      publishIfCurrent(targetDir);
    }
  };

  const readSerialLines = async () => {
    const targetDir = activeProject;
    const slice = getSlice(targetDir);
    if (!slice.serialTarget.trim()) return;

    const capturedSession = projectSessionSeq;
    const seq = ++serialReadSeq;
    const port = slice.serialTarget.trim();

    slice.serialErr = null;
    publishIfCurrent(targetDir);

    try {
      const res = await bridge.dispatch(null, {
        command: "hardware_serial_read",
        params: { port, max_lines: 50 },
      });
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== serialReadSeq
      ) {
        return;
      }
      if (res.ok && res.data && typeof res.data === "object" && "lines" in res.data) {
        slice.serialLines = (res.data as { lines: string[] }).lines;
      } else {
        slice.serialErr = res.error?.message ?? tr("testSerialReadFailed");
      }
      publishIfCurrent(targetDir);
    } catch (err) {
      if (
        !mounted ||
        activeProject !== targetDir ||
        capturedSession !== projectSessionSeq ||
        seq !== serialReadSeq
      ) {
        return;
      }
      slice.serialErr = err instanceof Error ? err.message : String(err);
      publishIfCurrent(targetDir);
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
      serialListSeq += 1;
      serialReadSeq += 1;
      for (const [k, v] of proxySeqByKey.entries()) {
        proxySeqByKey.set(k, v + 1);
      }
      for (const [k, v] of telemetrySeqByKey.entries()) {
        telemetrySeqByKey.set(k, v + 1);
      }
      for (const slice of slices.values()) {
        slice.metaLoadSeq += 1;
        slice.envLoadSeq += 1;
        slice.envActionSeq += 1;
        slice.runOpSeq += 1;
        slice.issueOpSeq += 1;
        slice.secretPromptSeq += 1;
        slice.secretOpSeq += 1;
        slice.runningTarget = false;
        slice.envBusyId = null;
        slice.creatingIssue = false;
        slice.secretSaving = false;
        slice.envLoading = false;
      }
      state = buildSnapshot();
    },
    setTranslator: (nextT: TranslateFn | ((key: MessageKey) => string)) => {
      translator = nextT;
    },
    syncProps,
    loadEnvStatus,
    setActiveServiceTab: (tab: string) => {
      getSlice(activeProject).activeServiceTab = tab;
      publish();
    },
    setUpstream: (key: string, value: string) => {
      upstreamMap = { ...upstreamMap, [key]: value };
      publish();
    },
    setSelectedTarget: (targetId: string) => {
      getSlice(activeProject).selectedTarget = targetId;
      publish();
    },
    setParamValue: (name: string, value: string) => {
      const slice = getSlice(activeProject);
      slice.paramValues = { ...slice.paramValues, [name]: value };
      publish();
    },
    setIssueProblemDesc: (value: string) => {
      const slice = getSlice(activeProject);
      slice.issueProblemDesc = value;
      slice.draftEpoch += 1;
      publish();
    },
    setIssueExpected: (value: string) => {
      const slice = getSlice(activeProject);
      slice.issueExpected = value;
      slice.draftEpoch += 1;
      publish();
    },
    setIssueReproSteps: (value: string) => {
      const slice = getSlice(activeProject);
      slice.issueReproSteps = value;
      slice.draftEpoch += 1;
      publish();
    },
    setSerialTarget: (value: string) => {
      getSlice(activeProject).serialTarget = value;
      publish();
    },
    setSecretInput: (key: string, value: string) => {
      const slice = getSlice(activeProject);
      slice.secretInputs = { ...slice.secretInputs, [key]: value };
      publish();
    },
    cancelMissingSecretsPrompt: () => {
      const slice = getSlice(activeProject);
      slice.missingSecretsPrompt = null;
      slice.secretInputs = {};
      slice.secretPanelError = null;
      slice.secretSaving = false;
      slice.secretPromptSeq += 1;
      slice.secretOpSeq += 1;
      publish();
    },
    clearEnvLogs: () => {
      getSlice(activeProject).envLogs = null;
      publish();
    },
    handleStartProxy,
    handleStopProxy,
    handleRefreshTelemetry,
    handleExecuteTarget,
    handleCreateIssueFromFailure,
    handleEnvAction: (
      serviceId: string,
      action: "prepare" | "up" | "down" | "logs"
    ) => handleEnvAction(serviceId, action),
    handleAutoGenerateSecretsAndStart,
    handleSaveManualSecretsAndStart,
    scanSerialPorts,
    readSerialLines,
  };
}

export type TestingController = ReturnType<typeof createTestingController>;
