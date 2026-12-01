import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bug,
  CheckCircle2,
  Cpu,
  Globe,
  KeyRound,
  Play,
  RefreshCw,
  ScrollText,
  ServerCog,
  Sparkles,
  Square,
  Wrench,
} from "lucide-react";
import type {
  AdvisoryWarning,
  PreviewProxyInfo_Serialize,
  PreviewTelemetryEvent_Serialize,
  RunTargetDef_Serialize,
} from "../bindings";
import { useI18n } from "../i18n";
import {
  dispatch,
  getServicePreviewTelemetry,
  listRunTargets,
  listWorkspaceServices,
  startServicePreviewProxy,
  stopServicePreviewProxy,
  type EnvLogsDto,
  type EnvServiceHealthDto,
  type RunExecutionDto,
  type SerialPortInfoDto,
  type WorkspaceServiceBrief_Serialize,
} from "../services/bridge";

interface Props {
  projectDir: string;
  refreshToken?: number;
}

interface MissingSecretsPromptState {
  serviceId: string;
  keys: string[];
}

const DEFAULT_PROXY: PreviewProxyInfo_Serialize = {
  running: false,
  proxy_url: null,
  upstream_url: null,
  telemetry_count: 0,
};

const SAFE_ALPHANUMERIC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

function buildScopedPreviewKey(projectDir: string, serviceId: string): string {
  const dir = projectDir.trim();
  const svc = serviceId.trim() || "default";
  return `${dir}::${svc}`;
}

function extractMissingComposeSecrets(message: string): string[] {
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

function generateSecureAlphanumericSecret(length = 24): string {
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

export default function TestingTab({ projectDir, refreshToken }: Props) {
  const { t } = useI18n();
  const activeProjectRef = useRef(projectDir);
  const loadSeqRef = useRef(0);

  const [services, setServices] = useState<WorkspaceServiceBrief_Serialize[]>([]);
  const [activeServiceTab, setActiveServiceTab] = useState<string>("default");
  const [upstreamMap, setUpstreamMap] = useState<Record<string, string>>({});
  const [proxyMap, setProxyMap] = useState<Record<string, PreviewProxyInfo_Serialize>>({});
  const [telemetryMap, setTelemetryMap] = useState<
    Record<string, PreviewTelemetryEvent_Serialize[]>
  >({});

  const [targets, setTargets] = useState<RunTargetDef_Serialize[]>([]);
  const [selectedTarget, setSelectedTarget] = useState<string>("");
  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [lastExecutedTarget, setLastExecutedTarget] = useState<string | null>(null);
  const [lastExecutedInputs, setLastExecutedInputs] = useState<Record<string, string>>({});
  const [runResult, setRunResult] = useState<RunExecutionDto | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [runningTarget, setRunningTarget] = useState(false);

  // Plain-Chinese optional feedback inputs for 1-click Issue creation (F4)
  const [issueProblemDesc, setIssueProblemDesc] = useState("");
  const [issueExpected, setIssueExpected] = useState("");
  const [issueReproSteps, setIssueReproSteps] = useState("");
  const [issueNotice, setIssueNotice] = useState<string | null>(null);

  const [serialPorts, setSerialPorts] = useState<SerialPortInfoDto[]>([]);
  const [serialTarget, setSerialTarget] = useState("");
  const [serialLines, setSerialLines] = useState<string[]>([]);
  const [serialErr, setSerialErr] = useState<string | null>(null);

  // Environment container orchestration & live logs
  const [envServices, setEnvServices] = useState<EnvServiceHealthDto[]>([]);
  const [envBusyId, setEnvBusyId] = useState<string | null>(null);
  const [envFeedback, setEnvFeedback] = useState<string | null>(null);
  const [envFeedbackIsError, setEnvFeedbackIsError] = useState(false);
  const [envAdvisories, setEnvAdvisories] = useState<AdvisoryWarning[]>([]);
  const [missingSecretsPrompt, setMissingSecretsPrompt] =
    useState<MissingSecretsPromptState | null>(null);
  const [secretInputs, setSecretInputs] = useState<Record<string, string>>({});
  const [secretSaving, setSecretSaving] = useState(false);
  const [secretPanelError, setSecretPanelError] = useState<string | null>(null);
  const [envLogs, setEnvLogs] = useState<EnvLogsDto | null>(null);

  const loadEnvStatus = async (explicitDir?: string) => {
    const targetDir = explicitDir ?? activeProjectRef.current;
    if (!targetDir.trim()) {
      setEnvServices([]);
      return;
    }
    const res = await dispatch(targetDir, {
      command: "env_control",
      params: { target_service: null, action: "status", command: null },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok && res.data && typeof res.data === "object" && "services" in res.data) {
      setEnvServices((res.data as { services: EnvServiceHealthDto[] }).services);
    }
  };

  // F5: Clear project-scoped transient testing state on projectDir change
  useEffect(() => {
    activeProjectRef.current = projectDir;
    loadSeqRef.current += 1;
    setActiveServiceTab("default");
    setRunResult(null);
    setRunError(null);
    setIssueNotice(null);
    setParamValues({});
    setLastExecutedTarget(null);
    setLastExecutedInputs({});
    setSelectedTarget("");
    setIssueProblemDesc("");
    setIssueExpected("");
    setIssueReproSteps("");
    setEnvAdvisories([]);
    setEnvFeedback(null);
    setEnvFeedbackIsError(false);
    setEnvLogs(null);
    setMissingSecretsPrompt(null);
    setSecretInputs({});
    setSecretPanelError(null);
  }, [projectDir]);

  useEffect(() => {
    const targetDir = projectDir;
    const seq = ++loadSeqRef.current;
    if (!targetDir.trim()) {
      setServices([]);
      setTargets([]);
      setEnvServices([]);
      return;
    }
    void loadEnvStatus(targetDir);
    void Promise.all([listRunTargets(targetDir), listWorkspaceServices(targetDir)]).then(
      ([runList, svcList]) => {
        if (seq !== loadSeqRef.current || activeProjectRef.current !== targetDir) {
          return;
        }
        setTargets(runList);
        setSelectedTarget((prev) =>
          prev && runList.some((tg) => tg.id === prev) ? prev : runList[0]?.id ?? ""
        );
        setServices(svcList);
        setUpstreamMap((prev) => {
          const next = { ...prev };
          for (const svc of svcList) {
            const scoped = buildScopedPreviewKey(targetDir, svc.id);
            if (!next[scoped]) {
              next[scoped] =
                svc.health_url ??
                (svc.port ? `http://127.0.0.1:${svc.port}` : "http://127.0.0.1:8080");
            }
          }
          return next;
        });
      }
    );
  }, [projectDir, refreshToken]);

  const scopedKey = buildScopedPreviewKey(projectDir, activeServiceTab);
  const currentUpstream = upstreamMap[scopedKey] ?? "http://127.0.0.1:5173";
  const currentProxy = proxyMap[scopedKey] ?? DEFAULT_PROXY;
  const currentTelemetry = telemetryMap[scopedKey] ?? [];

  const handleStartProxy = async () => {
    const targetDir = projectDir.trim() || null;
    const key = buildScopedPreviewKey(projectDir, activeServiceTab);
    const info = await startServicePreviewProxy(activeServiceTab, currentUpstream, targetDir);
    setProxyMap((prev) => ({ ...prev, [key]: info }));
  };

  const handleStopProxy = async () => {
    const targetDir = projectDir.trim() || null;
    const key = buildScopedPreviewKey(projectDir, activeServiceTab);
    const info = await stopServicePreviewProxy(activeServiceTab, targetDir);
    setProxyMap((prev) => ({ ...prev, [key]: info }));
  };

  const handleRefreshTelemetry = async () => {
    const targetDir = projectDir.trim() || null;
    const key = buildScopedPreviewKey(projectDir, activeServiceTab);
    const evs = await getServicePreviewTelemetry(activeServiceTab, targetDir);
    setTelemetryMap((prev) => ({ ...prev, [key]: evs }));
  };

  const activeTarget = targets.find((tg) => tg.id === selectedTarget);

  const buildCurrentMergedInputs = (): Record<string, string> => {
    const mergedInputs: Record<string, string> = {};
    if (activeTarget?.inputs) {
      for (const inp of activeTarget.inputs) {
        mergedInputs[inp.name] = paramValues[inp.name] ?? inp.default ?? "";
      }
    }
    for (const [k, v] of Object.entries(paramValues)) {
      mergedInputs[k] = v;
    }
    return mergedInputs;
  };

  const handleExecuteTarget = async () => {
    if (!selectedTarget) return;
    const targetDir = projectDir;
    setRunningTarget(true);
    setRunError(null);
    setRunResult(null);
    try {
      const mergedInputs = buildCurrentMergedInputs();
      setLastExecutedTarget(selectedTarget);
      setLastExecutedInputs({ ...mergedInputs });
      const res = await dispatch(targetDir, {
        command: "test_run",
        params: { target_id: selectedTarget, inputs: mergedInputs },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (!res.ok) {
        const msg = res.error?.message ?? "测试运行失败，请检查项目环境或测试配置。";
        const hint = res.error?.hint ? `（建议：${res.error.hint}）` : "";
        setRunError(`${msg}${hint}`);
      } else if (res.data) {
        const exec = res.data as RunExecutionDto;
        setRunResult(exec);
        if (exec.exit_code !== 0) {
          setRunError(
            `测试目标「${exec.target_id}」运行失败（退出码 ${exec.exit_code}），请查看下方输出日志，或直接点击左侧「一键转为 Issue」交给 AI 修复。`
          );
        }
      } else {
        setRunError("测试命令未返回执行结果，请检查项目目录与测试配置。");
      }
    } finally {
      setRunningTarget(false);
    }
  };

  const handleCreateIssueFromFailure = async () => {
    const problemText = issueProblemDesc.trim();
    const expectedText = issueExpected.trim();
    const reproText = issueReproSteps.trim();

    const parts: string[] = [];
    if (problemText) {
      parts.push(`用户反馈现象：${problemText}`);
    }
    if (runResult) {
      const logExcerpt = [runResult.stderr_excerpt, runResult.stdout_excerpt]
        .filter((s) => Boolean(s && s.trim()))
        .join("\n");
      parts.push(
        `脚本目标 ${runResult.target_id} 退出码 ${runResult.exit_code}${logExcerpt ? `\n${logExcerpt}` : ""}`
      );
    }
    if (runError && (!runResult || runResult.exit_code === 0)) {
      parts.push(`运行报错：${runError}`);
    }
    if (currentTelemetry.length > 0) {
      parts.push(
        currentTelemetry
          .map((ev) => `[${ev.kind}] ${ev.message}${ev.url ? ` (${ev.url})` : ""}`)
          .join("\n")
      );
    }

    const description =
      parts.join("\n\n") || "用户反馈页面或脚本运行结果不符合预期";
    const title = problemText
      ? problemText.slice(0, 80)
      : `测试运行发现异常 (${activeServiceTab})`;

    const effectiveTargetId = runResult?.target_id ?? (selectedTarget || null);
    const effectiveTargetInputs =
      effectiveTargetId && lastExecutedTarget === effectiveTargetId
        ? { ...lastExecutedInputs }
        : effectiveTargetId
          ? buildCurrentMergedInputs()
          : {};

    const res = await dispatch(projectDir, {
      command: "issue_create",
      params: {
        title,
        description,
        target_id: effectiveTargetId,
        target_inputs: effectiveTargetInputs,
        page_url: currentUpstream.trim() || null,
        expected_behavior: expectedText || null,
        repro_steps: reproText || null,
      },
    });
    if (res.ok) {
      setIssueProblemDesc("");
      setIssueExpected("");
      setIssueReproSteps("");
      setIssueNotice("已携带脱敏现场日志一键生成 Issue！");
    } else {
      setIssueNotice(`生成失败：${res.error?.message ?? "未知错误"}`);
    }
  };

  const handleEnvAction = async (
    serviceId: string,
    action: "prepare" | "up" | "down" | "logs"
  ) => {
    if (!projectDir.trim()) return;
    const targetDir = projectDir;
    setEnvBusyId(`${serviceId}:${action}`);
    setEnvFeedback(null);
    setEnvFeedbackIsError(false);
    setEnvAdvisories([]);
    setSecretPanelError(null);
    try {
      const res = await dispatch(targetDir, {
        command: "env_control",
        params: { target_service: serviceId, action, command: null },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (!res.ok) {
        const errMessage = res.error?.message ?? "未知错误";
        setEnvFeedbackIsError(true);
        setEnvFeedback(`${serviceId} (${action}) 失败：${errMessage}`);
        if (action === "up") {
          const missingKeys = extractMissingComposeSecrets(errMessage);
          if (missingKeys.length > 0) {
            setMissingSecretsPrompt({ serviceId, keys: missingKeys });
            setSecretInputs((prev) => {
              const next: Record<string, string> = {};
              for (const k of missingKeys) {
                next[k] = prev[k] ?? "";
              }
              return next;
            });
          }
        }
        return;
      }

      if (action === "up") {
        setMissingSecretsPrompt((prev) =>
          prev && (serviceId === "all" || prev.serviceId === serviceId) ? null : prev
        );
      }
      if (res.advisory_warnings && res.advisory_warnings.length > 0) {
        setEnvAdvisories(res.advisory_warnings);
      }

      if (action === "logs" && res.data && typeof res.data === "object" && "logs" in res.data) {
        setEnvLogs(res.data as EnvLogsDto);
      } else if (res.data && typeof res.data === "object") {
        const msg =
          "message" in res.data && typeof res.data.message === "string"
            ? res.data.message
            : serviceId === "all"
              ? action === "up"
                ? "全部服务启动完成"
                : action === "down"
                  ? "全部服务停止完成"
                  : `全部服务 ${action} 执行完成`
              : `${serviceId} ${action} 执行完成`;
        setEnvFeedback(msg);
        if (
          action === "up" &&
          serviceId !== "all" &&
          "port" in res.data &&
          typeof res.data.port === "number"
        ) {
          const url = `http://127.0.0.1:${res.data.port}`;
          const svcKey = buildScopedPreviewKey(targetDir, serviceId);
          setUpstreamMap((prev) => ({ ...prev, [svcKey]: url }));
          setActiveServiceTab(serviceId);
        }
      }
      await loadEnvStatus(targetDir);
    } finally {
      setEnvBusyId(null);
    }
  };

  const handleAutoGenerateSecretsAndStart = async () => {
    if (!missingSecretsPrompt || !projectDir.trim()) return;
    const { serviceId, keys } = missingSecretsPrompt;
    setSecretSaving(true);
    setSecretPanelError(null);
    try {
      for (const key of keys) {
        const value = generateSecureAlphanumericSecret(24);
        const res = await dispatch(projectDir, {
          command: "secret_set",
          params: { env_profile: "dev", key, value },
        });
        if (!res.ok) {
          setSecretPanelError(`${key}: ${res.error?.message ?? "写入密钥失败"}`);
          return;
        }
      }
      setMissingSecretsPrompt(null);
      setSecretInputs({});
      await handleEnvAction(serviceId, "up");
    } finally {
      setSecretSaving(false);
    }
  };

  const handleSaveManualSecretsAndStart = async () => {
    if (!missingSecretsPrompt || !projectDir.trim()) return;
    const { serviceId, keys } = missingSecretsPrompt;
    const missingEmpty = keys.some((k) => !(secretInputs[k] ?? "").trim());
    if (missingEmpty) {
      setSecretPanelError(t("containerSecretsEmptyErr"));
      return;
    }
    setSecretSaving(true);
    setSecretPanelError(null);
    try {
      for (const key of keys) {
        const value = (secretInputs[key] ?? "").trim();
        const res = await dispatch(projectDir, {
          command: "secret_set",
          params: { env_profile: "dev", key, value },
        });
        if (!res.ok) {
          setSecretPanelError(`${key}: ${res.error?.message ?? "写入密钥失败"}`);
          return;
        }
      }
      setMissingSecretsPrompt(null);
      setSecretInputs({});
      await handleEnvAction(serviceId, "up");
    } finally {
      setSecretSaving(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Multi-Engine Environment Container Control & Logs */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <ServerCog className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">{t("envContainerTitle")}</h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">{t("envContainerSubtitle")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {envServices.length > 0 && (
              <>
                <button
                  type="button"
                  data-testid="env-start-all-btn"
                  disabled={envBusyId !== null}
                  onClick={() => void handleEnvAction("all", "up")}
                  className="flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" /> {t("envStartAllBtn")}
                </button>
                <button
                  type="button"
                  data-testid="env-stop-all-btn"
                  disabled={envBusyId !== null}
                  onClick={() => void handleEnvAction("all", "down")}
                  className="flex items-center gap-1 rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                >
                  <Square className="h-3.5 w-3.5" /> {t("envStopAllBtn")}
                </button>
              </>
            )}
            <button
              type="button"
              onClick={() => void loadEnvStatus(projectDir)}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" /> 刷新服务健康状态
            </button>
          </div>
        </div>

        {envFeedback && (
          <div
            className={`rounded-lg p-2.5 text-xs ${
              envFeedbackIsError
                ? "border border-rose-200 bg-rose-50 text-rose-900"
                : "bg-emerald-50 text-emerald-900"
            }`}
          >
            {envFeedback}
          </div>
        )}

        {envAdvisories.length > 0 && (
          <div className="space-y-1.5 rounded-xl border border-amber-200 bg-amber-50/90 p-3 text-xs text-amber-950">
            <div className="flex items-center gap-1.5 font-semibold text-amber-900">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600" />
              <span>{t("envAdvisoryTitle")}</span>
            </div>
            <ul className="list-disc space-y-1 pl-5 text-[11px] text-amber-900">
              {envAdvisories.map((warn, idx) => (
                <li key={`${warn.code}-${idx}`}>
                  <code className="mr-1 rounded bg-amber-100/80 px-1 py-0.5 font-mono text-[10px] text-amber-900">
                    {warn.code}
                  </code>
                  {warn.message}
                </li>
              ))}
            </ul>
          </div>
        )}

        {missingSecretsPrompt && (
          <div className="space-y-3 rounded-xl border border-amber-300 bg-amber-50/70 p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-amber-950">
                <KeyRound className="h-4 w-4 text-amber-700" />
                <span>
                  {t("containerSecretsQuickFillTitle")} · <code>{missingSecretsPrompt.serviceId}</code>
                </span>
              </div>
              <span className="rounded-full bg-white px-2 py-0.5 font-mono text-[10px] text-amber-800">
                env_profile: dev
              </span>
            </div>
            <p className="text-[11px] leading-relaxed text-amber-900">
              {t("containerSecretsQuickFillDesc")}
            </p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {missingSecretsPrompt.keys.map((key) => (
                <div key={key} className="space-y-1">
                  <label className="block font-mono text-[11px] font-semibold text-slate-800">
                    {key}
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={secretInputs[key] ?? ""}
                    onChange={(e) =>
                      setSecretInputs((prev) => ({ ...prev, [key]: e.target.value }))
                    }
                    placeholder={t("containerSecretsInputPlaceholder")}
                    disabled={secretSaving}
                    className="w-full rounded-lg border border-amber-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
              ))}
            </div>
            {secretPanelError && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800">
                {secretPanelError}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                disabled={secretSaving || envBusyId !== null}
                onClick={() => void handleAutoGenerateSecretsAndStart()}
                className="flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                <Sparkles className="h-3.5 w-3.5" />
                <span>
                  {secretSaving ? t("containerSecretsSaving") : t("containerSecretsAutoGenerateBtn")}
                </span>
              </button>
              <button
                type="button"
                disabled={secretSaving || envBusyId !== null}
                onClick={() => void handleSaveManualSecretsAndStart()}
                className="flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span>
                  {secretSaving ? t("containerSecretsSaving") : t("containerSecretsSaveRetryBtn")}
                </span>
              </button>
              <button
                type="button"
                disabled={secretSaving}
                onClick={() => {
                  setMissingSecretsPrompt(null);
                  setSecretInputs({});
                  setSecretPanelError(null);
                }}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                {t("containerSecretsCancelBtn")}
              </button>
            </div>
          </div>
        )}

        {envServices.length === 0 ? (
          <p className="text-xs text-slate-500">
            请先在顶部选择已初始化的项目目录，即可一键预装依赖、启停服务并实时查看日志。
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {envServices.map((svc) => (
              <div
                key={svc.service_id}
                className="flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">
                      {svc.service_id}{" "}
                      <span className="ml-1 rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-500">
                        {svc.provider}
                      </span>
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                        svc.healthy
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-amber-100 text-amber-800"
                      }`}
                    >
                      {svc.healthy ? "就绪/运行中" : "未启动"}
                      {svc.port ? ` · :${svc.port}` : ""}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-600">{svc.detail}</p>
                </div>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  <button
                    onClick={() => void handleEnvAction(svc.service_id, "prepare")}
                    disabled={envBusyId !== null}
                    className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium hover:bg-slate-100 disabled:opacity-50"
                  >
                    <Wrench className="h-3 w-3" /> 预装依赖
                  </button>
                  <button
                    onClick={() => void handleEnvAction(svc.service_id, "up")}
                    disabled={envBusyId !== null}
                    className="flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                  >
                    <Play className="h-3 w-3" /> 启动
                  </button>
                  <button
                    onClick={() => void handleEnvAction(svc.service_id, "down")}
                    disabled={envBusyId !== null}
                    className="flex items-center gap-1 rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                  >
                    <Square className="h-3 w-3" /> 停止
                  </button>
                  <button
                    onClick={() => void handleEnvAction(svc.service_id, "logs")}
                    disabled={envBusyId !== null}
                    className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium hover:bg-slate-100 disabled:opacity-50"
                  >
                    <ScrollText className="h-3 w-3" /> 查看日志
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {envLogs && (
          <div className="space-y-1 rounded-xl border border-slate-200 bg-slate-900 p-3 text-[11px] text-slate-100">
            <div className="flex items-center justify-between text-slate-400">
              <span>
                服务日志：<code>{envLogs.service_id}</code>
                {envLogs.logs.full_log_path ? ` (${envLogs.logs.full_log_path})` : ""}
              </span>
              <button onClick={() => setEnvLogs(null)} className="underline hover:text-white">
                收起
              </button>
            </div>
            <pre className="max-h-40 overflow-auto font-mono whitespace-pre-wrap">
              {envLogs.logs.excerpt || "（日志为空）"}
            </pre>
          </div>
        )}
      </section>

      {/* Multi-Service Axum Local Reverse Proxy Web Preview */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">Web 反代预览与探针抓错</h2>
          </div>
          {currentProxy.running ? (
            <button
              onClick={() => void handleStopProxy()}
              className="flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1 text-xs text-white"
            >
              <Square className="h-3 w-3" /> 停止代理
            </button>
          ) : (
            <button
              onClick={() => void handleStartProxy()}
              className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1 text-xs text-white"
            >
              <Play className="h-3 w-3" /> 启动本地反代
            </button>
          )}
        </div>

        {/* Service Preview Switcher */}
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-[11px] font-medium text-slate-500">{t("serviceTabsLabel")}:</span>
          <button
            onClick={() => setActiveServiceTab("default")}
            className={`rounded-md px-2 py-1 ${
              activeServiceTab === "default"
                ? "bg-slate-900 text-white"
                : "bg-slate-100 text-slate-700 hover:bg-slate-200"
            }`}
          >
            {t("defaultPreviewTab")}
          </button>
          {services.map((svc) => (
            <button
              key={svc.id}
              onClick={() => setActiveServiceTab(svc.id)}
              className={`rounded-md px-2 py-1 ${
                activeServiceTab === svc.id
                  ? "bg-emerald-600 text-white"
                  : "bg-slate-100 text-slate-700 hover:bg-slate-200"
              }`}
            >
              {svc.label} ({svc.id})
            </button>
          ))}
        </div>

        <input
          value={currentUpstream}
          onChange={(e) =>
            setUpstreamMap((prev) => ({ ...prev, [scopedKey]: e.target.value }))
          }
          placeholder="上游站点地址，如 http://127.0.0.1:3000"
          className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
        />

        {currentProxy.running && currentProxy.proxy_url ? (
          <div className="space-y-2">
            <div className="text-xs text-emerald-700">
              [{activeServiceTab}] 反代就绪（已剥离 X-Frame-Options/CSP）：
              <code>{currentProxy.proxy_url}</code>
            </div>
            <iframe
              title={`wpmmcc-web-preview-${activeServiceTab}`}
              src={currentProxy.proxy_url}
              className="h-56 w-full rounded-xl border border-slate-200 bg-white"
            />
          </div>
        ) : (
          <div className="rounded-xl border border-dashed border-slate-200 p-6 text-center text-xs text-slate-400">
            启动反代后将在此加载本地站点 [{activeServiceTab}]，并自动收集脱敏 Console/HTTP 报错。
          </div>
        )}

        {/* Plain-Chinese Inline Feedback Inputs (F4 - all optional so 1-click still works immediately) */}
        <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/80 p-3 text-xs">
          <div className="font-medium text-slate-700">
            发现哪里不对？用大白话补充说明后点「一键转为 Issue」（全部选填）
          </div>
          <input
            value={issueProblemDesc}
            onChange={(e) => setIssueProblemDesc(e.target.value)}
            placeholder="哪里不对 / 问题现象（选填，例如：点击提交按钮没反应）"
            className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
          />
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              value={issueExpected}
              onChange={(e) => setIssueExpected(e.target.value)}
              placeholder="期望效果（选填，例如：弹出成功提示并刷新列表）"
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
            />
            <input
              value={issueReproSteps}
              onChange={(e) => setIssueReproSteps(e.target.value)}
              placeholder="复现步骤（选填，例如：打开首页 -> 点击保存）"
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
            />
          </div>
        </div>

        <div className="flex items-center justify-between">
          <button
            onClick={() => void handleRefreshTelemetry()}
            className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50"
          >
            拉取捕获报错 ({currentTelemetry.length})
          </button>
          <button
            onClick={() => void handleCreateIssueFromFailure()}
            className="flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1 text-xs text-white hover:bg-amber-700"
          >
            <Bug className="h-3.5 w-3.5" /> 一键转为 Issue
          </button>
        </div>

        {issueNotice && (
          <p
            className={`rounded-lg px-2.5 py-1.5 text-xs ${
              issueNotice.startsWith("生成失败")
                ? "border border-rose-200 bg-rose-50 text-rose-800"
                : "border border-emerald-200 bg-emerald-50 text-emerald-800"
            }`}
          >
            {issueNotice}
          </p>
        )}
      </section>

      {/* Declarative run.json Runner */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <h2 className="text-base font-semibold">脚本与 AI 参数测试台</h2>
          <p className="mt-0.5 text-xs text-slate-500">
            无需记命令行参数，选好测试项一键在隔离环境运行；若运行报错可直接一键转给 AI 修复。
          </p>
        </div>
        {targets.length === 0 ? (
          <p className="text-xs text-slate-500">当前项目尚未配置测试任务。</p>
        ) : (
          <div className="space-y-3 text-xs">
            <select
              value={selectedTarget}
              onChange={(e) => setSelectedTarget(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2"
            >
              {targets.map((tg) => (
                <option key={tg.id} value={tg.id}>
                  {tg.label} ({tg.id})
                </option>
              ))}
            </select>

            {activeTarget?.inputs?.map((inp) => (
              <div key={inp.name}>
                <label className="mb-1 block font-medium text-slate-600">{inp.label}</label>
                <input
                  value={paramValues[inp.name] ?? inp.default ?? ""}
                  onChange={(e) =>
                    setParamValues((prev) => ({ ...prev, [inp.name]: e.target.value }))
                  }
                  className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
                />
              </div>
            ))}

            <button
              onClick={() => void handleExecuteTarget()}
              disabled={runningTarget}
              className="w-full rounded-lg bg-slate-900 px-4 py-2 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {runningTarget ? "正在隔离环境中运行..." : "在隔离环境中运行测试"}
            </button>

            {runError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-xl border border-rose-300 bg-rose-50 p-3 text-xs text-rose-900"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                <div className="min-w-0 flex-1 whitespace-pre-wrap break-words">{runError}</div>
              </div>
            )}

            {runResult && (
              <div
                className={`space-y-1.5 rounded-xl border p-3 font-mono text-[11px] ${
                  runResult.exit_code === 0
                    ? "border-emerald-700/40 bg-slate-900 text-slate-100"
                    : "border-rose-500 bg-slate-950 text-slate-100"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-sans text-xs font-semibold">
                    {runResult.exit_code === 0 ? (
                      <>
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        <span className="text-emerald-300">测试通过</span>
                      </>
                    ) : (
                      <>
                        <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
                        <span className="text-rose-300">运行失败</span>
                      </>
                    )}
                  </span>
                  <span className="text-slate-300">
                    退出码: {runResult.exit_code} · 耗时: {runResult.duration_ms} ms
                  </span>
                </div>
                {runResult.stdout_excerpt && (
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap">
                    {runResult.stdout_excerpt}
                  </pre>
                )}
                {runResult.stderr_excerpt && (
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap text-rose-300">
                    {runResult.stderr_excerpt}
                  </pre>
                )}
                {(runResult.full_log_path || runResult.stderr_log_path) && (
                  <div className="space-y-1 border-t border-slate-700/80 pt-2 font-sans text-[11px] text-slate-300">
                    {runResult.full_log_path && (
                      <div data-testid="test-run-full-log-path" className="break-all">
                        <span className="text-slate-400">{t("testFullLogLabel")}</span>
                        <code className="font-mono text-slate-100">{runResult.full_log_path}</code>
                      </div>
                    )}
                    {runResult.stderr_log_path && (
                      <div data-testid="test-run-stderr-log-path" className="break-all">
                        <span className="text-rose-300">{t("testStderrLogLabel")}</span>
                        <code className="font-mono text-rose-200">{runResult.stderr_log_path}</code>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Hardware Serial Port Scanner & Monitor (Phase 3) */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Cpu className="h-5 w-5 text-slate-800" />
            <h2 className="text-base font-semibold">
              硬件串口监视器与桌面/固件环境探测
            </h2>
          </div>
          <button
            onClick={() => {
              setSerialErr(null);
              void dispatch(null, { command: "hardware_serial_list" }).then((res) => {
                if (res.ok && res.data && typeof res.data === "object" && "ports" in res.data) {
                  const list = (res.data as { ports: SerialPortInfoDto[] }).ports;
                  setSerialPorts(list);
                  if (list.length > 0 && !serialTarget) {
                    setSerialTarget(list[0].port_name);
                  }
                }
              });
            }}
            className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
          >
            扫描本机串口 ({serialPorts.length})
          </button>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
          <input
            value={serialTarget}
            onChange={(e) => setSerialTarget(e.target.value)}
            placeholder="/dev/cu.usbserial-... 或模拟串口日志路径"
            className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
          <button
            onClick={() => {
              if (!serialTarget.trim()) return;
              setSerialErr(null);
              void dispatch(null, {
                command: "hardware_serial_read",
                params: { port: serialTarget.trim(), max_lines: 50 },
              }).then((res) => {
                if (res.ok && res.data && typeof res.data === "object" && "lines" in res.data) {
                  setSerialLines((res.data as { lines: string[] }).lines);
                } else {
                  setSerialErr(res.error?.message ?? "读取串口失败");
                }
              });
            }}
            className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
          >
            抓取最新 50 行串口输出
          </button>
        </div>

        {serialPorts.length > 0 && (
          <div className="flex flex-wrap gap-1.5 text-[11px]">
            {serialPorts.map((p) => (
              <button
                key={p.port_name}
                onClick={() => setSerialTarget(p.port_name)}
                className="rounded-full bg-slate-100 px-2.5 py-1 font-mono text-slate-700 hover:bg-slate-200"
              >
                {p.port_name} ({p.kind})
              </button>
            ))}
          </div>
        )}
        {serialErr && <div className="text-xs text-rose-600">{serialErr}</div>}
        {serialLines.length > 0 && (
          <pre className="max-h-40 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
            {serialLines.join("\n")}
          </pre>
        )}
      </section>
    </div>
  );
}
