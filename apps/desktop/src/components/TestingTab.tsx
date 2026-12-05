import { useEffect, useState, useSyncExternalStore } from "react";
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
import {
  buildScopedPreviewKey,
  createTestingController,
  DEFAULT_PROXY,
  type TestingBridge,
  type TestingController,
} from "../controllers/testingController";
import { useI18n } from "../i18n";
import {
  dispatch,
  getServicePreviewTelemetry,
  listRunTargets,
  listWorkspaceServices,
  startServicePreviewProxy,
  stopServicePreviewProxy,
  touchPreviewProxyLease,
} from "../services/bridge";

const PREVIEW_LEASE_HEARTBEAT_MS = 20_000;

export type TestingSection = "env" | "proxy" | "runner" | "serial";

interface Props {
  projectDir: string;
  refreshToken?: number;
  controller?: TestingController;
  sections?: readonly TestingSection[];
}

const defaultTestingBridge: TestingBridge = {
  dispatch,
  listRunTargets,
  listWorkspaceServices,
  startServicePreviewProxy,
  stopServicePreviewProxy,
  getServicePreviewTelemetry,
};

export default function TestingTab({
  projectDir,
  refreshToken,
  controller: externalController,
  sections,
}: Props) {
  const { t } = useI18n();
  const show = (sec: TestingSection) => !sections || sections.includes(sec);
  const showEnv = show("env");
  const showProxy = show("proxy");
  const showRunner = show("runner");
  const showSerial = show("serial");
  const [controller] = useState(
    () =>
      externalController ??
      createTestingController(defaultTestingBridge, {
        initialProjectDir: projectDir,
        initialRefreshToken: refreshToken,
        t,
      })
  );
  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot
  );

  useEffect(() => {
    controller.mount();
    return () => {
      controller.unmount();
    };
  }, [controller]);

  useEffect(() => {
    controller.setTranslator(t);
  }, [controller, t]);

  useEffect(() => {
    controller.syncProps(projectDir, refreshToken);
  }, [controller, projectDir, refreshToken]);

  const scopedKey = buildScopedPreviewKey(state.projectDir, state.activeServiceTab);
  const currentUpstream = state.upstreamMap[scopedKey] ?? "http://127.0.0.1:5173";
  const currentProxy = state.proxyMap[scopedKey] ?? DEFAULT_PROXY;
  const currentTelemetry = state.telemetryMap[scopedKey] ?? [];
  const activeTarget = state.targets.find((tg) => tg.id === state.selectedTarget);

  // B6: Renew scoped preview-proxy lease every 20s while iframe preview is active.
  useEffect(() => {
    if (!showProxy || !currentProxy.running || !currentProxy.proxy_url) {
      return;
    }
    const serviceId = state.activeServiceTab;
    const normalizedDir = state.projectDir.trim() || null;
    const timer = globalThis.setInterval(() => {
      void touchPreviewProxyLease(serviceId, normalizedDir);
    }, PREVIEW_LEASE_HEARTBEAT_MS);
    return () => {
      globalThis.clearInterval(timer);
    };
  }, [showProxy, currentProxy.running, currentProxy.proxy_url, state.activeServiceTab, state.projectDir]);

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Multi-Engine Environment Container Control & Logs */}
      {showEnv && (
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
            {state.envServices.length > 0 && (
              <>
                <button
                  type="button"
                  data-testid="env-start-all-btn"
                  disabled={state.envBusyId !== null}
                  onClick={() => void controller.handleEnvAction("all", "up")}
                  className="flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" /> {t("envStartAllBtn")}
                </button>
                <button
                  type="button"
                  data-testid="env-stop-all-btn"
                  disabled={state.envBusyId !== null}
                  onClick={() => void controller.handleEnvAction("all", "down")}
                  className="flex items-center gap-1 rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                >
                  <Square className="h-3.5 w-3.5" /> {t("envStopAllBtn")}
                </button>
              </>
            )}
            <button
              type="button"
              onClick={() => void controller.loadEnvStatus(state.projectDir)}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" /> {t("envRefreshHealthBtn")}
            </button>
          </div>
        </div>

        {state.envFeedback && (
          <div
            className={`rounded-lg p-2.5 text-xs ${
              state.envFeedbackIsError
                ? "border border-rose-200 bg-rose-50 text-rose-900"
                : "bg-emerald-50 text-emerald-900"
            }`}
          >
            {state.envFeedback}
          </div>
        )}

        {state.envAdvisories.length > 0 && (
          <div className="space-y-1.5 rounded-xl border border-amber-200 bg-amber-50/90 p-3 text-xs text-amber-950">
            <div className="flex items-center gap-1.5 font-semibold text-amber-900">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600" />
              <span>{t("envAdvisoryTitle")}</span>
            </div>
            <ul className="list-disc space-y-1 pl-5 text-[11px] text-amber-900">
              {state.envAdvisories.map((warn, idx) => (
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

        {state.missingSecretsPrompt && (
          <div className="space-y-3 rounded-xl border border-amber-300 bg-amber-50/70 p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-amber-950">
                <KeyRound className="h-4 w-4 text-amber-700" />
                <span>
                  {t("containerSecretsQuickFillTitle")} · <code>{state.missingSecretsPrompt.serviceId}</code>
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
              {state.missingSecretsPrompt.keys.map((key) => (
                <div key={key} className="space-y-1">
                  <label className="block font-mono text-[11px] font-semibold text-slate-800">
                    {key}
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={state.secretInputs[key] ?? ""}
                    onChange={(e) => controller.setSecretInput(key, e.target.value)}
                    placeholder={t("containerSecretsInputPlaceholder")}
                    disabled={state.secretSaving}
                    className="w-full rounded-lg border border-amber-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
              ))}
            </div>
            {state.secretPanelError && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800">
                {state.secretPanelError}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                disabled={state.secretSaving || state.envBusyId !== null}
                onClick={() => void controller.handleAutoGenerateSecretsAndStart()}
                className="flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                <Sparkles className="h-3.5 w-3.5" />
                <span>
                  {state.secretSaving
                    ? t("containerSecretsSaving")
                    : t("containerSecretsAutoGenerateBtn")}
                </span>
              </button>
              <button
                type="button"
                disabled={state.secretSaving || state.envBusyId !== null}
                onClick={() => void controller.handleSaveManualSecretsAndStart()}
                className="flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span>
                  {state.secretSaving
                    ? t("containerSecretsSaving")
                    : t("containerSecretsSaveRetryBtn")}
                </span>
              </button>
              <button
                type="button"
                disabled={state.secretSaving}
                onClick={() => controller.cancelMissingSecretsPrompt()}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                {t("containerSecretsCancelBtn")}
              </button>
            </div>
          </div>
        )}

        {state.envServices.length === 0 ? (
          <p className="text-xs text-slate-500">{t("envEmptyHint")}</p>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {state.envServices.map((svc) => (
              <div
                key={svc.service_id}
                data-testid={`env-health-row-${svc.service_id}`}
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
                      {svc.healthy ? t("envStatusRunning") : t("envStatusStopped")}
                      {svc.port ? ` · :${svc.port}` : ""}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-600">{svc.detail}</p>
                </div>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  <button
                    onClick={() => void controller.handleEnvAction(svc.service_id, "prepare")}
                    disabled={state.envBusyId !== null}
                    className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium hover:bg-slate-100 disabled:opacity-50"
                  >
                    <Wrench className="h-3 w-3" /> {t("envActionPrepare")}
                  </button>
                  <button
                    onClick={() => void controller.handleEnvAction(svc.service_id, "up")}
                    disabled={state.envBusyId !== null}
                    className="flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                  >
                    <Play className="h-3 w-3" /> {t("envActionStart")}
                  </button>
                  <button
                    onClick={() => void controller.handleEnvAction(svc.service_id, "down")}
                    disabled={state.envBusyId !== null}
                    className="flex items-center gap-1 rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                  >
                    <Square className="h-3 w-3" /> {t("envActionStop")}
                  </button>
                  <button
                    onClick={() => void controller.handleEnvAction(svc.service_id, "logs")}
                    disabled={state.envBusyId !== null}
                    className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium hover:bg-slate-100 disabled:opacity-50"
                  >
                    <ScrollText className="h-3 w-3" /> {t("envActionLogs")}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {state.envLogs && (
          <div className="space-y-1 rounded-xl border border-slate-200 bg-slate-900 p-3 text-[11px] text-slate-100">
            <div className="flex items-center justify-between text-slate-400">
              <span>
                {t("envLogsPrefix")}
                <code>{state.envLogs.service_id}</code>
                {state.envLogs.logs.full_log_path ? ` (${state.envLogs.logs.full_log_path})` : ""}
              </span>
              <button onClick={() => controller.clearEnvLogs()} className="underline hover:text-white">
                {t("envLogsCollapse")}
              </button>
            </div>
            <pre className="max-h-40 overflow-auto font-mono whitespace-pre-wrap">
              {state.envLogs.logs.excerpt || t("envLogsEmpty")}
            </pre>
          </div>
        )}
      </section>
      )}

      {/* Multi-Service Axum Local Reverse Proxy Web Preview */}
      {showProxy && (
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("testProxySectionTitle")}</h2>
          </div>
          {currentProxy.running ? (
            <button
              onClick={() => void controller.handleStopProxy()}
              className="flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1 text-xs text-white"
            >
              <Square className="h-3 w-3" /> {t("testProxyStopBtn")}
            </button>
          ) : (
            <button
              onClick={() => void controller.handleStartProxy()}
              className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1 text-xs text-white"
            >
              <Play className="h-3 w-3" /> {t("testProxyStartBtn")}
            </button>
          )}
        </div>

        {/* Service Preview Switcher */}
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-[11px] font-medium text-slate-500">{t("serviceTabsLabel")}:</span>
          <button
            onClick={() => controller.setActiveServiceTab("default")}
            className={`rounded-md px-2 py-1 ${
              state.activeServiceTab === "default"
                ? "bg-slate-900 text-white"
                : "bg-slate-100 text-slate-700 hover:bg-slate-200"
            }`}
          >
            {t("defaultPreviewTab")}
          </button>
          {state.services.map((svc) => (
            <button
              key={svc.id}
              onClick={() => controller.setActiveServiceTab(svc.id)}
              className={`rounded-md px-2 py-1 ${
                state.activeServiceTab === svc.id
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
          onChange={(e) => controller.setUpstream(scopedKey, e.target.value)}
          placeholder={t("testProxyUpstreamPlaceholder")}
          className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
        />

        {currentProxy.running && currentProxy.proxy_url ? (
          <div className="space-y-2">
            <div className="text-xs text-emerald-700">
              {t("testProxyReadyPrefix", { tab: state.activeServiceTab })}
              <code>{currentProxy.proxy_url}</code>
            </div>
            <iframe
              title={`wpmmcc-web-preview-${state.activeServiceTab}`}
              src={currentProxy.proxy_url}
              className="h-56 w-full rounded-xl border border-slate-200 bg-white"
            />
          </div>
        ) : (
          <div className="rounded-xl border border-dashed border-slate-200 p-6 text-center text-xs text-slate-400">
            {t("testProxyPlaceholder", { tab: state.activeServiceTab })}
          </div>
        )}

        {/* Plain-Language Inline Feedback Inputs (F4 - all optional so 1-click still works immediately) */}
        <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/80 p-3 text-xs">
          <div className="font-medium text-slate-700">{t("testFeedbackPrompt")}</div>
          <input
            value={state.issueProblemDesc}
            onChange={(e) => controller.setIssueProblemDesc(e.target.value)}
            placeholder={t("testFeedbackDescPlaceholder")}
            className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
          />
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              value={state.issueExpected}
              onChange={(e) => controller.setIssueExpected(e.target.value)}
              placeholder={t("testFeedbackExpectedPlaceholder")}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
            />
            <input
              value={state.issueReproSteps}
              onChange={(e) => controller.setIssueReproSteps(e.target.value)}
              placeholder={t("testFeedbackReproPlaceholder")}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
            />
          </div>
        </div>

        <div className="flex items-center justify-between">
          <button
            onClick={() => void controller.handleRefreshTelemetry()}
            className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50"
          >
            {t("testFetchTelemetryBtn", { count: currentTelemetry.length })}
          </button>
          <button
            onClick={() => void controller.handleCreateIssueFromFailure()}
            disabled={state.creatingIssue}
            className="flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1 text-xs text-white hover:bg-amber-700 disabled:opacity-50"
          >
            <Bug className="h-3.5 w-3.5" /> {t("testCreateIssueBtn")}
          </button>
        </div>

        {state.issueNotice && (
          <p
            className={`rounded-lg px-2.5 py-1.5 text-xs ${
              state.issueNotice !== t("testIssueCreatedNotice")
                ? "border border-rose-200 bg-rose-50 text-rose-800"
                : "border border-emerald-200 bg-emerald-50 text-emerald-800"
            }`}
          >
            {state.issueNotice}
          </p>
        )}
      </section>
      )}

      {/* Declarative run.json Runner */}
      {showRunner && (
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <h2 className="text-base font-semibold">{t("testRunnerTitle")}</h2>
          <p className="mt-0.5 text-xs text-slate-500">{t("testRunnerSubtitle")}</p>
        </div>
        {state.targets.length === 0 ? (
          <p className="text-xs text-slate-500">{t("testRunnerEmpty")}</p>
        ) : (
          <div className="space-y-3 text-xs">
            <select
              value={state.selectedTarget}
              onChange={(e) => controller.setSelectedTarget(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2"
            >
              {state.targets.map((tg) => (
                <option key={tg.id} value={tg.id}>
                  {tg.label} ({tg.id})
                </option>
              ))}
            </select>

            {activeTarget?.inputs?.map((inp) => (
              <div key={inp.name}>
                <label className="mb-1 block font-medium text-slate-600">{inp.label}</label>
                <input
                  value={state.paramValues[inp.name] ?? inp.default ?? ""}
                  onChange={(e) => controller.setParamValue(inp.name, e.target.value)}
                  className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
                />
              </div>
            ))}

            <button
              onClick={() => void controller.handleExecuteTarget()}
              disabled={state.runningTarget}
              className="w-full rounded-lg bg-slate-900 px-4 py-2 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {state.runningTarget ? t("testRunnerRunningBtn") : t("testRunnerRunBtn")}
            </button>

            {state.runError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-xl border border-rose-300 bg-rose-50 p-3 text-xs text-rose-900"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                <div className="min-w-0 flex-1 whitespace-pre-wrap break-words">{state.runError}</div>
              </div>
            )}

            {state.runResult && (
              <div
                className={`space-y-1.5 rounded-xl border p-3 font-mono text-[11px] ${
                  state.runResult.exit_code === 0
                    ? "border-emerald-700/40 bg-slate-900 text-slate-100"
                    : "border-rose-500 bg-slate-950 text-slate-100"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-sans text-xs font-semibold">
                    {state.runResult.exit_code === 0 ? (
                      <>
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                        <span className="text-emerald-300">{t("testPassedBadge")}</span>
                      </>
                    ) : (
                      <>
                        <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
                        <span className="text-rose-300">{t("testFailedBadge")}</span>
                      </>
                    )}
                  </span>
                  <span className="text-slate-300">
                    {t("testExitCodeDuration", {
                      code: state.runResult.exit_code,
                      ms: state.runResult.duration_ms,
                    })}
                  </span>
                </div>
                {state.runResult.stdout_excerpt && (
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap">
                    {state.runResult.stdout_excerpt}
                  </pre>
                )}
                {state.runResult.stderr_excerpt && (
                  <pre className="max-h-40 overflow-auto whitespace-pre-wrap text-rose-300">
                    {state.runResult.stderr_excerpt}
                  </pre>
                )}
                {(state.runResult.full_log_path || state.runResult.stderr_log_path) && (
                  <div className="space-y-1 border-t border-slate-700/80 pt-2 font-sans text-[11px] text-slate-300">
                    {state.runResult.full_log_path && (
                      <div data-testid="test-run-full-log-path" className="break-all">
                        <span className="text-slate-400">{t("testFullLogLabel")}</span>
                        <code className="font-mono text-slate-100">{state.runResult.full_log_path}</code>
                      </div>
                    )}
                    {state.runResult.stderr_log_path && (
                      <div data-testid="test-run-stderr-log-path" className="break-all">
                        <span className="text-rose-300">{t("testStderrLogLabel")}</span>
                        <code className="font-mono text-rose-200">{state.runResult.stderr_log_path}</code>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </section>
      )}

      {/* Hardware Serial Port Scanner & Monitor (Phase 3) */}
      {showSerial && (
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Cpu className="h-5 w-5 text-slate-800" />
            <h2 className="text-base font-semibold">{t("testSerialTitle")}</h2>
          </div>
          <button
            onClick={() => void controller.scanSerialPorts()}
            className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
          >
            {t("testSerialScanBtn", { count: state.serialPorts.length })}
          </button>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
          <input
            value={state.serialTarget}
            onChange={(e) => controller.setSerialTarget(e.target.value)}
            placeholder={t("testSerialPlaceholder")}
            className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
          <button
            onClick={() => void controller.readSerialLines()}
            className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
          >
            {t("testSerialReadBtn")}
          </button>
        </div>

        {state.serialPorts.length > 0 && (
          <div className="flex flex-wrap gap-1.5 text-[11px]">
            {state.serialPorts.map((p) => (
              <button
                key={p.port_name}
                onClick={() => controller.setSerialTarget(p.port_name)}
                className="rounded-full bg-slate-100 px-2.5 py-1 font-mono text-slate-700 hover:bg-slate-200"
              >
                {p.port_name} ({p.kind})
              </button>
            ))}
          </div>
        )}
        {state.serialErr && <div className="text-xs text-rose-600">{state.serialErr}</div>}
        {state.serialLines.length > 0 && (
          <pre className="max-h-40 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
            {state.serialLines.join("\n")}
          </pre>
        )}
      </section>
      )}
    </div>
  );
}
