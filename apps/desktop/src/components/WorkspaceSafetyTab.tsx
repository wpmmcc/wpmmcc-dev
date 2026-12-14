import { useEffect, useState, useSyncExternalStore } from "react";
import {
  Activity,
  Archive,
  Check,
  Clock,
  Copy,
  Download,
  FolderOpen,
  GitBranch,
  History,
  KeyRound,
  PackagePlus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";
import type { ProfileRuntimeInfo, ProjectProfile } from "../bindings";
import {
  createWorkspaceSafetyController,
  formatCountdownMs,
  type WorkspaceSafetyBridge,
  type WorkspaceSafetyController,
} from "../controllers/workspaceSafetyController";
import { useI18n } from "../i18n";
import {
  approvePendingL3CliRequest,
  cancelOperation,
  checkDesktopUpdate,
  dispatch,
  installDesktopUpdate,
  listOperations,
  listPendingL3CliRequests,
  parsePendingRemoteL3Summary,
  pickDirectory,
  pickFile,
  type CapabilityAtomDto,
  type CapabilityCatalogReportDto,
  type ContainerSynthesisPlanDto,
  type GitRemoteInfoDto,
} from "../services/bridge";
import type { OperationRecord_Serialize } from "../bindings";
import { isNonEmptyDirError, signatureTrustBadge } from "../utils/templateHelpers";
import { getPrimaryCategoryGroup, TEMPLATE_CATEGORY_TAXONOMY } from "../utils/templateTaxonomy";
import ConfirmL3Modal from "./ConfirmL3Modal";

export type SafetySection =
  | "official"
  | "cloudMarket"
  | "checkpoints"
  | "secrets"
  | "l3"
  | "operations"
  | "templates"
  | "updater";

interface Props {
  projectDir: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  controller?: WorkspaceSafetyController;
  sections?: readonly SafetySection[];
}

const defaultWorkspaceSafetyBridge: WorkspaceSafetyBridge = {
  dispatch,
  listPendingL3CliRequests,
  approvePendingL3CliRequest,
  checkDesktopUpdate,
  installDesktopUpdate,
  pickDirectory,
  pickFile,
};

export default function WorkspaceSafetyTab({
  projectDir,
  refreshToken,
  profileInfo,
  onSelectProjectDir,
  onProjectsChanged,
  controller: externalController,
  sections,
}: Props) {
  const { t } = useI18n();
  const show = (sec: SafetySection) => !sections || sections.includes(sec);
  const showOfficial = show("official");
  const showCloudMarket = show("cloudMarket");
  const showCheckpoints = show("checkpoints");
  const showSecrets = show("secrets");
  const showL3 = show("l3");
  const showOperations = show("operations");
  const showTemplates = show("templates");
  const showUpdater = show("updater");
  const [ops, setOps] = useState<OperationRecord_Serialize[]>([]);
  const [opsLoading, setOpsLoading] = useState(false);
  const [opsError, setOpsError] = useState<string | null>(null);
  const [opsFeedback, setOpsFeedback] = useState<string | null>(null);
  const [cancellingOpId, setCancellingOpId] = useState<string | null>(null);

  const loadOperations = async () => {
    if (!projectDir.trim()) return;
    setOpsLoading(true);
    setOpsError(null);
    try {
      const items = await listOperations(projectDir, true);
      setOps(items);
    } catch (e) {
      setOpsError(
        t("opsQueueLoadFail", {
          message: e instanceof Error ? e.message : String(e),
        })
      );
    } finally {
      setOpsLoading(false);
    }
  };

  useEffect(() => {
    if (!showOperations) return;
    void loadOperations();
  }, [showOperations, projectDir, refreshToken]);
  const [controller] = useState(
    () =>
      externalController ??
      createWorkspaceSafetyController(defaultWorkspaceSafetyBridge, {
        initialProjectDir: projectDir,
        initialRefreshToken: refreshToken,
        initialProfileInfo: profileInfo,
        onSelectProjectDir,
        onProjectsChanged,
        t,
      })
  );
  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot
  );
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [smartOpen, setSmartOpen] = useState(false);
  const [smartCatalog, setSmartCatalog] = useState<CapabilityCatalogReportDto | null>(null);
  const [smartProfile, setSmartProfile] = useState<ProjectProfile>("web");
  const [smartArchetype, setSmartArchetype] = useState<string | null>(null);
  const [smartCaps, setSmartCaps] = useState<string[]>([]);
  const [smartPlan, setSmartPlan] = useState<ContainerSynthesisPlanDto | null>(null);
  const [smartBusy, setSmartBusy] = useState(false);
  const [smartFeedback, setSmartFeedback] = useState<string | null>(null);
  const [smartOverwriteModal, setSmartOverwriteModal] = useState(false);
  const [gitRemoteInfo, setGitRemoteInfo] = useState<GitRemoteInfoDto | null>(null);
  const [gitRemoteInput, setGitRemoteInput] = useState("");
  const [gitRemoteBusy, setGitRemoteBusy] = useState(false);
  const [gitRemoteMsg, setGitRemoteMsg] = useState<string | null>(null);
  const [gitRemoteConfirmOpen, setGitRemoteConfirmOpen] = useState(false);

  const loadGitRemote = async () => {
    const cleanDir = projectDir.trim();
    if (!showCheckpoints || !cleanDir) return;
    try {
      const res = await dispatch(cleanDir, {
        command: "project_git_remote_get",
        params: { name: "origin" },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const info = res.data as GitRemoteInfoDto;
        setGitRemoteInfo(info);
        setGitRemoteInput(info.url ?? "");
      }
    } catch {
      // Ignore if test mock omits project_git_remote_get.
    }
  };

  useEffect(() => {
    setGitRemoteMsg(null);
    void loadGitRemote();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectDir, refreshToken, showCheckpoints]);

  const confirmSaveGitRemote = async () => {
    const cleanDir = projectDir.trim();
    const cleanUrl = gitRemoteInput.trim();
    if (!cleanDir || !cleanUrl) return;
    setGitRemoteBusy(true);
    setGitRemoteMsg(null);
    try {
      const res = await dispatch(cleanDir, {
        command: "project_git_remote_set",
        params: { name: "origin", url: cleanUrl },
      });
      setGitRemoteConfirmOpen(false);
      if (res.ok) {
        setGitRemoteMsg(t("safetyGitRemoteSaved", { url: cleanUrl }));
        await loadGitRemote();
      } else {
        setGitRemoteMsg(
          t("safetyGitRemoteFailed", { message: res.error?.message ?? t("issuesUnknownError") })
        );
      }
    } finally {
      setGitRemoteBusy(false);
    }
  };

  useEffect(() => {
    if (!showTemplates || !smartOpen || smartCatalog) return;
    void dispatch(null, { command: "container_capabilities_list" }).then((res) => {
      if (
        res.ok &&
        res.data &&
        typeof res.data === "object" &&
        "capabilities" in res.data &&
        "archetypes" in res.data
      ) {
        setSmartCatalog(res.data as CapabilityCatalogReportDto);
      }
    });
  }, [showTemplates, smartOpen, smartCatalog]);

  useEffect(() => {
    if (!showTemplates || !smartOpen || !projectDir.trim()) return;
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void dispatch(null, {
        command: "container_rules_synthesize",
        params: {
          input: {
            project_name: state.packName.trim() || state.packId.trim() || "template-project",
            profile: smartProfile,
            archetype: smartArchetype,
            capabilities: smartCaps,
            scan_dir: projectDir,
          },
        },
      }).then((res) => {
        if (cancelled) return;
        if (res.ok && res.data && typeof res.data === "object" && "workspace_toml" in res.data) {
          setSmartPlan(res.data as ContainerSynthesisPlanDto);
        }
      });
    }, 180);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [showTemplates, smartOpen, projectDir, state.packName, state.packId, smartProfile, smartArchetype, smartCaps]);

  const applySmartConfigure = async (overwrite: boolean) => {
    if (!projectDir.trim()) return;
    setSmartBusy(true);
    try {
      const res = await dispatch(projectDir, {
        command: "template_smart_configure",
        params: {
          input: {
            project_name: state.packName.trim() || state.packId.trim() || "template-project",
            profile: smartProfile,
            archetype: smartArchetype,
            capabilities: smartCaps,
            scan_dir: projectDir,
            include_compose: true,
          },
          overwrite,
        },
      });
      if (res.ok && res.data && typeof res.data === "object" && "plan" in res.data) {
        const out = res.data as { plan: ContainerSynthesisPlanDto };
        setSmartPlan(out.plan);
        setSmartOverwriteModal(false);
        setSmartFeedback(
          t("safetyTplSmartApplied", {
            count: out.plan.selected_capabilities.length,
            mem: out.plan.estimated_memory_mb,
          })
        );
        onProjectsChanged();
      } else if (!overwrite && isNonEmptyDirError(res.error)) {
        setSmartOverwriteModal(true);
      } else {
        setSmartOverwriteModal(false);
        setSmartFeedback(
          t("safetyTplSmartError", { message: res.error?.message ?? "" })
        );
      }
    } finally {
      setSmartBusy(false);
    }
  };

  useEffect(() => {
    controller.mount();
    return () => {
      controller.unmount();
    };
  }, [controller]);

  useEffect(() => {
    controller.setCallbacks({ onSelectProjectDir, onProjectsChanged, t });
  }, [controller, onSelectProjectDir, onProjectsChanged, t]);

  useEffect(() => {
    if (!showOfficial) return;
    void controller.loadOfficialTemplates();
  }, [controller, showOfficial]);

  useEffect(() => {
    controller.syncProps(projectDir, refreshToken, profileInfo);
  }, [controller, projectDir, refreshToken, profileInfo]);

  useEffect(() => {
    if (!showL3 || (state.pendingCliL3Reqs.length === 0 && state.issuedL3Ticket === null)) {
      return;
    }
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [showL3, state.pendingCliL3Reqs.length, state.issuedL3Ticket]);

  const normalizeDir = (raw: string) =>
    raw.trim().replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();

  // Project safety view: prefer requests for the active project directory.
  const visibleCliL3Reqs = (() => {
    if (!showL3) return state.pendingCliL3Reqs;
    const active = projectDir.trim();
    if (!active) return state.pendingCliL3Reqs;
    const norm = normalizeDir(active);
    return state.pendingCliL3Reqs.filter((req) => {
      const dir = typeof req.project_dir === "string" ? req.project_dir.trim() : "";
      if (!dir) return true;
      return normalizeDir(dir) === norm;
    });
  })();

  return (
    <div className="space-y-6">
      {/* Row 0: Official Built-in Free Starter Templates */}
      {showOfficial && (
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("officialTemplatesTitle")}</h2>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <input
              value={state.officialProjName}
              onChange={(e) => controller.setOfficialProjName(e.target.value)}
              placeholder={t("safetyOfficialNamePlaceholder")}
              className="w-36 rounded-lg border border-slate-200 px-2.5 py-1"
            />
            <input
              value={state.officialDestDir}
              onChange={(e) => controller.setOfficialDestDir(e.target.value)}
              placeholder={t("safetyOfficialDirPlaceholder")}
              className="w-52 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
            />
            <button
              onClick={() => void controller.handlePickOfficialDestDir()}
              className="rounded-lg border border-slate-200 px-2 py-1 hover:bg-slate-50"
            >
              <FolderOpen className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {state.officialTpls.map((tpl) => (
            <div
              key={tpl.template_id}
              className="flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs"
            >
              <div>
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900">{tpl.name}</span>
                  <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                    {tpl.profile} · v{tpl.version}
                  </span>
                </div>
                <p className="mt-1 text-slate-600">{tpl.description}</p>
              </div>
              <button
                onClick={() => void controller.handleUseOfficialTemplate(tpl.template_id)}
                className="mt-3 w-full rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
              >
                {t("useTemplateBtn")}
              </button>
            </div>
          ))}
        </div>
      </section>
      )}

      {/* Row 0.5: Cloud Template Marketplace One-Click Install */}
      {showCloudMarket && (
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Archive className="h-5 w-5 text-indigo-600" />
            <h2 className="text-base font-semibold">{t("cloudMarketplaceTitle")}</h2>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              value={state.cloudApiUrl}
              onChange={(e) => controller.setCloudApiUrl(e.target.value)}
              placeholder={t("wizardCloudApiPlaceholder")}
              className="w-56 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
            />
            <button
              onClick={() => void controller.handleLoadCloudTemplates()}
              disabled={state.cloudLoading}
              className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${state.cloudLoading ? "animate-spin" : ""}`} />
              {t("safetyCloudFetchBtn")}
            </button>
            <button
              type="button"
              data-testid="template-trust-reset-btn"
              onClick={() => controller.handleResetTemplateTrust()}
              className="flex items-center gap-1 rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1 font-medium text-amber-900 hover:bg-amber-100"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              {t("safetyCloudResetTrustBtn")}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            value={state.cloudProjName}
            onChange={(e) => controller.setCloudProjName(e.target.value)}
            placeholder={t("safetyOfficialNamePlaceholder")}
            className="w-40 rounded-lg border border-slate-200 px-2.5 py-1"
          />
          <input
            value={state.cloudDestBase}
            onChange={(e) => controller.setCloudDestBase(e.target.value)}
            placeholder={t("safetyCloudBasePlaceholder")}
            className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
          />
          <button
            onClick={() => void controller.handlePickCloudDestBase()}
            className="rounded-lg border border-slate-200 px-2 py-1 hover:bg-slate-50"
          >
            <FolderOpen className="h-3.5 w-3.5" />
          </button>
        </div>

        {state.cloudMsg && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-xs text-slate-800">{state.cloudMsg}</div>
        )}

        {state.cloudTemplates.length > 0 && (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {state.cloudTemplates.map((tpl) => (
              <div
                key={tpl.id}
                className="flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">{tpl.name}</span>
                    <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-800">
                      {tpl.visibility === "free_public"
                        ? t("safetyCloudFreeBadge")
                        : t("safetyCloudPaidBadge")}{" "}
                      · {tpl.profile} · v{tpl.latest_version}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-600">{tpl.description || tpl.slug}</p>
                  <div className="mt-1 font-mono text-[10px] text-slate-400">{tpl.id}</div>
                </div>
                <button
                  onClick={() => controller.handleInstallCloudTemplate(tpl)}
                  className="mt-3 w-full rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700"
                >
                  {t("safetyCloudInstallBtn")}
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
      )}

      {/* Row 1: Shadow Time Machine & OS Keyring Secrets */}
      {(showCheckpoints || showSecrets) && (
      <div
        className={
          showCheckpoints && showSecrets
            ? "grid grid-cols-1 gap-6 lg:grid-cols-2"
            : "space-y-6"
        }
      >
        {showCheckpoints && (
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <History className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">{t("safetyCpTitle")}</h2>
            </div>
            <button
              onClick={() => void controller.loadSafetyData()}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" /> {t("refreshBtn")}
            </button>
          </div>

          <div className="flex gap-2 text-xs">
            <input
              value={state.cpNote}
              onChange={(e) => controller.setCpNote(e.target.value)}
              placeholder={t("safetyCpNotePlaceholder")}
              className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5"
            />
            <button
              onClick={() => void controller.handleCreateCheckpoint()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
            >
              {t("safetyCpCreateBtn")}
            </button>
          </div>

          {state.cpFeedback && (
            <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">
              {state.cpFeedback}
            </div>
          )}

          {state.cpLoadError && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
              {state.cpLoadError}
            </div>
          )}

          <div className="max-h-60 space-y-2 overflow-y-auto pr-1 text-xs">
            {state.checkpoints.length === 0 ? (
              <p className="text-slate-500">{t("safetyCpEmpty")}</p>
            ) : (
              state.checkpoints.map((cp) => (
                <div
                  key={cp.checkpoint_id}
                  className="flex items-center justify-between rounded-xl border border-slate-100 bg-slate-50 px-3 py-2"
                >
                  <div>
                    <div className="font-mono font-semibold text-slate-800">{cp.checkpoint_id}</div>
                    <div className="text-[11px] text-slate-600">
                      {t("safetyCpFilesCount", { note: cp.note, count: cp.file_count })}
                    </div>
                  </div>
                  <button
                    onClick={() => controller.handleRestoreCheckpoint(cp.checkpoint_id)}
                    className="flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700"
                  >
                    <RotateCcw className="h-3 w-3" /> {t("safetyCpRestoreBtn")}
                  </button>
                </div>
              ))
            )}
          </div>

          <div
            data-testid="safety-git-remote-box"
            className="mt-3 space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                <GitBranch className="h-3.5 w-3.5 text-emerald-600" />
                <span>{t("safetyGitRemoteTitle")}</span>
              </div>
              <span className="font-mono text-[10px] text-slate-500">
                {gitRemoteInfo?.configured && gitRemoteInfo.url
                  ? gitRemoteInfo.url
                  : t("safetyGitRemoteUnconfigured")}
              </span>
            </div>
            <p className="text-[11px] text-slate-600">{t("safetyGitRemoteDesc")}</p>
            <div className="flex gap-2">
              <input
                value={gitRemoteInput}
                onChange={(e) => setGitRemoteInput(e.target.value)}
                placeholder={t("safetyGitRemotePlaceholder")}
                className="flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs"
              />
              <button
                type="button"
                disabled={gitRemoteBusy || !projectDir.trim()}
                onClick={() => {
                  if (!gitRemoteInput.trim()) {
                    setGitRemoteMsg(t("safetyGitRemoteNeedUrl"));
                    return;
                  }
                  setGitRemoteConfirmOpen(true);
                }}
                className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {t("safetyGitRemoteSaveBtn")}
              </button>
            </div>
            {gitRemoteMsg && <p className="text-[11px] text-emerald-900">{gitRemoteMsg}</p>}
          </div>
        </section>
        )}

        {showSecrets && (
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <KeyRound className="h-5 w-5 text-slate-800" />
              <h2 className="text-base font-semibold">{t("safetySecretsTitle")}</h2>
            </div>
            <select
              value={state.envProfile}
              onChange={(e) => controller.setEnvProfile(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs"
            >
              <option value="dev">{t("safetySecretsDevOpt")}</option>
              <option value="staging">{t("safetySecretsStagingOpt")}</option>
              <option value="prod">{t("safetySecretsProdOpt")}</option>
            </select>
          </div>

          <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
            <input
              value={state.secretKeyInput}
              onChange={(e) => controller.setSecretKeyInput(e.target.value)}
              placeholder={t("safetySecretsKeyPlaceholder")}
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <input
              type="password"
              value={state.secretValueInput}
              onChange={(e) => controller.setSecretValueInput(e.target.value)}
              placeholder={t("safetySecretsValPlaceholder")}
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              onClick={() => void controller.handleSetSecret()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
            >
              {t("safetySecretsSaveBtn")}
            </button>
          </div>

          {state.secretFeedback && (
            <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">
              {state.secretFeedback}
            </div>
          )}

          {state.secretLoadError && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
              {state.secretLoadError}
            </div>
          )}

          {state.secretKeyringUnavailable && (
            <div
              data-testid="keyring-unavailable-guidance"
              className="space-y-1 rounded-xl border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950"
            >
              <div className="flex items-center gap-1.5 font-semibold text-amber-900">
                <ShieldAlert className="h-4 w-4 shrink-0 text-amber-600" />
                <span>{t("safetyKeyringUnavailableTitle")}</span>
              </div>
              <p className="text-[11px] leading-relaxed text-amber-900">
                {t("safetyKeyringUnavailableDesc")}
              </p>
            </div>
          )}

          <div className="max-h-52 space-y-1.5 overflow-y-auto text-xs">
            {state.secretKeys.length === 0 ? (
              <p className="text-slate-500">
                {t("safetySecretsEmpty", { profile: state.envProfile })}
              </p>
            ) : (
              state.secretKeys.map((k) => (
                <div
                  key={`${k.env_profile}-${k.key}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-50 px-3 py-2"
                >
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-slate-800">{k.key}</span>
                    {k.configured && k.storage_backend && (
                      <span
                        data-testid={`secret-backend-badge-${k.key}`}
                        className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                          k.storage_backend === "os_keyring"
                            ? "bg-emerald-100 text-emerald-800"
                            : "bg-amber-100 text-amber-800"
                        }`}
                      >
                        {k.storage_backend === "os_keyring"
                          ? t("safetySecretBackendKeyring")
                          : t("safetySecretBackendFile")}
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] text-emerald-700">
                    {k.configured
                      ? t("safetySecretsManaged", { rev: k.revision })
                      : t("safetySecretsUnset")}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
        )}
      </div>
      )}

      {/* Row 1.5: CLI L3 Pending Approval Queue (--ui-ticket) */}
      {showL3 && (
      <section
        data-testid="l3-cli-queue-section"
        className="space-y-3 rounded-2xl border border-amber-200 bg-white p-5 shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-5 w-5 text-amber-600" />
            <h2 className="text-base font-semibold">{t("l3QueueTitle")}</h2>
            <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-semibold text-amber-800">
              {visibleCliL3Reqs.length}
              {visibleCliL3Reqs.length !== state.pendingCliL3Reqs.length
                ? ` / ${state.pendingCliL3Reqs.length}`
                : ""}
            </span>
          </div>
          <button
            type="button"
            onClick={() => void controller.loadPendingCliL3()}
            disabled={state.pendingCliL3Loading}
            className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${state.pendingCliL3Loading ? "animate-spin" : ""}`}
            />{" "}
            {t("l3QueueRefreshBtn")}
          </button>
        </div>

        <p className="text-xs text-slate-600">{t("l3QueueSubtitle")}</p>

        {state.pendingCliL3Error && (
          <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
            {state.pendingCliL3Error}
          </div>
        )}

        {state.issuedL3Ticket && (
          <div
            data-testid="l3-issued-ticket-banner"
            className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50 p-3.5 text-xs text-emerald-950"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="font-semibold">{t("l3QueueTicketBannerTitle")}</div>
                <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-emerald-800">
                  {state.issuedL3Ticket.requestId && <span>{state.issuedL3Ticket.requestId}</span>}
                  <span>cmd: {state.issuedL3Ticket.commandId}</span>
                  <span className="inline-flex items-center gap-1 rounded bg-white/80 px-1.5 py-0.5">
                    <Clock className="h-3 w-3" />
                    {formatCountdownMs(
                      state.issuedL3Ticket.issuedAtMs + state.issuedL3Ticket.ttlSecs * 1000 - nowMs,
                      t("l3QueueExpired")
                    )}
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => controller.clearIssuedL3Ticket()}
                className="rounded p-1 text-emerald-700 hover:bg-emerald-100"
                aria-label={t("close")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="break-all rounded-lg bg-slate-950 px-3 py-2 font-mono text-[11px] text-emerald-300 select-all">
              --ui-ticket {state.issuedL3Ticket.ticket}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void controller.handleCopyL3Ticket("flag")}
                className="inline-flex items-center gap-1 rounded-lg bg-emerald-700 px-3 py-1.5 font-medium text-white hover:bg-emerald-800"
              >
                {state.copiedL3Kind === "flag" ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {state.copiedL3Kind === "flag" ? t("l3QueueCopied") : t("l3QueueCopyCmdBtn")}
              </button>
              <button
                type="button"
                onClick={() => void controller.handleCopyL3Ticket("token")}
                className="inline-flex items-center gap-1 rounded-lg border border-emerald-300 bg-white px-3 py-1.5 font-medium text-emerald-900 hover:bg-emerald-100"
              >
                {state.copiedL3Kind === "token" ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {state.copiedL3Kind === "token" ? t("l3QueueCopied") : t("l3QueueCopyTokenBtn")}
              </button>
            </div>
          </div>
        )}

        <div className="space-y-2 text-xs">
          {visibleCliL3Reqs.length === 0 ? (
            <p className="rounded-xl border border-dashed border-slate-200 bg-slate-50 px-3.5 py-3 text-slate-500">
              {t("l3QueueEmpty")}
            </p>
          ) : (
            visibleCliL3Reqs.map((req) => {
              const remainingMs = req.expires_at_ms - nowMs;
              const isExpired = remainingMs <= 0;
              const remoteMeta = parsePendingRemoteL3Summary(req.command_id, req.request_json);
              return (
                <div
                  key={req.request_id}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50/50 p-3.5 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded bg-amber-600 px-2 py-0.5 font-mono text-[10px] font-semibold text-white">
                        {req.command_id}
                      </span>
                      <span className="font-mono font-semibold text-slate-900">
                        {req.request_id}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          isExpired
                            ? "bg-rose-100 text-rose-800"
                            : "bg-white text-amber-900"
                        }`}
                      >
                        <Clock className="h-2.5 w-2.5" />
                        {formatCountdownMs(remainingMs, t("l3QueueExpired"))}
                      </span>
                    </div>
                    {remoteMeta && (
                      <div className="rounded-lg border border-indigo-200 bg-indigo-50/70 px-2.5 py-1.5 text-[11px] text-indigo-950">
                        {t("remoteL3ProposalSummary", {
                          profile: remoteMeta.profileName ?? remoteMeta.targetId ?? "-",
                          tier: remoteMeta.proposalId ?? remoteMeta.kind,
                          strategy: remoteMeta.summaryPlain ?? remoteMeta.targetId ?? "-",
                        })}
                      </div>
                    )}
                    <div className="truncate font-mono text-[11px] text-slate-600">
                      {t("l3QueueScopeLabel")} {req.project_dir || req.project_scope}
                    </div>
                    <pre className="max-h-24 overflow-auto rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[10px] whitespace-pre-wrap break-all text-slate-700">
                      {req.request_json}
                    </pre>
                  </div>
                  <div className="shrink-0">
                    <button
                      type="button"
                      disabled={isExpired}
                      onClick={() => controller.handleApprovePendingCliL3(req)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                    >
                      <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
                      {t("l3QueueApproveBtn")}
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>
      )}

      {showOperations && (
        <section
          data-testid="operations-queue-section"
          className="space-y-3 rounded-2xl border border-sky-200 bg-white p-5 shadow-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Activity className="h-5 w-5 text-sky-600" />
              <h2 className="text-base font-semibold">{t("opsQueueTitle")}</h2>
              <span className="rounded-full bg-sky-100 px-2 py-0.5 text-[11px] font-semibold text-sky-800">
                {ops.length}
              </span>
            </div>
            <button
              type="button"
              onClick={() => void loadOperations()}
              disabled={opsLoading}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${opsLoading ? "animate-spin" : ""}`} />
              {t("opsQueueRefreshBtn")}
            </button>
          </div>
          <p className="text-xs text-slate-600">{t("opsQueueSubtitle")}</p>
          {opsError && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
              {opsError}
            </div>
          )}
          {opsFeedback && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-2.5 text-xs text-emerald-900">
              {opsFeedback}
            </div>
          )}
          {ops.length === 0 ? (
            <p className="text-xs text-slate-500">{t("opsQueueEmpty")}</p>
          ) : (
            <div className="space-y-2 text-xs">
              {ops.map((op) => (
                <div
                  key={op.operation_id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-mono text-[11px] text-slate-700">{op.operation_id}</div>
                    <div className="text-slate-800">
                      <span className="font-semibold">{op.command_id}</span>
                      <span className="mx-1.5 text-slate-400">·</span>
                      <span className="rounded bg-white px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-slate-600">
                        {op.state}
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={
                      cancellingOpId === op.operation_id ||
                      op.state === "succeeded" ||
                      op.state === "failed" ||
                      op.state === "cancelled"
                    }
                    onClick={() => {
                      void (async () => {
                        setCancellingOpId(op.operation_id);
                        setOpsFeedback(null);
                        try {
                          await cancelOperation(op.operation_id);
                          setOpsFeedback(t("opsQueueCancelOk", { id: op.operation_id }));
                          await loadOperations();
                        } catch (e) {
                          setOpsError(
                            t("opsQueueCancelFail", {
                              message: e instanceof Error ? e.message : String(e),
                            })
                          );
                        } finally {
                          setCancellingOpId(null);
                        }
                      })();
                    }}
                    className="rounded-lg bg-rose-600 px-2.5 py-1.5 font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
                  >
                    {t("opsQueueCancelBtn")}
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Row 2: .tplpkg Living Templates */}
      {showTemplates && (
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <Archive className="h-5 w-5 text-emerald-600" />
          <h2 className="text-base font-semibold">{t("safetyTplTitle")}</h2>
        </div>

        {/* Project Template Lineage Banner (.template-lock.json) */}
        <div
          data-testid="project-template-lineage-card"
          className={`rounded-xl border p-3 text-xs ${
            state.templateLock
              ? "border-emerald-200 bg-emerald-50/70 text-emerald-950"
              : "border-slate-200 bg-slate-50 text-slate-700"
          }`}
        >
          <div className="font-semibold">{t("safetyTplLineageTitle")}</div>
          {state.templateLock ? (
            <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px]">
              <span className="font-medium">
                {t("safetyTplLineageBound", {
                  id: state.templateLock.template_id,
                  version: state.templateLock.template_version,
                })}
              </span>
              {state.templateLock.origin_kind && (
                <span className="rounded bg-white px-1.5 py-0.5 font-mono text-slate-700">
                  {t("safetyTplOriginLabel", { origin: state.templateLock.origin_kind })}
                </span>
              )}
              {state.templateLock.logical_source && (
                <span className="rounded bg-white px-1.5 py-0.5 font-mono text-slate-700">
                  {t("safetyTplSourceLabel", { source: state.templateLock.logical_source })}
                </span>
              )}
              <span className="rounded bg-white px-1.5 py-0.5 font-mono text-slate-700">
                {t("safetyTplSignerLabel", {
                  signer: state.templateLock.signer_public_key_b64
                    ? `${state.templateLock.signer_public_key_b64.slice(0, 12)}...`
                    : t("safetyTplUnsignedLabel"),
                })}
              </span>
              <span className="rounded bg-white px-1.5 py-0.5 text-slate-700">
                {t("safetyTplManagedCount", {
                  count: state.templateLock.managed_files_count,
                })}
              </span>
            </div>
          ) : (
            <p className="mt-1 text-[11px]">{t("safetyTplLineageUnbound")}</p>
          )}
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="space-y-2.5 text-xs">
            <div className="font-semibold text-slate-700">{t("safetyTplPackHeading")}</div>
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/50 p-2.5 text-[11px]">
              <button
                type="button"
                onClick={() => setSmartOpen((prev) => !prev)}
                className="flex w-full items-center justify-between text-left font-semibold text-emerald-900"
              >
                <span className="flex items-center gap-1.5">
                  <Sparkles className="h-3.5 w-3.5 text-emerald-600" />
                  {t("safetyTplSmartToggle")}
                </span>
                <span className="font-mono text-[10px]">{smartOpen ? "-" : "+"}</span>
              </button>
              {smartOpen && (
                <div className="mt-2.5 space-y-2 border-t border-emerald-200 pt-2">
                  <p className="text-slate-600">{t("safetyTplSmartDesc")}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {(["web", "ai-llm", "monorepo", "app", "hardware", "script"] as ProjectProfile[]).map(
                      (p) => (
                        <button
                          key={p}
                          type="button"
                          onClick={() => {
                            setSmartProfile(p);
                            setSmartArchetype(null);
                            setSmartCaps([]);
                          }}
                          className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                            smartProfile === p
                              ? "border-emerald-500 bg-emerald-600 text-white"
                              : "border-slate-200 bg-white text-slate-700"
                          }`}
                        >
                          {p}
                        </button>
                      )
                    )}
                  </div>
                  {smartCatalog && (
                    <>
                      <div className="flex flex-wrap gap-1">
                        {smartCatalog.archetypes
                          .filter((a) => a.profile === smartProfile)
                          .map((a) => {
                            const active = smartArchetype === a.archetype_id;
                            return (
                              <button
                                key={a.archetype_id}
                                type="button"
                                onClick={() => {
                                  if (active) {
                                    setSmartArchetype(null);
                                    setSmartCaps([]);
                                  } else {
                                    setSmartArchetype(a.archetype_id);
                                    setSmartCaps([...a.default_capabilities]);
                                  }
                                }}
                                className={`rounded border px-2 py-0.5 text-[10px] ${
                                  active
                                    ? "border-emerald-500 bg-emerald-100 font-medium text-emerald-900"
                                    : "border-slate-200 bg-white text-slate-700"
                                }`}
                              >
                                {a.display_name}
                              </button>
                            );
                          })}
                      </div>
                      <div className="flex max-h-28 flex-wrap gap-1 overflow-y-auto">
                        {smartCatalog.capabilities.map((cap: CapabilityAtomDto) => {
                          const checked = smartCaps.includes(cap.capability_id);
                          return (
                            <button
                              key={cap.capability_id}
                              type="button"
                              onClick={() =>
                                setSmartCaps((prev) =>
                                  prev.includes(cap.capability_id)
                                    ? prev.filter((x) => x !== cap.capability_id)
                                    : [...prev, cap.capability_id]
                                )
                              }
                              className={`rounded border px-1.5 py-0.5 text-[10px] ${
                                checked
                                  ? "border-emerald-500 bg-emerald-600 text-white"
                                  : "border-slate-200 bg-white text-slate-700"
                              }`}
                            >
                              {cap.display_name}
                            </button>
                          );
                        })}
                      </div>
                    </>
                  )}
                  {smartPlan && (
                    <div className="rounded border border-slate-200 bg-white p-2 text-[10px] text-slate-700">
                      {t("wizardEstimatedResources", {
                        mem: smartPlan.estimated_memory_mb,
                        cpu: (smartPlan.estimated_cpu_millis / 1000).toFixed(2),
                      })}
                    </div>
                  )}
                  <div className="rounded-lg border border-amber-200 bg-amber-50/90 px-2.5 py-1.5 text-[10px] text-amber-900">
                    {t("safetyTplSmartConfigureWarn")}
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      disabled={smartBusy || !projectDir.trim()}
                      onClick={() => void applySmartConfigure(false)}
                      className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                    >
                      <Check className="h-3 w-3" />
                      {smartBusy ? "..." : t("safetyTplSmartApplyBtn")}
                    </button>
                    {smartFeedback && (
                      <span className="truncate text-[10px] text-emerald-900">
                        {smartFeedback}
                      </span>
                    )}
                  </div>
                </div>
              )}
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={state.packId}
                onChange={(e) => controller.setPackId(e.target.value)}
                placeholder={t("safetyTplIdPlaceholder")}
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={state.packVersion}
                onChange={(e) => controller.setPackVersion(e.target.value)}
                placeholder={t("safetyTplVersionPlaceholder")}
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <input
              value={state.packName}
              onChange={(e) => controller.setPackName(e.target.value)}
              placeholder={t("safetyTplNamePlaceholder")}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
            <input
              value={state.packDescription}
              onChange={(e) => controller.setPackDescription(e.target.value)}
              placeholder={t("safetyTplDescriptionLabel")}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <select
                data-testid="template-pack-primary-category"
                value={state.packPrimaryCategory}
                onChange={(e) => {
                  const nextPrimary = e.target.value;
                  controller.setPackPrimaryCategory(nextPrimary);
                  const subs = getPrimaryCategoryGroup(nextPrimary).subcategories;
                  if (!subs.some((s) => s.id === state.packCategory)) {
                    controller.setPackCategory(subs[0]?.id ?? "general");
                  }
                }}
                aria-label={t("safetyTplPrimaryCategoryLabel")}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                {TEMPLATE_CATEGORY_TAXONOMY.map((g) => (
                  <option key={g.id} value={g.id}>
                    {t(g.labelKey)}
                  </option>
                ))}
              </select>
              <select
                data-testid="template-pack-subcategory"
                value={state.packCategory}
                onChange={(e) => controller.setPackCategory(e.target.value)}
                aria-label={t("safetyTplSubCategoryLabel")}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                {getPrimaryCategoryGroup(state.packPrimaryCategory).subcategories.map((sub) => (
                  <option key={sub.id} value={sub.id}>
                    {t(sub.labelKey)} ({sub.id})
                  </option>
                ))}
              </select>
            </div>

            {/* Lightweight Custom Wizard Fields Builder */}
            <div className="space-y-1.5 rounded-lg border border-slate-200 bg-slate-50/80 p-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-slate-700">
                  {t("safetyTplWizardFieldsHeading")}
                </span>
                <button
                  type="button"
                  data-testid="template-pack-add-wizard-field-btn"
                  onClick={() =>
                    controller.setPackWizardFields([
                      ...state.packWizardFields,
                      {
                        key: "",
                        title: "",
                        field_type: "string",
                        default_value: "",
                        options_csv: "",
                        required: false,
                      },
                    ])
                  }
                  className="rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                >
                  {t("safetyTplAddWizardFieldBtn")}
                </button>
              </div>
              {state.packWizardFields.map((field, idx) => (
                <div
                  key={idx}
                  className="grid grid-cols-1 gap-1.5 rounded border border-slate-200 bg-white p-2 sm:grid-cols-5"
                >
                  <input
                    value={field.key}
                    onChange={(e) => {
                      const next = [...state.packWizardFields];
                      next[idx] = { ...field, key: e.target.value };
                      controller.setPackWizardFields(next);
                    }}
                    placeholder={t("safetyTplFieldKeyPlaceholder")}
                    className="rounded border border-slate-200 px-2 py-1 font-mono text-[11px]"
                  />
                  <input
                    value={field.title}
                    onChange={(e) => {
                      const next = [...state.packWizardFields];
                      next[idx] = { ...field, title: e.target.value };
                      controller.setPackWizardFields(next);
                    }}
                    placeholder={t("safetyTplFieldTitlePlaceholder")}
                    className="rounded border border-slate-200 px-2 py-1 text-[11px]"
                  />
                  <input
                    value={field.default_value}
                    onChange={(e) => {
                      const next = [...state.packWizardFields];
                      next[idx] = { ...field, default_value: e.target.value };
                      controller.setPackWizardFields(next);
                    }}
                    placeholder={t("safetyTplFieldDefaultPlaceholder")}
                    className="rounded border border-slate-200 px-2 py-1 text-[11px]"
                  />
                  <input
                    value={field.options_csv}
                    onChange={(e) => {
                      const next = [...state.packWizardFields];
                      next[idx] = { ...field, options_csv: e.target.value };
                      controller.setPackWizardFields(next);
                    }}
                    placeholder={t("safetyTplFieldOptionsPlaceholder")}
                    className="rounded border border-slate-200 px-2 py-1 text-[11px]"
                  />
                  <div className="flex items-center justify-between gap-1">
                    <label className="flex items-center gap-1 text-[11px]">
                      <input
                        type="checkbox"
                        checked={field.required}
                        onChange={(e) => {
                          const next = [...state.packWizardFields];
                          next[idx] = { ...field, required: e.target.checked };
                          controller.setPackWizardFields(next);
                        }}
                      />
                      <span>{t("safetyTplFieldRequiredLabel")}</span>
                    </label>
                    <button
                      type="button"
                      onClick={() =>
                        controller.setPackWizardFields(
                          state.packWizardFields.filter((_, i) => i !== idx)
                        )
                      }
                      className="rounded px-1.5 py-0.5 text-[10px] text-rose-600 hover:bg-rose-50"
                    >
                      {t("safetyTplRemoveWizardFieldBtn")}
                    </button>
                  </div>
                </div>
              ))}
            </div>
            <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-[11px] text-slate-700">
              <input
                type="checkbox"
                data-testid="template-pack-clean-skeleton"
                checked={state.packCleanSkeleton}
                onChange={(e) => controller.setPackCleanSkeleton(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-emerald-600 focus:ring-emerald-500"
              />
              <span>{t("safetyTplCleanSkeleton")}</span>
            </label>
            <input
              data-testid="template-pack-extra-managed"
              value={state.packExtraManagedPaths}
              onChange={(e) => controller.setPackExtraManagedPaths(e.target.value)}
              placeholder={t("safetyTplExtraManagedPlaceholder")}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px]"
            />
            <textarea
              data-testid="template-pack-migrations-json"
              rows={2}
              value={state.packMigrationsJson}
              onChange={(e) => controller.setPackMigrationsJson(e.target.value)}
              placeholder={t("safetyTplMigrationsPlaceholder")}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px]"
            />
            <div className="flex gap-2">
              <input
                value={state.packOutput}
                onChange={(e) => controller.setPackOutput(e.target.value)}
                placeholder={t("safetyTplOutPathPlaceholder")}
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <button
                type="button"
                data-testid="template-pack-browse-dir-btn"
                onClick={() => void controller.handlePickPackOutputDir()}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium hover:bg-slate-50"
              >
                {t("safetyTplPickOutDirBtn")}
              </button>
              <button
                onClick={() => void controller.handlePackTemplate()}
                className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
              >
                {t("safetyTplPackBtn")}
              </button>
            </div>

            {/* Step 1.5 Validate Package */}
            <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/70 p-2.5">
              <div className="text-[11px] font-semibold text-slate-700">
                {t("safetyTplValidateHeading")}
              </div>
              <div className="flex flex-wrap gap-2">
                <select
                  value={state.validateLevel}
                  onChange={(e) =>
                    controller.setValidateLevel(
                      e.target.value as "static" | "instantiate" | "env_live"
                    )
                  }
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-[11px]"
                >
                  <option value="static">{t("safetyTplValidateLevelStatic")}</option>
                  <option value="instantiate">{t("safetyTplValidateLevelInstantiate")}</option>
                  <option value="env_live">{t("safetyTplValidateLevelEnvLive")}</option>
                </select>
                <button
                  type="button"
                  disabled={state.validating}
                  onClick={() => void controller.handleValidatePackage()}
                  data-testid="template-validate-btn"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-[11px] font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50"
                >
                  {state.validating ? t("safetyTplValidatingBtn") : t("safetyTplValidateBtn")}
                </button>
              </div>
              {state.validateReport && state.validateReport.passed && (
                <div className="rounded border border-emerald-200 bg-emerald-50 px-2 py-1 text-[11px] text-emerald-900">
                  {t("safetyTplValidatePass", {
                    level: state.validateReport.bundle.level,
                    sha: state.validateReport.bundle.package_sha256.slice(0, 12),
                  })}
                </div>
              )}
              {state.validateError && (
                <div className="rounded border border-rose-200 bg-rose-50 px-2 py-1 text-[11px] text-rose-800">
                  {t("safetyTplValidateFail", { message: state.validateError })}
                </div>
              )}
            </div>
          </div>

          <div className="space-y-2.5 text-xs">
            <div className="font-semibold text-slate-700">{t("safetyTplPreviewHeading")}</div>
            <div className="flex flex-wrap gap-2">
              <input
                value={state.templateFile}
                onChange={(e) => controller.setTemplateFile(e.target.value)}
                placeholder={t("safetyTplFilePlaceholder")}
                className="min-w-[180px] flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <button
                type="button"
                onClick={() => void controller.handlePickTemplateFile()}
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-medium hover:bg-slate-50"
              >
                {t("wizardBrowseFileBtn")}
              </button>
              <button
                onClick={() => void controller.handlePreviewTemplate()}
                className="rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50"
              >
                {t("wizardPreviewBtn")}
              </button>
              <button
                onClick={() => controller.handleUpgradeTemplate()}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700"
              >
                {t("safetyTplUpgradeBtn")}
              </button>
              <button
                type="button"
                onClick={() => controller.handleAdoptTemplate()}
                className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-1.5 font-medium text-emerald-800 hover:bg-emerald-100"
              >
                {t("safetyTplAdoptBtn")}
              </button>
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-[11px] text-slate-600">
              <input
                type="checkbox"
                checked={state.upgradeWithMigrations}
                onChange={(e) => controller.setUpgradeWithMigrations(e.target.checked)}
                className="rounded border-slate-300 text-emerald-600 focus:ring-emerald-500"
              />
              <span>{t("safetyTplUpgradeWithMigrationsToggle")}</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-[11px] text-slate-600">
              <input
                type="checkbox"
                data-testid="template-upgrade-allow-signer-change"
                checked={state.allowSignerChange}
                onChange={(e) => controller.setAllowSignerChange(e.target.checked)}
                className="rounded border-slate-300 text-amber-600 focus:ring-amber-500"
              />
              <span>{t("safetyTplAllowSignerChangeLabel")}</span>
            </label>
            <div className="grid grid-cols-3 gap-2">
              <input
                value={state.importProjName}
                onChange={(e) => controller.setImportProjName(e.target.value)}
                placeholder={t("safetyOfficialNamePlaceholder")}
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <input
                value={state.importDestDir}
                onChange={(e) => controller.setImportDestDir(e.target.value)}
                placeholder={t("safetyTplImportDirPlaceholder")}
                className="col-span-2 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <button
              onClick={() => controller.handleImportTemplate()}
              disabled={
                state.tplPreview !== null &&
                (!state.tplPreview.safe_to_import || state.tplPreview.recipe_valid === false)
              }
              className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <PackagePlus className="h-3.5 w-3.5" /> {t("safetyTplImportBtn")}
            </button>
          </div>
        </div>

        {state.tplFeedback && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-xs text-slate-800">
            {state.tplFeedback}
          </div>
        )}

        {state.tplPreview && (() => {
          const preview = state.tplPreview;
          const trust = signatureTrustBadge(preview.signature_trust_level, t);
          const wizardFields = Array.isArray(preview.wizard_fields)
            ? preview.wizard_fields
            : [];
          const recipeInvalid = preview.recipe_valid === false;
          return (
            <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-semibold">
                <ShieldAlert
                  className={`h-4 w-4 ${
                    recipeInvalid || !preview.safe_to_import
                      ? "text-rose-600"
                      : "text-emerald-600"
                  }`}
                />
                <span>
                  {t("safetyTplPreviewLine", {
                    name: preview.manifest.name,
                    version: preview.manifest.version,
                    count: preview.file_count,
                    status:
                      preview.safe_to_import && !recipeInvalid
                        ? t("wizardSafePassBadge")
                        : t("wizardSafeBlockedBadge"),
                  })}
                </span>
                <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${trust.className}`}>
                  {trust.label}
                </span>
                {recipeInvalid && (
                  <span
                    data-testid="template-recipe-invalid-badge"
                    className="rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800"
                  >
                    {t("wizardRecipeInvalidBadge")}
                  </span>
                )}
              </div>

              {recipeInvalid && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-800">
                  {t("wizardRecipeInvalidDetail")}
                </div>
              )}

              {preview.safety_warnings.length > 0 && (
                <ul className="list-disc pl-5 text-amber-800">
                  {preview.safety_warnings.map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                </ul>
              )}

              {wizardFields.length > 0 && (
                <div
                  data-testid="template-wizard-fields"
                  className="space-y-2 rounded-lg border border-slate-200 bg-white p-3"
                >
                  <div className="font-semibold text-slate-800">
                    {t("wizardParamsHeadingWithHint")}
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {wizardFields.map((field) => {
                      const val = state.wizardAnswers[field.key] ?? "";
                      const hasOptions = Array.isArray(field.options) && field.options.length > 0;
                      const isBool = field.field_type === "boolean";
                      return (
                        <div key={field.key} className="space-y-1">
                          <label className="block text-[11px] font-medium text-slate-700">
                            {field.title || field.key}
                            {field.required && <span className="ml-0.5 text-rose-600">*</span>}
                            <span className="ml-1 font-mono text-[10px] text-slate-400">
                              ({field.key})
                            </span>
                          </label>
                          {hasOptions ? (
                            <select
                              value={val}
                              onChange={(e) =>
                                controller.setWizardAnswer(field.key, e.target.value)
                              }
                              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                            >
                              {!field.required && (
                                <option value="">{t("wizardSelectEmptyOption")}</option>
                              )}
                              {field.options.map((opt) => (
                                <option key={opt} value={opt}>
                                  {opt}
                                </option>
                              ))}
                            </select>
                          ) : isBool ? (
                            <select
                              value={val || "false"}
                              onChange={(e) =>
                                controller.setWizardAnswer(field.key, e.target.value)
                              }
                              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                            >
                              <option value="true">true</option>
                              <option value="false">false</option>
                            </select>
                          ) : (
                            <input
                              type={
                                field.field_type === "number" || field.field_type === "integer"
                                  ? "number"
                                  : "text"
                              }
                              value={val}
                              onChange={(e) =>
                                controller.setWizardAnswer(field.key, e.target.value)
                              }
                              placeholder={field.default_value ?? field.key}
                              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-xs"
                            />
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          );
        })()}

        {state.tplUpgrade && (() => {
          const upgrade = state.tplUpgrade;
          const conflictedFiles = Array.isArray(upgrade.conflicted_files)
            ? upgrade.conflicted_files
            : [];
          const pendingManagedPaths = Array.isArray(upgrade.pending_managed_paths)
            ? upgrade.pending_managed_paths
            : [];
          const removedManagedPaths = Array.isArray(upgrade.removed_managed_paths)
            ? upgrade.removed_managed_paths
            : [];
          const pendingRenames = Array.isArray(upgrade.pending_renames)
            ? upgrade.pending_renames
            : [];
          const fullyApplied =
            upgrade.fully_applied !== false &&
            conflictedFiles.length === 0 &&
            pendingManagedPaths.length === 0 &&
            removedManagedPaths.length === 0 &&
            pendingRenames.length === 0;
          const hasReviewItems =
            conflictedFiles.length > 0 ||
            pendingManagedPaths.length > 0 ||
            removedManagedPaths.length > 0 ||
            pendingRenames.length > 0;
          const totalSelected =
            state.selectedAcceptConflicts.length +
            state.selectedAcceptNewManaged.length +
            state.selectedAcceptDeletes.length +
            state.selectedAcceptRenames.length +
            (state.allowSignerChange ? 1 : 0);
          const allSelected =
            hasReviewItems &&
            state.selectedAcceptConflicts.length === conflictedFiles.length &&
            state.selectedAcceptNewManaged.length === pendingManagedPaths.length &&
            state.selectedAcceptDeletes.length === removedManagedPaths.length &&
            state.selectedAcceptRenames.length === pendingRenames.length;

          return (
            <div
              data-testid="template-upgrade-result"
              className={`space-y-2.5 rounded-xl border p-3.5 text-xs ${
                fullyApplied
                  ? "border-emerald-200 bg-emerald-50 text-emerald-950"
                  : "border-amber-300 bg-amber-50/80 text-amber-950"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                <span>
                  {fullyApplied
                    ? t("safetyTplUpgradeDoneHeader", {
                        from: upgrade.from_version,
                        to: upgrade.to_version,
                      })
                    : t("safetyTplUpgradePendingHeader", {
                        from: upgrade.from_version,
                        to: upgrade.to_version,
                      })}
                </span>
                <span className="font-mono text-[11px] font-normal">
                  {t("safetyTplUpgradeSnapshotPrefix")}{" "}
                  <code>{upgrade.safety_checkpoint_id}</code>
                </span>
              </div>
              <div>
                {t("safetyTplUpgradeUpdated", {
                  count: upgrade.updated_files.length,
                  files: upgrade.updated_files.join(", ") || t("p2pNoneText"),
                })}
              </div>
              <div>
                {t("safetyTplUpgradePreserved", {
                  count: upgrade.preserved_user_files.length,
                  files: upgrade.preserved_user_files.slice(0, 8).join(", ") || t("p2pNoneText"),
                })}
              </div>

              {conflictedFiles.length > 0 && (
                <div
                  data-testid="template-upgrade-conflicts"
                  className="space-y-2 rounded-lg border border-amber-300 bg-white p-3 text-slate-800"
                >
                  <div className="font-semibold text-amber-900">
                    {t("safetyTplUpgradeConflictsTitle", { count: conflictedFiles.length })}
                  </div>
                  <div className="space-y-2">
                    {conflictedFiles.map((item) => {
                      const checked = state.selectedAcceptConflicts.includes(item.path);
                      return (
                        <div
                          key={item.path}
                          className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50/40 p-2.5"
                        >
                          <label className="flex cursor-pointer items-start gap-2 text-[11px]">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) => {
                                const on = e.target.checked;
                                controller.setSelectedAcceptConflicts((prev) =>
                                  on
                                    ? Array.from(new Set([...prev, item.path]))
                                    : prev.filter((p) => p !== item.path)
                                );
                              }}
                              className="mt-0.5 rounded border-amber-400 text-amber-600 focus:ring-amber-500"
                            />
                            <div className="min-w-0 flex-1">
                              <div className="font-mono font-semibold text-slate-900">
                                {item.path}
                              </div>
                              <div className="font-mono text-[10px] text-slate-600">
                                {t("safetyTplUpgradeConflictNewFile", { path: item.new_file_path })}
                              </div>
                            </div>
                          </label>
                          {item.diff_preview && (
                            <pre className="max-h-36 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] whitespace-pre-wrap text-slate-100">
                              {item.diff_preview}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {pendingManagedPaths.length > 0 && (
                <div
                  data-testid="template-upgrade-pending-paths"
                  className="space-y-2 rounded-lg border border-amber-300 bg-white p-3 text-slate-800"
                >
                  <div className="font-semibold text-amber-900">
                    {t("safetyTplUpgradePendingPathsTitle", {
                      count: pendingManagedPaths.length,
                    })}
                  </div>
                  <div className="space-y-1.5">
                    {pendingManagedPaths.map((path) => {
                      const checked = state.selectedAcceptNewManaged.includes(path);
                      return (
                        <label
                          key={path}
                          className="flex cursor-pointer items-center gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px]"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              const on = e.target.checked;
                              controller.setSelectedAcceptNewManaged((prev) =>
                                on
                                  ? Array.from(new Set([...prev, path]))
                                  : prev.filter((p) => p !== path)
                              );
                            }}
                            className="rounded border-amber-400 text-amber-600 focus:ring-amber-500"
                          />
                          <span>{path}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              {removedManagedPaths.length > 0 && (
                <div
                  data-testid="template-upgrade-removed-paths"
                  className="space-y-2 rounded-lg border border-rose-300 bg-white p-3 text-slate-800"
                >
                  <div className="font-semibold text-rose-900">
                    {t("safetyTplRemovedPathsTitle", {
                      count: removedManagedPaths.length,
                    })}
                  </div>
                  <div className="space-y-1.5">
                    {removedManagedPaths.map((path) => {
                      const checked = state.selectedAcceptDeletes.includes(path);
                      return (
                        <label
                          key={path}
                          className="flex cursor-pointer items-center gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              const next = e.target.checked;
                              controller.setSelectedAcceptDeletes((prev) =>
                                next
                                  ? prev.includes(path)
                                    ? prev
                                    : [...prev, path]
                                  : prev.filter((p) => p !== path)
                              );
                            }}
                          />
                          <code className="font-mono text-[11px]">{path}</code>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              {pendingRenames.length > 0 && (
                <div
                  data-testid="template-upgrade-pending-renames"
                  className="space-y-2 rounded-lg border border-indigo-300 bg-white p-3 text-slate-800"
                >
                  <div className="font-semibold text-indigo-900">
                    {t("safetyTplRenamesTitle", {
                      count: pendingRenames.length,
                    })}
                  </div>
                  <div className="space-y-1.5">
                    {pendingRenames.map((rename) => {
                      const token = `${rename.from}->${rename.to}`;
                      const checked = state.selectedAcceptRenames.includes(token);
                      return (
                        <label
                          key={token}
                          className="flex cursor-pointer items-center gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              const next = e.target.checked;
                              controller.setSelectedAcceptRenames((prev) =>
                                next
                                  ? prev.includes(token)
                                    ? prev
                                    : [...prev, token]
                                  : prev.filter((p) => p !== token)
                              );
                            }}
                          />
                          <code className="font-mono text-[11px]">
                            {rename.from} {"->"} {rename.to}
                          </code>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              {hasReviewItems && (
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      if (allSelected) {
                        controller.setSelectedAcceptConflicts([]);
                        controller.setSelectedAcceptNewManaged([]);
                        controller.setSelectedAcceptDeletes([]);
                        controller.setSelectedAcceptRenames([]);
                      } else {
                        controller.setSelectedAcceptConflicts(conflictedFiles.map((c) => c.path));
                        controller.setSelectedAcceptNewManaged([...pendingManagedPaths]);
                        controller.setSelectedAcceptDeletes([...removedManagedPaths]);
                        controller.setSelectedAcceptRenames(
                          pendingRenames.map((r) => `${r.from}->${r.to}`)
                        );
                      }
                    }}
                    className="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                  >
                    {allSelected
                      ? t("safetyTplUpgradeDeselectAll")
                      : t("safetyTplUpgradeSelectAll")}
                  </button>
                  <button
                    type="button"
                    data-testid="template-upgrade-apply-resolutions-btn"
                    disabled={totalSelected === 0}
                    onClick={() =>
                      controller.requestTemplateUpgrade(
                        state.selectedAcceptConflicts,
                        state.selectedAcceptNewManaged,
                        state.selectedAcceptDeletes,
                        state.selectedAcceptRenames,
                        state.allowSignerChange
                      )
                    }
                    className="rounded-md bg-slate-900 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {t("safetyTplUpgradeApplySelected", { count: totalSelected })}
                  </button>
                </div>
              )}

              {(upgrade.conflict_warnings.length > 0 || !fullyApplied) && (
                <div className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-amber-950">
                  {upgrade.conflict_warnings.length > 0 && (
                    <>
                      <div className="font-semibold text-amber-900">
                        {t("safetyTplUpgradeWarningsTitle", {
                          count: upgrade.conflict_warnings.length,
                        })}
                      </div>
                      <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
                        {upgrade.conflict_warnings.map((warn, idx) => (
                          <li key={idx}>{warn}</li>
                        ))}
                      </ul>
                    </>
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-medium text-amber-900">
                    <span>
                      {t("safetyTplUpgradeRollbackHintPrefix")}{" "}
                      <code>{upgrade.safety_checkpoint_id}</code>).
                    </span>
                    <button
                      type="button"
                      onClick={() => controller.handleRestoreCheckpoint(upgrade.safety_checkpoint_id)}
                      className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700"
                    >
                      <RotateCcw className="h-3 w-3" /> {t("safetyTplUpgradeRollbackBtn")}
                    </button>
                  </div>
                </div>
              )}
            </div>
          );
        })()}

        {/* Step 3 Publish to Cloud Marketplace */}
        <div
          data-testid="template-cloud-publish-panel"
          className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs"
        >
          <div className="font-semibold text-slate-700">{t("safetyTplPublishHeading")}</div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <input
              value={state.publishSlug}
              onChange={(e) => controller.setPublishSlug(e.target.value)}
              placeholder={t("safetyTplPublishSlugPlaceholder")}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
            />
            <select
              value={state.publishVisibility}
              onChange={(e) =>
                controller.setPublishVisibility(
                  e.target.value as "free_public" | "designated_paid" | "org"
                )
              }
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            >
              <option value="free_public">{t("safetyTplPublishVisibilityFree")}</option>
              <option value="designated_paid">{t("safetyTplPublishVisibilityPaid")}</option>
              <option value="org">{t("safetyTplPublishVisibilityOrg")}</option>
            </select>
            <input
              value={state.publishTags}
              onChange={(e) => controller.setPublishTags(e.target.value)}
              placeholder={t("safetyTplPublishTagsPlaceholder")}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            />
          </div>
          {state.publishVisibility === "org" && (
            <input
              value={state.publishOrgId}
              onChange={(e) => controller.setPublishOrgId(e.target.value)}
              placeholder={t("safetyTplPublishOrgIdPlaceholder")}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
              data-testid="publish-org-id"
            />
          )}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              value={state.publishTargetId}
              onChange={(e) => controller.setPublishTargetId(e.target.value)}
              placeholder={t("safetyTplPublishExistingIdPlaceholder")}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
            />
            <input
              value={state.publishChangelog}
              onChange={(e) => controller.setPublishChangelog(e.target.value)}
              placeholder={t("safetyTplPublishChangelogPlaceholder")}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            />
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              data-testid="template-publish-license-input"
              value={state.publishLicense}
              onChange={(e) => controller.setPublishLicense(e.target.value)}
              placeholder={t("safetyTplPublishLicensePlaceholder")}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
            />
            <input
              data-testid="template-publish-upstream-input"
              value={state.publishUpstreamUrl}
              onChange={(e) => controller.setPublishUpstreamUrl(e.target.value)}
              placeholder={t("safetyTplPublishUpstreamPlaceholder")}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <input
              value={state.publishValidationPath}
              onChange={(e) => controller.setPublishValidationPath(e.target.value)}
              placeholder={t("safetyTplPublishValidationPathPlaceholder")}
              className="min-w-[200px] flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[11px]"
            />
            <button
              type="button"
              onClick={() => void controller.handlePickValidationFile()}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium hover:bg-slate-100"
            >
              {t("wizardBrowseFileBtn")}
            </button>
            <button
              type="button"
              disabled={state.publishing}
              onClick={() => controller.handlePublishToCloud()}
              data-testid="template-cloud-publish-btn"
              className="rounded-lg bg-indigo-600 px-3 py-1.5 font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              {state.publishing ? t("safetyTplPublishingBtn") : t("safetyTplPublishBtn")}
            </button>
          </div>
          {state.publishResult && (
            <div className="rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] text-emerald-900">
              {t("safetyTplPublishDone", {
                id: state.publishResult.template_id,
                version: state.publishResult.version,
                status: state.publishResult.status,
              })}
            </div>
          )}
          {state.publishError && (
            <div className="rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800">
              {t("safetyTplPublishFail", { message: state.publishError })}
            </div>
          )}
        </div>
      </section>
      )}

      {/* Track-A Desktop Auto-Updater */}
      {showUpdater && (
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">{t("safetyUpdaterTitle")}</h2>
            <p className="text-xs text-slate-500">{t("safetyUpdaterDesc")}</p>
          </div>
          <button
            type="button"
            disabled={state.installingUpdate}
            onClick={() => void controller.handleCheckUpdate()}
            className="flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className="h-3.5 w-3.5" /> {t("safetyUpdaterCheckBtn")}
          </button>
        </div>
        {state.updateCheck && (
          <div className="space-y-2 rounded-xl bg-slate-50 p-3 text-xs text-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                {t("safetyUpdaterCurrentVer")} <code>v{state.updateCheck.current_version}</code> ·{" "}
                {state.updateCheck.update_available
                  ? t("safetyUpdaterNewVer", { ver: state.updateCheck.latest_version ?? "" })
                  : t("safetyUpdaterNoUpdate")}{" "}
                · {state.updateCheck.detail}
              </div>
              {state.updateCheck.update_available && (
                <button
                  type="button"
                  data-testid="install-desktop-update-btn"
                  disabled={state.installingUpdate}
                  onClick={() => void controller.handleInstallUpdate()}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  {state.installingUpdate
                    ? t("safetyUpdaterInstalling")
                    : t("safetyUpdaterInstallBtn")}
                </button>
              )}
            </div>
            {state.updateInstall && (
              <div
                data-testid="install-desktop-update-result"
                className={`rounded-lg border px-3 py-2 text-xs ${
                  state.updateInstall.installed
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : "border-rose-200 bg-rose-50 text-rose-900"
                }`}
              >
                {state.updateInstall.installed
                  ? t("safetyUpdaterInstalled", {
                      verPart: state.updateInstall.version
                        ? ` (v${state.updateInstall.version})`
                        : "",
                    })
                  : t("safetyUpdaterInstallFailed")}
                {state.updateInstall.detail}
              </div>
            )}
          </div>
        )}
      </section>
      )}

      <ConfirmL3Modal
        open={state.pendingL3 !== null}
        title={state.pendingL3?.title ?? ""}
        description={state.pendingL3?.description ?? ""}
        targetSummary={state.pendingL3?.targetSummary}
        confirmLabel={state.pendingL3?.confirmLabel}
        danger={state.pendingL3?.danger}
        busy={state.l3Busy}
        onCancel={() => controller.cancelPendingL3()}
        onConfirm={() => void controller.runL3Confirmed()}
      />
      <ConfirmL3Modal
        open={smartOverwriteModal}
        title={t("safetyTplSmartOverwriteTitle")}
        description={t("safetyTplSmartOverwriteDesc")}
        targetSummary={projectDir}
        confirmLabel={t("safetyTplSmartOverwriteBtn")}
        danger
        busy={smartBusy}
        onCancel={() => setSmartOverwriteModal(false)}
        onConfirm={() => void applySmartConfigure(true)}
      />
      <ConfirmL3Modal
        open={gitRemoteConfirmOpen}
        title={t("safetyGitRemoteConfirmTitle")}
        description={t("safetyGitRemoteConfirmDesc")}
        targetSummary={`origin => ${gitRemoteInput.trim()}`}
        danger={false}
        busy={gitRemoteBusy}
        onCancel={() => setGitRemoteConfirmOpen(false)}
        onConfirm={() => void confirmSaveGitRemote()}
      />
    </div>
  );
}
