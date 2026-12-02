import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Cloud,
  FileDown,
  FolderGit2,
  FolderOpen,
  Kanban,
  Languages,
  Layers,
  PackageCheck,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import type { HardwareReport_Serialize } from "./bindings";
import { useI18n } from "./i18n";
import {
  dispatch,
  exportFallbackDiagnostics,
  extractErrorCode,
  formatBusEventDetail,
  getOwnerHandshake,
  getOwnerStatus,
  getProfileInfo,
  isOfficialCloudApiUrl,
  pickDirectory,
  restartOwner,
  runHardwareDoctor,
  subscribeBusEvents,
  subscribeCloudAuthCallback,
  subscribeDeeplinkAuth,
  subscribeOwnerStatus,
  unwatchProject,
  watchProject,
  type BusEvent,
  type CloudSessionInfoDto,
  type DiagnosticBundleReportDto,
  type IndexedProjectDto,
  type OwnerStatusDto,
  type ProfileRuntimeInfo,
  type RunningServiceSummaryDto,
  type SearchHitDto,
} from "./services/bridge";
import OverviewTab from "./components/OverviewTab";
import BoardTab from "./components/BoardTab";
import TestingTab from "./components/TestingTab";
import IssuesAgentsTab from "./components/IssuesAgentsTab";
import DeliveryTab from "./components/DeliveryTab";
import WorkspaceSafetyTab from "./components/WorkspaceSafetyTab";
import CloudCollabTab from "./components/CloudCollabTab";
import ConfirmL3Modal from "./components/ConfirmL3Modal";
import { joinOsPath } from "./utils/paths";

const PURE_READ_COMMAND_IDS = new Set([
  "hw.doctor",
  "runtime.mirror_race",
  "adapter.scan",
  "brief.get",
  "spec.get",
  "decision.list",
  "board.list",
  "issue.list",
  "vcs.checkpoint.status",
  "vcs.checkpoint.restore_preview",
  "release.preflight",
  "release.export.manifest",
  "deploy.history.list",
  "project.list",
  "project.search",
  "change.delta.list",
  "secret.list_keys",
  "template.preview",
  "cloud.session.status",
  "cloud.invitation.list",
  "p2p.identity",
  "p2p.sync.diff",
  "runtime.catalog.list",
  "template.catalog.official",
  "hw.serial.list",
  "hw.serial.read",
  "worktree.list",
  "cloud.templates.list",
  "cloud.shared_projects.list",
  "p2p.sync.inbox",
  "audit.log.list",
  "agent.run.list",
  "env.services.running",
  "agent.adapter.preview",
  "schemas.export",
]);

export interface PendingCloudAuthConfirm {
  apiUrl: string;
  code: string | null;
  codeVerifier: string | null;
  email: string;
  token: string;
  source: "loopback" | "deeplink_code" | "deeplink_legacy";
  allowCustomApiUrl: boolean;
  existingAccountEmail: string | null;
}

export function shouldRefreshOnBusEvent(evt: BusEvent): boolean {
  if (evt.resync_required || evt.event === "bus.resync_required") {
    return true;
  }
  if (evt.event === "operation.started" || evt.event === "e2e.native.ping") {
    return false;
  }
  if (
    evt.event === "operation.completed" ||
    evt.event === "operation.failed" ||
    evt.event === "operation.cancelled"
  ) {
    const detailObj =
      evt.detail && typeof evt.detail === "object" && !Array.isArray(evt.detail)
        ? (evt.detail as Record<string, unknown>)
        : null;
    const commandId =
      detailObj && typeof detailObj.command_id === "string"
        ? detailObj.command_id.trim()
        : "";
    if (commandId && PURE_READ_COMMAND_IDS.has(commandId)) {
      return false;
    }
    return true;
  }
  return true;
}

export function handleBusEvent(
  evt: BusEvent,
  actions: {
    setLastBusEvent: (value: string) => void;
    loadProjects: () => void;
    bumpRefreshToken: () => void;
    refreshProfileInfo?: () => void;
    loadRunningServices?: () => void;
  }
): void {
  const detailText = formatBusEventDetail(evt.detail);
  actions.setLastBusEvent(detailText ? `${evt.event}: ${detailText}` : evt.event);
  if (evt.event === "hw.storage_migrated") {
    actions.refreshProfileInfo?.();
  }
  if (!shouldRefreshOnBusEvent(evt)) {
    return;
  }
  actions.loadProjects();
  actions.loadRunningServices?.();
  actions.bumpRefreshToken();
}

export type ViewId = "charter" | "board" | "preview" | "issues" | "safety" | "collab" | "delivery";

function normalizeProjectPath(raw: string): string {
  const cleaned = raw.trim().replace(/\\/g, "/").replace(/\/+$/, "");
  return /^[A-Za-z]:\//.test(cleaned) ? cleaned.toLowerCase() : cleaned;
}

export function DiagnosticsExportSummary({
  report,
}: {
  report: DiagnosticBundleReportDto;
}) {
  const { t } = useI18n();
  const hasShellLogs = report.files_included.includes("profile-logs.txt");
  return (
    <div
      data-testid="diag-export-summary"
      className="space-y-1 rounded-lg border border-emerald-200 bg-white p-2 text-[10px] text-slate-700"
    >
      <div className="font-semibold text-emerald-900">{t("diagExportSummaryTitle")}</div>
      <div className="break-all">
        <span className="text-slate-500">{t("diagExportArchivePath")}: </span>
        <code className="font-mono text-slate-800">{report.output_path}</code>
      </div>
      <div className="flex flex-wrap gap-x-2 gap-y-0.5">
        <span>
          {t("diagExportArchiveSize")}:{" "}
          <strong className="font-mono">{report.archive_bytes} B</strong>
        </span>
        <span>
          {t("diagExportFilesCount")}:{" "}
          <strong className="font-mono">{report.files_included.length}</strong>
        </span>
        <span>
          {t("diagExportRedactedCount")}:{" "}
          <strong className="font-mono">{report.redacted_entries}</strong>
        </span>
      </div>
      <div
        data-testid="diag-shell-log-badge"
        className={`inline-block rounded px-1.5 py-0.5 font-medium ${
          hasShellLogs ? "bg-emerald-50 text-emerald-800" : "bg-slate-100 text-slate-600"
        }`}
      >
        {hasShellLogs ? t("diagExportShellLogIncluded") : t("diagExportShellLogMissing")}
      </div>
    </div>
  );
}

export default function App() {
  const { toggleLocale, t } = useI18n();
  const [activeView, setActiveView] = useState<ViewId>("charter");
  const [projectDir, setProjectDir] = useState<string>("");
  const [profileInfo, setProfileInfo] = useState<ProfileRuntimeInfo | null>(null);
  const [hwReport, setHwReport] = useState<HardwareReport_Serialize | null>(null);
  const [projects, setProjects] = useState<IndexedProjectDto[]>([]);
  const [refreshToken, setRefreshToken] = useState(0);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchHits, setSearchHits] = useState<SearchHitDto[] | null>(null);
  const [lastBusEvent, setLastBusEvent] = useState<string | null>(null);
  const [ownerError, setOwnerError] = useState<string | null>(null);
  const [ownerStatus, setOwnerStatus] = useState<OwnerStatusDto | null>(null);
  const [restartingOwner, setRestartingOwner] = useState(false);
  const [exportingFallbackDiag, setExportingFallbackDiag] = useState(false);
  const [runningServices, setRunningServices] = useState<RunningServiceSummaryDto[]>([]);
  const [servicesPopoverOpen, setServicesPopoverOpen] = useState(false);
  const [stoppingAllServices, setStoppingAllServices] = useState(false);
  const [pendingAuthConfirm, setPendingAuthConfirm] = useState<PendingCloudAuthConfirm | null>(null);
  const [authNonOfficialConfirmed, setAuthNonOfficialConfirmed] = useState(false);
  const [authConfirmBusy, setAuthConfirmBusy] = useState(false);
  const [authConfirmError, setAuthConfirmError] = useState<string | null>(null);
  const [trustModalOpen, setTrustModalOpen] = useState(false);
  const [trustBusy, setTrustBusy] = useState(false);
  const [diagMessage, setDiagMessage] = useState<string | null>(null);
  const [diagReport, setDiagReport] = useState<DiagnosticBundleReportDto | null>(null);
  const [exportingDiag, setExportingDiag] = useState(false);
  const [reindexing, setReindexing] = useState(false);
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [purgeFiles, setPurgeFiles] = useState(false);
  const [deletingProject, setDeletingProject] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const normalizedProjectDir = normalizeProjectPath(projectDir);
  const activeProject = normalizedProjectDir
    ? projects.find((p) => normalizeProjectPath(p.root_path) === normalizedProjectDir) ?? null
    : null;

  const views: Array<{ id: ViewId; label: string; icon: typeof Layers }> = [
    { id: "charter", label: t("navCharter"), icon: Layers },
    { id: "board", label: t("navBoard"), icon: Kanban },
    { id: "preview", label: t("navPreview"), icon: Terminal },
    { id: "issues", label: t("navIssues"), icon: Wrench },
    { id: "safety", label: t("navSafety"), icon: ShieldCheck },
    { id: "collab", label: t("navCollab"), icon: Cloud },
    { id: "delivery", label: t("navDelivery"), icon: PackageCheck },
  ];

  const refreshProfileInfo = async () => {
    try {
      const fresh = await getProfileInfo();
      setProfileInfo(fresh);
    } catch {
      // ignore transient errors
    }
  };

  const loadProjects = async () => {
    const res = await dispatch(null, { command: "project_list" });
    if (res.ok && res.data && typeof res.data === "object" && "projects" in res.data) {
      setProjects((res.data as { projects: IndexedProjectDto[] }).projects);
    }
  };

  const loadRunningServices = async () => {
    const res = await dispatch(null, { command: "running_services_list" });
    if (res.ok && res.data && typeof res.data === "object" && "services" in res.data) {
      const list = (res.data as { services: RunningServiceSummaryDto[] }).services;
      setRunningServices(Array.isArray(list) ? list : []);
    }
  };

  const openCloudAuthConfirmation = async (
    next: Omit<PendingCloudAuthConfirm, "existingAccountEmail">
  ) => {
    let existingEmail: string | null = null;
    try {
      const sesRes = await dispatch(null, { command: "cloud_session_status" });
      if (sesRes.ok && sesRes.data && typeof sesRes.data === "object") {
        const ses = sesRes.data as CloudSessionInfoDto;
        if (ses.logged_in && ses.email) {
          existingEmail = ses.email;
        }
      }
    } catch {
      // ignore when owner is unavailable
    }
    setAuthConfirmError(null);
    setAuthNonOfficialConfirmed(
      isOfficialCloudApiUrl(next.apiUrl) || (next.source === "loopback" && next.allowCustomApiUrl)
    );
    setPendingAuthConfirm({
      ...next,
      existingAccountEmail: existingEmail,
    });
  };

  const loadDiagnostics = async () => {
    setLoading(true);
    try {
      const [pInfoRes, ownerStatusRes, hwRes, handshakeRes] = await Promise.allSettled([
        getProfileInfo(),
        getOwnerStatus(),
        runHardwareDoctor(),
        getOwnerHandshake(),
        loadProjects(),
        loadRunningServices(),
      ]);
      if (pInfoRes.status === "fulfilled") {
        setProfileInfo(pInfoRes.value);
      }
      if (ownerStatusRes.status === "fulfilled") {
        setOwnerStatus(ownerStatusRes.value);
      }
      if (hwRes.status === "fulfilled" && hwRes.value) {
        setHwReport(hwRes.value);
      }
      if (handshakeRes.status === "fulfilled") {
        setOwnerError(null);
      } else {
        const err = handshakeRes.reason;
        const code = extractErrorCode(err);
        const msg = err instanceof Error ? err.message : String(err ?? "");
        if (code === "OWNER_UNAVAILABLE" || code === "UNSUPPORTED_PROTOCOL_VERSION") {
          setOwnerError(`${t("ownerErrorBannerPrefix")} (${code}): ${msg}`);
        } else {
          setOwnerError(`${t("ownerErrorBannerPrefix")}: ${msg}`);
        }
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDiagnostics();
    let unlistenBus: (() => void) | undefined;
    let unlistenDeep: (() => void) | undefined;
    let unlistenCloudCb: (() => void) | undefined;
    let unlistenOwner: (() => void) | undefined;

    void subscribeBusEvents((evt) => {
      handleBusEvent(evt, {
        setLastBusEvent,
        loadProjects: () => {
          void loadProjects();
        },
        bumpRefreshToken: () => setRefreshToken((n) => n + 1),
        refreshProfileInfo: () => {
          void refreshProfileInfo();
        },
        loadRunningServices: () => {
          void loadRunningServices();
        },
      });
    }).then((fn) => {
      unlistenBus = fn;
    });

    // K30 / B5: NEVER auto-login silently! Always open ConfirmL3Modal showing target api_url.
    void subscribeCloudAuthCallback((payload) => {
      void openCloudAuthConfirmation({
        apiUrl: payload.api_url,
        code: payload.code,
        codeVerifier: payload.code_verifier,
        email: "",
        token: "",
        source: "loopback",
        allowCustomApiUrl: payload.allow_custom_api_url,
      });
    }).then((fn) => {
      unlistenCloudCb = fn;
    });

    void subscribeDeeplinkAuth((payload) => {
      const hasCode = Boolean(payload.code && payload.code.trim());
      void openCloudAuthConfirmation({
        apiUrl: payload.api_url,
        code: hasCode ? (payload.code ?? "").trim() : null,
        codeVerifier: null,
        email: payload.email ?? "",
        token: hasCode ? "" : (payload.token ?? ""),
        source: hasCode ? "deeplink_code" : "deeplink_legacy",
        allowCustomApiUrl: false,
      });
    }).then((fn) => {
      unlistenDeep = fn;
    });

    void subscribeOwnerStatus((status) => {
      setOwnerStatus(status);
      if (status.state === "ready") {
        setOwnerError(null);
      } else if (status.state === "error" && status.last_error) {
        setOwnerError(`${t("ownerErrorBannerPrefix")}: ${status.last_error}`);
      }
    }).then((fn) => {
      unlistenOwner = fn;
    });

    return () => {
      if (unlistenBus) unlistenBus();
      if (unlistenDeep) unlistenDeep();
      if (unlistenCloudCb) unlistenCloudCb();
      if (unlistenOwner) unlistenOwner();
    };
  }, []);

  useEffect(() => {
    if (projectDir.trim()) {
      void watchProject(projectDir);
    } else {
      void unwatchProject(null);
    }
  }, [projectDir]);

  const handleRestartOwner = async (safeMode: boolean) => {
    setRestartingOwner(true);
    try {
      const nextStatus = await restartOwner(safeMode);
      setOwnerStatus(nextStatus);
      setOwnerError(null);
      setDiagReport(null);
      setDiagMessage(t("ownerRestartSuccess", { safeMode: String(safeMode) }));
      await loadDiagnostics();
      setRefreshToken((n) => n + 1);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? "");
      setDiagReport(null);
      setDiagMessage(t("ownerRestartFailed", { message: msg }));
      try {
        setOwnerStatus(await getOwnerStatus());
      } catch {
        // ignore
      }
    } finally {
      setRestartingOwner(false);
    }
  };

  const handleExportFallbackDiagnostics = async () => {
    setExportingFallbackDiag(true);
    try {
      const outPath = await exportFallbackDiagnostics();
      setDiagReport(null);
      setDiagMessage(t("ownerFallbackDiagDone", { path: outPath }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? "");
      setDiagReport(null);
      setDiagMessage(t("ownerFallbackDiagFailed", { message: msg }));
    } finally {
      setExportingFallbackDiag(false);
    }
  };

  const handleStopAllRunningServices = async () => {
    setStoppingAllServices(true);
    try {
      const res = await dispatch(null, { command: "running_services_stop_all" });
      if (res.ok) {
        setDiagReport(null);
        setDiagMessage(t("runningServicesStoppedMsg"));
        setServicesPopoverOpen(false);
        await loadRunningServices();
        setRefreshToken((n) => n + 1);
      } else {
        setDiagMessage(res.error?.message ?? t("ownerErrorBannerPrefix"));
      }
    } finally {
      setStoppingAllServices(false);
    }
  };

  const handleConfirmTrustProject = async () => {
    if (!activeProject) return;
    setTrustBusy(true);
    try {
      const res = await dispatch(projectDir.trim() || null, {
        command: "project_set_exec_trusted",
        params: {
          project_id: activeProject.project_id,
          trusted: true,
        },
      });
      if (res.ok) {
        setTrustModalOpen(false);
        setDiagReport(null);
        setDiagMessage(t("trustProjectDone", { name: activeProject.name }));
        await loadProjects();
        setRefreshToken((n) => n + 1);
      } else {
        setDiagMessage(t("trustProjectFailed", { message: res.error?.message ?? "" }));
      }
    } finally {
      setTrustBusy(false);
    }
  };

  const handleConfirmCloudAuth = async () => {
    if (!pendingAuthConfirm) return;
    const isNonOfficial = !isOfficialCloudApiUrl(pendingAuthConfirm.apiUrl);
    if (isNonOfficial && !authNonOfficialConfirmed) {
      return;
    }
    setAuthConfirmBusy(true);
    setAuthConfirmError(null);
    try {
      const res = pendingAuthConfirm.code
        ? await dispatch(null, {
            command: "cloud_auth_exchange_code",
            params: {
              api_base_url: pendingAuthConfirm.apiUrl,
              code: pendingAuthConfirm.code,
              code_verifier: pendingAuthConfirm.codeVerifier,
              device_name: "wpmmcc-desktop",
              allow_custom_api_url: isNonOfficial,
            },
          })
        : await dispatch(null, {
            command: "cloud_login",
            params: {
              api_base_url: pendingAuthConfirm.apiUrl,
              email: pendingAuthConfirm.email,
              access_token: pendingAuthConfirm.token,
            },
          });
      if (res.ok) {
        const dataEmail =
          res.data &&
          typeof res.data === "object" &&
          "email" in res.data &&
          typeof (res.data as { email?: unknown }).email === "string"
            ? (res.data as { email: string }).email
            : "";
        const resolvedEmail: string =
          dataEmail || pendingAuthConfirm.email || pendingAuthConfirm.apiUrl;
        setPendingAuthConfirm(null);
        setAuthConfirmError(null);
        setDiagReport(null);
        setDiagMessage(t("cloudAuthExchangedOk", { email: resolvedEmail }));
        setRefreshToken((n) => n + 1);
        setActiveView("collab");
      } else {
        setAuthConfirmError(
          t("cloudAuthExchangedFailed", { message: res.error?.message ?? "" })
        );
      }
    } finally {
      setAuthConfirmBusy(false);
    }
  };

  const handleBrowseProject = async () => {
    const picked = await pickDirectory();
    if (picked) {
      setProjectDir(picked);
    }
  };

  const handleReindexProjects = async () => {
    setReindexing(true);
    try {
      const res = await dispatch(projectDir.trim() || null, {
        command: "project_reindex",
      });
      await loadProjects();
      if (res.ok) {
        setDiagReport(null);
        const suffix = activeProject ? `: ${activeProject.name}` : "";
        setDiagMessage(`${t("reindexProjectsDone")}${suffix}`);
      } else {
        setDiagReport(null);
        setDiagMessage(res.error?.message ?? t("diagReindexFailed"));
      }
    } finally {
      setReindexing(false);
    }
  };

  const handleOpenDeleteModal = () => {
    if (!activeProject) return;
    setPurgeFiles(false);
    setDeleteError(null);
    setDeleteModalOpen(true);
  };

  const handleConfirmDeleteProject = async () => {
    if (!activeProject) return;
    setDeletingProject(true);
    setDeleteError(null);
    try {
      const targetName = activeProject.name;
      const shouldPurge = purgeFiles;
      const res = await dispatch(projectDir, {
        command: "project_delete",
        params: {
          project_id: activeProject.project_id,
          purge_files: shouldPurge,
        },
      });
      if (res.ok) {
        setProjectDir("");
        setDeleteModalOpen(false);
        setPurgeFiles(false);
        await loadProjects();
        setDiagReport(null);
        setDiagMessage(`${t("deleteProjectDone")}: ${targetName}`);
      } else {
        const msg = res.error?.message ?? t("diagDeleteFailed");
        setDeleteError(msg);
        setDiagReport(null);
        setDiagMessage(msg);
      }
    } finally {
      setDeletingProject(false);
    }
  };

  const handleExportDiagnostics = async () => {
    setExportingDiag(true);
    try {
      const logsDir = profileInfo?.logs_dir ?? joinOsPath(profileInfo?.data_dir ?? "~/.wpmmcc-dev", "logs");
      const outPath = joinOsPath(logsDir, `wpmmcc-diagnostics-${Date.now()}.tar.gz`);
      const res = await dispatch(projectDir.trim() || null, {
        command: "diagnostics_export",
        params: { output_path: outPath },
      });
      if (res.ok && res.data) {
        const rep = res.data as DiagnosticBundleReportDto;
        setDiagReport(rep);
        setDiagMessage(
          t("diagExportSummaryMsg", {
            files: rep.files_included.length,
            redacted: rep.redacted_entries,
            path: rep.output_path,
          })
        );
      } else {
        setDiagReport(null);
        setDiagMessage(res.error?.message ?? t("diagExportFailed"));
      }
    } finally {
      setExportingDiag(false);
    }
  };

  const handleSearch = async () => {
    const q = searchQuery.trim();
    if (!q) {
      setSearchHits(null);
      return;
    }
    const res = await dispatch(projectDir.trim() || null, {
      command: "project_search",
      params: { query: q },
    });
    if (res.ok && res.data && typeof res.data === "object" && "hits" in res.data) {
      setSearchHits((res.data as { hits: SearchHitDto[] }).hits);
    }
  };

  return (
    <div className="flex h-screen bg-slate-50 text-slate-900">
      <aside className="flex w-64 flex-col border-r border-slate-200 bg-white p-4">
        <div className="mb-4 flex items-start justify-between gap-2">
          <div>
            <h1 className="text-base font-bold tracking-tight text-slate-900">wpmmcc-dev</h1>
            <p className="text-[11px] text-slate-500">{t("appSubtitle")}</p>
          </div>
          <button
            onClick={toggleLocale}
            title="Switch ZH / EN"
            className="flex items-center gap-1 rounded-md border border-slate-200 px-1.5 py-0.5 text-[11px] font-medium text-slate-600 hover:bg-slate-100"
          >
            <Languages className="h-3 w-3" />
            {t("localeSwitchLabel")}
          </button>
        </div>

        <div className="mb-3">
          <span className="inline-block rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700">
            {t("freeTierBadge")}
          </span>
        </div>

        <nav className="space-y-1">
          {views.map((view) => {
            const Icon = view.icon;
            const active = activeView === view.id;
            return (
              <button
                key={view.id}
                onClick={() => setActiveView(view.id)}
                className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  active
                    ? "bg-slate-900 text-white"
                    : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                }`}
              >
                <Icon className="h-4 w-4" />
                {view.label}
              </button>
            );
          })}
        </nav>

        {/* Local SQLite Project Switcher */}
        <div className="mt-4 flex-1 overflow-hidden border-t border-slate-100 pt-3">
          <div className="mb-2 flex items-center justify-between text-[11px] font-semibold text-slate-500">
            <span className="flex items-center gap-1">
              <FolderGit2 className="h-3.5 w-3.5" /> {t("localProjectIndex")} ({projects.length})
            </span>
          </div>
          <div className="max-h-44 space-y-1 overflow-y-auto pr-1 text-xs">
            {projects.length === 0 ? (
              <p className="text-[11px] text-slate-400">{t("noIndexedProjects")}</p>
            ) : (
              projects.map((p) => (
                <button
                  key={p.project_id}
                  onClick={() => setProjectDir(p.root_path)}
                  className={`block w-full truncate rounded-lg px-2.5 py-1.5 text-left transition ${
                    normalizedProjectDir !== "" &&
                    normalizedProjectDir === normalizeProjectPath(p.root_path)
                      ? "bg-emerald-50 font-semibold text-emerald-900"
                      : "text-slate-600 hover:bg-slate-100"
                  }`}
                  title={p.root_path}
                >
                  {p.name}{" "}
                  <span className="text-[10px] text-slate-400">({p.profile})</span>
                </button>
              ))
            )}
          </div>
        </div>

        <div className="mt-3 space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
          <div className="flex items-center justify-between font-medium text-slate-700">
            <span className="flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5 text-emerald-600" /> {t("profileBoxLabel")}
            </span>
            <code className="rounded bg-white px-1.5 py-0.5 text-[11px]">
              {profileInfo?.profile_name ?? "..."}
            </code>
          </div>
          <div className="truncate text-[11px] text-slate-500" title={profileInfo?.data_dir}>
            {profileInfo?.data_dir ?? "~/.wpmmcc-dev"}
          </div>
          {lastBusEvent && (
            <div className="truncate text-[10px] text-emerald-700" title={lastBusEvent}>
              {lastBusEvent}
            </div>
          )}
          <button
            onClick={() => void handleExportDiagnostics()}
            disabled={exportingDiag}
            className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
          >
            <FileDown className="h-3.5 w-3.5" />
            {exportingDiag ? t("exportingDiagnostics") : t("exportDiagnostics")}
          </button>
          {diagMessage && (
            <div data-testid="diag-message" className="break-all text-[10px] text-emerald-800">
              {diagMessage}
            </div>
          )}
          {diagReport && <DiagnosticsExportSummary report={diagReport} />}
        </div>
      </aside>

      <main className="flex flex-1 flex-col overflow-hidden">
        <header className="flex h-14 items-center justify-between gap-2 border-b border-slate-200 bg-white px-5">
          <div className="flex min-w-0 flex-1 items-center gap-1.5">
            <span className="shrink-0 text-xs font-medium text-slate-500">
              {t("currentProjectDir")}
            </span>
            <input
              value={projectDir}
              onChange={(e) => setProjectDir(e.target.value)}
              placeholder={t("projectDirPlaceholder")}
              className="w-48 min-w-0 flex-1 max-w-xs rounded-lg border border-slate-200 px-2.5 py-1 font-mono text-xs"
            />
            <button
              onClick={() => void handleBrowseProject()}
              className="flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <FolderOpen className="h-3.5 w-3.5" /> {t("browse")}
            </button>
            <button
              data-testid="project-reindex-btn"
              onClick={() => void handleReindexProjects()}
              disabled={reindexing}
              className="flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${reindexing ? "animate-spin" : ""}`} />
              {t("reindexProjectsBtn")}
            </button>
            <button
              data-testid="project-delete-btn"
              onClick={handleOpenDeleteModal}
              disabled={!activeProject}
              className="flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-rose-200 bg-white px-2 py-1 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <Trash2 className="h-3.5 w-3.5" />
              {t("deleteProjectBtn")}
            </button>
          </div>

          {/* Inline FTS5 Search */}
          <div className="flex shrink-0 items-center gap-1.5">
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleSearch();
              }}
              placeholder={t("ftsPlaceholder")}
              className="w-40 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
            />
            <button
              onClick={() => void handleSearch()}
              className="flex shrink-0 items-center gap-1 whitespace-nowrap rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Search className="h-3.5 w-3.5" /> {t("search")}
            </button>
          </div>

          {/* B6: Active Local Services Header Badge & Popover */}
          <div className="relative shrink-0">
            <button
              type="button"
              data-testid="running-services-badge"
              onClick={() => {
                setServicesPopoverOpen((prev) => !prev);
                void loadRunningServices();
              }}
              className={`flex items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                runningServices.length > 0
                  ? "border-emerald-300 bg-emerald-50 text-emerald-800 hover:bg-emerald-100"
                  : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  runningServices.length > 0 ? "bg-emerald-500" : "bg-slate-300"
                }`}
              />
              <Server className="h-3.5 w-3.5" />
              {t("runningServicesBadge", { count: runningServices.length })}
            </button>

            {servicesPopoverOpen && (
              <div
                data-testid="running-services-popover"
                className="absolute right-0 z-40 mt-2 w-80 rounded-xl border border-slate-200 bg-white p-3 text-xs shadow-xl"
              >
                <div className="mb-2 flex items-center justify-between border-b border-slate-100 pb-2">
                  <span className="font-semibold text-slate-800">
                    {t("runningServicesPopoverTitle", { count: runningServices.length })}
                  </span>
                  <div className="flex items-center gap-1.5">
                    {runningServices.length > 0 && (
                      <button
                        type="button"
                        data-testid="running-services-stop-all-btn"
                        disabled={stoppingAllServices}
                        onClick={() => void handleStopAllRunningServices()}
                        className="flex items-center gap-1 rounded-md bg-rose-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-rose-700 disabled:opacity-50"
                      >
                        <Square className="h-3 w-3" />
                        {stoppingAllServices
                          ? t("runningServicesStopping")
                          : t("runningServicesStopAllBtn")}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setServicesPopoverOpen(false)}
                      className="rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                      aria-label={t("close")}
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                {runningServices.length === 0 ? (
                  <p className="py-2 text-slate-500">{t("runningServicesEmpty")}</p>
                ) : (
                  <div className="max-h-56 space-y-1.5 overflow-y-auto">
                    {runningServices.map((svc) => (
                      <div
                        key={`${svc.project_id}::${svc.service_id}`}
                        className="rounded-lg border border-slate-100 bg-slate-50 px-2.5 py-1.5"
                      >
                        <div className="flex items-center justify-between font-medium text-slate-800">
                          <span className="truncate">
                            {svc.project_name} / <code>{svc.service_id}</code>
                          </span>
                          {svc.port && (
                            <span className="font-mono text-[10px] text-emerald-700">
                              :{svc.port}
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 flex flex-wrap gap-2 font-mono text-[10px] text-slate-500">
                          {svc.pid && <span>PID {svc.pid}</span>}
                          {svc.preview_proxy_url && (
                            <span className="truncate text-indigo-700">
                              {svc.preview_proxy_url}
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          <button
            onClick={() => void loadDiagnostics()}
            disabled={loading}
            className="flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("refreshDoctor")}
          </button>
        </header>

        {/* A5: Owner Supervisor Banner (error / recovering / safe_mode / ownerError) */}
        {(ownerError ||
          (ownerStatus &&
            (ownerStatus.state === "error" ||
              ownerStatus.state === "recovering" ||
              ownerStatus.safe_mode))) && (
          <div
            data-testid="owner-supervisor-banner"
            className={`flex flex-wrap items-center justify-between gap-2 border-b px-6 py-2.5 text-xs ${
              ownerStatus?.state === "error" || ownerError
                ? "border-rose-200 bg-rose-50 text-rose-900"
                : "border-amber-200 bg-amber-50 text-amber-950"
            }`}
          >
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex flex-wrap items-center gap-2 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>
                  {ownerStatus?.state === "error"
                    ? t("ownerSupervisorErrorTitle")
                    : ownerStatus?.state === "recovering"
                      ? t("ownerSupervisorRecoveringTitle")
                      : ownerStatus?.safe_mode
                        ? t("ownerSupervisorSafeModeTitle")
                        : ownerError}
                </span>
                {ownerStatus && (
                  <span className="rounded bg-white/80 px-1.5 py-0.5 font-mono text-[10px]">
                    {t("ownerSupervisorRestartsMeta", {
                      count: ownerStatus.recent_restarts,
                      max: ownerStatus.max_restarts_per_window,
                    })}
                  </span>
                )}
              </div>
              {(ownerStatus?.last_error || ownerError) && (
                <div data-testid="owner-error-banner" className="break-all text-[11px] opacity-90">
                  {ownerStatus?.last_error ?? ownerError}
                </div>
              )}
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-1.5">
              <button
                type="button"
                data-testid="owner-restart-btn"
                disabled={restartingOwner}
                onClick={() => void handleRestartOwner(false)}
                className="rounded-lg bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {restartingOwner ? t("ownerRestartingEllipsis") : t("ownerRestartBtn")}
              </button>
              <button
                type="button"
                data-testid="owner-restart-safe-btn"
                disabled={restartingOwner}
                onClick={() => void handleRestartOwner(true)}
                className="rounded-lg border border-amber-400 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-50"
              >
                {t("ownerRestartSafeBtn")}
              </button>
              <button
                type="button"
                data-testid="owner-fallback-diag-btn"
                disabled={exportingFallbackDiag}
                onClick={() => void handleExportFallbackDiagnostics()}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                {t("ownerFallbackDiagBtn")}
              </button>
            </div>
          </div>
        )}

        {/* B3: Untrusted External-Origin Project Banner */}
        {activeProject && activeProject.exec_trusted_by_human === false && (
          <div
            data-testid="untrusted-project-banner"
            className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-300 bg-amber-50 px-6 py-2.5 text-xs text-amber-950"
          >
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-1.5 font-semibold text-amber-900">
                <ShieldAlert className="h-4 w-4 shrink-0 text-amber-600" />
                <span>{t("untrustedProjectBannerTitle")}</span>
              </div>
              <p className="text-[11px] text-amber-900">
                {t("untrustedProjectBannerDesc", {
                  origin: activeProject.origin ?? "external",
                })}
              </p>
            </div>
            <button
              type="button"
              data-testid="trust-project-btn"
              onClick={() => setTrustModalOpen(true)}
              className="shrink-0 rounded-lg bg-amber-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-amber-700"
            >
              {t("trustProjectBtn")}
            </button>
          </div>
        )}

        {searchHits && (
          <div className="border-b border-slate-200 bg-amber-50/70 px-6 py-2.5 text-xs">
            <div className="mb-1.5 flex items-center justify-between font-semibold text-slate-700">
              <span>
                {t("ftsResultsTitle")} ({searchHits.length})
              </span>
              <button
                onClick={() => setSearchHits(null)}
                className="flex items-center gap-0.5 text-slate-500 hover:text-slate-800"
              >
                <X className="h-3.5 w-3.5" /> {t("close")}
              </button>
            </div>
            {searchHits.length === 0 ? (
              <p className="text-slate-500">{t("ftsNoHits")}</p>
            ) : (
              <div className="grid grid-cols-1 gap-1.5 md:grid-cols-2">
                {searchHits.slice(0, 6).map((hit, idx) => (
                  <div
                    key={`${hit.item_id}-${idx}`}
                    className="rounded-lg border border-amber-200 bg-white px-2.5 py-1.5"
                  >
                    <div className="font-semibold text-slate-800">
                      <span className="mr-1.5 rounded bg-slate-100 px-1 py-0.5 font-mono text-[10px] text-slate-600">
                        {hit.kind} · {hit.item_id}
                      </span>
                      {hit.title}
                    </div>
                    <div className="mt-0.5 truncate text-[11px] text-slate-500">{hit.snippet}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        <div className="flex-1 overflow-y-auto p-6">
          {activeView === "charter" && (
            <OverviewTab
              projectDir={projectDir}
              refreshToken={refreshToken}
              profileInfo={profileInfo}
              onSelectProjectDir={setProjectDir}
              onProjectsChanged={() => void loadProjects()}
              onProfileChanged={() => void refreshProfileInfo()}
              onNavigate={setActiveView}
              hwReport={hwReport}
            />
          )}
          {activeView === "board" && (
            <BoardTab projectDir={projectDir} refreshToken={refreshToken} />
          )}
          {activeView === "preview" && (
            <TestingTab projectDir={projectDir} refreshToken={refreshToken} />
          )}
          {activeView === "issues" && (
            <IssuesAgentsTab projectDir={projectDir} refreshToken={refreshToken} />
          )}
          {activeView === "safety" && (
            <WorkspaceSafetyTab
              projectDir={projectDir}
              refreshToken={refreshToken}
              profileInfo={profileInfo}
              onSelectProjectDir={setProjectDir}
              onProjectsChanged={() => void loadProjects()}
            />
          )}
          {activeView === "collab" && (
            <CloudCollabTab
              projectDir={projectDir}
              refreshToken={refreshToken}
              profileInfo={profileInfo}
              onProjectsChanged={() => void loadProjects()}
            />
          )}
          {activeView === "delivery" && (
            <DeliveryTab projectDir={projectDir} refreshToken={refreshToken} />
          )}
        </div>
      </main>

      {deleteModalOpen && activeProject && (
        <div
          data-testid="project-delete-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-rose-100 text-rose-700">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-amber-700">
                    {t("confirmL3GateBadge")}
                  </div>
                  <h3 className="text-base font-bold text-slate-900">
                    {t("deleteProjectTitle")}
                  </h3>
                </div>
              </div>
              <button
                onClick={() => setDeleteModalOpen(false)}
                disabled={deletingProject}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                aria-label={t("deleteProjectCancelBtn")}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="mt-3 text-xs leading-relaxed text-slate-600">
              {t("deleteProjectDesc")}
            </p>

            <div className="mt-3 space-y-1 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
              <div className="font-semibold text-slate-900">{activeProject.name}</div>
              <div className="break-all font-mono text-[11px] text-slate-600">
                {activeProject.root_path}
              </div>
            </div>

            <label className="mt-3 flex cursor-pointer items-start gap-2 rounded-xl border border-rose-200 bg-rose-50/70 px-3 py-2.5 text-xs text-rose-900">
              <input
                type="checkbox"
                data-testid="project-delete-purge-checkbox"
                checked={purgeFiles}
                onChange={(e) => setPurgeFiles(e.target.checked)}
                disabled={deletingProject}
                className="mt-0.5 rounded border-rose-300 text-rose-600 focus:ring-rose-500"
              />
              <span className="font-medium">{t("deleteProjectPurgeLabel")}</span>
            </label>

            {deleteError && (
              <div className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                {deleteError}
              </div>
            )}

            <div className="mt-5 flex items-center justify-end gap-2 text-xs">
              <button
                data-testid="project-delete-cancel-btn"
                onClick={() => setDeleteModalOpen(false)}
                disabled={deletingProject}
                className="rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                {t("deleteProjectCancelBtn")}
              </button>
              <button
                data-testid="project-delete-confirm-btn"
                onClick={() => void handleConfirmDeleteProject()}
                disabled={deletingProject}
                className="rounded-lg bg-rose-600 px-4 py-2 font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {deletingProject ? "..." : t("deleteProjectConfirmBtn")}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* K30 / B5: Cloud Auth Callback & DeepLink Human Confirmation Modal (Zero Silent Login) */}
      <ConfirmL3Modal
        open={pendingAuthConfirm !== null}
        title={t("cloudAuthConfirmTitle")}
        description={t("cloudAuthConfirmDesc")}
        targetSummary={
          pendingAuthConfirm
            ? `${t("cloudAuthTargetApiLabel")}: ${pendingAuthConfirm.apiUrl}${
                pendingAuthConfirm.email ? ` · ${pendingAuthConfirm.email}` : ""
              }`
            : undefined
        }
        confirmLabel={t("cloudAuthConfirmBtn")}
        danger={
          pendingAuthConfirm
            ? !isOfficialCloudApiUrl(pendingAuthConfirm.apiUrl) ||
              pendingAuthConfirm.source === "deeplink_legacy"
            : false
        }
        busy={authConfirmBusy}
        confirmDisabled={
          pendingAuthConfirm
            ? !isOfficialCloudApiUrl(pendingAuthConfirm.apiUrl) && !authNonOfficialConfirmed
            : true
        }
        onCancel={() => {
          setPendingAuthConfirm(null);
          setAuthConfirmError(null);
        }}
        onConfirm={() => void handleConfirmCloudAuth()}
      >
        {pendingAuthConfirm && (
          <div className="space-y-2 text-xs">
            <div className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] text-slate-700">
              {pendingAuthConfirm.source === "loopback"
                ? t("cloudAuthSourceLoopback")
                : pendingAuthConfirm.source === "deeplink_code"
                  ? t("cloudAuthSourceDeeplinkCode")
                  : t("cloudAuthSourceDeeplinkLegacy")}
            </div>

            {!isOfficialCloudApiUrl(pendingAuthConfirm.apiUrl) && (
              <div
                data-testid="cloud-auth-nonofficial-warning"
                className="space-y-2 rounded-xl border border-rose-300 bg-rose-50 p-2.5 text-[11px] text-rose-900"
              >
                <div className="flex items-start gap-1.5 font-semibold">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                  <span>{t("cloudAuthNonOfficialWarn")}</span>
                </div>
                <label className="flex cursor-pointer items-start gap-2 font-medium">
                  <input
                    type="checkbox"
                    data-testid="cloud-auth-nonofficial-checkbox"
                    checked={authNonOfficialConfirmed}
                    onChange={(e) => setAuthNonOfficialConfirmed(e.target.checked)}
                    className="mt-0.5 rounded border-rose-300 text-rose-600"
                  />
                  <span>{t("cloudAuthNonOfficialCheckbox")}</span>
                </label>
              </div>
            )}

            {pendingAuthConfirm.existingAccountEmail && (
              <div
                data-testid="cloud-auth-replace-warning"
                className="rounded-xl border border-amber-300 bg-amber-50 px-2.5 py-2 text-[11px] font-medium text-amber-950"
              >
                {t("cloudAuthReplaceAccountWarn", {
                  email: pendingAuthConfirm.existingAccountEmail,
                })}
              </div>
            )}

            {pendingAuthConfirm.source === "deeplink_legacy" && (
              <div className="rounded-xl border border-amber-200 bg-amber-50/70 px-2.5 py-1.5 text-[11px] text-amber-900">
                {t("cloudAuthLegacyTokenWarn")}
              </div>
            )}

            {authConfirmError && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800">
                {authConfirmError}
              </div>
            )}
          </div>
        )}
      </ConfirmL3Modal>

      {/* B3: Trust External Project Confirmation Modal */}
      <ConfirmL3Modal
        open={trustModalOpen && activeProject !== null}
        title={t("trustProjectConfirmTitle")}
        description={t("trustProjectConfirmDesc")}
        targetSummary={
          activeProject
            ? `${activeProject.name} (${activeProject.origin ?? "external"}) · ${activeProject.root_path}`
            : undefined
        }
        confirmLabel={t("trustProjectBtn")}
        busy={trustBusy}
        onCancel={() => setTrustModalOpen(false)}
        onConfirm={() => void handleConfirmTrustProject()}
      />
    </div>
  );
}
