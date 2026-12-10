import { useEffect, useState } from "react";
import { AlertTriangle, ShieldAlert, X } from "lucide-react";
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
  listPendingL3CliRequests,
  pickDirectory,
  restartOwner,
  runHardwareDoctor,
  subscribeBusEvents,
  subscribeCloudAuthCallback,
  subscribeDeeplinkAuth,
  subscribeOwnerStatus,
  syncMirrorPresetFromBackend,
  syncOfficialRegistry,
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
  type SetupCheckReportDto,
  type WizardTemplatePrefill,
} from "./services/bridge";
import OverviewTab from "./components/OverviewTab";
import ConfirmL3Modal from "./components/ConfirmL3Modal";
import {
  type GlobalViewId,
  type PaletteItem,
  type ProjectViewId,
  type ShellLocation,
} from "./shell/navigation";
import AppChrome from "./shell/AppChrome";
import GlobalSidePanel from "./shell/GlobalSidePanel";
import ProjectMenuRail from "./shell/ProjectMenuRail";
import TopBar from "./shell/TopBar";
import CommandPalette from "./shell/CommandPalette";
import HomeView from "./views/HomeView";
import TemplatesView from "./views/TemplatesView";
import SkillsView from "./views/SkillsView";
import MachineView, { type MachineSubTab } from "./views/MachineView";
import ContainersView from "./views/ContainersView";
import ServersView from "./views/ServersView";
import AgentsView from "./views/AgentsView";
import CliView from "./views/CliView";
import AccountView from "./views/AccountView";
import SettingsView from "./views/SettingsView";
import ProjectViews from "./views/ProjectViews";
import { joinOsPath } from "./utils/paths";

const PURE_READ_COMMAND_IDS = new Set([
  "hw.doctor",
  "hw.setup_check",
  "host.profile.get",
  "host.fit.policy.get",
  "host.fit.evaluate",
  "skill.catalog",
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
  "p2p.env_check",
  "p2p.sync.diff",
  "runtime.catalog.list",
  "template.catalog.official",
  "hw.serial.list",
  "hw.serial.read",
  "worktree.list",
  "cloud.templates.list",
  "cloud.template.preview",
  "cloud.shared_projects.list",
  "p2p.sync.inbox",
  "audit.log.list",
  "agent.run.list",
  "env.services.running",
  "agent.adapter.preview",
  "schemas.export",
  "container.capabilities.list",
  "container.images.list",
  "container.rules.synthesize",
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
  if (
    evt.event === "hw.storage_migrated" ||
    evt.event === "hw.docker.assisted" ||
    evt.event === "container.images.pruned" ||
    evt.event === "runtime.installed" ||
    evt.event === "registry.refreshed" ||
    evt.event === "mirror.preset_changed"
  ) {
    actions.refreshProfileInfo?.();
  }
  if (!shouldRefreshOnBusEvent(evt)) {
    return;
  }
  actions.loadProjects();
  actions.loadRunningServices?.();
  actions.bumpRefreshToken();
}

export type ViewId = ProjectViewId;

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
  const [location, setLocation] = useState<ShellLocation>({ kind: "global", view: "home" });
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardPrefill, setWizardPrefill] = useState<WizardTemplatePrefill | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [l3PendingCount, setL3PendingCount] = useState(0);
  const [projectL3PendingCount, setProjectL3PendingCount] = useState(0);
  const [cloudLoggedIn, setCloudLoggedIn] = useState(false);
  const [openIssuesCount, setOpenIssuesCount] = useState(0);
  const [projectDir, setProjectDir] = useState<string>("");
  const [profileInfo, setProfileInfo] = useState<ProfileRuntimeInfo | null>(null);
  const [hwReport, setHwReport] = useState<HardwareReport_Serialize | null>(null);
  const [setupCheck, setSetupCheck] = useState<SetupCheckReportDto | null>(null);
  const [setupCheckLoading, setSetupCheckLoading] = useState(false);
  const [mirrorProbing, setMirrorProbing] = useState(false);
  const [machineTab, setMachineTab] = useState<MachineSubTab>("hardware");
  const [projects, setProjects] = useState<IndexedProjectDto[]>([]);
  const [refreshToken, setRefreshToken] = useState(0);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchHits, setSearchHits] = useState<SearchHitDto[] | null>(null);
  const [searchAttempted, setSearchAttempted] = useState(false);
  const [lastBusEvent, setLastBusEvent] = useState<string | null>(null);
  const [ownerError, setOwnerError] = useState<string | null>(null);
  const [ownerStatus, setOwnerStatus] = useState<OwnerStatusDto | null>(null);
  const [restartingOwner, setRestartingOwner] = useState(false);
  const [exportingFallbackDiag, setExportingFallbackDiag] = useState(false);
  const [runningServices, setRunningServices] = useState<RunningServiceSummaryDto[]>([]);
  const [stoppingAllServices, setStoppingAllServices] = useState(false);
  const [servicesNotice, setServicesNotice] = useState<string | null>(null);
  const [servicesError, setServicesError] = useState<string | null>(null);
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
  const [deleteTarget, setDeleteTarget] = useState<IndexedProjectDto | null>(null);
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [purgeFiles, setPurgeFiles] = useState(false);
  const [deleteVolumes, setDeleteVolumes] = useState(false);
  const [deletingProject, setDeletingProject] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  void reindexing;
  void loading;

  const normalizedProjectDir = normalizeProjectPath(projectDir);
  const activeProject = normalizedProjectDir
    ? projects.find((p) => normalizeProjectPath(p.root_path) === normalizedProjectDir) ?? null
    : null;
  const projectToDelete = deleteTarget ?? activeProject;

  const openProjectDir = (dir: string, view: ProjectViewId = "overview") => {
    setProjectDir(dir);
    setSearchHits(null);
    setSearchAttempted(false);
    setLocation({ kind: "project", view });
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    let cancelled = false;
    const loadShellBadges = async () => {
      try {
        const [reqs, sesRes] = await Promise.all([
          listPendingL3CliRequests().catch(() => []),
          dispatch(null, { command: "cloud_session_status" }).catch(() => null),
        ]);
        if (cancelled) return;
        const allReqs = Array.isArray(reqs) ? reqs : [];
        setL3PendingCount(allReqs.length);
        if (projectDir.trim()) {
          const norm = normalizeProjectPath(projectDir);
          // Match WorkspaceSafetyTab: include requests with empty project_dir
          // so the project rail badge covers the same queue the safety view shows.
          setProjectL3PendingCount(
            allReqs.filter((r) => {
              const dir = typeof r.project_dir === "string" ? r.project_dir.trim() : "";
              if (!dir) return true;
              return normalizeProjectPath(dir) === norm;
            }).length
          );
        } else {
          setProjectL3PendingCount(0);
        }
        if (sesRes && sesRes.ok && sesRes.data && typeof sesRes.data === "object") {
          setCloudLoggedIn(Boolean((sesRes.data as CloudSessionInfoDto).logged_in));
        }
        if (projectDir.trim()) {
          const issRes = await dispatch(projectDir, {
            command: "issue_list",
            params: {},
          }).catch(() => null);
          if (cancelled) return;
          if (issRes && issRes.ok && issRes.data && typeof issRes.data === "object" && "issues" in issRes.data) {
            const list = (issRes.data as { issues: Array<{ status: string }> }).issues;
            setOpenIssuesCount(
              Array.isArray(list) ? list.filter((i) => i.status !== "closed").length : 0
            );
          } else {
            setOpenIssuesCount(0);
          }
        } else {
          setOpenIssuesCount(0);
        }
      } catch {
        // ignore transient badge poll errors
      }
    };
    void loadShellBadges();
    return () => {
      cancelled = true;
    };
  }, [projectDir, refreshToken]);

  const loadSetupCheck = async (probeMirrors = false) => {
    if (probeMirrors) {
      setMirrorProbing(true);
    } else {
      setSetupCheckLoading(true);
    }
    try {
      const res = await dispatch(null, {
        command: "hw_setup_check",
        params: { probe_mirrors: probeMirrors },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        setSetupCheck(res.data as SetupCheckReportDto);
      }
    } catch {
      // ignore transient setup check failure
    } finally {
      if (probeMirrors) {
        setMirrorProbing(false);
      } else {
        setSetupCheckLoading(false);
      }
    }
  };

  const navigateSetupAction = (action: string) => {
    if (action === "machine:docker") {
      setMachineTab("docker");
      setLocation({ kind: "global", view: "machine" });
      return;
    }
    if (action === "machine:catalog") {
      setMachineTab("catalog");
      setLocation({ kind: "global", view: "machine" });
      return;
    }
    if (action === "machine:runtimes") {
      setMachineTab("runtimes");
      setLocation({ kind: "global", view: "machine" });
      return;
    }
    if (action === "agents") {
      setLocation({ kind: "global", view: "agents" });
      return;
    }
    setMachineTab("hardware");
    setLocation({ kind: "global", view: "machine" });
  };

  const refreshProfileInfo = async () => {
    try {
      const [fresh, freshHw] = await Promise.allSettled([
        getProfileInfo(),
        runHardwareDoctor(),
        loadSetupCheck(false),
      ]);
      if (fresh.status === "fulfilled") {
        setProfileInfo(fresh.value);
      }
      if (freshHw.status === "fulfilled" && freshHw.value) {
        setHwReport(freshHw.value);
      }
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
      setServicesError(res.advisory_warnings?.map((w) => w.message).join("; ") || null);
    } else {
      setServicesError(res.error?.message ?? t("ownerErrorBannerPrefix"));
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
        loadSetupCheck(false),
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
      if (!hasCode) {
        setDiagReport(null);
        setDiagMessage(t("cloudAuthLegacyTokenWarn"));
        return;
      }
      void openCloudAuthConfirmation({
        apiUrl: payload.api_url,
        code: (payload.code ?? "").trim(),
        codeVerifier: null,
        email: payload.email ?? "",
        token: "",
        source: "deeplink_code",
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

    void syncMirrorPresetFromBackend();
    const bgSyncTimer = window.setTimeout(() => {
      void syncOfficialRegistry(null, false)
        .then((res) => {
          if (res?.ok && res.data && typeof res.data === "object") {
            const updated = (res.data as { updated_assets?: unknown[] }).updated_assets;
            if (Array.isArray(updated) && updated.length > 0) {
              void refreshProfileInfo();
              setRefreshToken((n) => n + 1);
            }
          }
        })
        .catch(() => {});
    }, 2500);

    return () => {
      window.clearTimeout(bgSyncTimer);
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
    setServicesNotice(null);
    try {
      const res = await dispatch(null, { command: "running_services_stop_all" });
      if (res.ok) {
        setDiagReport(null);
        setServicesNotice(t("runningServicesStoppedMsg"));
        setDiagMessage(t("runningServicesStoppedMsg"));
      }
      await loadRunningServices();
      if (!res.ok) {
        const message = res.error?.message ?? t("ownerErrorBannerPrefix");
        setServicesError(message);
        setDiagMessage(message);
      }
      setRefreshToken((n) => n + 1);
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
          // IMP-06-NARROW: human trust confirm also releases quarantined auto-run hooks.
          release_quarantine: true,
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
      if (!pendingAuthConfirm.code) {
        setAuthConfirmError(t("cloudAuthLegacyTokenWarn"));
        return;
      }
      const res = await dispatch(null, {
        command: "cloud_auth_exchange_code",
        params: {
          api_base_url: pendingAuthConfirm.apiUrl,
          code: pendingAuthConfirm.code,
          code_verifier: pendingAuthConfirm.codeVerifier,
          device_name: "wpmmcc-desktop",
          allow_custom_api_url: isNonOfficial,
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
        setLocation({ kind: "global", view: "account" });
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
      openProjectDir(picked, "overview");
    }
  };

  const handleReindexProjects = async (targetDirOverride?: string) => {
    const targetDir = (targetDirOverride ?? projectDir).trim();
    const targetProj = targetDir
      ? projects.find((p) => normalizeProjectPath(p.root_path) === normalizeProjectPath(targetDir)) ?? activeProject
      : activeProject;
    setReindexing(true);
    try {
      const res = await dispatch(targetDir || null, {
        command: "project_reindex",
      });
      await loadProjects();
      if (res.ok) {
        setDiagReport(null);
        const suffix = targetProj ? `: ${targetProj.name}` : "";
        setDiagMessage(`${t("reindexProjectsDone")}${suffix}`);
      } else {
        setDiagReport(null);
        setDiagMessage(res.error?.message ?? t("diagReindexFailed"));
      }
    } finally {
      setReindexing(false);
    }
  };

  const handleOpenDeleteModal = (proj?: IndexedProjectDto) => {
    const target = proj ?? activeProject;
    if (!target) return;
    setDeleteTarget(target);
    setPurgeFiles(false);
    setDeleteVolumes(false);
    setDeleteError(null);
    setDeleteModalOpen(true);
  };

  const handleConfirmDeleteProject = async () => {
    if (!projectToDelete) return;
    setDeletingProject(true);
    setDeleteError(null);
    try {
      const targetName = projectToDelete.name;
      const targetPath = projectToDelete.root_path;
      const shouldPurge = purgeFiles;
      const shouldDeleteVolumes = deleteVolumes;
      const res = await dispatch(targetPath, {
        command: "project_delete",
        params: {
          project_id: projectToDelete.project_id,
          purge_files: shouldPurge,
          delete_volumes: shouldDeleteVolumes,
        },
      });
      if (res.ok) {
        const deletedCurrent =
          normalizeProjectPath(targetPath) === normalizeProjectPath(projectDir);
        if (deletedCurrent) {
          setProjectDir("");
          setLocation({ kind: "global", view: "home" });
        }
        setDeleteTarget(null);
        setDeleteModalOpen(false);
        setPurgeFiles(false);
        setDeleteVolumes(false);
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
      setSearchAttempted(false);
      return;
    }
    setSearchAttempted(true);
    const res = await dispatch(projectDir.trim() || null, {
      command: "project_search",
      params: { query: q },
    });
    if (res.ok && res.data && typeof res.data === "object" && "hits" in res.data) {
      setSearchHits((res.data as { hits: SearchHitDto[] }).hits);
    } else {
      setSearchHits([]);
    }
  };

  const handleExecutePaletteItem = (item: PaletteItem) => {
    switch (item.action.kind) {
      case "global":
        setLocation({ kind: "global", view: item.action.view });
        break;
      case "project_view":
        setLocation({ kind: "project", view: item.action.view });
        break;
      case "select_project":
        openProjectDir(item.action.projectDir, "overview");
        break;
      case "open_wizard":
        setWizardOpen(true);
        break;
      case "refresh_doctor":
        void loadDiagnostics();
        break;
      case "toggle_locale":
        toggleLocale();
        break;
    }
  };

  const ownerDegraded = Boolean(
    ownerError ||
      (ownerStatus &&
        (ownerStatus.state === "error" ||
          ownerStatus.state === "recovering" ||
          ownerStatus.safe_mode))
  );
  const ownerStatusReason = ownerError ?? ownerStatus?.last_error ?? ownerStatus?.state ?? null;

  return (
    <>
      <AppChrome
        activeGlobal={location.kind === "global" ? location.view : null}
        inProjectWorkspace={location.kind === "project"}
        l3PendingCount={l3PendingCount}
        openIssuesCount={openIssuesCount}
        cloudLoggedIn={cloudLoggedIn}
        runningServicesCount={runningServices.length}
        ownerDegraded={ownerDegraded}
        ownerStatusReason={ownerStatusReason}
        profileLabel={profileInfo?.profile_name ?? ""}
        lastBusEvent={lastBusEvent}
        onSelectGlobal={(view: GlobalViewId) => setLocation({ kind: "global", view })}
        onOpenL3Queue={() => {
          if (location.kind === "project" && projectDir.trim()) {
            setLocation({ kind: "project", view: "safety" });
            return;
          }
          setLocation({ kind: "global", view: "home" });
        }}
        onToggleRunningServices={() => setLocation({ kind: "global", view: "containers" })}
        onToggleLocale={toggleLocale}
        sidePanel={
          location.kind === "global" ? (
            <GlobalSidePanel
              activeGlobal={location.view}
              projects={projects}
              activeProjectDir={projectDir}
              onSelectProject={(dir) => openProjectDir(dir, "overview")}
              onOpenWizard={() => setWizardOpen(true)}
              onAddExisting={() => void handleBrowseProject()}
              onRefresh={() => void loadDiagnostics()}
              onReindexProject={(dir) => void handleReindexProjects(dir)}
              onDeleteProject={(proj) => handleOpenDeleteModal(proj)}
            />
          ) : (
            <ProjectMenuRail
              activeProject={activeProject}
              projectDir={projectDir}
              projects={projects}
              activeView={location.view}
              openIssuesCount={openIssuesCount}
              l3PendingCount={projectL3PendingCount}
              runningServicesCount={
                activeProject
                  ? runningServices.filter((s) => s.project_id === activeProject.project_id)
                      .length
                  : 0
              }
              onBackToHome={() => setLocation({ kind: "global", view: "home" })}
              onSelectProject={(dir) => openProjectDir(dir, "overview")}
              onSelectView={(view) => setLocation({ kind: "project", view })}
              onReindexProject={(dir) => void handleReindexProjects(dir)}
              onDeleteProject={(proj) => handleOpenDeleteModal(proj)}
            />
          )
        }
        topBar={
          <TopBar
            location={location}
            activeProject={activeProject}
            projectDir={projectDir}
            searchQuery={searchQuery}
            onSearchQueryChange={(q) => {
              setSearchQuery(q);
              if (!q.trim()) {
                setSearchHits(null);
                setSearchAttempted(false);
              }
            }}
            onSearch={() => void handleSearch()}
            onOpenTimeMachine={() => setLocation({ kind: "project", view: "safety" })}
            onNavigateProjectView={(view) => setLocation({ kind: "project", view })}
            onOpenWizard={() => setWizardOpen(true)}
            onRefreshDoctor={() => void loadDiagnostics()}
            onOpenPalette={() => setPaletteOpen(true)}
          />
        }
        topBanners={
          <>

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
        {location.kind === "project" && activeProject && activeProject.exec_trusted_by_human === false && (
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

        {diagMessage && (
          <div
            data-testid="diag-message"
            className="flex items-center justify-between gap-2 border-b border-emerald-200 bg-emerald-50/90 px-4 py-1.5 text-xs text-emerald-900"
          >
            <span className="truncate">{diagMessage}</span>
            <button
              type="button"
              onClick={() => setDiagMessage(null)}
              aria-label={t("close")}
              className="rounded p-0.5 text-emerald-700 hover:bg-emerald-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
          </>
        }
      >
        {location.kind === "global" ? (
          <>
            {location.view === "home" && (
              <HomeView
                projects={projects}
                hasActiveProject={Boolean(projectDir.trim())}
                searchHits={searchHits ?? []}
                searchAttempted={searchAttempted}
                setupCheck={setupCheck}
                setupCheckLoading={setupCheckLoading}
                mirrorProbing={mirrorProbing}
                onRefreshSetupCheck={() => void loadSetupCheck(false)}
                onProbeMirrors={() => void loadSetupCheck(true)}
                onNavigateSetupAction={navigateSetupAction}
                onClearSearch={() => {
                  setSearchHits(null);
                  setSearchAttempted(false);
                }}
                onOpenProject={(dir) => openProjectDir(dir, "overview")}
                onOpenWizard={() => setWizardOpen(true)}
                onAddExisting={() => void handleBrowseProject()}
                onGoGlobal={(view) => setLocation({ kind: "global", view })}
                onOpenProjectSafety={() => setLocation({ kind: "project", view: "safety" })}
              />
            )}

            {location.view === "templates" && (
              <TemplatesView
                projectDir={projectDir}
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                onSelectProjectDir={(dir) => openProjectDir(dir, "overview")}
                onProjectsChanged={() => void loadProjects()}
                onOpenWizard={() => {
                  setWizardPrefill(null);
                  setWizardOpen(true);
                }}
                onUseTemplateInWizard={(prefill) => {
                  setWizardPrefill(prefill);
                  setWizardOpen(true);
                }}
                onNavigateToSafety={() => {
                  if (projectDir.trim()) {
                    setLocation({ kind: "project", view: "safety" });
                  }
                }}
              />
            )}

            {location.view === "skills" && (
              <SkillsView projectDir={projectDir} refreshToken={refreshToken} />
            )}

            {location.view === "machine" && (
              <MachineView
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                hwReport={hwReport}
                setupCheck={setupCheck}
                setupCheckLoading={setupCheckLoading}
                mirrorProbing={mirrorProbing}
                activeTab={machineTab}
                onTabChange={setMachineTab}
                onRefreshSetupCheck={() => void loadSetupCheck(false)}
                onProbeMirrors={() => void loadSetupCheck(true)}
                onNavigateSetupAction={navigateSetupAction}
                runningServices={runningServices}
                stoppingServices={stoppingAllServices}
                servicesNotice={servicesNotice}
                servicesError={servicesError}
                onStopAllServices={() => void handleStopAllRunningServices()}
                onSelectProjectDir={(dir) => openProjectDir(dir, "overview")}
                onProjectsChanged={() => void loadProjects()}
                onProfileChanged={() => void refreshProfileInfo()}
              />
            )}

            {location.view === "containers" && (
              <ContainersView
                runningServices={runningServices}
                stoppingServices={stoppingAllServices}
                servicesNotice={servicesNotice}
                servicesError={servicesError}
                onStopAllServices={() => void handleStopAllRunningServices()}
                onSelectProjectDir={(dir) => openProjectDir(dir, "environment")}
              />
            )}

            {location.view === "servers" && (
              <ServersView projectDir={projectDir} refreshToken={refreshToken} />
            )}

            {location.view === "agents" && (
              <AgentsView projectDir={projectDir} refreshToken={refreshToken} />
            )}

            {location.view === "cli" && <CliView />}

            {location.view === "account" && (
              <AccountView
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                onProjectsChanged={() => void loadProjects()}
              />
            )}

            {location.view === "settings" && (
              <SettingsView
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                ownerStatus={ownerStatus}
                ownerActionBusy={restartingOwner}
                diagBusy={exportingDiag}
                diagReport={diagReport}
                onRestartOwner={(safe) => void handleRestartOwner(safe)}
                onExportDiagnostics={() => void handleExportDiagnostics()}
                onSelectProjectDir={(dir) => openProjectDir(dir, "overview")}
                onProjectsChanged={() => void loadProjects()}
                renderDiagSummary={(rep) => <DiagnosticsExportSummary report={rep} />}
              />
            )}
          </>
        ) : (
          <ProjectViews
            view={location.view}
            projectDir={projectDir}
            activeProject={activeProject}
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            hwReport={hwReport}
            runningServices={runningServices}
            servicesError={servicesError}
            onSelectProjectDir={(dir) => openProjectDir(dir, "overview")}
            onProjectsChanged={() => void loadProjects()}
            onProfileChanged={() => void refreshProfileInfo()}
            onNavigateView={(view) => setLocation({ kind: "project", view })}
            onGoMachine={() => setLocation({ kind: "global", view: "machine" })}
            onGoGlobal={(view) => setLocation({ kind: "global", view })}
            onOpenWizard={() => setWizardOpen(true)}
            onOpenTrustModal={() => setTrustModalOpen(true)}
            onBackToHome={() => setLocation({ kind: "global", view: "home" })}
          />
        )}
      </AppChrome>

      <CommandPalette
        open={paletteOpen}
        hasActiveProject={Boolean(projectDir.trim())}
        projects={projects.map((p) => ({ root_path: p.root_path, name: p.name }))}
        onClose={() => setPaletteOpen(false)}
        onExecute={handleExecutePaletteItem}
      />

      {wizardOpen && (
        <div
          data-testid="wizard-modal"
          className="fixed inset-0 z-40 flex items-center justify-center bg-ink-950/50 p-4 backdrop-blur-[1px]"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) {
              setWizardOpen(false);
              setWizardPrefill(null);
            }
          }}
        >
          <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-ink-200 bg-white shadow-2xl animate-soft-in">
            <div className="flex items-center justify-between border-b border-ink-100 px-5 py-3.5">
              <div>
                <h3 className="text-sm font-semibold text-ink-900">
                  {t("shellWizardModalTitle")}
                </h3>
                <p className="mt-0.5 text-xs text-ink-500">{t("shellWizardModalSubtitle")}</p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setWizardOpen(false);
                  setWizardPrefill(null);
                }}
                aria-label={t("close")}
                className="rounded-lg p-1.5 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto p-5">
              <OverviewTab
                sections={["wizard"]}
                projectDir=""
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                hwReport={hwReport}
                wizardPrefill={wizardPrefill}
                onSelectProjectDir={(dir) => {
                  setWizardOpen(false);
                  setWizardPrefill(null);
                  openProjectDir(dir, "overview");
                }}
                onProjectsChanged={() => void loadProjects()}
                onProfileChanged={() => void refreshProfileInfo()}
              />
            </div>
          </div>
        </div>
      )}

      {deleteModalOpen && projectToDelete && (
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
              <div className="font-semibold text-slate-900">{projectToDelete.name}</div>
              <div className="break-all font-mono text-[11px] text-slate-600">
                {projectToDelete.root_path}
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

            <label className="mt-2 flex cursor-pointer items-start gap-2 rounded-xl border border-amber-200 bg-amber-50/70 px-3 py-2.5 text-xs text-amber-950">
              <input
                type="checkbox"
                data-testid="project-delete-volumes-checkbox"
                checked={deleteVolumes}
                onChange={(e) => setDeleteVolumes(e.target.checked)}
                disabled={deletingProject}
                className="mt-0.5 rounded border-amber-300 text-amber-700 focus:ring-amber-500"
              />
              <span className="font-medium">{t("deleteProjectVolumesLabel")}</span>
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
    </>
  );
}
