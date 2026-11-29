import { useEffect, useState } from "react";
import {
  Activity,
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
  ShieldCheck,
  Terminal,
  Wrench,
  X,
} from "lucide-react";
import type { HardwareReport_Serialize, ProfileRuntimeInfo } from "./bindings";
import { useI18n } from "./i18n";
import {
  dispatch,
  getProfileInfo,
  pickDirectory,
  runHardwareDoctor,
  subscribeBusEvents,
  subscribeDeeplinkAuth,
  watchProject,
  type DiagnosticBundleReportDto,
  type IndexedProjectDto,
  type SearchHitDto,
} from "./services/bridge";
import OverviewTab from "./components/OverviewTab";
import BoardTab from "./components/BoardTab";
import TestingTab from "./components/TestingTab";
import IssuesAgentsTab from "./components/IssuesAgentsTab";
import DeliveryTab from "./components/DeliveryTab";
import WorkspaceSafetyTab from "./components/WorkspaceSafetyTab";
import CloudCollabTab from "./components/CloudCollabTab";

type ViewId = "charter" | "board" | "preview" | "issues" | "safety" | "collab" | "delivery";

export default function App() {
  const { locale, toggleLocale, t } = useI18n();
  const [activeView, setActiveView] = useState<ViewId>("charter");
  const [projectDir, setProjectDir] = useState<string>("");
  const [profileInfo, setProfileInfo] = useState<ProfileRuntimeInfo | null>(null);
  const [hwReport, setHwReport] = useState<HardwareReport_Serialize | null>(null);
  const [projects, setProjects] = useState<IndexedProjectDto[]>([]);
  const [refreshToken, setRefreshToken] = useState(0);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchHits, setSearchHits] = useState<SearchHitDto[] | null>(null);
  const [lastBusEvent, setLastBusEvent] = useState<string | null>(null);
  const [diagMessage, setDiagMessage] = useState<string | null>(null);
  const [exportingDiag, setExportingDiag] = useState(false);
  const [loading, setLoading] = useState(false);

  const views: Array<{ id: ViewId; label: string; icon: typeof Layers }> = [
    { id: "charter", label: t("navCharter"), icon: Layers },
    { id: "board", label: t("navBoard"), icon: Kanban },
    { id: "preview", label: t("navPreview"), icon: Terminal },
    { id: "issues", label: t("navIssues"), icon: Wrench },
    { id: "safety", label: t("navSafety"), icon: ShieldCheck },
    { id: "collab", label: t("navCollab"), icon: Cloud },
    { id: "delivery", label: t("navDelivery"), icon: PackageCheck },
  ];

  const loadProjects = async () => {
    const res = await dispatch(null, { command: "project_list" });
    if (res.ok && res.data && typeof res.data === "object" && "projects" in res.data) {
      setProjects((res.data as { projects: IndexedProjectDto[] }).projects);
    }
  };

  const loadDiagnostics = async () => {
    setLoading(true);
    try {
      const [pInfo, hw] = await Promise.all([getProfileInfo(), runHardwareDoctor(), loadProjects()]);
      setProfileInfo(pInfo);
      if (hw) setHwReport(hw);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDiagnostics();
    let unlistenBus: (() => void) | undefined;
    let unlistenDeep: (() => void) | undefined;

    void subscribeBusEvents((evt) => {
      setLastBusEvent(`${evt.event}: ${evt.detail}`);
      setRefreshToken((n) => n + 1);
      void loadProjects();
    }).then((fn) => {
      unlistenBus = fn;
    });

    void subscribeDeeplinkAuth(async (payload) => {
      const res = await dispatch(null, {
        command: "cloud_login",
        params: {
          api_base_url: payload.api_url,
          email: payload.email,
          access_token: payload.token,
        },
      });
      if (res.ok) {
        setDiagMessage(`DeepLink ${payload.email}`);
        setRefreshToken((n) => n + 1);
        setActiveView("collab");
      }
    }).then((fn) => {
      unlistenDeep = fn;
    });

    return () => {
      if (unlistenBus) unlistenBus();
      if (unlistenDeep) unlistenDeep();
    };
  }, []);

  useEffect(() => {
    if (projectDir.trim()) {
      void watchProject(projectDir);
    }
  }, [projectDir]);

  const handleBrowseProject = async () => {
    const picked = await pickDirectory();
    if (picked) {
      setProjectDir(picked);
    }
  };

  const handleExportDiagnostics = async () => {
    setExportingDiag(true);
    try {
      const logsDir = profileInfo?.logs_dir ?? "/tmp";
      const outPath = `${logsDir}/wpmmcc-diagnostics-${Date.now()}.tar.gz`;
      const res = await dispatch(projectDir.trim() || null, {
        command: "diagnostics_export",
        params: { output_path: outPath },
      });
      if (res.ok && res.data) {
        const rep = res.data as DiagnosticBundleReportDto;
        setDiagMessage(
          `OK (${rep.files_included.length} files, ${rep.redacted_entries} redacted): ${rep.output_path}`
        );
      } else {
        setDiagMessage(res.error?.message ?? "Export failed");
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
            {locale === "zh" ? "EN" : "中文"}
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
                    projectDir === p.root_path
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
              <Activity className="h-3.5 w-3.5 text-emerald-600" /> Profile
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
            <div className="break-all text-[10px] text-emerald-800">{diagMessage}</div>
          )}
        </div>
      </aside>

      <main className="flex flex-1 flex-col overflow-hidden">
        <header className="flex h-14 items-center justify-between gap-3 border-b border-slate-200 bg-white px-6">
          <div className="flex flex-1 items-center gap-2">
            <span className="text-xs font-medium text-slate-500">{t("currentProjectDir")}</span>
            <input
              value={projectDir}
              onChange={(e) => setProjectDir(e.target.value)}
              placeholder={t("projectDirPlaceholder")}
              className="w-64 rounded-lg border border-slate-200 px-2.5 py-1 font-mono text-xs"
            />
            <button
              onClick={() => void handleBrowseProject()}
              className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <FolderOpen className="h-3.5 w-3.5" /> {t("browse")}
            </button>
          </div>

          {/* Inline FTS5 Search */}
          <div className="flex items-center gap-1.5">
            <input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleSearch();
              }}
              placeholder={t("ftsPlaceholder")}
              className="w-48 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
            />
            <button
              onClick={() => void handleSearch()}
              className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Search className="h-3.5 w-3.5" /> {t("search")}
            </button>
          </div>

          <button
            onClick={() => void loadDiagnostics()}
            disabled={loading}
            className="flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("refreshDoctor")}
          </button>
        </header>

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
              onSelectProjectDir={setProjectDir}
              onProjectsChanged={() => void loadProjects()}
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
              onSelectProjectDir={setProjectDir}
              onProjectsChanged={() => void loadProjects()}
            />
          )}
          {activeView === "collab" && (
            <CloudCollabTab
              projectDir={projectDir}
              refreshToken={refreshToken}
              onProjectsChanged={() => void loadProjects()}
            />
          )}
          {activeView === "delivery" && <DeliveryTab projectDir={projectDir} />}
        </div>
      </main>
    </div>
  );
}
