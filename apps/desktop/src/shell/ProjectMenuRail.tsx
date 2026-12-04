import { ArrowLeft, RefreshCw, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { useI18n } from "../i18n";
import type { IndexedProjectDto } from "../services/bridge";
import {
  PROJECT_VIEWS,
  projectModeLabelKey,
  projectProfileLabelKey,
  type ProjectViewId,
} from "./navigation";

interface Props {
  activeProject: IndexedProjectDto | null;
  projectDir: string;
  projects: readonly IndexedProjectDto[];
  activeView: ProjectViewId;
  openIssuesCount: number;
  l3PendingCount: number;
  runningServicesCount?: number;
  onBackToHome: () => void;
  onSelectProject: (dir: string) => void;
  onSelectView: (view: ProjectViewId) => void;
  onReindexProject: (dir: string) => void;
  onDeleteProject: (proj: IndexedProjectDto) => void;
}

export default function ProjectMenuRail({
  activeProject,
  projectDir,
  projects,
  activeView,
  openIssuesCount,
  l3PendingCount,
  runningServicesCount = 0,
  onBackToHome,
  onSelectProject,
  onSelectView,
  onReindexProject,
  onDeleteProject,
}: Props) {
  const { t } = useI18n();
  const displayName = activeProject?.name || projectDir || t("shellNoProjectSelected");
  const displayPath = activeProject?.root_path || projectDir;
  const trusted = activeProject?.exec_trusted_by_human !== false;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="border-b border-ink-100 px-3 py-2.5">
        <button
          type="button"
          data-testid="back-to-home-btn"
          onClick={onBackToHome}
          className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-xs font-medium text-ink-600 transition hover:bg-ink-100 hover:text-ink-900"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>{t("shellBackToHome")}</span>
        </button>

        <div className="mt-2 rounded-xl bg-ink-950 p-3 text-white animate-rail-slide">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="truncate text-xs font-semibold text-white">{displayName}</div>
              {displayPath && (
                <div className="mt-0.5 truncate font-mono text-[10px] text-ink-400">
                  {displayPath}
                </div>
              )}
            </div>
            {trusted ? (
              <ShieldCheck
                className="h-3.5 w-3.5 shrink-0 text-emerald-400"
                aria-label={t("shellTrustBadgeTrusted")}
              />
            ) : (
              <ShieldAlert
                className="h-3.5 w-3.5 shrink-0 text-amber-400"
                aria-label={t("shellTrustBadgeUntrusted")}
              />
            )}
          </div>

          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <span className="inline-flex items-center rounded-md bg-white/10 px-1.5 py-0.5 text-[10px] font-medium text-ink-100">
              {t(projectProfileLabelKey(activeProject?.profile))}
            </span>
            <span
              title={t("shellModeReadonlyHint")}
              className="inline-flex items-center rounded-md bg-accent/25 px-1.5 py-0.5 text-[10px] font-medium text-blue-200"
            >
              {t(projectModeLabelKey(activeProject?.mode))}
            </span>
          </div>

          {projects.length > 0 && (
            <div className="mt-2.5">
              <select
                aria-label={t("shellSwitchProject")}
                value={projectDir}
                onChange={(e) => {
                  if (e.target.value) onSelectProject(e.target.value);
                }}
                className="w-full rounded-lg border border-white/15 bg-white/10 px-2 py-1 text-[11px] text-white focus:border-blue-400 focus:outline-none"
              >
                {!projects.some((p) => p.root_path === projectDir) && (
                  <option value={projectDir} className="text-ink-900">
                    {projectDir || t("shellSwitchProjectPlaceholder")}
                  </option>
                )}
                {projects.map((p) => (
                  <option key={p.project_id} value={p.root_path} className="text-ink-900">
                    {p.name || p.root_path}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      </div>

      <nav
        aria-label={t("shellProjectMenuLabel")}
        className="min-h-0 flex-1 space-y-0.5 overflow-y-auto px-2.5 py-2.5"
      >
        {PROJECT_VIEWS.map((item) => {
          const Icon = item.icon;
          const active = activeView === item.id;
          const badge =
            item.id === "issues" && openIssuesCount > 0
              ? openIssuesCount
              : item.id === "safety" && l3PendingCount > 0
                ? l3PendingCount
                : (item.id === "environment" || item.id === "preview") &&
                    runningServicesCount > 0
                  ? runningServicesCount
                  : null;
          return (
            <button
              key={item.id}
              type="button"
              data-testid={`project-nav-${item.id}`}
              aria-current={active ? "page" : undefined}
              onClick={() => onSelectView(item.id)}
              className={`side-item ${
                active
                  ? "bg-accent-soft text-accent-strong font-semibold"
                  : "text-ink-600 hover:bg-ink-100 hover:text-ink-900"
              }`}
            >
              <Icon
                className={`h-4 w-4 shrink-0 ${active ? "text-accent" : "text-ink-400"}`}
              />
              <span data-label className="min-w-0 flex-1 truncate">
                {t(item.labelKey)}
              </span>
              {badge !== null && (
                <span
                  className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                    item.id === "safety"
                      ? "bg-amber-100 text-amber-800"
                      : item.id === "environment" || item.id === "preview"
                        ? "bg-emerald-100 text-emerald-800"
                        : "bg-rose-100 text-rose-700"
                  }`}
                >
                  {badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {projectDir.trim() && (
        <div className="flex items-center gap-1.5 border-t border-ink-100 px-3 py-2.5">
          <button
            type="button"
            data-testid="project-reindex-btn"
            onClick={() => onReindexProject(projectDir)}
            className="flex-1 inline-flex items-center justify-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1.5 text-[11px] font-medium text-ink-700 hover:bg-ink-50"
          >
            <RefreshCw className="h-3 w-3" />
            <span>{t("shellReindexBtn")}</span>
          </button>
          {activeProject && (
            <button
              type="button"
              data-testid="project-delete-btn"
              onClick={() => onDeleteProject(activeProject)}
              className="flex-1 inline-flex items-center justify-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2 py-1.5 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
            >
              <Trash2 className="h-3 w-3" />
              <span>{t("shellRemoveProjectBtn")}</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
}
