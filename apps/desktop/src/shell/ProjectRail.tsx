import { useState } from "react";
import { FolderOpen, FolderPlus, RefreshCw, Search, Trash2 } from "lucide-react";
import { useI18n } from "../i18n";
import type { IndexedProjectDto } from "../services/bridge";
import { projectProfileLabelKey } from "./navigation";

interface Props {
  projects: readonly IndexedProjectDto[];
  activeProjectDir: string;
  onSelectProject: (dir: string) => void;
  onOpenWizard: () => void;
  onAddExisting: () => void;
  onRefresh: () => void;
  onReindexProject: (dir: string) => void;
  onDeleteProject: (proj: IndexedProjectDto) => void;
}

export default function ProjectRail({
  projects,
  activeProjectDir,
  onSelectProject,
  onOpenWizard,
  onAddExisting,
  onRefresh,
  onReindexProject,
  onDeleteProject,
}: Props) {
  const { t } = useI18n();
  const [filter, setFilter] = useState("");

  const q = filter.trim().toLowerCase();
  const filtered = q
    ? projects.filter(
        (p) =>
          p.name.toLowerCase().includes(q) ||
          p.root_path.toLowerCase().includes(q)
      )
    : [...projects];

  const localProjects = filtered.filter((p) => p.origin !== "p2p_sync");
  const sharedProjects = filtered.filter((p) => p.origin === "p2p_sync");
  const selectedForAction =
    projects.find((p) => p.root_path === activeProjectDir) ?? projects[0] ?? null;

  const renderGroup = (title: string, items: readonly IndexedProjectDto[]) => {
    if (items.length === 0) return null;
    return (
      <div className="space-y-1">
        <div className="px-2 pt-2 text-[10px] font-semibold uppercase tracking-wider text-ink-400">
          {title}
        </div>
        {items.map((p) => {
          const active = p.root_path === activeProjectDir;
          return (
            <div
              key={p.project_id}
              className={`group rounded-lg border px-2.5 py-2 transition ${
                active
                  ? "border-accent/30 bg-accent-soft text-ink-900"
                  : "border-transparent hover:bg-ink-50 text-ink-700"
              }`}
            >
              <button
                type="button"
                data-testid="rail-project-item"
                onClick={() => onSelectProject(p.root_path)}
                className="w-full text-left"
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span className="truncate text-xs font-semibold text-ink-900">
                    {p.name || p.root_path}
                  </span>
                  <span className="shrink-0 rounded bg-ink-100 px-1.5 py-0.5 text-[10px] font-medium text-ink-600">
                    {t(projectProfileLabelKey(p.profile))}
                  </span>
                </div>
                <div className="mt-0.5 truncate font-mono text-[10px] text-ink-400">
                  {p.root_path}
                </div>
              </button>
            </div>
          );
        })}
      </div>
    );
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between border-b border-ink-100 px-3 py-2.5">
        <span className="text-xs font-semibold text-ink-900">
          {t("shellProjectListTitle")} ({projects.length})
        </span>
        <div className="flex items-center gap-1">
          <button
            type="button"
            data-testid="rail-new-project-btn"
            onClick={onOpenWizard}
            title={t("shellNewProjectBtn")}
            aria-label={t("shellNewProjectBtn")}
            className="rounded-md p-1.5 text-ink-600 hover:bg-ink-100 hover:text-ink-900"
          >
            <FolderPlus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={onAddExisting}
            title={t("shellAddExistingBtn")}
            aria-label={t("shellAddExistingBtn")}
            className="rounded-md p-1.5 text-ink-600 hover:bg-ink-100 hover:text-ink-900"
          >
            <FolderOpen className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={onRefresh}
            title={t("shellRefreshBtn")}
            aria-label={t("shellRefreshBtn")}
            className="rounded-md p-1.5 text-ink-600 hover:bg-ink-100 hover:text-ink-900"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div className="border-b border-ink-100 px-3 py-2">
        <div className="relative">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
          <input
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder={t("shellProjectFilterPlaceholder")}
            className="w-full rounded-lg border border-ink-200 bg-ink-50 py-1.5 pl-8 pr-2.5 text-xs text-ink-800 placeholder:text-ink-400 focus:border-accent focus:bg-white focus:outline-none"
          />
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-2 py-2 space-y-2">
        {projects.length === 0 ? (
          <div className="rounded-xl border border-dashed border-ink-200 bg-ink-50/70 px-3 py-5 text-center text-xs text-ink-500">
            {t("noIndexedProjects")}
          </div>
        ) : filtered.length === 0 ? (
          <div className="px-2 py-4 text-center text-xs text-ink-400">
            {t("shellProjectFilterEmpty")}
          </div>
        ) : (
          <>
            {renderGroup(t("shellGroupLocal"), localProjects)}
            {renderGroup(t("shellGroupShared"), sharedProjects)}
          </>
        )}
      </div>

      {selectedForAction && (
        <div className="flex items-center gap-1.5 border-t border-ink-100 px-3 py-2.5">
          <button
            type="button"
            data-testid="project-reindex-btn"
            onClick={() => onReindexProject(selectedForAction.root_path)}
            className="flex-1 inline-flex items-center justify-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1.5 text-[11px] font-medium text-ink-700 hover:bg-ink-50"
          >
            <RefreshCw className="h-3 w-3" />
            <span>{t("shellReindexBtn")}</span>
          </button>
          <button
            type="button"
            data-testid="project-delete-btn"
            onClick={() => onDeleteProject(selectedForAction)}
            className="flex-1 inline-flex items-center justify-center gap-1 rounded-lg border border-rose-200 bg-rose-50 px-2 py-1.5 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
          >
            <Trash2 className="h-3 w-3" />
            <span>{t("shellRemoveProjectBtn")}</span>
          </button>
        </div>
      )}
    </div>
  );
}
