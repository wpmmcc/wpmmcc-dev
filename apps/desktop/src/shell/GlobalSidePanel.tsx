import { ArrowRight, FolderPlus } from "lucide-react";
import { useI18n, type MessageKey } from "../i18n";
import type { IndexedProjectDto } from "../services/bridge";
import ProjectRail from "./ProjectRail";
import { projectProfileLabelKey, type GlobalViewId } from "./navigation";
import { Button } from "./primitives";

interface Props {
  activeGlobal: GlobalViewId;
  projects: readonly IndexedProjectDto[];
  activeProjectDir: string;
  onSelectProject: (dir: string) => void;
  onOpenWizard: () => void;
  onAddExisting: () => void;
  onRefresh: () => void;
  onReindexProject: (dir: string) => void;
  onDeleteProject: (proj: IndexedProjectDto) => void;
}

const CONTEXT_GUIDE: Record<
  Exclude<GlobalViewId, "home">,
  { titleKey: MessageKey; bodyKey: MessageKey }
> = {
  templates: { titleKey: "shellCtxTemplatesTitle", bodyKey: "shellCtxTemplatesBody" },
  skills: { titleKey: "shellCtxSkillsTitle", bodyKey: "shellCtxSkillsBody" },
  machine: { titleKey: "shellCtxMachineTitle", bodyKey: "shellCtxMachineBody" },
  containers: { titleKey: "shellCtxContainersTitle", bodyKey: "shellCtxContainersBody" },
  servers: { titleKey: "shellCtxServersTitle", bodyKey: "shellCtxServersBody" },
  agents: { titleKey: "shellCtxAgentsTitle", bodyKey: "shellCtxAgentsBody" },
  cli: { titleKey: "shellCtxCliTitle", bodyKey: "shellCtxCliBody" },
  account: { titleKey: "shellCtxAccountTitle", bodyKey: "shellCtxAccountBody" },
  settings: { titleKey: "shellCtxSettingsTitle", bodyKey: "shellCtxSettingsBody" },
};

export default function GlobalSidePanel({
  activeGlobal,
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

  if (activeGlobal === "home") {
    return (
      <ProjectRail
        projects={projects}
        activeProjectDir={activeProjectDir}
        onSelectProject={onSelectProject}
        onOpenWizard={onOpenWizard}
        onAddExisting={onAddExisting}
        onRefresh={onRefresh}
        onReindexProject={onReindexProject}
        onDeleteProject={onDeleteProject}
      />
    );
  }

  const guide = CONTEXT_GUIDE[activeGlobal];
  const quickProjects = projects.slice(0, 8);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="border-b border-ink-100 p-3">
        <div className="rounded-xl border border-ink-200 bg-ink-50/80 p-3 space-y-1.5">
          <div className="text-xs font-semibold text-ink-900">{t(guide.titleKey)}</div>
          <p className="text-[11px] leading-relaxed text-ink-600">{t(guide.bodyKey)}</p>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto p-3 space-y-2">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-400">
          {t("shellQuickJumpTitle")}
        </div>
        {quickProjects.length === 0 ? (
          <div className="rounded-xl border border-dashed border-ink-200 bg-ink-50/60 px-3 py-4 text-xs text-ink-500">
            {t("shellQuickJumpEmpty")}
          </div>
        ) : (
          <div className="space-y-1">
            {quickProjects.map((p) => {
              const active = p.root_path === activeProjectDir;
              return (
                <button
                  key={p.project_id}
                  type="button"
                  onClick={() => onSelectProject(p.root_path)}
                  className={`w-full flex items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-left transition ${
                    active
                      ? "border-accent/30 bg-accent-soft text-ink-900"
                      : "border-transparent hover:bg-ink-50 text-ink-700"
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-xs font-medium text-ink-900">
                      {p.name || p.root_path}
                    </div>
                    <div className="text-[10px] text-ink-400">
                      {t(projectProfileLabelKey(p.profile))}
                    </div>
                  </div>
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-ink-400" />
                </button>
              );
            })}
          </div>
        )}
      </div>

      <div className="border-t border-ink-100 p-3">
        <Button className="w-full" onClick={onOpenWizard}>
          <FolderPlus className="h-3.5 w-3.5" />
          <span>{t("shellNewProjectBtn")}</span>
        </Button>
      </div>
    </div>
  );
}
