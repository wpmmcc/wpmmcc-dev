import { ArrowRight, Cpu, FolderOpen, FolderPlus, LayoutTemplate, Search, ShieldCheck, X } from "lucide-react";
import { useI18n } from "../i18n";
import type { IndexedProjectDto, SearchHitDto, SetupCheckReportDto } from "../services/bridge";
import SetupHealthBanner from "../components/SetupHealthBanner";
import {
  projectModeLabelKey,
  projectProfileLabelKey,
  type GlobalViewId,
} from "../shell/navigation";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  projects: readonly IndexedProjectDto[];
  hasActiveProject: boolean;
  searchHits: readonly SearchHitDto[];
  searchAttempted: boolean;
  setupCheck?: SetupCheckReportDto | null;
  setupCheckLoading?: boolean;
  mirrorProbing?: boolean;
  onRefreshSetupCheck?: () => void;
  onProbeMirrors?: () => void;
  onNavigateSetupAction?: (action: string) => void;
  onClearSearch: () => void;
  onOpenProject: (dir: string) => void;
  onOpenWizard: () => void;
  onAddExisting: () => void;
  onGoGlobal: (view: GlobalViewId) => void;
  onOpenProjectSafety: () => void;
}

export default function HomeView({
  projects,
  hasActiveProject,
  searchHits,
  searchAttempted,
  setupCheck = null,
  setupCheckLoading = false,
  mirrorProbing = false,
  onRefreshSetupCheck,
  onProbeMirrors,
  onNavigateSetupAction,
  onClearSearch,
  onOpenProject,
  onOpenWizard,
  onAddExisting,
  onGoGlobal,
  onOpenProjectSafety,
}: Props) {
  const { t } = useI18n();
  const recentProjects = [...projects]
    .sort((a, b) => (b.updated_at || "").localeCompare(a.updated_at || ""))
    .slice(0, 6);

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="home">{t("tipHome")}</TipBanner>

      <Panel>
        <PanelHeader
          title={t("shellHomeHeroTitle")}
          desc={t("shellHomeHeroDesc")}
          action={
            <>
              <Button size="sm" variant="secondary" onClick={onAddExisting}>
                <FolderOpen className="h-3.5 w-3.5" />
                <span>{t("shellAddExistingBtn")}</span>
              </Button>
              <Button size="sm" onClick={onOpenWizard}>
                <FolderPlus className="h-3.5 w-3.5" />
                <span>{t("shellNewProjectBtn")}</span>
              </Button>
            </>
          }
        />
      </Panel>

      <SetupHealthBanner
        compact
        report={setupCheck}
        loading={setupCheckLoading}
        probingMirrors={mirrorProbing}
        onRefresh={onRefreshSetupCheck}
        onProbeMirrors={onProbeMirrors}
        onNavigateAction={onNavigateSetupAction}
      />

      {searchAttempted && (
        <Panel>
          <PanelHeader
            title={`${t("ftsResultsTitle")} (${searchHits.length})`}
            desc={t("shellHomeSearchTitle")}
            action={
              <Button size="sm" variant="ghost" onClick={onClearSearch}>
                <X className="h-3.5 w-3.5" />
                <span>{t("close")}</span>
              </Button>
            }
          />
          <div className="p-4">
            {searchHits.length === 0 ? (
              <EmptyHint>{t("ftsNoHits")}</EmptyHint>
            ) : (
              <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
                {searchHits.map((hit) => (
                  <div key={`${hit.kind}:${hit.item_id}`} className="px-3 py-2.5 text-xs">
                    <div className="flex items-center gap-2 font-medium text-ink-900">
                      <Search className="h-3.5 w-3.5 text-ink-400" />
                      <Badge>{hit.kind}</Badge>
                      <span>{hit.title}</span>
                    </div>
                    {hit.snippet && (
                      <p className="mt-1 pl-5 text-ink-600">{hit.snippet}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </Panel>
      )}

      <Panel>
        <PanelHeader
          title={t("shellHomeRecentTitle")}
          desc={t("shellGlobalHomeDesc")}
        />
        <div className="p-4">
          {recentProjects.length === 0 ? (
            <EmptyHint>{t("shellQuickJumpEmpty")}</EmptyHint>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
              {recentProjects.map((p) => (
                <button
                  key={p.project_id}
                  type="button"
                  onClick={() => onOpenProject(p.root_path)}
                  className="group flex flex-col justify-between rounded-xl border border-ink-200 bg-ink-50/40 p-3.5 text-left transition hover:border-accent/50 hover:bg-white hover:shadow-sm"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-semibold text-ink-900">
                        {p.name || p.root_path}
                      </span>
                      <Badge tone={p.exec_trusted_by_human !== false ? "good" : "warn"}>
                        {p.exec_trusted_by_human !== false
                          ? t("shellTrustBadgeTrusted")
                          : t("shellTrustBadgeUntrusted")}
                      </Badge>
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      <Badge>{t(projectProfileLabelKey(p.profile))}</Badge>
                      <Badge tone="accent">{t(projectModeLabelKey(p.mode))}</Badge>
                    </div>
                    <div className="mt-2 truncate font-mono text-[11px] text-ink-400">
                      {p.root_path}
                    </div>
                  </div>
                  <div className="mt-3 flex items-center justify-end gap-1 text-xs font-medium text-accent group-hover:text-accent-strong">
                    <span>{t("shellHomeOpenProjectBtn")}</span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </Panel>

      <div className="space-y-2">
        <div className="text-xs font-semibold text-ink-600">{t("shellHomeNextStepsTitle")}</div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <button
            type="button"
            onClick={() => onGoGlobal("templates")}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <LayoutTemplate className="h-4 w-4 text-accent" />
              <span>{t("shellHomeStepTemplatesTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepTemplatesDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() => onGoGlobal("machine")}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <Cpu className="h-4 w-4 text-emerald-600" />
              <span>{t("shellHomeStepMachineTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepMachineDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() => (hasActiveProject ? onOpenProjectSafety() : onGoGlobal("templates"))}
            className="rounded-2xl border border-ink-200 bg-white p-4 text-left shadow-sm transition hover:border-accent/40 hover:bg-ink-50/40"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-ink-900">
              <ShieldCheck className="h-4 w-4 text-indigo-600" />
              <span>{t("shellHomeStepSafetyTitle")}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-500">
              {t("shellHomeStepSafetyDesc")}
            </p>
          </button>
        </div>
      </div>
    </div>
  );
}
