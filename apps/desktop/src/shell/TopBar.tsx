import { Command, History, Play, RefreshCw, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import { useI18n } from "../i18n";
import type { IndexedProjectDto } from "../services/bridge";
import {
  GLOBAL_VIEWS,
  PROJECT_VIEWS,
  primaryCtaFor,
  projectModeLabelKey,
  type ProjectViewId,
  type ShellLocation,
} from "./navigation";
import { Badge, Button } from "./primitives";

interface Props {
  location: ShellLocation;
  activeProject: IndexedProjectDto | null;
  projectDir: string;
  searchQuery: string;
  onSearchQueryChange: (q: string) => void;
  onSearch: () => void;
  onOpenTimeMachine: () => void;
  onNavigateProjectView: (view: ProjectViewId) => void;
  onOpenWizard: () => void;
  onRefreshDoctor: () => void;
  onOpenPalette: () => void;
}

export default function TopBar({
  location,
  activeProject,
  projectDir,
  searchQuery,
  onSearchQueryChange,
  onSearch,
  onOpenTimeMachine,
  onNavigateProjectView,
  onOpenWizard,
  onRefreshDoctor,
  onOpenPalette,
}: Props) {
  const { t } = useI18n();
  const cta = primaryCtaFor(location, activeProject?.profile);

  const handleCta = () => {
    if (!cta) return;
    if (cta.kind === "goto_project_view") {
      onNavigateProjectView(cta.view);
    } else if (cta.kind === "open_wizard") {
      onOpenWizard();
    } else {
      onRefreshDoctor();
    }
  };

  const renderLeft = () => {
    if (location.kind === "global") {
      const def = GLOBAL_VIEWS.find((g) => g.id === location.view) ?? GLOBAL_VIEWS[0];
      return (
        <div className="flex min-w-0 flex-1 items-center gap-3">
          <div className="flex min-w-0 items-center gap-2">
            <Badge tone="accent">{t("shellGlobalBadge")}</Badge>
            <span className="truncate text-sm font-semibold text-ink-900">
              {t(def.labelKey)}
            </span>
            <span className="hidden xl:inline truncate text-xs text-ink-500">
              {t(def.descKey)}
            </span>
          </div>

          {location.view === "home" && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                onSearch();
              }}
              className="ml-auto hidden sm:flex items-center gap-1.5"
            >
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
                <input
                  value={searchQuery}
                  onChange={(e) => onSearchQueryChange(e.target.value)}
                  placeholder={t("ftsPlaceholder")}
                  className="w-56 rounded-lg border border-ink-200 bg-ink-50 py-1 pl-8 pr-2.5 text-xs text-ink-800 placeholder:text-ink-400 focus:border-accent focus:bg-white focus:outline-none"
                />
              </div>
              <Button type="submit" size="sm" variant="secondary">
                {t("search")}
              </Button>
            </form>
          )}
        </div>
      );
    }

    const viewDef = PROJECT_VIEWS.find((v) => v.id === location.view) ?? PROJECT_VIEWS[0];
    const trusted = activeProject?.exec_trusted_by_human !== false;

    return (
      <div className="flex min-w-0 flex-1 items-center gap-2.5">
        <span className="shrink-0 text-sm font-semibold text-ink-900">
          {t(viewDef.labelKey)}
        </span>
        <span className="text-ink-300">/</span>
        <span className="truncate text-xs font-medium text-ink-700">
          {activeProject?.name || projectDir}
        </span>

        <span
          title={t("shellModeReadonlyHint")}
          className="hidden md:inline-flex shrink-0 items-center rounded-full border border-ink-200 bg-ink-50 px-2 py-0.5 text-[11px] font-medium text-ink-700"
        >
          {t(projectModeLabelKey(activeProject?.mode))}
        </span>

        <Badge tone={trusted ? "good" : "warn"} className="hidden lg:inline-flex shrink-0">
          {trusted ? (
            <>
              <ShieldCheck className="h-3 w-3" />
              <span>{t("shellTrustBadgeTrusted")}</span>
            </>
          ) : (
            <>
              <ShieldAlert className="h-3 w-3" />
              <span>{t("shellTrustBadgeUntrusted")}</span>
            </>
          )}
        </Badge>

        <input
          data-testid="topbar-project-dir"
          aria-label={t("currentProjectDir")}
          readOnly
          value={projectDir}
          className="hidden lg:block min-w-0 max-w-[260px] flex-1 truncate rounded-md border border-ink-200 bg-ink-50 px-2 py-1 font-mono text-[11px] text-ink-600 focus:outline-none"
        />
      </div>
    );
  };

  return (
    <header className="flex h-11 shrink-0 items-center justify-between gap-3 border-b border-ink-200 bg-white px-4">
      {renderLeft()}

      <div className="flex shrink-0 items-center gap-2">
        {location.kind === "project" && (
          <Button size="sm" variant="secondary" onClick={onOpenTimeMachine}>
            <History className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">{t("shellCtaTimeMachine")}</span>
          </Button>
        )}

        {cta && (
          <Button size="sm" onClick={handleCta}>
            {cta.kind === "refresh_doctor" ? (
              <RefreshCw className="h-3.5 w-3.5" />
            ) : (
              <Play className="h-3.5 w-3.5" />
            )}
            <span>{t(cta.labelKey)}</span>
          </Button>
        )}

        <button
          type="button"
          data-testid="command-palette-btn"
          onClick={onOpenPalette}
          className="cmd-btn"
          title={`${t("shellCommandPaletteBtn")} (⌘K)`}
        >
          <Command className="h-3.5 w-3.5 text-ink-500" />
          <span className="hidden md:inline">{t("shellCommandPaletteBtn")}</span>
          <kbd className="rounded bg-ink-100 px-1 py-px font-mono text-[10px] text-ink-500">
            ⌘K
          </kbd>
        </button>
      </div>
    </header>
  );
}
