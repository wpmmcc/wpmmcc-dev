import type { ReactNode } from "react";
import { Globe, Layers3 } from "lucide-react";
import { useI18n, type MessageKey } from "../i18n";
import { GLOBAL_VIEWS, type GlobalViewId } from "./navigation";

interface Props {
  activeGlobal: GlobalViewId | null;
  /** When true (project workspace open), highlight the Home activity. */
  inProjectWorkspace?: boolean;
  l3PendingCount: number;
  openIssuesCount?: number;
  cloudLoggedIn: boolean;
  runningServicesCount: number;
  ownerDegraded: boolean;
  ownerStatusReason: string | null;
  profileLabel: string;
  lastBusEvent?: string | null;
  onSelectGlobal: (view: GlobalViewId) => void;
  onOpenL3Queue?: () => void;
  onToggleRunningServices: () => void;
  onToggleLocale: () => void;
  sidePanel: ReactNode;
  topBar: ReactNode;
  topBanners?: ReactNode;
  children: ReactNode;
}

const SHORT_LABEL: Record<GlobalViewId, MessageKey> = {
  home: "shellActivityShortHome",
  templates: "shellActivityShortTemplates",
  skills: "shellActivityShortSkills",
  machine: "shellActivityShortMachine",
  containers: "shellActivityShortContainers",
  servers: "shellActivityShortServers",
  agents: "shellActivityShortAgents",
  cli: "shellActivityShortCli",
  account: "shellActivityShortAccount",
  settings: "shellActivityShortSettings",
};

export default function AppChrome({
  activeGlobal,
  inProjectWorkspace = false,
  l3PendingCount,
  openIssuesCount = 0,
  cloudLoggedIn,
  runningServicesCount,
  ownerDegraded,
  ownerStatusReason,
  profileLabel,
  lastBusEvent,
  onSelectGlobal,
  onOpenL3Queue,
  onToggleRunningServices,
  onToggleLocale,
  sidePanel,
  topBar,
  topBanners,
  children,
}: Props) {
  const { t } = useI18n();

  return (
    <div className="app-shell">
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <nav
          aria-label={t("shellActivityLabel")}
          className="flex w-[58px] shrink-0 flex-col items-center gap-0.5 border-r border-ink-900 bg-ink-950 py-2 text-white"
        >
          <button
            type="button"
            onClick={() => onSelectGlobal("home")}
            title="wpmmcc-dev"
            className="mb-1.5 flex h-9 w-9 items-center justify-center rounded-xl bg-accent text-white shadow-sm transition hover:bg-accent-strong"
          >
            <Layers3 className="h-[18px] w-[18px]" />
          </button>

          {GLOBAL_VIEWS.map((item) => {
            const Icon = item.icon;
            const active =
              activeGlobal === item.id ||
              (inProjectWorkspace && activeGlobal == null && item.id === "home");
            // L3 belongs to project safety; surface pending count on Home activity (global inbox cue).
            const showL3 = item.id === "home" && l3PendingCount > 0;
            const showDot = item.id === "account" && cloudLoggedIn;
            const fullLabel = t(item.labelKey);
            const shortLabel = t(SHORT_LABEL[item.id]);
            return (
              <button
                key={item.id}
                type="button"
                data-testid={`activity-btn-${item.id}`}
                aria-label={fullLabel}
                aria-current={active ? "page" : undefined}
                onClick={() => onSelectGlobal(item.id)}
                className={`activity-btn group relative flex h-auto w-[50px] flex-col items-center gap-0.5 rounded-lg px-1 py-1.5 transition-colors ${
                  active
                    ? "bg-white/15 text-white ring-1 ring-white/20"
                    : "text-ink-400 hover:bg-white/10 hover:text-white"
                }`}
              >
                {active && (
                  <span className="absolute -left-1.5 top-2 bottom-2 w-1 rounded-r-full bg-accent-muted" />
                )}
                <span className="relative grid h-7 w-7 place-items-center">
                  <Icon className="h-[18px] w-[18px]" />
                  {showL3 && (
                    <span
                      data-testid="activity-l3-badge"
                      className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-bold text-white"
                    >
                      {l3PendingCount}
                    </span>
                  )}
                  {showDot && (
                    <span className="absolute right-0 top-0 h-2 w-2 rounded-full bg-emerald-400 ring-2 ring-ink-950" />
                  )}
                </span>
                <span
                  data-testid={`activity-label-${item.id}`}
                  className={`text-[10px] leading-none ${
                    active ? "font-semibold text-white" : "text-white/55 group-hover:text-white/90"
                  }`}
                >
                  {shortLabel}
                </span>
                <span
                  role="tooltip"
                  className="pointer-events-none absolute left-[calc(100%+8px)] top-1/2 z-50 hidden -translate-y-1/2 whitespace-nowrap rounded-md bg-ink-900 px-2 py-1 text-[11px] font-medium text-white shadow-md ring-1 ring-white/10 group-hover:block"
                >
                  {fullLabel}
                </span>
              </button>
            );
          })}
        </nav>

        <aside className="flex w-[248px] shrink-0 flex-col overflow-hidden border-r border-ink-200 bg-white">
          {sidePanel}
        </aside>

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          {topBar}
          {topBanners}
          <main className="min-h-0 flex-1 overflow-y-auto p-5">{children}</main>
        </div>
      </div>

      <footer className="flex h-6 shrink-0 select-none items-center justify-between border-t border-ink-200 bg-white px-3 text-[11px] text-ink-600">
        <div className="flex min-w-0 items-center gap-3">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-500" />
            <span>{t("shellStatusOnline")}</span>
          </span>

          <button
            type="button"
            data-testid="running-services-toggle"
            onClick={onToggleRunningServices}
            className="inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 hover:bg-ink-100"
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                runningServicesCount > 0 ? "bg-emerald-500" : "bg-ink-300"
              }`}
            />
            <span>
              {runningServicesCount > 0
                ? t("shellStatusRunningServices", { count: runningServicesCount })
                : t("shellStatusNoRunningServices")}
            </span>
          </button>

          {l3PendingCount > 0 && (
            <button
              type="button"
              data-testid="status-l3-pending"
              onClick={() => {
                if (onOpenL3Queue) {
                  onOpenL3Queue();
                  return;
                }
                onSelectGlobal("home");
              }}
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-amber-800 hover:bg-amber-50"
              title={t("shellStatusL3Pending", { count: l3PendingCount })}
            >
              <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
              <span>{t("shellStatusL3Pending", { count: l3PendingCount })}</span>
            </button>
          )}

          {inProjectWorkspace && openIssuesCount > 0 && (
            <span
              data-testid="status-open-issues"
              className="inline-flex items-center gap-1 text-rose-700"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
              <span>{t("shellStatusOpenIssues", { count: openIssuesCount })}</span>
            </span>
          )}

          <span
            className={`hidden sm:inline-flex items-center gap-1 ${
              ownerDegraded ? "text-amber-700 font-medium" : "text-ink-500"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                ownerDegraded ? "bg-amber-500" : "bg-ink-300"
              }`}
            />
            {ownerDegraded
              ? t("shellStatusOwnerDegraded", { reason: ownerStatusReason ?? "error" })
              : t("shellStatusOwnerOk")}
          </span>

          {lastBusEvent && (
            <span
              data-testid="status-last-bus-event"
              title={lastBusEvent}
              className="hidden md:inline max-w-[260px] truncate font-mono text-[10px] text-emerald-700"
            >
              {lastBusEvent}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          {profileLabel && (
            <span className="hidden md:inline-block rounded bg-ink-100 px-1.5 py-px font-mono text-[10px] text-ink-600">
              {profileLabel}
            </span>
          )}

          <button
            type="button"
            onClick={() => onSelectGlobal("account")}
            className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-ink-100"
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                cloudLoggedIn ? "bg-emerald-500" : "bg-ink-300"
              }`}
            />
            <span>
              {cloudLoggedIn ? t("shellStatusLoggedIn") : t("shellStatusLocalFree")}
            </span>
          </button>

          <button
            type="button"
            title="Switch ZH / EN"
            onClick={onToggleLocale}
            className="inline-flex items-center gap-1 rounded border border-ink-200 bg-ink-50 px-1.5 py-px font-medium text-ink-700 hover:bg-ink-100"
          >
            <Globe className="h-3 w-3" />
            <span>{t("localeSwitchLabel")}</span>
          </button>
        </div>
      </footer>
    </div>
  );
}
