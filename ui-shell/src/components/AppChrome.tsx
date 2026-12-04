import {
  Boxes,
  Cpu,
  FolderKanban,
  LayoutTemplate,
  Settings,
  UserRound,
} from "lucide-react";
import type { ReactNode } from "react";
import { useShellStore } from "../store/ShellStore";
import type { GlobalViewId } from "../types";
import BrandMark from "./BrandMark";

const ACTIVITIES: Array<{
  id: GlobalViewId;
  label: string;
  fullLabel: string;
  icon: typeof FolderKanban;
}> = [
  { id: "home", label: "项目", fullLabel: "项目大厅", icon: FolderKanban },
  { id: "templates", label: "模板", fullLabel: "模板市场", icon: LayoutTemplate },
  { id: "machine", label: "本机", fullLabel: "本机环境", icon: Cpu },
  { id: "account", label: "账号", fullLabel: "账号与会员", icon: UserRound },
  { id: "settings", label: "设置", fullLabel: "系统设置", icon: Settings },
];

export default function AppChrome({
  side,
  top,
  children,
  statusLeft,
  statusRight,
}: {
  side: ReactNode;
  top: ReactNode;
  children: ReactNode;
  statusLeft?: ReactNode;
  statusRight?: ReactNode;
}) {
  const { shell, goGlobal, account, l3Queue, activeProject } = useShellStore();
  const activity: GlobalViewId =
    shell.kind === "global" ? shell.view : "home";

  return (
    <div className="app-shell">
      <div className="flex min-h-0 flex-1">
        <nav
          className="flex w-[58px] shrink-0 flex-col items-center border-r border-ink-200/80 bg-ink-950 py-2 text-white"
          aria-label="全局活动栏"
        >
          <div className="mb-2 grid h-9 w-9 place-items-center">
            <BrandMark compact />
          </div>
          <div className="flex flex-1 flex-col items-center gap-0.5 px-1">
            {ACTIVITIES.map((item) => {
              const Icon = item.icon;
              const active =
                shell.kind === "global"
                  ? activity === item.id
                  : item.id === "home";
              const pendingL3 =
                item.id === "home" && l3Queue.length > 0 ? l3Queue.length : 0;
              const accountDot = item.id === "account" && account.loggedIn;

              return (
                <button
                  key={item.id}
                  type="button"
                  aria-label={item.fullLabel}
                  aria-current={active ? "page" : undefined}
                  className="activity-btn group relative flex h-auto w-full flex-col items-center gap-0.5 rounded-md px-1 py-1.5 text-white/65 hover:bg-white/10 hover:text-white data-[active=true]:bg-white/15 data-[active=true]:text-white"
                  data-active={active}
                  onClick={() => goGlobal(item.id)}
                >
                  <span className="relative grid h-7 w-7 place-items-center">
                    <Icon className="h-[18px] w-[18px]" />
                    {pendingL3 > 0 && (
                      <span className="absolute -right-0.5 -top-0.5 min-w-[14px] rounded-full bg-amber-400 px-0.5 text-center text-[9px] font-bold leading-[14px] text-ink-950">
                        {pendingL3}
                      </span>
                    )}
                    {accountDot && (
                      <span className="absolute right-0 top-0 h-1.5 w-1.5 rounded-full bg-emerald-400" />
                    )}
                  </span>
                  {/* 选中态：常显短名 */}
                  <span
                    className={`text-[10px] leading-none ${
                      active ? "font-semibold text-white" : "text-white/55 group-hover:text-white/90"
                    }`}
                  >
                    {item.label}
                  </span>
                  {/* 悬浮：右侧完整菜单名 */}
                  <span className="pointer-events-none absolute left-[calc(100%+8px)] top-1/2 z-50 hidden -translate-y-1/2 whitespace-nowrap rounded-md bg-ink-900 px-2 py-1 text-[11px] font-medium text-white shadow-shell ring-1 ring-white/10 group-hover:block">
                    {item.fullLabel}
                    <span className="absolute -left-1 top-1/2 h-2 w-2 -translate-y-1/2 rotate-45 bg-ink-900 ring-1 ring-white/10" />
                  </span>
                </button>
              );
            })}
          </div>
          <div className="pb-1" title="工作台">
            <Boxes className="h-4 w-4 text-white/35" />
          </div>
        </nav>

        <aside className="flex w-[248px] shrink-0 flex-col border-r border-ink-200/80 bg-[var(--panel)]">
          {side}
        </aside>

        <div className="flex min-w-0 flex-1 flex-col bg-[var(--panel-2)]">
          <header className="flex h-11 shrink-0 items-center gap-2 border-b border-ink-200/80 bg-[var(--panel)] px-3">
            {top}
          </header>
          <main className="min-h-0 flex-1 overflow-auto">{children}</main>
        </div>
      </div>

      <footer className="flex h-6 shrink-0 items-center justify-between gap-3 border-t border-ink-200/80 bg-ink-900 px-3 text-[11px] text-white/75">
        <div className="flex min-w-0 items-center gap-3 truncate">
          <span className="font-medium text-white/90">wpmmcc-dev</span>
          {statusLeft}
          {activeProject && (
            <span className="truncate text-white/55">
              {activeProject.name} · {activeProject.env.engine}
            </span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-3">
          {statusRight}
          <span>{account.loggedIn ? "会员" : "本地免费"}</span>
          <span>UTF-8</span>
        </div>
      </footer>
    </div>
  );
}
