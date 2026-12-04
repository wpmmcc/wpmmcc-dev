import {
  Boxes,
  Cpu,
  FolderPlus,
  LayoutTemplate,
  Settings,
  UserRound,
} from "lucide-react";
import { useShellStore } from "../store/ShellStore";
import type { GlobalViewId } from "../types";
import BrandMark from "./BrandMark";
import AccountView from "./global/AccountView";
import HomeView from "./global/HomeView";
import MachineView from "./global/MachineView";
import SettingsView from "./global/SettingsView";
import TemplatesView from "./global/TemplatesView";
import { Badge, Button } from "./ui/primitives";

const GLOBAL_NAV: Array<{
  id: GlobalViewId;
  label: string;
  hint: string;
  icon: typeof Boxes;
}> = [
  { id: "home", label: "项目大厅", hint: "选择或创建项目，进入独立工作区", icon: Boxes },
  { id: "templates", label: "模板市场", hint: "官方 / 云端 / 本地模板", icon: LayoutTemplate },
  { id: "machine", label: "本机环境", hint: "硬件体检、运行时、镜像、L3 队列", icon: Cpu },
  { id: "account", label: "账号与会员", hint: "登录、权益与流量", icon: UserRound },
  { id: "settings", label: "系统设置", hint: "语言、更新、诊断", icon: Settings },
];

export default function GlobalShell() {
  const { shell, goGlobal, openWizard, account, l3Queue } = useShellStore();
  const view = shell.kind === "global" ? shell.view : "home";
  const active = GLOBAL_NAV.find((item) => item.id === view) ?? GLOBAL_NAV[0];

  return (
    <div className="shell-frame grid grid-cols-[240px_1fr] animate-soft-in">
      <aside className="flex flex-col border-r border-ink-200/80 bg-white/55">
        <div className="border-b border-ink-200/70 px-4 py-4">
          <BrandMark />
        </div>

        <nav className="space-y-1 px-3 py-3" aria-label="全局菜单">
          {GLOBAL_NAV.map((item) => {
            const Icon = item.icon;
            const badge =
              item.id === "machine" && l3Queue.length > 0
                ? l3Queue.length
                : item.id === "account" && account.loggedIn
                  ? "会员"
                  : null;
            return (
              <button
                key={item.id}
                type="button"
                className="rail-btn"
                data-active={view === item.id}
                onClick={() => goGlobal(item.id)}
              >
                <Icon className="h-4 w-4 shrink-0 opacity-80" />
                <span className="min-w-0 flex-1 truncate">{item.label}</span>
                {badge != null && (
                  <span className="rounded-md bg-ink-100 px-1.5 py-0.5 text-[10px] font-semibold text-ink-600">
                    {badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="mt-auto space-y-3 border-t border-ink-200/70 px-4 py-4">
          <Button className="w-full" onClick={() => openWizard(null)}>
            <FolderPlus className="h-4 w-4" />
            新建项目
          </Button>
          <div className="flex justify-center">
            <Badge tone={account.loggedIn ? "accent" : "neutral"}>
              {account.loggedIn ? "会员已登录" : "本地免费版 · 无需登录"}
            </Badge>
          </div>
        </div>
      </aside>

      <main className="flex min-w-0 flex-col">
        <header className="flex items-end justify-between gap-4 border-b border-ink-200/70 px-8 py-5">
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-400">
              全局
            </p>
            <h1 className="pane-title">{active.label}</h1>
            <p className="pane-lead">{active.hint}</p>
          </div>
        </header>
        <div className="min-h-0 flex-1 overflow-auto px-8 py-6">
          {view === "home" && <HomeView />}
          {view === "templates" && <TemplatesView />}
          {view === "machine" && <MachineView />}
          {view === "account" && <AccountView />}
          {view === "settings" && <SettingsView />}
        </div>
      </main>
    </div>
  );
}
