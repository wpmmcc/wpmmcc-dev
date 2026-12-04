import { Camera, Command, Play, Search } from "lucide-react";
import { MODE_LABEL } from "../data/seed";
import { useShellStore } from "../store/ShellStore";
import type { GlobalViewId, ProjectMode } from "../types";
import StatusDot from "./StatusDot";

const GLOBAL_TITLE: Record<GlobalViewId, string> = {
  home: "项目大厅",
  templates: "模板市场",
  machine: "本机环境",
  account: "账号与会员",
  settings: "系统设置",
};

export default function TopBar() {
  const {
    shell,
    activeProject,
    setProjectMode,
    setProjectView,
    createCheckpoint,
    toast,
    searchQuery,
    setSearchQuery,
    openWizard,
    goGlobal,
  } = useShellStore();

  if (shell.kind === "project" && activeProject) {
    const primary =
      activeProject.kind === "web"
        ? "打开预览"
        : activeProject.kind === "script"
          ? "运行任务"
          : activeProject.kind === "ai-llm"
            ? "打开评测"
            : "启动服务";

    return (
      <>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="truncate font-display text-[14px] font-semibold text-ink-950">
              {activeProject.name}
            </span>
            <span className="chip">
              <StatusDot state={activeProject.runState} />
              {activeProject.runState === "running" ? "运行中" : "空闲"}
            </span>
          </div>
        </div>

        <ModeSwitch value={activeProject.mode} onChange={setProjectMode} />

        <button
          type="button"
          className="cmd-btn border border-ink-200 bg-white text-ink-700 hover:bg-ink-50"
          onClick={() => {
            createCheckpoint(
              activeProject.id,
              `快照 ${new Date().toLocaleTimeString()}`
            );
            setProjectView("safety");
          }}
        >
          <Camera className="h-3.5 w-3.5" />
          时光机
        </button>
        <button
          type="button"
          className="cmd-btn bg-accent text-white hover:bg-accent-strong"
          onClick={() => {
            setProjectView("preview");
            toast(`已打开测试与预览 · ${primary}`);
          }}
        >
          <Play className="h-3.5 w-3.5" />
          {primary}
        </button>
      </>
    );
  }

  const view = shell.kind === "global" ? shell.view : "home";

  return (
    <>
      <div className="min-w-0 flex-1">
        <div className="font-display text-[14px] font-semibold text-ink-950">
          {GLOBAL_TITLE[view]}
        </div>
      </div>

      {view === "home" && (
        <div className="relative hidden max-w-sm flex-1 md:block">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-300" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="搜索项目 / Issue / 看板"
            className="h-8 w-full rounded-md border border-ink-200 bg-ink-50/60 pl-8 pr-3 text-[12px] outline-none focus:bg-white focus:ring-2 focus:ring-accent/20"
          />
        </div>
      )}

      <button
        type="button"
        className="cmd-btn border border-ink-200 bg-white text-ink-500"
        title="命令面板（演示）"
        onClick={() => toast("命令面板 ⌘K（演示占位，对接后可跳转任意命令）")}
      >
        <Command className="h-3.5 w-3.5" />
        <span className="hidden sm:inline">⌘K</span>
      </button>

      {view === "home" && (
        <button
          type="button"
          className="cmd-btn bg-accent text-white hover:bg-accent-strong"
          onClick={() => openWizard(null)}
        >
          新建项目
        </button>
      )}
      {view === "templates" && (
        <button
          type="button"
          className="cmd-btn bg-accent text-white hover:bg-accent-strong"
          onClick={() => goGlobal("account")}
        >
          登录解锁云端模板
        </button>
      )}
    </>
  );
}

function ModeSwitch({
  value,
  onChange,
}: {
  value: ProjectMode;
  onChange: (mode: ProjectMode) => void;
}) {
  const modes: ProjectMode[] = ["dev", "accept", "release"];
  return (
    <div className="inline-flex h-8 items-center rounded-md border border-ink-200 bg-white p-0.5">
      {modes.map((mode) => (
        <button
          key={mode}
          type="button"
          onClick={() => onChange(mode)}
          className={`rounded px-2 py-1 text-[11px] font-semibold transition ${
            value === mode ? "bg-ink-900 text-white" : "text-ink-500 hover:text-ink-800"
          }`}
        >
          {MODE_LABEL[mode]}
        </button>
      ))}
    </div>
  );
}
