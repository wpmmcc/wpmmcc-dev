import { useShellStore } from "../store/ShellStore";
import type { GlobalViewId } from "../types";
import ProjectRail from "./ProjectRail";
import StatusDot from "./StatusDot";

const LINKS: Record<
  Exclude<GlobalViewId, "home">,
  Array<{ title: string; desc: string }>
> = {
  templates: [
    { title: "官方免费", desc: "内置起步模板" },
    { title: "云端授权", desc: "需会员登录" },
    { title: "本地 .tplpkg", desc: "导入私有包" },
  ],
  machine: [
    { title: "硬件体检", desc: "CPU / 内存 / GPU" },
    { title: "托管运行时", desc: "隔离安装" },
    { title: "镜像测速", desc: "择优加速下载" },
  ],
  account: [
    { title: "登录状态", desc: "免费 / 会员" },
    { title: "权益对照", desc: "模板与协同" },
  ],
  settings: [
    { title: "语言与更新", desc: "界面偏好" },
    { title: "数据与诊断", desc: "目录与导出" },
  ],
};

/** 非「项目」活动时：情境说明 + 快速项目跳转 */
export default function GlobalSideRail() {
  const { shell, projects, openProject } = useShellStore();

  if (shell.kind !== "global" || shell.view === "home") {
    return <ProjectRail />;
  }

  const links = LINKS[shell.view];

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="border-b border-ink-100 px-3 py-2.5">
        <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-400">
          {shell.view === "templates"
            ? "模板"
            : shell.view === "machine"
              ? "本机"
              : shell.view === "account"
                ? "账号"
                : "设置"}
        </div>
        <div className="mt-2 space-y-1">
          {links.map((l) => (
            <div
              key={l.title}
              className="rounded-md border border-ink-100 bg-ink-50/70 px-2.5 py-2"
            >
              <div className="text-[12px] font-semibold text-ink-800">{l.title}</div>
              <div className="text-[11px] text-ink-500">{l.desc}</div>
            </div>
          ))}
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-2 py-2">
        <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wide text-ink-400">
          快速打开项目
        </div>
        <div className="space-y-0.5">
          {projects.map((p) => (
            <button
              key={p.id}
              type="button"
              className="side-item"
              onClick={() => openProject(p.id)}
            >
              <StatusDot state={p.runState} />
              <span className="truncate">{p.name}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
