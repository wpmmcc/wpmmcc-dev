import {
  Cloud,
  Container,
  FileText,
  KanbanSquare,
  PackageCheck,
  Shield,
  TestTube2,
  TriangleAlert,
} from "lucide-react";
import { KIND_LABEL } from "../data/seed";
import { useShellStore } from "../store/ShellStore";
import type { ProjectViewId } from "../types";
import StatusDot from "./StatusDot";

const NAV: Array<{ id: ProjectViewId; label: string; icon: typeof FileText }> = [
  { id: "overview", label: "概览与规范", icon: FileText },
  { id: "environment", label: "项目环境", icon: Container },
  { id: "board", label: "任务看板", icon: KanbanSquare },
  { id: "preview", label: "测试与预览", icon: TestTube2 },
  { id: "issues", label: "问题与 Agent", icon: TriangleAlert },
  { id: "safety", label: "安全与密钥", icon: Shield },
  { id: "collab", label: "项目协同", icon: Cloud },
  { id: "delivery", label: "交付导出", icon: PackageCheck },
];

export default function ProjectMenuRail() {
  const {
    activeProject,
    shell,
    setProjectView,
    goGlobal,
    issues,
    services,
    projects,
    openProject,
    l3Queue,
  } = useShellStore();

  if (!activeProject || shell.kind !== "project") return null;

  const issueCount = issues.filter(
    (i) =>
      i.projectId === activeProject.id &&
      (i.status === "open" || i.status === "retest")
  ).length;
  const running = services.filter(
    (s) => s.projectId === activeProject.id && s.state === "running"
  ).length;
  const l3Count = l3Queue.filter((item) => item.projectId === activeProject.id)
    .length;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="border-b border-ink-100 px-3 py-2.5">
        <button
          type="button"
          className="mb-2 text-[11px] font-medium text-ink-400 hover:text-ink-700"
          onClick={() => goGlobal("home")}
        >
          ← 全部项目
        </button>
        <div className="rounded-md bg-ink-950 px-2.5 py-2 text-white">
          <div className="truncate text-[13px] font-semibold">
            {activeProject.name}
          </div>
          <div className="mt-1 flex items-center gap-1.5 text-[10px] text-white/60">
            <StatusDot state={activeProject.runState} />
            {KIND_LABEL[activeProject.kind]} · {activeProject.env.engine}
          </div>
        </div>
        <select
          className="mt-2 h-8 w-full rounded-md border border-ink-200 bg-white px-2 text-[12px]"
          value={activeProject.id}
          onChange={(e) => openProject(e.target.value, shell.view)}
          aria-label="切换项目"
        >
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      </div>

      <nav
        className="min-h-0 flex-1 space-y-0.5 overflow-auto px-2 py-2"
        aria-label="项目菜单"
      >
        {NAV.map((item) => {
          const Icon = item.icon;
          const count =
            item.id === "issues"
              ? issueCount
              : item.id === "safety"
                ? l3Count
                : item.id === "environment" || item.id === "preview"
                  ? running
                  : 0;
          return (
            <button
              key={item.id}
              type="button"
              className="side-item"
              data-active={shell.view === item.id}
              onClick={() => setProjectView(item.id)}
            >
              <Icon className="h-3.5 w-3.5 shrink-0 opacity-70" />
              <span className="min-w-0 flex-1 truncate">{item.label}</span>
              {count > 0 && (
                <span className="rounded bg-amber-100 px-1.5 text-[10px] font-semibold text-amber-800">
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </nav>
    </div>
  );
}
