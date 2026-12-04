import {
  ArrowLeft,
  Bot,
  Camera,
  Cloud,
  Container,
  FileText,
  KanbanSquare,
  PackageCheck,
  Play,
  Shield,
  TestTube2,
  TriangleAlert,
} from "lucide-react";
import { useMemo, useState } from "react";
import { KIND_LABEL, MODE_LABEL } from "../data/seed";
import { useShellStore } from "../store/ShellStore";
import type { ProjectMode, ProjectViewId } from "../types";
import BrandMark from "./BrandMark";
import StatusDot from "./StatusDot";
import BoardView from "./project/BoardView";
import CollabView from "./project/CollabView";
import DeliveryView from "./project/DeliveryView";
import EnvironmentView from "./project/EnvironmentView";
import IssuesView from "./project/IssuesView";
import OverviewView from "./project/OverviewView";
import PreviewView from "./project/PreviewView";
import SafetyView from "./project/SafetyView";
import { Badge, Button, Modal } from "./ui/primitives";

const PROJECT_NAV: Array<{
  id: ProjectViewId;
  label: string;
  icon: typeof FileText;
}> = [
  { id: "overview", label: "概览与规范", icon: FileText },
  { id: "environment", label: "项目环境", icon: Container },
  { id: "board", label: "任务看板", icon: KanbanSquare },
  { id: "preview", label: "测试与预览", icon: TestTube2 },
  { id: "issues", label: "问题与 Agent", icon: TriangleAlert },
  { id: "safety", label: "安全与密钥", icon: Shield },
  { id: "collab", label: "项目协同", icon: Cloud },
  { id: "delivery", label: "交付导出", icon: PackageCheck },
];

export default function ProjectShell() {
  const {
    activeProject,
    shell,
    goGlobal,
    setProjectView,
    setProjectMode,
    createCheckpoint,
    issues,
    services,
    toast,
  } = useShellStore();
  const [checkpointOpen, setCheckpointOpen] = useState(false);

  const project = activeProject;
  const view = shell.kind === "project" ? shell.view : "overview";

  const issueBadges = useMemo(() => {
    if (!project) return { retest: 0, open: 0 };
    const mine = issues.filter((i) => i.projectId === project.id);
    return {
      retest: mine.filter((i) => i.status === "retest").length,
      open: mine.filter((i) => i.status === "open").length,
    };
  }, [issues, project]);

  const runningCount = useMemo(() => {
    if (!project) return 0;
    return services.filter((s) => s.projectId === project.id && s.state === "running").length;
  }, [project, services]);

  const storagePct = project
    ? Math.round((project.env.storageUsedMb / project.env.storageBudgetMb) * 100)
    : 0;

  if (!project) return null;

  const primaryCta =
    project.kind === "web"
      ? "打开网页预览"
      : project.kind === "script"
        ? "运行主任务"
        : project.kind === "ai-llm"
          ? "打开评测台"
          : "启动服务";

  return (
    <div className="shell-frame grid grid-cols-[240px_1fr] animate-soft-in">
      <aside className="flex flex-col border-r border-ink-200/80 bg-white/55">
        <div className="space-y-3 border-b border-ink-200/70 px-3 py-3">
          <button type="button" onClick={() => goGlobal("home")} className="rail-btn text-ink-500">
            <ArrowLeft className="h-4 w-4" />
            返回项目大厅
          </button>
          <div className="rounded-xl bg-ink-950 px-3 py-3 text-white animate-rail-slide">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="truncate font-display text-[15px] font-semibold">
                  {project.name}
                </div>
                <div className="mt-1 flex items-center gap-2 text-[11px] text-white/65">
                  <StatusDot state={project.runState} />
                  <span>{KIND_LABEL[project.kind]}</span>
                  {project.shared && <span>· 共享</span>}
                </div>
              </div>
              <BrandMark compact />
            </div>
            <div className="mt-3 truncate font-mono text-[10px] text-white/45">
              {project.path}
            </div>
            <div className="mt-2 text-[10px] text-white/55">
              存储 {storagePct}% · {project.env.engine}
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 overflow-auto px-3 py-3" aria-label="项目菜单">
          {PROJECT_NAV.map((item) => {
            const Icon = item.icon;
            const count =
              item.id === "issues"
                ? issueBadges.retest + issueBadges.open
                : item.id === "environment" || item.id === "preview"
                  ? runningCount
                  : 0;
            return (
              <button
                key={item.id}
                type="button"
                className="rail-btn"
                data-active={view === item.id}
                onClick={() => setProjectView(item.id)}
              >
                <Icon className="h-4 w-4 shrink-0 opacity-80" />
                <span className="min-w-0 flex-1 truncate">{item.label}</span>
                {count > 0 && (
                  <span className="rounded-md bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800">
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-ink-200/70 px-4 py-3 text-[11px] text-ink-400">
          菜单仅服务当前项目
        </div>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="flex flex-wrap items-center gap-3 border-b border-ink-200/70 px-6 py-3">
          <div className="min-w-0 flex-1">
            <div className="truncate font-display text-lg font-semibold text-ink-950">
              {project.name}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <ModeSwitch value={project.mode} onChange={setProjectMode} />
              <Badge tone={runningCount ? "good" : "neutral"}>
                <StatusDot state={project.runState} />
                {runningCount ? `${runningCount} 服务运行中` : "环境已休眠"}
              </Badge>
              <Badge tone={storagePct > 80 ? "warn" : "neutral"}>存储 {storagePct}%</Badge>
              <Badge tone={project.agent ? "accent" : "neutral"}>
                <Bot className="h-3 w-3" />
                {project.agent ? `${project.agent} 已接入` : "未连接 Agent"}
              </Badge>
              {!project.trusted && <Badge tone="warn">未信任</Badge>}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button variant="secondary" onClick={() => setProjectView("environment")}>
              项目环境
            </Button>
            <Button variant="secondary" onClick={() => setCheckpointOpen(true)}>
              <Camera className="h-4 w-4" />
              时光机
            </Button>
            <Button
              onClick={() => {
                setProjectView("preview");
                toast(`已跳到测试与预览 · ${primaryCta}`);
              }}
            >
              <Play className="h-4 w-4" />
              {primaryCta}
            </Button>
          </div>
        </header>

        {!project.trusted && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-amber-200 bg-amber-50 px-6 py-2.5 text-sm text-amber-950">
            <span>该项目尚未授予执行信任，环境启停与敏感操作会被拦截。</span>
            <Button size="sm" variant="secondary" onClick={() => setProjectView("safety")}>
              去安全页处理
            </Button>
          </div>
        )}

        <main className="min-h-0 flex-1 overflow-auto px-6 py-5">
          {view === "overview" && <OverviewView project={project} />}
          {view === "environment" && <EnvironmentView project={project} />}
          {view === "board" && <BoardView project={project} />}
          {view === "preview" && <PreviewView project={project} />}
          {view === "issues" && <IssuesView project={project} />}
          {view === "safety" && <SafetyView project={project} />}
          {view === "collab" && <CollabView project={project} />}
          {view === "delivery" && <DeliveryView project={project} />}
        </main>
      </div>

      <Modal
        open={checkpointOpen}
        onClose={() => setCheckpointOpen(false)}
        title="快速创建时光机快照"
        footer={
          <>
            <Button variant="secondary" onClick={() => setCheckpointOpen(false)}>
              取消
            </Button>
            <Button
              onClick={() => {
                createCheckpoint(project.id, `顶栏快照 ${new Date().toLocaleTimeString()}`);
                setCheckpointOpen(false);
                setProjectView("safety");
              }}
            >
              创建并查看
            </Button>
          </>
        }
      >
        <p className="text-sm text-ink-600">
          将为「{project.name}」创建一份演示快照，随后跳到安全与密钥页管理时间线。
        </p>
      </Modal>
    </div>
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
    <div className="inline-flex rounded-lg border border-ink-200 bg-white p-0.5">
      {modes.map((mode) => (
        <button
          key={mode}
          type="button"
          onClick={() => onChange(mode)}
          className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition ${
            value === mode ? "bg-ink-900 text-white" : "text-ink-500 hover:text-ink-800"
          }`}
        >
          {MODE_LABEL[mode]}
        </button>
      ))}
    </div>
  );
}
