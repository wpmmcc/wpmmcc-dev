import { useShellStore } from "../../store/ShellStore";
import type { ProjectItem } from "../../types";
import TipBanner from "../TipBanner";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../ui/primitives";

export default function OverviewView({ project }: { project: ProjectItem }) {
  const {
    decisions,
    deltas,
    freezeSpec,
    resolveDecision,
    setProjectView,
  } = useShellStore();

  const projectDecisions = decisions.filter((d) => d.projectId === project.id);
  const projectDeltas = deltas.filter((d) => d.projectId === project.id);
  const pending = projectDecisions.filter((d) => !d.resolved);

  const mainline = [
    { label: "确认规范", view: "overview" as const },
    { label: "项目环境", view: "environment" as const },
    { label: "看板推进", view: "board" as const },
    { label: "测试预览", view: "preview" as const },
    { label: "处理 Issue", view: "issues" as const },
    { label: "离线交付", view: "delivery" as const },
  ];

  return (
    <div className="mx-auto grid max-w-4xl gap-4 animate-fade-up">
      <TipBanner id="overview-tip">
        对应现有「概览与规范」。硬件体检 / 建项目向导已挪到全局；这里只做当前项目的 Spec、决策与主线引导。
      </TipBanner>

      <Panel>
        <PanelHeader title="主线引导" desc="从规范到交付的最短路径（可点击跳转）。" />
        <div className="flex flex-wrap gap-2 px-4 py-4">
          {mainline.map((step, idx) => (
            <Button
              key={step.label}
              size="sm"
              variant={idx === 0 ? "primary" : "secondary"}
              onClick={() => setProjectView(step.view)}
            >
              {idx + 1}. {step.label}
            </Button>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="项目启动卡"
          desc="给外部 Agent 的白话摘要与当前基线状态。"
          action={
            <Badge tone={project.specFrozen ? "good" : "warn"}>
              {project.specFrozen ? "规格已冻结" : "规格未冻结"}
            </Badge>
          }
        />
        <div className="space-y-3 px-4 py-4">
          <p className="text-sm leading-relaxed text-ink-700">{project.brief}</p>
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              disabled={project.specFrozen}
              onClick={() => freezeSpec(project.id)}
            >
              {project.specFrozen ? "已冻结基线" : "冻结规格基线"}
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setProjectView("environment")}>
              查看项目环境
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setProjectView("board")}>
              去看板
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setProjectView("preview")}>
              去测试预览
            </Button>
          </div>
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="待拍板决策"
          desc="Agent 提出的选择题，由你确认后写入项目记忆。"
        />
        <div className="divide-y divide-ink-100">
          {projectDecisions.length === 0 && (
            <div className="p-4">
              <EmptyHint>当前没有决策卡</EmptyHint>
            </div>
          )}
          {projectDecisions.map((d) => (
            <div key={d.id} className="px-4 py-3">
              <div className="font-semibold text-ink-900">{d.question}</div>
              {d.resolved ? (
                <div className="mt-2 text-sm text-emerald-800">已选：{d.resolved}</div>
              ) : (
                <div className="mt-2 flex flex-wrap gap-2">
                  {d.options.map((opt) => (
                    <Button
                      key={opt}
                      size="sm"
                      variant="secondary"
                      onClick={() => resolveDecision(d.id, opt)}
                    >
                      {opt}
                    </Button>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
        {pending.length > 0 && (
          <div className="border-t border-ink-100 px-4 py-2 text-xs text-amber-700">
            还有 {pending.length} 项待拍板
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader title="增量变更 Delta" desc="相对冻结基线的可见变化。" />
        <div className="divide-y divide-ink-100">
          {projectDeltas.length === 0 && (
            <div className="p-4">
              <EmptyHint>暂无增量记录</EmptyHint>
            </div>
          )}
          {projectDeltas.map((d) => (
            <div key={d.id} className="flex items-start justify-between gap-3 px-4 py-3">
              <div className="text-sm text-ink-800">{d.summary}</div>
              <div className="shrink-0 text-[11px] text-ink-400">{d.at}</div>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
