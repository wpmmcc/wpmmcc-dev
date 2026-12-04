import { useMemo, useState } from "react";
import { useShellStore } from "../../store/ShellStore";
import type { ProjectItem } from "../../types";
import { Badge, Button, EmptyHint, Panel, PanelHeader, ProgressBar } from "../ui/primitives";

export default function DeliveryView({ project }: { project: ProjectItem }) {
  const { deployHistory, issues, runPreflight, runExport, goGlobal } = useShellStore();
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<"idle" | "pass" | "fail">("idle");
  const [progress, setProgress] = useState(0);

  const history = useMemo(
    () => deployHistory.filter((d) => d.projectId === project.id),
    [deployHistory, project.id]
  );
  const openCount = issues.filter(
    (i) => i.projectId === project.id && i.status !== "closed"
  ).length;

  async function onPreflight() {
    setChecking(true);
    setProgress(35);
    setResult("idle");
    const timer = window.setInterval(() => {
      setProgress((p) => Math.min(90, p + 12));
    }, 120);
    const r = await runPreflight(project.id);
    window.clearInterval(timer);
    setProgress(100);
    setResult(r);
    setChecking(false);
  }

  return (
    <div className="mx-auto grid max-w-3xl gap-4 animate-fade-up">
      <Panel>
        <PanelHeader
          title="发布预检"
          desc="检查未关闭问题、敏感文件与密钥泄露风险。"
        />
        <div className="space-y-3 px-4 py-4">
          <div className="flex flex-wrap gap-2 text-sm">
            <Badge tone={openCount ? "warn" : "good"}>
              未关闭问题 {openCount}
            </Badge>
            <Badge tone={project.specFrozen ? "good" : "warn"}>
              {project.specFrozen ? "规格已冻结" : "规格未冻结"}
            </Badge>
            <Badge tone={project.trusted ? "good" : "warn"}>
              {project.trusted ? "已信任" : "未信任"}
            </Badge>
          </div>
          {(checking || progress > 0) && <ProgressBar value={progress} />}
          {result !== "idle" && (
            <div
              className={`rounded-lg px-3 py-2 text-sm ${
                result === "pass"
                  ? "border border-emerald-200 bg-emerald-50 text-emerald-900"
                  : "border border-amber-200 bg-amber-50 text-amber-900"
              }`}
            >
              {result === "pass"
                ? "预检通过，可以导出离线交付包。"
                : "预检未通过：未关闭问题偏多，建议先处理 Issue。"}
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            <Button onClick={onPreflight} disabled={checking}>
              {checking ? "预检中…" : "运行预检"}
            </Button>
            <Button
              variant="secondary"
              disabled={result === "fail"}
              onClick={() => runExport(project.id)}
            >
              导出离线包
            </Button>
            <Button size="sm" variant="ghost" onClick={() => goGlobal("machine")}>
              本机镜像加速
            </Button>
          </div>
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="部署指引"
          desc="导出后提供手动导入说明，不直连生产面板。"
        />
        <ul className="space-y-2 px-4 py-4 text-sm text-ink-700">
          <li>· 产物：`.tar.gz` + `DEPLOY.md`</li>
          <li>· 支持复制到 1Panel / 宝塔 / Coolify / Dokploy 手动导入</li>
          <li>· 密钥安检 Fail-Closed，演示中只展示流程</li>
        </ul>
      </Panel>

      <Panel>
        <PanelHeader title="导出历史" desc="仅当前项目。" />
        <div className="divide-y divide-ink-100">
          {history.length === 0 && (
            <div className="p-4">
              <EmptyHint>还没有导出记录</EmptyHint>
            </div>
          )}
          {history.map((h) => (
            <div key={h.id} className="flex items-center justify-between px-4 py-3">
              <div>
                <div className="text-sm font-medium text-ink-900">{h.at}</div>
                <div className="text-xs text-ink-500">{h.size}</div>
              </div>
              <Badge tone={h.status === "ok" ? "good" : "warn"}>
                {h.status === "ok" ? "成功" : "失败"}
              </Badge>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
