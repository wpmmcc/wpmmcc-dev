import { useMemo, useState } from "react";
import { useShellStore } from "../../store/ShellStore";
import type { ProjectItem } from "../../types";
import TipBanner from "../TipBanner";
import { Badge, Button, EmptyHint, Field, Panel, PanelHeader, Select, TextInput } from "../ui/primitives";

export default function PreviewView({ project }: { project: ProjectItem }) {
  const { services, toggleService, stopAllServices, toast, addIssue } = useShellStore();
  const list = useMemo(
    () => services.filter((s) => s.projectId === project.id),
    [services, project.id]
  );
  const [scriptArg, setScriptArg] = useState("daily");
  const [probeLog, setProbeLog] = useState<string[]>([
    "preview-proxy ready",
    "injected probe ok",
  ]);

  const running = list.filter((s) => s.state === "running").length;

  return (
    <div className="mx-auto grid max-w-5xl gap-4 lg:grid-cols-2 animate-fade-up">
      <div className="lg:col-span-2">
        <TipBanner id="preview-tip">
          测试与预览负责「怎么验」：反代预览 / run.json / 评测台。容器配方、存储占用请到「项目环境」管理；此处保留快捷启停。
        </TipBanner>
      </div>

      <Panel>
        <PanelHeader
          title="快捷启停"
          desc={`当前 ${running}/${list.length} 个服务在跑 · 完整环境见「项目环境」`}
          action={
            <Button
              size="sm"
              variant="secondary"
              onClick={() => stopAllServices(project.id)}
              disabled={!running}
            >
              全部停止
            </Button>
          }
        />
        <div className="divide-y divide-ink-100">
          {list.length === 0 && (
            <div className="p-4">
              <EmptyHint>该项目没有编排服务</EmptyHint>
            </div>
          )}
          {list.map((s) => (
            <div key={s.id} className="flex items-center gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="font-semibold text-ink-900">{s.name}</div>
                <div className="text-xs text-ink-500">
                  {s.port ? `127.0.0.1:${s.port}` : "无固定端口"}
                </div>
              </div>
              <Badge
                tone={
                  s.state === "running"
                    ? "good"
                    : s.state === "starting" || s.state === "stopping"
                      ? "warn"
                      : "neutral"
                }
              >
                {s.state}
              </Badge>
              <Button
                size="sm"
                variant={s.state === "running" ? "secondary" : "primary"}
                disabled={s.state === "starting" || s.state === "stopping"}
                onClick={() => toggleService(s.id)}
              >
                {s.state === "running" ? "停止" : "启动"}
              </Button>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={
            project.kind === "web"
              ? "网页预览"
              : project.kind === "script"
                ? "脚本测试台"
                : project.kind === "ai-llm"
                  ? "评测 / 对话台"
                  : "多服务预览"
          }
          desc="按项目类型切换形态（演示）。"
        />
        <div className="space-y-3 px-4 py-4">
          {project.kind === "web" && (
            <>
              <div className="overflow-hidden rounded-lg border border-ink-200 bg-gradient-to-br from-ink-50 to-white">
                <div className="flex items-center gap-1.5 border-b border-ink-100 px-3 py-2">
                  <span className="h-2 w-2 rounded-full bg-ink-300" />
                  <span className="h-2 w-2 rounded-full bg-ink-300" />
                  <span className="h-2 w-2 rounded-full bg-ink-300" />
                  <span className="ml-2 font-mono text-[11px] text-ink-400">
                    https://preview.local/{project.id}
                  </span>
                </div>
                <div className="space-y-2 px-4 py-8 text-center">
                  <div className="font-display text-xl font-semibold text-ink-900">
                    {project.name}
                  </div>
                  <p className="text-sm text-ink-500">内嵌预览占位 · 探针可抓 Console / 框选提 Issue</p>
                  <Button
                    size="sm"
                    onClick={() => {
                      setProbeLog((prev) => [
                        `issue draft from selection @ ${new Date().toLocaleTimeString()}`,
                        ...prev,
                      ]);
                      addIssue(project.id, "预览框选问题", "我在预览里框选了一块看不懂的区域。");
                    }}
                  >
                    框选提 Issue
                  </Button>
                </div>
              </div>
              <LogList lines={probeLog} />
            </>
          )}

          {project.kind === "script" && (
            <>
              <Field label="任务">
                <Select value={scriptArg} onChange={(e) => setScriptArg(e.target.value)}>
                  <option value="daily">daily 汇总</option>
                  <option value="weekly">weekly 汇总</option>
                  <option value="dry-run">dry-run</option>
                </Select>
              </Field>
              <Button
                onClick={() => {
                  toast(`已运行脚本任务：${scriptArg}`);
                  setProbeLog((prev) => [
                    `[ok] task=${scriptArg} duration=1.2s`,
                    ...prev,
                  ]);
                }}
              >
                运行主任务
              </Button>
              <LogList lines={probeLog} />
            </>
          )}

          {project.kind === "ai-llm" && (
            <>
              <Field label="评测问题">
                <TextInput defaultValue="年假怎么请？" />
              </Field>
              <div className="grid gap-2 sm:grid-cols-2">
                <ResultCard title="改前" body="请提交 OA，附件证明…" />
                <ResultCard title="改后" body="打开人事系统 → 请假 → 选择年假…" />
              </div>
              <Button size="sm" variant="secondary" onClick={() => toast("已记录并排评测结果（演示）")}>
                保存评测
              </Button>
            </>
          )}

          {project.kind === "monorepo" && (
            <>
              <p className="text-sm text-ink-600">选择要预览的子服务：</p>
              <div className="flex flex-wrap gap-2">
                {list.map((s) => (
                  <Button
                    key={s.id}
                    size="sm"
                    variant={s.state === "running" ? "primary" : "secondary"}
                    onClick={() => toggleService(s.id)}
                  >
                    {s.name}
                  </Button>
                ))}
              </div>
              <LogList lines={["compose plan ready", "ports allocated 3000-3002"]} />
            </>
          )}
        </div>
      </Panel>
    </div>
  );
}

function LogList({ lines }: { lines: string[] }) {
  return (
    <div className="rounded-lg border border-ink-100 bg-ink-950 px-3 py-2 font-mono text-[11px] text-emerald-200">
      {lines.slice(0, 6).map((line, idx) => (
        <div key={`${line}-${idx}`} className="truncate">
          {line}
        </div>
      ))}
    </div>
  );
}

function ResultCard({ title, body }: { title: string; body: string }) {
  return (
    <div className="rounded-lg border border-ink-200 px-3 py-3">
      <div className="text-[11px] font-semibold uppercase tracking-wide text-ink-400">
        {title}
      </div>
      <p className="mt-1 text-sm text-ink-700">{body}</p>
    </div>
  );
}
