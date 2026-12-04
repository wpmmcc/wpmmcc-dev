import { useMemo, useState } from "react";
import { ISSUE_STATUS_LABEL } from "../../data/seed";
import { useShellStore } from "../../store/ShellStore";
import type { IssueStatus, ProjectItem } from "../../types";
import TipBanner from "../TipBanner";
import {
  Badge,
  Button,
  EmptyHint,
  Field,
  Panel,
  PanelHeader,
  TextArea,
  TextInput,
} from "../ui/primitives";

const FILTERS: Array<IssueStatus | "all"> = ["all", "open", "retest", "closed"];

export default function IssuesView({ project }: { project: ProjectItem }) {
  const {
    issues,
    setIssueStatus,
    addIssue,
    toast,
    adapters,
    agentRuns,
    connectAdapter,
  } = useShellStore();
  const [filter, setFilter] = useState<(typeof FILTERS)[number]>("all");
  const [title, setTitle] = useState("");
  const [plain, setPlain] = useState("");

  const list = useMemo(() => {
    return issues
      .filter((i) => i.projectId === project.id)
      .filter((i) => filter === "all" || i.status === filter);
  }, [issues, project.id, filter]);

  const runs = agentRuns.filter((r) => r.projectId === project.id);

  return (
    <div className="mx-auto grid max-w-4xl gap-4 animate-fade-up">
      <TipBanner id="issues-tip">
        对应「问题与 Agent」：白话 Issue、复测确认，以及适配器扫描接入与 agent_runs 只读观测。
      </TipBanner>

      <Panel>
        <PanelHeader title="登记问题" desc="用大白话描述；修好后可复测确认或打回。" />
        <div className="space-y-3 px-4 py-4">
          <Field label="标题">
            <TextInput
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="例如：提交后没有成功提示"
            />
          </Field>
          <Field label="现象（白话）">
            <TextArea
              rows={3}
              value={plain}
              onChange={(e) => setPlain(e.target.value)}
              placeholder="我刚才点了… 然后看到…"
            />
          </Field>
          <Button
            disabled={!title.trim() || !plain.trim()}
            onClick={() => {
              addIssue(project.id, title, plain);
              setTitle("");
              setPlain("");
            }}
          >
            提交 Issue
          </Button>
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="问题中心"
          desc={project.agent ? `当前关联 Agent：${project.agent}` : "尚未连接 Agent"}
          action={
            <div className="flex flex-wrap gap-1">
              {FILTERS.map((f) => (
                <Button
                  key={f}
                  size="sm"
                  variant={filter === f ? "primary" : "secondary"}
                  onClick={() => setFilter(f)}
                >
                  {f === "all" ? "全部" : ISSUE_STATUS_LABEL[f]}
                </Button>
              ))}
            </div>
          }
        />
        <div className="divide-y divide-ink-100">
          {list.length === 0 && (
            <div className="p-4">
              <EmptyHint>没有匹配的问题</EmptyHint>
            </div>
          )}
          {list.map((issue) => (
            <div key={issue.id} className="px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs text-ink-400">{issue.id}</span>
                <Badge
                  tone={
                    issue.status === "retest"
                      ? "warn"
                      : issue.status === "closed"
                        ? "good"
                        : "neutral"
                  }
                >
                  {ISSUE_STATUS_LABEL[issue.status]}
                </Badge>
                {issue.fromAgent && <Badge tone="accent">{issue.fromAgent}</Badge>}
              </div>
              <div className="mt-1 font-semibold text-ink-900">{issue.title}</div>
              <p className="mt-1 text-sm text-ink-600">{issue.plain}</p>
              <div className="mt-2 flex flex-wrap gap-2">
                {issue.status === "open" && (
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      setIssueStatus(issue.id, "retest");
                      toast("已标记为待复测（可绑定 run.json 目标）");
                    }}
                  >
                    标记待复测
                  </Button>
                )}
                {issue.status === "retest" && (
                  <>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => toast(`已对 ${issue.id} 重跑验证（演示）`)}
                    >
                      重跑验证
                    </Button>
                    <Button size="sm" onClick={() => setIssueStatus(issue.id, "closed")}>
                      确认修好
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => setIssueStatus(issue.id, "open")}
                    >
                      还是不行
                    </Button>
                  </>
                )}
                {issue.status === "closed" && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setIssueStatus(issue.id, "open")}
                  >
                    重新打开
                  </Button>
                )}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="Agent 适配器"
          desc="已连接 → 本机已装 → 新手推荐。接入时备份原配置并写入项目规则。"
        />
        <div className="divide-y divide-ink-100">
          {adapters.map((a) => (
            <div key={a.id} className="flex items-center gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <div className="font-semibold text-ink-900">{a.name}</div>
                <div className="text-xs text-ink-500">
                  {a.status} · {a.scope === "project" ? "项目级" : "全局"}
                </div>
              </div>
              <Badge
                tone={
                  a.status === "connected"
                    ? "good"
                    : a.status === "installed"
                      ? "accent"
                      : "neutral"
                }
              >
                {a.status === "connected"
                  ? "已连接"
                  : a.status === "installed"
                    ? "已安装"
                    : "推荐"}
              </Badge>
              {a.status !== "connected" && (
                <Button size="sm" onClick={() => connectAdapter(a.id)}>
                  接入到本项目
                </Button>
              )}
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="Agent 运行记录" desc="只读观测，不充当 LLM 编排器。" />
        <div className="divide-y divide-ink-100">
          {runs.length === 0 && (
            <div className="p-4">
              <EmptyHint>本项目暂无运行记录</EmptyHint>
            </div>
          )}
          {runs.map((r) => (
            <div key={r.id} className="flex items-center justify-between gap-3 px-4 py-3 text-sm">
              <div>
                <div className="font-medium text-ink-900">{r.summary}</div>
                <div className="text-xs text-ink-500">
                  {r.adapter} · {r.at}
                  {r.linkedIssue ? ` · ${r.linkedIssue}` : ""}
                </div>
              </div>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}
