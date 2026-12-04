import { useMemo, useState } from "react";
import { ENGINE_LABEL } from "../../data/seed";
import { useShellStore } from "../../store/ShellStore";
import type { ProjectItem } from "../../types";
import TipBanner from "../TipBanner";
import {
  Badge,
  Button,
  EmptyHint,
  Panel,
  PanelHeader,
  ProgressBar,
} from "../ui/primitives";

export default function EnvironmentView({ project }: { project: ProjectItem }) {
  const {
    services,
    toggleService,
    stopAllServices,
    toast,
    setProjectView,
    goGlobal,
    runtimes,
    prepareEnv,
    pruneProjectStorage,
  } = useShellStore();
  const [selectedLog, setSelectedLog] = useState<string | null>(null);
  const [pruning, setPruning] = useState(false);
  const [preparing, setPreparing] = useState(false);

  const list = useMemo(
    () => services.filter((s) => s.projectId === project.id),
    [services, project.id]
  );
  const env = project.env;
  const usedPct = Math.round((env.storageUsedMb / env.storageBudgetMb) * 100);
  const running = list.filter((s) => s.state === "running");
  const logService = list.find((s) => s.id === selectedLog) ?? running[0] ?? list[0];

  const hostRuntimeHints = [
    env.nodeVersion && runtimes.find((r) => r.name.startsWith("Node")),
    env.pythonVersion && runtimes.find((r) => r.name.startsWith("Python")),
    env.engine !== "native" && runtimes.find((r) => r.name === "Podman"),
  ].filter(Boolean);

  function pruneStorage() {
    setPruning(true);
    window.setTimeout(() => {
      pruneProjectStorage(project.id, 120);
      setPruning(false);
      toast("已清理悬空镜像缓存约 120 MB（演示）");
    }, 900);
  }

  return (
    <div className="mx-auto grid max-w-5xl gap-4 animate-fade-up">
      <TipBanner id={`env-${project.id}`}>
        「项目环境」对应当前产品里预览页的环境启停能力，并补上容器引擎、配方与存储占用看板。
        本机全局运行时装在「本机环境」；这里只看<strong>当前项目</strong>用到了什么。
      </TipBanner>

      <Panel>
        <PanelHeader
          title="环境配方"
          desc="来自 workspace.toml / 初始化 profile 的只读摘要（演示）。"
          action={
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={preparing}
                onClick={() => {
                  setPreparing(true);
                  prepareEnv(project.id);
                  window.setTimeout(() => setPreparing(false), 1100);
                }}
              >
                {preparing ? "Prepare…" : "Prepare 环境"}
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setProjectView("preview")}>
                去测试预览
              </Button>
            </div>
          }
        />
        <div className="grid gap-4 px-4 py-4 sm:grid-cols-2 lg:grid-cols-4">
          <Metric label="引擎" value={ENGINE_LABEL[env.engine]} />
          <Metric label="配方" value={env.recipe} />
          <Metric
            label="语言运行时"
            value={[env.nodeVersion && `Node ${env.nodeVersion}`, env.pythonVersion && `Python ${env.pythonVersion}`]
              .filter(Boolean)
              .join(" · ") || "—"}
          />
          <Metric label="配置来源" value={env.composeFile ?? "—"} mono />
        </div>
        {env.advisories.length > 0 && (
          <ul className="space-y-1 border-t border-ink-100 px-4 py-3 text-sm text-ink-600">
            {env.advisories.map((a) => (
              <li key={a}>· {a}</li>
            ))}
          </ul>
        )}
      </Panel>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel>
          <PanelHeader
            title="服务与容器"
            desc={`${running.length}/${list.length} 运行中`}
            action={
              <Button
                size="sm"
                variant="secondary"
                disabled={!running.length}
                onClick={() => stopAllServices(project.id)}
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
              <div key={s.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-ink-900">{s.name}</span>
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
                    {s.health && s.health !== "unknown" && (
                      <Badge tone={s.health === "healthy" ? "good" : "warn"}>
                        {s.health}
                      </Badge>
                    )}
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-ink-400">
                    {s.image ?? "native process"}
                    {s.port ? ` · :${s.port}` : ""}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setSelectedLog(s.id)}
                >
                  日志
                </Button>
                <Button
                  size="sm"
                  variant={s.state === "running" ? "secondary" : "primary"}
                  disabled={s.state === "starting" || s.state === "stopping" || !project.trusted}
                  onClick={() => {
                    if (!project.trusted) {
                      toast("请先信任项目再启停环境");
                      return;
                    }
                    toggleService(s.id);
                  }}
                >
                  {s.state === "running" ? "停止" : "启动"}
                </Button>
              </div>
            ))}
          </div>
          {!project.trusted && (
            <div className="border-t border-amber-100 bg-amber-50 px-4 py-2 text-xs text-amber-900">
              未信任项目：环境启停已锁定。请先到「安全与密钥」处理。
            </div>
          )}
        </Panel>

        <Panel>
          <PanelHeader title="服务日志" desc={logService ? logService.name : "选择服务"} />
          <div className="px-4 py-4">
            {logService ? (
              <div className="min-h-[160px] rounded-lg border border-ink-100 bg-ink-950 px-3 py-2 font-mono text-[11px] text-emerald-200">
                {(logService.logTail?.length
                  ? logService.logTail
                  : ["(no recent logs — demo)"]
                ).map((line, i) => (
                  <div key={`${line}-${i}`}>{line}</div>
                ))}
                {logService.state === "running" && (
                  <div className="text-ink-400">… stream live (demo)</div>
                )}
              </div>
            ) : (
              <EmptyHint>没有可查看的服务</EmptyHint>
            )}
          </div>
        </Panel>
      </div>

      <Panel>
        <PanelHeader
          title="存储占用"
          desc="镜像、卷与项目环境占用（演示动态数）。"
          action={
            <Button size="sm" variant="secondary" disabled={pruning} onClick={pruneStorage}>
              {pruning ? "清理中…" : "清理缓存"}
            </Button>
          }
        />
        <div className="space-y-4 px-4 py-4">
          <div>
            <div className="mb-1.5 flex justify-between text-xs text-ink-500">
              <span>
                已用 {env.storageUsedMb} MB / 预算 {env.storageBudgetMb} MB
              </span>
              <span className={usedPct > 80 ? "font-semibold text-amber-700" : ""}>
                {usedPct}%
              </span>
            </div>
            <ProgressBar value={usedPct} />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-ink-400">
                容器镜像
              </div>
              {env.images.length === 0 ? (
                <EmptyHint>无容器镜像</EmptyHint>
              ) : (
                <ul className="space-y-1.5 text-sm text-ink-700">
                  {env.images.map((img) => (
                    <li key={img.name} className="flex justify-between gap-2">
                      <span className="font-mono text-xs">{img.name}</span>
                      <span className="text-ink-400">{img.sizeMb} MB</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-ink-400">
                数据卷
              </div>
              {env.volumes.length === 0 ? (
                <EmptyHint>无持久卷</EmptyHint>
              ) : (
                <ul className="space-y-1.5 text-sm text-ink-700">
                  {env.volumes.map((v) => (
                    <li key={v.name} className="flex justify-between gap-2">
                      <span className="font-mono text-xs">{v.name}</span>
                      <span className="text-ink-400">{v.usedMb} MB</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title="依赖的本机运行时"
          desc="项目配方引用的托管工具；安装入口在全局「本机环境」。"
          action={
            <Button size="sm" variant="ghost" onClick={() => goGlobal("machine")}>
              打开本机环境
            </Button>
          }
        />
        <div className="flex flex-wrap gap-2 px-4 py-4">
          {hostRuntimeHints.length === 0 && (
            <span className="text-sm text-ink-500">无额外本机运行时依赖</span>
          )}
          {hostRuntimeHints.map((rt) =>
            rt ? (
              <Badge key={rt.id} tone={rt.installed ? "good" : "warn"}>
                {rt.name} {rt.version} · {rt.installed ? "已安装" : "未安装"}
              </Badge>
            ) : null
          )}
        </div>
      </Panel>
    </div>
  );
}

function Metric({
  label,
  value,
  mono,
}: {
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div>
      <div className="text-[11px] font-semibold uppercase tracking-wide text-ink-400">
        {label}
      </div>
      <div
        className={`mt-1 text-sm font-medium text-ink-900 ${mono ? "font-mono text-xs" : ""}`}
      >
        {value}
      </div>
    </div>
  );
}
