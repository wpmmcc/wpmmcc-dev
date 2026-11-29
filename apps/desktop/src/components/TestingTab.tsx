import { useEffect, useState } from "react";
import { Bug, Cpu, Globe, Play, Square } from "lucide-react";
import type {
  PreviewProxyInfo_Serialize,
  PreviewTelemetryEvent_Serialize,
  RunTargetDef_Serialize,
} from "../bindings";
import { useI18n } from "../i18n";
import {
  dispatch,
  getServicePreviewTelemetry,
  listRunTargets,
  listWorkspaceServices,
  startServicePreviewProxy,
  stopServicePreviewProxy,
  type RunExecutionDto,
  type SerialPortInfoDto,
  type WorkspaceServiceBrief_Serialize,
} from "../services/bridge";

interface Props {
  projectDir: string;
  refreshToken?: number;
}

const DEFAULT_PROXY: PreviewProxyInfo_Serialize = {
  running: false,
  proxy_url: null,
  upstream_url: null,
  telemetry_count: 0,
};

export default function TestingTab({ projectDir, refreshToken }: Props) {
  const { t } = useI18n();
  const [services, setServices] = useState<WorkspaceServiceBrief_Serialize[]>([]);
  const [activeServiceTab, setActiveServiceTab] = useState<string>("default");
  const [upstreamMap, setUpstreamMap] = useState<Record<string, string>>({
    default: "http://127.0.0.1:5173",
  });
  const [proxyMap, setProxyMap] = useState<Record<string, PreviewProxyInfo_Serialize>>({});
  const [telemetryMap, setTelemetryMap] = useState<
    Record<string, PreviewTelemetryEvent_Serialize[]>
  >({});

  const [targets, setTargets] = useState<RunTargetDef_Serialize[]>([]);
  const [selectedTarget, setSelectedTarget] = useState<string>("");
  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [runResult, setRunResult] = useState<RunExecutionDto | null>(null);
  const [issueNotice, setIssueNotice] = useState<string | null>(null);
  const [serialPorts, setSerialPorts] = useState<SerialPortInfoDto[]>([]);
  const [serialTarget, setSerialTarget] = useState("");
  const [serialLines, setSerialLines] = useState<string[]>([]);
  const [serialErr, setSerialErr] = useState<string | null>(null);

  useEffect(() => {
    if (!projectDir.trim()) {
      setServices([]);
      setTargets([]);
      return;
    }
    void Promise.all([listRunTargets(projectDir), listWorkspaceServices(projectDir)]).then(
      ([runList, svcList]) => {
        setTargets(runList);
        if (runList.length > 0 && !selectedTarget) {
          setSelectedTarget(runList[0].id);
        }
        setServices(svcList);
        setUpstreamMap((prev) => {
          const next = { ...prev };
          for (const svc of svcList) {
            if (!next[svc.id]) {
              next[svc.id] =
                svc.health_url ??
                (svc.port ? `http://127.0.0.1:${svc.port}` : "http://127.0.0.1:8080");
            }
          }
          return next;
        });
      }
    );
  }, [projectDir, refreshToken]);

  const currentUpstream = upstreamMap[activeServiceTab] ?? "http://127.0.0.1:5173";
  const currentProxy = proxyMap[activeServiceTab] ?? DEFAULT_PROXY;
  const currentTelemetry = telemetryMap[activeServiceTab] ?? [];

  const handleStartProxy = async () => {
    const info = await startServicePreviewProxy(activeServiceTab, currentUpstream);
    setProxyMap((prev) => ({ ...prev, [activeServiceTab]: info }));
  };

  const handleStopProxy = async () => {
    const info = await stopServicePreviewProxy(activeServiceTab);
    setProxyMap((prev) => ({ ...prev, [activeServiceTab]: info }));
  };

  const handleRefreshTelemetry = async () => {
    const evs = await getServicePreviewTelemetry(activeServiceTab);
    setTelemetryMap((prev) => ({ ...prev, [activeServiceTab]: evs }));
  };

  const handleExecuteTarget = async () => {
    if (!selectedTarget) return;
    const res = await dispatch(projectDir, {
      command: "test_run",
      params: { target_id: selectedTarget, inputs: paramValues },
    });
    if (res.ok && res.data) {
      setRunResult(res.data as RunExecutionDto);
    }
  };

  const handleCreateIssueFromFailure = async () => {
    const description = runResult
      ? `脚本目标 ${runResult.target_id} 退出码 ${runResult.exit_code}\n${runResult.stderr_excerpt}`
      : currentTelemetry.map((ev) => `[${ev.kind}] ${ev.message}`).join("\n");
    const res = await dispatch(projectDir, {
      command: "issue_create",
      params: {
        title: `测试运行发现异常 (${activeServiceTab})`,
        description: description || "用户反馈页面或脚本运行结果不符合预期",
      },
    });
    setIssueNotice(res.ok ? "已携带脱敏现场日志一键生成 Issue！" : `生成失败：${res.error?.message}`);
  };

  const activeTarget = targets.find((tg) => tg.id === selectedTarget);

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Multi-Service Axum Local Reverse Proxy Web Preview */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">Web 反代预览与探针抓错</h2>
          </div>
          {currentProxy.running ? (
            <button
              onClick={() => void handleStopProxy()}
              className="flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1 text-xs text-white"
            >
              <Square className="h-3 w-3" /> 停止代理
            </button>
          ) : (
            <button
              onClick={() => void handleStartProxy()}
              className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1 text-xs text-white"
            >
              <Play className="h-3 w-3" /> 启动本地反代
            </button>
          )}
        </div>

        {/* Service Preview Switcher */}
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-[11px] font-medium text-slate-500">{t("serviceTabsLabel")}:</span>
          <button
            onClick={() => setActiveServiceTab("default")}
            className={`rounded-md px-2 py-1 ${
              activeServiceTab === "default"
                ? "bg-slate-900 text-white"
                : "bg-slate-100 text-slate-700 hover:bg-slate-200"
            }`}
          >
            {t("defaultPreviewTab")}
          </button>
          {services.map((svc) => (
            <button
              key={svc.id}
              onClick={() => setActiveServiceTab(svc.id)}
              className={`rounded-md px-2 py-1 ${
                activeServiceTab === svc.id
                  ? "bg-emerald-600 text-white"
                  : "bg-slate-100 text-slate-700 hover:bg-slate-200"
              }`}
            >
              {svc.label} ({svc.id})
            </button>
          ))}
        </div>

        <input
          value={currentUpstream}
          onChange={(e) =>
            setUpstreamMap((prev) => ({ ...prev, [activeServiceTab]: e.target.value }))
          }
          placeholder="上游站点地址，如 http://127.0.0.1:3000"
          className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs"
        />

        {currentProxy.running && currentProxy.proxy_url ? (
          <div className="space-y-2">
            <div className="text-xs text-emerald-700">
              [{activeServiceTab}] 反代就绪（已剥离 X-Frame-Options/CSP）：
              <code>{currentProxy.proxy_url}</code>
            </div>
            <iframe
              title={`wpmmcc-web-preview-${activeServiceTab}`}
              src={currentProxy.proxy_url}
              className="h-56 w-full rounded-xl border border-slate-200 bg-white"
            />
          </div>
        ) : (
          <div className="rounded-xl border border-dashed border-slate-200 p-6 text-center text-xs text-slate-400">
            启动反代后将在此加载本地站点 [{activeServiceTab}]，并自动收集脱敏 Console/HTTP 报错。
          </div>
        )}

        <div className="flex items-center justify-between">
          <button
            onClick={() => void handleRefreshTelemetry()}
            className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50"
          >
            拉取捕获报错 ({currentTelemetry.length})
          </button>
          <button
            onClick={() => void handleCreateIssueFromFailure()}
            className="flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1 text-xs text-white hover:bg-amber-700"
          >
            <Bug className="h-3.5 w-3.5" /> 一键转为 Issue
          </button>
        </div>
      </section>

      {/* Declarative run.json Runner */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <h2 className="text-base font-semibold">脚本与 AI 表单测试台 (`run.json`)</h2>
        {targets.length === 0 ? (
          <p className="text-xs text-slate-500">当前项目尚未配置 `run.json` 测试目标。</p>
        ) : (
          <div className="space-y-3 text-xs">
            <select
              value={selectedTarget}
              onChange={(e) => setSelectedTarget(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2"
            >
              {targets.map((tg) => (
                <option key={tg.id} value={tg.id}>
                  {tg.label} ({tg.id})
                </option>
              ))}
            </select>

            {activeTarget?.inputs?.map((inp) => (
              <div key={inp.name}>
                <label className="mb-1 block font-medium text-slate-600">{inp.label}</label>
                <input
                  value={paramValues[inp.name] ?? inp.default ?? ""}
                  onChange={(e) =>
                    setParamValues((prev) => ({ ...prev, [inp.name]: e.target.value }))
                  }
                  className="w-full rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
                />
              </div>
            ))}

            <button
              onClick={() => void handleExecuteTarget()}
              className="w-full rounded-lg bg-slate-900 px-4 py-2 font-medium text-white hover:bg-slate-800"
            >
              在隔离环境中运行测试
            </button>

            {runResult && (
              <div className="space-y-1.5 rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
                <div>
                  退出码: {runResult.exit_code} · 耗时: {runResult.duration_ms} ms
                </div>
                {runResult.stdout_excerpt && <pre>{runResult.stdout_excerpt}</pre>}
                {runResult.stderr_excerpt && (
                  <pre className="text-rose-300">{runResult.stderr_excerpt}</pre>
                )}
              </div>
            )}
          </div>
        )}
        {issueNotice && <p className="text-xs text-emerald-700">{issueNotice}</p>}
      </section>

      {/* Hardware Serial Port Scanner & Monitor (Phase 3) */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Cpu className="h-5 w-5 text-slate-800" />
            <h2 className="text-base font-semibold">
              硬件串口监视器与 App / 固件环境探测 (`app_hw`)
            </h2>
          </div>
          <button
            onClick={() => {
              setSerialErr(null);
              void dispatch(null, { command: "hardware_serial_list" }).then((res) => {
                if (res.ok && res.data && typeof res.data === "object" && "ports" in res.data) {
                  const list = (res.data as { ports: SerialPortInfoDto[] }).ports;
                  setSerialPorts(list);
                  if (list.length > 0 && !serialTarget) {
                    setSerialTarget(list[0].port_name);
                  }
                }
              });
            }}
            className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
          >
            扫描本机串口 ({serialPorts.length})
          </button>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
          <input
            value={serialTarget}
            onChange={(e) => setSerialTarget(e.target.value)}
            placeholder="/dev/cu.usbserial-... 或模拟串口日志路径"
            className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
          <button
            onClick={() => {
              if (!serialTarget.trim()) return;
              setSerialErr(null);
              void dispatch(null, {
                command: "hardware_serial_read",
                params: { port: serialTarget.trim(), max_lines: 50 },
              }).then((res) => {
                if (res.ok && res.data && typeof res.data === "object" && "lines" in res.data) {
                  setSerialLines((res.data as { lines: string[] }).lines);
                } else {
                  setSerialErr(res.error?.message ?? "读取串口失败");
                }
              });
            }}
            className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
          >
            抓取最新 50 行串口输出
          </button>
        </div>

        {serialPorts.length > 0 && (
          <div className="flex flex-wrap gap-1.5 text-[11px]">
            {serialPorts.map((p) => (
              <button
                key={p.port_name}
                onClick={() => setSerialTarget(p.port_name)}
                className="rounded-full bg-slate-100 px-2.5 py-1 font-mono text-slate-700 hover:bg-slate-200"
              >
                {p.port_name} ({p.kind})
              </button>
            ))}
          </div>
        )}
        {serialErr && <div className="text-xs text-rose-600">{serialErr}</div>}
        {serialLines.length > 0 && (
          <pre className="max-h-40 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
            {serialLines.join("\n")}
          </pre>
        )}
      </section>
    </div>
  );
}
