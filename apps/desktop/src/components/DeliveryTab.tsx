import { useState } from "react";
import { PackageCheck, Rocket, ShieldAlert, Wifi } from "lucide-react";
import {
  dispatch,
  type DeployTriggerReportDto,
  type MirrorRaceDto,
  type PreflightReportDto,
} from "../services/bridge";

interface Props {
  projectDir: string;
}

export default function DeliveryTab({ projectDir }: Props) {
  const [preflight, setPreflight] = useState<PreflightReportDto | null>(null);
  const [version, setVersion] = useState("1.0.0");
  const [bundleOutput, setBundleOutput] = useState<string | null>(null);
  const [mirrorResult, setMirrorResult] = useState<MirrorRaceDto | null>(null);
  const [deployTarget, setDeployTarget] = useState("1panel");
  const [deployEndpoint, setDeployEndpoint] = useState("");
  const [deployToken, setDeployToken] = useState("");
  const [deployDryRun, setDeployDryRun] = useState(true);
  const [deployResult, setDeployResult] = useState<DeployTriggerReportDto | null>(null);
  const [deployError, setDeployError] = useState<string | null>(null);

  const handlePreflight = async () => {
    const res = await dispatch(projectDir, { command: "release_preflight" });
    if (res.ok && res.data) {
      setPreflight(res.data as PreflightReportDto);
    }
  };

  const handlePrepareBundle = async () => {
    const res = await dispatch(projectDir, { command: "release_prepare", params: { version } });
    setBundleOutput(
      res.ok
        ? JSON.stringify(res.data, null, 2)
        : `打包被门禁拦截：${res.error?.message ?? "未知错误"}`
    );
  };

  const handleRaceMirrors = async () => {
    const res = await dispatch(null, {
      command: "mirror_race",
      params: { preset: "auto" },
    });
    if (res.ok && res.data) {
      setMirrorResult(res.data as MirrorRaceDto);
    }
  };

  const handleDeployTrigger = async () => {
    setDeployError(null);
    const res = await dispatch(projectDir, {
      command: "release_trigger",
      params: {
        target: deployTarget,
        version,
        endpoint: deployEndpoint.trim() || null,
        token: deployToken.trim() || null,
        dry_run: deployDryRun,
      },
    });
    if (res.ok && res.data) {
      setDeployResult(res.data as DeployTriggerReportDto);
    } else {
      setDeployResult(null);
      setDeployError(res.error?.message ?? "触发外部部署失败");
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Delivery Preflight & Bundler */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <PackageCheck className="h-5 w-5 text-emerald-600" />
          <h2 className="text-base font-semibold">标准交付打包与 5 项安全门禁 (`delivery`)</h2>
        </div>

        <div className="flex gap-2 text-xs">
          <input
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder="版本号如 1.0.0"
            className="w-32 rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
          <button
            onClick={() => void handlePreflight()}
            className="rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50"
          >
            运行发版体检
          </button>
          <button
            onClick={() => void handlePrepareBundle()}
            className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
          >
            生成标准交付包
          </button>
        </div>

        {preflight && (
          <div className="space-y-2 rounded-xl bg-slate-50 p-3 text-xs">
            <div className="flex items-center gap-1.5 font-semibold">
              <ShieldAlert className="h-4 w-4 text-amber-600" />
              {preflight.passed ? "安全门禁通过" : `拦截：${preflight.error_count} 个高危项`}
              （告警 {preflight.warning_count}）
            </div>
            {preflight.findings.map((f, idx) => (
              <div key={idx} className="rounded bg-white p-2 text-[11px] text-slate-700">
                [{f.severity}] {f.rule} · <code>{f.file}</code>: {f.message}
              </div>
            ))}
          </div>
        )}

        {bundleOutput && (
          <pre className="max-h-56 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
            {bundleOutput}
          </pre>
        )}
      </section>

      {/* Concurrent Mirror Race */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Wifi className="h-5 w-5 text-slate-800" />
            <h2 className="text-base font-semibold">2 秒并发镜像测速 (`runtime-mgr`)</h2>
          </div>
          <button
            onClick={() => void handleRaceMirrors()}
            className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
          >
            立即测速择优
          </button>
        </div>
        {mirrorResult ? (
          <div className="space-y-2 text-xs">
            <div className="rounded-lg bg-emerald-50 p-2.5 text-emerald-900">
              最优源：<code>{mirrorResult.winner_url ?? "无可用候选"}</code> ({mirrorResult.latency_ms} ms)
            </div>
            {mirrorResult.tested.map((m) => (
              <div
                key={m.name}
                className="flex items-center justify-between rounded-lg bg-slate-50 px-3 py-2"
              >
                <span className="font-medium">{m.name}</span>
                <span className={m.ok ? "text-emerald-700" : "text-rose-600"}>
                  {m.ok ? `${m.latency_ms} ms` : m.error ?? "失败"}
                </span>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-slate-500">
            点击「立即测速择优」并发测试国内外候选源，2 秒内选出最快下载镜像。
          </p>
        )}
      </section>

      {/* External Deployment Triggers (1Panel / Coolify / Dokploy / SSH) */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Rocket className="h-5 w-5 text-indigo-600" />
            <h2 className="text-base font-semibold">
              外部运维平台与纯 Rust SSH 发布触发器（L3 人工确认）
            </h2>
          </div>
          <label className="flex items-center gap-1.5 text-xs text-slate-600">
            <input
              type="checkbox"
              checked={deployDryRun}
              onChange={(e) => setDeployDryRun(e.target.checked)}
              className="rounded border-slate-300"
            />
            Dry-Run 仅预览命令
          </label>
        </div>

        <div className="grid grid-cols-1 gap-2 text-xs md:grid-cols-4">
          <select
            value={deployTarget}
            onChange={(e) => setDeployTarget(e.target.value)}
            className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium"
          >
            <option value="1panel">1Panel Webhook</option>
            <option value="coolify">Coolify Webhook</option>
            <option value="dokploy">Dokploy API</option>
            <option value="ssh">SSH / Compose (russh)</option>
          </select>
          <input
            value={deployEndpoint}
            onChange={(e) => setDeployEndpoint(e.target.value)}
            placeholder={
              deployTarget === "ssh"
                ? "ssh://deploy@host:22"
                : "https://panel.example.com/api/v1/deploy"
            }
            className="rounded-lg border border-slate-200 px-3 py-1.5 font-mono md:col-span-2"
          />
          <input
            type="password"
            value={deployToken}
            onChange={(e) => setDeployToken(e.target.value)}
            placeholder={deployTarget === "ssh" ? "SSH 密码或私钥路径" : "Webhook / API Token"}
            className="rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => void handleDeployTrigger()}
            className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
          >
            {deployDryRun ? "预览外部触发计划 (v" + version + ")" : "确认触发外部部署"}
          </button>
          <span className="text-[11px] text-slate-500">
            除本机回环地址外强制要求 HTTPS；SSH 使用纯 Rust russh（零 OpenSSL）。
          </span>
        </div>

        {deployError && (
          <div className="rounded-lg bg-rose-50 p-2.5 text-xs text-rose-700">{deployError}</div>
        )}
        {deployResult && (
          <div className="space-y-1.5 rounded-xl bg-slate-50 p-3 text-xs">
            <div className="font-medium text-slate-800">
              目标：{deployResult.target} · v{deployResult.version} ·{" "}
              {deployResult.dry_run
                ? "Dry-Run 预演"
                : deployResult.triggered
                  ? `已触发 (HTTP/Exit: ${deployResult.http_status ?? "OK"})`
                  : `未完成 (${deployResult.http_status ?? "错误"})`}
            </div>
            <pre className="overflow-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-100">
              {deployResult.command_preview}
            </pre>
            {deployResult.response_excerpt && (
              <div className="text-[11px] text-slate-600">{deployResult.response_excerpt}</div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
