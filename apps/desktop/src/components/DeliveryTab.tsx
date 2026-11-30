import { useEffect, useState } from "react";
import { History, PackageCheck, Rocket, ShieldAlert, ShieldCheck, Wifi } from "lucide-react";
import { useI18n } from "../i18n";
import {
  dispatch,
  type DeployTriggerReportDto,
  type MirrorRaceDto,
  type PreflightReportDto,
} from "../services/bridge";
import ConfirmL3Modal from "./ConfirmL3Modal";

interface RegistryRefreshReportDto {
  asset_kind: string;
  version: string;
  installed_path: string;
  sha256: string;
  verified_ed25519: boolean;
}

interface DeployHistoryEntry {
  target: string;
  version: string;
  dryRun: boolean;
  ok: boolean;
  timestamp: string;
  detail: string;
}

interface Props {
  projectDir: string;
}

function bumpPatchVersion(raw: string): string {
  const trimmed = raw.trim();
  const m = trimmed.match(/^(\d+)\.(\d+)\.(\d+)(.*)$/);
  if (!m) {
    return trimmed ? `${trimmed}-1` : "1.0.1";
  }
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]) + 1;
  return `${major}.${minor}.${patch}${m[4] ?? ""}`;
}

export default function DeliveryTab({ projectDir }: Props) {
  const { t } = useI18n();
  const [preflight, setPreflight] = useState<PreflightReportDto | null>(null);
  const [version, setVersion] = useState("1.0.0");
  const [lastExportedVersion, setLastExportedVersion] = useState<string | null>(null);
  const [bundleOutput, setBundleOutput] = useState<string | null>(null);
  const [mirrorResult, setMirrorResult] = useState<MirrorRaceDto | null>(null);
  const [registryUrl, setRegistryUrl] = useState("");
  const [registryPubkey, setRegistryPubkey] = useState("");
  const [registryBusy, setRegistryBusy] = useState(false);
  const [registryResult, setRegistryResult] = useState<RegistryRefreshReportDto | null>(null);
  const [registryError, setRegistryError] = useState<string | null>(null);
  const [deployTarget, setDeployTarget] = useState("1panel");
  const [deployEndpoint, setDeployEndpoint] = useState("");
  const [deployToken, setDeployToken] = useState("");
  const [deployDryRun, setDeployDryRun] = useState(true);
  const [deployResult, setDeployResult] = useState<DeployTriggerReportDto | null>(null);
  const [deployError, setDeployError] = useState<string | null>(null);
  const [deployHistory, setDeployHistory] = useState<DeployHistoryEntry[]>([]);
  const [confirmDeployOpen, setConfirmDeployOpen] = useState(false);
  const [deployBusy, setDeployBusy] = useState(false);
  const [confirmExportOpen, setConfirmExportOpen] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);

  useEffect(() => {
    setPreflight(null);
    setBundleOutput(null);
    setLastExportedVersion(null);
    setDeployResult(null);
    setDeployError(null);
    setDeployHistory([]);
  }, [projectDir]);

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

  const executeExportBundle = async () => {
    setExportBusy(true);
    try {
      const res = await dispatch(projectDir, {
        command: "release_export",
        params: { version },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const payload = res.data as Record<string, unknown>;
        const archivePath =
          (typeof payload.archive_path === "string" && payload.archive_path) ||
          (typeof payload.output_path === "string" && payload.output_path) ||
          (typeof payload.tarball_path === "string" && payload.tarball_path) ||
          null;
        const sha256 =
          (typeof payload.sha256 === "string" && payload.sha256) ||
          (typeof payload.archive_sha256 === "string" && payload.archive_sha256) ||
          (typeof payload.manifest_sha256 === "string" && payload.manifest_sha256) ||
          null;
        const headerLines: string[] = [];
        if (archivePath) {
          headerLines.push(`归档路径: ${archivePath}`);
        }
        if (sha256) {
          headerLines.push(`SHA256: ${sha256}`);
        }
        const jsonBody = JSON.stringify(res.data, null, 2);
        setBundleOutput(
          headerLines.length > 0 ? `${headerLines.join("\n")}\n\n${jsonBody}` : jsonBody
        );
        setLastExportedVersion(version.trim());
      } else if (res.ok) {
        setBundleOutput(JSON.stringify(res.data, null, 2));
        setLastExportedVersion(version.trim());
      } else {
        setBundleOutput(`导出 .tar.gz 失败：${res.error?.message ?? "未知错误"}`);
      }
    } finally {
      setExportBusy(false);
      setConfirmExportOpen(false);
    }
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

  const handleRegistryRefresh = async () => {
    const url = registryUrl.trim();
    const publicKeyB64 = registryPubkey.trim();
    if (!url || !publicKeyB64) {
      setRegistryResult(null);
      setRegistryError("URL / local path and Ed25519 public key (Base64) are required.");
      return;
    }
    setRegistryBusy(true);
    setRegistryError(null);
    try {
      const res = await dispatch(null, {
        command: "registry_refresh",
        params: {
          url,
          public_key_b64: publicKeyB64,
        },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        setRegistryResult(res.data as RegistryRefreshReportDto);
      } else {
        setRegistryResult(null);
        setRegistryError(res.error?.message ?? "Track-B registry refresh failed");
      }
    } finally {
      setRegistryBusy(false);
    }
  };

  const executeDeployTrigger = async () => {
    setDeployBusy(true);
    setDeployError(null);
    try {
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
      const timestamp = new Date().toLocaleTimeString();
      if (res.ok && res.data) {
        const report = res.data as DeployTriggerReportDto;
        setDeployResult(report);
        setDeployHistory((prev) => [
          {
            target: report.target,
            version: report.version,
            dryRun: report.dry_run,
            ok: report.dry_run || report.triggered,
            timestamp,
            detail: report.dry_run
              ? "Dry-Run 命令预览成功"
              : report.triggered
                ? `已触发 (HTTP/Exit: ${report.http_status ?? "OK"})`
                : `触发未完成 (${report.http_status ?? "ERR"})`,
          },
          ...prev.slice(0, 9),
        ]);
      } else {
        const errMsg = res.error?.message ?? "触发外部部署失败";
        setDeployResult(null);
        setDeployError(errMsg);
        setDeployHistory((prev) => [
          {
            target: deployTarget,
            version,
            dryRun: deployDryRun,
            ok: false,
            timestamp,
            detail: errMsg,
          },
          ...prev.slice(0, 9),
        ]);
      }
    } finally {
      setDeployBusy(false);
      setConfirmDeployOpen(false);
    }
  };

  const handleDeployTrigger = () => {
    if (deployDryRun) {
      void executeDeployTrigger();
    } else {
      setConfirmDeployOpen(true);
    }
  };

  const isSameAsLastExported =
    lastExportedVersion !== null && lastExportedVersion === version.trim();

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Delivery Preflight & Bundler */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <div className="flex items-center gap-2">
            <PackageCheck className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">标准交付打包与 5 项安全门禁 (`delivery`)</h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-500">
            发版前自动检查密钥泄露、敏感文件与未修问题，通过后即可生成并导出标准部署归档。
          </p>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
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
          <button
            onClick={() => setConfirmExportOpen(true)}
            disabled={exportBusy}
            className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-50"
          >
            导出交付包 .tar.gz (L3)
          </button>
        </div>

        {isSameAsLastExported && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-1.5 text-[11px] text-amber-900">
            <span>
              提示：当前版本 <code>v{version}</code> 刚已导出，如需再次发布建议递增版本号以免覆盖历史包。
            </span>
            <button
              type="button"
              onClick={() => setVersion(bumpPatchVersion(version))}
              className="rounded border border-amber-300 bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-amber-900 hover:bg-amber-100"
            >
              版本号 +1 ({bumpPatchVersion(version)})
            </button>
          </div>
        )}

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
          <pre
            data-testid="delivery-bundle-output"
            className="max-h-56 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100"
          >
            {bundleOutput}
          </pre>
        )}
      </section>

      {/* Concurrent Mirror Race */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Wifi className="h-5 w-5 text-slate-800" />
              <h2 className="text-base font-semibold">2 秒并发镜像测速 (`runtime-mgr`)</h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">
              安装工具或依赖较慢时，一键测试国内外软件源延迟，自动择优加速下载。
            </p>
          </div>
          <button
            onClick={() => void handleRaceMirrors()}
            className="shrink-0 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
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

      {/* Track-B Signed Registry Hot-Update (Ed25519) - MUST stay mounted & visible in DOM */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("registryRefreshTitle")}</h2>
          </div>
          <button
            data-testid="registry-refresh-btn"
            onClick={() => void handleRegistryRefresh()}
            disabled={registryBusy}
            className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {t("registryRefreshBtn")}
          </button>
        </div>

        <p className="text-xs text-slate-500">{t("registryRefreshDesc")}</p>

        <div className="grid grid-cols-1 gap-2 text-xs md:grid-cols-2">
          <input
            data-testid="registry-url-input"
            value={registryUrl}
            onChange={(e) => setRegistryUrl(e.target.value)}
            placeholder={t("registryRefreshUrlPlaceholder")}
            className="rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
          <input
            data-testid="registry-pubkey-input"
            value={registryPubkey}
            onChange={(e) => setRegistryPubkey(e.target.value)}
            placeholder={t("registryRefreshPubkeyPlaceholder")}
            className="rounded-lg border border-slate-200 px-3 py-1.5 font-mono"
          />
        </div>

        <div
          data-testid="registry-refresh-result"
          className={
            registryResult || registryError
              ? `rounded-xl p-3 text-xs ${
                  registryError
                    ? "border border-rose-200 bg-rose-50 text-rose-700"
                    : "border border-emerald-200 bg-emerald-50 text-emerald-950"
                }`
              : "text-[11px] text-slate-400"
          }
        >
          {registryError ? (
            <div>{registryError}</div>
          ) : registryResult ? (
            <div className="space-y-1 font-mono text-[11px]">
              <div className="font-sans text-xs font-semibold text-emerald-800">
                {t("registryRefreshSuccess")}
              </div>
              <div>
                asset_kind: <strong>{registryResult.asset_kind}</strong> · version:{" "}
                <strong>{registryResult.version}</strong> · verified_ed25519:{" "}
                <strong>{String(registryResult.verified_ed25519)}</strong>
              </div>
              <div className="break-all text-slate-700">sha256: {registryResult.sha256}</div>
              {registryResult.installed_path && (
                <div className="break-all text-slate-600">
                  installed_path: {registryResult.installed_path}
                </div>
              )}
            </div>
          ) : (
            <span>尚未执行热更新；填写官方签名清单地址与公钥后点击右上角按钮即可验证更新。</span>
          )}
        </div>
      </section>

      {/* External Deployment Triggers (1Panel / Coolify / Dokploy / SSH) */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Rocket className="h-5 w-5 text-indigo-600" />
              <h2 className="text-base font-semibold">
                外部运维平台与纯 Rust SSH 发布触发器（L3 人工确认）
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">
              将已通过安全体检的版本发布到 1Panel / Coolify / Dokploy 或远程主机；默认开启 Dry-Run 仅预览命令，安全无副作用。
            </p>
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

        <div className="flex flex-wrap items-center gap-3">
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

        <div className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-[11px] text-slate-600">
          <span className="font-semibold text-slate-700">发版回滚指引：</span>
          若发布后发现线上异常，可先到「安全与模板」页还原发版前的时光机快照，或将上方版本号改为上一个稳定版本重新导出交付包并触发部署。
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

        {deployHistory.length > 0 && (
          <div className="space-y-1.5 rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-slate-700">
              <History className="h-3.5 w-3.5 text-slate-500" />
              <span>本次会话发布记录 ({deployHistory.length})</span>
            </div>
            <div className="space-y-1">
              {deployHistory.map((item, idx) => (
                <div
                  key={`${item.timestamp}-${idx}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white px-2.5 py-1.5 text-[11px]"
                >
                  <span className="font-mono text-slate-700">
                    {item.timestamp} · {item.target} · v{item.version}
                    {item.dryRun ? " (Dry-Run)" : ""}
                  </span>
                  <span className={item.ok ? "text-emerald-700" : "text-rose-700"}>
                    {item.detail}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      <ConfirmL3Modal
        open={confirmExportOpen}
        title="确认导出交付包 .tar.gz (L3)"
        description="本次操作属于 L3 人工授权导出，将打包当前版本交付包为 .tar.gz 归档并输出归档路径与 SHA256 校验值。"
        targetSummary={`release_export · v${version} (${projectDir.trim() || "当前项目目录"})`}
        busy={exportBusy}
        onCancel={() => setConfirmExportOpen(false)}
        onConfirm={() => void executeExportBundle()}
      />

      <ConfirmL3Modal
        open={confirmDeployOpen}
        title="确认真实触发外部生产部署 (L3)"
        description="您已关闭 Dry-Run，本次操作将真实向外部运维平台或远程主机发起发布部署请求，请确认版本号与目标地址无误。"
        targetSummary={`${deployTarget} v${version} -> ${deployEndpoint.trim() || "(未填写终点)"}`}
        danger
        busy={deployBusy}
        onCancel={() => setConfirmDeployOpen(false)}
        onConfirm={() => void executeDeployTrigger()}
      />
    </div>
  );
}
