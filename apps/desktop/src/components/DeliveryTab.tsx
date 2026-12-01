import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  Check,
  Copy,
  History,
  PackageCheck,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import { useI18n } from "../i18n";
import {
  dispatch,
  type DeployHistoryRecordDto,
  type DeployHistoryReportDto,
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

interface Props {
  projectDir: string;
  refreshToken?: number;
}

type OfflineGuideTab = "docker_compose" | "1panel" | "baota" | "coolify_dokploy";

function bumpPatchVersion(raw: string): string {
  const trimmed = raw.trim().replace(/^v/, "");
  const m = trimmed.match(/^(\d+)\.(\d+)\.(\d+)(.*)$/);
  if (!m) {
    return trimmed ? `${trimmed}-1` : "1.0.1";
  }
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]) + 1;
  return `${major}.${minor}.${patch}${m[4] ?? ""}`;
}

function isPreflightReport(value: unknown): value is PreflightReportDto {
  if (!value || typeof value !== "object") return false;
  const rec = value as Record<string, unknown>;
  return (
    typeof rec.passed === "boolean" &&
    typeof rec.error_count === "number" &&
    typeof rec.warning_count === "number" &&
    Array.isArray(rec.findings)
  );
}

function formatHistoryTimestamp(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString();
}

function fileBasename(rawPath: string): string {
  const normalized = rawPath.replace(/\\/g, "/");
  const idx = normalized.lastIndexOf("/");
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

export default function DeliveryTab({ projectDir, refreshToken }: Props) {
  const { t } = useI18n();
  const activeProjectRef = useRef(projectDir);
  const historySeqRef = useRef(0);

  const [preflight, setPreflight] = useState<PreflightReportDto | null>(null);
  const [version, setVersion] = useState("1.0.0");
  const [existingVersions, setExistingVersions] = useState<string[]>([]);
  const [suggestedNextVersion, setSuggestedNextVersion] = useState("1.0.0");
  const [lastExportedVersion, setLastExportedVersion] = useState<string | null>(null);
  const [bundleOutput, setBundleOutput] = useState<string | null>(null);
  const [mirrorResult, setMirrorResult] = useState<MirrorRaceDto | null>(null);
  const [registryUrl, setRegistryUrl] = useState("");
  const [registryPubkey, setRegistryPubkey] = useState("");
  const [registryBusy, setRegistryBusy] = useState(false);
  const [registryResult, setRegistryResult] = useState<RegistryRefreshReportDto | null>(null);
  const [registryError, setRegistryError] = useState<string | null>(null);
  const [deployHistory, setDeployHistory] = useState<DeployHistoryRecordDto[]>([]);
  const [corruptHistoryWarning, setCorruptHistoryWarning] = useState<string | null>(null);
  const [guideTab, setGuideTab] = useState<OfflineGuideTab>("docker_compose");
  const [copiedGuideKey, setCopiedGuideKey] = useState<string | null>(null);
  const [confirmExportOpen, setConfirmExportOpen] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);

  const loadDeployHistory = async (targetDir: string, syncSuggestedVersion = false) => {
    const seq = ++historySeqRef.current;
    if (!targetDir.trim()) {
      return;
    }
    const res = await dispatch(targetDir, { command: "deploy_history_list" });
    if (seq !== historySeqRef.current || activeProjectRef.current !== targetDir) {
      return;
    }
    if (res.ok && res.data && typeof res.data === "object") {
      const report = res.data as DeployHistoryReportDto;
      setDeployHistory(Array.isArray(report.history) ? report.history : []);
      setExistingVersions(Array.isArray(report.existing_versions) ? report.existing_versions : []);
      setCorruptHistoryWarning(
        typeof report.corrupt_backup_warning === "string" &&
          report.corrupt_backup_warning.trim().length > 0
          ? report.corrupt_backup_warning.trim()
          : null
      );
      const suggested =
        typeof report.suggested_next_version === "string" &&
        report.suggested_next_version.trim().length > 0
          ? report.suggested_next_version.trim()
          : "1.0.0";
      setSuggestedNextVersion(suggested);
      if (syncSuggestedVersion) {
        setVersion(suggested);
      }
    }
  };

  useEffect(() => {
    activeProjectRef.current = projectDir;
    historySeqRef.current += 1;
    setPreflight(null);
    setBundleOutput(null);
    setLastExportedVersion(null);
    setDeployHistory([]);
    setCorruptHistoryWarning(null);
    setExistingVersions([]);
    setSuggestedNextVersion("1.0.0");
    setVersion("1.0.0");
    if (projectDir.trim()) {
      void loadDeployHistory(projectDir, true);
    }
  }, [projectDir]);

  useEffect(() => {
    if (refreshToken && projectDir.trim()) {
      void loadDeployHistory(projectDir, false);
    }
  }, [refreshToken]);

  const handlePreflight = async () => {
    const targetDir = projectDir;
    const res = await dispatch(targetDir, { command: "release_preflight" });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok && res.data) {
      setPreflight(res.data as PreflightReportDto);
    }
  };

  const handlePrepareBundle = async () => {
    const targetDir = projectDir;
    const res = await dispatch(targetDir, {
      command: "release_prepare",
      params: { version, strict: false },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok && res.data && typeof res.data === "object") {
      const payload = res.data as Record<string, unknown>;
      if (isPreflightReport(payload.preflight)) {
        setPreflight(payload.preflight);
      }
    }
    setBundleOutput(
      res.ok
        ? JSON.stringify(res.data, null, 2)
        : `打包被门禁拦截：${res.error?.message ?? "未知错误"}`
    );
    if (res.ok) {
      await loadDeployHistory(targetDir, false);
    }
  };

  const executeExportBundle = async () => {
    const targetDir = projectDir;
    const targetVer = version.trim();
    setExportBusy(true);
    try {
      const res = await dispatch(targetDir, {
        command: "release_export",
        params: { version: targetVer, strict: false },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok && res.data && typeof res.data === "object") {
        const payload = res.data as Record<string, unknown>;
        if (isPreflightReport(payload.preflight)) {
          setPreflight(payload.preflight);
        }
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
        setLastExportedVersion(targetVer.replace(/^v/, ""));
        await loadDeployHistory(targetDir, true);
      } else if (res.ok) {
        setBundleOutput(JSON.stringify(res.data, null, 2));
        setLastExportedVersion(targetVer.replace(/^v/, ""));
        await loadDeployHistory(targetDir, true);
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
        setRegistryError(res.error?.message ?? "签名清单热更新失败");
      }
    } finally {
      setRegistryBusy(false);
    }
  };

  const handleCopyGuideCommand = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedGuideKey(key);
      window.setTimeout(() => {
        setCopiedGuideKey((prev) => (prev === key ? null : prev));
      }, 2000);
    } catch {
      // Clipboard API may be unavailable in restricted headless environments.
    }
  };

  const normalizedTypedVersion = version.trim().replace(/^v/, "");
  const isExistingVersion =
    normalizedTypedVersion.length > 0 && existingVersions.includes(normalizedTypedVersion);
  const isSameAsLastExported =
    lastExportedVersion !== null && lastExportedVersion === normalizedTypedVersion;
  const nextVersionTarget =
    suggestedNextVersion && suggestedNextVersion !== normalizedTypedVersion
      ? suggestedNextVersion
      : bumpPatchVersion(version);

  const guideVersion = normalizedTypedVersion || lastExportedVersion || "1.0.0";
  const matchedHistoryRecord =
    [...deployHistory]
      .reverse()
      .find((rec) => rec.version.replace(/^v/, "") === guideVersion) ??
    deployHistory[deployHistory.length - 1] ??
    null;
  const archiveName =
    matchedHistoryRecord?.archive_path
      ? fileBasename(matchedHistoryRecord.archive_path)
      : `release-v${guideVersion}.tar.gz`;
  const targetDirName = `release-v${guideVersion}`;

  const standardComposeCmd = [
    `mkdir -p ${targetDirName}`,
    `tar -xzf ${archiveName} -C ${targetDirName}`,
    `cd ${targetDirName}`,
    `sh deploy/init-env.sh`,
    `docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build`,
  ].join("\n");

  const onePanelCmd = [
    `# 1. 在 1Panel「文件」中上传并解压 ${archiveName} 至 /opt/apps/${targetDirName}`,
    `cd /opt/apps/${targetDirName}`,
    `sh deploy/init-env.sh`,
    `# 2. 进入 1Panel「容器 -> 编排 -> 创建编排」，选择路径模式指向:`,
    `#    /opt/apps/${targetDirName}/deploy/docker-compose.prod.yml`,
    `#    并加载同级 .env 后点击确认启动`,
  ].join("\n");

  const baotaCmd = [
    `# 1. 在宝塔面板「文件」上传 ${archiveName} 并解压至 /www/wwwroot/${targetDirName}`,
    `cd /www/wwwroot/${targetDirName}`,
    `sh deploy/init-env.sh`,
    `# 2. 进入宝塔「Docker -> Compose -> 添加 Compose 项目」`,
    `#    选择 /www/wwwroot/${targetDirName}/deploy/docker-compose.prod.yml 并启动`,
    `#    或直接在终端运行:`,
    `docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build`,
  ].join("\n");

  const coolifyDokployCmd = [
    `# 1. 先在本机或目标机解压并生成安全随机密钥模板:`,
    `tar -xzf ${archiveName} -C ${targetDirName} && cd ${targetDirName}`,
    `sh deploy/init-env.sh`,
    `# 2. 在 Coolify / Dokploy 新建 Docker Compose 应用:`,
    `#    - Compose 文件路径填写: deploy/docker-compose.prod.yml`,
    `#    - 将 .env 中生成的环境变量复制粘贴到面板 Environment Variables`,
    `#    - 点击 Deploy 启动（全程无需向 wpmmcc-dev 提供任何服务器地址或凭据）`,
  ].join("\n");

  const guideTabs: Array<{
    id: OfflineGuideTab;
    label: string;
    steps: string[];
    command: string;
  }> = [
    {
      id: "docker_compose",
      label: "标准 Linux Docker Compose",
      steps: [
        `1. 使用您自己的 scp / SFTP / 跳板机工具将 ${archiveName} 上传至目标 Linux 服务器（建议先校验 SHA256）。`,
        `2. 解压归档并运行 sh deploy/init-env.sh 自动生成安全随机数据库/会话口令并写入 .env（如有外部第三方 API Key 按提示补齐）。`,
        "3. 执行下方 docker compose 命令以后台模式构建并启动容器编排。",
      ],
      command: standardComposeCmd,
    },
    {
      id: "1panel",
      label: "1Panel 面板",
      steps: [
        `1. 登录您自己的 1Panel 面板，在「文件」中上传 ${archiveName} 并解压。`,
        "2. 在面板终端进入解压目录执行 sh deploy/init-env.sh 初始化 .env 并检查外部密钥。",
        "3. 进入「容器 -> 编排 -> 创建编排」，以路径模式指向 deploy/docker-compose.prod.yml 并加载同级 .env 后启动。",
      ],
      command: onePanelCmd,
    },
    {
      id: "baota",
      label: "宝塔面板",
      steps: [
        `1. 在宝塔面板「文件」中上传 ${archiveName} 并解压至站点/应用目录。`,
        "2. 打开宝塔终端执行 sh deploy/init-env.sh 生成 .env 生产环境变量。",
        "3. 进入「Docker -> Compose -> 添加 Compose 项目」，指向 deploy/docker-compose.prod.yml 启动服务。",
      ],
      command: baotaCmd,
    },
    {
      id: "coolify_dokploy",
      label: "Coolify & Dokploy",
      steps: [
        "1. 在 Coolify 或 Dokploy 面板中新建 Docker Compose 类型应用，上传或同步本交付目录。",
        "2. 指定 Compose 编排文件路径为 deploy/docker-compose.prod.yml。",
        "3. 将 .env.prod.example 或 sh deploy/init-env.sh 生成的变量填入面板 Environment Variables 后点击部署。",
      ],
      command: coolifyDokployCmd,
    },
  ];

  const activeGuide = guideTabs.find((g) => g.id === guideTab) ?? guideTabs[0];

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Delivery Preflight & Bundler */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div>
          <div className="flex items-center gap-2">
            <PackageCheck className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">标准交付打包与 5 项安全门禁</h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-500">
            发版前自动检查密钥泄露、敏感文件与未修问题，通过后即可生成并导出标准离线部署归档与文档。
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
            导出交付包 .tar.gz（需人工确认）
          </button>
        </div>

        {(isExistingVersion || isSameAsLastExported) && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-1.5 text-[11px] text-amber-900">
            <span>
              {isExistingVersion ? (
                <>
                  提示：版本 <code>v{normalizedTypedVersion}</code> 已存在历史交付包，重新打包会自动把旧包备份至{" "}
                  <code>.wpmmcc-dev/artifacts/release-backups/</code>。建议递增为新版本号。
                </>
              ) : (
                <>
                  提示：当前版本 <code>v{normalizedTypedVersion}</code> 刚已导出，如需再次发布建议递增版本号以免覆盖历史包。
                </>
              )}
            </span>
            <button
              type="button"
              onClick={() => setVersion(nextVersionTarget)}
              className="rounded border border-amber-300 bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-amber-900 hover:bg-amber-100"
            >
              使用建议版本 ({nextVersionTarget})
            </button>
          </div>
        )}

        {preflight && (
          <div
            data-testid="delivery-preflight-summary"
            className={`space-y-2 rounded-xl border p-3 text-xs ${
              !preflight.passed
                ? "border-rose-200 bg-rose-50/70"
                : preflight.warning_count > 0
                  ? "border-amber-200 bg-amber-50/70"
                  : "border-emerald-200 bg-emerald-50/50"
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold text-slate-900">
              <ShieldAlert
                className={`h-4 w-4 ${
                  !preflight.passed
                    ? "text-rose-600"
                    : preflight.warning_count > 0
                      ? "text-amber-600"
                      : "text-emerald-600"
                }`}
              />
              {preflight.passed ? "安全门禁通过" : `拦截：${preflight.error_count} 个高危项`}
              （告警 {preflight.warning_count}）
            </div>
            {preflight.findings.map((f, idx) => {
              const isErr = f.severity.toLowerCase() === "error";
              return (
                <div
                  key={idx}
                  className={`rounded-lg border p-2 text-[11px] ${
                    isErr
                      ? "border-rose-200 bg-white text-rose-900"
                      : "border-amber-200 bg-white text-amber-950"
                  }`}
                >
                  <span
                    className={`mr-1.5 inline-block rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                      isErr ? "bg-rose-100 text-rose-800" : "bg-amber-100 text-amber-900"
                    }`}
                  >
                    {f.rule}
                  </span>
                  <code className="text-slate-600">{f.file}</code>: {f.message}
                </div>
              );
            })}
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
              <h2 className="text-base font-semibold">2 秒并发镜像测速</h2>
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

      {/* Pure Offline Export History & Deployment Guides (ZERO server connection / credential inputs) */}
      <section
        data-testid="delivery-offline-guides"
        className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2"
      >
        <div>
          <div className="flex items-center gap-2">
            <BookOpen className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">本地已导出交付包记录 &amp; 离线部署文档速查</h2>
          </div>
          <div className="mt-2 flex items-start gap-2 rounded-xl border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs text-emerald-950">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
            <span>
              <strong>安全边界说明：</strong>wpmmcc-dev 专注本地开发、测试与生成离线可直接部署的标准交付包（含{" "}
              <code>deploy/docker-compose.prod.yml</code>、<code>deploy/init-env.sh</code> 与{" "}
              <code>DEPLOY.md</code>），<strong>永不连接您的生产服务器，也绝不收集或存储任何服务器地址、SSH 密钥、密码或运维面板 Token。</strong>
            </span>
          </div>
        </div>

        {corruptHistoryWarning && (
          <div
            data-testid="delivery-corrupt-history-warning"
            className="flex items-start gap-2 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
            <span>{corruptHistoryWarning}</span>
          </div>
        )}

        {/* Persisted Local Export History */}
        <div
          data-testid="delivery-deploy-history"
          className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 text-xs"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-slate-700">
              <History className="h-3.5 w-3.5 text-slate-500" />
              <span>本地已导出交付包历史记录 ({deployHistory.length})</span>
            </div>
            {existingVersions.length > 0 && (
              <span className="font-mono text-[11px] text-slate-500">
                已有版本：{existingVersions.map((v) => `v${v}`).join(", ")}
              </span>
            )}
          </div>
          {deployHistory.length === 0 ? (
            <p className="text-[11px] text-slate-500">
              尚未导出本地交付归档；点击上方「导出交付包 .tar.gz（需人工确认）」后，导出的路径、项目名与 SHA256 校验值将持久化记录在此。
            </p>
          ) : (
            <div className="max-h-56 space-y-1.5 overflow-auto">
              {[...deployHistory].reverse().map((item, idx) => (
                <div
                  key={`${item.timestamp}-${item.version}-${idx}`}
                  className="space-y-1 rounded-lg border border-slate-200/70 bg-white px-3 py-2 text-[11px]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5 font-mono">
                      <span className="rounded bg-emerald-100 px-1.5 py-0.5 font-semibold text-emerald-800">
                        v{item.version.replace(/^v/, "")}
                      </span>
                      {item.compose_project_name && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-slate-700">
                          {item.compose_project_name}
                        </span>
                      )}
                      <span className="text-slate-500">{formatHistoryTimestamp(item.timestamp)}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setVersion(item.version.replace(/^v/, ""))}
                      className="rounded border border-slate-200 px-2 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-slate-50"
                    >
                      以此版本预览部署命令
                    </button>
                  </div>
                  {item.archive_path && (
                    <div className="break-all font-mono text-[10px] text-slate-700">
                      归档路径：{item.archive_path}
                    </div>
                  )}
                  {item.bundle_dir && (
                    <div className="break-all font-mono text-[10px] text-slate-500">
                      交付目录：{item.bundle_dir}
                    </div>
                  )}
                  {item.sha256 && (
                    <div className="break-all font-mono text-[10px] text-slate-500">
                      SHA256：{item.sha256}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Interactive Offline Deployment Guide Tabs */}
        <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50/50 p-3.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5">
              {guideTabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setGuideTab(tab.id)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    guideTab === tab.id
                      ? "bg-slate-900 text-white"
                      : "border border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              当前命令版本：v{guideVersion}
            </span>
          </div>

          <ol className="space-y-1 text-[11px] leading-relaxed text-slate-700">
            {activeGuide.steps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium text-slate-600">
                离线部署参考命令（完整细节亦已自动写入交付包内 <code>DEPLOY.md</code>）
              </span>
              <button
                type="button"
                onClick={() => void handleCopyGuideCommand(activeGuide.id, activeGuide.command)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
              >
                {copiedGuideKey === activeGuide.id ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-600" /> 已复制命令
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" /> 复制部署命令
                  </>
                )}
              </button>
            </div>
            <pre className="overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
              {activeGuide.command}
            </pre>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-[11px] text-slate-600">
            <span className="font-semibold text-slate-700">发版回滚指引：</span>
            若上线后发现异常，可直接使用上一个稳定版本的交付目录执行{" "}
            <code>docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d</code>{" "}
            快速回滚，并可在本机「安全与模板」页还原发版前的影子时光机快照。
          </div>
        </div>
      </section>

      <ConfirmL3Modal
        open={confirmExportOpen}
        title="确认导出交付包 .tar.gz"
        description="本次操作需人工确认，将打包当前版本交付包为 .tar.gz 归档并输出归档路径与 SHA256 校验值。"
        targetSummary={`release_export · v${version} (${projectDir.trim() || "当前项目目录"})`}
        busy={exportBusy}
        onCancel={() => setConfirmExportOpen(false)}
        onConfirm={() => void executeExportBundle()}
      />
    </div>
  );
}
