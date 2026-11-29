import { useEffect, useState } from "react";
import {
  Cpu,
  Download,
  FileDiff,
  FolderInput,
  FolderOpen,
  FolderPlus,
  HardDrive,
  MonitorCheck,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { HardwareReport_Serialize, ProjectProfile } from "../bindings";
import { useI18n } from "../i18n";
import {
  dispatch,
  pickDirectory,
  type ChangeDeltaDto,
  type RuntimeCatalogItemDto,
  type RuntimeInstallReportDto,
  type StorageMigrationReportDto,
  type WslAssistReportDto,
} from "../services/bridge";

interface Props {
  projectDir: string;
  refreshToken: number;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  hwReport: HardwareReport_Serialize | null;
}

export default function OverviewTab({
  projectDir,
  refreshToken,
  onSelectProjectDir,
  onProjectsChanged,
  hwReport,
}: Props) {
  const { t } = useI18n();
  const [initDir, setInitDir] = useState("/tmp/wpmmcc-demo-app");
  const [initName, setInitName] = useState("我的第一个应用");
  const [initProfile, setInitProfile] = useState<ProjectProfile>("web");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [briefSummary, setBriefSummary] = useState<string | null>(null);
  const [deltas, setDeltas] = useState<ChangeDeltaDto[]>([]);
  const [deltaTitle, setDeltaTitle] = useState("");
  const [deltaSummary, setDeltaSummary] = useState("");

  // Managed runtimes & host hardware helpers
  const [runtimes, setRuntimes] = useState<RuntimeCatalogItemDto[]>([]);
  const [installingTool, setInstallingTool] = useState<string | null>(null);
  const [runtimeFeedback, setRuntimeFeedback] = useState<string | null>(null);
  const [migrateTarget, setMigrateTarget] = useState("/tmp/wpmmcc-storage");
  const [migrateMsg, setMigrateMsg] = useState<string | null>(null);
  const [wslReport, setWslReport] = useState<WslAssistReportDto | null>(null);

  const loadRuntimes = async () => {
    const res = await dispatch(null, { command: "runtime_catalog_list" });
    if (res.ok && res.data && typeof res.data === "object" && "runtimes" in res.data) {
      setRuntimes((res.data as { runtimes: RuntimeCatalogItemDto[] }).runtimes);
    }
  };

  const handleLoadBrief = async () => {
    if (!projectDir.trim()) return;
    const [briefRes, deltaRes] = await Promise.all([
      dispatch(projectDir, {
        command: "brief_get",
        params: { include_standards: true, include_open_issues: true },
      }),
      dispatch(projectDir, { command: "change_delta_list" }),
    ]);

    if (briefRes.ok) {
      setBriefSummary(JSON.stringify(briefRes.data, null, 2));
    } else {
      setBriefSummary(`读取摘要失败：${briefRes.error?.message ?? "请检查项目路径"}`);
    }
    if (
      deltaRes.ok &&
      deltaRes.data &&
      typeof deltaRes.data === "object" &&
      "changes" in deltaRes.data
    ) {
      setDeltas((deltaRes.data as { changes: ChangeDeltaDto[] }).changes);
    }
  };

  useEffect(() => {
    void loadRuntimes();
  }, [refreshToken]);

  useEffect(() => {
    if (projectDir.trim()) {
      void handleLoadBrief();
    }
  }, [projectDir, refreshToken]);

  const handleInstallRuntime = async (toolId: string) => {
    setInstallingTool(toolId);
    try {
      const res = await dispatch(null, {
        command: "runtime_install",
        params: {
          tool_id: toolId,
          preset: "auto",
          source_url: null,
          expected_sha256: null,
          offline_archive: null,
        },
      });
      if (res.ok && res.data) {
        const rep = res.data as RuntimeInstallReportDto;
        setRuntimeFeedback(
          `${rep.tool_id} (${rep.version}) -> ${rep.installed_path} (${rep.reused_existing ? t("reusedNotice") : "OK"})`
        );
        await loadRuntimes();
      } else {
        setRuntimeFeedback(`${toolId}: ${res.error?.message ?? "安装失败"}`);
      }
    } finally {
      setInstallingTool(null);
    }
  };

  const handleMigrateStorage = async () => {
    const res = await dispatch(null, {
      command: "hw_migrate_storage",
      params: { target_dir: migrateTarget.trim() },
    });
    if (res.ok && res.data) {
      const rep = res.data as StorageMigrationReportDto;
      setMigrateMsg(
        `OK -> ${rep.new_runtimes_dir} (${rep.migrated_files} files, ${rep.migrated_kb} KB)`
      );
    } else {
      setMigrateMsg(res.error?.message ?? "迁移失败");
    }
  };

  const handleWslAssist = async (execute: boolean) => {
    const res = await dispatch(null, {
      command: "hw_wsl_assist",
      params: { execute },
    });
    if (res.ok && res.data) {
      setWslReport(res.data as WslAssistReportDto);
    }
  };

  const handleInit = async () => {
    const res = await dispatch(null, {
      command: "project_init",
      params: { dir: initDir, name: initName, profile: initProfile },
    });
    if (res.ok) {
      onSelectProjectDir(initDir);
      onProjectsChanged();
      setStatusMsg(`已初始化项目并绑定目录：${initDir}`);
    } else {
      setStatusMsg(`初始化失败：${res.error?.message ?? "未知错误"}`);
    }
  };

  const handleFreezeSpec = async () => {
    const res = await dispatch(projectDir, { command: "spec_freeze" });
    setStatusMsg(res.ok ? "规格书已由人类拍板冻结。" : `冻结提示：${res.error?.message ?? ""}`);
    await handleLoadBrief();
  };

  const handleProposeDelta = async () => {
    if (!projectDir.trim() || !deltaTitle.trim()) return;
    const res = await dispatch(projectDir, {
      command: "change_delta_create",
      params: {
        title: deltaTitle.trim(),
        summary_plain: deltaSummary.trim(),
        impacted_specs: ["specs/baseline.json"],
      },
    });
    if (res.ok) {
      setDeltaTitle("");
      setDeltaSummary("");
      setStatusMsg("已创建 OpenSpec 需求变更提案并自动写入 FTS5 索引。");
      await handleLoadBrief();
    } else {
      setStatusMsg(`创建变更提案失败：${res.error?.message ?? ""}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Beginner 3-Step Quickstart Banner */}
      {!projectDir.trim() && (
        <section className="rounded-2xl border border-emerald-200 bg-gradient-to-r from-emerald-50 to-teal-50 p-4 shadow-sm">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-emerald-950">
            <Sparkles className="h-4 w-4 text-emerald-600" />
            {t("onboardingTitle")}
          </div>
          <div className="grid grid-cols-1 gap-2 text-xs text-emerald-900 md:grid-cols-3">
            <div className="rounded-lg bg-white/80 px-3 py-2">{t("onboardingStep1")}</div>
            <div className="rounded-lg bg-white/80 px-3 py-2">{t("onboardingStep2")}</div>
            <div className="rounded-lg bg-white/80 px-3 py-2">{t("onboardingStep3")}</div>
          </div>
        </section>
      )}

      {/* Hardware Advisor */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="mb-4 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Cpu className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("hwDoctorTitle")}</h2>
          </div>
          {hwReport && (
            <span className="rounded-md bg-slate-100 px-2.5 py-1 text-xs font-medium text-slate-700">
              {hwReport.os} · {hwReport.arch}
            </span>
          )}
        </div>

        {hwReport ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
              <div className="rounded-xl bg-slate-50 p-3.5">
                <div className="text-xs text-slate-500">{t("cpuLabel")}</div>
                <div className="mt-1 truncate text-sm font-semibold">{hwReport.cpu_brand}</div>
                <div className="mt-0.5 text-xs text-slate-600">
                  {hwReport.cpu_physical_cores} / {hwReport.cpu_logical_cores} threads
                </div>
              </div>
              <div className="rounded-xl bg-slate-50 p-3.5">
                <div className="text-xs text-slate-500">{t("ramLabel")}</div>
                <div className="mt-1 text-sm font-semibold">
                  {(hwReport.ram_available_mb / 1024).toFixed(1)} GB /{" "}
                  {(hwReport.ram_total_mb / 1024).toFixed(1)} GB
                </div>
                <div className="mt-0.5 truncate text-xs text-slate-600">{hwReport.os_version}</div>
              </div>
              <div className="rounded-xl bg-slate-50 p-3.5">
                <div className="text-xs text-slate-500">{t("gpuLabel")}</div>
                {hwReport.gpus && hwReport.gpus.length > 0 ? (
                  <div className="mt-1 space-y-0.5">
                    <div className="truncate text-sm font-semibold">{hwReport.gpus[0].name}</div>
                    <div className="text-xs text-emerald-700">
                      {(hwReport.gpus[0].vram_mb / 1024).toFixed(1)} GB{" "}
                      {hwReport.gpus[0].unified_memory ? `(${t("unifiedMem")})` : "VRAM"}
                    </div>
                  </div>
                ) : (
                  <div className="mt-1 text-xs text-slate-500">{t("gpuNone")}</div>
                )}
              </div>
              <div className="rounded-xl bg-slate-50 p-3.5">
                <div className="flex items-center gap-1 text-xs text-slate-500">
                  <HardDrive className="h-3.5 w-3.5" /> {t("hostToolsLabel")}
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {hwReport.tools.map((tool) => (
                    <span
                      key={tool.name}
                      className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
                        tool.installed
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-slate-200 text-slate-500"
                      }`}
                    >
                      {tool.name}
                    </span>
                  ))}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-emerald-100 bg-emerald-50/70 p-3.5 text-xs text-emerald-950">
              <ul className="list-disc space-y-1 pl-4">
                {hwReport.recommendations.map((rec, idx) => (
                  <li key={idx}>{rec}</li>
                ))}
              </ul>
            </div>

            {/* Storage Migration & WSL2 Assist */}
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs">
                <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                  <FolderInput className="h-4 w-4 text-emerald-600" />
                  {t("storageMigrateTitle")}
                </div>
                <div className="flex gap-2">
                  <input
                    value={migrateTarget}
                    onChange={(e) => setMigrateTarget(e.target.value)}
                    className="flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                  />
                  <button
                    onClick={() =>
                      void pickDirectory().then((p) => {
                        if (p) setMigrateTarget(p);
                      })
                    }
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 hover:bg-slate-100"
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => void handleMigrateStorage()}
                    className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
                  >
                    {t("storageMigrateBtn")}
                  </button>
                </div>
                {migrateMsg && <p className="text-[11px] text-emerald-800">{migrateMsg}</p>}
              </div>

              <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs">
                <div className="flex items-center justify-between font-semibold text-slate-800">
                  <span className="flex items-center gap-1.5">
                    <MonitorCheck className="h-4 w-4 text-emerald-600" />
                    {t("wsl2Title")}
                  </span>
                  <span className="rounded bg-white px-2 py-0.5 text-[11px] text-slate-600">
                    {hwReport.wsl2_status ?? "macOS/Linux N/A"}
                  </span>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => void handleWslAssist(false)}
                    className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium hover:bg-slate-100"
                  >
                    {t("wsl2Preview")}
                  </button>
                  <button
                    onClick={() => void handleWslAssist(true)}
                    className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700"
                  >
                    {t("wsl2Execute")}
                  </button>
                </div>
                {wslReport && (
                  <p className="text-[11px] text-slate-700">
                    [{wslReport.wsl_status}] {wslReport.output_summary}
                  </p>
                )}
              </div>
            </div>
          </div>
        ) : (
          <p className="text-sm text-slate-500">正在探测本机硬件配置...</p>
        )}
      </section>

      {/* Managed Runtimes 1-Click Installer */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Download className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("managedRuntimesTitle")}</h2>
          </div>
          {runtimeFeedback && (
            <span className="max-w-md truncate text-xs text-emerald-800">{runtimeFeedback}</span>
          )}
        </div>
        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
          {runtimes.map((rt) => (
            <div
              key={rt.tool_id}
              className="flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900">{rt.display_name}</span>
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium ${
                      rt.installed
                        ? "bg-emerald-100 text-emerald-800"
                        : "bg-amber-100 text-amber-800"
                    }`}
                  >
                    {rt.installed ? t("installedBadge") : t("missingBadge")}
                  </span>
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-slate-500">
                  {rt.version} · {rt.managed_path ?? rt.system_path ?? rt.install_strategy}
                </div>
              </div>
              <button
                onClick={() => void handleInstallRuntime(rt.tool_id)}
                disabled={installingTool === rt.tool_id}
                className="mt-2.5 w-full rounded-lg bg-slate-900 px-2.5 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {installingTool === rt.tool_id ? "..." : t("installManaged")}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Quick Init & Charter/Spec Governance */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-4 flex items-center gap-2">
            <FolderPlus className="h-5 w-5 text-slate-800" />
            <h2 className="text-base font-semibold">{t("quickInitTitle")}</h2>
          </div>
          <div className="space-y-3 text-sm">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">项目名称</label>
              <input
                value={initName}
                onChange={(e) => setInitName(e.target.value)}
                className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">本地目录路径</label>
              <div className="flex gap-2">
                <input
                  value={initDir}
                  onChange={(e) => setInitDir(e.target.value)}
                  className="flex-1 rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs"
                />
                <button
                  onClick={() =>
                    void pickDirectory().then((p) => {
                      if (p) setInitDir(p);
                    })
                  }
                  className="rounded-lg border border-slate-200 px-2.5 py-2 text-xs hover:bg-slate-50"
                >
                  <FolderOpen className="h-4 w-4" />
                </button>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-600">项目类型</label>
              <select
                value={initProfile}
                onChange={(e) => setInitProfile(e.target.value as ProjectProfile)}
                className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm"
              >
                <option value="web">Web 全栈 / CMS (web)</option>
                <option value="script">后端脚本 / 自动化 (script)</option>
                <option value="ai-llm">AI / LLM 应用 (ai-llm)</option>
                <option value="monorepo">多服务复合项目 (monorepo)</option>
                <option value="app">桌面 / 移动 App (app)</option>
                <option value="hardware">智能硬件 / IoT (hardware)</option>
              </select>
            </div>
            <button
              onClick={() => void handleInit()}
              className="w-full rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              初始化项目骨架与 AI 宪法
            </button>
            {statusMsg && (
              <div className="rounded-lg bg-slate-50 p-2.5 text-xs text-slate-700">{statusMsg}</div>
            )}
          </div>
        </section>

        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="mb-4 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">当前项目规范与快照</h2>
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => void handleLoadBrief()}
                className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-50"
              >
                读取 Brief
              </button>
              <button
                onClick={() => void handleFreezeSpec()}
                className="rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-700"
              >
                拍板冻结基线 (L3)
              </button>
            </div>
          </div>
          {briefSummary ? (
            <pre className="max-h-56 overflow-auto rounded-xl bg-slate-900 p-3 font-mono text-[11px] text-slate-100">
              {briefSummary}
            </pre>
          ) : (
            <p className="text-xs text-slate-500">
              在顶部输入或创建项目目录后，点击「读取 Brief」查看规范冻结状态、环境健康、端口租约与待办统计。
            </p>
          )}

          {/* OpenSpec Change Deltas */}
          <div className="mt-4 space-y-2 border-t border-slate-100 pt-3">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-700">
              <FileDiff className="h-4 w-4 text-emerald-600" />
              变更增量提案 (`changes/` · {deltas.length})
            </div>
            <div className="flex gap-2 text-xs">
              <input
                value={deltaTitle}
                onChange={(e) => setDeltaTitle(e.target.value)}
                placeholder="新增变更标题（如：增加导出账单）"
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1"
              />
              <input
                value={deltaSummary}
                onChange={(e) => setDeltaSummary(e.target.value)}
                placeholder="白话改动说明"
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1"
              />
              <button
                onClick={() => void handleProposeDelta()}
                className="rounded-lg bg-slate-900 px-2.5 py-1 text-white hover:bg-slate-800"
              >
                提交提案
              </button>
            </div>
            {deltas.length > 0 && (
              <div className="max-h-28 space-y-1 overflow-y-auto text-[11px]">
                {deltas.map((d) => (
                  <div
                    key={d.change_id}
                    className="flex items-center justify-between rounded-lg bg-slate-50 px-2.5 py-1.5"
                  >
                    <span className="font-medium text-slate-800">
                      <code className="mr-1.5 text-slate-500">{d.change_id}</code>
                      {d.title}
                    </span>
                    <span className="rounded bg-white px-1.5 py-0.5 text-slate-600">{d.status}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
