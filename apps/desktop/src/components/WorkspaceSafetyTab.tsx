import { useEffect, useState, useSyncExternalStore } from "react";
import {
  Archive,
  Check,
  Clock,
  Copy,
  Download,
  FolderOpen,
  History,
  KeyRound,
  PackagePlus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";
import type { ProfileRuntimeInfo } from "../bindings";
import {
  createWorkspaceSafetyController,
  formatCountdownMs,
  type WorkspaceSafetyBridge,
  type WorkspaceSafetyController,
} from "../controllers/workspaceSafetyController";
import { useI18n } from "../i18n";
import {
  approvePendingL3CliRequest,
  checkDesktopUpdate,
  dispatch,
  installDesktopUpdate,
  listPendingL3CliRequests,
  pickDirectory,
} from "../services/bridge";
import { signatureTrustBadge } from "../utils/templateHelpers";
import ConfirmL3Modal from "./ConfirmL3Modal";

interface Props {
  projectDir: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  controller?: WorkspaceSafetyController;
}

const defaultWorkspaceSafetyBridge: WorkspaceSafetyBridge = {
  dispatch,
  listPendingL3CliRequests,
  approvePendingL3CliRequest,
  checkDesktopUpdate,
  installDesktopUpdate,
  pickDirectory,
};

export default function WorkspaceSafetyTab({
  projectDir,
  refreshToken,
  profileInfo,
  onSelectProjectDir,
  onProjectsChanged,
  controller: externalController,
}: Props) {
  const { t } = useI18n();
  const [controller] = useState(
    () =>
      externalController ??
      createWorkspaceSafetyController(defaultWorkspaceSafetyBridge, {
        initialProjectDir: projectDir,
        initialRefreshToken: refreshToken,
        initialProfileInfo: profileInfo,
        onSelectProjectDir,
        onProjectsChanged,
        t,
      })
  );
  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getSnapshot,
    controller.getSnapshot
  );
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    controller.mount();
    return () => {
      controller.unmount();
    };
  }, [controller]);

  useEffect(() => {
    controller.setCallbacks({ onSelectProjectDir, onProjectsChanged, t });
  }, [controller, onSelectProjectDir, onProjectsChanged, t]);

  useEffect(() => {
    void controller.loadOfficialTemplates();
  }, [controller]);

  useEffect(() => {
    controller.syncProps(projectDir, refreshToken, profileInfo);
  }, [controller, projectDir, refreshToken, profileInfo]);

  useEffect(() => {
    if (state.pendingCliL3Reqs.length === 0 && state.issuedL3Ticket === null) {
      return;
    }
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [state.pendingCliL3Reqs.length, state.issuedL3Ticket]);

  return (
    <div className="space-y-6">
      {/* Row 0: Official Built-in Free Starter Templates */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("officialTemplatesTitle")}</h2>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <input
              value={state.officialProjName}
              onChange={(e) => controller.setOfficialProjName(e.target.value)}
              placeholder="新项目名"
              className="w-36 rounded-lg border border-slate-200 px-2.5 py-1"
            />
            <input
              value={state.officialDestDir}
              onChange={(e) => controller.setOfficialDestDir(e.target.value)}
              placeholder="基础父目录"
              className="w-52 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
            />
            <button
              onClick={() => void controller.handlePickOfficialDestDir()}
              className="rounded-lg border border-slate-200 px-2 py-1 hover:bg-slate-50"
            >
              <FolderOpen className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {state.officialTpls.map((tpl) => (
            <div
              key={tpl.template_id}
              className="flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs"
            >
              <div>
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900">{tpl.name}</span>
                  <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                    {tpl.profile} · v{tpl.version}
                  </span>
                </div>
                <p className="mt-1 text-slate-600">{tpl.description}</p>
              </div>
              <button
                onClick={() => void controller.handleUseOfficialTemplate(tpl.template_id)}
                className="mt-3 w-full rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
              >
                {t("useTemplateBtn")}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Row 0.5: Cloud Template Marketplace One-Click Install */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Archive className="h-5 w-5 text-indigo-600" />
            <h2 className="text-base font-semibold">{t("cloudMarketplaceTitle")}</h2>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              value={state.cloudApiUrl}
              onChange={(e) => controller.setCloudApiUrl(e.target.value)}
              placeholder="Cloud API 地址 (如 https://api.wpmmcc.dev)"
              className="w-56 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
            />
            <button
              onClick={() => void controller.handleLoadCloudTemplates()}
              disabled={state.cloudLoading}
              className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${state.cloudLoading ? "animate-spin" : ""}`} />
              拉取云端模板
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            value={state.cloudProjName}
            onChange={(e) => controller.setCloudProjName(e.target.value)}
            placeholder="新项目名"
            className="w-40 rounded-lg border border-slate-200 px-2.5 py-1"
          />
          <input
            value={state.cloudDestBase}
            onChange={(e) => controller.setCloudDestBase(e.target.value)}
            placeholder="安装基础父目录"
            className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
          />
          <button
            onClick={() => void controller.handlePickCloudDestBase()}
            className="rounded-lg border border-slate-200 px-2 py-1 hover:bg-slate-50"
          >
            <FolderOpen className="h-3.5 w-3.5" />
          </button>
        </div>

        {state.cloudMsg && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-xs text-slate-800">{state.cloudMsg}</div>
        )}

        {state.cloudTemplates.length > 0 && (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {state.cloudTemplates.map((tpl) => (
              <div
                key={tpl.id}
                className="flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">{tpl.name}</span>
                    <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-800">
                      {tpl.visibility === "free_public" ? "公开免费" : "付费授权"} · {tpl.profile} · v
                      {tpl.latest_version}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-600">{tpl.description || tpl.slug}</p>
                  <div className="mt-1 font-mono text-[10px] text-slate-400">{tpl.id}</div>
                </div>
                <button
                  onClick={() => controller.handleInstallCloudTemplate(tpl)}
                  className="mt-3 w-full rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700"
                >
                  下载并创建项目（需人工确认）
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Row 1: Shadow Time Machine & OS Keyring Secrets */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <History className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">影子时光机快照与还原 (.tar.zst)</h2>
            </div>
            <button
              onClick={() => void controller.loadSafetyData()}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" /> 刷新
            </button>
          </div>

          <div className="flex gap-2 text-xs">
            <input
              value={state.cpNote}
              onChange={(e) => controller.setCpNote(e.target.value)}
              placeholder="快照备注..."
              className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5"
            />
            <button
              onClick={() => void controller.handleCreateCheckpoint()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
            >
              立即打快照
            </button>
          </div>

          {state.cpFeedback && (
            <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">
              {state.cpFeedback}
            </div>
          )}

          {state.cpLoadError && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
              {state.cpLoadError}
            </div>
          )}

          <div className="max-h-60 space-y-2 overflow-y-auto pr-1 text-xs">
            {state.checkpoints.length === 0 ? (
              <p className="text-slate-500">当前项目暂无历史快照（可在重大改动前点击上方打快照）。</p>
            ) : (
              state.checkpoints.map((cp) => (
                <div
                  key={cp.checkpoint_id}
                  className="flex items-center justify-between rounded-xl border border-slate-100 bg-slate-50 px-3 py-2"
                >
                  <div>
                    <div className="font-mono font-semibold text-slate-800">{cp.checkpoint_id}</div>
                    <div className="text-[11px] text-slate-600">
                      {cp.note} · {cp.file_count} 文件
                    </div>
                  </div>
                  <button
                    onClick={() => controller.handleRestoreCheckpoint(cp.checkpoint_id)}
                    className="flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700"
                  >
                    <RotateCcw className="h-3 w-3" /> 恢复（需人工确认）
                  </button>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <KeyRound className="h-5 w-5 text-slate-800" />
              <h2 className="text-base font-semibold">多套环境密钥托管 (OS Keyring)</h2>
            </div>
            <select
              value={state.envProfile}
              onChange={(e) => controller.setEnvProfile(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs"
            >
              <option value="dev">dev (开发)</option>
              <option value="staging">staging (预发)</option>
              <option value="prod">prod (生产)</option>
            </select>
          </div>

          <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
            <input
              value={state.secretKeyInput}
              onChange={(e) => controller.setSecretKeyInput(e.target.value)}
              placeholder="变量名 如 OPENAI_API_KEY"
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <input
              type="password"
              value={state.secretValueInput}
              onChange={(e) => controller.setSecretValueInput(e.target.value)}
              placeholder="真实密钥值（仅进钥匙串）"
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              onClick={() => void controller.handleSetSecret()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
            >
              加密保存（需人工确认）
            </button>
          </div>

          {state.secretFeedback && (
            <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">
              {state.secretFeedback}
            </div>
          )}

          {state.secretLoadError && (
            <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
              {state.secretLoadError}
            </div>
          )}

          <div className="max-h-52 space-y-1.5 overflow-y-auto text-xs">
            {state.secretKeys.length === 0 ? (
              <p className="text-slate-500">当前环境 ({state.envProfile}) 尚未配置密钥变量。</p>
            ) : (
              state.secretKeys.map((k) => (
                <div
                  key={`${k.env_profile}-${k.key}`}
                  className="flex items-center justify-between rounded-lg bg-slate-50 px-3 py-2"
                >
                  <span className="font-mono font-semibold text-slate-800">{k.key}</span>
                  <span className="text-[11px] text-emerald-700">
                    {k.configured ? `已托管 · rev.${k.revision}（明文对 Agent 不可见）` : "未配置"}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Row 1.5: CLI L3 Pending Approval Queue (--ui-ticket) */}
      <section
        data-testid="l3-cli-queue-section"
        className="space-y-3 rounded-2xl border border-amber-200 bg-white p-5 shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-5 w-5 text-amber-600" />
            <h2 className="text-base font-semibold">{t("l3QueueTitle")}</h2>
            <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-semibold text-amber-800">
              {state.pendingCliL3Reqs.length}
            </span>
          </div>
          <button
            type="button"
            onClick={() => void controller.loadPendingCliL3()}
            disabled={state.pendingCliL3Loading}
            className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${state.pendingCliL3Loading ? "animate-spin" : ""}`}
            />{" "}
            {t("l3QueueRefreshBtn")}
          </button>
        </div>

        <p className="text-xs text-slate-600">{t("l3QueueSubtitle")}</p>

        {state.pendingCliL3Error && (
          <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
            {state.pendingCliL3Error}
          </div>
        )}

        {state.issuedL3Ticket && (
          <div
            data-testid="l3-issued-ticket-banner"
            className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50 p-3.5 text-xs text-emerald-950"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="font-semibold">{t("l3QueueTicketBannerTitle")}</div>
                <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-emerald-800">
                  {state.issuedL3Ticket.requestId && <span>{state.issuedL3Ticket.requestId}</span>}
                  <span>cmd: {state.issuedL3Ticket.commandId}</span>
                  <span className="inline-flex items-center gap-1 rounded bg-white/80 px-1.5 py-0.5">
                    <Clock className="h-3 w-3" />
                    {formatCountdownMs(
                      state.issuedL3Ticket.issuedAtMs + state.issuedL3Ticket.ttlSecs * 1000 - nowMs,
                      t("l3QueueExpired")
                    )}
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => controller.clearIssuedL3Ticket()}
                className="rounded p-1 text-emerald-700 hover:bg-emerald-100"
                aria-label={t("close")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="break-all rounded-lg bg-slate-950 px-3 py-2 font-mono text-[11px] text-emerald-300 select-all">
              --ui-ticket {state.issuedL3Ticket.ticket}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void controller.handleCopyL3Ticket("flag")}
                className="inline-flex items-center gap-1 rounded-lg bg-emerald-700 px-3 py-1.5 font-medium text-white hover:bg-emerald-800"
              >
                {state.copiedL3Kind === "flag" ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {state.copiedL3Kind === "flag" ? t("l3QueueCopied") : t("l3QueueCopyCmdBtn")}
              </button>
              <button
                type="button"
                onClick={() => void controller.handleCopyL3Ticket("token")}
                className="inline-flex items-center gap-1 rounded-lg border border-emerald-300 bg-white px-3 py-1.5 font-medium text-emerald-900 hover:bg-emerald-100"
              >
                {state.copiedL3Kind === "token" ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {state.copiedL3Kind === "token" ? t("l3QueueCopied") : t("l3QueueCopyTokenBtn")}
              </button>
            </div>
          </div>
        )}

        <div className="space-y-2 text-xs">
          {state.pendingCliL3Reqs.length === 0 ? (
            <p className="rounded-xl border border-dashed border-slate-200 bg-slate-50 px-3.5 py-3 text-slate-500">
              {t("l3QueueEmpty")}
            </p>
          ) : (
            state.pendingCliL3Reqs.map((req) => {
              const remainingMs = req.expires_at_ms - nowMs;
              const isExpired = remainingMs <= 0;
              return (
                <div
                  key={req.request_id}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-amber-200 bg-amber-50/50 p-3.5 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded bg-amber-600 px-2 py-0.5 font-mono text-[10px] font-semibold text-white">
                        {req.command_id}
                      </span>
                      <span className="font-mono font-semibold text-slate-900">
                        {req.request_id}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          isExpired
                            ? "bg-rose-100 text-rose-800"
                            : "bg-white text-amber-900"
                        }`}
                      >
                        <Clock className="h-2.5 w-2.5" />
                        {formatCountdownMs(remainingMs, t("l3QueueExpired"))}
                      </span>
                    </div>
                    <div className="truncate font-mono text-[11px] text-slate-600">
                      作用域：{req.project_dir || req.project_scope}
                    </div>
                    <pre className="max-h-24 overflow-auto rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[10px] whitespace-pre-wrap break-all text-slate-700">
                      {req.request_json}
                    </pre>
                  </div>
                  <div className="shrink-0">
                    <button
                      type="button"
                      disabled={isExpired}
                      onClick={() => controller.handleApprovePendingCliL3(req)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                    >
                      <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
                      {t("l3QueueApproveBtn")}
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>

      {/* Row 2: .tplpkg Living Templates */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <Archive className="h-5 w-5 text-emerald-600" />
          <h2 className="text-base font-semibold">活体项目模板包 (.tplpkg 打包 · 安全预检 · 平滑升级)</h2>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="space-y-2.5 text-xs">
            <div className="font-semibold text-slate-700">1. 从当前项目打包 .tplpkg（含自动泄密扫描）</div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={state.packId}
                onChange={(e) => controller.setPackId(e.target.value)}
                placeholder="模板 ID"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={state.packVersion}
                onChange={(e) => controller.setPackVersion(e.target.value)}
                placeholder="版本号如 1.0.0"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <input
              value={state.packName}
              onChange={(e) => controller.setPackName(e.target.value)}
              placeholder="模板显示名称"
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
            <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-[11px] text-slate-700">
              <input
                type="checkbox"
                data-testid="template-pack-clean-skeleton"
                checked={state.packCleanSkeleton}
                onChange={(e) => controller.setPackCleanSkeleton(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-emerald-600 focus:ring-emerald-500"
              />
              <span>纯净骨架导出（自动过滤个人任务卡片/问题记录并参数化项目名）</span>
            </label>
            <input
              data-testid="template-pack-extra-managed"
              value={state.packExtraManagedPaths}
              onChange={(e) => controller.setPackExtraManagedPaths(e.target.value)}
              placeholder="额外模板受控路径（选填，逗号分隔，如 deploy/nginx.conf, scripts/check.sh）"
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px]"
            />
            <div className="flex gap-2">
              <input
                value={state.packOutput}
                onChange={(e) => controller.setPackOutput(e.target.value)}
                placeholder="输出 .tplpkg 路径"
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <button
                onClick={() => void controller.handlePackTemplate()}
                className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
              >
                打包模板
              </button>
            </div>
          </div>

          <div className="space-y-2.5 text-xs">
            <div className="font-semibold text-slate-700">2. 零写入预检 · 安全导入 · 平滑升级</div>
            <div className="flex gap-2">
              <input
                value={state.templateFile}
                onChange={(e) => controller.setTemplateFile(e.target.value)}
                placeholder="输入 .tplpkg 文件路径"
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <button
                onClick={() => void controller.handlePreviewTemplate()}
                className="rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50"
              >
                安全预检
              </button>
              <button
                onClick={() => controller.handleUpgradeTemplate()}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700"
              >
                平滑升级（需人工确认）
              </button>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <input
                value={state.importProjName}
                onChange={(e) => controller.setImportProjName(e.target.value)}
                placeholder="新项目名"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <input
                value={state.importDestDir}
                onChange={(e) => controller.setImportDestDir(e.target.value)}
                placeholder="导入目标目录"
                className="col-span-2 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <button
              onClick={() => controller.handleImportTemplate()}
              disabled={
                state.tplPreview !== null &&
                (!state.tplPreview.safe_to_import || state.tplPreview.recipe_valid === false)
              }
              className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <PackagePlus className="h-3.5 w-3.5" /> 从 .tplpkg 新建独立项目（需人工确认）
            </button>
          </div>
        </div>

        {state.tplFeedback && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-xs text-slate-800">
            {state.tplFeedback}
          </div>
        )}

        {state.tplPreview && (() => {
          const preview = state.tplPreview;
          const trust = signatureTrustBadge(preview.signature_trust_level);
          const wizardFields = Array.isArray(preview.wizard_fields)
            ? preview.wizard_fields
            : [];
          const recipeInvalid = preview.recipe_valid === false;
          return (
            <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-semibold">
                <ShieldAlert
                  className={`h-4 w-4 ${
                    recipeInvalid || !preview.safe_to_import
                      ? "text-rose-600"
                      : "text-emerald-600"
                  }`}
                />
                <span>
                  预检：{preview.manifest.name} v{preview.manifest.version} · 共{" "}
                  {preview.file_count} 文件 ·{" "}
                  {preview.safe_to_import && !recipeInvalid
                    ? "安全校验通过"
                    : "发现高危拦截项"}
                </span>
                <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${trust.className}`}>
                  {trust.label}
                </span>
                {recipeInvalid && (
                  <span
                    data-testid="template-recipe-invalid-badge"
                    className="rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-800"
                  >
                    配置语法校验失败
                  </span>
                )}
              </div>

              {recipeInvalid && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-[11px] text-rose-800">
                  模板内的环境配置（如 workspace.toml、run.json 或 wizard.schema.json）未通过语法校验，已禁止导入。请联系模板作者修复后再试。
                </div>
              )}

              {preview.safety_warnings.length > 0 && (
                <ul className="list-disc pl-5 text-amber-800">
                  {preview.safety_warnings.map((w, i) => (
                    <li key={i}>{w}</li>
                  ))}
                </ul>
              )}

              {wizardFields.length > 0 && (
                <div
                  data-testid="template-wizard-fields"
                  className="space-y-2 rounded-lg border border-slate-200 bg-white p-3"
                >
                  <div className="font-semibold text-slate-800">
                    模板向导参数配置（导入时自动渲染替换）
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {wizardFields.map((field) => {
                      const val = state.wizardAnswers[field.key] ?? "";
                      const hasOptions = Array.isArray(field.options) && field.options.length > 0;
                      const isBool = field.field_type === "boolean";
                      return (
                        <div key={field.key} className="space-y-1">
                          <label className="block text-[11px] font-medium text-slate-700">
                            {field.title || field.key}
                            {field.required && <span className="ml-0.5 text-rose-600">*</span>}
                            <span className="ml-1 font-mono text-[10px] text-slate-400">
                              ({field.key})
                            </span>
                          </label>
                          {hasOptions ? (
                            <select
                              value={val}
                              onChange={(e) =>
                                controller.setWizardAnswer(field.key, e.target.value)
                              }
                              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                            >
                              {!field.required && <option value="">（留空）</option>}
                              {field.options.map((opt) => (
                                <option key={opt} value={opt}>
                                  {opt}
                                </option>
                              ))}
                            </select>
                          ) : isBool ? (
                            <select
                              value={val || "false"}
                              onChange={(e) =>
                                controller.setWizardAnswer(field.key, e.target.value)
                              }
                              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                            >
                              <option value="true">true</option>
                              <option value="false">false</option>
                            </select>
                          ) : (
                            <input
                              type={
                                field.field_type === "number" || field.field_type === "integer"
                                  ? "number"
                                  : "text"
                              }
                              value={val}
                              onChange={(e) =>
                                controller.setWizardAnswer(field.key, e.target.value)
                              }
                              placeholder={field.default_value ?? field.key}
                              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-xs"
                            />
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          );
        })()}

        {state.tplUpgrade && (() => {
          const upgrade = state.tplUpgrade;
          const conflictedFiles = Array.isArray(upgrade.conflicted_files)
            ? upgrade.conflicted_files
            : [];
          const pendingManagedPaths = Array.isArray(upgrade.pending_managed_paths)
            ? upgrade.pending_managed_paths
            : [];
          const fullyApplied =
            upgrade.fully_applied !== false &&
            conflictedFiles.length === 0 &&
            pendingManagedPaths.length === 0;
          const hasReviewItems = conflictedFiles.length > 0 || pendingManagedPaths.length > 0;
          const totalSelected =
            state.selectedAcceptConflicts.length + state.selectedAcceptNewManaged.length;
          const allSelected =
            hasReviewItems &&
            state.selectedAcceptConflicts.length === conflictedFiles.length &&
            state.selectedAcceptNewManaged.length === pendingManagedPaths.length;

          return (
            <div
              data-testid="template-upgrade-result"
              className={`space-y-2.5 rounded-xl border p-3.5 text-xs ${
                fullyApplied
                  ? "border-emerald-200 bg-emerald-50 text-emerald-950"
                  : "border-amber-300 bg-amber-50/80 text-amber-950"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 font-semibold">
                <span>
                  {fullyApplied
                    ? `已完成升级：v${upgrade.from_version} -> v${upgrade.to_version}`
                    : `升级待人工审核：当前仍锁定 v${upgrade.from_version}（目标 v${upgrade.to_version} 尚未完全应用）`}
                </span>
                <span className="font-mono text-[11px] font-normal">
                  保护快照 <code>{upgrade.safety_checkpoint_id}</code>
                </span>
              </div>
              <div>
                本次已更新受控文件 ({upgrade.updated_files.length}):{" "}
                {upgrade.updated_files.join(", ") || "无"}
              </div>
              <div>
                完整保留业务文件 ({upgrade.preserved_user_files.length}):{" "}
                {upgrade.preserved_user_files.slice(0, 8).join(", ") || "无"}
              </div>

              {conflictedFiles.length > 0 && (
                <div
                  data-testid="template-upgrade-conflicts"
                  className="space-y-2 rounded-lg border border-amber-300 bg-white p-3 text-slate-800"
                >
                  <div className="font-semibold text-amber-900">
                    本地改动冲突文件审核 ({conflictedFiles.length}) — 已安全保留您的原文件，新模板版本另存为 .template-new
                  </div>
                  <div className="space-y-2">
                    {conflictedFiles.map((item) => {
                      const checked = state.selectedAcceptConflicts.includes(item.path);
                      return (
                        <div
                          key={item.path}
                          className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50/40 p-2.5"
                        >
                          <label className="flex cursor-pointer items-start gap-2 text-[11px]">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={(e) => {
                                const on = e.target.checked;
                                controller.setSelectedAcceptConflicts((prev) =>
                                  on
                                    ? Array.from(new Set([...prev, item.path]))
                                    : prev.filter((p) => p !== item.path)
                                );
                              }}
                              className="mt-0.5 rounded border-amber-400 text-amber-600 focus:ring-amber-500"
                            />
                            <div className="min-w-0 flex-1">
                              <div className="font-mono font-semibold text-slate-900">
                                {item.path}
                              </div>
                              <div className="font-mono text-[10px] text-slate-600">
                                新模板文件：{item.new_file_path}（勾选表示同意用新模板覆盖本地版本）
                              </div>
                            </div>
                          </label>
                          {item.diff_preview && (
                            <pre className="max-h-36 overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] whitespace-pre-wrap text-slate-100">
                              {item.diff_preview}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {pendingManagedPaths.length > 0 && (
                <div
                  data-testid="template-upgrade-pending-paths"
                  className="space-y-2 rounded-lg border border-amber-300 bg-white p-3 text-slate-800"
                >
                  <div className="font-semibold text-amber-900">
                    新版本模板新增受控路径确认 ({pendingManagedPaths.length}) — 默认不自动写入，需逐项授权接管
                  </div>
                  <div className="space-y-1.5">
                    {pendingManagedPaths.map((path) => {
                      const checked = state.selectedAcceptNewManaged.includes(path);
                      return (
                        <label
                          key={path}
                          className="flex cursor-pointer items-center gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px]"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={(e) => {
                              const on = e.target.checked;
                              controller.setSelectedAcceptNewManaged((prev) =>
                                on
                                  ? Array.from(new Set([...prev, path]))
                                  : prev.filter((p) => p !== path)
                              );
                            }}
                            className="rounded border-amber-400 text-amber-600 focus:ring-amber-500"
                          />
                          <span>{path}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              {hasReviewItems && (
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      if (allSelected) {
                        controller.setSelectedAcceptConflicts([]);
                        controller.setSelectedAcceptNewManaged([]);
                      } else {
                        controller.setSelectedAcceptConflicts(conflictedFiles.map((c) => c.path));
                        controller.setSelectedAcceptNewManaged([...pendingManagedPaths]);
                      }
                    }}
                    className="rounded-md border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100"
                  >
                    {allSelected ? "取消全选" : "全选以上待审核项"}
                  </button>
                  <button
                    type="button"
                    data-testid="template-upgrade-apply-resolutions-btn"
                    disabled={totalSelected === 0}
                    onClick={() =>
                      controller.requestTemplateUpgrade(
                        state.selectedAcceptConflicts,
                        state.selectedAcceptNewManaged
                      )
                    }
                    className="rounded-md bg-slate-900 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    按已勾选 {totalSelected} 项继续完成升级（需人工确认）
                  </button>
                </div>
              )}

              {(upgrade.conflict_warnings.length > 0 || !fullyApplied) && (
                <div className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-amber-950">
                  {upgrade.conflict_warnings.length > 0 && (
                    <>
                      <div className="font-semibold text-amber-900">
                        升级差异与人工留意提醒 ({upgrade.conflict_warnings.length})
                      </div>
                      <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
                        {upgrade.conflict_warnings.map((warn, idx) => (
                          <li key={idx}>{warn}</li>
                        ))}
                      </ul>
                    </>
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-medium text-amber-900">
                    <span>
                      如需回退，点击右侧按钮或上方「恢复（需人工确认）」即可一键回到升级前状态（保护快照{" "}
                      <code>{upgrade.safety_checkpoint_id}</code>）。
                    </span>
                    <button
                      type="button"
                      onClick={() => controller.handleRestoreCheckpoint(upgrade.safety_checkpoint_id)}
                      className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700"
                    >
                      <RotateCcw className="h-3 w-3" /> 立即还原升级前快照
                    </button>
                  </div>
                </div>
              )}
            </div>
          );
        })()}
      </section>

      {/* Track-A Desktop Auto-Updater */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">桌面端安全自动更新（官方数字签名校验）</h2>
            <p className="text-xs text-slate-500">
              所有原生二进制更新均使用 Minisign 非对称签名验证，离线环境下自动安全保留当前版本。
            </p>
          </div>
          <button
            type="button"
            disabled={state.installingUpdate}
            onClick={() => void controller.handleCheckUpdate()}
            className="flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className="h-3.5 w-3.5" /> 检查桌面端更新
          </button>
        </div>
        {state.updateCheck && (
          <div className="space-y-2 rounded-xl bg-slate-50 p-3 text-xs text-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                当前版本：<code>v{state.updateCheck.current_version}</code> ·{" "}
                {state.updateCheck.update_available
                  ? `可用新版本：v${state.updateCheck.latest_version ?? ""}`
                  : "未检测到强制更新"}{" "}
                · {state.updateCheck.detail}
              </div>
              {state.updateCheck.update_available && (
                <button
                  type="button"
                  data-testid="install-desktop-update-btn"
                  disabled={state.installingUpdate}
                  onClick={() => void controller.handleInstallUpdate()}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  {state.installingUpdate ? "正在下载并验签安装..." : "下载并安装更新"}
                </button>
              )}
            </div>
            {state.updateInstall && (
              <div
                data-testid="install-desktop-update-result"
                className={`rounded-lg border px-3 py-2 text-xs ${
                  state.updateInstall.installed
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : "border-rose-200 bg-rose-50 text-rose-900"
                }`}
              >
                {state.updateInstall.installed
                  ? `更新已安装${state.updateInstall.version ? `（v${state.updateInstall.version}）` : ""}：`
                  : "更新安装未完成："}
                {state.updateInstall.detail}
              </div>
            )}
          </div>
        )}
      </section>

      <ConfirmL3Modal
        open={state.pendingL3 !== null}
        title={state.pendingL3?.title ?? ""}
        description={state.pendingL3?.description ?? ""}
        targetSummary={state.pendingL3?.targetSummary}
        confirmLabel={state.pendingL3?.confirmLabel}
        danger={state.pendingL3?.danger}
        busy={state.l3Busy}
        onCancel={() => controller.cancelPendingL3()}
        onConfirm={() => void controller.runL3Confirmed()}
      />
    </div>
  );
}
