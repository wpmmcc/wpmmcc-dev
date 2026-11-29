import { useEffect, useState } from "react";
import {
  Archive,
  FolderOpen,
  History,
  KeyRound,
  PackagePlus,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { useI18n } from "../i18n";
import {
  checkDesktopUpdate,
  dispatch,
  pickDirectory,
  type CheckpointDto,
  type OfficialTemplateSummaryDto,
  type SecretKeyStatusDto,
  type TemplatePreviewDto,
  type TemplateUpgradeDto,
  type UpdateCheckDto,
} from "../services/bridge";

interface Props {
  projectDir: string;
  refreshToken: number;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
}

export default function WorkspaceSafetyTab({
  projectDir,
  refreshToken,
  onSelectProjectDir,
  onProjectsChanged,
}: Props) {
  const { t } = useI18n();
  // Official built-in free templates
  const [officialTpls, setOfficialTpls] = useState<OfficialTemplateSummaryDto[]>([]);
  const [officialDestDir, setOfficialDestDir] = useState("/tmp/wpmmcc-official-app");
  const [officialProjName, setOfficialProjName] = useState("官方模板新建项目");

  // Checkpoints
  const [checkpoints, setCheckpoints] = useState<CheckpointDto[]>([]);
  const [cpNote, setCpNote] = useState("阶段性安全备份");
  const [cpFeedback, setCpFeedback] = useState<string | null>(null);

  // Secrets
  const [envProfile, setEnvProfile] = useState("dev");
  const [secretKeys, setSecretKeys] = useState<SecretKeyStatusDto[]>([]);
  const [secretKeyInput, setSecretKeyInput] = useState("OPENAI_API_KEY");
  const [secretValueInput, setSecretValueInput] = useState("");
  const [secretFeedback, setSecretFeedback] = useState<string | null>(null);

  // Living templates
  const [packOutput, setPackOutput] = useState("/tmp/my-starter.tplpkg");
  const [packId, setPackId] = useState("my-starter");
  const [packName, setPackName] = useState("我的标准模板");
  const [packVersion, setPackVersion] = useState("1.0.0");
  const [templateFile, setTemplateFile] = useState("/tmp/my-starter.tplpkg");
  const [importDestDir, setImportDestDir] = useState("/tmp/wpmmcc-from-tpl");
  const [importProjName, setImportProjName] = useState("模板新建项目");
  const [tplPreview, setTplPreview] = useState<TemplatePreviewDto | null>(null);
  const [tplUpgrade, setTplUpgrade] = useState<TemplateUpgradeDto | null>(null);
  const [tplFeedback, setTplFeedback] = useState<string | null>(null);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheckDto | null>(null);

  const loadSafetyData = async () => {
    if (!projectDir.trim()) return;
    const [cpRes, secRes] = await Promise.all([
      dispatch(projectDir, { command: "vcs_checkpoint_status" }),
      dispatch(projectDir, {
        command: "secret_list_keys",
        params: { env_profile: envProfile },
      }),
    ]);

    if (cpRes.ok && cpRes.data && typeof cpRes.data === "object" && "checkpoints" in cpRes.data) {
      setCheckpoints((cpRes.data as { checkpoints: CheckpointDto[] }).checkpoints);
    }
    if (secRes.ok && secRes.data && typeof secRes.data === "object" && "keys" in secRes.data) {
      setSecretKeys((secRes.data as { keys: SecretKeyStatusDto[] }).keys);
    }
  };

  useEffect(() => {
    void dispatch(null, { command: "template_catalog_official" }).then((res) => {
      if (res.ok && res.data && typeof res.data === "object" && "templates" in res.data) {
        setOfficialTpls((res.data as { templates: OfficialTemplateSummaryDto[] }).templates);
      }
    });
  }, []);

  useEffect(() => {
    void loadSafetyData();
  }, [projectDir, envProfile, refreshToken]);

  const handleUseOfficialTemplate = async (templateId: string) => {
    const target = `${officialDestDir.trim().replace(/\/$/, "")}/${templateId}`;
    const res = await dispatch(null, {
      command: "template_instantiate_official",
      params: {
        template_id: templateId,
        dest_dir: target,
        project_name: officialProjName.trim() || templateId,
      },
    });
    if (res.ok) {
      setTplFeedback(`已从官方免费模板创建项目至：${target}`);
      onSelectProjectDir(target);
      onProjectsChanged();
    } else {
      setTplFeedback(`实例化官方模板失败：${res.error?.message ?? ""}`);
    }
  };

  const handleCreateCheckpoint = async () => {
    const res = await dispatch(projectDir, {
      command: "vcs_checkpoint_create",
      params: { note: cpNote.trim() || "手动快照" },
    });
    setCpFeedback(
      res.ok ? "已生成 .tar.zst 时光机快照。" : `快照失败：${res.error?.message ?? ""}`
    );
    await loadSafetyData();
  };

  const handleRestoreCheckpoint = async (checkpointId: string) => {
    const res = await dispatch(projectDir, {
      command: "vcs_checkpoint_restore",
      params: { checkpoint_id: checkpointId },
    });
    if (res.ok && res.data && typeof res.data === "object") {
      const rep = res.data as { safety_checkpoint_id: string; restored_files_count: number };
      setCpFeedback(
        `已恢复 ${checkpointId}（${rep.restored_files_count} 个文件），并自动保留恢复前保护快照 ${rep.safety_checkpoint_id}。`
      );
      await loadSafetyData();
      onProjectsChanged();
    } else {
      setCpFeedback(`回滚失败：${res.error?.message ?? ""}`);
    }
  };

  const handleSetSecret = async () => {
    if (!secretKeyInput.trim() || !secretValueInput) return;
    const res = await dispatch(projectDir, {
      command: "secret_set",
      params: {
        key: secretKeyInput.trim().toUpperCase(),
        value: secretValueInput,
        env_profile: envProfile,
      },
    });
    if (res.ok) {
      setSecretFeedback(
        `已将 ${secretKeyInput.trim().toUpperCase()} 安全存入本机系统钥匙串/隔离密钥库（项目目录零明文落地）。`
      );
      setSecretValueInput("");
      await loadSafetyData();
    } else {
      setSecretFeedback(`保存失败：${res.error?.message ?? ""}`);
    }
  };

  const handlePackTemplate = async () => {
    const res = await dispatch(projectDir, {
      command: "template_pack",
      params: {
        output_path: packOutput.trim(),
        template_id: packId.trim(),
        name: packName.trim(),
        version: packVersion.trim(),
        description: "由当前项目打包的可升级 .tplpkg 模板",
      },
    });
    if (res.ok) {
      setTemplateFile(packOutput.trim());
      setTplFeedback(`已脱敏校验并生成模板包：${packOutput.trim()}`);
    } else {
      setTplFeedback(`打包拦截：${res.error?.message ?? ""}`);
    }
  };

  const handlePreviewTemplate = async () => {
    const res = await dispatch(null, {
      command: "template_preview",
      params: { template_path: templateFile.trim() },
    });
    if (res.ok && res.data) {
      setTplPreview(res.data as TemplatePreviewDto);
      setTplFeedback(null);
    } else {
      setTplFeedback(`预检失败：${res.error?.message ?? ""}`);
    }
  };

  const handleImportTemplate = async () => {
    const res = await dispatch(null, {
      command: "template_import",
      params: {
        template_path: templateFile.trim(),
        dest_dir: importDestDir.trim(),
        project_name: importProjName.trim(),
      },
    });
    if (res.ok) {
      setTplFeedback(`已通过 L3 安全确认并导入项目至：${importDestDir.trim()}`);
      onSelectProjectDir(importDestDir.trim());
      onProjectsChanged();
    } else {
      setTplFeedback(`导入失败：${res.error?.message ?? ""}`);
    }
  };

  const handleUpgradeTemplate = async () => {
    const res = await dispatch(projectDir, {
      command: "template_upgrade",
      params: { template_path: templateFile.trim() },
    });
    if (res.ok && res.data) {
      setTplUpgrade(res.data as TemplateUpgradeDto);
      setTplFeedback("平滑升级完成：已更新模板受控骨架并保留全部用户业务代码。");
      await loadSafetyData();
    } else {
      setTplFeedback(`升级失败：${res.error?.message ?? ""}`);
    }
  };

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
              value={officialProjName}
              onChange={(e) => setOfficialProjName(e.target.value)}
              placeholder="新项目名"
              className="w-36 rounded-lg border border-slate-200 px-2.5 py-1"
            />
            <input
              value={officialDestDir}
              onChange={(e) => setOfficialDestDir(e.target.value)}
              placeholder="基础父目录"
              className="w-52 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
            />
            <button
              onClick={() =>
                void pickDirectory().then((p) => {
                  if (p) setOfficialDestDir(p);
                })
              }
              className="rounded-lg border border-slate-200 px-2 py-1 hover:bg-slate-50"
            >
              <FolderOpen className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {officialTpls.map((tpl) => (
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
                onClick={() => void handleUseOfficialTemplate(tpl.template_id)}
                className="mt-3 w-full rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
              >
                {t("useTemplateBtn")}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Row 1: Shadow Time Machine & OS Keyring Secrets */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <History className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">影子时光机快照与还原 (`.tar.zst`)</h2>
            </div>
            <button
              onClick={() => void loadSafetyData()}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" /> 刷新
            </button>
          </div>

          <div className="flex gap-2 text-xs">
            <input
              value={cpNote}
              onChange={(e) => setCpNote(e.target.value)}
              placeholder="快照备注..."
              className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5"
            />
            <button
              onClick={() => void handleCreateCheckpoint()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
            >
              立即打快照
            </button>
          </div>

          {cpFeedback && (
            <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">{cpFeedback}</div>
          )}

          <div className="max-h-60 space-y-2 overflow-y-auto pr-1 text-xs">
            {checkpoints.length === 0 ? (
              <p className="text-slate-500">当前项目暂无历史快照（可在重大改动前点击上方打快照）。</p>
            ) : (
              checkpoints.map((cp) => (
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
                    onClick={() => void handleRestoreCheckpoint(cp.checkpoint_id)}
                    className="flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700"
                  >
                    <RotateCcw className="h-3 w-3" /> 恢复 (L3)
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
              value={envProfile}
              onChange={(e) => setEnvProfile(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs"
            >
              <option value="dev">dev (开发)</option>
              <option value="staging">staging (预发)</option>
              <option value="prod">prod (生产)</option>
            </select>
          </div>

          <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
            <input
              value={secretKeyInput}
              onChange={(e) => setSecretKeyInput(e.target.value)}
              placeholder="变量名 如 OPENAI_API_KEY"
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <input
              type="password"
              value={secretValueInput}
              onChange={(e) => setSecretValueInput(e.target.value)}
              placeholder="真实密钥值（仅进钥匙串）"
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              onClick={() => void handleSetSecret()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
            >
              加密保存 (L3)
            </button>
          </div>

          {secretFeedback && (
            <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">
              {secretFeedback}
            </div>
          )}

          <div className="max-h-52 space-y-1.5 overflow-y-auto text-xs">
            {secretKeys.length === 0 ? (
              <p className="text-slate-500">当前环境 ({envProfile}) 尚未配置密钥变量。</p>
            ) : (
              secretKeys.map((k) => (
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

      {/* Row 2: .tplpkg Living Templates */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <Archive className="h-5 w-5 text-emerald-600" />
          <h2 className="text-base font-semibold">活体项目模板包 (`.tplpkg` 打包 · 安全预检 · 平滑升级)</h2>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="space-y-2.5 text-xs">
            <div className="font-semibold text-slate-700">1. 从当前项目打包 `.tplpkg`（含自动泄密扫描）</div>
            <div className="grid grid-cols-2 gap-2">
              <input
                value={packId}
                onChange={(e) => setPackId(e.target.value)}
                placeholder="模板 ID"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={packVersion}
                onChange={(e) => setPackVersion(e.target.value)}
                placeholder="版本号如 1.0.0"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <input
              value={packName}
              onChange={(e) => setPackName(e.target.value)}
              placeholder="模板显示名称"
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
            <div className="flex gap-2">
              <input
                value={packOutput}
                onChange={(e) => setPackOutput(e.target.value)}
                placeholder="输出 .tplpkg 路径"
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <button
                onClick={() => void handlePackTemplate()}
                className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
              >
                打包模板
              </button>
            </div>
          </div>

          <div className="space-y-2.5 text-xs">
            <div className="font-semibold text-slate-700">2. 零写入预检 · L3 安全导入 · 平滑升级</div>
            <div className="flex gap-2">
              <input
                value={templateFile}
                onChange={(e) => setTemplateFile(e.target.value)}
                placeholder="输入 .tplpkg 文件路径"
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <button
                onClick={() => void handlePreviewTemplate()}
                className="rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50"
              >
                安全预检
              </button>
              <button
                onClick={() => void handleUpgradeTemplate()}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700"
              >
                平滑升级 (L3)
              </button>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <input
                value={importProjName}
                onChange={(e) => setImportProjName(e.target.value)}
                placeholder="新项目名"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <input
                value={importDestDir}
                onChange={(e) => setImportDestDir(e.target.value)}
                placeholder="导入目标目录"
                className="col-span-2 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
            </div>
            <button
              onClick={() => void handleImportTemplate()}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
            >
              <PackagePlus className="h-3.5 w-3.5" /> 从 `.tplpkg` 新建独立项目 (L3)
            </button>
          </div>
        </div>

        {tplFeedback && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-xs text-slate-800">{tplFeedback}</div>
        )}

        {tplPreview && (
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldAlert className="h-4 w-4 text-emerald-600" />
              预检：{tplPreview.manifest.name} v{tplPreview.manifest.version} · 共{" "}
              {tplPreview.file_count} 文件 ·{" "}
              {tplPreview.safe_to_import ? "安全校验通过" : "发现高危拦截项"}
            </div>
            {tplPreview.safety_warnings.length > 0 && (
              <ul className="mt-1.5 list-disc pl-5 text-amber-800">
                {tplPreview.safety_warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {tplUpgrade && (
          <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-950">
            <div>
              已从 v{tplUpgrade.from_version} 升级到 v{tplUpgrade.to_version} · 保护快照{" "}
              <code>{tplUpgrade.safety_checkpoint_id}</code>
            </div>
            <div className="mt-1">
              更新受控文件 ({tplUpgrade.updated_files.length}):{" "}
              {tplUpgrade.updated_files.join(", ") || "无"}
            </div>
            <div>
              完整保留业务文件 ({tplUpgrade.preserved_user_files.length}):{" "}
              {tplUpgrade.preserved_user_files.slice(0, 8).join(", ")}
            </div>
          </div>
        )}
      </section>

      {/* Track-A Desktop Auto-Updater */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">桌面端安全自动更新（Track-A Minisign）</h2>
            <p className="text-xs text-slate-500">
              所有原生二进制更新均使用 Minisign 非对称签名验证，离线环境下自动安全保留当前版本。
            </p>
          </div>
          <button
            onClick={() => void checkDesktopUpdate().then(setUpdateCheck)}
            className="flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" /> 检查桌面端更新
          </button>
        </div>
        {updateCheck && (
          <div className="rounded-xl bg-slate-50 p-3 text-xs text-slate-800">
            当前版本：<code>v{updateCheck.current_version}</code> ·{" "}
            {updateCheck.update_available
              ? `可用新版本：v${updateCheck.latest_version ?? ""}`
              : "未检测到强制更新"}{" "}
            · {updateCheck.detail}
          </div>
        )}
      </section>
    </div>
  );
}
