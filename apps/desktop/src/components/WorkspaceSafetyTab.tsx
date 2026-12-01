import { useEffect, useState } from "react";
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
import { useI18n } from "../i18n";
import {
  approvePendingL3CliRequest,
  checkDesktopUpdate,
  dispatch,
  installDesktopUpdate,
  listPendingL3CliRequests,
  pickDirectory,
  type CheckpointDto,
  type CloudTemplateItemDto,
  type L3PendingRequestDto,
  type OfficialTemplateSummaryDto,
  type SecretKeyStatusDto,
  type TemplatePreviewDto,
  type TemplateUpgradeDto,
  type TemplateWizardFieldDto,
  type UpdateCheckDto,
  type UpdateInstallDto,
} from "../services/bridge";
import { defaultBaseDir, joinOsPath } from "../utils/paths";
import {
  isNonEmptyDirError,
  isUnsignedTemplateError,
  signatureTrustBadge,
} from "../utils/templateHelpers";
import ConfirmL3Modal from "./ConfirmL3Modal";

interface Props {
  projectDir: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
}

interface PendingL3Action {
  title: string;
  description: string;
  targetSummary?: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => Promise<void>;
}

interface IssuedL3TicketView {
  requestId: string | null;
  commandId: string;
  ticket: string;
  ttlSecs: number;
  issuedAtMs: number;
}

function formatCountdownMs(remainingMs: number, expiredLabel: string): string {
  if (remainingMs <= 0) return expiredLabel;
  const totalSecs = Math.ceil(remainingMs / 1000);
  const mins = Math.floor(totalSecs / 60);
  const secs = totalSecs % 60;
  return mins > 0 ? `${mins}m ${secs}s` : `${secs}s`;
}

function buildInitialWizardAnswers(fields?: TemplateWizardFieldDto[]): Record<string, string> {
  const out: Record<string, string> = {};
  if (!Array.isArray(fields)) return out;
  for (const field of fields) {
    if (field.default_value != null) {
      out[field.key] = field.default_value;
    } else if (Array.isArray(field.options) && field.options.length > 0) {
      out[field.key] = field.options[0];
    } else if (field.field_type === "boolean") {
      out[field.key] = "false";
    } else {
      out[field.key] = "";
    }
  }
  return out;
}

export default function WorkspaceSafetyTab({
  projectDir,
  refreshToken,
  profileInfo,
  onSelectProjectDir,
  onProjectsChanged,
}: Props) {
  const { t } = useI18n();
  // Official built-in free templates
  const [officialTpls, setOfficialTpls] = useState<OfficialTemplateSummaryDto[]>([]);
  const [officialDestDir, setOfficialDestDir] = useState(() =>
    defaultBaseDir(profileInfo, "official")
  );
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
  const [packOutput, setPackOutput] = useState(() =>
    joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
  );
  const [packId, setPackId] = useState("my-starter");
  const [packName, setPackName] = useState("我的标准模板");
  const [packVersion, setPackVersion] = useState("1.0.0");
  const [packCleanSkeleton, setPackCleanSkeleton] = useState(true);
  const [packExtraManagedPaths, setPackExtraManagedPaths] = useState("");
  const [templateFile, setTemplateFile] = useState(() =>
    joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
  );
  const [importDestDir, setImportDestDir] = useState(() =>
    defaultBaseDir(profileInfo, "from-tpl")
  );
  const [importProjName, setImportProjName] = useState("模板新建项目");
  const [tplPreview, setTplPreview] = useState<TemplatePreviewDto | null>(null);
  const [wizardAnswers, setWizardAnswers] = useState<Record<string, string>>({});
  const [tplUpgrade, setTplUpgrade] = useState<TemplateUpgradeDto | null>(null);
  const [selectedAcceptConflicts, setSelectedAcceptConflicts] = useState<string[]>([]);
  const [selectedAcceptNewManaged, setSelectedAcceptNewManaged] = useState<string[]>([]);
  const [tplFeedback, setTplFeedback] = useState<string | null>(null);
  const [updateCheck, setUpdateCheck] = useState<UpdateCheckDto | null>(null);
  const [updateInstall, setUpdateInstall] = useState<UpdateInstallDto | null>(null);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [pendingL3, setPendingL3] = useState<PendingL3Action | null>(null);
  const [l3Busy, setL3Busy] = useState(false);

  // CLI L3 Pending Approval Queue (--ui-ticket)
  const [pendingCliL3Reqs, setPendingCliL3Reqs] = useState<L3PendingRequestDto[]>([]);
  const [pendingCliL3Loading, setPendingCliL3Loading] = useState(false);
  const [pendingCliL3Error, setPendingCliL3Error] = useState<string | null>(null);
  const [issuedL3Ticket, setIssuedL3Ticket] = useState<IssuedL3TicketView | null>(null);
  const [copiedL3Kind, setCopiedL3Kind] = useState<"flag" | "token" | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Cloud Template Marketplace Direct Install
  const [cloudApiUrl, setCloudApiUrl] = useState("https://api.wpmmcc.dev");
  const [cloudTemplates, setCloudTemplates] = useState<CloudTemplateItemDto[]>([]);
  const [cloudLoading, setCloudLoading] = useState(false);
  const [cloudDestBase, setCloudDestBase] = useState(() =>
    defaultBaseDir(profileInfo, "cloud")
  );
  const [cloudProjName, setCloudProjName] = useState("云端模板项目");
  const [cloudMsg, setCloudMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!profileInfo) return;
    setCloudDestBase((prev) =>
      prev.startsWith("~/wpmmcc-projects") ? defaultBaseDir(profileInfo, "cloud") : prev
    );
  }, [profileInfo]);

  useEffect(() => {
    if (!profileInfo) return;
    setOfficialDestDir((prev) =>
      prev.startsWith("~/wpmmcc-projects") ? defaultBaseDir(profileInfo, "official") : prev
    );
    setPackOutput((prev) =>
      prev.startsWith("~/wpmmcc-projects")
        ? joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
        : prev
    );
    setTemplateFile((prev) =>
      prev.startsWith("~/wpmmcc-projects")
        ? joinOsPath(defaultBaseDir(profileInfo), "my-starter.tplpkg")
        : prev
    );
    setImportDestDir((prev) =>
      prev.startsWith("~/wpmmcc-projects") ? defaultBaseDir(profileInfo, "from-tpl") : prev
    );
  }, [profileInfo]);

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

  const loadPendingCliL3 = async () => {
    setPendingCliL3Loading(true);
    setPendingCliL3Error(null);
    try {
      const items = await listPendingL3CliRequests();
      setPendingCliL3Reqs(items);
      setNowMs(Date.now());
    } catch (err) {
      setPendingCliL3Error(
        err instanceof Error ? err.message : "加载终端待审批队列失败"
      );
    } finally {
      setPendingCliL3Loading(false);
    }
  };

  useEffect(() => {
    setCheckpoints([]);
    setSecretKeys([]);
    setCpFeedback(null);
    setSecretFeedback(null);
    setTplUpgrade(null);
    setSelectedAcceptConflicts([]);
    setSelectedAcceptNewManaged([]);
  }, [projectDir]);

  useEffect(() => {
    void loadSafetyData();
    void loadPendingCliL3();
  }, [projectDir, envProfile, refreshToken]);

  useEffect(() => {
    if (pendingCliL3Reqs.length === 0 && issuedL3Ticket === null) {
      return;
    }
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [pendingCliL3Reqs.length, issuedL3Ticket]);

  const handleApprovePendingCliL3 = (req: L3PendingRequestDto) => {
    const scopeLabel = req.project_dir || req.project_scope;
    setPendingL3({
      title: `${t("l3QueueConfirmTitle")} (${req.request_id})`,
      description: `${t("l3QueueConfirmDesc")} (${req.command_id})`,
      targetSummary: `${req.request_id} · ${req.command_id} · ${scopeLabel}`,
      danger: true,
      onConfirm: async () => {
        setPendingCliL3Error(null);
        try {
          const minted = await approvePendingL3CliRequest(req.request_id, 60);
          setIssuedL3Ticket({
            requestId: minted.request_id ?? req.request_id,
            commandId: req.command_id,
            ticket: minted.ticket,
            ttlSecs: minted.ttl_secs,
            issuedAtMs: Date.now(),
          });
          setCopiedL3Kind(null);
          await loadPendingCliL3();
        } catch (err) {
          setPendingCliL3Error(
            err instanceof Error ? err.message : "审批并签发一次性票据失败"
          );
          await loadPendingCliL3();
        }
      },
    });
  };

  const handleCopyL3Ticket = async (kind: "flag" | "token") => {
    if (!issuedL3Ticket) return;
    const text =
      kind === "flag"
        ? `--ui-ticket ${issuedL3Ticket.ticket}`
        : issuedL3Ticket.ticket;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedL3Kind(kind);
      window.setTimeout(() => {
        setCopiedL3Kind((prev) => (prev === kind ? null : prev));
      }, 2000);
    } catch {
      setPendingCliL3Error("写入剪贴板失败，请手动选中上方票据文本复制。");
    }
  };

  const runL3Confirmed = async () => {
    const current = pendingL3;
    if (!current) return;
    setL3Busy(true);
    try {
      await current.onConfirm();
    } finally {
      setL3Busy(false);
      setPendingL3((prev) => (prev === current ? null : prev));
    }
  };

  const handleUseOfficialTemplate = async (templateId: string) => {
    const target = joinOsPath(officialDestDir.trim(), templateId);
    const projName = officialProjName.trim() || templateId;
    const res = await dispatch(null, {
      command: "template_instantiate_official",
      params: {
        template_id: templateId,
        dest_dir: target,
        project_name: projName,
        overwrite: false,
      },
    });
    if (res.ok) {
      setTplFeedback(`已从官方免费模板创建项目至：${target}`);
      onSelectProjectDir(target);
      onProjectsChanged();
    } else if (isNonEmptyDirError(res.error)) {
      setPendingL3({
        title: "目标目录已有文件，是否先备份再覆盖？",
        description:
          "目标目录已有文件，是否先自动创建安全快照再覆盖？确认后将先自动保存保护快照再套用官方模板。",
        targetSummary: `${templateId} -> ${target}`,
        confirmLabel: "确认执行备份并覆盖",
        danger: true,
        onConfirm: async () => {
          const retry = await dispatch(null, {
            command: "template_instantiate_official",
            params: {
              template_id: templateId,
              dest_dir: target,
              project_name: projName,
              overwrite: true,
            },
          });
          if (retry.ok) {
            setTplFeedback(`已自动备份并从官方免费模板覆盖创建项目至：${target}`);
            onSelectProjectDir(target);
            onProjectsChanged();
          } else {
            setTplFeedback(`覆盖创建失败：${retry.error?.message ?? ""}`);
          }
        },
      });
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

  const handleRestoreCheckpoint = (checkpointId: string) => {
    setPendingL3({
      title: `确认还原时光机快照 ${checkpointId}`,
      description:
        "恢复历史快照会改写当前工作区受控文件；执行前系统将自动为您另存一份当前态保护快照以供反悔。",
      targetSummary: `${projectDir} <- ${checkpointId}`,
      danger: true,
      onConfirm: async () => {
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
      },
    });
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
    const extraManaged = packExtraManagedPaths
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    const res = await dispatch(projectDir, {
      command: "template_pack",
      params: {
        output_path: packOutput.trim(),
        template_id: packId.trim(),
        name: packName.trim(),
        version: packVersion.trim(),
        description: "由当前项目打包的可升级 .tplpkg 模板",
        clean_skeleton: packCleanSkeleton,
        extra_managed_paths: extraManaged,
      },
    });
    if (res.ok) {
      setTemplateFile(packOutput.trim());
      setTplPreview(null);
      setWizardAnswers({});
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
      const preview = res.data as TemplatePreviewDto;
      setTplPreview(preview);
      setWizardAnswers(buildInitialWizardAnswers(preview.wizard_fields));
      setTplFeedback(null);
    } else {
      setTplPreview(null);
      setWizardAnswers({});
      setTplFeedback(`预检失败：${res.error?.message ?? ""}`);
    }
  };

  const executeTemplateImportAttempt = async (
    tplPath: string,
    dest: string,
    projName: string,
    opts: { overwrite: boolean; allowUnsigned: boolean; answers: Record<string, string> }
  ) => {
    const res = await dispatch(null, {
      command: "template_import",
      params: {
        template_path: tplPath,
        dest_dir: dest,
        project_name: projName,
        overwrite: opts.overwrite,
        allow_unsigned: opts.allowUnsigned,
        wizard_answers: opts.answers,
      },
    });
    if (res.ok) {
      setTplFeedback(
        opts.overwrite
          ? `已自动备份并安全导入项目至：${dest}`
          : `已通过安全确认并导入项目至：${dest}`
      );
      onSelectProjectDir(dest);
      onProjectsChanged();
      return;
    }
    if (!opts.allowUnsigned && isUnsignedTemplateError(res.error)) {
      setPendingL3({
        title: "警告：模板包缺少数字签名，是否继续导入？",
        description:
          "该本地 .tplpkg 模板包没有数字签名，无法验证作者身份与内容完整性。请仅在确认文件来源完全可信时继续导入。",
        targetSummary: `${tplPath} -> ${dest}（未签名模板包）`,
        confirmLabel: "确认执行并允许未签名导入",
        danger: true,
        onConfirm: async () => {
          await executeTemplateImportAttempt(tplPath, dest, projName, {
            overwrite: opts.overwrite,
            allowUnsigned: true,
            answers: opts.answers,
          });
        },
      });
      return;
    }
    if (!opts.overwrite && isNonEmptyDirError(res.error)) {
      setPendingL3({
        title: "目标目录已有文件，是否先备份再覆盖？",
        description:
          "目标目录已有文件，是否先自动创建安全快照再覆盖？确认后将先自动生成时光机保护快照再导入该本地模板。",
        targetSummary: `${tplPath} -> ${dest}`,
        confirmLabel: "确认执行备份并覆盖",
        danger: true,
        onConfirm: async () => {
          await executeTemplateImportAttempt(tplPath, dest, projName, {
            overwrite: true,
            allowUnsigned: opts.allowUnsigned,
            answers: opts.answers,
          });
        },
      });
      return;
    }
    setTplFeedback(`${opts.overwrite ? "覆盖导入失败" : "导入失败"}：${res.error?.message ?? ""}`);
  };

  const handleImportTemplate = () => {
    const tplPath = templateFile.trim();
    const dest = importDestDir.trim();
    const projName = importProjName.trim();
    if (tplPreview?.recipe_valid === false) {
      setTplFeedback("模板环境配置语法校验失败（recipe_valid = false），禁止导入。");
      return;
    }
    const missingRequired = (tplPreview?.wizard_fields ?? []).filter(
      (f) => f.required && !(wizardAnswers[f.key] ?? "").trim()
    );
    if (missingRequired.length > 0) {
      setTplFeedback(
        `请先填写必填模板向导参数：${missingRequired.map((f) => f.title || f.key).join("、")}`
      );
      return;
    }
    const answersSnapshot = { ...wizardAnswers };
    if (tplPreview?.signature_trust_level === "unsigned") {
      setPendingL3({
        title: "警告：模板包缺少数字签名，是否继续导入？",
        description:
          "安全预检显示该 .tplpkg 模板包没有数字签名，无法验证作者身份与文件完整性。请仅在确认文件来源完全可信时继续导入。",
        targetSummary: `${tplPath} -> ${dest}（未签名模板包）`,
        confirmLabel: "确认执行并允许未签名导入",
        danger: true,
        onConfirm: async () => {
          await executeTemplateImportAttempt(tplPath, dest, projName, {
            overwrite: false,
            allowUnsigned: true,
            answers: answersSnapshot,
          });
        },
      });
      return;
    }
    setPendingL3({
      title: "确认从 .tplpkg 安全导入新项目",
      description:
        "导入前将再次校验归档路径穿越与权限清单，并向目标目录写入项目骨架与受控文件。",
      targetSummary: `${tplPath} -> ${dest}`,
      onConfirm: async () => {
        await executeTemplateImportAttempt(tplPath, dest, projName, {
          overwrite: false,
          allowUnsigned: false,
          answers: answersSnapshot,
        });
      },
    });
  };

  const requestTemplateUpgrade = (acceptConflicts: string[], acceptNewManaged: string[]) => {
    const tplPath = templateFile.trim();
    const answersSnapshot = { ...wizardAnswers };
    const isFollowUpReview = acceptConflicts.length > 0 || acceptNewManaged.length > 0;
    setPendingL3({
      title: isFollowUpReview ? "确认应用已审核的模板冲突与新增受控路径" : "确认活体模板平滑升级",
      description: isFollowUpReview
        ? `本次将按您勾选的 ${acceptConflicts.length} 项冲突覆盖和 ${acceptNewManaged.length} 项新增受控路径重新执行升级，并自动生成保护快照；未勾选项仍保持安全保留。`
        : "升级将自动生成升级前时光机快照，仅更新模板 managed_paths 骨架文件，严格保留您的业务源码；如遇本地改动冲突或新增受控路径将暂停等待您逐项审核。",
      targetSummary: `${projectDir} <= ${tplPath}`,
      danger: isFollowUpReview,
      onConfirm: async () => {
        const res = await dispatch(projectDir, {
          command: "template_upgrade",
          params: {
            template_path: tplPath,
            accept_conflicts: acceptConflicts,
            accept_new_managed_paths: acceptNewManaged,
            wizard_answers: answersSnapshot,
          },
        });
        if (res.ok && res.data) {
          const rep = res.data as TemplateUpgradeDto;
          setTplUpgrade(rep);
          setSelectedAcceptConflicts([]);
          setSelectedAcceptNewManaged([]);
          const fullyApplied =
            rep.fully_applied !== false &&
            (rep.conflicted_files?.length ?? 0) === 0 &&
            (rep.pending_managed_paths?.length ?? 0) === 0;
          setTplFeedback(
            fullyApplied
              ? "平滑升级完成：已更新模板受控骨架并保留全部用户业务代码。"
              : "升级暂挂待审核：检测到本地受控文件冲突或新增受控路径，当前项目模板锁仍保留原版本，请在下方勾选确认后继续应用。"
          );
          await loadSafetyData();
        } else {
          setTplFeedback(`升级失败：${res.error?.message ?? ""}`);
        }
      },
    });
  };

  const handleUpgradeTemplate = () => {
    requestTemplateUpgrade([], []);
  };

  const handleLoadCloudTemplates = async () => {
    setCloudLoading(true);
    setCloudMsg(null);
    try {
      const res = await dispatch(null, {
        command: "cloud_templates_list",
        params: {
          api_base_url: cloudApiUrl.trim() || null,
          profile: null,
          category: null,
          source: null,
        },
      });
      if (res.ok && res.data && typeof res.data === "object" && "templates" in res.data) {
        const list = (res.data as { templates: CloudTemplateItemDto[] }).templates;
        setCloudTemplates(list);
        setCloudMsg(`已拉取云端模板目录（共 ${list.length} 个：公开免费免登录 + 已获授权付费模板）。`);
      } else {
        setCloudMsg(`拉取云端模板失败：${res.error?.message ?? "请检查云端 API 地址或网络连接"}`);
      }
    } finally {
      setCloudLoading(false);
    }
  };

  const handleInstallCloudTemplate = (tpl: CloudTemplateItemDto) => {
    const dest = joinOsPath(cloudDestBase.trim(), tpl.slug || tpl.id);
    const projName = cloudProjName.trim() || tpl.name;
    setPendingL3({
      title: `从云端模板市场安装「${tpl.name}」`,
      description: `将通过受签发的 CDN/S3 链接下载 .tplpkg（v${tpl.latest_version}）并在完成路径安全校验后实例化到本地目录。`,
      targetSummary: `${tpl.id} -> ${dest}`,
      onConfirm: async () => {
        const res = await dispatch(null, {
          command: "cloud_template_install",
          params: {
            api_base_url: cloudApiUrl.trim() || null,
            template_id: tpl.id,
            dest_dir: dest,
            project_name: projName,
            overwrite: false,
          },
        });
        if (res.ok) {
          setCloudMsg(`云端模板安装成功：${dest}`);
          onSelectProjectDir(dest);
          onProjectsChanged();
        } else if (isNonEmptyDirError(res.error)) {
          setPendingL3({
            title: "目标目录已有文件，是否先备份再覆盖？",
            description:
              "目标目录已有文件，是否先自动创建安全快照再覆盖？确认后将先自动生成时光机保护快照再安装云端模板。",
            targetSummary: `${tpl.id} -> ${dest}`,
            confirmLabel: "确认执行备份并覆盖",
            danger: true,
            onConfirm: async () => {
              const retry = await dispatch(null, {
                command: "cloud_template_install",
                params: {
                  api_base_url: cloudApiUrl.trim() || null,
                  template_id: tpl.id,
                  dest_dir: dest,
                  project_name: projName,
                  overwrite: true,
                },
              });
              if (retry.ok) {
                setCloudMsg(`已自动备份并安装云端模板至：${dest}`);
                onSelectProjectDir(dest);
                onProjectsChanged();
              } else {
                setCloudMsg(`覆盖安装失败：${retry.error?.message ?? ""}`);
              }
            },
          });
        } else {
          setCloudMsg(`安装失败：${res.error?.message ?? ""}`);
        }
      },
    });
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

      {/* Row 0.5: Cloud Template Marketplace One-Click Install */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Archive className="h-5 w-5 text-indigo-600" />
            <h2 className="text-base font-semibold">{t("cloudMarketplaceTitle")}</h2>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <input
              value={cloudApiUrl}
              onChange={(e) => setCloudApiUrl(e.target.value)}
              placeholder="Cloud API 地址 (如 https://api.wpmmcc.dev)"
              className="w-56 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
            />
            <button
              onClick={() => void handleLoadCloudTemplates()}
              disabled={cloudLoading}
              className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${cloudLoading ? "animate-spin" : ""}`} />
              拉取云端模板
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            value={cloudProjName}
            onChange={(e) => setCloudProjName(e.target.value)}
            placeholder="新项目名"
            className="w-40 rounded-lg border border-slate-200 px-2.5 py-1"
          />
          <input
            value={cloudDestBase}
            onChange={(e) => setCloudDestBase(e.target.value)}
            placeholder="安装基础父目录"
            className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
          />
          <button
            onClick={() =>
              void pickDirectory().then((p) => {
                if (p) setCloudDestBase(p);
              })
            }
            className="rounded-lg border border-slate-200 px-2 py-1 hover:bg-slate-50"
          >
            <FolderOpen className="h-3.5 w-3.5" />
          </button>
        </div>

        {cloudMsg && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-xs text-slate-800">{cloudMsg}</div>
        )}

        {cloudTemplates.length > 0 && (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {cloudTemplates.map((tpl) => (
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
                  onClick={() => handleInstallCloudTemplate(tpl)}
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
              加密保存（需人工确认）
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
              {pendingCliL3Reqs.length}
            </span>
          </div>
          <button
            type="button"
            onClick={() => void loadPendingCliL3()}
            disabled={pendingCliL3Loading}
            className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${pendingCliL3Loading ? "animate-spin" : ""}`}
            />{" "}
            {t("l3QueueRefreshBtn")}
          </button>
        </div>

        <p className="text-xs text-slate-600">{t("l3QueueSubtitle")}</p>

        {pendingCliL3Error && (
          <div className="rounded-lg border border-rose-200 bg-rose-50 p-2.5 text-xs text-rose-800">
            {pendingCliL3Error}
          </div>
        )}

        {issuedL3Ticket && (
          <div
            data-testid="l3-issued-ticket-banner"
            className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50 p-3.5 text-xs text-emerald-950"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="font-semibold">{t("l3QueueTicketBannerTitle")}</div>
                <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-emerald-800">
                  {issuedL3Ticket.requestId && <span>{issuedL3Ticket.requestId}</span>}
                  <span>cmd: {issuedL3Ticket.commandId}</span>
                  <span className="inline-flex items-center gap-1 rounded bg-white/80 px-1.5 py-0.5">
                    <Clock className="h-3 w-3" />
                    {formatCountdownMs(
                      issuedL3Ticket.issuedAtMs + issuedL3Ticket.ttlSecs * 1000 - nowMs,
                      t("l3QueueExpired")
                    )}
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setIssuedL3Ticket(null)}
                className="rounded p-1 text-emerald-700 hover:bg-emerald-100"
                aria-label={t("close")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="break-all rounded-lg bg-slate-950 px-3 py-2 font-mono text-[11px] text-emerald-300 select-all">
              --ui-ticket {issuedL3Ticket.ticket}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void handleCopyL3Ticket("flag")}
                className="inline-flex items-center gap-1 rounded-lg bg-emerald-700 px-3 py-1.5 font-medium text-white hover:bg-emerald-800"
              >
                {copiedL3Kind === "flag" ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedL3Kind === "flag" ? t("l3QueueCopied") : t("l3QueueCopyCmdBtn")}
              </button>
              <button
                type="button"
                onClick={() => void handleCopyL3Ticket("token")}
                className="inline-flex items-center gap-1 rounded-lg border border-emerald-300 bg-white px-3 py-1.5 font-medium text-emerald-900 hover:bg-emerald-100"
              >
                {copiedL3Kind === "token" ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedL3Kind === "token" ? t("l3QueueCopied") : t("l3QueueCopyTokenBtn")}
              </button>
            </div>
          </div>
        )}

        <div className="space-y-2 text-xs">
          {pendingCliL3Reqs.length === 0 ? (
            <p className="rounded-xl border border-dashed border-slate-200 bg-slate-50 px-3.5 py-3 text-slate-500">
              {t("l3QueueEmpty")}
            </p>
          ) : (
            pendingCliL3Reqs.map((req) => {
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
                      onClick={() => handleApprovePendingCliL3(req)}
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
            <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-[11px] text-slate-700">
              <input
                type="checkbox"
                data-testid="template-pack-clean-skeleton"
                checked={packCleanSkeleton}
                onChange={(e) => setPackCleanSkeleton(e.target.checked)}
                className="mt-0.5 rounded border-slate-300 text-emerald-600 focus:ring-emerald-500"
              />
              <span>纯净骨架导出（自动过滤个人任务卡片/问题记录并参数化项目名）</span>
            </label>
            <input
              data-testid="template-pack-extra-managed"
              value={packExtraManagedPaths}
              onChange={(e) => setPackExtraManagedPaths(e.target.value)}
              placeholder="额外模板受控路径（选填，逗号分隔，如 deploy/nginx.conf, scripts/check.sh）"
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px]"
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
            <div className="font-semibold text-slate-700">2. 零写入预检 · 安全导入 · 平滑升级</div>
            <div className="flex gap-2">
              <input
                value={templateFile}
                onChange={(e) => {
                  setTemplateFile(e.target.value);
                  setTplPreview(null);
                  setWizardAnswers({});
                }}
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
                平滑升级（需人工确认）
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
              disabled={
                tplPreview !== null &&
                (!tplPreview.safe_to_import || tplPreview.recipe_valid === false)
              }
              className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <PackagePlus className="h-3.5 w-3.5" /> 从 .tplpkg 新建独立项目（需人工确认）
            </button>
          </div>
        </div>

        {tplFeedback && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-xs text-slate-800">{tplFeedback}</div>
        )}

        {tplPreview && (() => {
          const trust = signatureTrustBadge(tplPreview.signature_trust_level);
          const wizardFields = Array.isArray(tplPreview.wizard_fields)
            ? tplPreview.wizard_fields
            : [];
          const recipeInvalid = tplPreview.recipe_valid === false;
          return (
            <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-semibold">
                <ShieldAlert
                  className={`h-4 w-4 ${
                    recipeInvalid || !tplPreview.safe_to_import
                      ? "text-rose-600"
                      : "text-emerald-600"
                  }`}
                />
                <span>
                  预检：{tplPreview.manifest.name} v{tplPreview.manifest.version} · 共{" "}
                  {tplPreview.file_count} 文件 ·{" "}
                  {tplPreview.safe_to_import && !recipeInvalid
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

              {tplPreview.safety_warnings.length > 0 && (
                <ul className="list-disc pl-5 text-amber-800">
                  {tplPreview.safety_warnings.map((w, i) => (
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
                      const val = wizardAnswers[field.key] ?? "";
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
                                setWizardAnswers((prev) => ({
                                  ...prev,
                                  [field.key]: e.target.value,
                                }))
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
                                setWizardAnswers((prev) => ({
                                  ...prev,
                                  [field.key]: e.target.value,
                                }))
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
                                setWizardAnswers((prev) => ({
                                  ...prev,
                                  [field.key]: e.target.value,
                                }))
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

        {tplUpgrade && (() => {
          const conflictedFiles = Array.isArray(tplUpgrade.conflicted_files)
            ? tplUpgrade.conflicted_files
            : [];
          const pendingManagedPaths = Array.isArray(tplUpgrade.pending_managed_paths)
            ? tplUpgrade.pending_managed_paths
            : [];
          const fullyApplied =
            tplUpgrade.fully_applied !== false &&
            conflictedFiles.length === 0 &&
            pendingManagedPaths.length === 0;
          const hasReviewItems = conflictedFiles.length > 0 || pendingManagedPaths.length > 0;
          const totalSelected =
            selectedAcceptConflicts.length + selectedAcceptNewManaged.length;
          const allSelected =
            hasReviewItems &&
            selectedAcceptConflicts.length === conflictedFiles.length &&
            selectedAcceptNewManaged.length === pendingManagedPaths.length;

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
                    ? `已完成升级：v${tplUpgrade.from_version} -> v${tplUpgrade.to_version}`
                    : `升级待人工审核：当前仍锁定 v${tplUpgrade.from_version}（目标 v${tplUpgrade.to_version} 尚未完全应用）`}
                </span>
                <span className="font-mono text-[11px] font-normal">
                  保护快照 <code>{tplUpgrade.safety_checkpoint_id}</code>
                </span>
              </div>
              <div>
                本次已更新受控文件 ({tplUpgrade.updated_files.length}):{" "}
                {tplUpgrade.updated_files.join(", ") || "无"}
              </div>
              <div>
                完整保留业务文件 ({tplUpgrade.preserved_user_files.length}):{" "}
                {tplUpgrade.preserved_user_files.slice(0, 8).join(", ") || "无"}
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
                      const checked = selectedAcceptConflicts.includes(item.path);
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
                                setSelectedAcceptConflicts((prev) =>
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
                      const checked = selectedAcceptNewManaged.includes(path);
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
                              setSelectedAcceptNewManaged((prev) =>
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
                        setSelectedAcceptConflicts([]);
                        setSelectedAcceptNewManaged([]);
                      } else {
                        setSelectedAcceptConflicts(conflictedFiles.map((c) => c.path));
                        setSelectedAcceptNewManaged([...pendingManagedPaths]);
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
                      requestTemplateUpgrade(selectedAcceptConflicts, selectedAcceptNewManaged)
                    }
                    className="rounded-md bg-slate-900 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    按已勾选 {totalSelected} 项继续完成升级（需人工确认）
                  </button>
                </div>
              )}

              {(tplUpgrade.conflict_warnings.length > 0 || !fullyApplied) && (
                <div className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-amber-950">
                  {tplUpgrade.conflict_warnings.length > 0 && (
                    <>
                      <div className="font-semibold text-amber-900">
                        升级差异与人工留意提醒 ({tplUpgrade.conflict_warnings.length})
                      </div>
                      <ul className="list-disc space-y-0.5 pl-4 text-[11px]">
                        {tplUpgrade.conflict_warnings.map((warn, idx) => (
                          <li key={idx}>{warn}</li>
                        ))}
                      </ul>
                    </>
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-medium text-amber-900">
                    <span>
                      如需回退，点击右侧按钮或上方「恢复（需人工确认）」即可一键回到升级前状态（保护快照{" "}
                      <code>{tplUpgrade.safety_checkpoint_id}</code>）。
                    </span>
                    <button
                      type="button"
                      onClick={() => handleRestoreCheckpoint(tplUpgrade.safety_checkpoint_id)}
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
            onClick={() => {
              setUpdateInstall(null);
              void checkDesktopUpdate().then(setUpdateCheck);
            }}
            className="flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" /> 检查桌面端更新
          </button>
        </div>
        {updateCheck && (
          <div className="space-y-2 rounded-xl bg-slate-50 p-3 text-xs text-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                当前版本：<code>v{updateCheck.current_version}</code> ·{" "}
                {updateCheck.update_available
                  ? `可用新版本：v${updateCheck.latest_version ?? ""}`
                  : "未检测到强制更新"}{" "}
                · {updateCheck.detail}
              </div>
              {updateCheck.update_available && (
                <button
                  type="button"
                  data-testid="install-desktop-update-btn"
                  disabled={installingUpdate}
                  onClick={() => {
                    setInstallingUpdate(true);
                    setUpdateInstall(null);
                    void installDesktopUpdate()
                      .then((res) => setUpdateInstall(res))
                      .catch((err) =>
                        setUpdateInstall({
                          installed: false,
                          version: updateCheck.latest_version ?? null,
                          detail: err instanceof Error ? err.message : String(err),
                        })
                      )
                      .finally(() => setInstallingUpdate(false));
                  }}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  {installingUpdate ? "正在下载并验签安装..." : "下载并安装更新"}
                </button>
              )}
            </div>
            {updateInstall && (
              <div
                data-testid="install-desktop-update-result"
                className={`rounded-lg border px-3 py-2 text-xs ${
                  updateInstall.installed
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : "border-rose-200 bg-rose-50 text-rose-900"
                }`}
              >
                {updateInstall.installed
                  ? `更新已安装${updateInstall.version ? `（v${updateInstall.version}）` : ""}：`
                  : "更新安装未完成："}
                {updateInstall.detail}
              </div>
            )}
          </div>
        )}
      </section>

      <ConfirmL3Modal
        open={pendingL3 !== null}
        title={pendingL3?.title ?? ""}
        description={pendingL3?.description ?? ""}
        targetSummary={pendingL3?.targetSummary}
        confirmLabel={pendingL3?.confirmLabel}
        danger={pendingL3?.danger}
        busy={l3Busy}
        onCancel={() => setPendingL3(null)}
        onConfirm={() => void runL3Confirmed()}
      />
    </div>
  );
}
