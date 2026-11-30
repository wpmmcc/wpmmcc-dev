import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Cloud,
  Inbox,
  KeyRound,
  Lock,
  LogOut,
  Network,
  Package,
  RefreshCw,
  Send,
  Settings2,
  ShieldCheck,
  UserCheck,
  X,
} from "lucide-react";
import type {
  DynamicCommandResponse_Serialize,
  ProfileRuntimeInfo,
} from "../bindings";
import {
  dispatch,
  dispatchP2pNetPush,
  parseDeeplinkAuth,
  type AdvisoryWarning,
  type AssistApprovalDto,
  type CloudP2pSyncReportDto,
  type CloudSessionInfoDto,
  type CloudSharedProjectItemDto,
  type P2pIdentityDto,
  type P2pInboxItemDto,
  type P2pSyncInboxResponseDto,
  type SyncApplyReportDto,
  type SyncDiffReportDto,
  type SyncPackReportDto,
} from "../services/bridge";
import { useI18n } from "../i18n";
import { joinOsPath } from "../utils/paths";
import ConfirmL3Modal from "./ConfirmL3Modal";

interface Props {
  projectDir: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onProjectsChanged: () => void;
}

interface PendingL3Action {
  title: string;
  description: string;
  targetSummary?: string;
  danger?: boolean;
  onConfirm: () => Promise<void>;
}

function parseWarningList(raw: unknown): AdvisoryWarning[] {
  if (!Array.isArray(raw)) return [];
  const out: AdvisoryWarning[] = [];
  for (const item of raw) {
    if (typeof item === "string" && item.trim()) {
      out.push({
        code: item.includes("P2P_E2EE_KEY_ROTATION_REQUIRED")
          ? "P2P_E2EE_KEY_ROTATION_REQUIRED"
          : "P2P_ADVISORY",
        message: item.trim(),
      });
    } else if (item && typeof item === "object") {
      const rec = item as { code?: unknown; message?: unknown };
      const code =
        typeof rec.code === "string" && rec.code.trim()
          ? rec.code.trim()
          : "P2P_ADVISORY";
      const message =
        typeof rec.message === "string" && rec.message.trim()
          ? rec.message.trim()
          : "";
      if (message) {
        out.push({ code, message });
      }
    }
  }
  return out;
}

function extractP2pAdvisories(
  res: DynamicCommandResponse_Serialize
): AdvisoryWarning[] {
  const combined: AdvisoryWarning[] = [];
  combined.push(...parseWarningList(res.advisory_warnings));
  const rawRes = res as unknown as { warnings?: unknown };
  combined.push(...parseWarningList(rawRes.warnings));

  if (res.data && typeof res.data === "object") {
    const dataRec = res.data as Record<string, unknown>;
    combined.push(...parseWarningList(dataRec.advisory_warnings));
    combined.push(...parseWarningList(dataRec.warnings));
    if (
      dataRec.key_rotation_required === true &&
      !combined.some((w) => w.code === "P2P_E2EE_KEY_ROTATION_REQUIRED")
    ) {
      const epochSuffix =
        typeof dataRec.key_epoch === "number"
          ? ` (key_epoch=${dataRec.key_epoch})`
          : "";
      combined.push({
        code: "P2P_E2EE_KEY_ROTATION_REQUIRED",
        message: `共享项目发生过成员移除或密钥纪元变更${epochSuffix}，建议尽快轮换共享项目 E2EE 密钥。`,
      });
    }
  }

  const seen = new Set<string>();
  return combined.filter((w) => {
    const k = `${w.code}::${w.message}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

export default function CloudCollabTab({
  projectDir,
  refreshToken,
  profileInfo,
  onProjectsChanged,
}: Props) {
  const { t } = useI18n();
  const [session, setSession] = useState<CloudSessionInfoDto | null>(null);
  const [identity, setIdentity] = useState<P2pIdentityDto | null>(null);

  // Cloud login form + DeepLink
  const [deeplinkInput, setDeeplinkInput] = useState("");
  const [apiUrl, setApiUrl] = useState("http://127.0.0.1:8787");
  const [email, setEmail] = useState("creator@example.com");
  const [token, setToken] = useState("");
  const [cloudFeedback, setCloudFeedback] = useState<string | null>(null);

  // P2P incremental bundle & L3 safe apply
  const [bundlePath, setBundlePath] = useState(() =>
    joinOsPath(profileInfo?.data_dir ?? "~/.wpmmcc-dev", "wpmmcc-sync-bundle.tar.zst")
  );
  const [packReport, setPackReport] = useState<SyncPackReportDto | null>(null);
  const [diffReport, setDiffReport] = useState<SyncDiffReportDto | null>(null);
  const [applyReport, setApplyReport] = useState<SyncApplyReportDto | null>(null);
  const [p2pFeedback, setP2pFeedback] = useState<string | null>(null);
  const [pendingL3, setPendingL3] = useState<PendingL3Action | null>(null);
  const [l3Busy, setL3Busy] = useState(false);

  useEffect(() => {
    if (!profileInfo) return;
    setBundlePath((prev) =>
      prev.startsWith("~/.wpmmcc-dev")
        ? joinOsPath(profileInfo.data_dir, "wpmmcc-sync-bundle.tar.zst")
        : prev
    );
  }, [profileInfo]);

  // Live Assist L3 approval queue
  const [peerNode, setPeerNode] = useState("nd_helper_01");
  const [assistSummary, setAssistSummary] = useState("检查本机环境变量并尝试重启本地服务");
  const [assistCmd, setAssistCmd] = useState("pnpm dev");
  const [latestAssist, setLatestAssist] = useState<AssistApprovalDto | null>(null);

  // Cloud shared projects, Sync Inbox & Real Network P2P / Relay Sync
  const [sharedProjects, setSharedProjects] = useState<CloudSharedProjectItemDto[]>([]);
  const [selectedSharedId, setSelectedSharedId] = useState("");
  const [inboxItems, setInboxItems] = useState<P2pInboxItemDto[]>([]);
  const [inboxDirectAddrs, setInboxDirectAddrs] = useState<string[]>([]);
  const [inboxWarning, setInboxWarning] = useState<string | null>(null);
  const [inboxBusy, setInboxBusy] = useState(false);

  // Expert Mode inputs (isolated from 1-click push so transfer_id is never reused accidentally)
  const [relayUrl, setRelayUrl] = useState("https://relay.wpmmcc.dev");
  const [netE2eeKey, setNetE2eeKey] = useState("");
  const [netDirectAddr, setNetDirectAddr] = useState("");
  const [resumeTransferId, setResumeTransferId] = useState("");
  const [manualTransferId, setManualTransferId] = useState("");
  const [manualTotalChunks, setManualTotalChunks] = useState("1");
  const [manualExpectedBlake3, setManualExpectedBlake3] = useState("");
  const [forceFullPush, setForceFullPush] = useState(false);
  const [netAdvisories, setNetAdvisories] = useState<AdvisoryWarning[]>([]);
  const [netReport, setNetReport] = useState<CloudP2pSyncReportDto | null>(null);
  const [netFeedback, setNetFeedback] = useState<string | null>(null);
  const [netBusy, setNetBusy] = useState(false);

  const loadCloudAndIdentity = async () => {
    const [sesRes, idRes] = await Promise.all([
      dispatch(null, { command: "cloud_session_status" }),
      dispatch(null, { command: "p2p_identity" }),
    ]);
    if (sesRes.ok && sesRes.data) {
      const ses = sesRes.data as CloudSessionInfoDto;
      setSession(ses);
      if (ses.logged_in) {
        const spRes = await dispatch(null, { command: "cloud_shared_projects_list" });
        if (spRes.ok && spRes.data && typeof spRes.data === "object" && "shared_projects" in spRes.data) {
          const list = (spRes.data as { shared_projects: CloudSharedProjectItemDto[] }).shared_projects;
          setSharedProjects(list);
          if (list.length > 0 && !selectedSharedId) {
            setSelectedSharedId(list[0].shared_project_id);
          }
        }
      } else {
        setSharedProjects([]);
      }
    }
    if (idRes.ok && idRes.data) {
      setIdentity(idRes.data as P2pIdentityDto);
    }
  };

  useEffect(() => {
    void loadCloudAndIdentity();
  }, [refreshToken]);

  const loadSyncInbox = async (sharedIdOverride?: string) => {
    const targetSharedId = (sharedIdOverride ?? selectedSharedId).trim();
    if (!targetSharedId) {
      setInboxItems([]);
      setInboxDirectAddrs([]);
      setInboxWarning(null);
      return;
    }
    setInboxBusy(true);
    try {
      const res = await dispatch(null, {
        command: "p2p_sync_inbox",
        params: {
          shared_project_id: targetSharedId,
          relay_url: relayUrl.trim(),
        },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const payload = res.data as P2pSyncInboxResponseDto;
        setInboxItems(Array.isArray(payload.items) ? payload.items : []);
        setInboxDirectAddrs(Array.isArray(payload.direct_addrs) ? payload.direct_addrs : []);
        setInboxWarning(payload.relay_warning ?? null);
        const advisories = extractP2pAdvisories(res);
        if (advisories.length > 0) {
          setNetAdvisories(advisories);
        }
      } else {
        setInboxWarning(res.error?.message ?? "检查待收改动失败");
      }
    } finally {
      setInboxBusy(false);
    }
  };

  useEffect(() => {
    const targetSharedId = selectedSharedId.trim();
    if (!targetSharedId) {
      setInboxItems([]);
      setInboxDirectAddrs([]);
      setInboxWarning(null);
      return;
    }
    let cancelled = false;
    const isKnownProject = sharedProjects.some(
      (sp) => sp.shared_project_id === targetSharedId
    );
    const run = () => {
      setInboxBusy(true);
      void dispatch(null, {
        command: "p2p_sync_inbox",
        params: {
          shared_project_id: targetSharedId,
          relay_url: relayUrl.trim(),
        },
      }).then((res) => {
        if (cancelled) return;
        if (res.ok && res.data && typeof res.data === "object") {
          const payload = res.data as P2pSyncInboxResponseDto;
          setInboxItems(Array.isArray(payload.items) ? payload.items : []);
          setInboxDirectAddrs(Array.isArray(payload.direct_addrs) ? payload.direct_addrs : []);
          setInboxWarning(payload.relay_warning ?? null);
          const advisories = extractP2pAdvisories(res);
          if (advisories.length > 0) {
            setNetAdvisories(advisories);
          }
        } else {
          setInboxWarning(res.error?.message ?? "检查待收改动失败");
        }
        setInboxBusy(false);
      });
    };
    if (isKnownProject) {
      run();
      return () => {
        cancelled = true;
      };
    }
    const timer = window.setTimeout(run, 350);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [selectedSharedId, sharedProjects]);

  const handleLogin = async () => {
    const res = await dispatch(null, {
      command: "cloud_login",
      params: { api_base_url: apiUrl, email, access_token: token },
    });
    if (res.ok && res.data) {
      setSession(res.data as CloudSessionInfoDto);
      setToken("");
      setCloudFeedback("官网账号已绑定至本机钥匙串/隔离密钥库。");
    } else {
      setCloudFeedback(`登录绑定失败：${res.error?.message ?? ""}`);
    }
  };

  const handleDeeplinkLogin = async () => {
    const parsed = await parseDeeplinkAuth(deeplinkInput);
    if (!parsed) {
      setCloudFeedback("DeepLink 链接格式无效，请确认包含 wpmmcc://auth/callback?api_url=...&email=...&token=...");
      return;
    }
    const res = await dispatch(null, {
      command: "cloud_login",
      params: {
        api_base_url: parsed.api_url,
        email: parsed.email,
        access_token: parsed.token,
      },
    });
    if (res.ok && res.data) {
      setSession(res.data as CloudSessionInfoDto);
      setDeeplinkInput("");
      setCloudFeedback(`已通过 DeepLink 快捷绑定账号：${parsed.email}`);
    } else {
      setCloudFeedback(`DeepLink 登录失败：${res.error?.message ?? ""}`);
    }
  };

  const handleLogout = async () => {
    const res = await dispatch(null, { command: "cloud_logout" });
    if (res.ok && res.data) {
      setSession(res.data as CloudSessionInfoDto);
      setCloudFeedback("已清除云端凭据，切换回免登录免费本地模式。");
    }
  };

  const handlePackSyncBundle = async () => {
    if (!projectDir.trim()) return;
    const res = await dispatch(projectDir, {
      command: "p2p_sync_pack",
      params: { output_path: bundlePath, base_manifest_path: null },
    });
    if (res.ok && res.data) {
      setPackReport(res.data as SyncPackReportDto);
      setP2pFeedback(null);
    } else {
      setP2pFeedback(`打包失败：${res.error?.message ?? ""}`);
    }
  };

  const handleDiffSyncBundle = async () => {
    if (!projectDir.trim()) return;
    const res = await dispatch(projectDir, {
      command: "p2p_sync_diff",
      params: { bundle_path: bundlePath },
    });
    if (res.ok && res.data) {
      setDiffReport(res.data as SyncDiffReportDto);
      setP2pFeedback(null);
    } else {
      setP2pFeedback(`差异预检失败：${res.error?.message ?? ""}`);
    }
  };

  const runL3Confirmed = async () => {
    if (!pendingL3) return;
    setL3Busy(true);
    try {
      await pendingL3.onConfirm();
    } finally {
      setL3Busy(false);
      setPendingL3(null);
    }
  };

  const handleApplySyncBundle = () => {
    if (!projectDir.trim()) return;
    setPendingL3({
      title: "确认安全应用 P2P 增量同步包 (L3)",
      description:
        "系统将先自动创建应用前时光机保护快照，然后应用同步包中的文件变更（自动跳过 .env 等只读敏感路径）。",
      targetSummary: `${projectDir} <= ${bundlePath}`,
      onConfirm: async () => {
        const res = await dispatch(projectDir, {
          command: "p2p_sync_apply",
          params: { bundle_path: bundlePath },
        });
        if (res.ok && res.data) {
          setApplyReport(res.data as SyncApplyReportDto);
          setP2pFeedback("L3 人类授权通过：已先建立时光机快照再应用同步变更。");
          onProjectsChanged();
        } else {
          setP2pFeedback(`应用同步包失败：${res.error?.message ?? ""}`);
        }
      },
    });
  };

  const handleProposeAssist = async () => {
    if (!projectDir.trim()) return;
    const res = await dispatch(projectDir, {
      command: "p2p_assist_propose",
      params: {
        peer_node_id: peerNode,
        tier: "controlled_assist",
        summary_plain: assistSummary,
        proposed_command: assistCmd,
      },
    });
    if (res.ok && res.data) {
      setLatestAssist(res.data as AssistApprovalDto);
    } else {
      setP2pFeedback(`发起协助请求被拦截：${res.error?.message ?? ""}`);
    }
  };

  const formatPushSuccessFeedback = (rep: CloudP2pSyncReportDto): string => {
    const transportLabel =
      rep.transport === "direct_p2p" ? t("p2pTransportDirect") : t("p2pTransportRelay");
    const modeLabel = rep.incremental ? t("p2pModeIncremental") : t("p2pModeFullBaseline");
    const filesLabel =
      typeof rep.files_packed === "number" ? `${rep.files_packed} 个文件，` : "";
    return `推送成功（${transportLabel} · ${modeLabel}）：${filesLabel}${rep.chunk_count} 分片，ChaCha20-Poly1305 端到端加密 + Ed25519 节点已签名，BLAKE3 摘要 ${rep.bundle_blake3.slice(0, 12)}...，在线节点 ${rep.peer_count}，transfer_id=${rep.transfer_id}`;
  };

  // Normal 1-click push ALWAYS passes transfer_id: null so every push gets a fresh xfer_<uuid>.
  const handleNetPush = async () => {
    if (!projectDir.trim() || !selectedSharedId.trim() || !relayUrl.trim()) {
      setNetFeedback("请先选择项目目录、共享项目 ID 并确认中转地址（可在专家模式修改）。");
      return;
    }
    setNetBusy(true);
    setNetFeedback(null);
    try {
      const res = await dispatchP2pNetPush(projectDir, {
        shared_project_id: selectedSharedId.trim(),
        relay_url: relayUrl.trim(),
        transfer_id: null,
        e2ee_key: netE2eeKey.trim() || null,
        force_full: forceFullPush,
      });
      setNetAdvisories(extractP2pAdvisories(res));
      if (res.ok && res.data) {
        const rep = res.data as CloudP2pSyncReportDto;
        setNetReport(rep);
        setNetFeedback(formatPushSuccessFeedback(rep));
      } else {
        setNetFeedback(`网络推送失败：${res.error?.message ?? ""}`);
      }
    } finally {
      setNetBusy(false);
    }
  };

  // Explicit Expert Mode resume push: only uses resumeTransferId when explicitly triggered.
  const handleResumeNetPush = async () => {
    if (!projectDir.trim() || !selectedSharedId.trim() || !relayUrl.trim()) {
      setNetFeedback("请先选择项目目录、共享项目 ID 并确认中转地址。");
      return;
    }
    const explicitTid = resumeTransferId.trim();
    if (!explicitTid) {
      setNetFeedback("请在专家模式输入要断点续传的旧 transfer_id（如 xfer_...）。");
      return;
    }
    setNetBusy(true);
    setNetFeedback(null);
    try {
      const res = await dispatchP2pNetPush(projectDir, {
        shared_project_id: selectedSharedId.trim(),
        relay_url: relayUrl.trim(),
        transfer_id: explicitTid,
        e2ee_key: netE2eeKey.trim() || null,
        force_full: forceFullPush,
      });
      setNetAdvisories(extractP2pAdvisories(res));
      if (res.ok && res.data) {
        const rep = res.data as CloudP2pSyncReportDto;
        setNetReport(rep);
        setNetFeedback(formatPushSuccessFeedback(rep));
      } else {
        setNetFeedback(`断点续传推送失败：${res.error?.message ?? ""}`);
      }
    } finally {
      setNetBusy(false);
    }
  };

  const openNetPullConfirm = (params: {
    transferId: string;
    totalChunks: number;
    expectedBlake3: string;
    targetRelayUrl: string;
    directAddr: string | null;
    senderNodeId?: string | null;
    sourceLabel?: string;
    applyNow: boolean;
  }) => {
    if (!projectDir.trim()) {
      setNetFeedback("请先在顶部选择或打开本地项目目录，再执行差异预检或安全应用。");
      return;
    }
    if (!selectedSharedId.trim() || !params.transferId.trim() || !params.expectedBlake3.trim()) {
      setNetFeedback("请填写完整的共享项目 ID、transfer_id 与 BLAKE3 完整性摘要。");
      return;
    }
    const chunks = Math.max(1, params.totalChunks || 1);
    const senderSuffix = params.senderNodeId ? ` · 来自 ${params.senderNodeId}` : "";
    const sourceSuffix = params.sourceLabel ? ` · ${params.sourceLabel}` : "";
    setPendingL3({
      title: params.applyNow
        ? "确认拉取并安全应用加密同步变更 (L3)"
        : "确认拉取并进行只读差异预检 (L3)",
      description: params.applyNow
        ? "系统将先校验整包 BLAKE3 完整性摘要、验证发送方 Ed25519 节点签名并解密 ChaCha20-Poly1305 密文包，随后自动创建时光机保护快照再安全覆盖非保护文件（自动跳过 .env 等敏感路径）。"
        : "系统将拉取加密同步包，依次校验 BLAKE3 完整性摘要、验证 Ed25519 节点签名并解密 ChaCha20-Poly1305 密文包，仅在本地执行只读差异比对，不修改工作区文件。",
      targetSummary: `${selectedSharedId.trim()}${sourceSuffix}${senderSuffix} · ${params.transferId.trim()} (${chunks} chunks)`,
      onConfirm: async () => {
        setNetBusy(true);
        try {
          const res = await dispatch(projectDir, {
            command: "p2p_net_pull",
            params: {
              shared_project_id: selectedSharedId.trim(),
              relay_url: params.targetRelayUrl.trim() || relayUrl.trim(),
              transfer_id: params.transferId.trim(),
              total_chunks: chunks,
              expected_blake3: params.expectedBlake3.trim(),
              apply_now: params.applyNow,
              e2ee_key: netE2eeKey.trim() || null,
              direct_addr: params.directAddr,
            },
          });
          setNetAdvisories(extractP2pAdvisories(res));
          if (res.ok && res.data) {
            const rep = res.data as CloudP2pSyncReportDto;
            setNetReport(rep);
            const transportLabel =
              rep.transport === "direct_p2p" ? t("p2pTransportDirect") : t("p2pTransportRelay");
            const cryptoLabel =
              "ChaCha20-Poly1305 已解密 · Ed25519 节点签名已验 · BLAKE3 完整性一致";
            setNetFeedback(
              rep.applied
                ? `安全应用完成（${transportLabel} · ${cryptoLabel}）：已应用 ${rep.apply_report?.applied_files.length ?? 0} 个文件，跳过受保护文件 ${rep.apply_report?.skipped_protected_files.length ?? 0} 个`
                : `只读差异预检完成（${transportLabel} · ${cryptoLabel}）：新增 ${rep.diff?.added_count ?? 0} · 修改 ${rep.diff?.modified_count ?? 0} · 删除 ${rep.diff?.deleted_count ?? 0} · 冲突 ${rep.diff?.conflict_count ?? 0}`
            );
            if (rep.applied) {
              onProjectsChanged();
              await loadSyncInbox();
            }
          } else {
            setNetFeedback(`跨网拉取失败：${res.error?.message ?? ""}`);
          }
        } finally {
          setNetBusy(false);
        }
      },
    });
  };

  const handleInboxItemPull = (item: P2pInboxItemDto, applyNow: boolean) => {
    openNetPullConfirm({
      transferId: item.transfer_id,
      totalChunks: Math.max(1, item.chunk_count || 1),
      expectedBlake3: item.bundle_blake3,
      targetRelayUrl: item.relay_url?.trim() || relayUrl.trim(),
      directAddr: item.direct_addr ?? (netDirectAddr.trim() || null),
      senderNodeId: item.sender_node_id,
      sourceLabel: item.source === "direct_p2p" ? t("p2pTransportDirect") : t("p2pTransportRelay"),
      applyNow,
    });
  };

  const handleManualNetPull = (applyNow: boolean) => {
    const totalChunks = Math.max(1, Number.parseInt(manualTotalChunks, 10) || 1);
    openNetPullConfirm({
      transferId: manualTransferId,
      totalChunks,
      expectedBlake3: manualExpectedBlake3,
      targetRelayUrl: relayUrl,
      directAddr: netDirectAddr.trim() || null,
      applyNow,
    });
  };

  const handleResolveAssist = (approved: boolean) => {
    if (!projectDir.trim() || !latestAssist) return;
    const reqId = latestAssist.request_id;
    const cmdText = latestAssist.proposed_command ?? "(无宿主机命令)";
    if (!approved) {
      void dispatch(projectDir, {
        command: "p2p_assist_approve",
        params: { request_id: reqId, approved: false },
      }).then((res) => {
        if (res.ok && res.data) {
          setLatestAssist(res.data as AssistApprovalDto);
        }
      });
      return;
    }
    setPendingL3({
      title: `确认批准远程协助现场请求 ${reqId} (L3)`,
      description: `协助方 ${latestAssist.peer_node_id} 请求授权执行受控排查动作：${latestAssist.summary_plain}`,
      targetSummary: cmdText,
      danger: true,
      onConfirm: async () => {
        const res = await dispatch(projectDir, {
          command: "p2p_assist_approve",
          params: { request_id: reqId, approved: true },
        });
        if (res.ok && res.data) {
          setLatestAssist(res.data as AssistApprovalDto);
        }
      },
    });
  };

  return (
    <div className="space-y-6">
      {/* Cloud Account & Quotas */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Cloud className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">可选商业会员与云端配额 ($15/年)</h2>
            </div>
            <button
              onClick={() => void loadCloudAndIdentity()}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" /> 同步状态
            </button>
          </div>

          {session?.logged_in ? (
            <div className="space-y-2.5 rounded-xl bg-emerald-50 p-3.5 text-xs text-emerald-950">
              <div className="flex items-center justify-between font-semibold">
                <span>
                  {session.email ?? "已登录用户"} ·{" "}
                  {session.is_paid_member ? "Pro 会员有效" : "免费账户（未购会员）"}
                </span>
                <button
                  onClick={() => void handleLogout()}
                  className="flex items-center gap-1 rounded bg-white px-2 py-0.5 text-rose-700"
                >
                  <LogOut className="h-3 w-3" /> 退出 (L3)
                </button>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded bg-white/80 p-2">
                  模板配额：{session.published_templates_count} / {session.published_templates_limit}
                </div>
                <div className="rounded bg-white/80 p-2">
                  共享项目：{session.shared_projects_count} / {session.shared_projects_limit}（最多{" "}
                  {session.max_members_per_project} 人）
                </div>
                <div className="col-span-2 rounded bg-white/80 p-2">
                  中转剩余：{session.relay_remaining_gb.toFixed(2)} GB（赠{" "}
                  {session.relay_included_gb.toFixed(1)} GB + 增购 {session.relay_topup_gb.toFixed(1)} GB ·
                  限速 {session.relay_max_mbps} Mbps · P2P 直连永久免费）
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-2.5 text-xs">
              <p className="rounded-lg bg-slate-50 p-2.5 text-slate-600">
                当前处于<b>免费免登录模式</b>：所有本地开发/环境/规范/交付/免费模板导入均永久可用；仅发布模板或开启跨人 P2P 共享需绑定官网 Pro 账号。
              </p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <input
                  value={apiUrl}
                  onChange={(e) => setApiUrl(e.target.value)}
                  placeholder="Cloud API 地址"
                  className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
                <input
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="官网注册邮箱"
                  className="rounded-lg border border-slate-200 px-2.5 py-1.5"
                />
                <input
                  type="password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Bearer Access Token"
                  className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
              </div>
              <button
                onClick={() => void handleLogin()}
                className="flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
              >
                <KeyRound className="h-3.5 w-3.5" /> 绑定官网会话令牌 (L3)
              </button>
              <div className="flex gap-2 border-t border-slate-100 pt-2">
                <input
                  value={deeplinkInput}
                  onChange={(e) => setDeeplinkInput(e.target.value)}
                  placeholder={t("deeplinkPlaceholder")}
                  className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
                <button
                  onClick={() => void handleDeeplinkLogin()}
                  className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700"
                >
                  {t("deeplinkApplyBtn")}
                </button>
              </div>
            </div>
          )}
          {cloudFeedback && <p className="text-xs text-emerald-800">{cloudFeedback}</p>}
        </section>

        {/* P2P Identity & Policy */}
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
          <div className="flex items-center gap-2">
            <Network className="h-5 w-5 text-slate-800" />
            <h2 className="text-base font-semibold">用户态 Ed25519 节点身份与直连优先策略</h2>
          </div>
          {identity ? (
            <div className="space-y-2 rounded-xl bg-slate-50 p-3.5">
              <div>
                设备 NodeId：<code className="font-semibold text-emerald-700">{identity.node_id}</code>
              </div>
              <div className="truncate">
                Ed25519 公钥：<code>{identity.public_key_b64}</code>
              </div>
              <div className="text-slate-600">
                端到端加密：`ChaCha20-Poly1305` · 节点身份签名：`Ed25519` · 完整性摘要：`BLAKE3` · 传输策略：局域网/IPv6/TCP 直连优先（零中转消耗，绝不装虚拟网卡），对称 NAT 自动回退官方 10 Mbps 计量中转。
              </div>
            </div>
          ) : (
            <p className="text-slate-500">正在加载本机节点密钥...</p>
          )}
        </section>
      </div>

      {/* Sync Pack/Apply & Live Assist L3 */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
          <div className="flex items-center gap-2">
            <Package className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">`.syncignore` + LF 跨端增量同步包</h2>
          </div>
          <div className="flex gap-2">
            <input
              value={bundlePath}
              onChange={(e) => setBundlePath(e.target.value)}
              className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              onClick={() => void handlePackSyncBundle()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white"
            >
              打包差异同步包
            </button>
            <button
              onClick={() => void handleDiffSyncBundle()}
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50"
            >
              差异预检
            </button>
            <button
              onClick={() => void handleApplySyncBundle()}
              className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white"
            >
              安全应用 (L3)
            </button>
          </div>

          {packReport && (
            <div className="rounded-xl bg-slate-50 p-3">
              已打包 {packReport.files_packed} 个干净文件（自动过滤 {packReport.ignored_count} 项依赖/权重/.env，LF 规范化 {packReport.lf_normalized_files} 个，体积 {packReport.bundle_bytes} B，BLAKE3：<code>{packReport.bundle_blake3.slice(0, 16)}...</code>）
            </div>
          )}

          {diffReport && (
            <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-amber-950">
              只读差异预检：新增 {diffReport.added_count} · 修改 {diffReport.modified_count} · 删除{" "}
              {diffReport.deleted_count} · 冲突 {diffReport.conflict_count}（受保护跳过：
              {diffReport.skipped_protected_files.join(", ") || "无"}）
            </div>
          )}

          {applyReport && (
            <div className="rounded-xl bg-emerald-50 p-3 text-emerald-950">
              已应用 {applyReport.applied_files.length} 个文件，前置保护快照：
              <code>{applyReport.safety_checkpoint_id}</code>（跳过受保护敏感项：
              {applyReport.skipped_protected_files.length}）
            </div>
          )}
          {p2pFeedback && <p className="text-slate-700">{p2pFeedback}</p>}
        </section>

        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-amber-600" />
            <h2 className="text-base font-semibold">远程协助现场授权闸门 (Live Assist L3)</h2>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <input
              value={peerNode}
              onChange={(e) => setPeerNode(e.target.value)}
              placeholder="协助方 NodeId"
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <input
              value={assistSummary}
              onChange={(e) => setAssistSummary(e.target.value)}
              placeholder="白话说明"
              className="col-span-2 rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
          </div>
          <div className="flex gap-2">
            <input
              value={assistCmd}
              onChange={(e) => setAssistCmd(e.target.value)}
              placeholder="待人类批准的受控排查命令"
              className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              onClick={() => void handleProposeAssist()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white"
            >
              模拟收到协助请求
            </button>
          </div>
          {latestAssist && (
            <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 space-y-2">
              <div className="font-semibold text-amber-950">
                请求 {latestAssist.request_id} · 状态：{latestAssist.status}
              </div>
              <div>来自 {latestAssist.peer_node_id}：{latestAssist.summary_plain}</div>
              {latestAssist.proposed_command && (
                <div className="font-mono text-slate-700">命令：{latestAssist.proposed_command}</div>
              )}
              {latestAssist.status === "pending_human_l3" && (
                <div className="flex gap-2 pt-1">
                  <button
                    onClick={() => void handleResolveAssist(true)}
                    className="flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-white"
                  >
                    <UserCheck className="h-3 w-3" /> 允许本次执行 (L3)
                  </button>
                  <button
                    onClick={() => void handleResolveAssist(false)}
                    className="rounded bg-rose-600 px-2.5 py-1 text-white"
                  >
                    拒绝拦截
                  </button>
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Real Cross-Network P2P / Relay Sync */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network className="h-5 w-5 text-indigo-600" />
            <h2 className="text-base font-semibold">{t("p2pNetSyncTitle")}</h2>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {inboxDirectAddrs.length > 0 && (
              <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 font-mono text-[11px] text-emerald-800">
                直连监听：{inboxDirectAddrs[0]}
              </span>
            )}
            <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 text-[11px] text-indigo-800">
              已加入共享项目：{sharedProjects.length}
            </span>
          </div>
        </div>

        {/* Shared Project Selector + 1-Click Push & Check Inbox */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={selectedSharedId}
              onChange={(e) => setSelectedSharedId(e.target.value)}
              placeholder="共享项目 ID (如 shr_...)"
              className="min-w-48 flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              type="button"
              onClick={() => void handleNetPush()}
              disabled={netBusy}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
              <span>{t("p2pOneClickPushBtn")}</span>
              {forceFullPush && (
                <span className="rounded bg-amber-400 px-1.5 py-0.5 font-mono text-[10px] font-bold text-slate-950">
                  --full
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => void loadSyncInbox()}
              disabled={inboxBusy || !selectedSharedId.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${inboxBusy ? "animate-spin" : ""}`} />
              <span>{t("p2pCheckInboxBtn")}</span>
            </button>
          </div>

          {sharedProjects.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {sharedProjects.map((sp) => (
                <button
                  key={sp.shared_project_id}
                  type="button"
                  onClick={() => setSelectedSharedId(sp.shared_project_id)}
                  className={`rounded-full border px-2.5 py-1 text-[11px] transition ${
                    selectedSharedId === sp.shared_project_id
                      ? "border-indigo-600 bg-indigo-50 font-semibold text-indigo-900"
                      : "border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100"
                  }`}
                >
                  {sp.name} ({sp.my_role}) · {sp.shared_project_id}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Zero-Copy-Paste Sync Inbox */}
        <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-slate-800">
              <Inbox className="h-4 w-4 text-indigo-600" />
              <span>{t("p2pInboxTitle")}</span>
              <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-medium text-slate-600">
                {inboxItems.length}
              </span>
            </div>
            <span className="text-[11px] text-slate-500">
              零复制粘贴：自动填充 transfer_id、分片数与 BLAKE3 完整性摘要
            </span>
          </div>

          {inboxWarning && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900">
              收件箱提示：{inboxWarning}
            </div>
          )}

          {inboxItems.length === 0 ? (
            <p className="text-[11px] text-slate-500">{t("p2pInboxEmpty")}</p>
          ) : (
            <div className="space-y-2">
              {inboxItems.map((item) => {
                const isDirect = item.source === "direct_p2p";
                const formattedTime = (() => {
                  const d = new Date(item.created_at);
                  return Number.isNaN(d.getTime()) ? item.created_at : d.toLocaleString();
                })();
                return (
                  <div
                    key={`${item.source}-${item.transfer_id}`}
                    className="flex flex-col justify-between gap-2.5 rounded-xl border border-slate-200 bg-white p-3 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            isDirect
                              ? "bg-emerald-100 text-emerald-800"
                              : "bg-indigo-100 text-indigo-800"
                          }`}
                        >
                          {isDirect ? "直连 P2P" : "中转 Relay"}
                        </span>
                        <span className="font-semibold text-slate-900">
                          来自节点 <code className="text-indigo-700">{item.sender_node_id}</code>
                        </span>
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-700">
                          {item.files_packed} 个文件 · {item.chunk_count} 分片
                        </span>
                        {item.e2ee_key_fingerprint && (
                          <span
                            title={`E2EE 密钥指纹: ${item.e2ee_key_fingerprint}`}
                            className="inline-flex items-center gap-0.5 rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] text-emerald-800"
                          >
                            <Lock className="h-2.5 w-2.5" />
                            key:{item.e2ee_key_fingerprint.slice(0, 12)}
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500">
                        <span>时间：{formattedTime}</span>
                        <span>ID：{item.transfer_id}</span>
                        <span>BLAKE3：{item.bundle_blake3.slice(0, 12)}...</span>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        disabled={netBusy}
                        onClick={() => handleInboxItemPull(item, false)}
                        className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                      >
                        {t("p2pInboxDiffBtn")}
                      </button>
                      <button
                        type="button"
                        disabled={netBusy}
                        onClick={() => handleInboxItemPull(item, true)}
                        className="rounded-lg bg-emerald-600 px-2.5 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                      >
                        {t("p2pInboxApplyBtn")}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Advisory Warnings (e.g. P2P_E2EE_KEY_ROTATION_REQUIRED) */}
        {netAdvisories.length > 0 && (
          <div
            data-testid="p2p-advisory-warnings"
            className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-3.5 text-amber-950"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-amber-900">
                <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600" />
                <span>
                  {netAdvisories.some((w) => w.code === "P2P_E2EE_KEY_ROTATION_REQUIRED")
                    ? t("p2pKeyRotationTitle")
                    : t("p2pAdvisoryBannerTitle")}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setNetAdvisories([])}
                className="rounded p-0.5 text-amber-700 hover:bg-amber-100"
                aria-label={t("close")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <ul className="space-y-1.5 text-[11px]">
              {netAdvisories.map((w, idx) => (
                <li
                  key={`${w.code}-${idx}`}
                  className="rounded-lg border border-amber-200 bg-white/80 px-2.5 py-1.5"
                >
                  <span className="mr-1.5 inline-block rounded bg-amber-200 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-950">
                    {w.code}
                  </span>
                  <span>{w.message}</span>
                </li>
              ))}
            </ul>
            {netAdvisories.some((w) => w.code === "P2P_E2EE_KEY_ROTATION_REQUIRED") && (
              <p className="text-[11px] text-amber-900">
                {t("p2pKeyRotationActionHint")}
              </p>
            )}
          </div>
        )}

        {/* Result Summary & Honest Crypto Status */}
        {netFeedback && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-slate-800">{netFeedback}</div>
        )}
        {netReport && (
          <div className="space-y-2 rounded-xl border border-indigo-200 bg-indigo-50/70 p-3.5 text-indigo-950">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="rounded bg-indigo-600 px-2 py-0.5 text-[10px] font-semibold uppercase text-white">
                {netReport.direction === "push" ? "推送 Push" : "拉取 Pull"}
              </span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                  netReport.transport === "direct_p2p"
                    ? "bg-emerald-100 text-emerald-800"
                    : "bg-amber-100 text-amber-800"
                }`}
              >
                {netReport.transport === "direct_p2p"
                  ? t("p2pTransportDirect")
                  : t("p2pTransportRelay")}
              </span>
              {(netReport.direction === "push" || netReport.incremental !== undefined) && (
                <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700">
                  {netReport.incremental ? t("p2pModeIncremental") : t("p2pModeFullBaseline")}
                </span>
              )}
              {netReport.e2ee_encrypted !== false && (
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-900">
                  <Lock className="h-2.5 w-2.5" /> ChaCha20-Poly1305 端到端加密
                </span>
              )}
              {netReport.signature_verified !== false && (
                <span className="inline-flex items-center gap-1 rounded-full bg-sky-100 px-2 py-0.5 text-[10px] font-semibold text-sky-900">
                  <ShieldCheck className="h-2.5 w-2.5" />{" "}
                  {netReport.direction === "pull" ? "Ed25519 节点签名已验" : "Ed25519 节点已签名"}
                </span>
              )}
            </div>

            <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] text-indigo-900">
              <span>transfer_id={netReport.transfer_id}</span>
              <span>chunks={netReport.chunk_count}</span>
              {typeof netReport.files_packed === "number" && netReport.files_packed > 0 && (
                <span>files={netReport.files_packed}</span>
              )}
              <span>BLAKE3 完整性摘要={netReport.bundle_blake3.slice(0, 16)}...</span>
              {netReport.sender_node_id && <span>sender={netReport.sender_node_id}</span>}
              {netReport.e2ee_key_fingerprint && (
                <span>key_fp={netReport.e2ee_key_fingerprint.slice(0, 12)}</span>
              )}
              {netReport.direct_addr && <span>direct={netReport.direct_addr}</span>}
              <span>applied={String(netReport.applied)}</span>
            </div>

            {netReport.diff && (
              <div className="rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-950">
                差异预检结果：新增 {netReport.diff.added_count} · 修改 {netReport.diff.modified_count} ·
                删除 {netReport.diff.deleted_count} · 冲突 {netReport.diff.conflict_count}（受保护跳过：
                {netReport.diff.skipped_protected_files.join(", ") || "无"}）
              </div>
            )}

            {netReport.apply_report && (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] text-emerald-950">
                已应用 {netReport.apply_report.applied_files.length} 个文件，前置时光机快照：
                <code>{netReport.apply_report.safety_checkpoint_id}</code>（跳过受保护敏感项：
                {netReport.apply_report.skipped_protected_files.length}）
              </div>
            )}
          </div>
        )}

        {/* Collapsible Expert Mode */}
        <details className="rounded-xl border border-slate-200 bg-slate-50 p-3">
          <summary className="flex cursor-pointer items-center gap-1.5 font-medium text-slate-700 select-none">
            <Settings2 className="h-3.5 w-3.5 text-slate-500" />
            <span>{t("p2pExpertSummary")}</span>
          </summary>

          <div className="mt-3 space-y-3 border-t border-slate-200 pt-3">
            {/* Relay URL & Direct Addr */}
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-slate-600">
                  中转服务 URL（对称 NAT 自动回退）
                </label>
                <input
                  value={relayUrl}
                  onChange={(e) => setRelayUrl(e.target.value)}
                  placeholder="https://relay.wpmmcc.dev"
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-slate-600">
                  手动对端直连地址 direct_addr（可选）
                </label>
                <input
                  value={netDirectAddr}
                  onChange={(e) => setNetDirectAddr(e.target.value)}
                  placeholder="例如 192.168.1.20:49152（留空自动发现）"
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>

            {/* Optional Local-Only E2EE Shared Key */}
            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-slate-600">
                共享项目端到端密钥 e2ee_key（严格仅存本机，绝不上传云端/中转）
              </label>
              <input
                type="password"
                value={netE2eeKey}
                onChange={(e) => setNetE2eeKey(e.target.value)}
                placeholder="可选：Base64 或 64 位 Hex 32 字节密钥（留空自动使用本机已保存密钥）"
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
              />
              <p className="text-[11px] text-slate-500">{t("p2pE2eeKeyHint")}</p>
            </div>

            {/* Optional Force Full Baseline Push */}
            <div className="rounded-lg border border-slate-200 bg-white p-2.5">
              <label className="flex cursor-pointer items-start gap-2">
                <input
                  type="checkbox"
                  data-testid="p2p-force-full-checkbox"
                  checked={forceFullPush}
                  onChange={(e) => setForceFullPush(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                />
                <span className="space-y-0.5">
                  <span className="block text-[11px] font-semibold text-slate-800">
                    {t("p2pForceFullLabel")}
                  </span>
                  <span className="block text-[11px] text-slate-500">
                    {t("p2pForceFullHint")}
                  </span>
                </span>
              </label>
            </div>

            {/* Explicit Resume Old Transfer ID (ISS-05 isolation) */}
            <div className="space-y-1 border-t border-slate-200 pt-2.5">
              <label className="block text-[11px] font-medium text-slate-600">
                显式断点续传旧传输 ID（常规推送始终生成全新 transfer_id，绝不复用）
              </label>
              <div className="flex flex-wrap gap-2">
                <input
                  value={resumeTransferId}
                  onChange={(e) => setResumeTransferId(e.target.value)}
                  placeholder="输入待续传的旧 transfer_id (如 xfer_...)"
                  className="min-w-48 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
                <button
                  type="button"
                  onClick={() => void handleResumeNetPush()}
                  disabled={netBusy || !resumeTransferId.trim()}
                  className="rounded-lg border border-indigo-300 bg-indigo-50 px-3 py-1.5 font-medium text-indigo-800 hover:bg-indigo-100 disabled:opacity-50"
                >
                  {t("p2pResumePushBtn")}
                </button>
              </div>
            </div>

            {/* Manual Pull Parameters */}
            <div className="space-y-1 border-t border-slate-200 pt-2.5">
              <label className="block text-[11px] font-medium text-slate-600">
                手动指定拉取参数（一般用户请直接使用上方「待接收同步变更」一键操作）
              </label>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-5">
                <input
                  value={manualTransferId}
                  onChange={(e) => setManualTransferId(e.target.value)}
                  placeholder="transfer_id (如 xfer_...)"
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
                <input
                  value={manualTotalChunks}
                  onChange={(e) => setManualTotalChunks(e.target.value)}
                  placeholder="分片数"
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
                <input
                  value={manualExpectedBlake3}
                  onChange={(e) => setManualExpectedBlake3(e.target.value)}
                  placeholder="整包 BLAKE3 完整性摘要"
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
                <button
                  type="button"
                  onClick={() => handleManualNetPull(false)}
                  disabled={netBusy}
                  className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                >
                  手动拉取预检 (L3)
                </button>
                <button
                  type="button"
                  onClick={() => handleManualNetPull(true)}
                  disabled={netBusy}
                  className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  手动拉取应用 (L3)
                </button>
              </div>
            </div>
          </div>
        </details>
      </section>

      <ConfirmL3Modal
        open={pendingL3 !== null}
        title={pendingL3?.title ?? ""}
        description={pendingL3?.description ?? ""}
        targetSummary={pendingL3?.targetSummary}
        danger={pendingL3?.danger}
        busy={l3Busy}
        onCancel={() => setPendingL3(null)}
        onConfirm={() => void runL3Confirmed()}
      />
    </div>
  );
}
