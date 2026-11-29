import { useEffect, useState } from "react";
import {
  Cloud,
  KeyRound,
  LogOut,
  Network,
  Package,
  RefreshCw,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import {
  dispatch,
  parseDeeplinkAuth,
  type AssistApprovalDto,
  type CloudSessionInfoDto,
  type P2pIdentityDto,
  type SyncApplyReportDto,
  type SyncDiffReportDto,
  type SyncPackReportDto,
} from "../services/bridge";
import { useI18n } from "../i18n";

interface Props {
  projectDir: string;
  refreshToken: number;
  onProjectsChanged: () => void;
}

export default function CloudCollabTab({
  projectDir,
  refreshToken,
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
  const [bundlePath, setBundlePath] = useState("/tmp/wpmmcc-sync-bundle.tar.zst");
  const [packReport, setPackReport] = useState<SyncPackReportDto | null>(null);
  const [diffReport, setDiffReport] = useState<SyncDiffReportDto | null>(null);
  const [applyReport, setApplyReport] = useState<SyncApplyReportDto | null>(null);
  const [p2pFeedback, setP2pFeedback] = useState<string | null>(null);

  // Live Assist L3 approval queue
  const [peerNode, setPeerNode] = useState("nd_helper_01");
  const [assistSummary, setAssistSummary] = useState("检查本机环境变量并尝试重启本地服务");
  const [assistCmd, setAssistCmd] = useState("pnpm dev");
  const [latestAssist, setLatestAssist] = useState<AssistApprovalDto | null>(null);

  const loadCloudAndIdentity = async () => {
    const [sesRes, idRes] = await Promise.all([
      dispatch(null, { command: "cloud_session_status" }),
      dispatch(null, { command: "p2p_identity" }),
    ]);
    if (sesRes.ok && sesRes.data) {
      setSession(sesRes.data as CloudSessionInfoDto);
    }
    if (idRes.ok && idRes.data) {
      setIdentity(idRes.data as P2pIdentityDto);
    }
  };

  useEffect(() => {
    void loadCloudAndIdentity();
  }, [refreshToken]);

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

  const handleApplySyncBundle = async () => {
    if (!projectDir.trim()) return;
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

  const handleResolveAssist = async (approved: boolean) => {
    if (!projectDir.trim() || !latestAssist) return;
    const res = await dispatch(projectDir, {
      command: "p2p_assist_approve",
      params: { request_id: latestAssist.request_id, approved },
    });
    if (res.ok && res.data) {
      setLatestAssist(res.data as AssistApprovalDto);
    }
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
                端到端加密：`ChaCha20-Poly1305` + `X25519` · 传输策略：局域网/IPv6/UDP 直连优先（零中转消耗，绝不装虚拟网卡），对称 NAT 自动回退官方 10 Mbps 计量中转。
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
    </div>
  );
}
