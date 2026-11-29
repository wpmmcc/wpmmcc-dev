import { useEffect, useState } from "react";
import {
  Check,
  CreditCard,
  Download,
  Globe,
  KeyRound,
  Layers,
  Share2,
  ShieldCheck,
  UploadCloud,
  Users,
} from "lucide-react";
import {
  apiRequest,
  DEFAULT_CLOUD_API,
  type PortalMe,
  type PortalSharedProject,
  type PortalTemplateItem,
} from "./api";

export default function App() {
  const [apiBase, setApiBase] = useState(DEFAULT_CLOUD_API);
  const [token, setToken] = useState<string | null>(null);
  const [deeplinkUrl, setDeeplinkUrl] = useState<string | null>(null);
  const [me, setMe] = useState<PortalMe | null>(null);
  const [templates, setTemplates] = useState<PortalTemplateItem[]>([]);
  const [sharedProjects, setSharedProjects] = useState<PortalSharedProject[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  // Auth form
  const [email, setEmail] = useState("creator@example.com");
  const [password, setPassword] = useState("password123");

  // Publish & 10k ACL forms
  const [tplSlug, setTplSlug] = useState("ai-rag-pro");
  const [tplName, setTplName] = useState("AI 知识库标准模板");
  const [tplVisibility, setTplVisibility] = useState("free_public");
  const [tplB64, setTplB64] = useState("");
  const [aclTemplateId, setAclTemplateId] = useState("");
  const [csvText, setCsvText] = useState("student1@example.com\nstudent2@example.com");
  const [inviteCode, setInviteCode] = useState("");
  const [redeemInput, setRedeemInput] = useState("");

  // Shared project forms
  const [sharedName, setSharedName] = useState("电商项目协同组");
  const [selectedSharedId, setSelectedSharedId] = useState("");
  const [inviteMemberEmail, setInviteMemberEmail] = useState("");

  const refreshPortal = async (activeTok: string | null = token) => {
    try {
      const tplResp = await apiRequest<{ templates: PortalTemplateItem[] }>(
        apiBase,
        "/v1/templates",
        activeTok
      );
      setTemplates(tplResp.templates);
      if (tplResp.templates.length > 0 && !aclTemplateId) {
        setAclTemplateId(tplResp.templates[0].id);
      }
      if (activeTok) {
        const [meData, spData] = await Promise.all([
          apiRequest<PortalMe>(apiBase, "/v1/me", activeTok),
          apiRequest<{ shared_projects: PortalSharedProject[] }>(
            apiBase,
            "/v1/shared-projects",
            activeTok
          ),
        ]);
        setMe(meData);
        setSharedProjects(spData.shared_projects);
        if (spData.shared_projects.length > 0 && !selectedSharedId) {
          setSelectedSharedId(spData.shared_projects[0].shared_project_id);
        }
      } else {
        setMe(null);
        setSharedProjects([]);
      }
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "加载云端状态失败");
    }
  };

  useEffect(() => {
    void refreshPortal();
  }, [apiBase]);

  const handleAuth = async (mode: "register" | "login") => {
    try {
      const resp = await apiRequest<{
        access_token: string;
        deeplink_url: string;
      }>(apiBase, `/v1/auth/${mode}`, null, {
        method: "POST",
        body: JSON.stringify({ email, password, device_id: "web-portal" }),
      });
      setToken(resp.access_token);
      setDeeplinkUrl(resp.deeplink_url);
      setNotice(mode === "register" ? "注册并登录成功。" : "登录成功。");
      await refreshPortal(resp.access_token);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "认证失败");
    }
  };

  const handleCheckout = async (sku: "membership_annual_15usd" | "relay_topup_1tb_3usd") => {
    if (!token) {
      setNotice("请先登录账号再下单购买会员或流量包。");
      return;
    }
    try {
      const resp = await apiRequest<{
        order_id: string;
        amount_cents: number;
        provider_hint: string;
      }>(apiBase, "/v1/billing/checkout", token, {
        method: "POST",
        body: JSON.stringify({ sku }),
      });
      setNotice(
        `已创建订单 ${resp.order_id}（$${(resp.amount_cents / 100).toFixed(2)} · ${resp.provider_hint}），请在支付网关或本地沙箱回调完成核销。`
      );
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "创建订单失败");
    }
  };

  const handleAcquire = async (tplId: string) => {
    try {
      const resp = await apiRequest<{ download_url: string }>(
        apiBase,
        `/v1/templates/${tplId}/acquire`,
        token,
        { method: "POST", body: "{}" }
      );
      setNotice(`签发 5 分钟 CDN 下载链接成功：${apiBase.replace(/\/$/, "")}${resp.download_url}`);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "获取下载链接失败");
    }
  };

  const handlePublishTemplate = async () => {
    if (!token) return;
    try {
      const resp = await apiRequest<{ template_id: string }>(
        apiBase,
        "/v1/templates",
        token,
        {
          method: "POST",
          body: JSON.stringify({
            slug: tplSlug,
            name: tplName,
            profile: "web",
            visibility: tplVisibility,
            version: "1.0.0",
            description: "官网控制台发布模板",
            tplpkg_b64: tplB64 || btoa("wpmmcc-demo-tplpkg"),
          }),
        }
      );
      setAclTemplateId(resp.template_id);
      setNotice(`发布成功：${resp.template_id}`);
      await refreshPortal();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "发布模板失败");
    }
  };

  const handleGrantCsv = async () => {
    if (!token || !aclTemplateId) return;
    try {
      const resp = await apiRequest<{
        granted_count: number;
        skipped_unregistered: number;
        skipped_unpaid: number;
      }>(apiBase, `/v1/templates/${aclTemplateId}/grants/csv`, token, {
        method: "POST",
        body: JSON.stringify({ csv_text: csvText }),
      });
      setNotice(
        `批量 ACL 完成：成功授权 ${resp.granted_count} 人，未注册 ${resp.skipped_unregistered} 人，未付费跳过 ${resp.skipped_unpaid} 人。`
      );
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "批量授权失败");
    }
  };

  const handleCreateInvite = async () => {
    if (!token || !aclTemplateId) return;
    try {
      const resp = await apiRequest<{ invite_code: string; max_uses: number }>(
        apiBase,
        `/v1/templates/${aclTemplateId}/invite-codes`,
        token,
        {
          method: "POST",
          body: JSON.stringify({ max_uses: 10000 }),
        }
      );
      setInviteCode(resp.invite_code);
      setNotice(`生成万人兑换码：${resp.invite_code}（上限 ${resp.max_uses} 次）`);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "生成兑换码失败");
    }
  };

  const handleRedeem = async () => {
    if (!token || !redeemInput.trim()) return;
    try {
      const resp = await apiRequest<{ template_id: string }>(
        apiBase,
        "/v1/templates/redeem",
        token,
        {
          method: "POST",
          body: JSON.stringify({ code: redeemInput.trim() }),
        }
      );
      setNotice(`已兑换模板授权：${resp.template_id}`);
      await refreshPortal();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "兑换失败");
    }
  };

  const handleCreateShared = async () => {
    if (!token) return;
    try {
      const resp = await apiRequest<{ shared_project_id: string }>(
        apiBase,
        "/v1/shared-projects",
        token,
        { method: "POST", body: JSON.stringify({ name: sharedName }) }
      );
      setSelectedSharedId(resp.shared_project_id);
      setNotice(`已创建共享项目 ${resp.shared_project_id}`);
      await refreshPortal();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "创建共享项目失败");
    }
  };

  const handleAddMember = async () => {
    if (!token || !selectedSharedId || !inviteMemberEmail.trim()) return;
    try {
      await apiRequest(apiBase, `/v1/shared-projects/${selectedSharedId}/members`, token, {
        method: "POST",
        body: JSON.stringify({ email_or_id: inviteMemberEmail.trim() }),
      });
      setInviteMemberEmail("");
      setNotice("已加入共享成员（每项目上限 5 人，须为付费会员）。");
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "邀请成员失败");
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <Layers className="h-6 w-6 text-emerald-600" />
            <div>
              <h1 className="text-lg font-bold tracking-tight">wpmmcc-dev 官方门户</h1>
              <p className="text-xs text-slate-500">
                免费端永久免登录 · $15/年商业会员 · 万级模板 ACL · iroh P2P 与计量中转
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <Globe className="h-4 w-4 text-slate-400" />
            <input
              value={apiBase}
              onChange={(e) => setApiBase(e.target.value)}
              className="w-56 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
            />
            <button
              onClick={() => void refreshPortal()}
              className="rounded-lg border border-slate-200 px-3 py-1 font-medium hover:bg-slate-50"
            >
              刷新目录
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-8 px-6 py-8">
        {notice && (
          <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs text-emerald-950">
            {notice}
          </div>
        )}

        {/* Pricing Plans */}
        <section className="grid grid-cols-1 gap-5 md:grid-cols-3">
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="text-xs font-semibold text-emerald-700">免费版 · 免登录直用</div>
            <div className="mt-1 text-2xl font-bold">$0</div>
            <ul className="mt-3 space-y-1.5 text-xs text-slate-600">
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> 本地硬件体检 & 多引擎环境不限项目
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> CLI/MCP 全接入 & 标准交付打包
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> 免登录无限导入公开免费模板
              </li>
            </ul>
          </div>

          <div className="rounded-2xl border-2 border-slate-900 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-900">专业会员（Pro）</span>
              <span className="rounded-full bg-slate-900 px-2 py-0.5 text-[10px] text-white">
                主推生态
              </span>
            </div>
            <div className="mt-1 text-2xl font-bold">$15 / 年</div>
            <ul className="mt-3 space-y-1.5 text-xs text-slate-600">
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> 发布 100 模板 · 单模板万级+指定授权
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> 100 共享项目 × 5 成员（P2P 直连不限速）
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> 官方中转默认送 1 TB（10 Mbps）
              </li>
            </ul>
            <button
              onClick={() => void handleCheckout("membership_annual_15usd")}
              className="mt-4 flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 text-xs font-medium text-white hover:bg-slate-800"
            >
              <CreditCard className="h-3.5 w-3.5" /> 订阅 $15/年会员
            </button>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="text-xs font-semibold text-amber-700">中转增值流量包</div>
            <div className="mt-1 text-2xl font-bold">$3 / 1 TB</div>
            <ul className="mt-3 space-y-1.5 text-xs text-slate-600">
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> 对称 NAT 兜底中转专用
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> 最高 10 Mbps 令牌桶限速保护
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 text-emerald-600" /> 跨期保留不过期（仅付费会员可购）
              </li>
            </ul>
            <button
              onClick={() => void handleCheckout("relay_topup_1tb_3usd")}
              className="mt-4 flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium hover:bg-slate-50"
            >
              加购 $3 / 1 TB 流量包
            </button>
          </div>
        </section>

        {/* Auth & Account Quotas */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center gap-2 font-semibold">
              <KeyRound className="h-4 w-4 text-emerald-600" /> 官网登录 & 桌面端 DeepLink 授权
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <input
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="邮箱"
                className="rounded-lg border border-slate-200 px-3 py-1.5"
              />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="密码 (>=6位)"
                className="rounded-lg border border-slate-200 px-3 py-1.5"
              />
            </div>
            <div className="flex gap-2 text-xs">
              <button
                onClick={() => void handleAuth("login")}
                className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white"
              >
                登录官网
              </button>
              <button
                onClick={() => void handleAuth("register")}
                className="rounded-lg border border-slate-200 px-3 py-1.5 font-medium"
              >
                注册新账号
              </button>
              {token && (
                <button
                  onClick={() => {
                    setToken(null);
                    setDeeplinkUrl(null);
                    void refreshPortal(null);
                  }}
                  className="ml-auto text-rose-600"
                >
                  退出登录
                </button>
              )}
            </div>
            {deeplinkUrl && (
              <div className="rounded-lg bg-slate-900 p-2.5 font-mono text-[11px] text-emerald-300">
                桌面端 DeepLink：{deeplinkUrl}
              </div>
            )}
          </div>

          <div className="space-y-2 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <ShieldCheck className="h-4 w-4 text-emerald-600" /> 当前账号实时配额与中转流量账本
            </div>
            {me ? (
              <div className="grid grid-cols-2 gap-2 pt-1">
                <div className="rounded-lg bg-slate-50 p-2.5">
                  会员状态：{me.is_paid_member ? "Pro 年费有效" : "免费用户"}
                </div>
                <div className="rounded-lg bg-slate-50 p-2.5">
                  已发布模板：{me.published_templates_count} / {me.published_templates_limit}
                </div>
                <div className="rounded-lg bg-slate-50 p-2.5">
                  共享项目：{me.shared_projects_count} / {me.shared_projects_limit}（最多{" "}
                  {me.max_members_per_project} 人/项目）
                </div>
                <div className="rounded-lg bg-slate-50 p-2.5">
                  中转剩余：{me.relay_remaining_gb.toFixed(2)} GB（上限 {me.relay_max_mbps} Mbps）
                </div>
              </div>
            ) : (
              <p className="text-slate-500">
                当前未登录。免费公开模板无需登录即可直接浏览与签发 CDN 下载链接。
              </p>
            )}
          </div>
        </section>

        {/* Free & Designated Paid Marketplace + 10k ACL Console */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold">公共与已授权模板库</h2>
              <div className="flex gap-1.5 text-xs">
                <input
                  value={redeemInput}
                  onChange={(e) => setRedeemInput(e.target.value)}
                  placeholder="输入邀请兑换码"
                  className="w-32 rounded-lg border border-slate-200 px-2 py-1 font-mono"
                />
                <button
                  onClick={() => void handleRedeem()}
                  className="rounded-lg border border-slate-200 px-2.5 py-1"
                >
                  兑换
                </button>
              </div>
            </div>
            <div className="space-y-2 text-xs">
              {templates.length === 0 ? (
                <p className="text-slate-500">暂无上架模板，可由付费会员在右侧一键发布。</p>
              ) : (
                templates.map((tpl) => (
                  <div
                    key={tpl.id}
                    className="flex items-center justify-between rounded-xl bg-slate-50 p-3"
                  >
                    <div>
                      <div className="font-semibold">
                        {tpl.name}{" "}
                        <span className="ml-1 rounded bg-white px-1.5 py-0.5 text-[10px]">
                          {tpl.visibility === "free_public" ? "公开免费 · 免登录" : "指定付费授权"}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {tpl.id} · v{tpl.latest_version} · {tpl.profile}
                      </div>
                    </div>
                    <button
                      onClick={() => void handleAcquire(tpl.id)}
                      className="flex items-center gap-1 rounded-lg bg-slate-900 px-2.5 py-1 text-white"
                    >
                      <Download className="h-3 w-3" /> CDN 获取
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <UploadCloud className="h-4 w-4 text-emerald-600" /> 创作者发布与万级+ 指定 ACL 授权
            </div>
            <div className="grid grid-cols-3 gap-2">
              <input
                value={tplSlug}
                onChange={(e) => setTplSlug(e.target.value)}
                placeholder="slug"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <input
                value={tplName}
                onChange={(e) => setTplName(e.target.value)}
                placeholder="模板名"
                className="rounded-lg border border-slate-200 px-2.5 py-1.5"
              />
              <select
                value={tplVisibility}
                onChange={(e) => setTplVisibility(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2 py-1.5"
              >
                <option value="free_public">公开免费</option>
                <option value="designated_paid">指定付费用户</option>
              </select>
            </div>
            <div className="flex gap-2">
              <input
                value={tplB64}
                onChange={(e) => setTplB64(e.target.value)}
                placeholder="可选 .tplpkg Base64 内容（留空使用示例载荷）"
                className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
              />
              <button
                onClick={() => void handlePublishTemplate()}
                className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white"
              >
                发布模板
              </button>
            </div>
            <div className="border-t border-slate-100 pt-2.5 space-y-2">
              <div className="flex gap-2">
                <input
                  value={aclTemplateId}
                  onChange={(e) => setAclTemplateId(e.target.value)}
                  placeholder="目标模板 ID (tpl_...)"
                  className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1 font-mono"
                />
                <button
                  onClick={() => void handleCreateInvite()}
                  className="rounded-lg border border-slate-200 px-2.5 py-1"
                >
                  生成万次兑换码
                </button>
              </div>
              {inviteCode && (
                <div className="rounded bg-amber-50 px-2.5 py-1 font-mono text-amber-900">
                  兑换码：{inviteCode}
                </div>
              )}
              <textarea
                rows={3}
                value={csvText}
                onChange={(e) => setCsvText(e.target.value)}
                placeholder="每行一个付费会员邮箱或 usr_ ID（支持一次性 10,000+ 行 CSV 批量授权）"
                className="w-full rounded-lg border border-slate-200 p-2 font-mono"
              />
              <button
                onClick={() => void handleGrantCsv()}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white"
              >
                批量 CSV 授权 (10,000+ ACL)
              </button>
            </div>
          </div>
        </section>

        {/* Shared Projects (100 x 5) */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Share2 className="h-4 w-4 text-emerald-600" /> 共享协同项目管理（每用户最多 100 个 × 最多 5 成员）
          </div>
          <div className="flex flex-wrap gap-2">
            <input
              value={sharedName}
              onChange={(e) => setSharedName(e.target.value)}
              placeholder="新建共享项目名称"
              className="w-56 rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
            <button
              onClick={() => void handleCreateShared()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white"
            >
              创建共享项目
            </button>
            <input
              value={selectedSharedId}
              onChange={(e) => setSelectedSharedId(e.target.value)}
              placeholder="共享项目 ID"
              className="w-40 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <input
              value={inviteMemberEmail}
              onChange={(e) => setInviteMemberEmail(e.target.value)}
              placeholder="受邀付费成员邮箱"
              className="w-48 rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
            <button
              onClick={() => void handleAddMember()}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 font-medium"
            >
              <Users className="h-3.5 w-3.5" /> 邀请成员
            </button>
          </div>
          {sharedProjects.length > 0 && (
            <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
              {sharedProjects.map((sp) => (
                <div key={sp.shared_project_id} className="rounded-xl bg-slate-50 p-3">
                  <div className="font-semibold">{sp.name}</div>
                  <div className="text-[11px] text-slate-500">
                    {sp.shared_project_id} · 角色：{sp.my_role}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
