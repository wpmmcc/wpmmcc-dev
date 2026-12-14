import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Globe,
  Info,
  Layers,
  RefreshCw,
  Scale,
  ShieldAlert,
  UserCheck,
  X,
} from "lucide-react";
import {
  apiRequest,
  DEFAULT_CLOUD_API,
  fetchRegistryBundle,
  logoutSession,
  normalizeApiBase,
  parseDesktopConnectParams,
  type AuthResponse,
  type DesktopConnectRequest,
  type PortalMe,
  type PortalRegistryBundleResp,
  type PortalSharedProject,
  type PortalTemplateItem,
} from "./api";
import AccountPanel from "./components/AccountPanel";
import AdminConsolePanel from "./components/AdminConsolePanel";
import BillingPanel from "./components/BillingPanel";
import DesktopDownloadPanel from "./components/DesktopDownloadPanel";
import EcosystemCatalogPanel from "./components/EcosystemCatalogPanel";
import LegalComplianceModal, {
  LEGAL_TABS,
  type LegalTabId,
} from "./components/LegalComplianceModal";
import OrganizationsPanel from "./components/OrganizationsPanel";
import SharedProjectsPanel from "./components/SharedProjectsPanel";
import TemplateMarketPanel from "./components/TemplateMarketPanel";

type TopView = "portal" | "admin";
type PortalSection =
  | "all"
  | "account"
  | "billing"
  | "organizations"
  | "templates"
  | "shared"
  | "ecosystem";
type NoticeTone = "success" | "error" | "info";

interface NoticeState {
  message: string;
  tone: NoticeTone;
}

const STORAGE_TOKEN_KEY = "wpmmcc_portal_token";
const STORAGE_TOKEN_API_KEY = "wpmmcc_portal_token_api_base";
const STORAGE_API_KEY = "wpmmcc_portal_api_base";

function readSessionStorage(key: string): string | null {
  try {
    return typeof window !== "undefined" ? window.sessionStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

function writeSessionStorage(key: string, val: string | null) {
  try {
    if (typeof window === "undefined") return;
    if (val === null) {
      window.sessionStorage.removeItem(key);
    } else {
      window.sessionStorage.setItem(key, val);
    }
  } catch {
    // Ignore storage quota or private browsing errors
  }
}

function detectInitialView(): TopView {
  if (typeof window === "undefined") return "portal";
  const hash = window.location.hash.toLowerCase();
  const params = new URLSearchParams(window.location.search);
  if (hash === "#admin" || params.get("view") === "admin") {
    return "admin";
  }
  return "portal";
}

function detectInitialDesktopConnect(): DesktopConnectRequest | null {
  if (typeof window === "undefined") return null;
  return parseDesktopConnectParams(window.location.search);
}

export default function App() {
  const [topView, setTopView] = useState<TopView>(detectInitialView);
  const [portalSection, setPortalSection] = useState<PortalSection>("all");

  const [apiBase, setApiBase] = useState<string>(() =>
    normalizeApiBase(readSessionStorage(STORAGE_API_KEY) || DEFAULT_CLOUD_API)
  );
  const [apiBaseInput, setApiBaseInput] = useState<string>(() =>
    normalizeApiBase(readSessionStorage(STORAGE_API_KEY) || DEFAULT_CLOUD_API)
  );
  const [token, setToken] = useState<string | null>(() => {
    const activeBase = normalizeApiBase(
      readSessionStorage(STORAGE_API_KEY) || DEFAULT_CLOUD_API
    );
    const savedTok = readSessionStorage(STORAGE_TOKEN_KEY);
    const savedTokBase = readSessionStorage(STORAGE_TOKEN_API_KEY);
    if (!savedTok) return null;
    if (savedTokBase && normalizeApiBase(savedTokBase) !== activeBase) {
      return null;
    }
    return savedTok;
  });
  const [desktopConnect, setDesktopConnect] = useState<DesktopConnectRequest | null>(
    detectInitialDesktopConnect
  );
  const [me, setMe] = useState<PortalMe | null>(null);
  const [templates, setTemplates] = useState<PortalTemplateItem[]>([]);
  const [registryBundle, setRegistryBundle] = useState<PortalRegistryBundleResp | null>(null);
  const [sharedProjects, setSharedProjects] = useState<PortalSharedProject[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const session = useRef({ token, apiBase, controller: new AbortController() });
  const pendingRefresh = useRef<AbortController | null>(null);

  const [notice, setNotice] = useState<NoticeState | null>(null);
  const [legalOpen, setLegalOpen] = useState(false);
  const [legalTab, setLegalTab] = useState<LegalTabId>("terms");

  const notify = useCallback((message: string, tone: NoticeTone = "info") => {
    setNotice({ message, tone });
  }, []);

  const getSessionSignal = useCallback((requestToken: string, requestBase: string) => {
    const active = session.current;
    return active.token === requestToken && active.apiBase === requestBase
      ? active.controller.signal
      : AbortSignal.abort();
  }, []);

  const refreshPortal = useCallback(
    async (
      activeTok: string | null = token,
      base: string = apiBase
    ): Promise<boolean> => {
      if (activeTok !== session.current.token || base !== session.current.apiBase) {
        return false;
      }
      pendingRefresh.current?.abort();
      const refresh = new AbortController();
      pendingRefresh.current = refresh;
      const { signal } = refresh;
      setRefreshing(true);
      try {
        const [tplResp, regBundleResp] = await Promise.all([
          apiRequest<{ templates: PortalTemplateItem[] }>(
            base,
            "/v1/templates",
            activeTok,
            { signal }
          ),
          fetchRegistryBundle(base, signal).catch(() => null),
        ]);
        if (signal.aborted) return false;
        setTemplates(Array.isArray(tplResp.templates) ? tplResp.templates : []);
        if (regBundleResp) {
          setRegistryBundle(regBundleResp);
        }

        if (activeTok) {
          const [meData, spData] = await Promise.all([
            apiRequest<PortalMe>(base, "/v1/me", activeTok, { signal }),
            apiRequest<{ shared_projects: PortalSharedProject[] }>(
              base,
              "/v1/shared-projects",
              activeTok,
              { signal }
            ),
          ]);
          if (signal.aborted) return false;
          setMe(meData);
          setSharedProjects(
            Array.isArray(spData.shared_projects) ? spData.shared_projects : []
          );
        } else {
          setMe(null);
          setSharedProjects([]);
        }
        return true;
      } catch (err) {
        if (signal.aborted) return false;
        notify(
          err instanceof Error ? err.message : "加载云端控制面状态失败",
          "error"
        );
        return false;
      } finally {
        if (pendingRefresh.current === refresh) {
          pendingRefresh.current = null;
          setRefreshing(false);
        }
      }
    },
    [apiBase, notify, token]
  );

  // Initial load only; switching apiBase is handled explicitly in handleApplyApiBase
  // so editing the URL input NEVER leaks the current Bearer token to a new host.
  useEffect(() => {
    writeSessionStorage(STORAGE_API_KEY, apiBase);
    void refreshPortal(token, apiBase);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleApplyApiBase = async () => {
    const nextBase = normalizeApiBase(apiBaseInput);
    if (!nextBase) {
      notify("Cloud API 地址不能为空。", "error");
      return;
    }
    const currentBase = normalizeApiBase(apiBase);
    if (nextBase === currentBase) {
      await refreshPortal(token, nextBase);
      return;
    }
    // Strictly bind Bearer tokens to their issuing apiBase: clear old token BEFORE switching host!
    session.current.controller.abort();
    session.current = { token: null, apiBase: nextBase, controller: new AbortController() };
    setToken(null);
    writeSessionStorage(STORAGE_TOKEN_KEY, null);
    writeSessionStorage(STORAGE_TOKEN_API_KEY, null);
    setMe(null);
    setSharedProjects([]);
    setApiBase(nextBase);
    setApiBaseInput(nextBase);
    writeSessionStorage(STORAGE_API_KEY, nextBase);
    notify(
      `已切换 Cloud API 地址至 ${nextBase}，并已清空原地址会话令牌，请重新登录。`,
      "info"
    );
    await refreshPortal(null, nextBase);
  };

  const handleAuthSuccess = async (
    resp: AuthResponse,
    mode: "login" | "register"
  ) => {
    const normalizedBase = normalizeApiBase(apiBase);
    if (session.current.apiBase !== normalizedBase) return;
    session.current.controller.abort();
    session.current = {
      token: resp.access_token, apiBase: normalizedBase, controller: new AbortController(),
    };
    setToken(resp.access_token);
    writeSessionStorage(STORAGE_TOKEN_KEY, resp.access_token);
    writeSessionStorage(STORAGE_TOKEN_API_KEY, normalizedBase);
    notify(
      mode === "register"
        ? `注册并登录成功：${resp.email}`
        : `登录成功：${resp.email}`,
      "success"
    );
    await refreshPortal(resp.access_token, apiBase);
  };

  const handleLogout = async (options?: { skipServerRevoke?: boolean }) => {
    const previous = session.current;
    const activeTok = previous.token;
    const loggedOut = { token: null, apiBase: previous.apiBase, controller: new AbortController() };
    previous.controller.abort();
    session.current = loggedOut;
    pendingRefresh.current?.abort();
    setToken(null);
    writeSessionStorage(STORAGE_TOKEN_KEY, null);
    writeSessionStorage(STORAGE_TOKEN_API_KEY, null);
    setMe(null);
    setSharedProjects([]);
    let serverRevoked = options?.skipServerRevoke === true;
    if (activeTok && !options?.skipServerRevoke) {
      try {
        await logoutSession(previous.apiBase, activeTok);
        serverRevoked = true;
      } catch {
        serverRevoked = false;
      }
    }
    if (session.current !== loggedOut) return;
    notify(
      serverRevoked
        ? "已吊销当前官网会话并退出登录，当前为免登录公开访客视角。"
        : "本机已退出登录；服务器注销未确认（离线/超时/会话已失效时远端会话可能仍有效）。请联网后在「账号与设备会话」复查。",
      serverRevoked ? "info" : "error"
    );
    void refreshPortal(null, loggedOut.apiBase);
  };

  const handleSwitchTopView = (view: TopView) => {
    setTopView(view);
    if (typeof window !== "undefined") {
      window.location.hash = view === "admin" ? "admin" : "";
    }
  };

  const openLegalTab = (tab: LegalTabId) => {
    setLegalTab(tab);
    setLegalOpen(true);
  };

  const noticeStyles =
    notice?.tone === "error"
      ? "border-rose-200 bg-rose-50 text-rose-950"
      : notice?.tone === "success"
      ? "border-emerald-200 bg-emerald-50 text-emerald-950"
      : "border-slate-200 bg-slate-100 text-slate-800";

  return (
    <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900">
      {/* Top Navigation */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-600 text-white shadow-sm">
              <Layers className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-slate-900">
                wpmmcc-dev 官方门户与控制中心
              </h1>
              <p className="text-[11px] text-slate-500">
                免费端永久免登录 · $15/年 Pro · 万级 ACL · iroh P2P 与 1TB 计量中转
              </p>
            </div>
          </div>

          {/* Primary Navigation Switch */}
          <nav
            aria-label="主视图切换"
            className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1 text-xs"
          >
            <button
              type="button"
              onClick={() => handleSwitchTopView("portal")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-semibold transition ${
                topView === "portal"
                  ? "bg-white text-slate-900 shadow-sm"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              <UserCheck className="h-3.5 w-3.5 text-emerald-600" />
              用户与创作者门户
            </button>
            <button
              type="button"
              onClick={() => handleSwitchTopView("admin")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-semibold transition ${
                topView === "admin"
                  ? "bg-slate-900 text-white shadow-sm"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              <ShieldAlert className="h-3.5 w-3.5 text-amber-500" />
              官网管理员后台 (admin)
            </button>
          </nav>

          {/* API Endpoint & Status */}
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1">
              <Globe className="h-3.5 w-3.5 text-slate-400" />
              <input
                value={apiBaseInput}
                onChange={(e) => setApiBaseInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    void handleApplyApiBase();
                  }
                }}
                aria-label="Cloud API Base URL"
                className="w-48 bg-transparent font-mono text-[11px] text-slate-700 focus:outline-none"
              />
            </div>
            <button
              type="button"
              disabled={refreshing}
              onClick={() => void handleApplyApiBase()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              连接/应用
            </button>
            <button
              type="button"
              disabled={refreshing}
              onClick={() => void refreshPortal()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
              />
              刷新状态
            </button>
            {me ? (
              <span className="rounded-full bg-emerald-100 px-2.5 py-1 text-[11px] font-semibold text-emerald-800">
                {me.email} · {me.is_paid_member ? "Pro" : "Free"}
              </span>
            ) : (
              <span className="rounded-full bg-slate-100 px-2.5 py-1 text-[11px] font-medium text-slate-600">
                免登录访客
              </span>
            )}
          </div>
        </div>

        {/* Persistent Notice Bar */}
        <div
          aria-live="polite"
          className={`border-t px-6 py-2 text-xs transition ${
            notice
              ? noticeStyles
              : "border-slate-100 bg-slate-50/80 text-slate-600"
          }`}
        >
          <div className="mx-auto flex max-w-6xl items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-2">
              {notice?.tone === "error" ? (
                <AlertCircle className="h-3.5 w-3.5 shrink-0 text-rose-600" />
              ) : notice?.tone === "success" ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
              ) : (
                <Info className="h-3.5 w-3.5 shrink-0 text-slate-500" />
              )}
              <span className="truncate font-medium">
                {notice
                  ? notice.message
                  : "公告：本地免费端永久免登录可用；商业支付支持 Stripe / 支付宝 / 微信支付，全部开源依赖严守零 OpenSSL 合规红线。"}
              </span>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={() => openLegalTab("oss_compliance")}
                className="underline hover:text-slate-900"
              >
                合规公示
              </button>
              {notice && (
                <button
                  type="button"
                  onClick={() => setNotice(null)}
                  className="rounded p-0.5 hover:bg-black/5"
                  aria-label="关闭通知"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-6xl flex-1 space-y-6 px-6 py-7">
        {topView === "admin" ? (
          <AdminConsolePanel
            apiBase={apiBase}
            onNotify={notify}
            onRefreshTemplates={async (): Promise<void> => {
              await refreshPortal(token, apiBase);
            }}
          />
        ) : (
          <>
            <DesktopDownloadPanel />
            {/* Portal Section Switcher */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white px-4 py-2.5 text-xs shadow-sm">
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    { id: "all", label: "全部工作台" },
                    { id: "account", label: "账号与设备会话" },
                    { id: "billing", label: "席位订阅与电子收据" },
                    { id: "organizations", label: "组织容器" },
                    { id: "templates", label: "模板市场与万级 ACL" },
                    { id: "ecosystem", label: "镜像源与能力目录" },
                    { id: "shared", label: "组织共享项目" },
                  ] as const
                ).map((sec) => (
                  <button
                    key={sec.id}
                    type="button"
                    onClick={() => setPortalSection(sec.id)}
                    className={`rounded-lg px-3 py-1.5 font-semibold transition ${
                      portalSection === sec.id
                        ? "bg-slate-900 text-white"
                        : "text-slate-600 hover:bg-slate-100"
                    }`}
                  >
                    {sec.label}
                  </button>
                ))}
              </div>
              <span className="text-[11px] text-slate-500">
                当前目录共 {templates.length} 个可用模板
              </span>
            </div>

            {(portalSection === "all" || portalSection === "account") && (
              <AccountPanel
                apiBase={apiBase}
                token={token}
                me={me}
                desktopConnect={desktopConnect}
                onClearDesktopConnect={() => setDesktopConnect(null)}
                onAuthSuccess={handleAuthSuccess}
                onLogout={handleLogout}
                onRefreshMe={async (): Promise<void> => {
                  await refreshPortal(token, apiBase);
                }}
                onNotify={notify}
              />
            )}

            {(portalSection === "all" || portalSection === "billing") && (
              <BillingPanel
                apiBase={apiBase}
                token={token}
                onRefreshPortal={async (): Promise<boolean | void> =>
                  refreshPortal(token, apiBase)
                }
                onNotify={notify}
              />
            )}

            {(portalSection === "all" || portalSection === "organizations") && (
              <OrganizationsPanel
                apiBase={apiBase}
                token={token}
                onNotify={notify}
              />
            )}

            {(portalSection === "all" || portalSection === "templates") && (
              <TemplateMarketPanel
                apiBase={apiBase}
                token={token}
                currentUserId={me?.user_id}
                templates={templates}
                onRefreshTemplates={async (): Promise<void> => {
                  await refreshPortal(token, apiBase);
                }}
                onNotify={notify}
              />
            )}

            {(portalSection === "all" || portalSection === "ecosystem") && (
              <EcosystemCatalogPanel
                bundle={registryBundle}
                loading={refreshing}
                officialTemplates={templates.filter((t) => Boolean(t.is_official))}
                onRefresh={async (): Promise<void> => {
                  await refreshPortal(token, apiBase);
                }}
              />
            )}

            {(portalSection === "all" || portalSection === "shared") && (
              <SharedProjectsPanel
                apiBase={apiBase}
                token={token}
                getSessionSignal={getSessionSignal}
                me={me}
                sharedProjects={sharedProjects}
                onRefreshProjects={async (): Promise<void> => {
                  await refreshPortal(token, apiBase);
                }}
                onNotify={notify}
              />
            )}
          </>
        )}
      </main>

      {/* Footer with Legal Compliance Links */}
      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-5 text-xs text-slate-500">
          <div className="flex items-center gap-2">
            <Scale className="h-4 w-4 text-emerald-600" />
            <span>
              wpmmcc-dev · Apache-2.0 Core · 零 OpenSSL · 零 GPL 捆绑 · Public Beta 合规门户
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            {LEGAL_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => openLegalTab(tab.id)}
                className="font-medium text-slate-600 underline-offset-2 hover:text-slate-900 hover:underline"
              >
                {tab.title}
              </button>
            ))}
          </div>
        </div>
      </footer>

      <LegalComplianceModal
        open={legalOpen}
        activeTab={legalTab}
        onSelectTab={setLegalTab}
        onClose={() => setLegalOpen(false)}
      />
    </div>
  );
}
