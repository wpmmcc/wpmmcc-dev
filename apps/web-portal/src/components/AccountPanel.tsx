import { useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  KeyRound,
  Laptop,
  LogOut,
  MailCheck,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  apiRequest,
  buildDesktopLoopbackRedirectUrl,
  deleteUserAccount,
  exportAccountData,
  isCurrentAccountRequest,
  requestDesktopCode,
  type AccountExportData,
  type AuthResponse,
  type DesktopCodeResp,
  type DesktopConnectRequest,
  type EmailVerifyRequestResp,
  type PasswordResetRequestResp,
  type PortalMe,
  type PortalSessionItem,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  me: PortalMe | null;
  desktopConnect: DesktopConnectRequest | null;
  onClearDesktopConnect: () => void;
  onAuthSuccess: (resp: AuthResponse, mode: "login" | "register") => Promise<void>;
  onLogout: (options?: { skipServerRevoke?: boolean }) => Promise<void> | void;
  onRefreshMe: () => Promise<void>;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

type AuthSubView = "login" | "register" | "reset";

export default function AccountPanel({
  apiBase,
  token,
  me,
  desktopConnect,
  onClearDesktopConnect,
  onAuthSuccess,
  onLogout,
  onRefreshMe,
  onNotify,
}: Props) {
  const [authTab, setAuthTab] = useState<AuthSubView>("login");
  const [email, setEmail] = useState("creator@example.com");
  const [password, setPassword] = useState("password123");
  const [deviceId, setDeviceId] = useState("web-portal");
  const [busyAuth, setBusyAuth] = useState(false);

  // Email verification
  const [verifyTokenInput, setVerifyTokenInput] = useState("");
  const [devVerifyHint, setDevVerifyHint] = useState<string | null>(null);
  const [busyVerify, setBusyVerify] = useState(false);

  // Password reset
  const [resetEmail, setResetEmail] = useState("creator@example.com");
  const [resetTokenInput, setResetTokenInput] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [devResetHint, setDevResetHint] = useState<string | null>(null);
  const [busyReset, setBusyReset] = useState(false);

  // Active sessions
  const [sessions, setSessions] = useState<PortalSessionItem[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);

  // K30 / B5: 60-second single-use desktop exchange code (PKCE loopback + manual paste fallback)
  const [busyDesktopCode, setBusyDesktopCode] = useState(false);
  const [manualDesktopCode, setManualDesktopCode] = useState<DesktopCodeResp | null>(
    null
  );
  const [copiedCode, setCopiedCode] = useState(false);
  const [loopbackRedirecting, setLoopbackRedirecting] = useState(false);

  // Compliance: Data export & permanent account deletion (PIPL / GDPR)
  const [exportingAccount, setExportingAccount] = useState(false);
  const [exportedData, setExportedData] = useState<AccountExportData | null>(null);
  const [deletePassword, setDeletePassword] = useState("");
  const [deleteConfirmed, setDeleteConfirmed] = useState(false);
  const [deletingAccount, setDeletingAccount] = useState(false);
  const activeTokenRef = useRef<string | null>(token);
  const exportReqSeqRef = useRef(0);

  useEffect(() => {
    activeTokenRef.current = token;
    exportReqSeqRef.current += 1;
    setExportedData(null);
    setExportingAccount(false);
    setDeletePassword("");
    setDeleteConfirmed(false);
    setManualDesktopCode(null);
    setCopiedCode(false);
  }, [token]);

  const loadSessions = async (activeTok: string | null = token) => {
    if (!activeTok) {
      setSessions([]);
      return;
    }
    setLoadingSessions(true);
    try {
      const resp = await apiRequest<{ ok: boolean; sessions: PortalSessionItem[] }>(
        apiBase,
        "/v1/auth/sessions",
        activeTok
      );
      setSessions(Array.isArray(resp.sessions) ? resp.sessions : []);
    } catch (err) {
      onNotify(
        err instanceof Error ? `加载设备会话失败：${err.message}` : "加载设备会话失败",
        "error"
      );
    } finally {
      setLoadingSessions(false);
    }
  };

  useEffect(() => {
    if (token) {
      void loadSessions(token);
    } else {
      setSessions([]);
      setExportedData(null);
      setDeletePassword("");
      setDeleteConfirmed(false);
    }
  }, [apiBase, token]);

  const handleAuthSubmit = async (mode: "login" | "register") => {
    if (!email.trim() || password.length < 6) {
      onNotify("请输入有效邮箱及至少 6 位密码。", "error");
      return;
    }
    setBusyAuth(true);
    try {
      const resp = await apiRequest<AuthResponse>(
        apiBase,
        `/v1/auth/${mode}`,
        null,
        {
          method: "POST",
          body: JSON.stringify({
            email: email.trim(),
            password,
            device_id: deviceId.trim() || "web-portal",
          }),
        }
      );
      await onAuthSuccess(resp, mode);
      setResetEmail(resp.email);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "认证失败", "error");
    } finally {
      setBusyAuth(false);
    }
  };

  const handleRequestEmailVerify = async () => {
    if (!token) {
      onNotify("请先登录账号后再请求邮箱验证。", "error");
      return;
    }
    setBusyVerify(true);
    try {
      const resp = await apiRequest<EmailVerifyRequestResp>(
        apiBase,
        "/v1/auth/request-email-verify",
        token,
        {
          method: "POST",
          body: JSON.stringify({ email: me?.email ?? email.trim() }),
        }
      );
      const devTok = resp.verify_token || resp.token || null;
      setDevVerifyHint(devTok);
      if (devTok) {
        setVerifyTokenInput(devTok);
      }
      onNotify(
        resp.message ||
          (devTok
            ? `验证令牌已签发（沙箱回显：${devTok}），请点击核验完成绑定。`
            : "邮箱验证邮件已发送，请查收并输入验证令牌。"),
        "success"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "请求邮箱验证失败", "error");
    } finally {
      setBusyVerify(false);
    }
  };

  const handleConfirmEmailVerify = async () => {
    if (!verifyTokenInput.trim()) {
      onNotify("请输入邮箱验证令牌。", "error");
      return;
    }
    setBusyVerify(true);
    try {
      await apiRequest<{ ok: boolean; email_verified?: boolean }>(
        apiBase,
        "/v1/auth/verify-email",
        token,
        {
          method: "POST",
          body: JSON.stringify({ token: verifyTokenInput.trim() }),
        }
      );
      setVerifyTokenInput("");
      setDevVerifyHint(null);
      if (token) {
        await onRefreshMe();
      }
      onNotify("邮箱验证成功。", "success");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "邮箱验证失败", "error");
    } finally {
      setBusyVerify(false);
    }
  };

  const handleRequestPasswordReset = async () => {
    if (!resetEmail.trim()) {
      onNotify("请输入需要找回密码的注册邮箱。", "error");
      return;
    }
    setBusyReset(true);
    try {
      const resp = await apiRequest<PasswordResetRequestResp>(
        apiBase,
        "/v1/auth/password-reset/request",
        null,
        {
          method: "POST",
          body: JSON.stringify({ email: resetEmail.trim() }),
        }
      );
      const devTok = resp.reset_token || resp.token || null;
      setDevResetHint(devTok);
      if (devTok) {
        setResetTokenInput(devTok);
      }
      onNotify(
        resp.message ||
          (devTok
            ? `重置令牌已生成（沙箱回显：${devTok}），请设置新密码。`
            : "若邮箱已注册，重置密码指令已发送至您的收件箱。"),
        "success"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "申请重置密码失败", "error");
    } finally {
      setBusyReset(false);
    }
  };

  const handleConfirmPasswordReset = async () => {
    if (!resetTokenInput.trim() || newPassword.length < 6) {
      onNotify("请填写重置令牌及至少 6 位新密码。", "error");
      return;
    }
    setBusyReset(true);
    try {
      await apiRequest<{ ok: boolean }>(
        apiBase,
        "/v1/auth/password-reset/confirm",
        null,
        {
          method: "POST",
          body: JSON.stringify({
            token: resetTokenInput.trim(),
            new_password: newPassword,
          }),
        }
      );
      setResetTokenInput("");
      setNewPassword("");
      setDevResetHint(null);
      setAuthTab("login");
      setEmail(resetEmail.trim());
      onNotify("密码重置成功，请使用新密码重新登录（旧设备会话已安全吊销）。", "success");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "重置密码失败", "error");
    } finally {
      setBusyReset(false);
    }
  };

  const handleRevokeSession = async (targetDeviceId: string, isCurrent?: boolean) => {
    if (!token) return;
    try {
      await apiRequest<{ ok: boolean }>(
        apiBase,
        `/v1/auth/sessions/${encodeURIComponent(targetDeviceId)}`,
        token,
        { method: "DELETE" }
      );
      if (isCurrent || targetDeviceId === deviceId.trim()) {
        onNotify(`已注销设备 ${targetDeviceId} 并退出当前会话。`, "info");
        await onLogout({ skipServerRevoke: true });
      } else {
        onNotify(`已下线设备会话：${targetDeviceId}`, "success");
        await loadSessions(token);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "注销设备会话失败", "error");
    }
  };

  const handleGenerateManualDesktopCode = async () => {
    if (!token) {
      onNotify("请先登录账号后再生成一次性桌面登录码。", "error");
      return;
    }
    setBusyDesktopCode(true);
    try {
      const resp = await requestDesktopCode(apiBase, token, {
        manual_mode: true,
        device_name: "desktop-manual",
      });
      setManualDesktopCode(resp);
      setCopiedCode(false);
      onNotify(
        `已生成一次性桌面登录码（${resp.expires_in_secs} 秒内单次有效），请粘贴到桌面端完成独立会话绑定。`,
        "success"
      );
    } catch (err) {
      onNotify(
        err instanceof Error ? err.message : "生成一次性桌面登录码失败",
        "error"
      );
    } finally {
      setBusyDesktopCode(false);
    }
  };

  const handleAuthorizeDesktopLoopback = async () => {
    if (!token || !desktopConnect) {
      onNotify("请先登录官网账号后再授权桌面端登录。", "error");
      return;
    }
    setLoopbackRedirecting(true);
    try {
      const resp = await requestDesktopCode(apiBase, token, {
        code_challenge: desktopConnect.codeChallenge,
        code_challenge_method: "S256",
        manual_mode: false,
        device_name: desktopConnect.deviceName || "desktop-app",
      });
      const targetUrl = buildDesktopLoopbackRedirectUrl(
        desktopConnect.callbackUrl,
        resp.code,
        desktopConnect.state,
        apiBase
      );
      onNotify("已签发 PKCE 一次性换取码，正在跳转回桌面端本地回环回调...", "success");
      if (typeof window !== "undefined") {
        window.location.assign(targetUrl);
      }
    } catch (err) {
      onNotify(
        err instanceof Error ? err.message : "桌面端 PKCE 授权失败",
        "error"
      );
      setLoopbackRedirecting(false);
    }
  };

  const copyManualDesktopCode = async () => {
    if (!manualDesktopCode?.code) return;
    try {
      await navigator.clipboard.writeText(manualDesktopCode.code);
      setCopiedCode(true);
      setTimeout(() => setCopiedCode(false), 2000);
      onNotify("已复制一次性桌面登录码（60 秒内单次有效，不含长效 Token）。", "info");
    } catch {
      onNotify("剪贴板写入受限，请手动复制一次性登录码。", "info");
    }
  };

  const triggerExportDownload = (data: AccountExportData) => {
    if (typeof window === "undefined" || typeof document === "undefined") return;
    const json = JSON.stringify(data, null, 2);
    const blob = new Blob([json], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `wpmmcc-account-export-${data.profile.id || "me"}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleExportAccountData = async () => {
    if (!token) {
      onNotify("请先登录账号后再导出个人数据。", "error");
      return;
    }
    const reqToken = token;
    const reqSeq = ++exportReqSeqRef.current;
    setExportingAccount(true);
    try {
      const data = await exportAccountData(apiBase, reqToken);
      if (
        !isCurrentAccountRequest(
          activeTokenRef.current,
          reqToken,
          exportReqSeqRef.current,
          reqSeq
        )
      ) {
        return;
      }
      setExportedData(data);
      onNotify("个人全部数据导出完成，可查看摘要或下载 JSON 文件。", "success");
    } catch (err) {
      if (
        !isCurrentAccountRequest(
          activeTokenRef.current,
          reqToken,
          exportReqSeqRef.current,
          reqSeq
        )
      ) {
        return;
      }
      onNotify(
        err instanceof Error ? `导出个人数据失败：${err.message}` : "导出个人数据失败",
        "error"
      );
    } finally {
      if (
        isCurrentAccountRequest(
          activeTokenRef.current,
          reqToken,
          exportReqSeqRef.current,
          reqSeq
        )
      ) {
        setExportingAccount(false);
      }
    }
  };

  const handleDeleteAccount = async () => {
    if (!token) {
      onNotify("请先登录账号后再执行注销。", "error");
      return;
    }
    if (!deletePassword) {
      onNotify("请输入当前账号密码以确认永久注销。", "error");
      return;
    }
    if (!deleteConfirmed) {
      onNotify("请先勾选永久注销风险确认项。", "error");
      return;
    }
    setDeletingAccount(true);
    try {
      const resp = await deleteUserAccount(apiBase, token, deletePassword, "DELETE");
      setDeletePassword("");
      setDeleteConfirmed(false);
      setExportedData(null);
      onNotify(
        `账号 ${resp.user_id} 已永久注销并匿名化（所有设备会话与云端权益已即时吊销）。`,
        "info"
      );
      await onLogout({ skipServerRevoke: true });
    } catch (err) {
      onNotify(
        err instanceof Error ? `账号注销失败：${err.message}` : "账号注销失败",
        "error"
      );
    } finally {
      setDeletingAccount(false);
    }
  };

  return (
    <section className="space-y-6">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Auth Card */}
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-slate-900">
              <KeyRound className="h-4 w-4 text-emerald-600" />
              <span>账号认证 & 桌面端 PKCE 一次性换取码授权</span>
            </div>
            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setAuthTab("login")}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  authTab === "login"
                    ? "bg-white text-slate-900 shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                登录
              </button>
              <button
                type="button"
                onClick={() => setAuthTab("register")}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  authTab === "register"
                    ? "bg-white text-slate-900 shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                注册
              </button>
              <button
                type="button"
                onClick={() => setAuthTab("reset")}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  authTab === "reset"
                    ? "bg-white text-slate-900 shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                找回密码
              </button>
            </div>
          </div>

          {authTab !== "reset" ? (
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <input
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="邮箱"
                  className="rounded-lg border border-slate-200 px-3 py-2 focus:border-emerald-500 focus:outline-none"
                />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="密码 (>=6位)"
                  className="rounded-lg border border-slate-200 px-3 py-2 focus:border-emerald-500 focus:outline-none"
                />
                <input
                  value={deviceId}
                  onChange={(e) => setDeviceId(e.target.value)}
                  placeholder="设备标识 (device_id)"
                  className="rounded-lg border border-slate-200 px-3 py-2 font-mono focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={busyAuth}
                  onClick={() =>
                    void handleAuthSubmit(authTab === "register" ? "register" : "login")
                  }
                  className="rounded-lg bg-slate-900 px-4 py-2 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  {busyAuth
                    ? "处理中..."
                    : authTab === "register"
                    ? "注册并登录官网"
                    : "登录官网"}
                </button>
                {token && (
                  <button
                    type="button"
                    onClick={() => void onLogout()}
                    className="ml-auto inline-flex items-center gap-1 rounded-lg border border-rose-200 px-3 py-2 text-rose-600 hover:bg-rose-50"
                  >
                    <LogOut className="h-3.5 w-3.5" /> 退出登录
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center gap-1.5 text-slate-600">
                <RotateCcw className="h-3.5 w-3.5 text-emerald-600" />
                <span>通过注册邮箱获取一次性密码重置令牌</span>
              </div>
              <div className="flex gap-2">
                <input
                  value={resetEmail}
                  onChange={(e) => setResetEmail(e.target.value)}
                  placeholder="注册邮箱"
                  className="flex-1 rounded-lg border border-slate-200 px-3 py-2 focus:border-emerald-500 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={busyReset}
                  onClick={() => void handleRequestPasswordReset()}
                  className="rounded-lg border border-slate-200 px-3 py-2 font-medium hover:bg-slate-50 disabled:opacity-50"
                >
                  发送重置令牌
                </button>
              </div>
              {devResetHint && (
                <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 font-mono text-[11px] text-amber-900">
                  沙箱重置令牌：{devResetHint}
                </div>
              )}
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <input
                  value={resetTokenInput}
                  onChange={(e) => setResetTokenInput(e.target.value)}
                  placeholder="输入重置令牌 token"
                  className="rounded-lg border border-slate-200 px-3 py-2 font-mono focus:border-emerald-500 focus:outline-none"
                />
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="设置新密码 (>=6位)"
                  className="rounded-lg border border-slate-200 px-3 py-2 focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <button
                type="button"
                disabled={busyReset}
                onClick={() => void handleConfirmPasswordReset()}
                className="rounded-lg bg-emerald-600 px-4 py-2 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                确认重置密码
              </button>
            </div>
          )}

          {/* K30 / B5: Verified Desktop Loopback PKCE Callback Banner */}
          {desktopConnect && (
            <div
              data-testid="desktop-loopback-connect-card"
              className="space-y-2.5 rounded-xl border border-emerald-500/40 bg-emerald-950 p-3.5 text-xs text-emerald-50"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-emerald-300">
                  桌面端本地回环 PKCE 授权请求（安全单次换取码）
                </span>
                <button
                  type="button"
                  onClick={onClearDesktopConnect}
                  className="rounded border border-emerald-700 px-2 py-0.5 text-[10px] text-emerald-200 hover:bg-emerald-900"
                >
                  取消本次授权
                </button>
              </div>
              <div className="space-y-1 text-[11px] text-emerald-100/90">
                <div>
                  回调地址（已校验本机回环）：
                  <span className="ml-1 font-mono text-emerald-300">
                    {desktopConnect.callbackUrl}
                  </span>
                </div>
                <div>
                  目标 Cloud API：
                  <span className="ml-1 font-mono text-emerald-300">{apiBase}</span>
                </div>
              </div>
              {token ? (
                <button
                  type="button"
                  disabled={loopbackRedirecting}
                  onClick={() => void handleAuthorizeDesktopLoopback()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-400 px-3.5 py-1.5 font-semibold text-slate-950 hover:bg-emerald-300 disabled:opacity-50"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  {loopbackRedirecting
                    ? "正在签发并回传..."
                    : "授权并回传一次性登录码至桌面端"}
                </button>
              ) : (
                <p className="text-[11px] text-amber-200">
                  请先在上方登录或注册您的官网账号，登录后点击授权即可将 60 秒一次性 PKCE 换取码回传给桌面端。
                </p>
              )}
            </div>
          )}

          {/* K30 / B5: Manual 60s Single-Use Desktop Exchange Code (never exposes 30-day access_token) */}
          {token && (
            <div
              data-testid="desktop-manual-code-card"
              className="space-y-2.5 rounded-xl border border-slate-800 bg-slate-900 p-3.5 text-xs text-slate-100"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-emerald-300">
                    桌面端安全登录（60 秒一次性换取码）
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    桌面端核销后将签发独立设备会话（互不踢下线），绝不在 URL 或剪贴板暴露 30 天长效令牌。
                  </p>
                </div>
                <button
                  type="button"
                  data-testid="generate-desktop-code-btn"
                  disabled={busyDesktopCode}
                  onClick={() => void handleGenerateManualDesktopCode()}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1.5 text-[11px] font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  {busyDesktopCode
                    ? "签发中..."
                    : "生成一次性桌面登录码（60秒有效）"}
                </button>
              </div>
              {manualDesktopCode && (
                <div className="space-y-1.5 rounded-lg border border-slate-700 bg-slate-950/70 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="break-all font-mono text-[11px] text-emerald-300">
                      {manualDesktopCode.code}
                    </span>
                    <button
                      type="button"
                      onClick={() => void copyManualDesktopCode()}
                      className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
                    >
                      <Copy className="h-3 w-3" />
                      {copiedCode ? "已复制" : "复制登录码"}
                    </button>
                  </div>
                  <div className="text-[10px] text-slate-400">
                    单次有效 · 有效期 {manualDesktopCode.expires_in_secs} 秒（过期时间：
                    {new Date(manualDesktopCode.expires_at).toLocaleTimeString()}）
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Email verification flow */}
          {token && (
            <div className="space-y-2 border-t border-slate-100 pt-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-slate-800">
                  <MailCheck className="h-4 w-4 text-emerald-600" />
                  邮箱安全验证
                </span>
                {me?.email_verified ? (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700">
                    <CheckCircle2 className="h-3 w-3" /> 已验证
                  </span>
                ) : (
                  <span className="rounded-full bg-amber-50 px-2.5 py-0.5 text-[11px] font-medium text-amber-700">
                    待验证
                  </span>
                )}
              </div>
              {!me?.email_verified && (
                <>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      disabled={busyVerify}
                      onClick={() => void handleRequestEmailVerify()}
                      className="rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50 disabled:opacity-50"
                    >
                      发送验证令牌
                    </button>
                    <input
                      value={verifyTokenInput}
                      onChange={(e) => setVerifyTokenInput(e.target.value)}
                      placeholder="输入邮箱验证令牌"
                      className="min-w-40 flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                    />
                    <button
                      type="button"
                      disabled={busyVerify}
                      onClick={() => void handleConfirmEmailVerify()}
                      className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                    >
                      完成验证
                    </button>
                  </div>
                  {devVerifyHint && (
                    <div className="rounded bg-amber-50 px-2.5 py-1 font-mono text-[11px] text-amber-900">
                      沙箱验证令牌：{devVerifyHint}
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>

        {/* Account Quota & Relay Balance */}
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <ShieldCheck className="h-4 w-4 text-emerald-600" />
              <span>账号实时配额与中转流量账本</span>
            </div>
            {token && (
              <button
                type="button"
                onClick={() => void onRefreshMe()}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-[11px] font-medium hover:bg-slate-50"
              >
                <RefreshCw className="h-3 w-3" /> 刷新配额
              </button>
            )}
          </div>

          {me ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2 rounded-xl bg-slate-50 px-3 py-2">
                <span className="font-semibold text-slate-900">{me.email}</span>
                <span className="font-mono text-[11px] text-slate-500">{me.user_id}</span>
                <span
                  className={`ml-auto rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                    me.is_paid_member
                      ? "bg-emerald-100 text-emerald-800"
                      : "bg-slate-200 text-slate-700"
                  }`}
                >
                  {me.is_paid_member ? "Pro 年费有效" : "免费用户"}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <div className="rounded-xl border border-slate-100 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">会员到期时间</div>
                  <div className="mt-0.5 font-medium text-slate-900">
                    {me.membership_expires_at
                      ? new Date(me.membership_expires_at).toLocaleDateString()
                      : "未开通"}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-100 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">已发布模板配额</div>
                  <div className="mt-0.5 font-semibold text-slate-900">
                    {me.published_templates_count} / {me.published_templates_limit}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-100 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">共享项目配额 (100×5)</div>
                  <div className="mt-0.5 font-semibold text-slate-900">
                    {me.shared_projects_count} / {me.shared_projects_limit}（上限{" "}
                    {me.max_members_per_project} 人/项目）
                  </div>
                </div>
                <div className="rounded-xl border border-slate-100 bg-slate-50 p-3">
                  <div className="text-[11px] text-slate-500">
                    中转总余额（含增值 {me.relay_topup_gb.toFixed(2)} GB）
                  </div>
                  <div className="mt-0.5 font-semibold text-emerald-700">
                    {me.relay_remaining_gb.toFixed(2)} GB · {me.relay_max_mbps} Mbps
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-4 text-slate-600">
              当前未登录。免费端核心功能（硬件体检、多引擎环境、CLI/MCP、公开免费模板导入）永久免登录直接可用；如需发布模板、开通万级 ACL、100×5 共享协同或购买 $15/年 Pro 会员，请先在左侧登录或注册。
            </div>
          )}
        </div>
      </div>

      {/* Active Sessions Table */}
      <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Laptop className="h-4 w-4 text-emerald-600" />
            <span>活跃设备会话管理（单账号最多同时在线 5 台设备）</span>
          </div>
          {token && (
            <button
              type="button"
              disabled={loadingSessions}
              onClick={() => void loadSessions(token)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingSessions ? "animate-spin" : ""}`} />
              刷新会话
            </button>
          )}
        </div>

        {!token ? (
          <p className="text-slate-500">登录后可查看并远程注销名下各桌面端/网页端活跃会话。</p>
        ) : sessions.length === 0 ? (
          <p className="text-slate-500">
            {loadingSessions ? "正在获取活跃会话..." : "暂无活跃设备会话记录。"}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="py-2 pr-3 font-medium">设备标识 (device_id)</th>
                  <th className="py-2 pr-3 font-medium">签发时间</th>
                  <th className="py-2 pr-3 font-medium">过期时间</th>
                  <th className="py-2 pr-3 font-medium">状态</th>
                  <th className="py-2 text-right font-medium">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {sessions.map((sess) => (
                  <tr key={`${sess.device_id}-${sess.created_at}`} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3 font-mono font-medium text-slate-900">
                      {sess.device_id}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600">
                      {new Date(sess.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600">
                      {new Date(sess.expires_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 pr-3">
                      {sess.is_current || sess.device_id === deviceId.trim() ? (
                        <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-700">
                          当前设备
                        </span>
                      ) : (
                        <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] text-slate-600">
                          在线
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() =>
                          void handleRevokeSession(sess.device_id, sess.is_current)
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-rose-200 px-2.5 py-1 text-[11px] font-medium text-rose-600 hover:bg-rose-50"
                      >
                        <Trash2 className="h-3 w-3" /> 踢出下线
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* PIPL / GDPR Data Export & Permanent Account Deletion */}
      {token && (
        <div
          data-testid="account-compliance-card"
          className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <ShieldAlert className="h-4 w-4 text-rose-600" />
              <span>数据合规与账号注销（个保法 / GDPR）</span>
            </div>
            <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-medium text-slate-600">
              可携权导出 · 被遗忘权注销
            </span>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Personal Data Export */}
            <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50/70 p-4">
              <div>
                <div className="font-semibold text-slate-900">个人数据副本导出（JSON）</div>
                <p className="mt-1 text-[11px] leading-relaxed text-slate-600">
                  依据《个人信息保护法》与 GDPR 数据可携权，您可随时导出云端存储的全部账号档案、设备会话、订单账单、模板及共享项目元数据。本地代码与私钥始终保存在您的设备中，从不上传云端。
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  data-testid="account-export-btn"
                  disabled={exportingAccount}
                  onClick={() => void handleExportAccountData()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  <Download className="h-3.5 w-3.5" />
                  {exportingAccount ? "正在打包导出..." : "导出我的全部数据 (JSON)"}
                </button>
                {exportedData && (
                  <button
                    type="button"
                    data-testid="account-export-download-btn"
                    onClick={() => triggerExportDownload(exportedData)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 font-medium text-emerald-800 hover:bg-emerald-100"
                  >
                    <Download className="h-3.5 w-3.5" /> 下载 JSON 文件
                  </button>
                )}
              </div>

              {exportedData && (
                <div
                  data-testid="account-export-summary"
                  className="space-y-2 rounded-lg border border-emerald-200 bg-white p-3 text-[11px]"
                >
                  <div className="font-semibold text-emerald-800">
                    导出摘要 · {new Date(exportedData.exported_at).toLocaleString()}
                  </div>
                  <div className="grid grid-cols-2 gap-1.5 text-slate-700">
                    <div>账号邮箱：{exportedData.profile.email}</div>
                    <div className="font-mono">ID：{exportedData.profile.id}</div>
                    <div>活跃会话：{exportedData.sessions.length} 台</div>
                    <div>账单订单：{exportedData.billing_orders.length} 笔</div>
                    <div>发布模板：{exportedData.owned_templates.length} 个</div>
                    <div>共享项目：{exportedData.shared_projects.length} 个</div>
                  </div>
                  <details className="pt-1">
                    <summary className="cursor-pointer font-medium text-slate-600 hover:text-slate-900">
                      展开 JSON 原始预览
                    </summary>
                    <pre className="mt-2 max-h-48 overflow-auto rounded-lg bg-slate-900 p-2.5 font-mono text-[10px] text-emerald-300">
                      {JSON.stringify(exportedData, null, 2)}
                    </pre>
                  </details>
                </div>
              )}
            </div>

            {/* Permanent Account Deletion */}
            <div className="space-y-3 rounded-xl border border-rose-200 bg-rose-50/50 p-4">
              <div>
                <div className="font-semibold text-rose-900">永久注销并删除账号（不可恢复）</div>
                <p className="mt-1 text-[11px] leading-relaxed text-rose-800/90">
                  执行注销后，系统将立即匿名化您的个人邮箱与密码哈希、吊销全部在线设备会话与未消费云端配额、暂停名下模板上架，并退出已加入的共享项目（同时递增共享项目 E2EE 密钥纪元）。
                </p>
              </div>
              <div className="space-y-2.5">
                <input
                  type="password"
                  data-testid="account-delete-password"
                  value={deletePassword}
                  onChange={(e) => setDeletePassword(e.target.value)}
                  placeholder="输入当前账号密码以确认注销"
                  className="w-full rounded-lg border border-rose-200 bg-white px-3 py-2 focus:border-rose-500 focus:outline-none"
                />
                <label className="flex cursor-pointer items-start gap-2 text-[11px] text-rose-900">
                  <input
                    type="checkbox"
                    data-testid="account-delete-confirm-checkbox"
                    checked={deleteConfirmed}
                    onChange={(e) => setDeleteConfirmed(e.target.checked)}
                    disabled={deletingAccount}
                    className="mt-0.5 rounded border-rose-300 text-rose-600 focus:ring-rose-500"
                  />
                  <span>
                    我已确认永久注销此账号，知晓此操作不可逆且将立即退出当前会话（发送 DELETE 确认指令）。
                  </span>
                </label>
                <button
                  type="button"
                  data-testid="account-delete-submit-btn"
                  disabled={deletingAccount || !deletePassword || !deleteConfirmed}
                  onClick={() => void handleDeleteAccount()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3.5 py-2 font-semibold text-white hover:bg-rose-700 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {deletingAccount ? "正在注销账号..." : "永久注销并删除账号"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
