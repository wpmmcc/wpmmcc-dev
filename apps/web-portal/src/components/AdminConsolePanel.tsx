import { type ChangeEvent, useState } from "react";
import {
  Activity,
  Ban,
  CheckCircle2,
  ClipboardList,
  CreditCard,
  Eye,
  FileArchive,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  UploadCloud,
  Users,
  X,
  XCircle,
} from "lucide-react";
import {
  adminRefundOrder,
  adminReloadRegistry,
  adminUnsuspendTemplate,
  adminUploadOfficialTemplate,
  apiRequest,
  buildAdminHeaders,
  describeAdminRefundOutcome,
  extractRevenueByCurrency,
  formatBytes,
  formatMoney,
  normalizeApiBase,
  readTemplateValidationBundle,
  TEMPLATE_PACKAGE_MAX_BYTES,
  TEMPLATE_PACKAGE_MAX_MIB,
  TEMPLATE_PROFILES,
  type AdminAuditLogItem,
  type AdminCredentials,
  type AdminOrderItem,
  type AdminOrderRefundResp,
  type AdminOverviewData,
  type AdminOverviewResponse,
  type AdminTemplateItem,
  type AdminUnsuspendTemplateResp,
  type AdminUserItem,
  type TemplateReviewAction,
} from "../api";
import { getPrimaryGroup, TEMPLATE_CATEGORY_TAXONOMY } from "../templateTaxonomy";
import { TemplateValidationFile } from "./TemplateValidationFile";

interface Props {
  apiBase: string;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
  onRefreshTemplates?: () => Promise<void>;
}

type AdminTab = "overview" | "templates" | "users" | "orders" | "audit";
type AdminAuthMode = "bootstrap" | "session";
type AdminRole = "super_admin" | "billing_admin" | "template_reviewer";

interface AdminMeResponse {
  ok: boolean;
  admin_id: string;
  email: string;
  role: AdminRole | string;
  auth_method: "bootstrap" | "session" | string;
}

interface AdminLoginResponse {
  ok: boolean;
  admin_id: string;
  email: string;
  role: AdminRole | string;
  access_token: string;
  expires_at: number;
}

interface AdminRoleCapabilities {
  canOverview: boolean;
  canTemplates: boolean;
  canUsersRead: boolean;
  canUsersGrant: boolean;
  canUsersBan: boolean;
  canOrders: boolean;
  canAuditLogs: boolean;
}

export function getAdminRoleCapabilities(
  role: string | null | undefined
): AdminRoleCapabilities {
  const normalized = (role || "").trim().toLowerCase();
  if (normalized === "super_admin") {
    return {
      canOverview: true,
      canTemplates: true,
      canUsersRead: true,
      canUsersGrant: true,
      canUsersBan: true,
      canOrders: true,
      canAuditLogs: true,
    };
  }
  if (normalized === "billing_admin") {
    return {
      canOverview: true,
      canTemplates: false,
      canUsersRead: true,
      canUsersGrant: true,
      canUsersBan: false,
      canOrders: true,
      canAuditLogs: false,
    };
  }
  if (normalized === "template_reviewer") {
    return {
      canOverview: true,
      canTemplates: true,
      canUsersRead: false,
      canUsersGrant: false,
      canUsersBan: false,
      canOrders: false,
      canAuditLogs: false,
    };
  }
  return {
    canOverview: false,
    canTemplates: false,
    canUsersRead: false,
    canUsersGrant: false,
    canUsersBan: false,
    canOrders: false,
    canAuditLogs: false,
  };
}

function isTabPermitted(tab: AdminTab, caps: AdminRoleCapabilities): boolean {
  switch (tab) {
    case "overview":
      return caps.canOverview;
    case "templates":
      return caps.canTemplates;
    case "users":
      return caps.canUsersRead;
    case "orders":
      return caps.canOrders;
    case "audit":
      return caps.canAuditLogs;
  }
}

function isRbacForbiddenError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? "");
  return /\b403\b|FORBIDDEN|requires role|insufficient role|无权/i.test(msg);
}

interface ParsedScanReport {
  rawPretty: string;
  passed?: boolean;
  flaggedForReview?: boolean;
  isZstdArchive?: boolean;
  entryCount?: number;
  totalUncompressedBytes?: number;
  riskLevel?: string;
  findings: string[];
}

function parseSecurityScan(raw: unknown): ParsedScanReport | null {
  if (raw === null || raw === undefined || raw === "") {
    return null;
  }
  let obj: unknown = raw;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    try {
      obj = JSON.parse(trimmed);
    } catch {
      return {
        rawPretty: trimmed,
        findings: [],
      };
    }
  }
  const rawPretty = JSON.stringify(obj, null, 2);
  if (typeof obj === "object" && obj !== null) {
    const rec = obj as Record<string, unknown>;
    const flaggedForReview =
      typeof rec.flagged_for_review === "boolean"
        ? rec.flagged_for_review
        : undefined;
    const passed =
      typeof rec.passed === "boolean"
        ? rec.passed
        : typeof rec.ok === "boolean"
        ? rec.ok
        : flaggedForReview !== undefined
        ? !flaggedForReview
        : undefined;
    const riskLevel =
      typeof rec.risk_level === "string"
        ? rec.risk_level
        : typeof rec.severity === "string"
        ? rec.severity
        : undefined;
    const rawFindings = Array.isArray(rec.findings)
      ? rec.findings
      : Array.isArray(rec.warnings)
      ? rec.warnings
      : Array.isArray(rec.errors)
      ? rec.errors
      : [];
    const findings = rawFindings.map((item) =>
      typeof item === "string" ? item : JSON.stringify(item)
    );
    return {
      rawPretty,
      passed,
      flaggedForReview,
      isZstdArchive:
        typeof rec.is_zstd_archive === "boolean" ? rec.is_zstd_archive : undefined,
      entryCount: typeof rec.entry_count === "number" ? rec.entry_count : undefined,
      totalUncompressedBytes:
        typeof rec.total_uncompressed_bytes === "number"
          ? rec.total_uncompressed_bytes
          : undefined,
      riskLevel,
      findings,
    };
  }
  return { rawPretty, findings: [] };
}

export default function AdminConsolePanel({
  apiBase,
  onNotify,
  onRefreshTemplates,
}: Props) {
  const [authMode, setAuthMode] = useState<AdminAuthMode>("bootstrap");
  const [secret, setSecret] = useState("");
  const [totp, setTotp] = useState("");
  const [adminEmail, setAdminEmail] = useState("");
  const [adminPassword, setAdminPassword] = useState("");
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [adminActor, setAdminActor] = useState<string | null>(null);
  const [adminRole, setAdminRole] = useState<string | null>(null);
  const [rbacError, setRbacError] = useState<string | null>(null);
  const [unlocked, setUnlocked] = useState(false);
  const [activeTab, setActiveTab] = useState<AdminTab>("overview");
  const [busy, setBusy] = useState(false);

  // Admin Datasets
  const [overview, setOverview] = useState<AdminOverviewData | null>(null);
  const [templates, setTemplates] = useState<AdminTemplateItem[]>([]);
  const [users, setUsers] = useState<AdminUserItem[]>([]);
  const [orders, setOrders] = useState<AdminOrderItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AdminAuditLogItem[]>([]);

  // Official template upload form
  const [officialProfile, setOfficialProfile] = useState<string>("web");
  const [officialPrimaryCategory, setOfficialPrimaryCategory] = useState<string>("app-backend");
  const [officialCategory, setOfficialCategory] = useState<string>("fullstack");
  const [officialSlug, setOfficialSlug] = useState("");
  const [officialName, setOfficialName] = useState("");
  const [officialVersion, setOfficialVersion] = useState("1.0.0");
  const [officialTags, setOfficialTags] = useState("");
  const [officialLicense, setOfficialLicense] = useState("Apache-2.0");
  const [officialUpstreamUrl, setOfficialUpstreamUrl] = useState("");
  const [officialDescription, setOfficialDescription] = useState("");
  const [officialFile, setOfficialFile] = useState<File | null>(null);
  const [officialEvidence, setOfficialEvidence] = useState<File | null>(null);
  const [officialFileKey, setOfficialFileKey] = useState(0);
  const [busyOfficialUpload, setBusyOfficialUpload] = useState(false);

  // Filters & Action Inputs
  const [reviewReason, setReviewReason] = useState("");
  const [inspectScanTpl, setInspectScanTpl] = useState<AdminTemplateItem | null>(
    null
  );
  const [userSearch, setUserSearch] = useState("");
  const [grantDaysByUser, setGrantDaysByUser] = useState<Record<string, number>>(
    {}
  );
  const [adminReason, setAdminReason] = useState("管理员控制台合规处置");
  const [orderStatusFilter, setOrderStatusFilter] = useState("all");
  const [auditSearch, setAuditSearch] = useState("");

  const currentCreds: AdminCredentials = { secret, totp };
  const caps = getAdminRoleCapabilities(adminRole);

  interface ResolvedAuthContext {
    mode: AdminAuthMode;
    creds: AdminCredentials;
    token: string | null;
  }

  const activeAuthContext = (): ResolvedAuthContext => ({
    mode: authMode,
    creds: currentCreds,
    token: sessionToken,
  });

  const adminGet = async <T,>(
    path: string,
    ctx: ResolvedAuthContext = activeAuthContext()
  ): Promise<T> => {
    if (ctx.mode === "session") {
      if (!ctx.token) {
        throw new Error("请先使用管理员账号登录获取会话令牌。");
      }
      return apiRequest<T>(apiBase, path, ctx.token, { method: "GET" });
    }
    return apiRequest<T>(
      apiBase,
      path,
      null,
      { method: "GET" },
      buildAdminHeaders(ctx.creds)
    );
  };

  const adminPost = async <T,>(
    path: string,
    payload: unknown,
    ctx: ResolvedAuthContext = activeAuthContext()
  ): Promise<T> => {
    if (ctx.mode === "session") {
      if (!ctx.token) {
        throw new Error("请先使用管理员账号登录获取会话令牌。");
      }
      return apiRequest<T>(apiBase, path, ctx.token, {
        method: "POST",
        body: JSON.stringify(payload),
      });
    }
    return apiRequest<T>(
      apiBase,
      path,
      null,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      buildAdminHeaders(ctx.creds)
    );
  };

  const handleRbacActionError = (err: unknown, fallbackMsg: string) => {
    const msg = err instanceof Error ? err.message : fallbackMsg;
    if (isRbacForbiddenError(err)) {
      const rbacMsg = `权限不足 (403 FORBIDDEN)：当前角色 ${adminRole ?? "unknown"} 无权执行该操作（${msg}）。`;
      setRbacError(rbacMsg);
      onNotify(rbacMsg, "error");
      return;
    }
    onNotify(msg, "error");
  };

  const loadAllAdminData = async (
    ctxOverride?: ResolvedAuthContext,
    silent = false
  ) => {
    let ctx: ResolvedAuthContext = ctxOverride ?? activeAuthContext();
    if (ctx.mode === "bootstrap") {
      if (!ctx.creds.secret.trim()) {
        onNotify("请输入 X-Admin-Secret 管理员密钥。", "error");
        return;
      }
    } else if (!ctx.token) {
      if (!adminEmail.trim() || !adminPassword) {
        onNotify("请输入管理员邮箱与密码。", "error");
        return;
      }
    }

    setBusy(true);
    setRbacError(null);
    try {
      if (ctx.mode === "session" && !ctx.token) {
        const loginResp = await apiRequest<AdminLoginResponse>(
          apiBase,
          "/v1/admin/auth/login",
          null,
          {
            method: "POST",
            body: JSON.stringify({
              email: adminEmail.trim(),
              password: adminPassword,
              totp_code: totp.trim() || undefined,
            }),
          }
        );
        if (!loginResp.access_token) {
          throw new Error("管理员登录未返回有效 access_token");
        }
        setSessionToken(loginResp.access_token);
        setAdminPassword("");
        ctx = { ...ctx, token: loginResp.access_token };
      }

      const meResp = await adminGet<AdminMeResponse>("/v1/admin/auth/me", ctx);
      const roleCaps = getAdminRoleCapabilities(meResp.role);
      setAdminActor(meResp.email);
      setAdminRole(meResp.role);

      if (!roleCaps.canOverview) {
        throw new Error(`未识别的管理员角色权限：${meResp.role}`);
      }

      const [ovResp, tplResp, usrResp, ordResp, logResp] = await Promise.all([
        adminGet<AdminOverviewResponse>("/v1/admin/overview", ctx),
        roleCaps.canTemplates
          ? adminGet<{ ok?: boolean; templates?: AdminTemplateItem[] }>(
              "/v1/admin/templates",
              ctx
            )
          : Promise.resolve(null),
        roleCaps.canUsersRead
          ? adminGet<{ ok?: boolean; users?: AdminUserItem[] }>(
              "/v1/admin/users",
              ctx
            )
          : Promise.resolve(null),
        roleCaps.canOrders
          ? adminGet<{ ok?: boolean; orders?: AdminOrderItem[] }>(
              "/v1/admin/orders",
              ctx
            )
          : Promise.resolve(null),
        roleCaps.canAuditLogs
          ? adminGet<{
              ok?: boolean;
              logs?: AdminAuditLogItem[];
              audit_logs?: AdminAuditLogItem[];
            }>("/v1/admin/audit-logs", ctx)
          : Promise.resolve(null),
      ]);

      setOverview(ovResp.overview ?? ovResp.stats ?? ovResp);
      setTemplates(
        tplResp && Array.isArray(tplResp.templates) ? tplResp.templates : []
      );
      setUsers(usrResp && Array.isArray(usrResp.users) ? usrResp.users : []);
      setOrders(
        ordResp && Array.isArray(ordResp.orders) ? ordResp.orders : []
      );
      const logsList = logResp ? logResp.logs ?? logResp.audit_logs ?? [] : [];
      setAuditLogs(Array.isArray(logsList) ? logsList : []);
      if (!isTabPermitted(activeTab, roleCaps)) {
        setActiveTab("overview");
      }
      setUnlocked(true);
      if (!silent) {
        onNotify(
          `管理员后台鉴权通过（${meResp.email} · ${meResp.role}），已按 RBAC 权限同步数据。`,
          "success"
        );
      }
    } catch (err) {
      if (unlocked && isRbacForbiddenError(err)) {
        handleRbacActionError(err, "管理员权限不足 (403)");
      } else {
        setUnlocked(false);
        setSessionToken(null);
        setAdminActor(null);
        setAdminRole(null);
        onNotify(err instanceof Error ? err.message : "管理员鉴权失败", "error");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleLockConsole = async () => {
    const tokenToRevoke = authMode === "session" ? sessionToken : null;
    setSecret("");
    setTotp("");
    setAdminPassword("");
    setSessionToken(null);
    setAdminActor(null);
    setAdminRole(null);
    setRbacError(null);
    setUnlocked(false);
    setActiveTab("overview");
    setOverview(null);
    setTemplates([]);
    setUsers([]);
    setOrders([]);
    setAuditLogs([]);
    if (tokenToRevoke) {
      try {
        await apiRequest<{ ok?: boolean }>(
          apiBase,
          "/v1/admin/auth/logout",
          tokenToRevoke,
          { method: "POST", body: JSON.stringify({}) }
        );
      } catch {
        // Ignore logout network error after clearing client memory.
      }
    }
    onNotify("已锁定管理员控制台并清除内存凭据。", "info");
  };

  const handleOfficialFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    if (!file) {
      setOfficialFile(null);
      return;
    }
    if (file.size > TEMPLATE_PACKAGE_MAX_BYTES) {
      onNotify(
        `官方模板包 ${file.name} (${formatBytes(file.size)}) 超过 ${TEMPLATE_PACKAGE_MAX_MIB} MiB 上限，请精简后再上传。`,
        "error"
      );
      setOfficialFile(null);
      setOfficialFileKey((k) => k + 1);
      return;
    }
    setOfficialFile(file);
  };

  const handleOfficialUpload = async () => {
    if (authMode === "bootstrap" && !secret.trim()) {
      onNotify("请先输入 X-Admin-Secret 管理员密钥。", "error");
      return;
    }
    if (authMode === "session" && !sessionToken) {
      onNotify("请先通过管理员账号登录会话。", "error");
      return;
    }
    if (!caps.canTemplates) {
      handleRbacActionError(
        new Error("403 FORBIDDEN"),
        "当前角色无权发布官方模板"
      );
      return;
    }
    if (!officialSlug.trim() || !officialName.trim() || !officialVersion.trim()) {
      onNotify("官方模板 Slug、展示名称与版本号不能为空。", "error");
      return;
    }
    if (!officialFile) {
      onNotify("请选择要发布的官方 .tplpkg / .tar.zst 模板包。", "error");
      return;
    }
    setBusyOfficialUpload(true);
    try {
      const validationBundle = await readTemplateValidationBundle(officialEvidence, officialVersion, "env_live");
      const resp = await adminUploadOfficialTemplate(
        apiBase, authMode === "session" && sessionToken ? sessionToken : currentCreds, {
          slug: officialSlug.trim(),
          name: officialName.trim(),
          profile: officialProfile,
          version: officialVersion.trim(),
          description: officialDescription.trim() || undefined,
          primary_category: officialPrimaryCategory,
          category: officialCategory,
          tags: officialTags.trim() || undefined,
          license: officialLicense.trim() || undefined,
          upstream_url: officialUpstreamUrl.trim() || undefined,
          validationBundle,
          data: officialFile,
        }
      );
      setOfficialFile(null);
      setOfficialEvidence(null);
      setOfficialFileKey((k) => k + 1);
      await loadAllAdminData(activeAuthContext(), true);
      if (onRefreshTemplates) {
        await onRefreshTemplates();
      }
      onNotify(
        `已发布官方免费系统模板 ${resp.template_id}（v${
          resp.latest_version || officialVersion.trim()
        }）。`,
        "success"
      );
    } catch (err) {
      handleRbacActionError(err, "发布官方系统模板失败");
    } finally {
      setBusyOfficialUpload(false);
    }
  };

  const handleTemplateReview = async (
    tplId: string,
    action: TemplateReviewAction
  ) => {
    try {
      await adminPost(`/v1/admin/templates/${encodeURIComponent(tplId)}/review`, {
        action,
        reason: reviewReason.trim() || undefined,
      });
      setReviewReason("");
      await loadAllAdminData(activeAuthContext(), true);
      if (onRefreshTemplates) {
        await onRefreshTemplates();
      }
      onNotify(`模板 ${tplId} 已执行审核动作：${action}`, "success");
    } catch (err) {
      handleRbacActionError(err, "模板审核操作失败");
    }
  };

  const handleTemplateUnsuspend = async (tplId: string) => {
    try {
      const reason = reviewReason.trim() || adminReason.trim() || undefined;
      if (authMode === "session") {
        await adminPost<AdminUnsuspendTemplateResp>(
          `/v1/admin/templates/${encodeURIComponent(tplId)}/unsuspend`,
          { reason }
        );
      } else {
        await adminUnsuspendTemplate(apiBase, currentCreds, tplId, reason);
      }
      setReviewReason("");
      await loadAllAdminData(activeAuthContext(), true);
      if (onRefreshTemplates) {
        await onRefreshTemplates();
      }
      onNotify(`模板 ${tplId} 已解封恢复（active），模板列表与审计日志已更新。`, "success");
    } catch (err) {
      handleRbacActionError(err, "模板解封恢复失败");
    }
  };

  const handleUserStatus = async (userId: string, nextStatus: "active" | "banned") => {
    if (!caps.canUsersBan) {
      handleRbacActionError(new Error("403 FORBIDDEN"), "仅 super_admin 可封禁/解封用户");
      return;
    }
    try {
      await adminPost(`/v1/admin/users/${encodeURIComponent(userId)}/status`, {
        status: nextStatus,
        reason: adminReason.trim() || undefined,
      });
      onNotify(`用户 ${userId} 状态已更新为 ${nextStatus}`, "success");
      await loadAllAdminData();
    } catch (err) {
      handleRbacActionError(err, "更新用户状态失败");
    }
  };

  const handleGrantDays = async (userId: string) => {
    const days = Math.max(1, Math.floor(grantDaysByUser[userId] ?? 30));
    try {
      await adminPost(
        `/v1/admin/users/${encodeURIComponent(userId)}/membership-grant`,
        {
          days,
          reason: adminReason.trim() || `管理员补偿 ${days} 天 Pro 会员`,
        }
      );
      onNotify(`已为用户 ${userId} 补偿 ${days} 天 Pro 会员权益。`, "success");
      await loadAllAdminData();
    } catch (err) {
      handleRbacActionError(err, "补偿会员天数失败");
    }
  };

  const handleOrderRefund = async (orderId: string) => {
    const reason = adminReason.trim() || "管理员执行原路退款与权益回收";
    try {
      let resp: AdminOrderRefundResp;
      if (authMode === "session" && sessionToken) {
        const rawResp = await fetch(
          `${normalizeApiBase(apiBase)}/v1/admin/orders/${encodeURIComponent(
            orderId.trim()
          )}/refund`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${sessionToken}`,
            },
            body: JSON.stringify({ reason }),
          }
        );
        const text = await rawResp.text();
        let data: Record<string, unknown> = {};
        if (text) {
          try {
            data = JSON.parse(text) as Record<string, unknown>;
          } catch {
            throw new Error(`HTTP ${rawResp.status}: ${text.slice(0, 200)}`);
          }
        }
        const channelStatus =
          typeof data.refund_channel_status === "string"
            ? data.refund_channel_status
            : null;
        if ((!rawResp.ok || data.ok === false) && channelStatus === "failed") {
          resp = {
            ok: false,
            order_id:
              typeof data.order_id === "string" ? data.order_id : orderId.trim(),
            refunded: Boolean(data.refunded),
            status: typeof data.status === "string" ? data.status : undefined,
            order_status:
              typeof data.order_status === "string"
                ? data.order_status
                : undefined,
            refund_request_id:
              typeof data.refund_request_id === "string"
                ? data.refund_request_id
                : null,
            refund_channel_status: "failed",
            refund_provider_id:
              typeof data.refund_provider_id === "string"
                ? data.refund_provider_id
                : null,
            error:
              typeof data.error === "string"
                ? data.error
                : `HTTP ${rawResp.status}`,
            code: typeof data.code === "string" ? data.code : undefined,
            http_status: rawResp.status,
          };
        } else if (!rawResp.ok || data.ok === false) {
          const errMsg =
            typeof data.error === "string" && data.error.trim()
              ? data.error
              : `HTTP ${rawResp.status}`;
          throw new Error(`${rawResp.status} ${errMsg}`);
        } else {
          resp = {
            ...(data as unknown as AdminOrderRefundResp),
            ok: true,
            order_id:
              typeof data.order_id === "string" ? data.order_id : orderId.trim(),
            http_status: rawResp.status,
          };
        }
      } else {
        resp = await adminRefundOrder(apiBase, currentCreds, orderId, reason);
      }
      const notice = describeAdminRefundOutcome(resp);
      try {
        await loadAllAdminData(activeAuthContext(), true);
      } catch {
        // Preserve the refund outcome notification even if background refresh fails.
      }
      onNotify(notice.message, notice.tone);
    } catch (err) {
      if (isRbacForbiddenError(err)) {
        handleRbacActionError(err, "无权执行订单退款");
        return;
      }
      const detail = err instanceof Error ? err.message : "订单退款操作失败";
      try {
        await loadAllAdminData(activeAuthContext(), true);
      } catch {
        // Ignore refresh error when reporting upstream failure.
      }
      onNotify(
        `上游支付渠道退款失败，订单保持原状态（用户权益未被改动）：${detail}`,
        "error"
      );
    }
  };

  const filteredUsers = users.filter((u) => {
    const q = userSearch.trim().toLowerCase();
    if (!q) return true;
    const uid = (u.user_id || u.id || "").toLowerCase();
    return u.email.toLowerCase().includes(q) || uid.includes(q);
  });

  const filteredOrders = orders.filter((o) => {
    if (orderStatusFilter === "all") return true;
    if (orderStatusFilter === "partially_refunded") {
      return (
        o.status === "partially_refunded" ||
        o.refund_channel_status === "partially_refunded"
      );
    }
    return o.status === orderStatusFilter;
  });

  const filteredAuditLogs = auditLogs.filter((log) => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return true;
    const logActor = (log.admin_actor || log.actor || "").toLowerCase();
    const logDetail = (log.detail_json || log.reason || log.detail || "").toLowerCase();
    return (
      log.action.toLowerCase().includes(q) ||
      logActor.includes(q) ||
      (log.target_id || "").toLowerCase().includes(q) ||
      logDetail.includes(q)
    );
  });

  const ovTotalUsers =
    overview?.users_total ?? overview?.total_users ?? overview?.users_count ?? users.length;
  const ovPaidMembers =
    overview?.active_paid_memberships ??
    overview?.active_paid_members ??
    overview?.paid_members_count ??
    users.filter((u) => u.is_paid_member).length;
  const ovTemplates =
    overview?.templates_total ??
    overview?.total_templates ??
    overview?.templates_count ??
    templates.length;
  const ovPendingTemplates =
    overview?.templates_pending ??
    overview?.pending_review_templates ??
    overview?.pending_templates_count ??
    templates.filter((t) =>
      ["pending", "pending_review"].includes(
        (t.review_status || t.status || "").toLowerCase()
      )
    ).length;
  const revenue = extractRevenueByCurrency(overview, orders);
  const extraCurrencies = Object.entries(revenue.byCurrency).filter(
    ([code, amount]) => code !== "USD" && code !== "CNY" && amount !== 0
  );
  const ovRelayBytes =
    overview?.total_relay_bytes_used ?? overview?.total_relay_used_bytes ?? 0;

  return (
    <section className="space-y-6 text-xs">
      {/* Admin Gate Header */}
      <div className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900 p-5 text-slate-100 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-5 w-5 text-amber-400" />
            <div>
              <h2 className="text-base font-bold text-white">
                官网管理员后台（Admin Console · RBAC & TOTP MFA）
              </h2>
              <p className="text-[11px] text-slate-400">
                所有高危运营操作（模板安检审核、封号/解封、天数补偿、原路原子退款）均携带操作人签名并写入不可篡改审计日志。
              </p>
            </div>
          </div>
          {unlocked && (
            <div className="flex flex-wrap items-center gap-2">
              {adminActor && (
                <span
                  data-testid="admin-identity-badge"
                  className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-[11px] font-semibold text-slate-100"
                >
                  {adminActor}
                </span>
              )}
              {adminRole && (
                <span
                  data-testid="admin-role-badge"
                  className="inline-flex items-center gap-1 rounded-full border border-indigo-400/40 bg-indigo-500/20 px-2.5 py-1 font-mono text-[11px] font-semibold text-indigo-200"
                >
                  {adminRole}
                </span>
              )}
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2.5 py-1 text-[11px] font-semibold text-emerald-300">
                <Unlock className="h-3 w-3" /> 已验证解锁
              </span>
              <button
                type="button"
                onClick={() => void handleLockConsole()}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-3 py-1.5 text-slate-200 hover:bg-slate-800"
              >
                <Lock className="h-3.5 w-3.5" /> 锁定后台
              </button>
            </div>
          )}
        </div>

        {/* Auth Mode Switcher (Session Login vs Bootstrap Secret) */}
        {!unlocked && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="admin-auth-mode-bootstrap"
              onClick={() => setAuthMode("bootstrap")}
              className={`rounded-lg px-3 py-1 text-[11px] font-semibold transition ${
                authMode === "bootstrap"
                  ? "bg-emerald-500 text-slate-950"
                  : "border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800"
              }`}
            >
              Bootstrap 引导密钥（root-admin）
            </button>
            <button
              type="button"
              data-testid="admin-auth-mode-session"
              onClick={() => setAuthMode("session")}
              className={`rounded-lg px-3 py-1 text-[11px] font-semibold transition ${
                authMode === "session"
                  ? "bg-emerald-500 text-slate-950"
                  : "border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800"
              }`}
            >
              管理员账号会话登录（RBAC 多角色）
            </button>
          </div>
        )}

        {authMode === "bootstrap" ? (
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
            <div className="relative">
              <KeyRound className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                type="password"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="X-Admin-Secret（必填）"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-8 pr-3 font-mono text-slate-100 placeholder:text-slate-500 focus:border-emerald-400 focus:outline-none"
              />
            </div>
            <input
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
              placeholder="X-Admin-Totp（可选 6 位 MFA 验证码）"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-500 focus:border-emerald-400 focus:outline-none"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void loadAllAdminData()}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
              {unlocked ? "同步最新后台数据" : "验证并进入管理后台"}
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-4">
            <input
              type="email"
              value={adminEmail}
              onChange={(e) => setAdminEmail(e.target.value)}
              placeholder="管理员邮箱 (Admin Email)"
              disabled={unlocked}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-500 focus:border-emerald-400 focus:outline-none disabled:opacity-60"
            />
            <input
              type="password"
              value={adminPassword}
              onChange={(e) => setAdminPassword(e.target.value)}
              placeholder={unlocked ? "会话已激活 (Bearer adm_...)" : "管理员密码 (Password)"}
              disabled={unlocked}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-500 focus:border-emerald-400 focus:outline-none disabled:opacity-60"
            />
            <input
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
              placeholder="TOTP 验证码（如账号已启用 MFA）"
              disabled={unlocked}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-slate-100 placeholder:text-slate-500 focus:border-emerald-400 focus:outline-none disabled:opacity-60"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void loadAllAdminData()}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
              {unlocked ? "同步最新后台数据" : "登录并进入管理后台"}
            </button>
          </div>
        )}
      </div>

      {rbacError && (
        <div
          data-testid="admin-rbac-error"
          className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-rose-800"
        >
          {rbacError}
        </div>
      )}

      {!unlocked ? (
        <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-10 text-center text-slate-600">
          {authMode === "bootstrap"
            ? "请在上方输入管理员密钥 X-Admin-Secret（以及服务端启用的可选 X-Admin-Totp）后解锁后台控制台。操作人身份由服务端通过 /v1/admin/auth/me 派生校验，凭据仅保存在当前内存。"
            : "请输入管理员账号邮箱与密码（以及可选 TOTP 验证码）登录管理会话（Bearer Token）。操作人身份与 RBAC 角色均由服务端派生，凭据仅保存在当前内存。"}
        </div>
      ) : (
        <>
          {/* Admin Sub-Navigation (RBAC Role-Gated) */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-3 shadow-sm">
            <div className="flex flex-wrap gap-1.5">
              {(
                [
                  { id: "overview" as const, label: "运营总览 KPI", icon: Activity, allowed: caps.canOverview },
                  {
                    id: "templates" as const,
                    label: `模板安全审核 (${templates.length})`,
                    icon: ShieldCheck,
                    allowed: caps.canTemplates,
                  },
                  {
                    id: "users" as const,
                    label: `用户与会员管理 (${users.length})`,
                    icon: Users,
                    allowed: caps.canUsersRead,
                  },
                  {
                    id: "orders" as const,
                    label: `订单与退款 (${orders.length})`,
                    icon: CreditCard,
                    allowed: caps.canOrders,
                  },
                  {
                    id: "audit" as const,
                    label: `审计日志 (${auditLogs.length})`,
                    icon: ClipboardList,
                    allowed: caps.canAuditLogs,
                  },
                ]
              )
                .filter((tab) => tab.allowed)
                .map((tab) => {
                  const Icon = tab.icon;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      data-testid={`admin-tab-${tab.id}`}
                      onClick={() => setActiveTab(tab.id)}
                      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold transition ${
                        activeTab === tab.id
                          ? "bg-slate-900 text-white"
                          : "text-slate-600 hover:bg-slate-100"
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5" />
                      {tab.label}
                    </button>
                  );
                })}
            </div>
            <div className="flex items-center gap-2">
              <span className="text-[11px] text-slate-500">统一审计原因：</span>
              <input
                value={adminReason}
                onChange={(e) => setAdminReason(e.target.value)}
                placeholder="填写封号/补偿/退款原因"
                className="w-48 rounded-lg border border-slate-200 px-2.5 py-1"
              />
            </div>
          </div>

          {/* 1. Overview KPIs */}
          {activeTab === "overview" && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4 md:grid-cols-4 lg:grid-cols-7">
                <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
                  <div className="text-[11px] text-slate-500">总注册用户</div>
                  <div className="mt-1 text-2xl font-bold text-slate-900">
                    {ovTotalUsers}
                  </div>
                </div>
                <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
                  <div className="text-[11px] text-slate-500">有效 Pro 付费会员</div>
                  <div className="mt-1 text-2xl font-bold text-emerald-700">
                    {ovPaidMembers}
                  </div>
                </div>
                <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
                  <div className="text-[11px] text-slate-500">云端模板总数</div>
                  <div className="mt-1 text-2xl font-bold text-slate-900">
                    {ovTemplates}
                  </div>
                </div>
                <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
                  <div className="text-[11px] text-slate-500">待审 / 拦截模板</div>
                  <div className="mt-1 text-2xl font-bold text-amber-600">
                    {ovPendingTemplates}
                  </div>
                </div>
                <div className="rounded-2xl border border-emerald-200 bg-emerald-50/40 p-4 shadow-sm">
                  <div className="text-[11px] text-slate-600">USD 实收 (Stripe)</div>
                  <div className="mt-1 text-2xl font-bold text-slate-900">
                    {formatMoney(revenue.usdCents, "USD")}
                  </div>
                  <div className="mt-0.5 text-[10px] text-slate-500">独立美元账本</div>
                </div>
                <div className="rounded-2xl border border-sky-200 bg-sky-50/40 p-4 shadow-sm">
                  <div className="text-[11px] text-slate-600">CNY 实收 (支付宝/微信)</div>
                  <div className="mt-1 text-2xl font-bold text-slate-900">
                    {formatMoney(revenue.cnyFen, "CNY")}
                  </div>
                  <div className="mt-0.5 text-[10px] text-slate-500">独立人民币账本</div>
                </div>
                <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
                  <div className="text-[11px] text-slate-500">累计中转流量</div>
                  <div className="mt-1 text-2xl font-bold text-slate-900">
                    {formatBytes(ovRelayBytes)}
                  </div>
                </div>
              </div>

              {extraCurrencies.length > 0 && (
                <div className="flex flex-wrap gap-2 rounded-xl border border-slate-200 bg-slate-50 px-4 py-2.5 text-[11px] text-slate-700">
                  <span className="font-semibold">其他币种分账：</span>
                  {extraCurrencies.map(([code, amount]) => (
                    <span
                      key={code}
                      className="rounded-full bg-white px-2.5 py-0.5 font-mono font-semibold text-slate-900 shadow-xs"
                    >
                      {code}: {formatMoney(amount, code)}
                    </span>
                  ))}
                </div>
              )}

              {overview && (
                <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-semibold text-slate-900">
                      云端控制面原始概览指标 (/v1/admin/overview)
                    </div>
                    <button
                      type="button"
                      data-testid="admin-reload-registry-btn"
                      onClick={() => {
                        const ctx = activeAuthContext();
                        const authArg = ctx.mode === "session" ? ctx.token ?? "" : ctx.creds;
                        void adminReloadRegistry(apiBase, authArg)
                          .then((res) => {
                            onNotify(
                              `已重载官网 Track-B 注册表签名缓存 (ETag: ${res.etag})`,
                              "success"
                            );
                            return loadAllAdminData(activeAuthContext(), true);
                          })
                          .catch((err) => {
                            onNotify(
                              err instanceof Error ? err.message : "重载 Track-B 缓存失败",
                              "error"
                            );
                          });
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-900 hover:bg-emerald-100"
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      重载 Track-B 注册表签名缓存
                    </button>
                  </div>
                  <pre className="max-h-72 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                    {JSON.stringify(overview, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}

          {/* 2. Official Template Publishing & Security Review Queue */}
          {activeTab === "templates" && caps.canTemplates && (
            <div className="space-y-4">
              {/* Official System Template Upload Form */}
              <div className="space-y-3 rounded-2xl border border-sky-200 bg-white p-5 shadow-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                      <UploadCloud className="h-4 w-4 text-sky-600" />
                      <span>发布官方免费系统模板 (.tplpkg)</span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-slate-500">
                      以官方系统身份直传 .tplpkg 并自动标记 is_official: true 与 free_public，立即供所有端侧免登录检索与 CDN 获取。
                    </p>
                  </div>
                  <span className="rounded-full bg-sky-100 px-2.5 py-0.5 text-[11px] font-semibold text-sky-800">
                    POST /v1/admin/templates/upload
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  <select
                    value={officialProfile}
                    onChange={(e) => setOfficialProfile(e.target.value)}
                    aria-label="官方模板领域 Profile"
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                  >
                    {TEMPLATE_PROFILES.map((p) => (
                      <option key={p} value={p}>
                        Profile：{p}
                      </option>
                    ))}
                  </select>
                  <select
                    value={officialPrimaryCategory}
                    onChange={(e) => {
                      const nextPrimary = e.target.value;
                      setOfficialPrimaryCategory(nextPrimary);
                      const subs = getPrimaryGroup(nextPrimary).subcategories;
                      if (!subs.some((s) => s.id === officialCategory)) {
                        setOfficialCategory(subs[0]?.id ?? "general");
                      }
                    }}
                    aria-label="官方模板一级分类"
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                  >
                    {TEMPLATE_CATEGORY_TAXONOMY.map((g) => (
                      <option key={g.id} value={g.id}>
                        一级：{g.label}
                      </option>
                    ))}
                  </select>
                  <select
                    value={officialCategory}
                    onChange={(e) => setOfficialCategory(e.target.value)}
                    aria-label="官方模板分类 Category"
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                  >
                    {getPrimaryGroup(officialPrimaryCategory).subcategories.map((c) => (
                      <option key={c.id} value={c.id}>
                        子类：{c.label}
                      </option>
                    ))}
                  </select>
                  <input
                    value={officialSlug}
                    onChange={(e) => setOfficialSlug(e.target.value)}
                    placeholder="模板 Slug (如 official-rag-kit)"
                    className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                  />
                  <input
                    value={officialName}
                    onChange={(e) => setOfficialName(e.target.value)}
                    placeholder="官方模板展示名称"
                    className="rounded-lg border border-slate-200 px-2.5 py-1.5"
                  />
                </div>

                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  <input
                    value={officialVersion}
                    onChange={(e) => setOfficialVersion(e.target.value)}
                    placeholder="版本号 (如 1.0.0)"
                    className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                  />
                  <input
                    value={officialTags}
                    onChange={(e) => setOfficialTags(e.target.value)}
                    placeholder="标签（逗号分隔，如 rag,nextjs,starter）"
                    className="rounded-lg border border-slate-200 px-2.5 py-1.5"
                  />
                  <input
                    value={officialLicense}
                    onChange={(e) => setOfficialLicense(e.target.value)}
                    placeholder="开源协议 (如 Apache-2.0 / MIT)"
                    className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                  />
                  <input
                    value={officialUpstreamUrl}
                    onChange={(e) => setOfficialUpstreamUrl(e.target.value)}
                    placeholder="上游仓库 URL (可选)"
                    className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                  />
                </div>

                <input
                  value={officialDescription}
                  onChange={(e) => setOfficialDescription(e.target.value)}
                  placeholder="官方模板详细描述（支持中文说明，自动安全编码请求头）"
                  className="w-full rounded-lg border border-slate-200 px-3 py-1.5"
                />

                <TemplateValidationFile
                  key={officialFileKey}
                  label="官方模板验证 JSON（L-C）"
                  onChange={setOfficialEvidence}
                />
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-sky-300 bg-sky-50/50 p-3">
                  <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-700">
                    <FileArchive className="h-4 w-4 text-sky-600" />
                    <span>
                      {officialFile
                        ? `${officialFile.name} (${formatBytes(officialFile.size)})`
                        : `选择官方 .tplpkg / .tar.zst 模板包（≤ ${TEMPLATE_PACKAGE_MAX_MIB} MiB）`}
                    </span>
                    <input
                      key={officialFileKey}
                      type="file"
                      accept=".tplpkg,.tar.zst"
                      onChange={handleOfficialFileChange}
                      className="sr-only"
                    />
                    <span className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-[11px] hover:bg-slate-100">
                      选择文件
                    </span>
                  </label>
                  <button
                    type="button"
                    disabled={busyOfficialUpload}
                    onClick={() => void handleOfficialUpload()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 px-4 py-1.5 font-semibold text-white hover:bg-sky-800 disabled:opacity-50"
                  >
                    <UploadCloud className="h-3.5 w-3.5" />
                    {busyOfficialUpload
                      ? "官方模板上传中..."
                      : "发布官方免费系统模板"}
                  </button>
                </div>
              </div>

              {/* Security Scan & Review Queue */}
              <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">
                      模板安全扫描与人工审核队列
                    </h3>
                    <p className="text-[11px] text-slate-500">
                      可查看 .tplpkg 自动安全扫描结果（security_scan_json），执行 Approve / Reject / Suspend。
                    </p>
                  </div>
                  <input
                    value={reviewReason}
                    onChange={(e) => setReviewReason(e.target.value)}
                    placeholder="可选审核意见 / 驳回或下架原因"
                    className="w-72 rounded-lg border border-slate-200 px-3 py-1.5"
                  />
                </div>

                {templates.length === 0 ? (
                  <p className="text-slate-500">暂无待审或已上架模板。</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full border-collapse text-left">
                      <thead>
                        <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                          <th className="py-2 pr-3 font-medium">模板 ID / Slug</th>
                          <th className="py-2 pr-3 font-medium">名称 & 作者</th>
                          <th className="py-2 pr-3 font-medium">可见性</th>
                          <th className="py-2 pr-3 font-medium">分发 / 审核状态</th>
                          <th className="py-2 pr-3 font-medium">安全扫描</th>
                          <th className="py-2 text-right font-medium">审核处置</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {templates.map((tpl) => {
                          const scan = parseSecurityScan(tpl.security_scan_json);
                          return (
                            <tr key={tpl.id} className="hover:bg-slate-50">
                              <td className="py-2.5 pr-3 font-mono">
                                <div className="font-semibold text-slate-900">
                                  {tpl.id}
                                </div>
                                <div className="text-[10px] text-slate-500">
                                  {tpl.slug} · v{tpl.latest_version}
                                </div>
                              </td>
                              <td className="py-2.5 pr-3">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-medium text-slate-900">
                                    {tpl.name}
                                  </span>
                                  {tpl.is_official && (
                                    <span className="rounded-full bg-sky-100 px-2 py-0.5 text-[10px] font-semibold text-sky-800">
                                      官方系统
                                    </span>
                                  )}
                                  {tpl.category && (
                                    <span className="rounded bg-violet-50 px-2 py-0.5 font-mono text-[10px] font-medium text-violet-700">
                                      {tpl.category}
                                    </span>
                                  )}
                                </div>
                                <div className="font-mono text-[10px] text-slate-500">
                                  {tpl.owner_email || tpl.owner_user_id}
                                  {tpl.license ? ` · ${tpl.license}` : ""}
                                </div>
                              </td>
                              <td className="py-2.5 pr-3">
                                <span className="rounded bg-slate-100 px-2 py-0.5 text-[10px] font-medium">
                                  {tpl.visibility}
                                </span>
                              </td>
                              <td className="py-2.5 pr-3">
                                <div className="flex flex-wrap gap-1">
                                  <span
                                    className={`rounded px-2 py-0.5 text-[10px] ${
                                      tpl.status === "suspended"
                                        ? "bg-rose-100 font-semibold text-rose-800"
                                        : "bg-slate-100"
                                    }`}
                                  >
                                    status: {tpl.status}
                                  </span>
                                  {tpl.review_status && (
                                    <span className="rounded bg-amber-50 px-2 py-0.5 text-[10px] font-semibold text-amber-800">
                                      review: {tpl.review_status}
                                    </span>
                                  )}
                                </div>
                                {(tpl.rejection_reason || tpl.review_reason) && (
                                  <div className="mt-1 text-[10px] text-rose-600">
                                    原因：{tpl.rejection_reason || tpl.review_reason}
                                  </div>
                                )}
                              </td>
                              <td className="py-2.5 pr-3">
                                {scan ? (
                                  <button
                                    type="button"
                                    onClick={() => setInspectScanTpl(tpl)}
                                    className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] font-medium ${
                                      scan.passed === false || scan.findings.length > 0
                                        ? "border-rose-200 bg-rose-50 text-rose-700"
                                        : "border-emerald-200 bg-emerald-50 text-emerald-700"
                                    }`}
                                  >
                                    <Eye className="h-3 w-3" />
                                    查看扫描报告
                                    {scan.findings.length > 0
                                      ? ` (${scan.findings.length} 项)`
                                      : ""}
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => setInspectScanTpl(tpl)}
                                    className="text-[11px] text-slate-500 underline"
                                  >
                                    详情
                                  </button>
                                )}
                              </td>
                              <td className="py-2.5 text-right">
                                <div className="inline-flex flex-wrap justify-end gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void handleTemplateReview(tpl.id, "approve")
                                    }
                                    className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                                  >
                                    <CheckCircle2 className="h-3 w-3" /> 通过
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void handleTemplateReview(tpl.id, "reject")
                                    }
                                    className="inline-flex items-center gap-1 rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-100"
                                  >
                                    <XCircle className="h-3 w-3" /> 驳回
                                  </button>
                                  {tpl.status === "suspended" ? (
                                    <button
                                      type="button"
                                      onClick={() => void handleTemplateUnsuspend(tpl.id)}
                                      className="inline-flex items-center gap-1 rounded-md bg-sky-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-sky-700"
                                    >
                                      <Unlock className="h-3 w-3" /> 解封恢复 (Unsuspend)
                                    </button>
                                  ) : (
                                    <button
                                      type="button"
                                      onClick={() =>
                                        void handleTemplateReview(tpl.id, "suspend")
                                      }
                                      className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                                    >
                                      <Ban className="h-3 w-3" /> 下架
                                    </button>
                                  )}
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* 3. Users Management */}
          {activeTab === "users" && caps.canUsersRead && (
            <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900">
                  用户状态管控（封禁/解封）与 Pro 会员天数补偿
                </h3>
                <input
                  value={userSearch}
                  onChange={(e) => setUserSearch(e.target.value)}
                  placeholder="搜索用户邮箱或 usr_ ID"
                  className="w-64 rounded-lg border border-slate-200 px-3 py-1.5"
                />
              </div>

              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                      <th className="py-2 pr-3 font-medium">用户</th>
                      <th className="py-2 pr-3 font-medium">账号状态</th>
                      <th className="py-2 pr-3 font-medium">会员到期</th>
                      <th className="py-2 pr-3 font-medium">中转余额</th>
                      <th className="py-2 text-right font-medium">封禁 / 天数补偿</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredUsers.map((u) => {
                      const uid = u.user_id || u.id || "";
                      const isBanned = u.status === "banned";
                      return (
                        <tr key={uid || u.email} className="hover:bg-slate-50">
                          <td className="py-2.5 pr-3">
                            <div className="font-semibold text-slate-900">
                              {u.email}
                            </div>
                            <div className="font-mono text-[10px] text-slate-500">
                              {uid}
                              {u.email_verified ? " · 邮箱已验" : ""}
                            </div>
                          </td>
                          <td className="py-2.5 pr-3">
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                isBanned
                                  ? "bg-rose-100 text-rose-700"
                                  : "bg-emerald-50 text-emerald-700"
                              }`}
                            >
                              {u.status || "active"}
                            </span>
                          </td>
                          <td className="py-2.5 pr-3">
                            {u.is_paid_member ? (
                              <span className="font-medium text-emerald-700">
                                Pro ·{" "}
                                {u.membership_expires_at
                                  ? new Date(
                                      u.membership_expires_at
                                    ).toLocaleDateString()
                                  : "有效"}
                              </span>
                            ) : (
                              <span className="text-slate-500">免费用户</span>
                            )}
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-slate-700">
                            <div>
                              {formatBytes(
                                u.relay_remaining_bytes ??
                                  (u.relay_included_bytes ?? 0) +
                                    (u.relay_topup_bytes ?? 0)
                              )}
                            </div>
                            {u.relay_total_used_bytes !== undefined && (
                              <div className="text-[10px] text-slate-400">
                                已用 {formatBytes(u.relay_total_used_bytes)}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 text-right">
                            <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                              <input
                                type="number"
                                min={1}
                                max={3650}
                                value={grantDaysByUser[uid] ?? 30}
                                onChange={(e) =>
                                  setGrantDaysByUser((prev) => ({
                                    ...prev,
                                    [uid]: Number(e.target.value) || 30,
                                  }))
                                }
                                className="w-16 rounded-md border border-slate-200 px-2 py-1 font-mono"
                              />
                              <button
                                type="button"
                                onClick={() => void handleGrantDays(uid)}
                                className="rounded-md bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800"
                              >
                                赠送天数
                              </button>
                              {caps.canUsersBan &&
                                (isBanned ? (
                                  <button
                                    type="button"
                                    onClick={() => void handleUserStatus(uid, "active")}
                                    className="rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-medium text-emerald-700 hover:bg-emerald-100"
                                  >
                                    解除封禁
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => void handleUserStatus(uid, "banned")}
                                    className="rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                                  >
                                    封禁账号
                                  </button>
                                ))}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 4. Orders & Atomic Refund */}
          {activeTab === "orders" && caps.canOrders && (
            <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900">
                  全站订单与原路原子退款（退款同步回收会员/流量配额）
                </h3>
                <select
                  value={orderStatusFilter}
                  onChange={(e) => setOrderStatusFilter(e.target.value)}
                  className="rounded-lg border border-slate-200 bg-white px-3 py-1.5"
                >
                  <option value="all">全部订单状态</option>
                  <option value="paid">已支付 (paid)</option>
                  <option value="pending">待支付 (pending)</option>
                  <option value="partially_refunded">部分退款 (partially_refunded)</option>
                  <option value="refund_pending">渠道退款中 (refund_pending)</option>
                  <option value="refunded">已退款 (refunded)</option>
                </select>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                      <th className="py-2 pr-3 font-medium">订单号</th>
                      <th className="py-2 pr-3 font-medium">用户</th>
                      <th className="py-2 pr-3 font-medium">SKU / 通道</th>
                      <th className="py-2 pr-3 font-medium">金额</th>
                      <th className="py-2 pr-3 font-medium">状态</th>
                      <th className="py-2 text-right font-medium">原子退款</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredOrders.map((ord) => (
                      <tr key={ord.order_id} className="hover:bg-slate-50">
                        <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900">
                          {ord.order_id}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600">
                          {ord.email || ord.user_email || ord.user_id || "-"}
                        </td>
                        <td className="py-2.5 pr-3">
                          <div className="font-medium text-slate-900">{ord.sku}</div>
                          <div className="text-[10px] text-slate-500">
                            {ord.provider || "default"} ·{" "}
                            {new Date(ord.created_at).toLocaleString()}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                            <span>{formatMoney(ord.amount_cents, ord.currency)}</span>
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-600">
                              {(ord.currency || "USD").toUpperCase()}
                            </span>
                          </div>
                          {(ord.refunded_amount_cents ?? 0) > 0 && (
                            <div className="mt-0.5 text-[10px] font-medium text-rose-700">
                              已退 {formatMoney(ord.refunded_amount_cents, ord.currency)}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 pr-3">
                          <div className="flex flex-wrap items-center gap-1">
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                ord.status === "paid"
                                  ? "bg-emerald-50 text-emerald-700"
                                  : ord.status === "partially_refunded"
                                  ? "bg-orange-50 text-orange-800 border border-orange-200"
                                  : ord.status === "refund_pending"
                                  ? "bg-sky-100 text-sky-800"
                                  : ord.status === "refunded"
                                  ? "bg-rose-50 text-rose-700"
                                  : "bg-amber-50 text-amber-700"
                              }`}
                            >
                              {ord.status}
                            </span>
                            {ord.refund_channel_status && (
                              <span
                                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                  ord.refund_channel_status === "succeeded"
                                    ? "bg-emerald-100 text-emerald-800"
                                    : ord.refund_channel_status === "partially_refunded"
                                    ? "bg-orange-100 text-orange-800"
                                    : ord.refund_channel_status === "pending"
                                    ? "bg-amber-100 text-amber-800"
                                    : ord.refund_channel_status === "sandbox_ledger_only"
                                    ? "bg-violet-100 text-violet-800"
                                    : ord.refund_channel_status === "failed"
                                    ? "bg-rose-100 text-rose-800"
                                    : "bg-slate-100 text-slate-700"
                                }`}
                              >
                                {ord.refund_channel_status === "partially_refunded"
                                  ? "部分退款 · partially_refunded"
                                  : ord.refund_channel_status === "sandbox_ledger_only"
                                  ? "沙箱账本 · sandbox_ledger_only"
                                  : `渠道: ${ord.refund_channel_status}`}
                              </span>
                            )}
                          </div>
                          {(ord.provider_trade_no || ord.refund_provider_id) && (
                            <div className="mt-1 font-mono text-[10px] text-slate-400">
                              {ord.provider_trade_no ? `trade:${ord.provider_trade_no}` : ""}
                              {ord.provider_trade_no && ord.refund_provider_id ? " · " : ""}
                              {ord.refund_provider_id ? `refund:${ord.refund_provider_id}` : ""}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 text-right">
                          {ord.status === "refunded" ? (
                            <span className="text-[11px] text-slate-400">
                              {ord.refund_channel_status === "sandbox_ledger_only"
                                ? "已退（沙箱账本）"
                                : "已退款"}
                            </span>
                          ) : ord.status === "refund_pending" ? (
                            <button
                              type="button"
                              onClick={() => void handleOrderRefund(ord.order_id)}
                              className="inline-flex items-center gap-1 rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-100"
                            >
                              <RotateCcw className="h-3 w-3" /> 重试渠道退款
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => void handleOrderRefund(ord.order_id)}
                              className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                            >
                              <RotateCcw className="h-3 w-3" />{" "}
                              {ord.refund_channel_status === "failed"
                                ? "重试原子退款"
                                : ord.refund_channel_status === "partially_refunded" ||
                                  ord.status === "partially_refunded"
                                ? "退还余款"
                                : "原子退款"}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 5. Audit Logs Viewer */}
          {activeTab === "audit" && caps.canAuditLogs && (
            <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900">
                  不可篡改管理员审计日志 (/v1/admin/audit-logs)
                </h3>
                <input
                  value={auditSearch}
                  onChange={(e) => setAuditSearch(e.target.value)}
                  placeholder="过滤操作人 / 动作 / 目标 ID"
                  className="w-64 rounded-lg border border-slate-200 px-3 py-1.5"
                />
              </div>

              {filteredAuditLogs.length === 0 ? (
                <p className="text-slate-500">暂无匹配的审计日志记录。</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left">
                    <thead>
                      <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                        <th className="py-2 pr-3 font-medium">时间</th>
                        <th className="py-2 pr-3 font-medium">操作人 (Actor)</th>
                        <th className="py-2 pr-3 font-medium">动作</th>
                        <th className="py-2 pr-3 font-medium">目标对象</th>
                        <th className="py-2 font-medium">原因 / 详情</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {filteredAuditLogs.map((log, idx) => (
                        <tr
                          key={String(log.id ?? `${log.created_at}-${idx}`)}
                          className="hover:bg-slate-50"
                        >
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-500">
                            {new Date(log.created_at).toLocaleString()}
                          </td>
                          <td className="py-2 pr-3 font-mono font-medium text-slate-800">
                            {log.admin_actor || log.actor || "admin"}
                          </td>
                          <td className="py-2 pr-3">
                            <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-800">
                              {log.action}
                            </span>
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-700">
                            {log.target_type ? `${log.target_type}:` : ""}
                            {log.target_id || "-"}
                          </td>
                          <td className="py-2 font-mono text-[11px] text-slate-600">
                            {log.detail_json ||
                              log.reason ||
                              log.detail ||
                              (log.metadata_json
                                ? JSON.stringify(log.metadata_json)
                                : "-")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </>
      )}

      {/* Security Scan JSON Inspector Modal */}
      {inspectScanTpl && (
        <div
          className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/60 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="模板安全扫描报告详情"
        >
          <div className="flex max-h-[85vh] w-full max-w-2xl flex-col rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl">
            <div className="flex items-start justify-between border-b border-slate-200 pb-3">
              <div>
                <div className="font-mono text-[11px] text-slate-500">
                  {inspectScanTpl.id} · {inspectScanTpl.slug}
                </div>
                <h3 className="text-base font-bold text-slate-900">
                  模板安全扫描报告（{inspectScanTpl.name}）
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setInspectScanTpl(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 flex-1 space-y-3 overflow-y-auto">
              <div className="grid grid-cols-2 gap-2 rounded-xl bg-slate-50 p-3 text-[11px]">
                <div>
                  <span className="text-slate-500">SHA256：</span>
                  <span className="break-all font-mono">
                    {inspectScanTpl.package_sha256 || "未记录"}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500">包体积：</span>
                  <span className="font-mono">
                    {formatBytes(inspectScanTpl.package_size_bytes)}
                  </span>
                </div>
              </div>

              {(() => {
                const parsed = parseSecurityScan(inspectScanTpl.security_scan_json);
                if (!parsed) {
                  return (
                    <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-slate-600">
                      该模板暂无 security_scan_json 自动扫描明细（可能由早期 Base64 接口上传）。
                    </div>
                  );
                }
                return (
                  <div className="space-y-3">
                    <div className="flex flex-wrap gap-2 text-[11px]">
                      {parsed.isZstdArchive !== undefined && (
                        <span className="rounded-md bg-slate-100 px-2.5 py-1 font-mono">
                          ZSTD 归档：{parsed.isZstdArchive ? "是" : "否"}
                        </span>
                      )}
                      {parsed.entryCount !== undefined && (
                        <span className="rounded-md bg-slate-100 px-2.5 py-1 font-mono">
                          条目数：{parsed.entryCount}
                        </span>
                      )}
                      {parsed.totalUncompressedBytes !== undefined && (
                        <span className="rounded-md bg-slate-100 px-2.5 py-1 font-mono">
                          解压体积：{formatBytes(parsed.totalUncompressedBytes)}
                        </span>
                      )}
                      {parsed.flaggedForReview !== undefined && (
                        <span
                          className={`rounded-md px-2.5 py-1 font-semibold ${
                            parsed.flaggedForReview
                              ? "bg-amber-100 text-amber-800"
                              : "bg-emerald-100 text-emerald-800"
                          }`}
                        >
                          {parsed.flaggedForReview ? "已标记人工复核" : "安全扫描通过"}
                        </span>
                      )}
                    </div>
                    {parsed.findings.length > 0 && (
                      <div className="rounded-xl border border-rose-200 bg-rose-50 p-3 text-rose-900">
                        <div className="font-semibold">安全扫描告警条目：</div>
                        <ul className="mt-1 list-disc space-y-1 pl-4">
                          {parsed.findings.map((f, idx) => (
                            <li key={idx} className="font-mono text-[11px]">
                              {f}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                    <pre className="overflow-auto rounded-xl bg-slate-950 p-4 font-mono text-[11px] text-emerald-300">
                      {parsed.rawPretty}
                    </pre>
                  </div>
                );
              })()}
            </div>

            <div className="mt-4 flex justify-end gap-2 border-t border-slate-200 pt-3">
              <button
                type="button"
                onClick={() => {
                  void handleTemplateReview(inspectScanTpl.id, "approve");
                  setInspectScanTpl(null);
                }}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-700"
              >
                审核通过
              </button>
              {inspectScanTpl.status === "suspended" ? (
                <button
                  type="button"
                  onClick={() => {
                    void handleTemplateUnsuspend(inspectScanTpl.id);
                    setInspectScanTpl(null);
                  }}
                  className="rounded-lg bg-sky-600 px-3 py-1.5 font-semibold text-white hover:bg-sky-700"
                >
                  解封恢复 (Unsuspend)
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    void handleTemplateReview(inspectScanTpl.id, "suspend");
                    setInspectScanTpl(null);
                  }}
                  className="rounded-lg bg-rose-600 px-3 py-1.5 font-semibold text-white hover:bg-rose-700"
                >
                  立即下架
                </button>
              )}
              <button
                type="button"
                onClick={() => setInspectScanTpl(null)}
                className="rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
