export const DEFAULT_CLOUD_API =
  (typeof import.meta !== "undefined" && import.meta.env?.VITE_CLOUD_API_URL) ||
  "http://127.0.0.1:8787";

export type PaymentProvider = "stripe" | "alipay" | "wechat_pay" | "sandbox";
export type BillingSku = "membership_annual_15usd" | "relay_topup_1tb_3usd";
export type BillingCurrency = "USD" | "CNY" | (string & {});
export type BillingOrderStatus =
  | "pending"
  | "paid"
  | "refund_pending"
  | "partially_refunded"
  | "refunded"
  | (string & {});
export type RefundChannelStatus =
  | "succeeded"
  | "pending"
  | "failed"
  | "sandbox_ledger_only"
  | "partially_refunded"
  | (string & {});
export type TemplateVisibility = "free_public" | "designated_paid" | "org";
export type TemplateReviewAction = "approve" | "reject" | "suspend";

export const TEMPLATE_PACKAGE_MAX_MIB = 64;
export const TEMPLATE_PACKAGE_MAX_BYTES = TEMPLATE_PACKAGE_MAX_MIB * 1024 * 1024;

export const TEMPLATE_PROFILES = [
  "web",
  "script",
  "ai-llm",
  "monorepo",
  "app",
  "hardware",
] as const;

export const TEMPLATE_CATEGORIES = [
  "cms",
  "fullstack",
  "docs-blog",
  "admin-saas",
  "automation",
  "data-etl",
  "rag",
  "mcp-agent",
  "fullstack-monorepo",
  "commerce-cms",
  "mobile-cross",
  "desktop-app",
  "embedded-esp32",
  "iot-logger",
] as const;

export interface PortalTemplateItem {
  id: string;
  owner_user_id: string;
  slug: string;
  name: string;
  profile: string;
  visibility: string;
  latest_version: string;
  status: string;
  is_official?: boolean;
  primary_category?: string;
  category?: string;
  tags?: string[];
  license?: string;
  upstream_url?: string;
  review_status?: string;
  review_reason?: string | null;
  package_sha256?: string;
  package_size_bytes?: number;
  security_scan_json?: unknown;
  description: string;
  created_at: string;
}

export interface PortalMe {
  ok?: boolean;
  user_id: string;
  email: string;
  email_verified?: boolean;
  status?: string;
  is_paid_member: boolean;
  membership_expires_at: string | null;
  published_templates_count: number;
  published_templates_limit: number;
  shared_projects_count: number;
  shared_projects_limit: number;
  max_members_per_project: number;
  relay_included_bytes?: number;
  relay_topup_bytes?: number;
  relay_remaining_bytes?: number;
  relay_total_used_bytes?: number;
  relay_included_gb: number;
  relay_topup_gb: number;
  relay_remaining_gb: number;
  relay_max_mbps: number;
}

export interface PortalSessionItem {
  device_id: string;
  created_at: string;
  expires_at: string;
  last_seen_at?: string | null;
  is_current?: boolean;
}

export interface AccountExportProfile {
  id: string;
  email: string;
  email_verified: boolean;
  status: string;
  role: string;
  created_at: string;
}

export interface AccountExportData {
  ok: boolean;
  exported_at: string;
  profile: AccountExportProfile;
  sessions: Array<{
    device_id: string;
    created_at: string;
    expires_at: string;
  }>;
  membership: {
    status: string;
    expires_at: string;
    updated_at: string;
  } | null;
  membership_grants: Array<{
    grant_id: string;
    order_id: string | null;
    days: number;
    included_bytes: number;
    included_remaining_bytes: number;
    status: string;
    granted_at: string;
    revoked_at: string | null;
  }>;
  relay_quota: {
    included_remaining_bytes: number;
    topup_remaining_bytes: number;
    total_used_bytes: number;
    updated_at: string;
  } | null;
  topup_batches: Array<{
    batch_id: string;
    order_id: string | null;
    initial_bytes: number;
    remaining_bytes: number;
    consumed_bytes: number;
    status: string;
    created_at: string;
    revoked_at: string | null;
  }>;
  billing_orders: Array<{
    order_id: string;
    sku: string;
    amount_cents: number;
    currency: string;
    refunded_amount_cents: number;
    status: string;
    provider: string;
    created_at: string;
    paid_at: string | null;
    refunded_at: string | null;
    provider_trade_no: string | null;
    refund_channel_status: string | null;
  }>;
  owned_templates: Array<{
    id: string;
    slug: string;
    name: string;
    profile: string;
    visibility: string;
    latest_version: string;
    status: string;
    created_at: string;
  }>;
  shared_projects: Array<{
    shared_project_id: string;
    name: string;
    owner_user_id: string;
    role: string;
    node_id: string;
    last_seen_at: string | null;
  }>;
}

export interface AccountDeleteResponse {
  ok: boolean;
  deleted: boolean;
  user_id: string;
}

export interface AuthResponse {
  ok: boolean;
  user_id: string;
  email: string;
  access_token: string;
  deeplink_url: string;
  email_verified?: boolean;
}

export interface AuthLogoutResp {
  ok: boolean;
  logged_out: boolean;
  revoked?: boolean;
  device_id?: string | null;
}

export interface DesktopCodeReq {
  code_challenge?: string;
  code_challenge_method?: "S256";
  manual_mode?: boolean;
  device_name?: string;
}

export interface DesktopCodeResp {
  ok: boolean;
  code: string;
  expires_in_secs: number;
  expires_at: string;
  manual_mode: boolean;
}

export interface DesktopConnectRequest {
  callbackUrl: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  deviceName?: string;
}

export interface EmailVerifyRequestResp {
  ok: boolean;
  message?: string;
  verify_token?: string;
  token?: string;
  expires_at?: string;
}

export interface PasswordResetRequestResp {
  ok: boolean;
  message?: string;
  reset_token?: string;
  token?: string;
  expires_at?: string;
}

export interface CheckoutResponse {
  ok: boolean;
  order_id: string;
  sku: string;
  amount_cents: number;
  currency: BillingCurrency;
  provider_hint: string;
  provider?: string;
  checkout_url?: string | null;
  qr_code_url?: string | null;
  status?: BillingOrderStatus;
  expires_at?: string | null;
}

export interface BillingOrderItem {
  order_id: string;
  user_id?: string;
  user_email?: string;
  sku: string;
  amount_cents: number;
  currency: BillingCurrency;
  refunded_amount_cents: number;
  provider?: string | null;
  status: BillingOrderStatus;
  created_at: string;
  paid_at?: string | null;
  refunded_at?: string | null;
  refund_reason?: string | null;
  checkout_url?: string | null;
  qr_code_url?: string | null;
  provider_trade_no?: string | null;
  refund_request_id?: string | null;
  refund_channel_status?: RefundChannelStatus | null;
  refund_provider_id?: string | null;
}

export interface BillingReceipt {
  receipt_id?: string;
  receipt_no?: string;
  receipt_number?: string;
  order_id: string;
  user_id?: string;
  email?: string;
  user_email?: string;
  sku: string;
  sku_label?: string;
  description?: string;
  amount_cents: number;
  currency?: BillingCurrency;
  refunded_amount_cents?: number;
  provider?: string | null;
  status: BillingOrderStatus;
  issued_at?: string;
  created_at?: string;
  paid_at?: string | null;
  refunded_at?: string | null;
  refund_channel_status?: RefundChannelStatus | null;
  refund_provider_id?: string | null;
  merchant_name?: string;
  note?: string;
}

export interface PortalSharedProject {
  shared_project_id: string;
  owner_user_id: string;
  name: string;
  created_at: string;
  my_role: string;
  member_count?: number;
  org_id?: string | null;
}

export interface PortalOrgItem {
  org_id: string;
  slug: string;
  name: string;
  owner_user_id: string;
  my_role: string;
  created_at: string;
  member_count: number;
}

export interface PortalOrgMember {
  user_id: string;
  email?: string;
  role: string;
  joined_at?: string;
}

export interface PortalOrgInvitation {
  invitation_id: string;
  org_id: string;
  org_name: string;
  inviter_user_id: string;
  inviter_email?: string;
  role: string;
  status: string;
  expires_at: string;
  created_at: string;
}

export interface PortalOrgSkill {
  skill_id: string;
  slug: string;
  name: string;
  description?: string;
  version: string;
  package_sha256: string;
  signature_b64?: string;
  publisher_user_id?: string;
  created_at?: string;
}

export interface PortalOrgEnvBinding {
  binding_id: string;
  name: string;
  env_type: string;
  connection_hint?: string;
  keyring_key_names?: string[];
  created_by?: string;
  created_at?: string;
}

export interface PortalOrgRemoteTarget {
  target_id: string;
  name: string;
  host_hint?: string;
  broker_endpoint?: string;
  notes?: string;
  created_by?: string;
  created_at?: string;
}

export interface SharedProjectMemberItem {
  user_id: string;
  email?: string;
  role: string;
  node_id?: string;
  last_seen_at?: string | null;
}

export interface SharedProjectMembersResp {
  ok?: boolean;
  shared_project_id?: string;
  members: SharedProjectMemberItem[];
}

export interface RemoveSharedProjectMemberResp {
  ok: boolean;
  shared_project_id?: string;
  removed_user_id?: string;
  user_id?: string;
}

export type SharedProjectInvitationStatus =
  | "pending"
  | "accepted"
  | "declined"
  | "revoked"
  | "expired"
  | (string & {});

export interface SharedProjectInvitationItem {
  invitation_id: string;
  shared_project_id: string;
  project_name: string;
  inviter_user_id: string;
  inviter_email?: string;
  invitee_user_id: string;
  invitee_email: string;
  status: SharedProjectInvitationStatus;
  expires_at: string;
  created_at: string;
  responded_at?: string | null;
}

export interface CreateInvitationResp {
  ok: boolean;
  accepted: boolean;
  status: string;
  shared_project_id: string;
  message: string;
}

export interface AcceptInvitationResp {
  ok: boolean;
  invitation_id: string;
  shared_project_id: string;
  member_user_id: string;
  role: string;
  key_epoch: number;
}

export interface DeclineInvitationResp {
  ok: boolean;
  invitation_id: string;
  shared_project_id: string;
  status: string;
}

export interface AcquireTemplateResp {
  ok: boolean;
  template_id: string;
  version: string;
  is_official?: boolean;
  owner_id?: string;
  visibility?: string;
  package_sha256: string;
  package_signature_b64?: string;
  registry_public_key_b64?: string;
  expires_at: number;
  download_url: string;
}

export interface PublishTemplateResp {
  ok: boolean;
  template_id: string;
  visibility: string;
  latest_version: string;
  is_official?: boolean;
  primary_category?: string;
  category?: string;
  package_sha256?: string;
  review_status?: string;
  security_scan_json?: unknown;
}

export interface PublishTemplateVersionResp {
  ok: boolean;
  template_id: string;
  version?: string;
  latest_version?: string;
  package_sha256?: string;
  review_status?: string;
  status?: string;
  security_scan_json?: unknown;
}

export interface UploadBinaryTemplateParams {
  slug: string;
  name: string;
  profile: string;
  visibility: string;
  version: string;
  description?: string;
  primary_category?: string;
  category?: string;
  tags?: string[] | string;
  license?: string;
  upstream_url?: string;
  org_id?: string;
  validationBundle?: Record<string, unknown>;
  data: File | ArrayBuffer | Uint8Array;
}

export interface AdminCredentials {
  secret: string;
  totp?: string;
  actor?: string;
}

export interface AdminOverviewData {
  users_total?: number;
  users_active?: number;
  users_banned?: number;
  active_paid_memberships?: number;
  templates_total?: number;
  templates_pending?: number;
  templates_active?: number;
  templates_suspended?: number;
  orders_total?: number;
  orders_paid?: number;
  orders_refunded?: number;
  total_relay_bytes_used?: number;
  total_users?: number;
  users_count?: number;
  active_paid_members?: number;
  paid_members_count?: number;
  total_templates?: number;
  templates_count?: number;
  pending_review_templates?: number;
  pending_templates_count?: number;
  total_orders?: number;
  paid_orders_count?: number;
  revenue_cents?: number;
  total_revenue_cents?: number;
  total_revenue_usd_cents?: number;
  total_revenue_cny_fen?: number;
  revenue_by_currency?: Record<string, number>;
  total_shared_projects?: number;
  shared_projects_count?: number;
  total_relay_used_bytes?: number;
  [key: string]: unknown;
}

export interface AdminOverviewResponse extends AdminOverviewData {
  ok?: boolean;
  total_revenue_usd_cents: number;
  total_revenue_cny_fen: number;
  revenue_by_currency: Record<string, number>;
  overview?: AdminOverviewData;
  stats?: AdminOverviewData;
}

export interface AdminTemplateItem extends PortalTemplateItem {
  owner_email?: string;
  rejection_reason?: string | null;
  reviewed_by?: string | null;
  reviewed_at?: string | null;
}

export interface AdminUserItem {
  id?: string;
  user_id?: string;
  email: string;
  status?: string;
  role?: string;
  email_verified?: boolean;
  membership_status?: string | null;
  is_paid_member: boolean;
  membership_expires_at?: string | null;
  published_templates_count?: number;
  shared_projects_count?: number;
  relay_included_bytes?: number;
  relay_topup_bytes?: number;
  relay_remaining_bytes?: number;
  relay_total_used_bytes?: number;
  created_at: string;
}

export interface AdminOrderItem extends BillingOrderItem {
  email?: string;
}

export interface AdminOrderRefundResp {
  ok: boolean;
  order_id: string;
  refunded?: boolean;
  status?: BillingOrderStatus;
  order_status?: BillingOrderStatus;
  currency?: BillingCurrency;
  refunded_amount_cents?: number;
  refund_request_id?: string | null;
  refund_channel_status?: RefundChannelStatus | null;
  refund_provider_id?: string | null;
  action?: string;
  error?: string;
  code?: string;
  http_status?: number;
}

export type RefundOrderResponse = AdminOrderRefundResp;

export interface AdminRefundOutcomeNotice {
  tone: "success" | "error" | "info";
  message: string;
}

export interface AdminUnsuspendTemplateResp {
  ok: boolean;
  template_id: string;
  status: string;
  review_status?: string;
}

export interface AdminAuditLogItem {
  id?: string | number;
  admin_actor?: string;
  actor?: string;
  action: string;
  target_type?: string;
  target_id?: string;
  detail_json?: string;
  reason?: string | null;
  detail?: string | null;
  metadata_json?: unknown;
  created_at: string;
}

export function normalizeApiBase(apiBase: string): string {
  return apiBase.trim().replace(/\/+$/, "");
}

/**
 * Resolves both absolute S3/R2 presigned URLs (`https://...`) and relative `/v1/cdn/...` paths.
 */
export function resolveDownloadUrl(apiBase: string, downloadUrl: string): string {
  const trimmed = downloadUrl.trim();
  if (!trimmed) {
    return "";
  }
  if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith("//")) {
    return trimmed;
  }
  const base = normalizeApiBase(apiBase);
  if (!base) {
    return trimmed;
  }
  return trimmed.startsWith("/") ? `${base}${trimmed}` : `${base}/${trimmed}`;
}

export function buildEffectiveDeeplink(
  rawDeeplink: string | null | undefined,
  apiBase: string,
  email?: string,
  token?: string
): string | null {
  const cleanBase = normalizeApiBase(apiBase);
  const raw = rawDeeplink?.trim() ?? "";
  if (raw) {
    if (/[?&]api_url=/.test(raw) || !cleanBase) {
      return raw;
    }
    const sep = raw.includes("?") ? "&" : "?";
    return `${raw}${sep}api_url=${encodeURIComponent(cleanBase)}`;
  }
  if (email && token) {
    const baseLink = `wpmmcc-dev://auth/callback?email=${encodeURIComponent(
      email
    )}&token=${encodeURIComponent(token)}`;
    return cleanBase
      ? `${baseLink}&api_url=${encodeURIComponent(cleanBase)}`
      : baseLink;
  }
  return null;
}

export function formatMoney(amountMinor: number, currency?: string): string {
  const code = (currency || "USD").trim().toUpperCase();
  const safeMinor = Number.isFinite(amountMinor) ? amountMinor : 0;
  const major = (safeMinor / 100).toFixed(2);
  if (code === "CNY" || code === "RMB") {
    return `¥${major}`;
  }
  if (code === "USD" || !code) {
    return `$${major}`;
  }
  return `${code} ${major}`;
}

export function formatCurrencyCents(cents: number, currency?: string): string {
  return formatMoney(cents, currency);
}

export interface SeparatedRevenue {
  usdCents: number;
  cnyFen: number;
  byCurrency: Record<string, number>;
}

/**
 * Extracts per-currency paid revenue without ever summing USD cents and CNY fen together.
 */
export function extractRevenueByCurrency(
  overview?: AdminOverviewData | null,
  orders: Array<
    Pick<BillingOrderItem, "status" | "amount_cents" | "currency"> & {
      refunded_amount_cents?: number;
    }
  > = []
): SeparatedRevenue {
  const byCurrency: Record<string, number> = { USD: 0, CNY: 0 };
  if (
    overview?.revenue_by_currency &&
    typeof overview.revenue_by_currency === "object"
  ) {
    for (const [rawCode, val] of Object.entries(overview.revenue_by_currency)) {
      const code = rawCode.trim().toUpperCase();
      if (code && typeof val === "number" && Number.isFinite(val)) {
        byCurrency[code] = val;
      }
    }
  } else if (
    typeof overview?.total_revenue_usd_cents === "number" ||
    typeof overview?.total_revenue_cny_fen === "number"
  ) {
    if (typeof overview.total_revenue_usd_cents === "number") {
      byCurrency.USD = overview.total_revenue_usd_cents;
    }
    if (typeof overview.total_revenue_cny_fen === "number") {
      byCurrency.CNY = overview.total_revenue_cny_fen;
    }
  } else if (orders.length > 0) {
    for (const ord of orders) {
      if (ord.status !== "paid" && ord.status !== "partially_refunded") {
        continue;
      }
      const code = (ord.currency || "USD").trim().toUpperCase();
      const refunded = Math.max(0, ord.refunded_amount_cents ?? 0);
      const net = Math.max(0, ord.amount_cents - refunded);
      byCurrency[code] = (byCurrency[code] ?? 0) + net;
    }
  } else if (
    typeof overview?.total_revenue_cents === "number" ||
    typeof overview?.revenue_cents === "number"
  ) {
    byCurrency.USD = overview.total_revenue_cents ?? overview.revenue_cents ?? 0;
  }

  const usdCents =
    typeof overview?.total_revenue_usd_cents === "number"
      ? overview.total_revenue_usd_cents
      : byCurrency.USD ?? 0;
  const cnyFen =
    typeof overview?.total_revenue_cny_fen === "number"
      ? overview.total_revenue_cny_fen
      : byCurrency.CNY ?? 0;
  byCurrency.USD = usdCents;
  byCurrency.CNY = cnyFen;

  return { usdCents, cnyFen, byCurrency };
}

export function formatBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(2)} ${units[idx]}`;
}

export function buildAdminHeaders(creds: AdminCredentials): Record<string, string> {
  const headers: Record<string, string> = {};
  if (creds.secret.trim()) {
    headers["X-Admin-Secret"] = creds.secret.trim();
  }
  if (creds.totp?.trim()) {
    headers["X-Admin-Totp"] = creds.totp.trim();
  }
  if (creds.actor?.trim()) {
    headers["X-Admin-Actor"] = encodeHeaderValue(creds.actor);
  }
  return headers;
}

/**
 * Browser `fetch` rejects non-ISO-8859-1 header values. Keep printable ASCII verbatim and
 * percent-encode Unicode strings so non-ASCII metadata never crashes client uploads.
 */
export function encodeHeaderValue(raw: string): string {
  const sanitized = raw.replace(/[\r\n]+/g, " ").trim();
  if (/^[\x20-\x7e]*$/.test(sanitized)) {
    return sanitized;
  }
  return encodeURIComponent(sanitized);
}

function mergeHeaders(
  initHeaders: HeadersInit | undefined,
  extraHeaders: Record<string, string> | undefined,
  token: string | null,
  defaultContentType: string | null
): Record<string, string> {
  const merged: Record<string, string> = {};
  if (defaultContentType) {
    merged["Content-Type"] = defaultContentType;
  }
  if (initHeaders) {
    if (initHeaders instanceof Headers) {
      initHeaders.forEach((value, key) => {
        merged[key] = value;
      });
    } else if (Array.isArray(initHeaders)) {
      for (const [key, value] of initHeaders) {
        merged[key] = value;
      }
    } else {
      Object.assign(merged, initHeaders);
    }
  }
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      if (value !== undefined && value !== "") {
        merged[key] = value;
      }
    }
  }
  if (token && token.trim()) {
    merged.Authorization = `Bearer ${token.trim()}`;
  }
  return merged;
}

async function parseJsonResponse<T>(resp: Response): Promise<T> {
  const text = await resp.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}: ${text.slice(0, 200)}`);
      }
      throw new Error(`服务器返回非 JSON 响应 (HTTP ${resp.status})`);
    }
  }
  if (!resp.ok || data.ok === false) {
    const errMsg =
      typeof data.error === "string" && data.error.trim()
        ? data.error
        : `HTTP ${resp.status}`;
    throw new Error(errMsg);
  }
  return data as T;
}

export async function apiRequest<T>(
  baseUrl: string,
  path: string,
  token: string | null,
  init?: RequestInit,
  extraHeaders?: Record<string, string>
): Promise<T> {
  const isBinaryOrForm =
    typeof FormData !== "undefined" && init?.body instanceof FormData;
  const headers = mergeHeaders(
    init?.headers,
    extraHeaders,
    token,
    isBinaryOrForm ? null : "application/json"
  );
  const resp = await fetch(`${normalizeApiBase(baseUrl)}${path}`, {
    ...init,
    headers,
  });
  return parseJsonResponse<T>(resp);
}

async function toBinaryBody(
  data: File | ArrayBuffer | Uint8Array
): Promise<ArrayBuffer> {
  if (data instanceof ArrayBuffer) {
    return data;
  }
  if (data instanceof Uint8Array) {
    return data.slice().buffer;
  }
  return data.arrayBuffer();
}

export function normalizeTemplateTags(tags?: string[] | string): string {
  if (!tags) return "";
  const items = Array.isArray(tags) ? tags : tags.split(",");
  return items
    .map((t) => t.trim())
    .filter(Boolean)
    .join(",");
}

export async function readTemplateValidationBundle(
  file: Pick<File, "size" | "text"> | null,
  version: string,
  required: "instantiate" | "env_live"
): Promise<Record<string, unknown>> {
  const level = required === "env_live" ? "L-C" : "L-B";
  if (!file) {
    throw new Error(`请选择 CLI 导出的 ${level} 验证 JSON（template validate --bundle-out）。`);
  }
  if (file.size > 1024 * 1024) {
    throw new Error("验证文件超过 1 MiB，请重新生成验证 JSON。");
  }
  let evidence: unknown;
  try {
    evidence = JSON.parse(await file.text());
  } catch {
    throw new Error("无法读取验证 JSON，请选择 template validate --bundle-out 导出的文件。");
  }
  if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) {
    throw new Error("验证 JSON 格式无效。");
  }
  const bundle = evidence as Record<string, unknown>;
  if (typeof bundle.version !== "string" || bundle.version.trim() !== version.trim()) {
    throw new Error("验证文件的版本与发布版本不一致。");
  }
  if (bundle.recipe_valid !== true ||
      typeof bundle.package_sha256 !== "string" ||
      !/^[0-9a-f]{64}$/i.test(bundle.package_sha256) ||
      (bundle.level !== "env_live" && !(required === "instantiate" && bundle.level === "instantiate"))) {
    throw new Error(`验证文件无效或未达到 ${level}。`);
  }
  return bundle;
}

function templateValidationHeaders(bundle?: Record<string, unknown>): Record<string, string> {
  return bundle ? { "X-Validation-Bundle": encodeURIComponent(JSON.stringify(bundle)) } : {};
}

function buildTemplateMetadataHeaders(
  params: Omit<UploadBinaryTemplateParams, "data" | "visibility"> & {
    visibility?: string;
  }
): Record<string, string> {
  const headers: Record<string, string> = {
    ...templateValidationHeaders(params.validationBundle),
    "Content-Type": "application/octet-stream",
    "X-Template-Slug": encodeHeaderValue(params.slug),
    "X-Template-Name": encodeHeaderValue(params.name),
    "X-Template-Profile": encodeHeaderValue(params.profile),
    "X-Template-Version": encodeHeaderValue(params.version),
    "X-Template-Description": encodeHeaderValue(params.description ?? ""),
  };
  if (params.visibility?.trim()) {
    headers["X-Template-Visibility"] = encodeHeaderValue(params.visibility);
  }
  if (params.org_id?.trim()) {
    headers["X-Template-Org-Id"] = encodeHeaderValue(params.org_id);
  }
  if (params.primary_category?.trim()) {
    headers["X-Template-Primary-Category"] = encodeHeaderValue(params.primary_category);
  }
  if (params.category?.trim()) {
    headers["X-Template-Category"] = encodeHeaderValue(params.category);
  }
  const normalizedTags = normalizeTemplateTags(params.tags);
  if (normalizedTags) {
    headers["X-Template-Tags"] = encodeHeaderValue(normalizedTags);
  }
  if (params.license?.trim()) {
    headers["X-Template-License"] = encodeHeaderValue(params.license);
  }
  if (params.upstream_url?.trim()) {
    headers["X-Template-Upstream-Url"] = encodeHeaderValue(params.upstream_url);
  }
  return headers;
}

export async function uploadBinaryTemplate(
  baseUrl: string,
  token: string,
  params: UploadBinaryTemplateParams
): Promise<PublishTemplateResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录付费会员账号后再上传模板");
  }
  const bodyBuffer = await toBinaryBody(params.data);
  const headers: Record<string, string> = {
    ...buildTemplateMetadataHeaders(params),
    Authorization: `Bearer ${token.trim()}`,
  };

  const resp = await fetch(`${normalizeApiBase(baseUrl)}/v1/templates/upload`, {
    method: "POST",
    headers,
    body: bodyBuffer,
  });
  return parseJsonResponse<PublishTemplateResp>(resp);
}

export async function adminUploadOfficialTemplate(
  apiBase: string,
  creds: AdminCredentials | string,
  params: Omit<UploadBinaryTemplateParams, "visibility">
): Promise<PublishTemplateResp> {
  if (typeof creds === "string" ? !creds.trim() : !creds.secret.trim()) {
    throw new Error("请先输入 X-Admin-Secret 管理员密钥");
  }
  const bodyBuffer = await toBinaryBody(params.data);
  const headers: Record<string, string> = {
    ...buildTemplateMetadataHeaders(params),
    ...(typeof creds === "string" ? { Authorization: `Bearer ${creds.trim()}` } : buildAdminHeaders(creds)),
  };

  const resp = await fetch(
    `${normalizeApiBase(apiBase)}/v1/admin/templates/upload`,
    {
      method: "POST",
      headers,
      body: bodyBuffer,
    }
  );
  return parseJsonResponse<PublishTemplateResp>(resp);
}

export async function publishTemplateVersion(
  apiBase: string,
  token: string,
  templateId: string,
  params: {
    version: string;
    changelog?: string;
    validationBundle?: Record<string, unknown>;
    data: File | ArrayBuffer | Uint8Array;
  }
): Promise<PublishTemplateVersionResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录付费会员账号后再发布模板新版本");
  }
  const cleanTemplateId = templateId.trim();
  if (!cleanTemplateId) {
    throw new Error("请选择要升级的目标模板 ID");
  }
  if (!params.version.trim()) {
    throw new Error("请输入新版本号");
  }
  const bodyBuffer = await toBinaryBody(params.data);
  const headers: Record<string, string> = {
    ...templateValidationHeaders(params.validationBundle),
    "Content-Type": "application/octet-stream",
    Authorization: `Bearer ${token.trim()}`,
    "X-Template-Version": encodeHeaderValue(params.version),
    "X-Template-Changelog": encodeHeaderValue(params.changelog ?? ""),
    // PUB-07: creator "发布新版本" is an intentional living upgrade — promote full, not gray.
    "X-Wpmmcc-Version-Rollout": "full",
  };

  const resp = await fetch(
    `${normalizeApiBase(apiBase)}/v1/templates/${encodeURIComponent(
      cleanTemplateId
    )}/versions`,
    {
      method: "POST",
      headers,
      body: bodyBuffer,
    }
  );
  return parseJsonResponse<PublishTemplateVersionResp>(resp);
}

export async function fetchSharedProjectMembers(
  apiBase: string,
  token: string,
  sharedProjectId: string
): Promise<SharedProjectMembersResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再查看共享项目成员");
  }
  const cleanId = sharedProjectId.trim();
  if (!cleanId) {
    throw new Error("共享项目 ID 不能为空");
  }
  const resp = await apiRequest<{
    ok?: boolean;
    shared_project_id?: string;
    members?: SharedProjectMemberItem[];
    peers?: SharedProjectMemberItem[];
  }>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(cleanId)}/members`,
    token,
    { method: "GET" }
  );
  const members = Array.isArray(resp.members)
    ? resp.members
    : Array.isArray(resp.peers)
    ? resp.peers
    : [];
  return {
    ok: resp.ok ?? true,
    shared_project_id: resp.shared_project_id ?? cleanId,
    members,
  };
}

export async function removeSharedProjectMember(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  userId: string
): Promise<RemoveSharedProjectMemberResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再管理共享项目成员");
  }
  const cleanProjectId = sharedProjectId.trim();
  const cleanUserId = userId.trim();
  if (!cleanProjectId || !cleanUserId) {
    throw new Error("共享项目 ID 与成员用户 ID 不能为空");
  }
  return apiRequest<RemoveSharedProjectMemberResp>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(
      cleanProjectId
    )}/members/${encodeURIComponent(cleanUserId)}`,
    token,
    { method: "DELETE" }
  );
}

export function describeAdminRefundOutcome(
  resp: AdminOrderRefundResp
): AdminRefundOutcomeNotice {
  const status = (resp.status || resp.order_status || "").toLowerCase();
  const channelStatus = (resp.refund_channel_status || "").toLowerCase();

  if (!resp.ok || channelStatus === "failed") {
    const detail = resp.error?.trim() ? `：${resp.error.trim()}` : "";
    const keptStatus = resp.status || resp.order_status || "paid";
    return {
      tone: "error",
      message: `上游支付渠道退款失败，订单仍保持 ${keptStatus}（用户权益未被改动）${detail}`,
    };
  }
  if (status === "refund_pending" || channelStatus === "pending") {
    return {
      tone: "info",
      message:
        "订单已提交渠道异步退款（refund_pending），待渠道回调确认后自动撤销对应订单权益。",
    };
  }
  if (
    status === "partially_refunded" ||
    channelStatus === "partially_refunded"
  ) {
    const refundedLabel =
      typeof resp.refunded_amount_cents === "number" &&
      resp.refunded_amount_cents > 0
        ? `（累计已退 ${formatMoney(resp.refunded_amount_cents, resp.currency)}）`
        : "";
    return {
      tone: "info",
      message: `订单已记录部分退款（partially_refunded）${refundedLabel}，未达全额前保留原订单权益。`,
    };
  }
  if (channelStatus === "sandbox_ledger_only") {
    return {
      tone: "info",
      message: "沙箱订单已执行本地账本撤销（未调用外部支付渠道原路退钱）。",
    };
  }
  if (channelStatus === "succeeded") {
    return {
      tone: "success",
      message: "订单已完成原路退款，并仅撤销该订单对应权益批次。",
    };
  }
  return {
    tone: "info",
    message: `订单 ${resp.order_id} 已处理（状态：${status || "refunded"}）。`,
  };
}

export async function adminRefundOrder(
  apiBase: string,
  creds: AdminCredentials,
  orderId: string,
  reason?: string
): Promise<AdminOrderRefundResp> {
  if (!creds.secret || !creds.secret.trim()) {
    throw new Error("请先输入 X-Admin-Secret 管理员密钥");
  }
  const cleanOrderId = orderId.trim();
  if (!cleanOrderId) {
    throw new Error("订单号不能为空");
  }
  const headers = mergeHeaders(
    undefined,
    buildAdminHeaders(creds),
    null,
    "application/json"
  );
  const resp = await fetch(
    `${normalizeApiBase(apiBase)}/v1/admin/orders/${encodeURIComponent(
      cleanOrderId
    )}/refund`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({
        reason: reason?.trim() || "管理员执行原路退款与权益回收",
      }),
    }
  );
  const text = await resp.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new Error(`HTTP ${resp.status}: ${text.slice(0, 200)}`);
    }
  }
  const channelStatus =
    typeof data.refund_channel_status === "string"
      ? data.refund_channel_status
      : null;
  if ((!resp.ok || data.ok === false) && channelStatus === "failed") {
    return {
      ok: false,
      order_id:
        typeof data.order_id === "string" ? data.order_id : cleanOrderId,
      refunded: Boolean(data.refunded),
      status: typeof data.status === "string" ? data.status : undefined,
      order_status:
        typeof data.order_status === "string" ? data.order_status : undefined,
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
        typeof data.error === "string" ? data.error : `HTTP ${resp.status}`,
      code: typeof data.code === "string" ? data.code : undefined,
      http_status: resp.status,
    };
  }
  if (!resp.ok || data.ok === false) {
    const errMsg =
      typeof data.error === "string" && data.error.trim()
        ? data.error
        : `HTTP ${resp.status}`;
    throw new Error(errMsg);
  }
  return {
    ...(data as unknown as AdminOrderRefundResp),
    ok: true,
    order_id:
      typeof data.order_id === "string" ? data.order_id : cleanOrderId,
    http_status: resp.status,
  };
}

export async function adminUnsuspendTemplate(
  apiBase: string,
  creds: AdminCredentials,
  templateId: string,
  reason?: string
): Promise<AdminUnsuspendTemplateResp> {
  if (!creds.secret || !creds.secret.trim()) {
    throw new Error("请先输入 X-Admin-Secret 管理员密钥");
  }
  const cleanTemplateId = templateId.trim();
  if (!cleanTemplateId) {
    throw new Error("模板 ID 不能为空");
  }
  return apiRequest<AdminUnsuspendTemplateResp>(
    apiBase,
    `/v1/admin/templates/${encodeURIComponent(cleanTemplateId)}/unsuspend`,
    null,
    {
      method: "POST",
      body: JSON.stringify({
        reason: reason?.trim() || undefined,
      }),
    },
    buildAdminHeaders(creds)
  );
}

export async function exportAccountData(
  apiBase: string,
  token: string
): Promise<AccountExportData> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再导出个人数据");
  }
  return apiRequest<AccountExportData>(apiBase, "/v1/account/export", token, {
    method: "GET",
  });
}

/**
 * S4: Race-guard predicate ensuring an async account-scoped request (such as
 * GDPR account export) only updates UI state if the active session token and
 * monotonic request sequence still match the values captured on dispatch.
 */
export function isCurrentAccountRequest(
  activeToken: string | null,
  reqToken: string | null,
  currentSeq: number,
  reqSeq: number
): boolean {
  return Boolean(reqToken) && activeToken === reqToken && currentSeq === reqSeq;
}

export async function deleteUserAccount(
  apiBase: string,
  token: string,
  password: string,
  confirm = "DELETE"
): Promise<AccountDeleteResponse> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再执行账号注销");
  }
  if (!password) {
    throw new Error("请输入当前账号密码以确认注销");
  }
  return apiRequest<AccountDeleteResponse>(
    apiBase,
    "/v1/account/delete",
    token,
    {
      method: "POST",
      body: JSON.stringify({
        password,
        confirm,
      }),
    }
  );
}

/**
 * K28: Revoke ONLY the current browser Bearer session on the server before clearing local storage.
 */
export async function logoutSession(
  apiBase: string,
  token: string
): Promise<AuthLogoutResp> {
  if (!token || !token.trim()) {
    return { ok: true, logged_out: true, revoked: false };
  }
  return apiRequest<AuthLogoutResp>(apiBase, "/v1/auth/logout", token, {
    method: "POST",
  });
}

/**
 * K30 / B5: Validate that a desktop loopback callback URL strictly targets
 * `http://127.0.0.1:<port>/auth/callback/<alnum_nonce>` with no credentials, query, or hash.
 */
export function validateDesktopLoopbackCallback(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:") return null;
  if (parsed.hostname !== "127.0.0.1") return null;
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    return null;
  }
  const portNum = Number(parsed.port);
  if (!parsed.port || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return null;
  }
  if (!/^\/auth\/callback\/[A-Za-z0-9_-]{8,128}$/.test(parsed.pathname)) {
    return null;
  }
  return `${parsed.protocol}//${parsed.hostname}:${portNum}${parsed.pathname}`;
}

/**
 * K30 / B5: Parse and validate desktop loopback PKCE query parameters from `window.location.search`.
 */
export function parseDesktopConnectParams(
  search: string
): DesktopConnectRequest | null {
  const params = new URLSearchParams(search);
  const rawCallback = params.get("desktop_callback") ?? "";
  const state = (params.get("state") ?? "").trim();
  const codeChallenge = (params.get("code_challenge") ?? "").trim();
  const method = (params.get("code_challenge_method") ?? "S256").trim().toUpperCase();
  const deviceName = (params.get("device_name") ?? "").trim() || undefined;

  const callbackUrl = validateDesktopLoopbackCallback(rawCallback);
  if (!callbackUrl) return null;
  if (!state || state.length > 128) return null;
  if (method !== "S256") return null;
  if (!/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) return null;

  return {
    callbackUrl,
    state,
    codeChallenge,
    codeChallengeMethod: "S256",
    deviceName,
  };
}

/**
 * K30 / B5: Build the loopback redirect URL carrying ONLY the 60s single-use code + state + api_url
 * (NEVER exposing the 30-day access_token in URLs).
 */
export function buildDesktopLoopbackRedirectUrl(
  callbackUrl: string,
  code: string,
  state: string,
  apiBase: string
): string {
  const validated = validateDesktopLoopbackCallback(callbackUrl);
  if (!validated) {
    throw new Error("无效的桌面端本地回环回调地址（仅允许 http://127.0.0.1:<port>/auth/callback/<nonce>）");
  }
  const url = new URL(validated);
  url.searchParams.set("code", code.trim());
  url.searchParams.set("state", state.trim());
  const cleanBase = normalizeApiBase(apiBase);
  if (cleanBase) {
    url.searchParams.set("api_url", cleanBase);
  }
  return url.toString();
}

/**
 * K30 / B5: Request a 60-second single-use desktop exchange code (PKCE S256 or explicit manual_mode).
 */
export async function requestDesktopCode(
  apiBase: string,
  token: string,
  req: DesktopCodeReq
): Promise<DesktopCodeResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再签发一次性桌面登录码");
  }
  return apiRequest<DesktopCodeResp>(apiBase, "/v1/auth/desktop-code", token, {
    method: "POST",
    body: JSON.stringify(req),
  });
}

/**
 * K29: Send a shared project collaboration invitation (replaces deprecated direct POST /members).
 */
export async function inviteSharedProjectMember(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  emailOrId: string,
  expiresInHours?: number
): Promise<CreateInvitationResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再发送协作邀请");
  }
  const cleanProjectId = sharedProjectId.trim();
  const cleanTarget = emailOrId.trim();
  if (!cleanProjectId || !cleanTarget) {
    throw new Error("共享项目 ID 与受邀成员邮箱或 usr_ ID 不能为空");
  }
  return apiRequest<CreateInvitationResp>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(cleanProjectId)}/invitations`,
    token,
    {
      method: "POST",
      body: JSON.stringify({
        email_or_id: cleanTarget,
        ...(expiresInHours !== undefined ? { expires_in_hours: expiresInHours } : {}),
      }),
    }
  );
}

export async function fetchMyInvitations(
  apiBase: string,
  token: string,
  signal?: AbortSignal
): Promise<SharedProjectInvitationItem[]> {
  if (!token || !token.trim()) {
    return [];
  }
  const resp = await apiRequest<{
    ok: boolean;
    invitations?: SharedProjectInvitationItem[];
  }>(apiBase, "/v1/shared-projects/invitations", token, { method: "GET", signal });
  return Array.isArray(resp.invitations) ? resp.invitations : [];
}

export async function fetchProjectInvitations(
  apiBase: string,
  token: string,
  sharedProjectId: string
): Promise<SharedProjectInvitationItem[]> {
  if (!token || !token.trim()) {
    return [];
  }
  const cleanId = sharedProjectId.trim();
  if (!cleanId) return [];
  const resp = await apiRequest<{
    ok: boolean;
    invitations?: SharedProjectInvitationItem[];
  }>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(cleanId)}/invitations`,
    token,
    { method: "GET" }
  );
  return Array.isArray(resp.invitations) ? resp.invitations : [];
}

export async function acceptSharedProjectInvitation(
  apiBase: string,
  token: string,
  invitationId: string
): Promise<AcceptInvitationResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再接受协作邀请");
  }
  const cleanId = invitationId.trim();
  if (!cleanId) {
    throw new Error("邀请 ID 不能为空");
  }
  return apiRequest<AcceptInvitationResp>(
    apiBase,
    `/v1/shared-projects/invitations/${encodeURIComponent(cleanId)}/accept`,
    token,
    { method: "POST" }
  );
}

export async function declineSharedProjectInvitation(
  apiBase: string,
  token: string,
  invitationId: string
): Promise<DeclineInvitationResp> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再拒绝协作邀请");
  }
  const cleanId = invitationId.trim();
  if (!cleanId) {
    throw new Error("邀请 ID 不能为空");
  }
  return apiRequest<DeclineInvitationResp>(
    apiBase,
    `/v1/shared-projects/invitations/${encodeURIComponent(cleanId)}/decline`,
    token,
    { method: "POST" }
  );
}

export async function revokeSharedProjectInvitation(
  apiBase: string,
  token: string,
  sharedProjectId: string,
  invitationId: string
): Promise<{ ok: boolean; invitation_id: string; status: string }> {
  if (!token || !token.trim()) {
    throw new Error("请先登录账号后再撤回协作邀请");
  }
  return apiRequest<{ ok: boolean; invitation_id: string; status: string }>(
    apiBase,
    `/v1/shared-projects/${encodeURIComponent(sharedProjectId.trim())}/invitations/${encodeURIComponent(invitationId.trim())}`,
    token,
    { method: "DELETE" }
  );
}

export interface PortalRegistryEnvelope {
  version: string;
  asset_kind: string;
  payload_json: string;
  signature_b64: string;
}

export interface PortalRegistryAssetSummary {
  asset_kind: string;
  version: string;
  sha256: string;
  source: string;
  updated_at?: string | null;
}

export interface PortalRegistryBundleResp {
  ok: boolean;
  schema_version: string;
  algorithm: string;
  etag: string;
  generated_at: string;
  key_id: string;
  public_key_b64: string;
  summaries: Record<string, PortalRegistryAssetSummary>;
  envelopes: Record<string, PortalRegistryEnvelope>;
}

export interface PortalEcosystemProviderSpec {
  display_name?: string;
  base_url?: string;
  regions?: string[];
  ecosystems?: string[];
  paths?: Record<string, string>;
}

export interface PortalEcosystemRegionProfile {
  display_name?: string;
  probe_anchors?: string[];
  apt_mirrors?: string[];
  ubuntu_mirrors?: string[];
  alpine_mirrors?: string[];
  container_registries?: string[];
  github_release_proxies?: string[];
}

export interface PortalEcosystemMirrorsPayload {
  schema_version?: string;
  updated_at?: string;
  providers?: Record<string, PortalEcosystemProviderSpec>;
  regions?: Record<string, PortalEcosystemRegionProfile>;
  layers?: {
    binaries?: Record<string, { official: string; cn_mirror: string; cn_mirrors?: string[] }>;
    containers?: {
      registries_cn?: string[];
      registries_official?: string[];
      prefix_mirrors_cn?: Record<string, string>;
      prefix_mirror_candidates_cn?: Record<string, string[]>;
      apt_mirror_cn?: string;
      alpine_mirror_cn?: string;
      apt_mirrors_cn?: string[];
      ubuntu_mirrors_cn?: string[];
      ubuntu_ports_mirrors_cn?: string[];
      alpine_mirrors_cn?: string[];
      rocky_mirrors_cn?: string[];
      fedora_mirrors_cn?: string[];
    };
    pytorch_wheels?: Record<string, Record<string, string[]>>;
    package_managers?: Record<string, Record<string, string>>;
    package_manager_candidates?: Record<string, Record<string, string[]>>;
    models?: Record<string, Record<string, string>>;
    ollama_cn_aliases?: Record<string, string>;
  };
  catalog?: Array<{
    tool_id: string;
    display_name: string;
    version: string;
    install_strategy: string;
    official: string;
    cn_mirror: string;
    cn_mirrors?: string[];
    platforms?: Record<string, { url: string; sha256: string }>;
  }>;
}

export interface PortalEcosystemCapability {
  capability_id: string;
  category: string;
  display_name: string;
  description: string;
  image: string;
  platforms?: string[];
  default_resources: {
    mem_limit_mb: number;
    cpus: string;
    min_host_ram_mb?: number;
  };
  service_role: string;
  container_port?: number | null;
  protocol: string;
  verified_digest?: string | null;
  profile_affinity?: string[];
  lightweight_alternative?: string | null;
  host_arch_verified?: string[];
}

export interface PortalEcosystemCatalogPayload {
  schema_version?: string;
  updated_at?: string;
  capabilities?: PortalEcosystemCapability[];
}

export async function fetchRegistryBundle(
  apiBase: string,
  signal?: AbortSignal
): Promise<PortalRegistryBundleResp> {
  return apiRequest<PortalRegistryBundleResp>(apiBase, "/v1/meta/registry/bundle", null, {
    method: "GET",
    signal,
  });
}

export async function fetchRegistryPublicKey(
  apiBase: string
): Promise<{ ok: boolean; algorithm: string; key_id: string; public_key_b64: string }> {
  return apiRequest(apiBase, "/v1/meta/registry-public-key", null, { method: "GET" });
}

export async function adminReloadRegistry(
  apiBase: string,
  auth: AdminCredentials | string
): Promise<{ ok: boolean; etag: string; key_id: string; public_key_b64: string }> {
  const token = typeof auth === "string" ? auth.trim() || null : null;
  const headers = typeof auth === "string" ? undefined : buildAdminHeaders(auth);
  return apiRequest(apiBase, "/v1/admin/registry/reload", token, {
    method: "POST",
    headers,
  });
}
