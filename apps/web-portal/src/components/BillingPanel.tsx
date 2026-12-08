import { useEffect, useMemo, useState } from "react";
import QRCode from "qrcode";
import {
  Check,
  Copy,
  CreditCard,
  ExternalLink,
  FileText,
  Printer,
  QrCode,
  Receipt,
  RefreshCw,
  X,
} from "lucide-react";
import {
  apiRequest,
  formatMoney,
  type BillingOrderItem,
  type BillingReceipt,
  type BillingSku,
  type CheckoutResponse,
  type PaymentProvider,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  onRefreshPortal: () => Promise<boolean | void>;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

const LIVE_PROVIDERS: Array<{ id: PaymentProvider; label: string; desc: string }> = [
  { id: "stripe", label: "Stripe", desc: "国际信用卡 / Apple Pay" },
  { id: "alipay", label: "支付宝 Alipay", desc: "扫码 / 网页收银台" },
  { id: "wechat_pay", label: "微信支付 WeChat Pay", desc: "Native 二维码支付" },
];

const SANDBOX_PROVIDER: { id: PaymentProvider; label: string; desc: string } = {
  id: "sandbox",
  label: "本地沙箱 / 演示通道",
  desc: "本地开发与 E2E 联调（不走真实收银台）",
};

function allowSandboxProvider(apiBase: string): boolean {
  try {
    const host = new URL(apiBase).hostname;
    return host === "127.0.0.1" || host === "localhost" || host === "::1";
  } catch {
    return false;
  }
}

function skuTitle(sku: string): string {
  if (sku === "membership_annual_15usd") return "专业会员 Pro（年费）";
  if (sku === "relay_topup_1tb_3usd") return "官方中转流量包（1 TB）";
  return sku;
}

function providerLabel(provider?: string | null): string {
  switch (provider) {
    case "stripe":
      return "Stripe";
    case "alipay":
      return "支付宝";
    case "wechat_pay":
    case "wechat":
      return "微信支付";
    case "sandbox":
      return "本地沙箱 / 演示通道";
    default:
      return provider || "多通道网关";
  }
}

function statusBadge(status: string): string {
  switch (status) {
    case "paid":
      return "bg-emerald-50 text-emerald-700 border-emerald-200";
    case "partially_refunded":
      return "bg-orange-50 text-orange-800 border-orange-200";
    case "refund_pending":
      return "bg-sky-50 text-sky-700 border-sky-200";
    case "refunded":
      return "bg-rose-50 text-rose-700 border-rose-200";
    default:
      return "bg-amber-50 text-amber-700 border-amber-200";
  }
}

function isImageUrl(uri: string): boolean {
  return (
    uri.startsWith("data:image/") ||
    /\.(png|jpe?g|svg|webp)(\?.*)?$/i.test(uri)
  );
}

export default function BillingPanel({
  apiBase,
  token,
  onRefreshPortal,
  onNotify,
}: Props) {
  const providers = useMemo(() => {
    return allowSandboxProvider(apiBase)
      ? [...LIVE_PROVIDERS, SANDBOX_PROVIDER]
      : LIVE_PROVIDERS;
  }, [apiBase]);
  const [provider, setProvider] = useState<PaymentProvider>("stripe");
  useEffect(() => {
    if (!providers.some((p) => p.id === provider)) {
      setProvider("stripe");
    }
  }, [providers, provider]);
  const [busySku, setBusySku] = useState<BillingSku | null>(null);
  const [checkoutModal, setCheckoutModal] = useState<CheckoutResponse | null>(null);
  const [orders, setOrders] = useState<BillingOrderItem[]>([]);
  const [loadingOrders, setLoadingOrders] = useState(false);

  const [activeReceipt, setActiveReceipt] = useState<BillingReceipt | null>(null);
  const [loadingReceiptId, setLoadingReceiptId] = useState<string | null>(null);
  const [copiedUri, setCopiedUri] = useState(false);
  const [localQrDataUrl, setLocalQrDataUrl] = useState<string | null>(null);

  const loadOrders = async (activeTok: string | null = token): Promise<boolean> => {
    if (!activeTok) {
      setOrders([]);
      return true;
    }
    setLoadingOrders(true);
    try {
      const resp = await apiRequest<{ ok: boolean; orders: BillingOrderItem[] }>(
        apiBase,
        "/v1/billing/orders",
        activeTok
      );
      setOrders(Array.isArray(resp.orders) ? resp.orders : []);
      return true;
    } catch (err) {
      onNotify(
        err instanceof Error ? `加载订单列表失败：${err.message}` : "加载订单列表失败",
        "error"
      );
      return false;
    } finally {
      setLoadingOrders(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    const uri = checkoutModal?.qr_code_url?.trim() || "";
    if (!uri || isImageUrl(uri)) {
      setLocalQrDataUrl(null);
      return;
    }
    void QRCode.toDataURL(uri, { width: 200, margin: 1 })
      .then((url) => {
        if (!cancelled) setLocalQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setLocalQrDataUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [checkoutModal?.qr_code_url]);

  const checkoutOrderStatus = useMemo(() => {
    if (!checkoutModal?.order_id) return null;
    return orders.find((o) => o.order_id === checkoutModal.order_id)?.status ?? null;
  }, [checkoutModal?.order_id, orders]);

  useEffect(() => {
    if (token) {
      void loadOrders(token);
    } else {
      setOrders([]);
      setActiveReceipt(null);
      setCheckoutModal(null);
    }
  }, [apiBase, token]);

  const handleCheckout = async (sku: BillingSku) => {
    if (!token) {
      onNotify("请先登录账号再下单购买会员或中转流量包。", "error");
      return;
    }
    setBusySku(sku);
    try {
      const baseHref =
        typeof window !== "undefined"
          ? `${window.location.origin}${window.location.pathname}`
          : "https://wpmmcc.dev";
      const resp = await apiRequest<CheckoutResponse>(
        apiBase,
        "/v1/billing/checkout",
        token,
        {
          method: "POST",
          body: JSON.stringify({
            sku,
            provider,
            return_url: `${baseHref}?checkout=success`,
            cancel_url: `${baseHref}?checkout=cancel`,
          }),
        }
      );
      setCheckoutModal(resp);
      onNotify(
        `已创建订单 ${resp.order_id}（${formatMoney(
          resp.amount_cents,
          resp.currency
        )} · ${providerLabel(resp.provider ?? provider)}），请完成付款。`,
        "success"
      );
      await loadOrders(token);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "创建订单失败";
      if (msg.includes("尚未配置") || msg.includes("BAD_GATEWAY") || msg.includes("HTTP 502")) {
        onNotify(
          `${msg}（如需本地开发联调，可切换至「本地沙箱 / 演示通道」）`,
          "error"
        );
      } else {
        onNotify(msg, "error");
      }
    } finally {
      setBusySku(null);
    }
  };

  const handleOpenReceipt = async (orderId: string) => {
    if (!token) return;
    setLoadingReceiptId(orderId);
    try {
      const resp = await apiRequest<
        { ok?: boolean; receipt?: BillingReceipt } & Partial<BillingReceipt>
      >(
        apiBase,
        `/v1/billing/orders/${encodeURIComponent(orderId)}/receipt`,
        token
      );
      const normalized: BillingReceipt = resp.receipt ?? {
        order_id: resp.order_id ?? orderId,
        sku: resp.sku ?? "",
        amount_cents: resp.amount_cents ?? 0,
        status: resp.status ?? "unknown",
        ...resp,
      };
      setActiveReceipt(normalized);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "获取电子收据失败", "error");
    } finally {
      setLoadingReceiptId(null);
    }
  };

  const handleCopyText = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedUri(true);
      setTimeout(() => setCopiedUri(false), 1800);
    } catch {
      onNotify("剪贴板写入失败，请手动选中复制。", "info");
    }
  };

  const handleRefreshPaymentStatus = async () => {
    let portalOk = false;
    try {
      const result = await onRefreshPortal();
      // Support both void and boolean-returning refresh helpers (F02/F03).
      portalOk = result === undefined ? true : Boolean(result);
    } catch {
      portalOk = false;
    }
    const ordersOk = await loadOrders(token);
    if (ordersOk && portalOk) {
      onNotify("已同步最新订单状态与账户配额。", "success");
    } else if (!ordersOk && !portalOk) {
      onNotify(
        "同步失败：订单与账户状态均未取得新响应；当前仍显示上次数据。",
        "error"
      );
    } else if (!ordersOk) {
      onNotify(
        "账户状态可能已刷新，但订单列表未更新；当前订单仍为上次数据。",
        "error"
      );
    } else {
      onNotify(
        "订单列表已刷新，但账户配额未取得新响应；配额可能仍为上次数据。",
        "error"
      );
    }
  };

  const isCnyProvider = provider === "alipay" || provider === "wechat_pay";
  const activeCurrency = isCnyProvider ? "CNY" : "USD";
  const freePriceLabel = isCnyProvider ? "¥0" : "$0";
  const membershipPriceLabel = formatMoney(
    isCnyProvider ? 10800 : 1500,
    activeCurrency
  );
  const topupPriceLabel = formatMoney(
    isCnyProvider ? 2200 : 300,
    activeCurrency
  );

  return (
    <section className="space-y-6">
      {/* Provider Selector + Pricing Cards */}
      <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              商业套餐订阅与中转流量包购买
            </h2>
            <p className="text-xs text-slate-500">
              本地免费端永久免登录直用；选择支付方式后即时签发收银台链接与支付二维码。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="mr-1 font-medium text-slate-600">支付通道：</span>
            {providers.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => setProvider(p.id)}
                className={`rounded-lg border px-3 py-1.5 text-left transition ${
                  provider === p.id
                    ? "border-slate-900 bg-slate-900 text-white"
                    : "border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100"
                }`}
              >
                <div className="font-semibold">{p.label}</div>
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
          <div className="flex flex-col rounded-2xl border border-slate-200 bg-slate-50/70 p-5">
            <div className="text-xs font-semibold text-emerald-700">免费版 · 永久免登录</div>
            <div className="mt-1 text-2xl font-bold text-slate-900">{freePriceLabel}</div>
            <ul className="mt-3 flex-1 space-y-2 text-xs text-slate-600">
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> 本地硬件体检与多引擎环境不限项目
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> CLI / MCP L0–L2 全接入与标准交付打包
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> 免登录无限导入公开免费模板
              </li>
            </ul>
            <div className="mt-4 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-center text-xs font-medium text-emerald-800">
              桌面端安装即用，无需注册
            </div>
          </div>

          <div className="flex flex-col rounded-2xl border-2 border-slate-900 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-900">专业会员（Pro）</span>
              <span className="rounded-full bg-slate-900 px-2.5 py-0.5 text-[10px] font-semibold text-white">
                {activeCurrency} 计价
              </span>
            </div>
            <div className="mt-1 text-2xl font-bold text-slate-900">
              {membershipPriceLabel} / 年
            </div>
            <ul className="mt-3 flex-1 space-y-2 text-xs text-slate-600">
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> 发布 100 模板 · 单模板万级+ 指定付费 ACL
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> 100 共享项目 × 5 成员（P2P 直连不限速）
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> 官方中转默认赠送 1 TB（10 Mbps 限速保护）
              </li>
            </ul>
            <button
              type="button"
              disabled={busySku !== null}
              onClick={() => void handleCheckout("membership_annual_15usd")}
              className="mt-4 flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              <CreditCard className="h-3.5 w-3.5" />
              {busySku === "membership_annual_15usd"
                ? "创建订单中..."
                : `使用 ${providerLabel(provider)} 订阅 ${membershipPriceLabel} / 年`}
            </button>
          </div>

          <div className="flex flex-col rounded-2xl border border-slate-200 bg-white p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-amber-700">中转增值流量包</span>
              <span className="rounded-full bg-amber-100 px-2 py-0.5 text-[10px] font-semibold text-amber-800">
                {activeCurrency}
              </span>
            </div>
            <div className="mt-1 text-2xl font-bold text-slate-900">
              {topupPriceLabel} / 1 TB
            </div>
            <ul className="mt-3 flex-1 space-y-2 text-xs text-slate-600">
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> 对称 NAT 兜底官方中转专用
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> 最高 10 Mbps 令牌桶保护与精准字节计量
              </li>
              <li className="flex items-center gap-1.5">
                <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" /> 跨年保留永不过期（限有效 Pro 会员加购）
              </li>
            </ul>
            <button
              type="button"
              disabled={busySku !== null}
              onClick={() => void handleCheckout("relay_topup_1tb_3usd")}
              className="mt-4 flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-xs font-semibold text-slate-900 hover:bg-slate-50 disabled:opacity-50"
            >
              <CreditCard className="h-3.5 w-3.5" />
              {busySku === "relay_topup_1tb_3usd"
                ? "创建订单中..."
                : `使用 ${providerLabel(provider)} 加购 ${topupPriceLabel} / 1 TB`}
            </button>
          </div>
        </div>
      </div>

      {/* Order History */}
      <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Receipt className="h-4 w-4 text-emerald-600" />
            <span>账单与订单历史</span>
          </div>
          {token && (
            <button
              type="button"
              disabled={loadingOrders}
              onClick={() => void loadOrders(token)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingOrders ? "animate-spin" : ""}`} />
              刷新订单
            </button>
          )}
        </div>

        {!token ? (
          <p className="text-slate-500">登录后可查看历史订单、支付状态与电子收据凭证。</p>
        ) : orders.length === 0 ? (
          <p className="text-slate-500">
            {loadingOrders ? "正在获取订单记录..." : "暂无商业订单记录。"}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                  <th className="py-2 pr-3 font-medium">订单号</th>
                  <th className="py-2 pr-3 font-medium">商品 SKU</th>
                  <th className="py-2 pr-3 font-medium">支付通道</th>
                  <th className="py-2 pr-3 font-medium">金额</th>
                  <th className="py-2 pr-3 font-medium">状态</th>
                  <th className="py-2 pr-3 font-medium">创建时间</th>
                  <th className="py-2 text-right font-medium">凭证 / 操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {orders.map((ord) => (
                  <tr key={ord.order_id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3 font-mono font-medium text-slate-900">
                      {ord.order_id}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-800">{skuTitle(ord.sku)}</td>
                    <td className="py-2.5 pr-3 text-slate-600">
                      {providerLabel(ord.provider)}
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex items-center gap-1 font-semibold text-slate-900">
                        <span>{formatMoney(ord.amount_cents, ord.currency)}</span>
                        <span className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[10px] font-medium text-slate-500">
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
                          className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold ${statusBadge(
                            ord.status
                          )}`}
                        >
                          {ord.status}
                        </span>
                        {(ord.refund_channel_status === "partially_refunded" ||
                          ((ord.refunded_amount_cents ?? 0) > 0 &&
                            ord.refunded_amount_cents < ord.amount_cents &&
                            ord.status !== "refunded")) && (
                          <span className="inline-block rounded-full border border-orange-200 bg-orange-50 px-2 py-0.5 text-[10px] font-semibold text-orange-800">
                            部分退款
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600">
                      {new Date(ord.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {ord.status === "pending" && (ord.checkout_url || ord.qr_code_url) && (
                          <button
                            type="button"
                            onClick={() =>
                              setCheckoutModal({
                                ok: true,
                                order_id: ord.order_id,
                                sku: ord.sku,
                                amount_cents: ord.amount_cents,
                                currency: ord.currency || "USD",
                                provider_hint: providerLabel(ord.provider),
                                provider: ord.provider ?? undefined,
                                checkout_url: ord.checkout_url,
                                qr_code_url: ord.qr_code_url,
                                status: ord.status,
                              })
                            }
                            className="rounded-md border border-amber-200 bg-amber-50 px-2.5 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-100"
                          >
                            继续付款
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={loadingReceiptId === ord.order_id}
                          onClick={() => void handleOpenReceipt(ord.order_id)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                        >
                          <FileText className="h-3 w-3" />
                          {loadingReceiptId === ord.order_id ? "加载中" : "电子收据"}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Checkout Modal */}
      {checkoutModal && (
        <div
          className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/60 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="收银台支付确认"
        >
          <div className="w-full max-w-lg space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl text-xs">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-emerald-700">
                  {providerLabel(checkoutModal.provider)} 收银台
                </div>
                <h3 className="mt-0.5 text-lg font-bold text-slate-900">
                  {skuTitle(checkoutModal.sku)}
                </h3>
                <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                  订单号：{checkoutModal.order_id}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setCheckoutModal(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                aria-label="关闭弹窗"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex items-center justify-between rounded-xl bg-slate-50 px-4 py-3">
              <div>
                <div className="text-[11px] text-slate-500">应付金额</div>
                <div className="text-xl font-bold text-slate-900">
                  {formatMoney(checkoutModal.amount_cents, checkoutModal.currency)}
                </div>
              </div>
              <div className="text-right">
                <div className="text-[11px] text-slate-500">通道说明</div>
                <div className="font-medium text-slate-800">{checkoutModal.provider_hint}</div>
              </div>
            </div>

            {checkoutModal.checkout_url && (
              <div className="space-y-2 rounded-xl border border-slate-200 p-3.5">
                <div className="font-semibold text-slate-800">在线收银台跳转链接（checkout_url）</div>
                <div className="break-all rounded-lg bg-slate-50 p-2 font-mono text-[11px] text-slate-600">
                  {checkoutModal.checkout_url}
                </div>
                <div className="flex flex-wrap gap-2">
                  <a
                    href={checkoutModal.checkout_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 font-semibold text-white hover:bg-slate-800"
                  >
                    <ExternalLink className="h-3.5 w-3.5" /> 打开收银台完成支付
                  </a>
                  <button
                    type="button"
                    onClick={() => void handleCopyText(checkoutModal.checkout_url || "")}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-2 font-medium hover:bg-slate-50"
                  >
                    <Copy className="h-3.5 w-3.5" /> 复制链接
                  </button>
                </div>
              </div>
            )}

            {checkoutModal.qr_code_url && (
              <div className="space-y-2 rounded-xl border border-slate-200 p-3.5">
                <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                  <QrCode className="h-4 w-4 text-emerald-600" />
                  <span>扫码 / Pay URI 支付凭据（qr_code_url）</span>
                </div>
                {(isImageUrl(checkoutModal.qr_code_url) || localQrDataUrl) && (
                  <div className="flex justify-center rounded-lg border border-slate-100 bg-white p-3">
                    <img
                      src={
                        isImageUrl(checkoutModal.qr_code_url)
                          ? checkoutModal.qr_code_url
                          : localQrDataUrl || ""
                      }
                      alt="支付二维码"
                      className="h-40 w-40 object-contain"
                    />
                  </div>
                )}
                {checkoutOrderStatus && (
                  <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-[11px] text-slate-700">
                    当前订单状态：
                    <span className="ml-1 font-semibold">{checkoutOrderStatus}</span>
                    （刷新后无需关闭弹窗即可核对是否已支付）
                  </div>
                )}
                <div className="break-all rounded-lg bg-slate-900 p-2.5 font-mono text-[11px] text-emerald-300">
                  {checkoutModal.qr_code_url}
                </div>
                <button
                  type="button"
                  onClick={() => void handleCopyText(checkoutModal.qr_code_url || "")}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 font-medium hover:bg-slate-50"
                >
                  <Copy className="h-3.5 w-3.5" />
                  {copiedUri ? "已复制 URI" : "复制支付 URI"}
                </button>
              </div>
            )}

            {!checkoutModal.checkout_url && !checkoutModal.qr_code_url && (
              <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-amber-900">
                当前网关处于本地测试沙箱模式：请通过签名支付 Webhook 回调（/v1/billing/webhook/&#123;provider&#125;）核销订单号{" "}
                <span className="font-mono font-semibold">{checkoutModal.order_id}</span>。
              </div>
            )}

            <div className="flex items-center justify-end gap-2 border-t border-slate-100 pt-3">
              <button
                type="button"
                onClick={() => void handleRefreshPaymentStatus()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 font-semibold text-white hover:bg-emerald-700"
              >
                <RefreshCw className="h-3.5 w-3.5" /> 我已完成支付，刷新状态
              </button>
              <button
                type="button"
                onClick={() => setCheckoutModal(null)}
                className="rounded-lg border border-slate-200 px-3.5 py-2 font-medium hover:bg-slate-50"
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Electronic Receipt Drawer */}
      {activeReceipt && (
        <div
          className="fixed inset-0 z-40 flex justify-end bg-slate-950/50"
          role="dialog"
          aria-modal="true"
          aria-label="电子收据凭证"
        >
          <div className="flex h-full w-full max-w-md flex-col justify-between overflow-y-auto bg-white p-6 shadow-2xl text-xs">
            <div className="space-y-4">
              <div className="flex items-start justify-between border-b border-slate-200 pb-4">
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-700">
                    wpmmcc-dev 商业电子收据
                  </div>
                  <h3 className="mt-1 text-lg font-bold text-slate-900">
                    {activeReceipt.receipt_number ||
                      activeReceipt.receipt_no ||
                      activeReceipt.receipt_id ||
                      `RCPT-${activeReceipt.order_id}`}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveReceipt(null)}
                  className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                  aria-label="关闭收据抽屉"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50 p-4">
                <div className="flex justify-between">
                  <span className="text-slate-500">订单号</span>
                  <span className="font-mono font-semibold text-slate-900">
                    {activeReceipt.order_id}
                  </span>
                </div>
                {(activeReceipt.email || activeReceipt.user_email) && (
                  <div className="flex justify-between">
                    <span className="text-slate-500">购买账号</span>
                    <span className="font-medium text-slate-900">
                      {activeReceipt.email || activeReceipt.user_email}
                    </span>
                  </div>
                )}
                <div className="flex justify-between">
                  <span className="text-slate-500">商品项目</span>
                  <span className="text-right font-medium text-slate-900">
                    {activeReceipt.description ||
                      activeReceipt.sku_label ||
                      skuTitle(activeReceipt.sku)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">实付金额</span>
                  <span className="text-sm font-bold text-slate-900">
                    {formatMoney(
                      activeReceipt.amount_cents,
                      activeReceipt.currency
                    )}{" "}
                    <span className="font-mono text-[10px] font-medium text-slate-500">
                      {(activeReceipt.currency || "USD").toUpperCase()}
                    </span>
                  </span>
                </div>
                {(activeReceipt.refunded_amount_cents ?? 0) > 0 && (
                  <div className="flex justify-between text-rose-700">
                    <span>已退金额</span>
                    <span className="font-semibold">
                      {formatMoney(
                        activeReceipt.refunded_amount_cents ?? 0,
                        activeReceipt.currency
                      )}
                    </span>
                  </div>
                )}
                <div className="flex justify-between">
                  <span className="text-slate-500">支付渠道</span>
                  <span className="text-slate-800">
                    {providerLabel(activeReceipt.provider)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">当前状态</span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${statusBadge(
                      activeReceipt.status
                    )}`}
                  >
                    {activeReceipt.status}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">签发 / 创建时间</span>
                  <span className="text-slate-700">
                    {new Date(
                      activeReceipt.issued_at ||
                        activeReceipt.paid_at ||
                        activeReceipt.created_at ||
                        Date.now()
                    ).toLocaleString()}
                  </span>
                </div>
                {activeReceipt.refunded_at && (
                  <div className="flex justify-between text-rose-700">
                    <span>退款时间</span>
                    <span>{new Date(activeReceipt.refunded_at).toLocaleString()}</span>
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-[11px] leading-relaxed text-slate-600">
                {activeReceipt.note ||
                  "本电子收据由 wpmmcc-dev 云端计费账本实时签发；如订单产生全额退款，系统将自动回收对应会员周期或未消费中转流量额度。"}
              </div>
            </div>

            <div className="flex flex-wrap gap-2 border-t border-slate-200 pt-4">
              <button
                type="button"
                onClick={() => window.print()}
                className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 font-semibold text-white hover:bg-slate-800"
              >
                <Printer className="h-3.5 w-3.5" /> 打印收据
              </button>
              <button
                type="button"
                onClick={() =>
                  void handleCopyText(JSON.stringify(activeReceipt, null, 2))
                }
                className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 font-medium hover:bg-slate-50"
              >
                <Copy className="h-3.5 w-3.5" /> 复制凭证 JSON
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
