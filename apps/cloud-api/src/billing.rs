//! $15/year membership + $3/1TB persistent top-up billing, official checkout gateways (Stripe, Alipay RSA2, WeChat Pay v3 RSA2048),
//! order-level entitlement ledger (`membership_grants` & `quota_topup_batches`), receipts & FIFO idempotent relay usage deduction.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration as StdDuration;

use axum::{
    Json,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::HeaderMap,
    response::IntoResponse,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CloudError, CloudState, auth,
    db::{
        ONE_TB_BYTES, PRICE_MEMBERSHIP_CENTS, PRICE_MEMBERSHIP_CNY_FEN, PRICE_TOPUP_1TB_CENTS,
        PRICE_TOPUP_1TB_CNY_FEN, is_user_active_paid_member, next_ledger_id,
    },
    payment_providers, verify_hmac_b64,
};

#[derive(Debug, Deserialize)]
pub struct CheckoutReq {
    pub sku: String,
    pub provider: Option<String>,
    pub return_url: Option<String>,
    pub cancel_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CheckoutResp {
    pub ok: bool,
    pub order_id: String,
    pub sku: String,
    pub amount_cents: i64,
    pub currency: String,
    pub provider_hint: String,
    pub provider: String,
    pub checkout_url: Option<String>,
    pub qr_code_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BillingWebhookPayload {
    pub order_id: String,
    #[serde(default)]
    pub provider_trade_no: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RelayUsageItem {
    pub event_id: String,
    pub user_id: String,
    pub shared_project_id: String,
    #[serde(default)]
    pub reservation_id: Option<String>,
    pub bytes: i64,
    #[serde(default)]
    pub finalize: bool,
}

#[derive(Debug, Deserialize)]
pub struct RelayUsageBatchPayload {
    pub reports: Vec<RelayUsageItem>,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub ledger_id: Option<String>,
    #[serde(default)]
    pub fencing_epoch: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserRelayBalance {
    pub total_used_bytes: u64,
    pub remaining_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrderRecord {
    pub order_id: String,
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    pub sku: String,
    pub amount_cents: i64,
    pub currency: String,
    pub refunded_amount_cents: i64,
    pub status: String,
    pub provider: String,
    pub checkout_url: Option<String>,
    pub qr_code_url: Option<String>,
    pub created_at: String,
    pub paid_at: Option<String>,
    pub refunded_at: Option<String>,
    pub provider_trade_no: Option<String>,
    pub refund_request_id: Option<String>,
    pub refund_channel_status: Option<String>,
    pub refund_provider_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrderReceipt {
    pub receipt_number: String,
    pub order_id: String,
    pub user_id: String,
    pub email: String,
    pub sku: String,
    pub description: String,
    pub amount_cents: i64,
    pub currency: String,
    pub refunded_amount_cents: i64,
    pub status: String,
    pub provider: String,
    pub checkout_url: Option<String>,
    pub qr_code_url: Option<String>,
    pub created_at: String,
    pub paid_at: Option<String>,
    pub refunded_at: Option<String>,
    pub provider_trade_no: Option<String>,
    pub refund_channel_status: Option<String>,
    pub refund_provider_id: Option<String>,
}

pub fn sku_description_for_currency(sku: &str, currency: &str) -> &'static str {
    if currency.eq_ignore_ascii_case("CNY") {
        match sku {
            "membership_annual_15usd" => "wpmmcc-dev 年度专业会员 (¥108/年 + 1TB 官方中转)",
            "relay_topup_1tb_3usd" => "wpmmcc-dev 官方中转 1TB 流量包 (¥22 / 1TB)",
            _ => "wpmmcc-dev 商业订单",
        }
    } else {
        match sku {
            "membership_annual_15usd" => "wpmmcc-dev Annual Pro Membership ($15/year + 1TB Relay)",
            "relay_topup_1tb_3usd" => "wpmmcc-dev Official Relay 1TB Data Pack ($3 / 1TB)",
            _ => "wpmmcc-dev Commercial Order",
        }
    }
}

pub fn sku_description(sku: &str) -> &'static str {
    sku_description_for_currency(sku, "USD")
}

fn normalize_provider(raw: Option<&str>) -> Result<String, CloudError> {
    let clean = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("stripe")
        .to_ascii_lowercase();
    match clean.as_str() {
        "stripe" => Ok("stripe".to_string()),
        "alipay" => Ok("alipay".to_string()),
        "wechat_pay" | "wechat" => Ok("wechat_pay".to_string()),
        "custom_hmac_proxy" | "custom-hmac-proxy" => Ok("custom_hmac_proxy".to_string()),
        "sandbox" => Ok("sandbox".to_string()),
        other => Err(CloudError::BadRequest(format!(
            "不支持的支付渠道: {other}（仅支持 stripe / alipay / wechat_pay / custom_hmac_proxy / sandbox）"
        ))),
    }
}

pub fn price_for_sku_and_provider(
    sku: &str,
    provider: &str,
) -> Result<(i64, &'static str, &'static str), CloudError> {
    let is_cny = matches!(provider, "alipay" | "wechat_pay");
    match sku {
        "membership_annual_15usd" => {
            if is_cny {
                Ok((
                    PRICE_MEMBERSHIP_CNY_FEN,
                    "CNY",
                    "Alipay / WeChat Pay (¥108/年)",
                ))
            } else {
                Ok((
                    PRICE_MEMBERSHIP_CENTS,
                    "USD",
                    "Stripe / Sandbox ($15/year)",
                ))
            }
        }
        "relay_topup_1tb_3usd" => {
            if is_cny {
                Ok((
                    PRICE_TOPUP_1TB_CNY_FEN,
                    "CNY",
                    "Alipay / WeChat Pay (¥22 / 1TB)",
                ))
            } else {
                Ok((
                    PRICE_TOPUP_1TB_CENTS,
                    "USD",
                    "Stripe / Sandbox ($3 / 1TB)",
                ))
            }
        }
        other => Err(CloudError::BadRequest(format!("未知商业 SKU: {other}"))),
    }
}

pub async fn checkout(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<CheckoutReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let provider = normalize_provider(req.provider.as_deref())?;

    if req.sku == "relay_topup_1tb_3usd" {
        let is_paid = if let Some(pg) = &state.pg_store {
            pg.is_active_paid_member(&authed.user_id).await?
        } else {
            let conn = state.db.conn.lock().expect("db lock");
            is_user_active_paid_member(&conn, &authed.user_id)?
        };
        if !is_paid {
            return Err(CloudError::ForbiddenQuota(
                "加购 $3/1TB 中转流量包前须先开通 $15/年 付费会员".to_string(),
            ));
        }
    }

    let (amount_cents, currency, hint) = price_for_sku_and_provider(&req.sku, &provider)?;

    let order_id = format!("ord_{}", Uuid::new_v4().simple());
    let (checkout_url, qr_code_url) = resolve_checkout_urls(
        &state,
        &provider,
        &order_id,
        &authed.user_id,
        &req.sku,
        amount_cents,
        currency,
        req.return_url.as_deref(),
        req.cancel_url.as_deref(),
    )
    .await?;

    let now = Utc::now().to_rfc3339();
    if let Some(pg) = &state.pg_store {
        pg.create_billing_order(
            &order_id,
            &authed.user_id,
            &req.sku,
            amount_cents,
            currency,
            &provider,
            checkout_url.as_deref(),
            qr_code_url.as_deref(),
            &now,
        )
        .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, checkout_url, qr_code_url, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 'pending', ?6, ?7, ?8, ?9)",
            params![
                order_id,
                authed.user_id,
                req.sku,
                amount_cents,
                currency,
                provider,
                checkout_url,
                qr_code_url,
                now
            ],
        )?;
    }

    state.metrics.inc_billing_checkouts();
    tracing::info!(
        order_id = %order_id,
        user_id = %authed.user_id,
        sku = %req.sku,
        provider = %provider,
        amount_cents = amount_cents,
        currency = %currency,
        "billing.checkout.created"
    );

    Ok(Json(CheckoutResp {
        ok: true,
        order_id,
        sku: req.sku,
        amount_cents,
        currency: currency.to_string(),
        provider_hint: hint.to_string(),
        provider,
        checkout_url,
        qr_code_url,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_checkout_urls(
    state: &CloudState,
    provider: &str,
    order_id: &str,
    user_id: &str,
    sku: &str,
    amount_cents: i64,
    currency: &str,
    return_url: Option<&str>,
    cancel_url: Option<&str>,
) -> Result<(Option<String>, Option<String>), CloudError> {
    if provider == "stripe"
        && let Some(ref sk) = state.stripe_secret_key
        && !sk.trim().is_empty()
    {
        let api_base = state.stripe_api_base.trim_end_matches('/');
        let endpoint = format!("{api_base}/v1/checkout/sessions");
        let success = return_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://wpmmcc.dev/billing/success?order_id={order_id}"));
        let cancel = cancel_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://wpmmcc.dev/billing/cancel?order_id={order_id}"));
        let unit_amount = amount_cents.to_string();
        let stripe_currency = currency.to_ascii_lowercase();
        let prod_name = sku_description_for_currency(sku, currency);

        let form_params = [
            ("mode", "payment"),
            ("success_url", success.as_str()),
            ("cancel_url", cancel.as_str()),
            ("client_reference_id", order_id),
            ("metadata[order_id]", order_id),
            ("metadata[user_id]", user_id),
            ("metadata[sku]", sku),
            (
                "line_items[0][price_data][currency]",
                stripe_currency.as_str(),
            ),
            ("line_items[0][price_data][unit_amount]", unit_amount.as_str()),
            ("line_items[0][price_data][product_data][name]", prod_name),
            ("line_items[0][quantity]", "1"),
        ];

        let client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(15))
            .no_proxy()
            .build()
            .map_err(|e| CloudError::Internal(format!("构建 Stripe HTTP 客户端失败: {e}")))?;

        let resp = client
            .post(&endpoint)
            .bearer_auth(sk.trim())
            .form(&form_params)
            .send()
            .await
            .map_err(|e| CloudError::Internal(format!("请求 Stripe Checkout API 失败: {e}")))?;

        let status = resp.status();
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| CloudError::Internal(format!("解析 Stripe Checkout 响应失败: {e}")))?;
        if !status.is_success() {
            return Err(CloudError::Internal(format!(
                "Stripe Checkout API 返回 {status}: {val}"
            )));
        }
        let checkout_url = val["url"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| CloudError::Internal("Stripe 响应缺少 Checkout URL".to_string()))?;
        return Ok((Some(checkout_url), None));
    }

    if provider == "alipay"
        && let Some(ref gateway) = state.alipay_gateway_url
        && !gateway.trim().is_empty()
    {
        let private_key_pem = state
            .alipay_private_key_pem
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CloudError::Internal(
                    "已配置 Alipay Gateway URL 但缺少 WPMMCC_ALIPAY_PRIVATE_KEY_PEM（官方 RSA2 签名必需）"
                        .to_string(),
                )
            })?;

        let biz_content = serde_json::json!({
            "out_trade_no": order_id,
            "total_amount": format!("{:.2}", amount_cents as f64 / 100.0),
            "subject": sku_description_for_currency(sku, currency),
            "product_code": "FACE_TO_FACE_PAYMENT"
        })
        .to_string();
        let ret_url = return_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://wpmmcc.dev/billing/success?order_id={order_id}"));
        let notify_url = state
            .alipay_notify_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("WPMMCC_PUBLIC_API_URL")
                    .ok()
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                    .map(|base| format!("{base}/v1/billing/webhook/alipay"))
            })
            .unwrap_or_else(|| "https://api.wpmmcc.dev/v1/billing/webhook/alipay".to_string());

        let mut params_map: BTreeMap<&str, String> = BTreeMap::new();
        params_map.insert("app_id", state.alipay_app_id.clone());
        params_map.insert("biz_content", biz_content);
        params_map.insert("charset", "utf-8".to_string());
        params_map.insert("format", "JSON".to_string());
        params_map.insert("method", "alipay.trade.precreate".to_string());
        params_map.insert("notify_url", notify_url);
        params_map.insert("return_url", ret_url);
        params_map.insert("sign_type", "RSA2".to_string());
        params_map.insert(
            "timestamp",
            Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        );
        params_map.insert("version", "1.0".to_string());

        let sign_content = payment_providers::alipay_outbound_sign_content(&params_map);
        let sign =
            payment_providers::rsa_sha256_sign_b64(private_key_pem, sign_content.as_bytes())?;

        let mut form_vec: Vec<(&str, String)> = params_map.into_iter().collect();
        form_vec.push(("sign", sign));

        let client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(15))
            .no_proxy()
            .build()
            .map_err(|e| CloudError::Internal(format!("构建 Alipay HTTP 客户端失败: {e}")))?;

        let resp = client
            .post(gateway.trim())
            .form(&form_vec)
            .send()
            .await
            .map_err(|e| CloudError::Internal(format!("请求 Alipay OpenAPI 失败: {e}")))?;

        let status = resp.status();
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| CloudError::Internal(format!("解析 Alipay OpenAPI 响应失败: {e}")))?;
        if !status.is_success() {
            return Err(CloudError::Internal(format!(
                "Alipay OpenAPI 返回 {status}: {val}"
            )));
        }
        let precreate = &val["alipay_trade_precreate_response"];
        if precreate["code"].as_str() != Some("10000") {
            return Err(CloudError::Internal(format!(
                "Alipay 预下单失败: {val}"
            )));
        }
        let qr_code = precreate["qr_code"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| CloudError::Internal("Alipay 响应缺少 qr_code".to_string()))?;
        let checkout_url = precreate["pay_url"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| qr_code.clone());
        return Ok((Some(checkout_url), Some(qr_code)));
    }

    if provider == "wechat_pay"
        && let Some(ref api_base) = state.wechat_pay_api_base
        && !api_base.trim().is_empty()
    {
        let private_key_pem = state
            .wechat_private_key_pem
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CloudError::Internal(
                    "已配置 WeChat Pay API Base 但缺少 WPMMCC_WECHAT_PRIVATE_KEY_PEM（官方 RSA2048 签名必需）"
                        .to_string(),
                )
            })?;

        let canonical_path = "/v3/pay/transactions/native";
        let endpoint = format!(
            "{}{canonical_path}",
            api_base.trim().trim_end_matches('/')
        );
        let notify_url = state
            .wechat_notify_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("WPMMCC_PUBLIC_API_URL")
                    .ok()
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                    .map(|base| format!("{base}/v1/billing/webhook/wechat"))
            })
            .unwrap_or_else(|| "https://api.wpmmcc.dev/v1/billing/webhook/wechat".to_string());
        let body_str = serde_json::json!({
            "appid": state.wechat_app_id,
            "mchid": state.wechat_mch_id,
            "description": sku_description_for_currency(sku, currency),
            "out_trade_no": order_id,
            "notify_url": notify_url,
            "amount": {
                "total": amount_cents,
                "currency": currency
            }
        })
        .to_string();

        let auth_header = payment_providers::build_wechat_v3_authorization(
            &state.wechat_mch_id,
            &state.wechat_serial_no,
            private_key_pem,
            "POST",
            canonical_path,
            &body_str,
        )?;

        let client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(15))
            .no_proxy()
            .build()
            .map_err(|e| CloudError::Internal(format!("构建 WeChat Pay HTTP 客户端失败: {e}")))?;

        let resp = client
            .post(&endpoint)
            .header("Authorization", auth_header)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .body(body_str)
            .send()
            .await
            .map_err(|e| CloudError::Internal(format!("请求 WeChat Pay v3 API 失败: {e}")))?;

        let status = resp.status();
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| CloudError::Internal(format!("解析 WeChat Pay v3 响应失败: {e}")))?;
        if !status.is_success() {
            return Err(CloudError::Internal(format!(
                "WeChat Pay v3 API 返回 {status}: {val}"
            )));
        }
        let code_url = val["code_url"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| CloudError::Internal("WeChat Pay v3 响应缺少 code_url".to_string()))?;
        return Ok((Some(code_url.clone()), Some(code_url)));
    }

    if matches!(provider, "stripe" | "alipay" | "wechat_pay")
        && !state.allow_mock_checkout_fallback
    {
        tracing::warn!(
            order_id = %order_id,
            provider = %provider,
            has_outbound_gateway = payment_providers::has_outbound_checkout_gateway(state, provider),
            "billing.checkout.rejected_unconfigured_live_provider"
        );
        return Err(CloudError::BadGateway(format!(
            "正式支付渠道 `{provider}` 尚未配置上游商户网关密钥，拒绝生成模拟支付链接"
        )));
    }

    let checkout_url = format!(
        "https://wpmmcc.dev/pay/{provider}/{order_id}?sku={sku}&amount_cents={amount_cents}&currency={currency}"
    );
    let qr_code_url = format!(
        "wpmmcc://pay/{provider}/{order_id}?amount_cents={amount_cents}&currency={currency}"
    );
    Ok((Some(checkout_url), Some(qr_code_url)))
}

pub async fn list_orders(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let orders = if let Some(pg) = &state.pg_store {
        pg.list_user_orders(&authed.user_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, checkout_url, qr_code_url,
                    created_at, paid_at, refunded_at,
                    provider_trade_no, refund_request_id, refund_channel_status, refund_provider_id
             FROM billing_orders
             WHERE user_id = ?1
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![authed.user_id], |r| {
            Ok(OrderRecord {
                order_id: r.get(0)?,
                user_id: r.get(1)?,
                user_email: None,
                sku: r.get(2)?,
                amount_cents: r.get(3)?,
                currency: r.get(4)?,
                refunded_amount_cents: r.get(5)?,
                status: r.get(6)?,
                provider: r.get(7)?,
                checkout_url: r.get(8)?,
                qr_code_url: r.get(9)?,
                created_at: r.get(10)?,
                paid_at: r.get(11)?,
                refunded_at: r.get(12)?,
                provider_trade_no: r.get(13)?,
                refund_request_id: r.get(14)?,
                refund_channel_status: r.get(15)?,
                refund_provider_id: r.get(16)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "orders": orders
    })))
}

pub(crate) fn load_sqlite_order_by_id(
    conn: &rusqlite::Connection,
    order_id: &str,
) -> Result<Option<OrderRecord>, CloudError> {
    conn.query_row(
        "SELECT o.order_id, o.user_id, u.email, o.sku, o.amount_cents, o.currency, o.refunded_amount_cents, o.status, o.provider,
                o.checkout_url, o.qr_code_url, o.created_at, o.paid_at, o.refunded_at,
                o.provider_trade_no, o.refund_request_id, o.refund_channel_status, o.refund_provider_id
         FROM billing_orders o
         JOIN users u ON u.id = o.user_id
         WHERE o.order_id = ?1",
        params![order_id],
        |r| {
            Ok(OrderRecord {
                order_id: r.get(0)?,
                user_id: r.get(1)?,
                user_email: Some(r.get(2)?),
                sku: r.get(3)?,
                amount_cents: r.get(4)?,
                currency: r.get(5)?,
                refunded_amount_cents: r.get(6)?,
                status: r.get(7)?,
                provider: r.get(8)?,
                checkout_url: r.get(9)?,
                qr_code_url: r.get(10)?,
                created_at: r.get(11)?,
                paid_at: r.get(12)?,
                refunded_at: r.get(13)?,
                provider_trade_no: r.get(14)?,
                refund_request_id: r.get(15)?,
                refund_channel_status: r.get(16)?,
                refund_provider_id: r.get(17)?,
            })
        },
    )
    .optional()
    .map_err(CloudError::Db)
}

pub async fn get_order_receipt(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(order_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let order = if let Some(pg) = &state.pg_store {
        pg.get_order_by_id(&order_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        load_sqlite_order_by_id(&conn, &order_id)?
    };

    let Some(ord) = order else {
        return Err(CloudError::NotFound("订单不存在".to_string()));
    };
    if ord.user_id != authed.user_id {
        return Err(CloudError::Unauthorized("无权查看其他账号的订单收据".to_string()));
    }

    let receipt = OrderReceipt {
        receipt_number: format!("RCPT-{}", ord.order_id.to_ascii_uppercase()),
        order_id: ord.order_id.clone(),
        user_id: ord.user_id.clone(),
        email: ord.user_email.clone().unwrap_or(authed.email),
        sku: ord.sku.clone(),
        description: sku_description_for_currency(&ord.sku, &ord.currency).to_string(),
        amount_cents: ord.amount_cents,
        currency: ord.currency.clone(),
        refunded_amount_cents: ord.refunded_amount_cents,
        status: ord.status.clone(),
        provider: ord.provider.clone(),
        checkout_url: ord.checkout_url.clone(),
        qr_code_url: ord.qr_code_url.clone(),
        created_at: ord.created_at.clone(),
        paid_at: ord.paid_at.clone(),
        refunded_at: ord.refunded_at.clone(),
        provider_trade_no: ord.provider_trade_no.clone(),
        refund_channel_status: ord.refund_channel_status.clone(),
        refund_provider_id: ord.refund_provider_id.clone(),
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "receipt_number": receipt.receipt_number,
        "order_id": receipt.order_id,
        "user_id": receipt.user_id,
        "email": receipt.email,
        "sku": receipt.sku,
        "description": receipt.description,
        "amount_cents": receipt.amount_cents,
        "currency": receipt.currency,
        "refunded_amount_cents": receipt.refunded_amount_cents,
        "status": receipt.status,
        "provider": receipt.provider,
        "provider_trade_no": receipt.provider_trade_no,
        "refund_channel_status": receipt.refund_channel_status,
        "refund_provider_id": receipt.refund_provider_id,
        "created_at": receipt.created_at,
        "paid_at": receipt.paid_at,
        "refunded_at": receipt.refunded_at,
        "receipt": receipt
    })))
}

pub async fn billing_webhook(
    State(state): State<CloudState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let sig = headers
        .get("X-Billing-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 X-Billing-Signature 签名".to_string()))?;
    if !verify_hmac_b64(&state.billing_hmac_secret, &body, sig) {
        return Err(CloudError::Unauthorized("支付回调 HMAC 验签失败".to_string()));
    }

    let payload: BillingWebhookPayload = serde_json::from_slice(&body)?;
    let settled = if let Some(pg) = &state.pg_store {
        pg.apply_paid_order_settlement_with_trade(
            &payload.order_id,
            payload.provider_trade_no.as_deref(),
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let s = apply_paid_order_settlement_with_trade(
            &tx,
            &payload.order_id,
            payload.provider_trade_no.as_deref(),
        )?;
        tx.commit()?;
        s
    };
    state.metrics.inc_billing_webhooks();
    tracing::info!(
        order_id = %payload.order_id,
        settled = settled,
        "billing.webhook.settled"
    );
    Ok(Json(serde_json::json!({ "ok": true, "idempotent": !settled })))
}

/// Deterministic chaining calculation for active membership grants.
pub fn compute_chained_membership_expiry(
    grants: &[(DateTime<Utc>, i64)],
) -> Option<DateTime<Utc>> {
    let mut cursor: Option<DateTime<Utc>> = None;
    for &(granted_at, days) in grants {
        let start = match cursor {
            Some(prev_end) if prev_end > granted_at => prev_end,
            _ => granted_at,
        };
        cursor = Some(start + Duration::days(days));
    }
    cursor
}

/// Input grant record for K01 chained annual-cycle window calculation.
#[derive(Debug, Clone)]
pub(crate) struct MembershipGrantWindowInput {
    pub grant_id: String,
    pub granted_at: DateTime<Utc>,
    pub days: i64,
    pub included_remaining_bytes: i64,
}

/// Chained annual-cycle interval `[start, end)` for a single active membership grant.
#[derive(Debug, Clone)]
pub(crate) struct MembershipCycleWindow {
    pub grant_id: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub included_remaining_bytes: i64,
}

/// K01: Compute chained annual-cycle windows `[start_i, end_i)` across active membership grants
/// (strictly matching `compute_chained_membership_expiry`).
pub(crate) fn compute_chained_membership_windows(
    grants: &[MembershipGrantWindowInput],
) -> Vec<MembershipCycleWindow> {
    let mut cursor: Option<DateTime<Utc>> = None;
    let mut windows = Vec::with_capacity(grants.len());
    for g in grants {
        let start = match cursor {
            Some(prev_end) if prev_end > g.granted_at => prev_end,
            _ => g.granted_at,
        };
        let end = start + Duration::days(g.days.max(0));
        cursor = Some(end);
        windows.push(MembershipCycleWindow {
            grant_id: g.grant_id.clone(),
            start,
            end,
            included_remaining_bytes: g.included_remaining_bytes.max(0),
        });
    }
    windows
}

/// K01: Return the single active annual-cycle window covering `now` (`start <= now < end`).
/// Allows a tiny 5ms tolerance for freshly inserted grants if database timestamp rounding
/// (e.g., PostgreSQL microsecond `TIMESTAMPTZ` rounding) places `start` microseconds after `now`.
pub(crate) fn select_active_membership_window(
    windows: &[MembershipCycleWindow],
    now: DateTime<Utc>,
) -> Option<&MembershipCycleWindow> {
    if let Some(exact) = windows.iter().find(|w| w.start <= now && now < w.end) {
        return Some(exact);
    }
    windows
        .iter()
        .find(|w| w.end > now && (w.start - now) <= Duration::milliseconds(5))
}

/// K01: Compute the live active-cycle included relay remaining bytes for SQLite `membership_grants`.
/// Returns `Ok(Some(bytes))` when the user has a `membership_grants` ledger, or `Ok(None)` when
/// no grant ledger rows exist (legacy direct-quota fallback).
pub(crate) fn compute_sqlite_live_included_bytes(
    conn: &rusqlite::Connection,
    user_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<i64>, CloudError> {
    let has_ledger: i64 = conn.query_row(
        "SELECT COUNT(*) FROM membership_grants WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    if has_ledger == 0 {
        return Ok(None);
    }
    let mut stmt = conn.prepare(
        "SELECT grant_id, granted_at, days, included_remaining_bytes
         FROM membership_grants
         WHERE user_id = ?1 AND status = 'active'
         ORDER BY granted_at ASC, CASE WHEN grant_id LIKE 'mgr_legacy_%' THEN 0 ELSE 1 END ASC, grant_id ASC",
    )?;
    let rows = stmt
        .query_map(params![user_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let inputs: Vec<MembershipGrantWindowInput> = rows
        .into_iter()
        .map(|(grant_id, granted_at_str, days, rem_bytes)| {
            let dt = DateTime::parse_from_rfc3339(&granted_at_str)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or(now);
            MembershipGrantWindowInput {
                grant_id,
                granted_at: dt,
                days,
                included_remaining_bytes: rem_bytes.max(0),
            }
        })
        .collect();
    let windows = compute_chained_membership_windows(&inputs);
    let active_rem = select_active_membership_window(&windows, now)
        .map(|w| w.included_remaining_bytes)
        .unwrap_or(0);
    Ok(Some(active_rem))
}

/// R-10: Defensive legacy auto-adoption before mutating or recomputing `membership_grants`.
pub(crate) fn ensure_legacy_membership_backfilled(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    now: DateTime<Utc>,
) -> Result<(), CloudError> {
    let existing_grants: i64 = tx.query_row(
        "SELECT COUNT(*) FROM membership_grants WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    if existing_grants > 0 {
        return Ok(());
    }

    let legacy_row: Option<(String, String)> = tx
        .query_row(
            "SELECT status, expires_at FROM memberships WHERE user_id = ?1",
            params![user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((status, exp_str)) = legacy_row else {
        return Ok(());
    };
    if status != "active" {
        return Ok(());
    }
    let Ok(exp_dt) = DateTime::parse_from_rfc3339(&exp_str).map(|d| d.with_timezone(&Utc)) else {
        return Ok(());
    };
    if exp_dt <= now {
        return Ok(());
    }

    let rem_days = (((exp_dt - now).num_seconds() + 86_399) / 86_400).max(1);
    let inc: i64 = tx
        .query_row(
            "SELECT COALESCE(included_remaining_bytes, 0) FROM relay_quotas WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0)
        .max(0);
    let grant_id = format!("mgr_legacy_{user_id}");
    // Anchor backfilled legacy grant 1ms prior to `now` so any same-transaction renewal strictly chains after it.
    let legacy_granted_str = (now - chrono::Duration::milliseconds(1)).to_rfc3339();
    tx.execute(
        "INSERT OR IGNORE INTO membership_grants
         (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
         VALUES (?1, ?2, NULL, ?3, ?4, ?4, 'active', ?5, NULL)",
        params![grant_id, user_id, rem_days, inc, legacy_granted_str],
    )?;
    Ok(())
}

/// R-10: Defensive legacy auto-adoption before mutating or recomputing `quota_topup_batches`.
pub(crate) fn ensure_legacy_topup_backfilled(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    now_str: &str,
) -> Result<(), CloudError> {
    let existing_batches: i64 = tx.query_row(
        "SELECT COUNT(*) FROM quota_topup_batches WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    if existing_batches > 0 {
        return Ok(());
    }

    let legacy_topup: i64 = tx
        .query_row(
            "SELECT COALESCE(topup_remaining_bytes, 0) FROM relay_quotas WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    if legacy_topup <= 0 {
        return Ok(());
    }

    let batch_id = format!("bat_legacy_{user_id}");
    tx.execute(
        "INSERT OR IGNORE INTO quota_topup_batches
         (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
         VALUES (?1, ?2, NULL, ?3, ?3, 0, 'active', ?4, NULL)",
        params![batch_id, user_id, legacy_topup, now_str],
    )?;
    Ok(())
}

/// Recompute `memberships` expiry and `relay_quotas.included_remaining_bytes` deterministically from active `membership_grants`.
/// K01: Only the single chained annual-cycle window `[start_i, end_i)` covering `now` contributes to
/// `included_remaining_bytes`; expired windows (`end_i <= now`) and future stacked renewals (`start_i > now`)
/// NEVER stack onto the active cycle balance.
pub(crate) fn recompute_sqlite_membership_from_grants(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<String>, CloudError> {
    ensure_legacy_membership_backfilled(tx, user_id, now)?;
    let now_str = now.to_rfc3339();
    let mut stmt = tx.prepare(
        "SELECT grant_id, granted_at, days, included_remaining_bytes
         FROM membership_grants
         WHERE user_id = ?1 AND status = 'active'
         ORDER BY granted_at ASC, CASE WHEN grant_id LIKE 'mgr_legacy_%' THEN 0 ELSE 1 END ASC, grant_id ASC",
    )?;
    let rows = stmt
        .query_map(params![user_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut grant_inputs = Vec::with_capacity(rows.len());
    for (grant_id, granted_at_str, days, rem_bytes) in rows {
        let dt = DateTime::parse_from_rfc3339(&granted_at_str)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or(now);
        grant_inputs.push(MembershipGrantWindowInput {
            grant_id,
            granted_at: dt,
            days,
            included_remaining_bytes: rem_bytes.max(0),
        });
    }

    let windows = compute_chained_membership_windows(&grant_inputs);
    if let Some(exp_dt) = windows.last().map(|w| w.end) {
        let status = if exp_dt > now { "active" } else { "expired" };
        let exp_str = exp_dt.to_rfc3339();
        let active_included_bytes = select_active_membership_window(&windows, now)
            .map(|w| w.included_remaining_bytes)
            .unwrap_or(0);
        tx.execute(
            "INSERT INTO memberships (user_id, status, expires_at, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_id) DO UPDATE SET
               status = excluded.status,
               expires_at = excluded.expires_at,
               updated_at = excluded.updated_at",
            params![user_id, status, exp_str, now_str],
        )?;
        tx.execute(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
             VALUES (?1, ?2, 0, 0, ?3)
             ON CONFLICT(user_id) DO UPDATE SET
               included_remaining_bytes = ?2,
               updated_at = ?3",
            params![user_id, active_included_bytes, now_str],
        )?;
        Ok(Some(exp_str))
    } else {
        tx.execute(
            "UPDATE memberships SET status = 'expired', expires_at = ?2, updated_at = ?2 WHERE user_id = ?1",
            params![user_id, now_str],
        )?;
        tx.execute(
            "UPDATE relay_quotas SET included_remaining_bytes = 0, updated_at = ?2 WHERE user_id = ?1",
            params![user_id, now_str],
        )?;
        Ok(None)
    }
}

/// Recompute `relay_quotas.topup_remaining_bytes` as `SUM(remaining_bytes)` of active `quota_topup_batches`.
pub(crate) fn recompute_sqlite_topup_from_batches(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    now_str: &str,
) -> Result<i64, CloudError> {
    ensure_legacy_topup_backfilled(tx, user_id, now_str)?;
    let active_topup: i64 = tx.query_row(
        "SELECT COALESCE(SUM(remaining_bytes), 0)
         FROM quota_topup_batches
         WHERE user_id = ?1 AND status = 'active'",
        params![user_id],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
         VALUES (?1, 0, ?2, 0, ?3)
         ON CONFLICT(user_id) DO UPDATE SET
           topup_remaining_bytes = ?2,
           updated_at = ?3",
        params![user_id, active_topup, now_str],
    )?;
    Ok(active_topup)
}

/// Record an admin complimentary membership grant (`order_id = NULL`) and recompute membership summary.
pub(crate) fn grant_sqlite_comp_membership(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    days: i64,
    now: DateTime<Utc>,
) -> Result<String, CloudError> {
    ensure_legacy_membership_backfilled(tx, user_id, now)?;
    let grant_id = next_ledger_id("mgr");
    let now_str = now.to_rfc3339();
    tx.execute(
        "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
         VALUES (?1, ?2, NULL, ?3, ?4, ?4, 'active', ?5, NULL)",
        params![grant_id, user_id, days, ONE_TB_BYTES, now_str],
    )?;
    let exp = recompute_sqlite_membership_from_grants(tx, user_id, now)?
        .unwrap_or_else(|| (now + Duration::days(days)).to_rfc3339());
    Ok(exp)
}

pub(crate) fn find_order_id_by_provider_ref(
    conn: &rusqlite::Connection,
    trade_no: Option<&str>,
    refund_request_id: Option<&str>,
    refund_provider_id: Option<&str>,
) -> Result<Option<String>, CloudError> {
    if let Some(tn) = trade_no.map(str::trim).filter(|s| !s.is_empty())
        && let Some(id) = conn
            .query_row(
                "SELECT order_id FROM billing_orders WHERE provider_trade_no = ?1 ORDER BY created_at DESC LIMIT 1",
                params![tn],
                |r| r.get::<_, String>(0),
            )
            .optional()?
    {
        return Ok(Some(id));
    }
    if let Some(rr) = refund_request_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some(id) = conn
            .query_row(
                "SELECT order_id FROM billing_orders WHERE refund_request_id = ?1 ORDER BY created_at DESC LIMIT 1",
                params![rr],
                |r| r.get::<_, String>(0),
            )
            .optional()?
    {
        return Ok(Some(id));
    }
    if let Some(rp) = refund_provider_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some(id) = conn
            .query_row(
                "SELECT order_id FROM billing_orders WHERE refund_provider_id = ?1 ORDER BY created_at DESC LIMIT 1",
                params![rp],
                |r| r.get::<_, String>(0),
            )
            .optional()?
    {
        return Ok(Some(id));
    }
    Ok(None)
}

/// Apply paid settlement with optional upstream `provider_trade_no` linkage and order-level entitlement ledger entry.
pub(crate) fn apply_paid_order_settlement_with_trade(
    tx: &rusqlite::Transaction<'_>,
    order_id: &str,
    provider_trade_no: Option<&str>,
) -> Result<bool, CloudError> {
    apply_paid_order_settlement_verified(tx, order_id, provider_trade_no, None, None)
}

/// S-01 + R-10: Apply paid settlement with strict inbound amount/currency verification and legacy backfill.
pub(crate) fn apply_paid_order_settlement_verified(
    tx: &rusqlite::Transaction<'_>,
    order_id: &str,
    provider_trade_no: Option<&str>,
    expected_amount_cents: Option<i64>,
    expected_currency: Option<&str>,
) -> Result<bool, CloudError> {
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let clean_trade_no = provider_trade_no.map(str::trim).filter(|s| !s.is_empty());

    let order: Option<(String, String, String, i64, String)> = tx
        .query_row(
            "SELECT user_id, sku, status, amount_cents, currency FROM billing_orders WHERE order_id = ?1",
            params![order_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((user_id, sku, status, amount_cents, currency)) = order else {
        return Err(CloudError::NotFound("订单不存在".to_string()));
    };

    if let Some(amt) = expected_amount_cents
        && amt != amount_cents
    {
        return Err(CloudError::BadRequest(format!(
            "回调实付金额与订单金额不匹配: 回调={amt}, 订单={amount_cents}"
        )));
    }
    if let Some(cur) = expected_currency.map(str::trim).filter(|s| !s.is_empty())
        && !cur.eq_ignore_ascii_case(&currency)
    {
        return Err(CloudError::BadRequest(format!(
            "回调币种与订单币种不匹配: 回调={cur}, 订单={currency}"
        )));
    }

    if status == "paid" {
        if let Some(tn) = clean_trade_no {
            tx.execute(
                "UPDATE billing_orders SET provider_trade_no = COALESCE(provider_trade_no, ?2) WHERE order_id = ?1",
                params![order_id, tn],
            )?;
        }
        return Ok(false);
    }
    if status == "refunded" || status == "refund_pending" {
        return Err(CloudError::Conflict("已退款或退款中的订单不可重新核销".to_string()));
    }

    tx.execute(
        "UPDATE billing_orders
         SET status = 'paid',
             paid_at = ?2,
             provider_trade_no = COALESCE(?3, provider_trade_no)
         WHERE order_id = ?1",
        params![order_id, now_str, clean_trade_no],
    )?;

    // S2: Late payment webhook on a deleted account must reconcile the order without
    // reactivating membership or relay quota entitlements.
    let user_status: Option<String> = tx
        .query_row(
            "SELECT status FROM users WHERE id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?;
    if user_status.as_deref() == Some("deleted") {
        crate::admin::insert_sqlite_audit_log(
            tx,
            "system:billing_webhook",
            "billing.paid_after_account_deleted",
            order_id,
            &serde_json::json!({
                "order_id": order_id,
                "user_id": user_id,
                "sku": sku,
                "amount_cents": amount_cents,
                "currency": currency,
                "provider_trade_no": clean_trade_no,
                "entitlement_activated": false
            }),
        )?;
        return Ok(false);
    }

    if sku == "membership_annual_15usd" {
        ensure_legacy_membership_backfilled(tx, &user_id, now)?;
        let grant_id = next_ledger_id("mgr");
        tx.execute(
            "INSERT OR IGNORE INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
             VALUES (?1, ?2, ?3, 365, ?4, ?4, 'active', ?5, NULL)",
            params![grant_id, user_id, order_id, ONE_TB_BYTES, now_str],
        )?;
        recompute_sqlite_membership_from_grants(tx, &user_id, now)?;
    } else if sku == "relay_topup_1tb_3usd" {
        ensure_legacy_topup_backfilled(tx, &user_id, &now_str)?;
        let batch_id = next_ledger_id("bat");
        tx.execute(
            "INSERT OR IGNORE INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?4, 0, 'active', ?5, NULL)",
            params![batch_id, user_id, order_id, ONE_TB_BYTES, now_str],
        )?;
        recompute_sqlite_topup_from_batches(tx, &user_id, &now_str)?;
    }

    Ok(true)
}

/// R-11 + S-04: Record a partial or full refund event; ONLY revoke entitlements once cumulative refunds cover `order.amount_cents`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_partial_or_full_refund(
    tx: &rusqlite::Transaction<'_>,
    order_id: &str,
    refund_event_key: &str,
    refund_amount_cents: Option<i64>,
    is_cumulative: bool,
    refund_request_id: Option<&str>,
    refund_provider_id: Option<&str>,
) -> Result<&'static str, CloudError> {
    let now_str = Utc::now().to_rfc3339();
    let clean_req_id = refund_request_id.map(str::trim).filter(|s| !s.is_empty());
    let clean_prov_id = refund_provider_id.map(str::trim).filter(|s| !s.is_empty());

    let order: Option<(i64, String)> = tx
        .query_row(
            "SELECT amount_cents, status FROM billing_orders WHERE order_id = ?1",
            params![order_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((amount_cents, status)) = order else {
        return Err(CloudError::NotFound("订单不存在".to_string()));
    };
    if status == "refunded" {
        return Ok("already_refunded");
    }

    let Some(amt) = refund_amount_cents else {
        let refunded = apply_order_refund_with_channel(
            tx,
            order_id,
            clean_req_id,
            Some("succeeded"),
            clean_prov_id,
        )?;
        return Ok(if refunded {
            "refunded"
        } else {
            "already_refunded"
        });
    };

    if amt <= 0 {
        return Err(CloudError::BadRequest("退款金额必须大于 0".to_string()));
    }

    let stored_key = if is_cumulative && !refund_event_key.starts_with("stripe_cum:") {
        format!("stripe_cum:{refund_event_key}")
    } else {
        refund_event_key.to_string()
    };

    let inserted = tx.execute(
        "INSERT OR IGNORE INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![stored_key, order_id, amt, now_str],
    )?;
    if inserted == 0 {
        return Ok("duplicate_partial_refund");
    }

    // R-11 + N-40: Recompute itemized refunds vs cumulative charge snapshots separately so mixed
    // `charge.refunded` + `refund.updated` events (including legacy pre-upgrade `stripe_evt:*`
    // and `stripe_ch:*` cumulative keys) NEVER double-count the same refund, and `failed_re:*`
    // failure tombstones NEVER interfere with refund totals.
    let (itemized_sum, cumulative_floor): (i64, i64) = tx.query_row(
        "SELECT
             COALESCE(SUM(CASE WHEN refund_key NOT LIKE 'stripe_cum:%' AND refund_key NOT LIKE 'stripe_evt:%' AND refund_key NOT LIKE 'stripe_ch:%' AND refund_key NOT LIKE 'failed_re:%' THEN amount_cents ELSE 0 END), 0),
             COALESCE(MAX(CASE WHEN refund_key LIKE 'stripe_cum:%' OR refund_key LIKE 'stripe_evt:%' OR refund_key LIKE 'stripe_ch:%' THEN amount_cents ELSE 0 END), 0)
         FROM billing_refund_events
         WHERE order_id = ?1
           AND refund_key NOT LIKE 'failed_re:%'",
        params![order_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let new_refunded = itemized_sum.max(cumulative_floor);

    if new_refunded < amount_cents {
        tx.execute(
            "UPDATE billing_orders
             SET refunded_amount_cents = ?2,
                 refund_channel_status = 'partially_refunded',
                 refund_request_id = COALESCE(?3, refund_request_id),
                 refund_provider_id = COALESCE(?4, refund_provider_id)
             WHERE order_id = ?1 AND status != 'refunded'",
            params![order_id, new_refunded, clean_req_id, clean_prov_id],
        )?;
        return Ok("partially_refunded");
    }

    tx.execute(
        "UPDATE billing_orders
         SET refunded_amount_cents = amount_cents
         WHERE order_id = ?1",
        params![order_id],
    )?;
    let refunded = apply_order_refund_with_channel(
        tx,
        order_id,
        clean_req_id,
        Some("succeeded"),
        clean_prov_id,
    )?;
    Ok(if refunded {
        "refunded"
    } else {
        "already_refunded"
    })
}

/// Revert ONLY this order's entitlement and persist upstream refund channel state (`true` if newly refunded).
pub(crate) fn apply_order_refund_with_channel(
    tx: &rusqlite::Transaction<'_>,
    order_id: &str,
    refund_request_id: Option<&str>,
    refund_channel_status: Option<&str>,
    refund_provider_id: Option<&str>,
) -> Result<bool, CloudError> {
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let clean_req_id = refund_request_id.map(str::trim).filter(|s| !s.is_empty());
    let clean_chan_status = refund_channel_status
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let clean_prov_id = refund_provider_id.map(str::trim).filter(|s| !s.is_empty());

    let order: Option<(String, String, String)> = tx
        .query_row(
            "SELECT user_id, sku, status FROM billing_orders WHERE order_id = ?1",
            params![order_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((user_id, sku, status)) = order else {
        return Err(CloudError::NotFound("订单不存在".to_string()));
    };
    if status == "refunded" {
        return Ok(false);
    }

    tx.execute(
        "UPDATE billing_orders
         SET status = 'refunded',
             refunded_amount_cents = amount_cents,
             refunded_at = ?2,
             refund_request_id = COALESCE(?3, refund_request_id),
             refund_channel_status = COALESCE(?4, refund_channel_status),
             refund_provider_id = COALESCE(?5, refund_provider_id)
         WHERE order_id = ?1",
        params![order_id, now_str, clean_req_id, clean_chan_status, clean_prov_id],
    )?;

    if status == "paid" || status == "refund_pending" {
        if sku == "membership_annual_15usd" {
            let remaining_legacy_orders: i64 = tx.query_row(
                "SELECT COUNT(*)
                 FROM billing_orders o
                 WHERE o.user_id = ?1
                   AND o.sku = 'membership_annual_15usd'
                   AND o.status IN ('paid', 'refund_pending')
                   AND NOT EXISTS (
                       SELECT 1 FROM membership_grants g
                       WHERE g.order_id = o.order_id
                         AND g.grant_id NOT LIKE 'mgr_legacy_%'
                   )",
                params![user_id],
                |r| r.get(0),
            )?;
            let matched_grant: Option<(String, i64, i64)> = tx
                .query_row(
                    "SELECT grant_id, days, included_remaining_bytes
                     FROM membership_grants
                     WHERE order_id = ?1 AND status = 'active'",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((gid, days, inc_rem)) = matched_grant {
                if gid.starts_with("mgr_legacy_") && remaining_legacy_orders > 0 && days > 365 {
                    let new_days = days - 365;
                    let new_inc = (inc_rem - ONE_TB_BYTES).max(0);
                    tx.execute(
                        "UPDATE membership_grants
                         SET days = ?2, included_remaining_bytes = ?3, order_id = NULL
                         WHERE grant_id = ?1",
                        params![gid, new_days, new_inc],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE membership_grants
                         SET status = 'revoked', included_remaining_bytes = 0, revoked_at = ?2
                         WHERE grant_id = ?1",
                        params![gid, now_str],
                    )?;
                }
            } else {
                // R-10 fallback: revoke or decrement backfilled legacy `mgr_legacy_*` grant
                // (`order_id IS NULL`, or multi-year legacy grant with `days > 365`).
                let legacy: Option<(String, i64, i64)> = tx
                    .query_row(
                        "SELECT grant_id, days, included_remaining_bytes
                         FROM membership_grants
                         WHERE user_id = ?1
                           AND grant_id LIKE 'mgr_legacy_%'
                           AND status = 'active'
                           AND (order_id IS NULL OR days > 365)
                         ORDER BY CASE WHEN order_id IS NULL THEN 0 ELSE 1 END, granted_at DESC, grant_id DESC
                         LIMIT 1",
                        params![user_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                if let Some((gid, days, inc_rem)) = legacy {
                    if remaining_legacy_orders == 0 || days <= 365 {
                        tx.execute(
                            "UPDATE membership_grants
                             SET status = 'revoked', included_remaining_bytes = 0, revoked_at = ?2
                             WHERE grant_id = ?1",
                            params![gid, now_str],
                        )?;
                    } else {
                        let new_days = days - 365;
                        let new_inc = (inc_rem - ONE_TB_BYTES).max(0);
                        tx.execute(
                            "UPDATE membership_grants
                             SET days = ?2, included_remaining_bytes = ?3
                             WHERE grant_id = ?1",
                            params![gid, new_days, new_inc],
                        )?;
                    }
                }
            }
            let ledger_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM membership_grants WHERE user_id = ?1",
                params![user_id],
                |r| r.get(0),
            )?;
            if ledger_count > 0 {
                recompute_sqlite_membership_from_grants(tx, &user_id, now)?;
            } else {
                tx.execute(
                    "UPDATE memberships SET status = 'expired', expires_at = ?2, updated_at = ?2 WHERE user_id = ?1",
                    params![user_id, now_str],
                )?;
                tx.execute(
                    "UPDATE relay_quotas SET included_remaining_bytes = 0, updated_at = ?2 WHERE user_id = ?1",
                    params![user_id, now_str],
                )?;
            }
        } else if sku == "relay_topup_1tb_3usd" {
            let matched_batch: Option<(String, i64)> = tx
                .query_row(
                    "SELECT batch_id, remaining_bytes
                     FROM quota_topup_batches
                     WHERE order_id = ?1 AND status = 'active'",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((bid, rem)) = matched_batch {
                if bid.starts_with("bat_legacy_") && rem > ONE_TB_BYTES {
                    let new_rem = (rem - ONE_TB_BYTES).max(0);
                    tx.execute(
                        "UPDATE quota_topup_batches
                         SET remaining_bytes = ?2, order_id = NULL
                         WHERE batch_id = ?1",
                        params![bid, new_rem],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE quota_topup_batches
                         SET status = 'revoked', remaining_bytes = 0, revoked_at = ?2
                         WHERE batch_id = ?1",
                        params![bid, now_str],
                    )?;
                }
            } else {
                // R-10 fallback: deduct up to 1TB across active legacy `bat_legacy_*` batches
                // (`order_id IS NULL`, or multi-TB legacy batch with `remaining_bytes > ONE_TB_BYTES`).
                let mut stmt = tx.prepare(
                    "SELECT batch_id, remaining_bytes
                     FROM quota_topup_batches
                     WHERE user_id = ?1
                       AND batch_id LIKE 'bat_legacy_%'
                       AND status = 'active'
                       AND (order_id IS NULL OR remaining_bytes > ?2)
                     ORDER BY CASE WHEN order_id IS NULL THEN 0 ELSE 1 END, created_at DESC, batch_id DESC",
                )?;
                let legacy_batches = stmt
                    .query_map(params![user_id, ONE_TB_BYTES], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                drop(stmt);

                let mut to_deduct = ONE_TB_BYTES;
                for (bid, rem) in legacy_batches {
                    if to_deduct <= 0 {
                        break;
                    }
                    let take = to_deduct.min(rem.max(0));
                    let new_rem = (rem - take).max(0);
                    if new_rem == 0 {
                        tx.execute(
                            "UPDATE quota_topup_batches
                             SET remaining_bytes = 0, status = 'revoked', revoked_at = ?2
                             WHERE batch_id = ?1",
                            params![bid, now_str],
                        )?;
                    } else {
                        tx.execute(
                            "UPDATE quota_topup_batches
                             SET remaining_bytes = ?2
                             WHERE batch_id = ?1",
                            params![bid, new_rem],
                        )?;
                    }
                    to_deduct -= take;
                }
            }
            let batch_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM quota_topup_batches WHERE user_id = ?1",
                params![user_id],
                |r| r.get(0),
            )?;
            if batch_count > 0 {
                recompute_sqlite_topup_from_batches(tx, &user_id, &now_str)?;
            } else {
                tx.execute(
                    "UPDATE relay_quotas
                     SET topup_remaining_bytes = MAX(0, topup_remaining_bytes - ?2), updated_at = ?3
                     WHERE user_id = ?1",
                    params![user_id, ONE_TB_BYTES, now_str],
                )?;
            }
        }
    }

    Ok(true)
}

/// S3 + N-40 + N-41 + R4-15: Revert an order stuck in `refund_pending` back to `paid` when upstream async refund
/// fails/cancels, recording a durable `failed_re:<id>` tombstone and enforcing strict `refund_provider_id`
/// or `refund_attempt_id` correlation so stale/unattributed failure webhooks can NEVER revert or overwrite
/// a newer refund attempt (even while `refund_provider_id IS NULL`).
pub(crate) fn revert_failed_refund_pending(
    tx: &rusqlite::Transaction<'_>,
    order_id: &str,
    channel_status: &str,
    refund_provider_id: Option<&str>,
    refund_attempt_id: Option<&str>,
) -> Result<bool, CloudError> {
    let clean_status = channel_status.trim();
    let status_val = if clean_status.is_empty() {
        "failed"
    } else {
        clean_status
    };
    let clean_prov_id = refund_provider_id.map(str::trim).filter(|s| !s.is_empty());
    let clean_attempt_id = refund_attempt_id.map(str::trim).filter(|s| !s.is_empty());

    // N-40 / N-41 / R4-15: Always record a durable failure tombstone (`amount_cents = 0`) when provider refund ID is present.
    if let Some(re_id) = clean_prov_id {
        let tombstone_key = format!("failed_re:{re_id}");
        let now_str = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT OR IGNORE INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
             SELECT ?1, order_id, 0, ?3 FROM billing_orders WHERE order_id = ?2",
            params![tombstone_key, order_id, now_str],
        )?;
    }

    let updated = tx.execute(
        "UPDATE billing_orders
         SET status = 'paid',
             refund_channel_status = ?2,
             refund_provider_id = COALESCE(refund_provider_id, ?3)
         WHERE order_id = ?1
           AND status = 'refund_pending'
           AND (
               (?3 IS NOT NULL AND refund_provider_id IS NOT NULL AND refund_provider_id = ?3)
               OR (?4 IS NOT NULL AND refund_attempt_id IS NOT NULL AND refund_attempt_id = ?4)
           )",
        params![order_id, status_val, clean_prov_id, clean_attempt_id],
    )?;
    Ok(updated > 0)
}

pub async fn ingest_relay_usage(
    State(state): State<CloudState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let sig = headers
        .get("X-Relay-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 X-Relay-Signature 签名".to_string()))?;
    if !verify_hmac_b64(&state.internal_hmac_secret, &body, sig) {
        return Err(CloudError::Unauthorized("中转计量回调 HMAC 验签失败".to_string()));
    }

    let payload: RelayUsageBatchPayload = serde_json::from_slice(&body)?;
    let (applied, duplicates, user_balances) = if let Some(pg) = &state.pg_store {
        pg.ingest_relay_usage(&payload.reports).await?
    } else {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let mut applied = 0u32;
        let mut duplicates = 0u32;
        let touched_users: BTreeSet<String> = payload
            .reports
            .iter()
            .map(|r| r.user_id.clone())
            .collect();

        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        for rep in payload.reports {
            if rep.bytes < 0 || (rep.bytes == 0 && !rep.finalize) {
                continue;
            }
            let rsv_opt = rep
                .reservation_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO relay_usage_events (event_id, user_id, shared_project_id, reservation_id, bytes, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![rep.event_id, rep.user_id, rep.shared_project_id, rsv_opt, rep.bytes, now_str],
            )?;
            if inserted == 0 {
                duplicates = duplicates.saturating_add(1);
                continue;
            }

            if rep.bytes > 0 {
                let quota: Option<(i64, i64)> = tx
                    .query_row(
                        "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = ?1",
                        params![rep.user_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let (inc, top) = quota.unwrap_or((0, 0));

                // 1. K01: Deduct from the active annual-cycle window `[start_i, end_i)` covering `now` ONLY
                // (never deduct from expired cycles or future pre-renewed cycles).
                let has_grant_ledger: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM membership_grants WHERE user_id = ?1",
                    params![rep.user_id],
                    |r| r.get(0),
                )?;
                let (from_inc, new_inc) = if has_grant_ledger > 0 {
                    let mut g_stmt = tx.prepare(
                        "SELECT grant_id, granted_at, days, included_remaining_bytes
                         FROM membership_grants
                         WHERE user_id = ?1 AND status = 'active'
                         ORDER BY granted_at ASC, CASE WHEN grant_id LIKE 'mgr_legacy_%' THEN 0 ELSE 1 END ASC, grant_id ASC",
                    )?;
                    let grants = g_stmt
                        .query_map(params![rep.user_id], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, i64>(2)?,
                                r.get::<_, i64>(3)?,
                            ))
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    drop(g_stmt);

                    let grant_inputs: Vec<MembershipGrantWindowInput> = grants
                        .into_iter()
                        .map(|(grant_id, granted_at_str, days, g_rem)| {
                            let dt = DateTime::parse_from_rfc3339(&granted_at_str)
                                .map(|d| d.with_timezone(&Utc))
                                .unwrap_or(now);
                            MembershipGrantWindowInput {
                                grant_id,
                                granted_at: dt,
                                days,
                                included_remaining_bytes: g_rem.max(0),
                            }
                        })
                        .collect();
                    let windows = compute_chained_membership_windows(&grant_inputs);

                    if let Some(active_win) = select_active_membership_window(&windows, now) {
                        let take = rep.bytes.min(active_win.included_remaining_bytes);
                        if take > 0 {
                            tx.execute(
                                "UPDATE membership_grants
                                 SET included_remaining_bytes = included_remaining_bytes - ?2
                                 WHERE grant_id = ?1",
                                params![active_win.grant_id, take],
                            )?;
                        }
                        let updated_inc = active_win.included_remaining_bytes.saturating_sub(take);
                        (take, updated_inc)
                    } else {
                        (0, 0)
                    }
                } else {
                    let take = rep.bytes.min(inc);
                    (take, inc.saturating_sub(take))
                };

                // 2. Overflow deducts FIFO across active quota_topup_batches (ordered by created_at ASC, batch_id ASC).
                let overflow = rep.bytes.saturating_sub(from_inc);
                let has_topup_batches: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM quota_topup_batches WHERE user_id = ?1",
                    params![rep.user_id],
                    |r| r.get(0),
                )?;
                let new_top = if has_topup_batches > 0 {
                    if overflow > 0 {
                        let mut b_stmt = tx.prepare(
                            "SELECT batch_id, remaining_bytes
                             FROM quota_topup_batches
                             WHERE user_id = ?1 AND status = 'active' AND remaining_bytes > 0
                             ORDER BY created_at ASC, batch_id ASC",
                        )?;
                        let batches = b_stmt
                            .query_map(params![rep.user_id], |r| {
                                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                            })?
                            .collect::<Result<Vec<_>, _>>()?;
                        drop(b_stmt);

                        let mut rem = overflow;
                        for (batch_id, b_rem) in batches {
                            if rem <= 0 {
                                break;
                            }
                            let take = rem.min(b_rem);
                            tx.execute(
                                "UPDATE quota_topup_batches
                                 SET remaining_bytes = remaining_bytes - ?2,
                                     consumed_bytes = consumed_bytes + ?2
                                 WHERE batch_id = ?1",
                                params![batch_id, take],
                            )?;
                            rem -= take;
                        }
                    }
                    tx.query_row(
                        "SELECT COALESCE(SUM(remaining_bytes), 0)
                         FROM quota_topup_batches
                         WHERE user_id = ?1 AND status = 'active'",
                        params![rep.user_id],
                        |r| r.get(0),
                    )?
                } else {
                    let from_top = overflow.min(top);
                    top.saturating_sub(from_top)
                };

                tx.execute(
                    "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                     VALUES (?1, 0, 0, ?2, ?3)
                     ON CONFLICT(user_id) DO UPDATE SET
                       included_remaining_bytes = ?4,
                       topup_remaining_bytes = ?5,
                       total_used_bytes = total_used_bytes + ?2,
                       updated_at = ?3",
                    params![rep.user_id, rep.bytes, now_str, new_inc, new_top],
                )?;
            }

            let mut reservation_updated = false;
            if let Some(rsv_id) = rsv_opt {
                let updated = tx.execute(
                    "UPDATE relay_quota_reservations
                     SET consumed_bytes = MIN(reserved_bytes, consumed_bytes + ?2),
                         status = CASE
                             WHEN ?3 = 1 AND status = 'active' THEN 'settled'
                             WHEN status = 'active' AND consumed_bytes + ?2 >= reserved_bytes THEN 'settled'
                             ELSE status
                         END,
                         updated_at = ?4
                     WHERE reservation_id = ?1 AND user_id = ?5",
                    params![
                        rsv_id,
                        rep.bytes,
                        if rep.finalize { 1i64 } else { 0i64 },
                        now_str,
                        rep.user_id
                    ],
                )?;
                reservation_updated = updated > 0;
            }

            if rep.bytes > 0 || reservation_updated {
                applied = applied.saturating_add(1);
            }
        }

        let mut balances = BTreeMap::new();
        for uid in touched_users {
            let row: Option<(i64, i64, i64)> = tx
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes, total_used_bytes
                     FROM relay_quotas WHERE user_id = ?1",
                    params![uid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let (inc, top, used) = row.unwrap_or((0, 0, 0));
            balances.insert(
                uid,
                UserRelayBalance {
                    total_used_bytes: used.max(0) as u64,
                    remaining_bytes: inc.max(0).saturating_add(top.max(0)) as u64,
                },
            );
        }

        tx.commit()?;
        (applied, duplicates, balances)
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "applied": applied,
        "duplicates_skipped": duplicates,
        "user_balances": user_balances
    })))
}
