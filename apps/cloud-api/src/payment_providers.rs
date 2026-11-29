//! Concrete payment webhook adapters for Stripe (`Stripe-Signature` t,v1 replay guard), Alipay, and WeChat Pay.

use axum::{
    Json,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::HeaderMap,
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::hmac;
use serde::Deserialize;

use crate::{
    CloudError, CloudState, billing,
    storage::hmac_sha256_hex,
};

const MAX_REPLAY_SKEW_SECS: i64 = 300;

#[derive(Debug, Deserialize)]
pub struct ProviderWebhookPayload {
    pub event_type: Option<String>,
    pub order_id: String,
}

pub async fn provider_webhook(
    State(state): State<CloudState>,
    AxumPath(provider): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let now = Utc::now().timestamp();
    match provider.as_str() {
        "stripe" => verify_stripe_header(&state.billing_hmac_secret, &headers, &body, now)?,
        "alipay" => verify_alipay_header(&state.billing_hmac_secret, &headers, &body)?,
        "wechat_pay" | "wechat" => {
            verify_wechat_headers(&state.billing_hmac_secret, &headers, &body, now)?;
        }
        other => {
            return Err(CloudError::BadRequest(format!("不支持的支付通道: {other}")));
        }
    }

    let payload: ProviderWebhookPayload = serde_json::from_slice(&body)?;
    let event = payload
        .event_type
        .as_deref()
        .unwrap_or("checkout.session.completed")
        .trim();

    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction()?;

    let action = match event {
        "charge.refunded" | "TRADE_CLOSED" | "REFUND.SUCCESS" => {
            let refunded = billing::apply_order_refund(&tx, &payload.order_id)?;
            if refunded { "refunded" } else { "already_refunded" }
        }
        _ => {
            let settled = billing::apply_paid_order_settlement(&tx, &payload.order_id)?;
            if settled { "paid" } else { "idempotent_paid" }
        }
    };

    tx.commit()?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "provider": provider,
        "order_id": payload.order_id,
        "action": action
    })))
}

fn verify_stripe_header(
    secret: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: i64,
) -> Result<(), CloudError> {
    let raw = headers
        .get("Stripe-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 Stripe-Signature 头".to_string()))?;

    let mut ts_opt: Option<i64> = None;
    let mut sigs: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        if k == "t" {
            ts_opt = v.parse::<i64>().ok();
        } else if k == "v1" {
            sigs.push(v.to_ascii_lowercase());
        }
    }

    let ts = ts_opt.ok_or_else(|| CloudError::Unauthorized("Stripe-Signature 缺少时间戳 t".to_string()))?;
    if (now - ts).abs() > MAX_REPLAY_SKEW_SECS {
        return Err(CloudError::Unauthorized("Stripe 回调时间戳超出 5 分钟防重放窗口".to_string()));
    }

    let mut signed_payload = format!("{ts}.").into_bytes();
    signed_payload.extend_from_slice(body);
    let expected = hmac_sha256_hex(secret.as_bytes(), &signed_payload);
    if !sigs.iter().any(|s| constant_time_eq_ascii(s, &expected)) {
        return Err(CloudError::Unauthorized("Stripe-Signature HMAC-SHA256 验签失败".to_string()));
    }
    Ok(())
}

fn verify_alipay_header(secret: &str, headers: &HeaderMap, body: &[u8]) -> Result<(), CloudError> {
    let sig = headers
        .get("X-Alipay-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 X-Alipay-Signature 头".to_string()))?;
    let expected_hex = hmac_sha256_hex(secret.as_bytes(), body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let expected_b64 = B64.encode(hmac::sign(&key, body).as_ref());
    if !constant_time_eq_ascii(sig, &expected_hex) && !constant_time_eq_ascii(sig, &expected_b64) {
        return Err(CloudError::Unauthorized("支付宝异步通知验签失败".to_string()));
    }
    Ok(())
}

fn verify_wechat_headers(
    secret: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: i64,
) -> Result<(), CloudError> {
    let ts_str = headers
        .get("Wechatpay-Timestamp")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 Wechatpay-Timestamp 头".to_string()))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| CloudError::Unauthorized("Wechatpay-Timestamp 格式无效".to_string()))?;
    if (now - ts).abs() > MAX_REPLAY_SKEW_SECS {
        return Err(CloudError::Unauthorized("微信支付回调时间戳超出防重放窗口".to_string()));
    }
    let nonce = headers
        .get("Wechatpay-Nonce")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get("Wechatpay-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 Wechatpay-Signature 头".to_string()))?;

    let mut message = format!("{ts}\n{nonce}\n").into_bytes();
    message.extend_from_slice(body);
    message.push(b'\n');

    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let expected_b64 = B64.encode(hmac::sign(&key, &message).as_ref());
    if !constant_time_eq_ascii(sig, &expected_b64) {
        return Err(CloudError::Unauthorized("微信支付回调验签失败".to_string()));
    }
    Ok(())
}

fn constant_time_eq_ascii(a: &str, b: &str) -> bool {
    let ab = a.trim().as_bytes();
    let bb = b.trim().as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
