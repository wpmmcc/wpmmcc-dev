//! $15/year membership + $3/1TB persistent top-up billing & idempotent relay usage deduction.

use axum::{
    Json,
    body::Bytes,
    extract::State,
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
        ONE_TB_BYTES, PRICE_MEMBERSHIP_CENTS, PRICE_TOPUP_1TB_CENTS, is_user_active_paid_member,
    },
    verify_hmac_b64,
};

#[derive(Debug, Deserialize)]
pub struct CheckoutReq {
    pub sku: String,
}

#[derive(Debug, Serialize)]
pub struct CheckoutResp {
    pub ok: bool,
    pub order_id: String,
    pub sku: String,
    pub amount_cents: i64,
    pub provider_hint: String,
}

#[derive(Debug, Deserialize)]
pub struct BillingWebhookPayload {
    pub order_id: String,
}

#[derive(Debug, Deserialize)]
pub struct RelayUsageItem {
    pub event_id: String,
    pub user_id: String,
    pub shared_project_id: String,
    pub bytes: i64,
}

#[derive(Debug, Deserialize)]
pub struct RelayUsageBatchPayload {
    pub reports: Vec<RelayUsageItem>,
}

pub async fn checkout(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<CheckoutReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    let (amount_cents, hint) = match req.sku.as_str() {
        "membership_annual_15usd" => (PRICE_MEMBERSHIP_CENTS, "Stripe / Alipay / WeChat ($15/year)"),
        "relay_topup_1tb_3usd" => {
            let conn = state.db.conn.lock().expect("db lock");
            if !is_user_active_paid_member(&conn, &authed.user_id)? {
                return Err(CloudError::ForbiddenQuota(
                    "加购 $3/1TB 中转流量包前须先开通 $15/年 付费会员".to_string(),
                ));
            }
            (PRICE_TOPUP_1TB_CENTS, "Stripe / Alipay / WeChat ($3 / 1TB)")
        }
        other => {
            return Err(CloudError::BadRequest(format!("未知商业 SKU: {other}")));
        }
    };

    let order_id = format!("ord_{}", Uuid::new_v4().simple());
    let now = Utc::now().to_rfc3339();
    {
        let conn = state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, status, created_at)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5)",
            params![order_id, authed.user_id, req.sku, amount_cents, now],
        )?;
    }

    Ok(Json(CheckoutResp {
        ok: true,
        order_id,
        sku: req.sku,
        amount_cents,
        provider_hint: hint.to_string(),
    }))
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
    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction()?;
    let settled = apply_paid_order_settlement(&tx, &payload.order_id)?;
    tx.commit()?;
    Ok(Json(serde_json::json!({ "ok": true, "idempotent": !settled })))
}

/// Apply paid settlement for an order inside an active transaction (`true` if newly settled, `false` if already paid).
pub(crate) fn apply_paid_order_settlement(
    tx: &rusqlite::Transaction<'_>,
    order_id: &str,
) -> Result<bool, CloudError> {
    let now = Utc::now();
    let now_str = now.to_rfc3339();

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

    if status == "paid" {
        return Ok(false);
    }

    tx.execute(
        "UPDATE billing_orders SET status = 'paid' WHERE order_id = ?1",
        params![order_id],
    )?;

    if sku == "membership_annual_15usd" {
        let cur_exp: Option<String> = tx
            .query_row(
                "SELECT expires_at FROM memberships WHERE user_id = ?1 AND status = 'active'",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        let base_dt = cur_exp
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
            .filter(|dt| *dt > now)
            .unwrap_or(now);
        let new_exp = (base_dt + Duration::days(365)).to_rfc3339();

        tx.execute(
            "INSERT INTO memberships (user_id, status, expires_at, updated_at)
             VALUES (?1, 'active', ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET status='active', expires_at=excluded.expires_at, updated_at=excluded.updated_at",
            params![user_id, new_exp, now_str],
        )?;
        tx.execute(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
             VALUES (?1, ?2, 0, 0, ?3)
             ON CONFLICT(user_id) DO UPDATE SET included_remaining_bytes = ?2, updated_at = ?3",
            params![user_id, ONE_TB_BYTES, now_str],
        )?;
    } else if sku == "relay_topup_1tb_3usd" {
        tx.execute(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
             VALUES (?1, 0, ?2, 0, ?3)
             ON CONFLICT(user_id) DO UPDATE SET topup_remaining_bytes = topup_remaining_bytes + ?2, updated_at = ?3",
            params![user_id, ONE_TB_BYTES, now_str],
        )?;
    }

    Ok(true)
}

/// Revert membership or purchased top-up quota on verified payment refund (`true` if newly refunded).
pub(crate) fn apply_order_refund(
    tx: &rusqlite::Transaction<'_>,
    order_id: &str,
) -> Result<bool, CloudError> {
    let now_str = Utc::now().to_rfc3339();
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
        "UPDATE billing_orders SET status = 'refunded' WHERE order_id = ?1",
        params![order_id],
    )?;

    if status == "paid" {
        if sku == "membership_annual_15usd" {
            tx.execute(
                "UPDATE memberships SET status = 'expired', expires_at = ?2, updated_at = ?2 WHERE user_id = ?1",
                params![user_id, now_str],
            )?;
            tx.execute(
                "UPDATE relay_quotas SET included_remaining_bytes = 0, updated_at = ?2 WHERE user_id = ?1",
                params![user_id, now_str],
            )?;
        } else if sku == "relay_topup_1tb_3usd" {
            tx.execute(
                "UPDATE relay_quotas
                 SET topup_remaining_bytes = MAX(0, topup_remaining_bytes - ?2), updated_at = ?3
                 WHERE user_id = ?1",
                params![user_id, ONE_TB_BYTES, now_str],
            )?;
        }
    }

    Ok(true)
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
    let now_str = Utc::now().to_rfc3339();
    let mut applied = 0u32;
    let mut duplicates = 0u32;

    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction()?;

    for rep in payload.reports {
        if rep.bytes <= 0 {
            continue;
        }
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO relay_usage_events (event_id, user_id, shared_project_id, bytes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![rep.event_id, rep.user_id, rep.shared_project_id, rep.bytes, now_str],
        )?;
        if inserted == 0 {
            duplicates = duplicates.saturating_add(1);
            continue;
        }

        let quota: Option<(i64, i64)> = tx
            .query_row(
                "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = ?1",
                params![rep.user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (inc, top) = quota.unwrap_or((0, 0));

        let from_inc = rep.bytes.min(inc);
        let overflow = rep.bytes.saturating_sub(from_inc);
        let from_top = overflow.min(top);

        let new_inc = inc.saturating_sub(from_inc);
        let new_top = top.saturating_sub(from_top);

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
        applied = applied.saturating_add(1);
    }

    tx.commit()?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "applied": applied,
        "duplicates_skipped": duplicates
    })))
}
