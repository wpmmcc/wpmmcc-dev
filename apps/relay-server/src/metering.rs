//! Exact forwarded byte metering and idempotent HMAC-SHA256 cloud ledger batch flushing.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::hmac;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::RelayError;

/// Idempotent usage batch pushed to `cloud-api` `/v1/internal/relay/usage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayUsageReport {
    pub event_id: String,
    pub user_id: String,
    pub shared_project_id: String,
    pub bytes: u64,
    pub timestamp: String,
}

/// Accurate in-memory byte counter per `(user_id, shared_project_id)`.
#[derive(Default)]
pub struct UsageMeter {
    pending_batches: Mutex<HashMap<(String, String), u64>>,
    cumulative_user_bytes: Mutex<HashMap<String, u64>>,
}

impl UsageMeter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Charge `bytes` to `(user_id, project_id)` while preventing overshoot beyond `ticket_remaining`.
    pub fn record(
        &self,
        user_id: &str,
        shared_project_id: &str,
        bytes: u64,
        ticket_remaining: u64,
    ) -> Result<(), RelayError> {
        let mut cum_guard = self.cumulative_user_bytes.lock().expect("cum lock");
        let used = cum_guard.get(user_id).copied().unwrap_or(0);
        if used.saturating_add(bytes) > ticket_remaining {
            return Err(RelayError::QuotaExhausted(
                "本次中转流量超出当前账号可用流量包余额".to_string(),
            ));
        }
        cum_guard.insert(user_id.to_string(), used.saturating_add(bytes));
        drop(cum_guard);

        let mut pend_guard = self.pending_batches.lock().expect("pending lock");
        *pend_guard
            .entry((user_id.to_string(), shared_project_id.to_string()))
            .or_insert(0) += bytes;
        Ok(())
    }

    /// Snapshot cumulative metered bytes for diagnostics/testing.
    pub fn total_for_user(&self, user_id: &str) -> u64 {
        self.cumulative_user_bytes
            .lock()
            .expect("cum lock")
            .get(user_id)
            .copied()
            .unwrap_or(0)
    }

    /// Drain unflushed byte totals into idempotent usage events.
    pub fn drain_usage_batch(&self) -> Vec<RelayUsageReport> {
        let mut pend_guard = self.pending_batches.lock().expect("pending lock");
        let drained = std::mem::take(&mut *pend_guard);
        let now = Utc::now().to_rfc3339();
        drained
            .into_iter()
            .filter(|(_, bytes)| *bytes > 0)
            .map(|((user_id, shared_project_id), bytes)| RelayUsageReport {
                event_id: format!("rlu_{}", Uuid::new_v4().simple()),
                user_id,
                shared_project_id,
                bytes,
                timestamp: now.clone(),
            })
            .collect()
    }
}

/// Compute HMAC-SHA256 Base64 signature using `ring`.
pub fn sign_hmac_b64(secret: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, body);
    B64.encode(tag.as_ref())
}

/// Flush pending usage events to `cloud-api` `/v1/internal/relay/usage`.
pub async fn flush_to_cloud(
    cloud_api_url: &str,
    internal_hmac_secret: &str,
    reports: Vec<RelayUsageReport>,
) -> Result<u32, RelayError> {
    if reports.is_empty() {
        return Ok(0);
    }
    let count = reports.len().min(u32::MAX as usize) as u32;
    let body = serde_json::to_vec(&serde_json::json!({ "reports": reports }))
        .map_err(|e| RelayError::Internal(e.to_string()))?;
    let sig = sign_hmac_b64(internal_hmac_secret, &body);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .build()
        .map_err(|e| RelayError::Internal(e.to_string()))?;

    let url = format!("{}/v1/internal/relay/usage", cloud_api_url.trim_end_matches('/'));
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("X-Relay-Signature", sig)
        .body(body)
        .send()
        .await
        .map_err(|e| RelayError::Internal(format!("上报中转计量至云端失败: {e}")))?;

    if !resp.status().is_success() {
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        return Err(RelayError::Internal(format!(
            "云端拒收中转计量 ({st}): {txt}"
        )));
    }
    Ok(count)
}
