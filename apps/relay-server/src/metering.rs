//! Exact forwarded byte metering backed by a durable SQLite outbox (`relay_usage_outbox`)
//! and idempotent HMAC-SHA256 cloud ledger flushing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use ring::hmac;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wpmmcc_p2p_sync::transport::RelayTicket;

use crate::RelayError;
use crate::store::{RelayStore, UsageOutboxRow};

/// Idempotent usage batch pushed to `cloud-api` `/v1/internal/relay/usage`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayUsageReport {
    pub event_id: String,
    pub user_id: String,
    pub shared_project_id: String,
    #[serde(default)]
    pub reservation_id: Option<String>,
    pub bytes: u64,
    #[serde(default)]
    pub finalize: bool,
    pub timestamp: String,
}

/// Accurate byte meter backed by durable SQLite outbox, durable per-ticket usage (`relay_ticket_usage`),
/// and durable settled user ledger (`relay_user_ledger`).
///
/// Quota enforcement atomically checks inside SQLite:
/// 1. `ticket_used_bytes(ticket_id) + bytes <= ticket_remaining`
/// 2. `max(settled_bytes, cloud_synced_used_bytes) + unsettled_outbox_bytes + bytes <= issued_used_bytes + ticket_remaining`
pub struct UsageMeter {
    store: Arc<RelayStore>,
    instance_id: Option<String>,
    ledger_id: Option<String>,
    fencing_epoch: Option<i64>,
    quota_lock: Mutex<()>,
    flush_lock: tokio::sync::Mutex<()>,
    cumulative_user_bytes: Mutex<HashMap<String, u64>>,
}

impl Default for UsageMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl UsageMeter {
    /// Construct a standalone in-memory `UsageMeter` (primarily for unit tests).
    pub fn new() -> Self {
        let store = Arc::new(RelayStore::open_in_memory().expect("in-memory relay usage store"));
        Self::with_store(store)
    }

    /// Construct a durable `UsageMeter` backed by `RelayStore`.
    pub fn with_store(store: Arc<RelayStore>) -> Self {
        Self {
            store,
            instance_id: None,
            ledger_id: None,
            fencing_epoch: None,
            quota_lock: Mutex::new(()),
            flush_lock: tokio::sync::Mutex::new(()),
            cumulative_user_bytes: Mutex::new(HashMap::new()),
        }
    }

    /// Construct a durable `UsageMeter` tagged with persistent `ledger_id` + `fencing_epoch` + `instance_id`.
    pub fn with_store_and_identity(
        store: Arc<RelayStore>,
        instance_id: String,
        ledger_id: String,
        fencing_epoch: i64,
    ) -> Self {
        Self {
            store,
            instance_id: Some(instance_id),
            ledger_id: Some(ledger_id),
            fencing_epoch: Some(fencing_epoch),
            quota_lock: Mutex::new(()),
            flush_lock: tokio::sync::Mutex::new(()),
            cumulative_user_bytes: Mutex::new(HashMap::new()),
        }
    }

    /// Read-only pre-check against local SQLite reservation/ticket/user quota bounds.
    pub fn check_ticket_usage_allowed(
        &self,
        ticket: &RelayTicket,
        bytes: u64,
    ) -> Result<(), RelayError> {
        let _guard = self.quota_lock.lock().expect("quota lock");
        self.store.check_ticket_usage_allowed(
            &ticket.ticket_id,
            &ticket.reservation_id,
            &ticket.user_id,
            bytes,
            ticket.reserved_bytes,
            ticket.remaining_bytes,
            ticket.issued_used_bytes,
        )
    }

    /// Charge `bytes` against a verified `RelayTicket` atomically using its `reservation_id`,
    /// `reserved_bytes`, signed `issued_used_bytes`, and `remaining_bytes` ceiling.
    pub fn record_ticket_usage(&self, ticket: &RelayTicket, bytes: u64) -> Result<(), RelayError> {
        let _guard = self.quota_lock.lock().expect("quota lock");

        let event_id = format!("rlu_{}", Uuid::new_v4().simple());
        let now_ms = Utc::now().timestamp_millis();
        self.store.charge_ticket_and_insert_outbox(
            &event_id,
            &ticket.ticket_id,
            &ticket.reservation_id,
            &ticket.user_id,
            &ticket.shared_project_id,
            bytes,
            ticket.reserved_bytes,
            ticket.remaining_bytes,
            ticket.issued_used_bytes,
            ticket.expires_at,
            now_ms,
        )?;

        let mut cum_guard = self.cumulative_user_bytes.lock().expect("cum lock");
        let cum_used = cum_guard.get(&ticket.user_id).copied().unwrap_or(0);
        cum_guard.insert(ticket.user_id.clone(), cum_used.saturating_add(bytes));
        Ok(())
    }

    /// Mark the ticket's reservation as finalized locally and enqueue a `finalize=true` outbox
    /// marker so `cloud-api` releases any unconsumed reserved bytes back to the user's quota.
    pub fn release_reservation(&self, ticket: &RelayTicket) -> Result<(), RelayError> {
        let _guard = self.quota_lock.lock().expect("quota lock");
        let now_ms = Utc::now().timestamp_millis();
        self.store.mark_reservation_finalized(
            &ticket.reservation_id,
            &ticket.user_id,
            &ticket.shared_project_id,
            ticket.reserved_bytes,
            ticket.expires_at,
            now_ms,
        )
    }

    /// Charge `bytes` to `(ticket_id, user_id, shared_project_id)` atomically with explicit
    /// `issued_used_bytes` and `ticket_expires_at`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_for_ticket_with_used(
        &self,
        ticket_id: &str,
        user_id: &str,
        shared_project_id: &str,
        bytes: u64,
        ticket_remaining: u64,
        issued_used_bytes: u64,
        ticket_expires_at: i64,
    ) -> Result<(), RelayError> {
        let _guard = self.quota_lock.lock().expect("quota lock");

        let event_id = format!("rlu_{}", Uuid::new_v4().simple());
        let now_ms = Utc::now().timestamp_millis();
        self.store.charge_ticket_and_insert_outbox(
            &event_id,
            ticket_id,
            "",
            user_id,
            shared_project_id,
            bytes,
            ticket_remaining,
            ticket_remaining,
            issued_used_bytes,
            ticket_expires_at,
            now_ms,
        )?;

        let mut cum_guard = self.cumulative_user_bytes.lock().expect("cum lock");
        let cum_used = cum_guard.get(user_id).copied().unwrap_or(0);
        cum_guard.insert(user_id.to_string(), cum_used.saturating_add(bytes));
        Ok(())
    }

    /// Compatibility wrapper charging `bytes` assuming `issued_used_bytes == 0`.
    pub fn record_for_ticket(
        &self,
        ticket_id: &str,
        user_id: &str,
        shared_project_id: &str,
        bytes: u64,
        ticket_remaining: u64,
    ) -> Result<(), RelayError> {
        self.record_for_ticket_with_used(
            ticket_id,
            user_id,
            shared_project_id,
            bytes,
            ticket_remaining,
            0,
            0,
        )
    }

    /// Compatibility wrapper without explicit `ticket_id` (enforces unsettled outbox quota only).
    pub fn record(
        &self,
        user_id: &str,
        shared_project_id: &str,
        bytes: u64,
        ticket_remaining: u64,
    ) -> Result<(), RelayError> {
        self.record_for_ticket("", user_id, shared_project_id, bytes, ticket_remaining)
    }

    /// Snapshot observational cumulative metered bytes for diagnostics/testing.
    pub fn total_for_user(&self, user_id: &str) -> u64 {
        self.cumulative_user_bytes
            .lock()
            .expect("cum lock")
            .get(user_id)
            .copied()
            .unwrap_or(0)
    }

    /// Snapshot observational cumulative metered bytes across all users.
    pub fn total_metered_bytes(&self) -> u64 {
        self.cumulative_user_bytes
            .lock()
            .expect("cum lock")
            .values()
            .sum()
    }

    /// Snapshot number of distinct metered users seen by this relay instance.
    pub fn active_user_count(&self) -> usize {
        self.cumulative_user_bytes.lock().expect("cum lock").len()
    }

    /// Snapshot total unsettled bytes waiting in durable SQLite outbox.
    pub fn pending_bytes(&self) -> u64 {
        self.store.outbox_stats().map(|(b, _)| b).unwrap_or(0)
    }

    /// Snapshot number of pending usage outbox rows waiting flush to `cloud-api`.
    pub fn pending_report_count(&self) -> usize {
        self.store.outbox_stats().map(|(_, c)| c).unwrap_or(0)
    }

    /// Peek durable outbox rows as `RelayUsageReport`s WITHOUT deleting them.
    pub fn peek_usage_reports(&self) -> Result<Vec<RelayUsageReport>, RelayError> {
        let rows = self.store.peek_usage_outbox()?;
        Ok(rows.into_iter().map(row_to_report).collect())
    }

    /// Flush all pending durable outbox rows to `cloud-api` idempotently.
    /// Rows are deleted ONLY after `cloud-api` responds with `2xx`; on error they remain in SQLite
    /// with the exact same `event_id`s and incremented `attempts`.
    pub async fn flush_pending_to_cloud(
        &self,
        cloud_api_url: &str,
        internal_hmac_secret: &str,
    ) -> Result<(u32, u32), RelayError> {
        let _flush_guard = self.flush_lock.lock().await;
        let now = Utc::now();
        self.store
            .finalize_expired_reservations(now.timestamp(), now.timestamp_millis())?;
        let rows = self.store.peek_usage_outbox()?;
        if rows.is_empty() {
            return Ok((0, 0));
        }
        let total_rows = rows.len().min(u32::MAX as usize) as u32;
        let event_ids: Vec<String> = rows.iter().map(|r| r.event_id.clone()).collect();
        let guarded_events: Vec<(String, bool)> =
            rows.iter().map(|r| (r.event_id.clone(), r.finalize)).collect();
        let reports: Vec<RelayUsageReport> = rows.into_iter().map(row_to_report).collect();

        match flush_to_cloud_with_balances(
            cloud_api_url,
            internal_hmac_secret,
            reports,
            self.instance_id.as_deref(),
            self.ledger_id.as_deref(),
            self.fencing_epoch,
        )
        .await
        {
            Ok((flushed, cloud_user_used)) => {
                self.store
                    .settle_usage_outbox_events_guarded(&guarded_events, &cloud_user_used)?;
                Ok((total_rows, flushed))
            }
            Err(err) => {
                let _ = self
                    .store
                    .record_outbox_flush_failure(&event_ids, &err.to_string());
                Err(err)
            }
        }
    }
}

fn row_to_report(row: UsageOutboxRow) -> RelayUsageReport {
    let ts = DateTime::from_timestamp_millis(row.created_at_ms)
        .unwrap_or_else(Utc::now)
        .to_rfc3339();
    let reservation_id = (!row.reservation_id.trim().is_empty()).then_some(row.reservation_id);
    RelayUsageReport {
        event_id: row.event_id,
        user_id: row.user_id,
        shared_project_id: row.shared_project_id,
        reservation_id,
        bytes: row.bytes_used,
        finalize: row.finalize,
        timestamp: ts,
    }
}

/// Compute HMAC-SHA256 Base64 signature using `ring`.
pub fn sign_hmac_b64(secret: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, body);
    B64.encode(tag.as_ref())
}

/// R-11 + N-02: Atomically claim ownership of `reservation_id` for this Relay instance & persistent
/// `(ledger_id, fencing_epoch)` on `cloud-api` (`/v1/internal/relay/reservations/claim`) before relaying bytes.
#[allow(clippy::too_many_arguments)]
pub async fn claim_reservation_on_cloud(
    client: &reqwest::Client,
    cloud_api_url: &str,
    internal_hmac_secret: &str,
    reservation_id: &str,
    relay_id: &str,
    instance_id: &str,
    ledger_id: Option<&str>,
    fencing_epoch: Option<i64>,
    user_id: &str,
) -> Result<(), RelayError> {
    let mut payload = serde_json::json!({
        "reservation_id": reservation_id,
        "relay_id": relay_id,
        "instance_id": instance_id,
        "user_id": user_id
    });
    if let Some(ldg) = ledger_id {
        payload["ledger_id"] = serde_json::Value::String(ldg.to_string());
    }
    if let Some(ep) = fencing_epoch {
        payload["fencing_epoch"] = serde_json::Value::from(ep);
    }
    let body = serde_json::to_vec(&payload).map_err(|e| RelayError::Internal(e.to_string()))?;
    let sig = sign_hmac_b64(internal_hmac_secret, &body);
    let url = format!(
        "{}/v1/internal/relay/reservations/claim",
        cloud_api_url.trim_end_matches('/')
    );
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("X-Relay-Signature", sig)
        .body(body)
        .send()
        .await
        .map_err(|e| RelayError::Internal(format!("向云端认领中转预留失败: {e}")))?;

    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let txt = resp.text().await.unwrap_or_default();
    let msg = serde_json::from_str::<serde_json::Value>(&txt)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(ToString::to_string))
        .unwrap_or_else(|| format!("云端拒绝中转预留认领 ({status}): {txt}"));

    match status {
        reqwest::StatusCode::CONFLICT => Err(RelayError::Conflict(msg)),
        reqwest::StatusCode::PAYMENT_REQUIRED => Err(RelayError::QuotaExhausted(msg)),
        reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::NOT_FOUND => {
            Err(RelayError::Unauthorized(msg))
        }
        reqwest::StatusCode::BAD_REQUEST => Err(RelayError::BadRequest(msg)),
        _ => Err(RelayError::Internal(msg)),
    }
}

/// Flush pending usage events to `cloud-api` `/v1/internal/relay/usage`.
pub async fn flush_to_cloud(
    cloud_api_url: &str,
    internal_hmac_secret: &str,
    reports: Vec<RelayUsageReport>,
) -> Result<u32, RelayError> {
    let (count, _) =
        flush_to_cloud_with_balances(cloud_api_url, internal_hmac_secret, reports, None, None, None)
            .await?;
    Ok(count)
}

async fn flush_to_cloud_with_balances(
    cloud_api_url: &str,
    internal_hmac_secret: &str,
    reports: Vec<RelayUsageReport>,
    instance_id: Option<&str>,
    ledger_id: Option<&str>,
    fencing_epoch: Option<i64>,
) -> Result<(u32, HashMap<String, u64>), RelayError> {
    if reports.is_empty() {
        return Ok((0, HashMap::new()));
    }
    let count = reports.len().min(u32::MAX as usize) as u32;
    let mut payload = serde_json::json!({ "reports": reports });
    if let Some(inst) = instance_id {
        payload["instance_id"] = serde_json::Value::String(inst.to_string());
    }
    if let Some(ldg) = ledger_id {
        payload["ledger_id"] = serde_json::Value::String(ldg.to_string());
    }
    if let Some(ep) = fencing_epoch {
        payload["fencing_epoch"] = serde_json::Value::from(ep);
    }
    let body = serde_json::to_vec(&payload).map_err(|e| RelayError::Internal(e.to_string()))?;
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

    let mut cloud_user_used: HashMap<String, u64> = HashMap::new();
    if let Ok(val) = resp.json::<serde_json::Value>().await
        && let Some(obj) = val.get("user_balances").and_then(|v| v.as_object())
    {
        for (uid, entry) in obj {
            if let Some(total_used) = entry
                .get("total_used_bytes")
                .and_then(|v| v.as_u64())
            {
                cloud_user_used.insert(uid.clone(), total_used);
            }
        }
    }
    Ok((count, cloud_user_used))
}
