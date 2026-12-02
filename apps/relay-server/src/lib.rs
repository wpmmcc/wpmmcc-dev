//! Metered commercial relay server enforcing Ed25519 tickets, 10 Mbps token bucket, and exact byte metering (`DOC-08`).

pub mod limiter;
pub mod metering;
pub mod store;
pub mod ticket;

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode, header::{AUTHORIZATION, CONTENT_TYPE}},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use fs2::FileExt;
use ring::digest;
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;
use wpmmcc_p2p_sync::{e2ee::SealedEnvelope, transport::RelayTicket};

use crate::{
    limiter::TokenBucketRegistry,
    metering::{UsageMeter, claim_reservation_on_cloud},
    store::RelayStore,
    ticket::verify_relay_ticket,
};

const DEFAULT_MAILBOX_LEASE_MS: i64 = 30_000;
pub const DEFAULT_RELAY_ID: &str = "relay-default";
pub const RELAY_INSTANCE_ID_FILE: &str = "relay-instance-id";
pub const RELAY_LOCK_FILE: &str = "relay.lock";

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("鉴权失败: {0}")]
    Unauthorized(String),
    #[error("中转额度不足: {0}")]
    QuotaExhausted(String),
    #[error("请求参数错误: {0}")]
    BadRequest(String),
    #[error("资源状态冲突: {0}")]
    Conflict(String),
    #[error("内部服务错误: {0}")]
    Internal(String),
}

impl IntoResponse for RelayError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "RELAY_TICKET_INVALID"),
            Self::QuotaExhausted(_) => (StatusCode::PAYMENT_REQUIRED, "RELAY_QUOTA_EXHAUSTED"),
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "RELAY_BAD_REQUEST"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "RELAY_TRANSFER_CONFLICT"),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "RELAY_INTERNAL_ERROR"),
        };
        let body = serde_json::json!({
            "ok": false,
            "code": code,
            "error": self.to_string()
        });
        (status, Json(body)).into_response()
    }
}

#[derive(Debug, Default)]
pub struct RelayMetrics {
    pub envelopes_relayed_total: AtomicU64,
    pub envelopes_polled_total: AtomicU64,
    pub chunks_uploaded_total: AtomicU64,
    pub chunks_downloaded_total: AtomicU64,
    pub ticket_rejections_total: AtomicU64,
    pub quota_rejections_total: AtomicU64,
    pub flushes_total: AtomicU64,
}

type PollLockMap = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;
type ClaimLockMap = HashMap<String, Arc<tokio::sync::Mutex<()>>>;

#[derive(Clone)]
pub struct RelayState {
    pub relay_id: String,
    /// Per-boot unique instance identifier used for atomic reservation claiming on `cloud-api`.
    pub instance_id: String,
    /// N-02: Stable persistent ledger identifier stored inside `relay.sqlite` (`relay_meta`).
    pub ledger_id: String,
    /// N-02: Strictly monotonically increasing fencing epoch incremented on every boot.
    pub fencing_epoch: i64,
    allow_legacy_default_ticket_audience: bool,
    pub cloud_pub_b64: String,
    pub cloud_api_url: Option<String>,
    pub internal_hmac_secret: String,
    /// Internal ops auth token required on `/v1/relay/flush` and `/v1/relay/stats`.
    pub ops_token: String,
    pub limiter: Arc<TokenBucketRegistry>,
    pub meter: Arc<UsageMeter>,
    pub store: Arc<RelayStore>,
    pub metrics: Arc<RelayMetrics>,
    pub lease_duration_ms: i64,
    pub poll_locks: Arc<StdMutex<PollLockMap>>,
    claimed_reservations: Arc<StdMutex<HashSet<String>>>,
    claim_locks: Arc<StdMutex<ClaimLockMap>>,
    boot_outbox_reconciled: Arc<AtomicBool>,
    boot_reconcile_lock: Arc<tokio::sync::Mutex<()>>,
    _data_dir_lock: Option<Arc<File>>,
    http_client: reqwest::Client,
}

fn is_valid_relay_id_format(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && !trimmed.contains('|')
        && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Resolve a non-default stable `relay_id` for this Relay instance.
///
/// - When `explicit_relay_id` is provided (CLI `--relay-id` or `WPMMCC_RELAY_ID`), returns it with
///   `auto_generated = false`.
/// - Otherwise (non-prod with `WPMMCC_RELAY_ID` unset):
///   - If `data_dir` is provided, loads or generates and persists a unique `relay-<uuid>` in
///     `<data_dir>/relay-instance-id` so independent instances with distinct data dirs never
///     share `"relay-default"`.
///   - If `data_dir` is `None` (in-memory tests), generates a unique `relay-<uuid>`.
pub fn resolve_relay_id_with_data_dir(
    explicit_relay_id: Option<&str>,
    data_dir: Option<&Path>,
) -> Result<(String, bool), RelayError> {
    if let Some(raw) = explicit_relay_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_valid_relay_id_format(raw) {
            return Err(RelayError::BadRequest(format!(
                "WPMMCC_RELAY_ID 格式无效: `{raw}`"
            )));
        }
        return Ok((raw.to_string(), false));
    }

    if let Some(dir) = data_dir {
        fs::create_dir_all(dir).map_err(|e| RelayError::Internal(e.to_string()))?;
        let id_path = dir.join(RELAY_INSTANCE_ID_FILE);
        if id_path.is_file()
            && let Ok(existing) = fs::read_to_string(&id_path)
        {
            let trimmed = existing.trim();
            if is_valid_relay_id_format(trimmed)
                && !trimmed.eq_ignore_ascii_case(DEFAULT_RELAY_ID)
            {
                return Ok((trimmed.to_string(), true));
            }
        }
        let generated = format!("relay-{}", Uuid::new_v4().simple());
        fs::write(&id_path, format!("{generated}\n"))
            .map_err(|e| RelayError::Internal(format!("持久化 relay-instance-id 失败: {e}")))?;
        return Ok((generated, true));
    }

    Ok((format!("relay-{}", Uuid::new_v4().simple()), true))
}

impl RelayState {
    pub fn new(
        cloud_pub_b64: String,
        cloud_api_url: Option<String>,
        internal_hmac_secret: String,
    ) -> Self {
        Self::new_with_data_dir(cloud_pub_b64, cloud_api_url, internal_hmac_secret, None)
            .expect("in-memory relay sqlite store")
    }

    pub fn new_with_data_dir(
        cloud_pub_b64: String,
        cloud_api_url: Option<String>,
        internal_hmac_secret: String,
        data_dir: Option<&Path>,
    ) -> Result<Self, RelayError> {
        let env_relay_id = std::env::var("WPMMCC_RELAY_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self::new_with_config(
            cloud_pub_b64,
            cloud_api_url,
            internal_hmac_secret,
            data_dir,
            env_relay_id.as_deref(),
        )
    }

    pub fn new_with_config(
        cloud_pub_b64: String,
        cloud_api_url: Option<String>,
        internal_hmac_secret: String,
        data_dir: Option<&Path>,
        explicit_relay_id: Option<&str>,
    ) -> Result<Self, RelayError> {
        let data_dir_lock = if let Some(dir) = data_dir {
            fs::create_dir_all(dir).map_err(|e| RelayError::Internal(e.to_string()))?;
            let lock_path = dir.join(RELAY_LOCK_FILE);
            let lock_file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)
                .map_err(|e| {
                    RelayError::Internal(format!(
                        "无法打开中转数据目录锁文件 {}: {e}",
                        lock_path.display()
                    ))
                })?;
            lock_file.try_lock_exclusive().map_err(|e| {
                RelayError::Conflict(format!(
                    "中转数据目录 {} 已被另一实例独占锁定，禁止共享同一 SQLite 账本: {e}",
                    lock_path.display()
                ))
            })?;
            Some(Arc::new(lock_file))
        } else {
            None
        };

        let store = Arc::new(match data_dir {
            Some(dir) => RelayStore::open(&dir.join("relay.sqlite"))?,
            None => RelayStore::open_in_memory()?,
        });
        let (ledger_id, fencing_epoch) = store.init_ledger_identity()?;
        let instance_id = format!("rinst_{}", Uuid::new_v4().simple());
        let meter = Arc::new(UsageMeter::with_store_and_identity(
            store.clone(),
            instance_id.clone(),
            ledger_id.clone(),
            fencing_epoch,
        ));
        let (relay_id, auto_generated) =
            resolve_relay_id_with_data_dir(explicit_relay_id, data_dir)?;
        let is_prod_env = std::env::var("WPMMCC_ENV").ok().is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "prod" | "production"
            )
        });
        let ops_token = std::env::var("WPMMCC_RELAY_OPS_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| internal_hmac_secret.trim().to_string());
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .map_err(|e| RelayError::Internal(format!("构建中转 HTTP 客户端失败: {e}")))?;
        Ok(Self {
            relay_id,
            instance_id,
            ledger_id,
            fencing_epoch,
            allow_legacy_default_ticket_audience: !is_prod_env && auto_generated,
            cloud_pub_b64,
            cloud_api_url,
            internal_hmac_secret,
            ops_token,
            limiter: Arc::new(TokenBucketRegistry::new()),
            meter,
            store,
            metrics: Arc::new(RelayMetrics::default()),
            lease_duration_ms: DEFAULT_MAILBOX_LEASE_MS,
            poll_locks: Arc::new(StdMutex::new(HashMap::new())),
            claimed_reservations: Arc::new(StdMutex::new(HashSet::new())),
            claim_locks: Arc::new(StdMutex::new(HashMap::new())),
            boot_outbox_reconciled: Arc::new(AtomicBool::new(false)),
            boot_reconcile_lock: Arc::new(tokio::sync::Mutex::new(())),
            _data_dir_lock: data_dir_lock,
            http_client,
        })
    }

    pub fn with_ops_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into().trim().to_string();
        if !trimmed.is_empty() {
            self.ops_token = trimmed;
        }
        self
    }

    /// N-02: Flush and reconcile any pending outbox metering records left over from a prior boot
    /// before resuming reservation claims on `cloud-api`.
    pub async fn reconcile_pending_outbox_on_boot(&self) -> Result<(u32, u32), RelayError> {
        if self.boot_outbox_reconciled.load(Ordering::Acquire) {
            return Ok((0, 0));
        }
        let Some(ref cloud_url) = self.cloud_api_url else {
            self.boot_outbox_reconciled.store(true, Ordering::Release);
            return Ok((0, 0));
        };
        let _guard = self.boot_reconcile_lock.lock().await;
        if self.boot_outbox_reconciled.load(Ordering::Acquire) {
            return Ok((0, 0));
        }
        let res = if self.meter.pending_report_count() > 0 {
            self.meter
                .flush_pending_to_cloud(cloud_url, &self.internal_hmac_secret)
                .await?
        } else {
            (0, 0)
        };
        self.boot_outbox_reconciled.store(true, Ordering::Release);
        Ok(res)
    }

    pub fn with_relay_id(mut self, relay_id: impl Into<String>) -> Self {
        let trimmed = relay_id.into().trim().to_string();
        if !trimmed.is_empty() {
            self.relay_id = trimmed;
            self.allow_legacy_default_ticket_audience = false;
        }
        self
    }

    fn poll_lock_for(&self, shared_project_id: &str, node_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.poll_locks.lock().expect("poll_locks mutex");
        guard
            .entry((shared_project_id.to_string(), node_id.to_string()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn claim_lock_for(&self, reservation_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.claim_locks.lock().expect("claim_locks mutex");
        guard
            .entry(reservation_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }
}

pub fn is_loopback_listen_addr(listen_addr: &str) -> bool {
    let addr = listen_addr.trim().to_ascii_lowercase();
    addr.starts_with("127.0.0.1:")
        || addr.starts_with("localhost:")
        || addr.starts_with("[::1]:")
}

pub fn validate_relay_production_readiness_with_flags(
    listen_addr: &str,
    internal_hmac_secret: &str,
    relay_id: Option<&str>,
    env_mode: Option<&str>,
    allow_dev_defaults: bool,
) -> Result<(), String> {
    let is_prod_env = env_mode.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "prod" | "production"
        )
    });
    let is_prod_mode = is_prod_env || (!is_loopback_listen_addr(listen_addr) && !allow_dev_defaults);
    if !is_prod_mode {
        return Ok(());
    }

    let trimmed = internal_hmac_secret.trim();
    if trimmed.is_empty()
        || trimmed.len() < 16
        || trimmed.eq_ignore_ascii_case("dev-internal-hmac-secret")
        || trimmed.eq_ignore_ascii_case("replace_me_in_env_prod")
        || trimmed.starts_with("REPLACE_WITH_")
    {
        return Err(
            "生产模式拒绝使用为空、过短(<16字符)或默认占位的 WPMMCC_INTERNAL_HMAC_SECRET"
                .to_string(),
        );
    }

    let trimmed_rid = relay_id.map(str::trim).unwrap_or("");
    if trimmed_rid.is_empty()
        || trimmed_rid.eq_ignore_ascii_case(DEFAULT_RELAY_ID)
        || trimmed_rid.starts_with("REPLACE_WITH_")
        || !is_valid_relay_id_format(trimmed_rid)
    {
        return Err(
            "生产模式拒绝启动: 必须配置非空且非 `relay-default` / 非占位的唯一 WPMMCC_RELAY_ID"
                .to_string(),
        );
    }
    Ok(())
}

pub fn validate_relay_production_readiness(
    listen_addr: &str,
    internal_hmac_secret: &str,
    relay_id: Option<&str>,
) -> Result<(), String> {
    let env_mode = std::env::var("WPMMCC_ENV").ok();
    let allow_dev_defaults = std::env::var("WPMMCC_ALLOW_DEV_DEFAULTS")
        .ok()
        .is_some_and(|v| v.trim() == "1");
    validate_relay_production_readiness_with_flags(
        listen_addr,
        internal_hmac_secret,
        relay_id,
        env_mode.as_deref(),
        allow_dev_defaults,
    )
}

/// Construct the Axum router for `app-relay`.
pub fn build_router(state: RelayState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(prometheus_metrics))
        .route("/v1/relay/stats", get(relay_stats))
        .route("/v1/relay/send", post(relay_send))
        .route("/v1/relay/poll", get(relay_poll))
        .route("/v1/relay/poll/{node_id}", get(relay_poll_node))
        .route("/v1/relay/ack", post(relay_ack))
        .route("/v1/relay/chunks/{transfer_id}/status", get(chunk_status))
        .route(
            "/v1/relay/chunks/{transfer_id}/{chunk_index}",
            post(chunk_upload).put(chunk_upload).get(chunk_download),
        )
        .route("/v1/relay/flush", post(relay_flush))
        .route(
            "/v1/relay/reservations/release",
            post(relay_release_reservation),
        )
        .with_state(state)
}

async fn health(State(state): State<RelayState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "wpmmcc-relay-server",
        "relay_id": state.relay_id,
        "instance_id": state.instance_id,
        "ledger_id": state.ledger_id,
        "fencing_epoch": state.fencing_epoch,
        "max_bps": 10_000_000u64
    }))
}

struct RelayStatsSnapshot {
    envelopes_relayed_total: u64,
    envelopes_polled_total: u64,
    chunks_uploaded_total: u64,
    chunks_downloaded_total: u64,
    bytes_metered_total: u64,
    pending_flush_bytes: u64,
    pending_flush_reports: usize,
    active_users: usize,
    mailbox_depth: u64,
    stored_chunks: u64,
    ticket_rejections_total: u64,
    quota_rejections_total: u64,
    flushes_total: u64,
}

fn collect_stats_snapshot(state: &RelayState) -> Result<RelayStatsSnapshot, RelayError> {
    let (mailbox_depth, stored_chunks) = state.store.stats_counts()?;
    Ok(RelayStatsSnapshot {
        envelopes_relayed_total: state
            .metrics
            .envelopes_relayed_total
            .load(Ordering::Relaxed),
        envelopes_polled_total: state.metrics.envelopes_polled_total.load(Ordering::Relaxed),
        chunks_uploaded_total: state.metrics.chunks_uploaded_total.load(Ordering::Relaxed),
        chunks_downloaded_total: state
            .metrics
            .chunks_downloaded_total
            .load(Ordering::Relaxed),
        bytes_metered_total: state.meter.total_metered_bytes(),
        pending_flush_bytes: state.meter.pending_bytes(),
        pending_flush_reports: state.meter.pending_report_count(),
        active_users: state.meter.active_user_count(),
        mailbox_depth,
        stored_chunks,
        ticket_rejections_total: state
            .metrics
            .ticket_rejections_total
            .load(Ordering::Relaxed),
        quota_rejections_total: state.metrics.quota_rejections_total.load(Ordering::Relaxed),
        flushes_total: state.metrics.flushes_total.load(Ordering::Relaxed),
    })
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let da = digest::digest(&digest::SHA256, a);
    let db = digest::digest(&digest::SHA256, b);
    let mut diff = 0u8;
    for (&x, &y) in da.as_ref().iter().zip(db.as_ref().iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn verify_ops_auth(state: &RelayState, headers: &HeaderMap) -> Result<(), RelayError> {
    let expected = state.ops_token.trim();
    if expected.is_empty() {
        return Err(RelayError::Unauthorized(
            "未配置中转运维鉴权令牌，拒绝访问运维端点".to_string(),
        ));
    }
    let candidate = headers
        .get("X-Relay-Ops-Token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|raw| raw.strip_prefix("Bearer "))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let Some(provided) = candidate else {
        return Err(RelayError::Unauthorized(
            "缺少中转运维鉴权头（需提供 X-Relay-Ops-Token 或 Authorization: Bearer）".to_string(),
        ));
    };
    if !constant_time_eq_bytes(provided.as_bytes(), expected.as_bytes()) {
        return Err(RelayError::Unauthorized(
            "中转运维鉴权令牌无效".to_string(),
        ));
    }
    Ok(())
}

async fn relay_stats(
    State(state): State<RelayState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, RelayError> {
    verify_ops_auth(&state, &headers)?;
    let s = collect_stats_snapshot(&state)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "service": "wpmmcc-relay-server",
        "relay_id": state.relay_id,
        "instance_id": state.instance_id,
        "ledger_id": state.ledger_id,
        "fencing_epoch": state.fencing_epoch,
        "max_bps": 10_000_000u64,
        "envelopes_relayed_total": s.envelopes_relayed_total,
        "envelopes_polled_total": s.envelopes_polled_total,
        "chunks_uploaded_total": s.chunks_uploaded_total,
        "chunks_downloaded_total": s.chunks_downloaded_total,
        "bytes_metered_total": s.bytes_metered_total,
        "pending_flush_bytes": s.pending_flush_bytes,
        "pending_flush_reports": s.pending_flush_reports,
        "active_users": s.active_users,
        "mailbox_depth": s.mailbox_depth,
        "stored_chunks": s.stored_chunks,
        "ticket_rejections_total": s.ticket_rejections_total,
        "quota_rejections_total": s.quota_rejections_total,
        "flushes_total": s.flushes_total
    })))
}

async fn prometheus_metrics(State(state): State<RelayState>) -> Result<impl IntoResponse, RelayError> {
    let s = collect_stats_snapshot(&state)?;
    let body = format!(
        "# HELP wpmmcc_relay_envelopes_relayed_total Total E2EE envelopes relayed\n\
# TYPE wpmmcc_relay_envelopes_relayed_total counter\n\
wpmmcc_relay_envelopes_relayed_total {}\n\
# HELP wpmmcc_relay_envelopes_polled_total Total E2EE envelopes drained by recipients\n\
# TYPE wpmmcc_relay_envelopes_polled_total counter\n\
wpmmcc_relay_envelopes_polled_total {}\n\
# HELP wpmmcc_relay_chunks_uploaded_total Total encrypted chunks uploaded\n\
# TYPE wpmmcc_relay_chunks_uploaded_total counter\n\
wpmmcc_relay_chunks_uploaded_total {}\n\
# HELP wpmmcc_relay_chunks_downloaded_total Total encrypted chunks downloaded\n\
# TYPE wpmmcc_relay_chunks_downloaded_total counter\n\
wpmmcc_relay_chunks_downloaded_total {}\n\
# HELP wpmmcc_relay_bytes_metered_total Cumulative bytes metered across all relay transfers\n\
# TYPE wpmmcc_relay_bytes_metered_total counter\n\
wpmmcc_relay_bytes_metered_total {}\n\
# HELP wpmmcc_relay_pending_flush_bytes Pending metered bytes not yet flushed to cloud-api\n\
# TYPE wpmmcc_relay_pending_flush_bytes gauge\n\
wpmmcc_relay_pending_flush_bytes {}\n\
# HELP wpmmcc_relay_pending_flush_reports Pending usage report buckets waiting flush\n\
# TYPE wpmmcc_relay_pending_flush_reports gauge\n\
wpmmcc_relay_pending_flush_reports {}\n\
# HELP wpmmcc_relay_active_users Distinct metered relay users\n\
# TYPE wpmmcc_relay_active_users gauge\n\
wpmmcc_relay_active_users {}\n\
# HELP wpmmcc_relay_mailbox_depth Pending mailbox messages in relay SQLite store\n\
# TYPE wpmmcc_relay_mailbox_depth gauge\n\
wpmmcc_relay_mailbox_depth {}\n\
# HELP wpmmcc_relay_stored_chunks Stored resumable chunks in relay SQLite store\n\
# TYPE wpmmcc_relay_stored_chunks gauge\n\
wpmmcc_relay_stored_chunks {}\n\
# HELP wpmmcc_relay_ticket_rejections_total Rejected RelayTicket auth attempts\n\
# TYPE wpmmcc_relay_ticket_rejections_total counter\n\
wpmmcc_relay_ticket_rejections_total {}\n\
# HELP wpmmcc_relay_quota_rejections_total Transfers rejected due to exhausted relay quota\n\
# TYPE wpmmcc_relay_quota_rejections_total counter\n\
wpmmcc_relay_quota_rejections_total {}\n\
# HELP wpmmcc_relay_flushes_total Total usage flush calls\n\
# TYPE wpmmcc_relay_flushes_total counter\n\
wpmmcc_relay_flushes_total {}\n",
        s.envelopes_relayed_total,
        s.envelopes_polled_total,
        s.chunks_uploaded_total,
        s.chunks_downloaded_total,
        s.bytes_metered_total,
        s.pending_flush_bytes,
        s.pending_flush_reports,
        s.active_users,
        s.mailbox_depth,
        s.stored_chunks,
        s.ticket_rejections_total,
        s.quota_rejections_total,
        s.flushes_total,
    );
    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    ))
}

async fn relay_send(
    State(state): State<RelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let env: SealedEnvelope = serde_json::from_slice(&body)
        .map_err(|e| RelayError::BadRequest(format!("无法解析 E2EE 信封: {e}")))?;

    if env.shared_project_id != ticket.shared_project_id || env.sender_node_id != ticket.node_id {
        return Err(RelayError::Unauthorized(
            "信封的共享项目或发送节点与 RelayTicket 不一致".to_string(),
        ));
    }

    let payload_bytes = body.len() as u64;
    check_metered_usage_precheck(&state, &ticket, payload_bytes)?;
    ensure_reservation_claimed(&state, &ticket).await?;
    state
        .limiter
        .consume(&ticket.user_id, ticket.max_bps, payload_bytes)
        .await;
    record_metered_usage(&state, &ticket, payload_bytes)?;

    let envelope_id = state.store.push_envelope(
        &env.shared_project_id,
        &env.recipient_node_id,
        &env,
    )?;
    state
        .metrics
        .envelopes_relayed_total
        .fetch_add(1, Ordering::Relaxed);

    Ok(Json(serde_json::json!({
        "ok": true,
        "envelope_id": envelope_id,
        "bytes_metered": payload_bytes
    })))
}

async fn relay_poll(
    State(state): State<RelayState>,
    headers: HeaderMap,
) -> Result<Response, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    relay_poll_inner(state, ticket).await
}

async fn relay_poll_node(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
) -> Result<Response, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    if node_id != ticket.node_id {
        return Err(RelayError::Unauthorized(
            "拉取节点 ID 与 RelayTicket 绑定节点不一致".to_string(),
        ));
    }
    relay_poll_inner(state, ticket).await
}

async fn relay_poll_inner(state: RelayState, ticket: RelayTicket) -> Result<Response, RelayError> {
    // ISS-09: Serialize concurrent polls per `(shared_project_id, node_id)` across
    // `peek_available_envelopes -> limiter.consume -> record_metered_usage -> lease_envelopes`
    // so concurrent polls NEVER duplicate delivery or double-bill bytes.
    let poll_mutex = state.poll_lock_for(&ticket.shared_project_id, &ticket.node_id);
    let _poll_guard = poll_mutex.lock().await;

    let now_ms = Utc::now().timestamp_millis();
    // 1. Peek available (unleased / lease-expired) envelopes WITHOUT mutating or deleting rows.
    let leased_items = state.store.peek_available_envelopes(
        &ticket.shared_project_id,
        &ticket.node_id,
        now_ms,
    )?;

    if leased_items.is_empty() {
        return Ok(Json(serde_json::json!({
            "envelopes": Vec::<SealedEnvelope>::new(),
            "items": Vec::<serde_json::Value>::new(),
            "envelope_ids": Vec::<String>::new()
        }))
        .into_response());
    }

    let envelope_ids: Vec<String> = leased_items.iter().map(|i| i.envelope_id.clone()).collect();
    let envelopes: Vec<SealedEnvelope> = leased_items.iter().map(|i| i.envelope.clone()).collect();
    let items_json: Vec<serde_json::Value> = leased_items
        .iter()
        .map(|i| {
            serde_json::json!({
                "envelope_id": i.envelope_id,
                "envelope": i.envelope
            })
        })
        .collect();
    let raw_bytes = serde_json::to_vec(&serde_json::json!({
        "envelopes": envelopes,
        "items": items_json,
        "envelope_ids": envelope_ids
    }))
    .map_err(|e| RelayError::Internal(e.to_string()))?;
    let resp_len = raw_bytes.len() as u64;

    // 2. Check local quota & atomically claim reservation on cloud-api BEFORE acquiring leases or touching rows so 402/409 NEVER loses messages.
    check_metered_usage_precheck(&state, &ticket, resp_len)?;
    ensure_reservation_claimed(&state, &ticket).await?;
    state
        .limiter
        .consume(&ticket.user_id, ticket.max_bps, resp_len)
        .await;
    record_metered_usage(&state, &ticket, resp_len)?;

    // 3. Only after quota succeeds, acquire a timed lease; deletion happens only on explicit POST /v1/relay/ack.
    let leased_count = state.store.lease_envelopes(
        &ticket.shared_project_id,
        &ticket.node_id,
        &envelope_ids,
        now_ms,
        state.lease_duration_ms,
    )?;
    state
        .metrics
        .envelopes_polled_total
        .fetch_add(leased_count as u64, Ordering::Relaxed);

    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        raw_bytes,
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
struct AckReq {
    envelope_ids: Vec<String>,
}

async fn relay_ack(
    State(state): State<RelayState>,
    headers: HeaderMap,
    Json(req): Json<AckReq>,
) -> Result<impl IntoResponse, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let acked = state.store.ack_envelopes(
        &ticket.shared_project_id,
        &ticket.node_id,
        &req.envelope_ids,
    )?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "acked_count": acked
    })))
}

async fn chunk_status(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath(transfer_id): AxumPath<String>,
) -> Result<impl IntoResponse, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let status = state
        .store
        .get_transfer_status(&transfer_id, &ticket.shared_project_id)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "transfer_id": transfer_id,
        "shared_project_id": ticket.shared_project_id,
        "bundle_blake3": status.bundle_blake3,
        "total_chunks": status.total_chunks,
        "chunk_size": status.chunk_size,
        "received_chunks": status.received_chunks,
        "chunk_digests": status.chunk_digests
    })))
}

#[derive(Debug, Default, Deserialize)]
struct ChunkUploadQuery {
    bundle_blake3: Option<String>,
    total_chunks: Option<u32>,
    chunk_size: Option<u32>,
}

async fn chunk_upload(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath((transfer_id, chunk_index)): AxumPath<(String, u32)>,
    Query(query): Query<ChunkUploadQuery>,
    body: Bytes,
) -> Result<impl IntoResponse, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let computed_hash = blake3::hash(&body).to_hex().to_string();
    if let Some(expected_hdr) = headers
        .get("X-Chunk-Blake3")
        .and_then(|v| v.to_str().ok())
        && !computed_hash.eq_ignore_ascii_case(expected_hdr.trim())
    {
        return Err(RelayError::BadRequest(format!(
            "分片 {chunk_index} BLAKE3 校验不一致"
        )));
    }

    let bundle_blake3 = headers
        .get("X-Bundle-Blake3")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(query.bundle_blake3);
    let total_chunks = headers
        .get("X-Total-Chunks")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .or(query.total_chunks);
    let chunk_size = headers
        .get("X-Chunk-Size")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .or(query.chunk_size);

    // Register / validate transfer ownership & digest BEFORE metering or persisting.
    state.store.ensure_or_register_transfer(
        &ticket.shared_project_id,
        &transfer_id,
        &ticket.user_id,
        bundle_blake3.as_deref(),
        total_chunks,
        chunk_size,
    )?;
    state.store.check_chunk_conflict(
        &ticket.shared_project_id,
        &transfer_id,
        chunk_index,
        &computed_hash,
    )?;

    let wire_bytes = body.len() as u64;
    check_metered_usage_precheck(&state, &ticket, wire_bytes)?;
    ensure_reservation_claimed(&state, &ticket).await?;
    state
        .limiter
        .consume(&ticket.user_id, ticket.max_bps, wire_bytes)
        .await;
    record_metered_usage(&state, &ticket, wire_bytes)?;

    state.store.put_chunk_owned(
        &transfer_id,
        chunk_index,
        &ticket.shared_project_id,
        &ticket.user_id,
        &computed_hash,
        &body,
    )?;
    state
        .metrics
        .chunks_uploaded_total
        .fetch_add(1, Ordering::Relaxed);

    Ok(Json(serde_json::json!({
        "ok": true,
        "transfer_id": transfer_id,
        "shared_project_id": ticket.shared_project_id,
        "chunk_index": chunk_index,
        "chunk_blake3": computed_hash,
        "bytes_metered": wire_bytes
    })))
}

async fn chunk_download(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath((transfer_id, chunk_index)): AxumPath<(String, u32)>,
) -> Result<Response, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let Some((data, chunk_blake3)) =
        state
            .store
            .get_chunk(&transfer_id, chunk_index, &ticket.shared_project_id)?
    else {
        return Err(RelayError::BadRequest(format!(
            "分片不存在: {transfer_id}/{chunk_index}"
        )));
    };

    let wire_bytes = data.len() as u64;
    check_metered_usage_precheck(&state, &ticket, wire_bytes)?;
    ensure_reservation_claimed(&state, &ticket).await?;
    state
        .limiter
        .consume(&ticket.user_id, ticket.max_bps, wire_bytes)
        .await;
    record_metered_usage(&state, &ticket, wire_bytes)?;
    state
        .metrics
        .chunks_downloaded_total
        .fetch_add(1, Ordering::Relaxed);

    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                axum::http::header::HeaderName::from_static("x-chunk-blake3"),
                chunk_blake3,
            ),
        ],
        data,
    )
        .into_response())
}

async fn relay_flush(
    State(state): State<RelayState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, RelayError> {
    verify_ops_auth(&state, &headers)?;
    let (drained_count, flushed_count) = if let Some(url) = &state.cloud_api_url {
        state
            .meter
            .flush_pending_to_cloud(url, &state.internal_hmac_secret)
            .await?
    } else {
        (state.meter.pending_report_count() as u32, 0)
    };
    state.metrics.flushes_total.fetch_add(1, Ordering::Relaxed);
    Ok(Json(serde_json::json!({
        "ok": true,
        "drained_reports": drained_count,
        "flushed_reports": flushed_count
    })))
}

async fn relay_release_reservation(
    State(state): State<RelayState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    ensure_reservation_claimed(&state, &ticket).await?;
    state.meter.release_reservation(&ticket)?;
    state
        .claimed_reservations
        .lock()
        .expect("claimed_reservations lock")
        .remove(&ticket.reservation_id);
    Ok(Json(serde_json::json!({
        "ok": true,
        "reservation_id": ticket.reservation_id,
        "relay_id": state.relay_id,
        "finalized": true
    })))
}

fn check_metered_usage_precheck(
    state: &RelayState,
    ticket: &RelayTicket,
    bytes: u64,
) -> Result<(), RelayError> {
    let res = state.meter.check_ticket_usage_allowed(ticket, bytes);
    if matches!(res, Err(RelayError::QuotaExhausted(_))) {
        state
            .metrics
            .quota_rejections_total
            .fetch_add(1, Ordering::Relaxed);
    }
    res
}

async fn ensure_reservation_claimed(
    state: &RelayState,
    ticket: &RelayTicket,
) -> Result<(), RelayError> {
    let Some(ref cloud_url) = state.cloud_api_url else {
        return Ok(());
    };
    let rsv_id = ticket.reservation_id.trim();
    if rsv_id.is_empty() {
        return Ok(());
    }
    if state
        .claimed_reservations
        .lock()
        .expect("claimed_reservations lock")
        .contains(rsv_id)
    {
        return Ok(());
    }

    let lock = state.claim_lock_for(rsv_id);
    let _guard = lock.lock().await;
    if state
        .claimed_reservations
        .lock()
        .expect("claimed_reservations lock")
        .contains(rsv_id)
    {
        return Ok(());
    }

    // N-02: Reconcile any pending outbox metering records left over from a prior boot before claiming.
    state.reconcile_pending_outbox_on_boot().await?;

    match claim_reservation_on_cloud(
        &state.http_client,
        cloud_url,
        &state.internal_hmac_secret,
        rsv_id,
        &ticket.relay_id,
        &state.instance_id,
        Some(&state.ledger_id),
        Some(state.fencing_epoch),
        &ticket.user_id,
    )
    .await
    {
        Ok(()) => {
            state
                .claimed_reservations
                .lock()
                .expect("claimed_reservations lock")
                .insert(rsv_id.to_string());
            Ok(())
        }
        Err(err) => {
            match &err {
                RelayError::QuotaExhausted(_) | RelayError::Conflict(_) => {
                    state
                        .metrics
                        .quota_rejections_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                RelayError::Unauthorized(_) => {
                    state
                        .metrics
                        .ticket_rejections_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            Err(err)
        }
    }
}

fn record_metered_usage(
    state: &RelayState,
    ticket: &RelayTicket,
    bytes: u64,
) -> Result<(), RelayError> {
    let res = state.meter.record_ticket_usage(ticket, bytes);
    if matches!(res, Err(RelayError::QuotaExhausted(_))) {
        state
            .metrics
            .quota_rejections_total
            .fetch_add(1, Ordering::Relaxed);
    }
    res
}

fn extract_and_verify_ticket(
    state: &RelayState,
    headers: &HeaderMap,
) -> Result<RelayTicket, RelayError> {
    let raw = match headers.get("X-Relay-Ticket").and_then(|v| v.to_str().ok()) {
        Some(v) => v,
        None => {
            state
                .metrics
                .ticket_rejections_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(RelayError::Unauthorized(
                "缺少 X-Relay-Ticket 鉴权头".to_string(),
            ));
        }
    };
    let ticket = match RelayTicket::from_header_b64(raw) {
        Ok(t) => t,
        Err(e) => {
            state
                .metrics
                .ticket_rejections_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(RelayError::Unauthorized(e.to_string()));
        }
    };
    let expected_audience = if state.allow_legacy_default_ticket_audience
        && ticket.relay_id == DEFAULT_RELAY_ID
    {
        DEFAULT_RELAY_ID
    } else {
        state.relay_id.as_str()
    };
    if let Err(err) = verify_relay_ticket(
        &state.cloud_pub_b64,
        expected_audience,
        &ticket,
        Utc::now().timestamp(),
    ) {
        match &err {
            RelayError::QuotaExhausted(_) => {
                state
                    .metrics
                    .quota_rejections_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                state
                    .metrics
                    .ticket_rejections_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        return Err(err);
    }
    Ok(ticket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::time::Instant;
    use tokio::net::TcpListener;
    use wpmmcc_p2p_sync::{
        e2ee::{generate_project_e2ee_key, open_e2ee_payload, seal_e2ee_payload},
        identity::DeviceIdentity,
        transport::{RELAY_TICKET_VERSION_V2, TransportPath, poll_relay_inbox, send_envelope_smart},
    };

    fn test_signing_key() -> (Ed25519KeyPair, String) {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let pub_b64 = B64.encode(kp.public_key().as_ref());
        (kp, pub_b64)
    }

    fn sign_ticket(
        kp: &Ed25519KeyPair,
        user_id: &str,
        proj: &str,
        node_id: &str,
        max_bps: u64,
        remaining_bytes: u64,
        expires_at: i64,
    ) -> RelayTicket {
        let mut t = RelayTicket {
            version: RELAY_TICKET_VERSION_V2,
            ticket_id: "tkt_1".into(),
            reservation_id: format!("rsv_{user_id}"),
            relay_id: DEFAULT_RELAY_ID.into(),
            user_id: user_id.into(),
            shared_project_id: proj.into(),
            node_id: node_id.into(),
            max_bps,
            reserved_bytes: remaining_bytes,
            remaining_bytes,
            issued_used_bytes: 0,
            expires_at,
            signature_b64: String::new(),
        };
        let sig = kp.sign(t.canonical_signing_message().as_bytes());
        t.signature_b64 = B64.encode(sig.as_ref());
        t
    }

    #[test]
    fn offline_ticket_verification_rejects_expired_tampered_and_zero_quota() {
        let (kp, pub_b64) = test_signing_key();
        let now = 1_700_000_000i64;

        let valid = sign_ticket(&kp, "u1", "p1", "nd_1", 10_000_000, 1024, now + 600);
        assert!(verify_relay_ticket(&pub_b64, DEFAULT_RELAY_ID, &valid, now).is_ok());

        // Audience mismatch MUST fail with Unauthorized.
        assert!(matches!(
            verify_relay_ticket(&pub_b64, "relay-other", &valid, now),
            Err(RelayError::Unauthorized(_))
        ));

        // Legacy v1 ticket MUST fail with Unauthorized.
        let mut v1_ticket = valid.clone();
        v1_ticket.version = 1;
        let v1_sig = kp.sign(v1_ticket.canonical_signing_message().as_bytes());
        v1_ticket.signature_b64 = B64.encode(v1_sig.as_ref());
        assert!(matches!(
            verify_relay_ticket(&pub_b64, DEFAULT_RELAY_ID, &v1_ticket, now),
            Err(RelayError::Unauthorized(_))
        ));

        let expired = sign_ticket(&kp, "u1", "p1", "nd_1", 10_000_000, 1024, now - 1);
        assert!(matches!(
            verify_relay_ticket(&pub_b64, DEFAULT_RELAY_ID, &expired, now),
            Err(RelayError::Unauthorized(_))
        ));

        let zero_q = sign_ticket(&kp, "u1", "p1", "nd_1", 10_000_000, 0, now + 600);
        assert!(matches!(
            verify_relay_ticket(&pub_b64, DEFAULT_RELAY_ID, &zero_q, now),
            Err(RelayError::QuotaExhausted(_))
        ));

        let mut tampered = valid.clone();
        tampered.remaining_bytes = 999_999_999;
        assert!(matches!(
            verify_relay_ticket(&pub_b64, DEFAULT_RELAY_ID, &tampered, now),
            Err(RelayError::Unauthorized(_))
        ));
    }

    #[tokio::test]
    async fn token_bucket_enforces_bandwidth_ceiling() {
        let limiter = TokenBucketRegistry::new();
        let start = Instant::now();
        // 800_000 bps = 100_000 bytes/sec. Sending 60_000 bytes after initial burst (~1 KB)
        // MUST sleep >= 0.45s proving active shaper throttling.
        limiter.consume("usr_shape", 800_000, 60_000).await;
        let elapsed = start.elapsed().as_secs_f64();
        assert!(
            elapsed >= 0.40,
            "Expected token bucket throttle >= 0.40s, got {elapsed:.3}s"
        );
    }

    #[tokio::test]
    async fn relay_forwards_opaque_e2ee_and_meters_exact_bytes() {
        let (kp, pub_b64) = test_signing_key();
        let state = RelayState::new(pub_b64, None, "internal_sec".into());
        let state_ref = state.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        let relay_url = format!("http://{addr}");

        let sender = DeviceIdentity::generate_ephemeral().unwrap();
        let receiver = DeviceIdentity::generate_ephemeral().unwrap();
        let proj_key = generate_project_e2ee_key().unwrap();
        let payload_plain = vec![b'A'; 4096];

        let sealed = seal_e2ee_payload(
            &sender,
            &proj_key,
            "shr_relay_1",
            &receiver.node_id,
            &payload_plain,
        )
        .unwrap();
        let expected_wire_bytes = serde_json::to_vec(&sealed).unwrap().len() as u64;

        let now = Utc::now().timestamp();
        let sender_ticket = sign_ticket(
            &kp,
            "usr_sender",
            "shr_relay_1",
            &sender.node_id,
            10_000_000,
            10_000_000,
            now + 600,
        );
        let recv_ticket = sign_ticket(
            &kp,
            "usr_recv",
            "shr_relay_1",
            &receiver.node_id,
            10_000_000,
            10_000_000,
            now + 600,
        );

        // Unreachable direct address triggers automatic fallback to official relay
        let route = send_envelope_smart(
            Some("127.0.0.1:9"),
            Some(&relay_url),
            Some(&sender_ticket),
            &sealed,
        )
        .await
        .unwrap();
        assert!(matches!(route, TransportPath::OfficialRelay { .. }));
        assert_eq!(state_ref.meter.total_for_user("usr_sender"), expected_wire_bytes);

        let polled = poll_relay_inbox(&relay_url, &recv_ticket).await.unwrap();
        assert_eq!(polled.len(), 1);
        let opened = open_e2ee_payload(&proj_key, &polled[0]).unwrap();
        assert_eq!(opened, payload_plain);
        assert!(state_ref.meter.total_for_user("usr_recv") > expected_wire_bytes);

        srv_handle.abort();
    }

    #[tokio::test]
    async fn chunked_relay_supports_resume_persistence_and_exact_metering() {
        let (kp, pub_b64) = test_signing_key();
        let data_dir = std::env::temp_dir().join(format!(
            "wpmmcc-relay-persist-{}",
            uuid::Uuid::new_v4().simple()
        ));

        let payload: Vec<u8> = (0..12_000).map(|i| (i % 241) as u8).collect();
        let expected_hash = blake3::hash(&payload).to_hex().to_string();
        let transfer_id = "xfer_resume_01";

        let now = Utc::now().timestamp();
        let sender_ticket = sign_ticket(
            &kp,
            "usr_chunk_send",
            "shr_chunk",
            "nd_s",
            10_000_000,
            10_000_000,
            now + 600,
        );
        let recv_ticket = sign_ticket(
            &kp,
            "usr_chunk_recv",
            "shr_chunk",
            "nd_r",
            10_000_000,
            10_000_000,
            now + 600,
        );

        // Phase A: seed chunk 0 on first relay server instance, then drop server (simulating crash/restart)
        let state_a =
            RelayState::new_with_data_dir(pub_b64.clone(), None, "sec".into(), Some(&data_dir))
                .unwrap();
        let chunks = wpmmcc_p2p_sync::chunked::split_into_chunks(&payload, 4096);
        assert_eq!(chunks.len(), 3);
        let c0_hash = blake3::hash(&chunks[0]).to_hex().to_string();
        state_a
            .store
            .put_chunk(transfer_id, 0, "shr_chunk", &c0_hash, &chunks[0])
            .unwrap();
        drop(state_a);

        // Phase B: spin up new server on same persistent SQLite directory; chunk 0 MUST be skipped!
        let state_b =
            RelayState::new_with_data_dir(pub_b64, None, "sec".into(), Some(&data_dir)).unwrap();
        let state_ref = state_b.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state_b)).await;
        });
        let relay_url = format!("http://{addr}");

        let (total_chunks, total_hash) = wpmmcc_p2p_sync::chunked::send_chunked_via_relay(
            &relay_url,
            &sender_ticket,
            transfer_id,
            &payload,
            4096,
        )
        .await
        .unwrap();
        assert_eq!(total_chunks, 3);
        assert_eq!(total_hash, expected_hash);

        // Only chunks 1 and 2 should have been metered on resume!
        let expected_resumed_bytes = (chunks[1].len() + chunks[2].len()) as u64;
        assert_eq!(
            state_ref.meter.total_for_user("usr_chunk_send"),
            expected_resumed_bytes
        );

        let downloaded = wpmmcc_p2p_sync::chunked::download_chunked_via_relay(
            &relay_url,
            &recv_ticket,
            transfer_id,
            total_chunks,
            &expected_hash,
        )
        .await
        .unwrap();
        assert_eq!(downloaded, payload);
        assert_eq!(
            state_ref.meter.total_for_user("usr_chunk_recv"),
            payload.len() as u64
        );

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn relay_metrics_and_stats_endpoints_report_live_counters() {
        let (kp, pub_b64) = test_signing_key();
        let state = RelayState::new(pub_b64, None, "internal_sec".into());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        let relay_url = format!("http://{addr}");

        let sender = DeviceIdentity::generate_ephemeral().unwrap();
        let receiver = DeviceIdentity::generate_ephemeral().unwrap();
        let proj_key = generate_project_e2ee_key().unwrap();
        let sealed =
            seal_e2ee_payload(&sender, &proj_key, "shr_metrics", &receiver.node_id, b"ping")
                .unwrap();

        let now = Utc::now().timestamp();
        let sender_ticket = sign_ticket(
            &kp,
            "usr_m1",
            "shr_metrics",
            &sender.node_id,
            10_000_000,
            1_000_000,
            now + 600,
        );

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        // Unauthorized probe increments ticket_rejections_total
        let unauth = client
            .get(format!("{relay_url}/v1/relay/poll"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        send_envelope_smart(None, Some(&relay_url), Some(&sender_ticket), &sealed)
            .await
            .unwrap();

        let stats: serde_json::Value = client
            .get(format!("{relay_url}/v1/relay/stats"))
            .header("X-Relay-Ops-Token", "internal_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stats["ok"], true);
        assert_eq!(stats["envelopes_relayed_total"], 1);
        assert_eq!(stats["mailbox_depth"], 1);
        assert_eq!(stats["ticket_rejections_total"], 1);
        assert!(stats["bytes_metered_total"].as_u64().unwrap() > 0);

        let metrics_resp = client
            .get(format!("{relay_url}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let ct = metrics_resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/plain; version=0.0.4"));
        let metrics_text = metrics_resp.text().await.unwrap();
        assert!(metrics_text.contains("wpmmcc_relay_envelopes_relayed_total 1"));
        assert!(metrics_text.contains("wpmmcc_relay_mailbox_depth 1"));
        assert!(metrics_text.contains("wpmmcc_relay_ticket_rejections_total 1"));

        srv_handle.abort();
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_ticket_full(
        kp: &Ed25519KeyPair,
        ticket_id: &str,
        user_id: &str,
        proj: &str,
        node_id: &str,
        max_bps: u64,
        remaining_bytes: u64,
        issued_used_bytes: u64,
        expires_at: i64,
    ) -> RelayTicket {
        let reservation_id = if issued_used_bytes > 0 {
            format!("rsv_{ticket_id}")
        } else {
            format!("rsv_{user_id}")
        };
        let mut t = RelayTicket {
            version: RELAY_TICKET_VERSION_V2,
            ticket_id: ticket_id.into(),
            reservation_id,
            relay_id: DEFAULT_RELAY_ID.into(),
            user_id: user_id.into(),
            shared_project_id: proj.into(),
            node_id: node_id.into(),
            max_bps,
            reserved_bytes: remaining_bytes,
            remaining_bytes,
            issued_used_bytes,
            expires_at,
            signature_b64: String::new(),
        };
        let sig = kp.sign(t.canonical_signing_message().as_bytes());
        t.signature_b64 = B64.encode(sig.as_ref());
        t
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_ticket_with_id(
        kp: &Ed25519KeyPair,
        ticket_id: &str,
        user_id: &str,
        proj: &str,
        node_id: &str,
        max_bps: u64,
        remaining_bytes: u64,
        expires_at: i64,
    ) -> RelayTicket {
        sign_ticket_full(
            kp,
            ticket_id,
            user_id,
            proj,
            node_id,
            max_bps,
            remaining_bytes,
            0,
            expires_at,
        )
    }

    #[tokio::test]
    async fn iss06_per_ticket_and_unsettled_outbox_quota_avoids_lifetime_double_counting() {
        use std::sync::atomic::AtomicU64;

        let (kp, pub_b64) = test_signing_key();
        let cloud_remaining = Arc::new(AtomicU64::new(1000));
        let cloud_rem_srv = cloud_remaining.clone();

        // Mock cloud-api that deducts reported bytes and accepts reservation claims
        let cloud_router = Router::new()
            .route(
                "/v1/internal/relay/reservations/claim",
                post(|| async { Json(serde_json::json!({ "ok": true })) }),
            )
            .route(
                "/v1/internal/relay/usage",
                post(move |Json(body): Json<serde_json::Value>| {
                    let rem = cloud_rem_srv.clone();
                    async move {
                        if let Some(arr) = body["reports"].as_array() {
                            for r in arr {
                                let b = r["bytes"].as_u64().unwrap_or(0);
                                rem.fetch_sub(b.min(rem.load(Ordering::SeqCst)), Ordering::SeqCst);
                            }
                        }
                        Json(serde_json::json!({ "ok": true }))
                    }
                }),
            );
        let cloud_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cloud_url = format!("http://{}", cloud_listener.local_addr().unwrap());
        let cloud_task = tokio::spawn(async move {
            let _ = axum::serve(cloud_listener, cloud_router).await;
        });

        let state = RelayState::new(pub_b64, Some(cloud_url), "sec".into());
        let state_ref = state.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now = Utc::now().timestamp();

        // Ticket 1: remaining = 1000. Upload 600 bytes -> succeeds.
        let tkt1 = sign_ticket_with_id(
            &kp,
            "tkt_q1",
            "usr_q",
            "shr_q",
            "nd_q",
            10_000_000,
            1000,
            now + 600,
        );
        let r1 = client
            .post(format!("{relay_url}/v1/relay/chunks/x1/0"))
            .header("X-Relay-Ticket", tkt1.to_header_b64().unwrap())
            .body(vec![b'a'; 600])
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);

        // Flush to cloud -> outbox becomes 0, cloud remaining drops from 1000 to 400!
        let fl = client
            .post(format!("{relay_url}/v1/relay/flush"))
            .header("X-Relay-Ops-Token", "sec")
            .send()
            .await
            .unwrap();
        assert_eq!(fl.status(), StatusCode::OK);
        assert_eq!(state_ref.meter.pending_bytes(), 0);
        assert_eq!(cloud_remaining.load(Ordering::SeqCst), 400);

        // Ticket 2: fresh ticket issued by cloud after flush (`issued_used=600, remaining=400`).
        // Upload 300 bytes MUST SUCCEED (no lifetime double-counting)!
        let tkt2 = sign_ticket_full(
            &kp,
            "tkt_q2",
            "usr_q",
            "shr_q",
            "nd_q",
            10_000_000,
            400,
            600,
            now + 600,
        );
        let r2 = client
            .post(format!("{relay_url}/v1/relay/chunks/x2/0"))
            .header("X-Relay-Ticket", tkt2.to_header_b64().unwrap())
            .body(vec![b'b'; 300])
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);

        // Another 200 bytes on Ticket 2 (300 + 200 > 400) MUST fail with 402!
        let r3 = client
            .post(format!("{relay_url}/v1/relay/chunks/x3/0"))
            .header("X-Relay-Ticket", tkt2.to_header_b64().unwrap())
            .body(vec![b'c'; 200])
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::PAYMENT_REQUIRED);

        // Even a fresh Ticket 3 before flush (`issued_used=600, remaining=400`) MUST see 300 unsettled
        // outbox bytes (effective_used=900) and reject 200 bytes with 402!
        let tkt3 = sign_ticket_full(
            &kp,
            "tkt_q3",
            "usr_q",
            "shr_q",
            "nd_q",
            10_000_000,
            400,
            600,
            now + 600,
        );
        let r4 = client
            .post(format!("{relay_url}/v1/relay/chunks/x4/0"))
            .header("X-Relay-Ticket", tkt3.to_header_b64().unwrap())
            .body(vec![b'd'; 200])
            .send()
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::PAYMENT_REQUIRED);

        srv_task.abort();
        cloud_task.abort();
    }

    #[tokio::test]
    async fn iss07_durable_outbox_survives_500_and_restart_with_same_event_id() {
        use std::sync::atomic::AtomicBool;
        use tokio::sync::Mutex;

        let (kp, pub_b64) = test_signing_key();
        let data_dir = std::env::temp_dir().join(format!(
            "wpmmcc-relay-outbox-{}",
            uuid::Uuid::new_v4().simple()
        ));

        let fail_mode = Arc::new(AtomicBool::new(true));
        let seen_event_ids: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_srv = fail_mode.clone();
        let seen_srv = seen_event_ids.clone();

        let cloud_router = Router::new().route(
            "/v1/internal/relay/usage",
            post(move |Json(body): Json<serde_json::Value>| {
                let f = fail_srv.clone();
                let s = seen_srv.clone();
                async move {
                    let ids: Vec<String> = body["reports"]
                        .as_array()
                        .unwrap_or(&vec![])
                        .iter()
                        .filter_map(|r| r["event_id"].as_str().map(ToString::to_string))
                        .collect();
                    s.lock().await.push(ids);
                    if f.load(Ordering::SeqCst) {
                        return (StatusCode::INTERNAL_SERVER_ERROR, "cloud temporarily down")
                            .into_response();
                    }
                    Json(serde_json::json!({ "ok": true })).into_response()
                }
            }),
        );
        let cloud_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cloud_url = format!("http://{}", cloud_listener.local_addr().unwrap());
        let cloud_task = tokio::spawn(async move {
            let _ = axum::serve(cloud_listener, cloud_router).await;
        });

        // Instance 1: record usage, fail flush on HTTP 500, then drop instance (simulating crash/restart)
        let state_a = RelayState::new_with_data_dir(
            pub_b64.clone(),
            Some(cloud_url.clone()),
            "sec".into(),
            Some(&data_dir),
        )
        .unwrap();
        let tkt = sign_ticket_with_id(
            &kp,
            "tkt_ob1",
            "usr_ob",
            "shr_ob",
            "nd_ob",
            10_000_000,
            100_000,
            Utc::now().timestamp() + 600,
        );
        state_a
            .meter
            .record_for_ticket(&tkt.ticket_id, &tkt.user_id, &tkt.shared_project_id, 4096, 100_000)
            .unwrap();
        assert_eq!(state_a.meter.pending_bytes(), 4096);
        assert!(
            state_a
                .meter
                .flush_pending_to_cloud(&cloud_url, "sec")
                .await
                .is_err()
        );
        // Row MUST still exist after 500!
        assert_eq!(state_a.meter.pending_bytes(), 4096);
        assert_eq!(state_a.store.peek_usage_outbox().unwrap()[0].attempts, 1);
        drop(state_a);

        // Instance 2: reopen same relay.sqlite after restart -> row is STILL pending!
        let state_b = RelayState::new_with_data_dir(
            pub_b64,
            Some(cloud_url.clone()),
            "sec".into(),
            Some(&data_dir),
        )
        .unwrap();
        assert_eq!(state_b.meter.pending_bytes(), 4096);

        // Cloud recovers -> retry flush succeeds and uses the EXACT SAME event_id!
        fail_mode.store(false, Ordering::SeqCst);
        let (pending, flushed) = state_b
            .meter
            .flush_pending_to_cloud(&cloud_url, "sec")
            .await
            .unwrap();
        assert_eq!(pending, 1);
        assert_eq!(flushed, 1);
        assert_eq!(state_b.meter.pending_bytes(), 0);

        let seen = seen_event_ids.lock().await;
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], seen[1], "retry MUST reuse exact persisted event_id");

        cloud_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn iss08_namespaced_chunks_isolate_projects_and_reject_transfer_conflicts() {
        let (kp, pub_b64) = test_signing_key();
        let state = RelayState::new(pub_b64, None, "sec".into());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let now = Utc::now().timestamp();
        let tkt_proj_a = sign_ticket_with_id(
            &kp,
            "tkt_a",
            "usr_a",
            "shr_proj_a",
            "nd_a",
            10_000_000,
            10_000_000,
            now + 600,
        );
        let tkt_proj_b = sign_ticket_with_id(
            &kp,
            "tkt_b",
            "usr_b",
            "shr_proj_b",
            "nd_b",
            10_000_000,
            10_000_000,
            now + 600,
        );

        let data_a = vec![b'A'; 6000];
        let data_b = vec![b'B'; 6000];
        let hash_a = blake3::hash(&data_a).to_hex().to_string();
        let hash_b = blake3::hash(&data_b).to_hex().to_string();

        // Both Project A and Project B use the EXACT SAME transfer_id `xfer_shared`!
        let (c_a, h_a) = wpmmcc_p2p_sync::chunked::send_chunked_via_relay(
            &relay_url,
            &tkt_proj_a,
            "xfer_shared",
            &data_a,
            4096,
        )
        .await
        .unwrap();
        assert_eq!(h_a, hash_a);

        let (c_b, h_b) = wpmmcc_p2p_sync::chunked::send_chunked_via_relay(
            &relay_url,
            &tkt_proj_b,
            "xfer_shared",
            &data_b,
            4096,
        )
        .await
        .unwrap();
        assert_eq!(h_b, hash_b);

        // Downloads strictly stay isolated by shared_project_id!
        let got_a = wpmmcc_p2p_sync::chunked::download_chunked_via_relay(
            &relay_url,
            &tkt_proj_a,
            "xfer_shared",
            c_a,
            &hash_a,
        )
        .await
        .unwrap();
        let got_b = wpmmcc_p2p_sync::chunked::download_chunked_via_relay(
            &relay_url,
            &tkt_proj_b,
            "xfer_shared",
            c_b,
            &hash_b,
        )
        .await
        .unwrap();
        assert_eq!(got_a, data_a);
        assert_eq!(got_b, data_b);

        // Reusing `xfer_shared` in Project A with DIFFERENT payload MUST fail (conflict)!
        let data_a2 = vec![b'Z'; 6000];
        let conflict_client = wpmmcc_p2p_sync::chunked::send_chunked_via_relay(
            &relay_url,
            &tkt_proj_a,
            "xfer_shared",
            &data_a2,
            4096,
        )
        .await;
        assert!(conflict_client.is_err());

        // Direct HTTP upload with conflicting bundle_blake3 or chunk data MUST return 409 Conflict!
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let conflict_http = client
            .put(format!("{relay_url}/v1/relay/chunks/xfer_shared/0"))
            .header("X-Relay-Ticket", tkt_proj_a.to_header_b64().unwrap())
            .header("X-Bundle-Blake3", blake3::hash(&data_a2).to_hex().to_string())
            .header("X-Total-Chunks", "2")
            .body(vec![b'Z'; 4096])
            .send()
            .await
            .unwrap();
        assert_eq!(conflict_http.status(), StatusCode::CONFLICT);

        srv_task.abort();
    }

    #[tokio::test]
    async fn iss09_mailbox_checks_quota_before_lease_redelivers_on_expiry_and_deletes_on_ack() {
        let (kp, pub_b64) = test_signing_key();
        let mut state = RelayState::new(pub_b64, None, "sec".into());
        // Short lease for deterministic expiry test
        state.lease_duration_ms = 120;
        let state_ref = state.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let sender = DeviceIdentity::generate_ephemeral().unwrap();
        let receiver = DeviceIdentity::generate_ephemeral().unwrap();
        let proj_key = generate_project_e2ee_key().unwrap();
        let sealed = seal_e2ee_payload(
            &sender,
            &proj_key,
            "shr_mb",
            &receiver.node_id,
            b"do-not-lose-me-on-402",
        )
        .unwrap();

        let now = Utc::now().timestamp();
        let sender_tkt = sign_ticket_with_id(
            &kp,
            "tkt_mb_s",
            "usr_mb_s",
            "shr_mb",
            &sender.node_id,
            10_000_000,
            10_000_000,
            now + 600,
        );
        send_envelope_smart(None, Some(&relay_url), Some(&sender_tkt), &sealed)
            .await
            .unwrap();
        assert_eq!(state_ref.store.stats_counts().unwrap().0, 1);

        // 1. Poll with insufficient quota (10 bytes remaining) -> 402 AND message MUST remain intact!
        let tiny_recv_tkt = sign_ticket_with_id(
            &kp,
            "tkt_mb_tiny",
            "usr_mb_r",
            "shr_mb",
            &receiver.node_id,
            10_000_000,
            10,
            now + 600,
        );
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let r402 = client
            .get(format!("{relay_url}/v1/relay/poll/{}", receiver.node_id))
            .header("X-Relay-Ticket", tiny_recv_tkt.to_header_b64().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(r402.status(), StatusCode::PAYMENT_REQUIRED);
        assert_eq!(
            state_ref.store.stats_counts().unwrap().0,
            1,
            "402 MUST NOT delete mailbox envelope"
        );

        // 2. Top up & poll with valid quota -> returns leased item; immediate second poll returns empty!
        let good_recv_tkt = sign_ticket_with_id(
            &kp,
            "tkt_mb_good",
            "usr_mb_r",
            "shr_mb",
            &receiver.node_id,
            10_000_000,
            10_000_000,
            now + 600,
        );
        let first_poll =
            wpmmcc_p2p_sync::transport::poll_relay_inbox_leased(&relay_url, &good_recv_tkt)
                .await
                .unwrap();
        assert_eq!(first_poll.len(), 1);
        assert!(!first_poll[0].envelope_id.is_empty());

        let while_leased =
            wpmmcc_p2p_sync::transport::poll_relay_inbox_leased(&relay_url, &good_recv_tkt)
                .await
                .unwrap();
        assert!(while_leased.is_empty(), "leased envelope must be hidden until lease expires");

        // 3. Simulate client disconnect without ACK -> after lease expiry, envelope is redelivered!
        tokio::time::sleep(std::time::Duration::from_millis(160)).await;
        let redelivered =
            wpmmcc_p2p_sync::transport::poll_relay_inbox_leased(&relay_url, &good_recv_tkt)
                .await
                .unwrap();
        assert_eq!(redelivered.len(), 1);
        assert_eq!(redelivered[0].envelope_id, first_poll[0].envelope_id);

        // 4. Explicit POST /v1/relay/ack permanently deletes the envelope!
        let acked = wpmmcc_p2p_sync::transport::ack_relay_envelopes(
            &relay_url,
            &good_recv_tkt,
            &[redelivered[0].envelope_id.clone()],
        )
        .await
        .unwrap();
        assert_eq!(acked, 1);
        assert_eq!(state_ref.store.stats_counts().unwrap().0, 0);

        tokio::time::sleep(std::time::Duration::from_millis(160)).await;
        let after_ack =
            wpmmcc_p2p_sync::transport::poll_relay_inbox_leased(&relay_url, &good_recv_tkt)
                .await
                .unwrap();
        assert!(after_ack.is_empty());

        srv_task.abort();
    }

    #[tokio::test]
    async fn r04_stale_ticket_b_rejected_after_ticket_a_used_80_and_flushed_while_20_accepted() {
        let (kp, pub_b64) = test_signing_key();
        let cloud_used = Arc::new(AtomicU64::new(0));
        let cloud_used_srv = cloud_used.clone();

        let cloud_router = Router::new()
            .route(
                "/v1/internal/relay/reservations/claim",
                post(|| async { Json(serde_json::json!({ "ok": true })) }),
            )
            .route(
                "/v1/internal/relay/usage",
                post(move |Json(body): Json<serde_json::Value>| {
                    let used = cloud_used_srv.clone();
                    async move {
                        if let Some(arr) = body["reports"].as_array() {
                            for r in arr {
                                let b = r["bytes"].as_u64().unwrap_or(0);
                                used.fetch_add(b, Ordering::SeqCst);
                            }
                        }
                        let total = used.load(Ordering::SeqCst);
                        Json(serde_json::json!({
                            "ok": true,
                            "user_balances": {
                                "usr_r04": { "total_used_bytes": total }
                            }
                        }))
                    }
                }),
            );
        let cloud_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cloud_url = format!("http://{}", cloud_listener.local_addr().unwrap());
        let cloud_task = tokio::spawn(async move {
            let _ = axum::serve(cloud_listener, cloud_router).await;
        });

        let state = RelayState::new(pub_b64, Some(cloud_url), "sec".into());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now = Utc::now().timestamp();

        // Ticket A (`issued_used=0, rem=100`) and pre-minted stale Ticket B (`issued_used=0, rem=100`)
        let tkt_a = sign_ticket_full(&kp, "tkt_a", "usr_r04", "shr_r04", "nd_1", 10_000_000, 100, 0, now + 600);
        let tkt_b = sign_ticket_full(&kp, "tkt_b", "usr_r04", "shr_r04", "nd_1", 10_000_000, 100, 0, now + 600);

        // Ticket A uses 80 bytes and flushes to cloud.
        let r_a = client
            .post(format!("{relay_url}/v1/relay/chunks/xa/0"))
            .header("X-Relay-Ticket", tkt_a.to_header_b64().unwrap())
            .body(vec![b'A'; 80])
            .send()
            .await
            .unwrap();
        assert_eq!(r_a.status(), StatusCode::OK);

        let fl = client
            .post(format!("{relay_url}/v1/relay/flush"))
            .header("X-Relay-Ops-Token", "sec")
            .send()
            .await
            .unwrap();
        assert_eq!(fl.status(), StatusCode::OK);
        assert_eq!(cloud_used.load(Ordering::SeqCst), 80);

        // Stale Ticket B requesting 80 bytes MUST be rejected with 402 (80 settled + 80 > 100)!
        let r_b_80 = client
            .post(format!("{relay_url}/v1/relay/chunks/xb80/0"))
            .header("X-Relay-Ticket", tkt_b.to_header_b64().unwrap())
            .body(vec![b'B'; 80])
            .send()
            .await
            .unwrap();
        assert_eq!(r_b_80.status(), StatusCode::PAYMENT_REQUIRED);

        // Stale Ticket B requesting exact remaining 20 bytes MUST be accepted (80 + 20 <= 100)!
        let r_b_20 = client
            .post(format!("{relay_url}/v1/relay/chunks/xb20/0"))
            .header("X-Relay-Ticket", tkt_b.to_header_b64().unwrap())
            .body(vec![b'B'; 20])
            .send()
            .await
            .unwrap();
        assert_eq!(r_b_20.status(), StatusCode::OK);

        // Any extra 1 byte MUST now be rejected with 402!
        let r_b_1 = client
            .post(format!("{relay_url}/v1/relay/chunks/xb1/0"))
            .header("X-Relay-Ticket", tkt_b.to_header_b64().unwrap())
            .body(vec![b'B'; 1])
            .send()
            .await
            .unwrap();
        assert_eq!(r_b_1.status(), StatusCode::PAYMENT_REQUIRED);

        srv_task.abort();
        cloud_task.abort();
    }

    #[tokio::test]
    async fn r04_ticket_usage_persists_across_relay_restart() {
        let (kp, pub_b64) = test_signing_key();
        let data_dir = std::env::temp_dir().join(format!(
            "wpmmcc-relay-r04-restart-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let now = Utc::now().timestamp();
        let tkt_a = sign_ticket_full(&kp, "tkt_persist_a", "usr_p", "shr_p", "nd_p", 10_000_000, 100, 0, now + 600);

        // Instance 1: Ticket A uses 80 bytes, then relay restarts (drop state_1).
        let state_1 =
            RelayState::new_with_data_dir(pub_b64.clone(), None, "sec".into(), Some(&data_dir))
                .unwrap();
        state_1.meter.record_ticket_usage(&tkt_a, 80).unwrap();
        drop(state_1);

        // Instance 2: Recreate RelayState on same `relay.sqlite`.
        let state_2 =
            RelayState::new_with_data_dir(pub_b64, None, "sec".into(), Some(&data_dir)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state_2)).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        // Ticket A requesting 80 (or 100) bytes MUST fail with 402 after restart!
        let r80 = client
            .post(format!("{relay_url}/v1/relay/chunks/xr80/0"))
            .header("X-Relay-Ticket", tkt_a.to_header_b64().unwrap())
            .body(vec![b'X'; 80])
            .send()
            .await
            .unwrap();
        assert_eq!(r80.status(), StatusCode::PAYMENT_REQUIRED);

        let r100 = client
            .post(format!("{relay_url}/v1/relay/chunks/xr100/0"))
            .header("X-Relay-Ticket", tkt_a.to_header_b64().unwrap())
            .body(vec![b'X'; 100])
            .send()
            .await
            .unwrap();
        assert_eq!(r100.status(), StatusCode::PAYMENT_REQUIRED);

        // Remaining 20 bytes still succeeds!
        let r20 = client
            .post(format!("{relay_url}/v1/relay/chunks/xr20/0"))
            .header("X-Relay-Ticket", tkt_a.to_header_b64().unwrap())
            .body(vec![b'X'; 20])
            .send()
            .await
            .unwrap();
        assert_eq!(r20.status(), StatusCode::OK);

        srv_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn iss06_fresh_ticket_c_with_issued_used_80_rem_20_accepted_after_ticket_a_flushed() {
        let (kp, pub_b64) = test_signing_key();
        let cloud_router = Router::new()
            .route(
                "/v1/internal/relay/reservations/claim",
                post(|| async { Json(serde_json::json!({ "ok": true })) }),
            )
            .route(
                "/v1/internal/relay/usage",
                post(|| async {
                    Json(serde_json::json!({
                        "ok": true,
                        "user_balances": { "usr_c": { "total_used_bytes": 80 } }
                    }))
                }),
            );
        let cloud_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cloud_url = format!("http://{}", cloud_listener.local_addr().unwrap());
        let cloud_task = tokio::spawn(async move {
            let _ = axum::serve(cloud_listener, cloud_router).await;
        });

        let state = RelayState::new(pub_b64, Some(cloud_url), "sec".into());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now = Utc::now().timestamp();

        let tkt_a = sign_ticket_full(&kp, "tkt_ca", "usr_c", "shr_c", "nd_c", 10_000_000, 100, 0, now + 600);
        let r1 = client
            .post(format!("{relay_url}/v1/relay/chunks/xc1/0"))
            .header("X-Relay-Ticket", tkt_a.to_header_b64().unwrap())
            .body(vec![b'a'; 80])
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);

        let fl = client
            .post(format!("{relay_url}/v1/relay/flush"))
            .header("X-Relay-Ops-Token", "sec")
            .send()
            .await
            .unwrap();
        assert_eq!(fl.status(), StatusCode::OK);

        // Fresh Ticket C issued after flush (`issued_used=80, rem=20`) requesting 20 bytes MUST succeed!
        let tkt_c = sign_ticket_full(&kp, "tkt_cc", "usr_c", "shr_c", "nd_c", 10_000_000, 20, 80, now + 600);
        let r2 = client
            .post(format!("{relay_url}/v1/relay/chunks/xc2/0"))
            .header("X-Relay-Ticket", tkt_c.to_header_b64().unwrap())
            .body(vec![b'c'; 20])
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);

        srv_task.abort();
        cloud_task.abort();
    }

    #[tokio::test]
    async fn iss09_concurrent_poll_barrier_delivers_and_bills_strictly_once() {
        use tokio::sync::Barrier;

        let (kp, pub_b64) = test_signing_key();
        let state = RelayState::new(pub_b64, None, "sec".into());
        let state_ref = state.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let sender = DeviceIdentity::generate_ephemeral().unwrap();
        let receiver = DeviceIdentity::generate_ephemeral().unwrap();
        let proj_key = generate_project_e2ee_key().unwrap();
        let sealed = seal_e2ee_payload(
            &sender,
            &proj_key,
            "shr_race",
            &receiver.node_id,
            &vec![b'R'; 2048],
        )
        .unwrap();

        let now = Utc::now().timestamp();
        let sender_tkt = sign_ticket_full(
            &kp,
            "tkt_race_s",
            "usr_race_s",
            "shr_race",
            &sender.node_id,
            10_000_000,
            10_000_000,
            0,
            now + 600,
        );
        send_envelope_smart(None, Some(&relay_url), Some(&sender_tkt), &sealed)
            .await
            .unwrap();

        let recv_tkt = sign_ticket_full(
            &kp,
            "tkt_race_r",
            "usr_race_r",
            "shr_race",
            &receiver.node_id,
            10_000_000,
            10_000_000,
            0,
            now + 600,
        );
        let recv_hdr = recv_tkt.to_header_b64().unwrap();
        let poll_url = format!("{relay_url}/v1/relay/poll/{}", receiver.node_id);

        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let b = barrier.clone();
            let url = poll_url.clone();
            let hdr = recv_hdr.clone();
            handles.push(tokio::spawn(async move {
                let client = reqwest::Client::builder().no_proxy().build().unwrap();
                b.wait().await;
                let resp = client
                    .get(&url)
                    .header("X-Relay-Ticket", &hdr)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let body = resp.bytes().await.unwrap();
                let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let count = val["items"].as_array().map(|a| a.len()).unwrap_or(0);
                (count, body.len() as u64)
            }));
        }

        let (c1, len1) = handles.remove(0).await.unwrap();
        let (c2, len2) = handles.remove(0).await.unwrap();
        assert_eq!(c1 + c2, 1, "strictly 1 concurrent poll must receive the envelope");
        assert!(
            (c1 == 1 && c2 == 0) || (c1 == 0 && c2 == 1),
            "expected (1, 0) or (0, 1), got ({c1}, {c2})"
        );
        let expected_billed = if c1 == 1 { len1 } else { len2 };
        assert_eq!(
            state_ref.meter.total_for_user("usr_race_r"),
            expected_billed,
            "receiver must be billed strictly once for the single delivered poll"
        );
        assert_eq!(
            state_ref
                .metrics
                .envelopes_polled_total
                .load(Ordering::Relaxed),
            1
        );

        srv_task.abort();
    }

    #[test]
    fn p0_2_relay_production_readiness_rejects_empty_short_or_dev_secret() {
        assert!(validate_relay_production_readiness_with_flags("127.0.0.1:8788", "dev-internal-hmac-secret", None, None, false).is_ok());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "dev-internal-hmac-secret", None, None, true).is_ok());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "dev-internal-hmac-secret", Some("relay-edge-1"), None, false).is_err());
        assert!(validate_relay_production_readiness_with_flags("127.0.0.1:8788", "dev-internal-hmac-secret", Some("relay-edge-1"), Some("production"), false).is_err());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "", Some("relay-edge-1"), Some("prod"), false).is_err());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "short_15_chars!", Some("relay-edge-1"), Some("prod"), false).is_err());
        // R-11: Production MUST refuse startup when WPMMCC_RELAY_ID is unset, empty, placeholder, or `relay-default`
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "a_strong_32byte_relay_hmac_secret!", None, Some("production"), false).is_err());
        assert!(validate_relay_production_readiness_with_flags("127.0.0.1:8788", "a_strong_32byte_relay_hmac_secret!", None, Some("production"), false).is_err());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "a_strong_32byte_relay_hmac_secret!", Some(""), Some("production"), false).is_err());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "a_strong_32byte_relay_hmac_secret!", Some("relay-default"), Some("production"), false).is_err());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "a_strong_32byte_relay_hmac_secret!", Some("RELAY-DEFAULT"), Some("prod"), false).is_err());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "a_strong_32byte_relay_hmac_secret!", Some("REPLACE_WITH_UNIQUE_RELAY_ID"), Some("production"), false).is_err());
        assert!(validate_relay_production_readiness_with_flags("0.0.0.0:8788", "a_strong_32byte_relay_hmac_secret!", Some("relay-ap-east-1"), Some("production"), false).is_ok());
    }

    #[test]
    fn r11_non_prod_auto_generates_and_persists_unique_relay_id_per_data_dir() {
        let dir_a = std::env::temp_dir().join(format!(
            "wpmmcc-relay-r11-id-a-{}",
            Uuid::new_v4().simple()
        ));
        let dir_b = std::env::temp_dir().join(format!(
            "wpmmcc-relay-r11-id-b-{}",
            Uuid::new_v4().simple()
        ));

        let (id_a1, auto_a1) = resolve_relay_id_with_data_dir(None, Some(&dir_a)).unwrap();
        let (id_a2, auto_a2) = resolve_relay_id_with_data_dir(None, Some(&dir_a)).unwrap();
        let (id_b1, auto_b1) = resolve_relay_id_with_data_dir(None, Some(&dir_b)).unwrap();

        assert!(auto_a1 && auto_a2 && auto_b1);
        assert!(id_a1.starts_with("relay-"), "expected relay-<uuid>, got {id_a1}");
        assert!(id_b1.starts_with("relay-"), "expected relay-<uuid>, got {id_b1}");
        assert_ne!(id_a1, DEFAULT_RELAY_ID);
        assert_ne!(id_b1, DEFAULT_RELAY_ID);
        assert_eq!(
            id_a1, id_a2,
            "restarting with same data_dir must reload persisted relay-instance-id"
        );
        assert_ne!(
            id_a1, id_b1,
            "independent instances with distinct data dirs must never share relay_id"
        );
        let persisted = fs::read_to_string(dir_a.join(RELAY_INSTANCE_ID_FILE)).unwrap();
        assert_eq!(persisted.trim(), id_a1);

        let (explicit, is_auto) =
            resolve_relay_id_with_data_dir(Some("relay-explicit-1"), Some(&dir_a)).unwrap();
        assert_eq!(explicit, "relay-explicit-1");
        assert!(!is_auto);

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn n02_relay_exclusive_lock_prevents_concurrent_data_dir_and_increments_fencing_epoch() {
        let (_kp, pub_b64) = test_signing_key();
        let data_dir = std::env::temp_dir().join(format!(
            "wpmmcc-relay-n02-lock-{}",
            Uuid::new_v4().simple()
        ));

        let state_1 =
            RelayState::new_with_data_dir(pub_b64.clone(), None, "sec".into(), Some(&data_dir))
                .expect("first boot must acquire exclusive relay.lock");
        let ledger_1 = state_1.ledger_id.clone();
        assert!(ledger_1.starts_with("rldg_"), "unexpected ledger_id: {ledger_1}");
        assert_eq!(state_1.fencing_epoch, 1);
        assert!(data_dir.join("relay.lock").exists());

        // Second concurrent instance on the same data_dir MUST fail with Conflict
        let second =
            RelayState::new_with_data_dir(pub_b64.clone(), None, "sec".into(), Some(&data_dir));
        match second {
            Err(RelayError::Conflict(msg)) => {
                assert!(
                    msg.contains("relay.lock") || msg.contains("独占锁定"),
                    "unexpected lock error: {msg}"
                );
            }
            Ok(_) => panic!("expected exclusive lock conflict on concurrent data_dir open"),
            Err(other) => panic!("expected Conflict, got {other:?}"),
        }

        // Dropping instance 1 releases OS lock; instance 2 reboots cleanly with fencing_epoch == 2
        drop(state_1);
        let state_2 = RelayState::new_with_data_dir(pub_b64, None, "sec".into(), Some(&data_dir))
            .expect("restart after clean shutdown must succeed");
        assert_eq!(state_2.ledger_id, ledger_1);
        assert_eq!(state_2.fencing_epoch, 2);

        drop(state_2);
        let _ = fs::remove_dir_all(&data_dir);
    }

    #[tokio::test]
    async fn relay_ops_endpoints_require_internal_auth_token() {
        let (_kp, pub_b64) = test_signing_key();
        let state = RelayState::new(pub_b64, None, "internal_hmac_sec".into())
            .with_ops_token("custom_ops_token_abc123");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_url = format!("http://{}", listener.local_addr().unwrap());
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Missing token -> 401
        let r_stats_noauth = client
            .get(format!("{relay_url}/v1/relay/stats"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_stats_noauth.status(), StatusCode::UNAUTHORIZED);

        let r_flush_noauth = client
            .post(format!("{relay_url}/v1/relay/flush"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_flush_noauth.status(), StatusCode::UNAUTHORIZED);

        // Wrong token (including internal_hmac_secret when distinct ops_token is set) -> 401
        let r_wrong = client
            .get(format!("{relay_url}/v1/relay/stats"))
            .header("X-Relay-Ops-Token", "internal_hmac_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_wrong.status(), StatusCode::UNAUTHORIZED);

        // Valid X-Relay-Ops-Token -> 200
        let r_ok_hdr = client
            .get(format!("{relay_url}/v1/relay/stats"))
            .header("X-Relay-Ops-Token", "custom_ops_token_abc123")
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok_hdr.status(), StatusCode::OK);
        let stats: serde_json::Value = r_ok_hdr.json().await.unwrap();
        assert_eq!(stats["ok"], true);
        assert!(stats["fencing_epoch"].is_i64());

        // Valid Authorization: Bearer -> 200
        let r_ok_bearer = client
            .post(format!("{relay_url}/v1/relay/flush"))
            .header("Authorization", "Bearer custom_ops_token_abc123")
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok_bearer.status(), StatusCode::OK);

        srv_task.abort();
    }
}
