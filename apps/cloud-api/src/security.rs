//! Public security baseline: configurable CORS allowlist, sliding-window rate limiter & Prometheus `/metrics`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{
        HeaderName, HeaderValue, Method, StatusCode,
        header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::{CloudError, CloudState, admin, auth, db::CloudDb, pg_store::PgMirrorStore};

pub const DEFAULT_CORS_ORIGINS: &str =
    "http://localhost:5173,http://127.0.0.1:5173,https://wpmmcc.dev,https://admin.wpmmcc.dev";
pub const DEFAULT_RATE_LIMIT_PER_MIN: u32 = 60;

pub fn parse_cors_origins(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn default_cors_origins_from_env() -> Vec<String> {
    let raw = std::env::var("WPMMCC_CORS_ORIGINS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CORS_ORIGINS.to_string());
    parse_cors_origins(&raw)
}

pub fn default_rate_limit_from_env() -> u32 {
    std::env::var("WPMMCC_RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(DEFAULT_RATE_LIMIT_PER_MIN)
}

/// H05 / PUB-02 stub default: per-user publish/upload attempts per minute.
/// High enough that the 100-template paid-cap regression still fits in one window.
pub const DEFAULT_PUBLISH_UPLOAD_LIMIT_PER_MIN: u32 = 120;

pub fn default_publish_upload_limit_from_env() -> u32 {
    std::env::var("WPMMCC_PUBLISH_UPLOAD_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(DEFAULT_PUBLISH_UPLOAD_LIMIT_PER_MIN)
}

/// Only trust proxy-forwarded client IP headers (`CF-Connecting-IP`, `X-Forwarded-For`,
/// `X-Real-IP`) when `WPMMCC_TRUST_PROXY_HEADERS=1` or `true` is explicitly configured.
pub fn default_trust_proxy_headers_from_env() -> bool {
    std::env::var("WPMMCC_TRUST_PROXY_HEADERS")
        .ok()
        .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true"))
}

pub fn build_cors_layer(origins: &[String]) -> CorsLayer {
    let parsed_origins: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o.trim().trim_end_matches('/')).ok())
        .collect();

    CorsLayer::new()
        .allow_origin(AllowOrigin::list(parsed_origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            ACCEPT,
            HeaderName::from_static("x-admin-secret"),
            HeaderName::from_static("x-admin-totp"),
            HeaderName::from_static("x-admin-actor"),
            HeaderName::from_static("x-template-slug"),
            HeaderName::from_static("x-template-name"),
            HeaderName::from_static("x-template-profile"),
            HeaderName::from_static("x-template-visibility"),
            HeaderName::from_static("x-template-version"),
            HeaderName::from_static("x-template-description"),
            HeaderName::from_static("x-template-primary-category"),
            HeaderName::from_static("x-template-category"),
            HeaderName::from_static("x-template-tags"),
            HeaderName::from_static("x-template-license"),
            HeaderName::from_static("x-template-upstream-url"),
            HeaderName::from_static("x-template-changelog"),
            HeaderName::from_static("x-wpmmcc-version-rollout"),
            HeaderName::from_static("x-validation-bundle"),
            HeaderName::from_static("x-billing-signature"),
            HeaderName::from_static("x-grant-signature"),
            HeaderName::from_static("x-wpmmcc-timestamp"),
            HeaderName::from_static("x-wpmmcc-nonce"),
            HeaderName::from_static("x-wpmmcc-signature"),
            axum::http::header::IF_NONE_MATCH,
        ])
        .expose_headers([axum::http::header::ETAG])
}

#[derive(Debug)]
pub struct SlidingWindowRateLimiter {
    limit_per_min: u32,
    window: Duration,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl SlidingWindowRateLimiter {
    pub fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min,
            window: Duration::from_secs(60),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_and_record(&self, key: &str) -> Result<(), u64> {
        self.check_and_record_keys(&[key])
    }

    /// Admit all distinct buckets together; a full bucket must not charge the others.
    fn check_and_record_keys(&self, keys: &[&str]) -> Result<(), u64> {
        if self.limit_per_min == 0 {
            return Ok(());
        }
        let mut guard = self.buckets.lock().expect("rate limiter lock");
        let now = Instant::now();
        let in_window = |t: &Instant| now.duration_since(*t) < self.window;

        if guard.len() > 4096 {
            guard.retain(|_, dq| dq.back().is_some_and(in_window));
        }

        let mut wait = Duration::ZERO;
        for &key in keys {
            if let Some(dq) = guard.get_mut(key) {
                while dq.front().is_some_and(|t| !in_window(t)) {
                    dq.pop_front();
                }
                if dq.len() >= self.limit_per_min as usize {
                    wait = wait.max(self.window - now.duration_since(dq[0]));
                }
            }
        }
        if !wait.is_zero() {
            return Err(wait.as_secs() + u64::from(wait.subsec_nanos() != 0));
        }
        for &key in keys {
            guard.entry(key.to_owned()).or_default().push_back(now);
        }
        Ok(())
    }
}

/// In-memory per-user sliding-window counter for community publish/upload (H05 stub).
/// Fail-closed with stable `RATE_LIMITED` in pre-body middleware (before body buffer/scan).
#[derive(Debug)]
pub struct PublishUploadRateLimiter {
    inner: SlidingWindowRateLimiter,
}

impl PublishUploadRateLimiter {
    pub fn new(limit_per_min: u32) -> Self {
        Self {
            inner: SlidingWindowRateLimiter::new(limit_per_min),
        }
    }

    pub fn check_user(&self, user_id: &str) -> Result<(), CloudError> {
        let key = format!("publish_upload:{user_id}");
        self.inner.check_and_record(&key).map_err(|_retry_after| {
            CloudError::TooManyRequests("发布/上传过于频繁，请稍后重试".to_string())
        })
    }
}

/// H05 / PUB-04: per-user + per-IP sliding window for invite-code redeem attempts.
/// Fail-closed with stable `RATE_LIMITED` before DB lookup (anti-bruteforce).
#[derive(Debug)]
pub struct InviteRedeemRateLimiter {
    inner: SlidingWindowRateLimiter,
}

/// Default redeem attempts per minute (per user and per IP bucket).
pub const DEFAULT_INVITE_REDEEM_LIMIT_PER_MIN: u32 = 20;

pub fn default_invite_redeem_limit_from_env() -> u32 {
    std::env::var("WPMMCC_INVITE_REDEEM_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(DEFAULT_INVITE_REDEEM_LIMIT_PER_MIN)
}

impl InviteRedeemRateLimiter {
    pub fn new(limit_per_min: u32) -> Self {
        Self {
            inner: SlidingWindowRateLimiter::new(limit_per_min),
        }
    }

    pub fn check_user_and_ip(&self, user_id: &str, client_ip: &str) -> Result<(), CloudError> {
        let user_key = format!("invite_redeem:user:{user_id}");
        self.inner.check_and_record(&user_key).map_err(|_retry_after| {
            CloudError::TooManyRequests("兑换过于频繁，请稍后重试".to_string())
        })?;
        let ip = if client_ip.trim().is_empty() {
            "direct"
        } else {
            client_ip.trim()
        };
        let ip_key = format!("invite_redeem:ip:{ip}");
        self.inner.check_and_record(&ip_key).map_err(|_retry_after| {
            CloudError::TooManyRequests("兑换过于频繁，请稍后重试".to_string())
        })
    }
}

/// H05: process-local download window, independent of acquire and publish quotas.
#[derive(Debug)]
pub struct CdnDownloadRateLimiter {
    inner: SlidingWindowRateLimiter,
}

pub const DEFAULT_CDN_DOWNLOAD_LIMIT_PER_MIN: u32 = 30;

pub fn default_cdn_download_limit_from_env() -> u32 {
    std::env::var("WPMMCC_CDN_DOWNLOAD_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(DEFAULT_CDN_DOWNLOAD_LIMIT_PER_MIN)
}

impl CdnDownloadRateLimiter {
    pub fn new(limit_per_min: u32) -> Self {
        Self {
            inner: SlidingWindowRateLimiter::new(limit_per_min),
        }
    }

    pub fn check_user_and_ip(&self, signed_uid: &str, client_ip: &str) -> Result<(), u64> {
        let ip = format!("ip:{client_ip}");
        if signed_uid.is_empty() {
            self.inner.check_and_record(&ip)
        } else {
            self.inner
                .check_and_record_keys(&[&ip, &format!("user:{signed_uid}")])
        }
    }
}

/// PUB-02: bound CPU-heavy `.tplpkg` scans — global ≈ `available_parallelism/2`, per-user 1.
#[derive(Debug)]
pub struct TemplateScanLimiter {
    global: Arc<Semaphore>,
    per_user: Mutex<HashMap<String, Arc<Semaphore>>>,
    pub global_permits: usize,
}

/// RAII pair of owned permits (per-user + global). Drop releases both.
pub struct TemplateScanPermits {
    _user: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
}

impl TemplateScanLimiter {
    pub fn new() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        Self::with_global_permits((cpus / 2).max(1))
    }

    pub fn with_global_permits(permits: usize) -> Self {
        let permits = permits.max(1);
        Self {
            global: Arc::new(Semaphore::new(permits)),
            per_user: Mutex::new(HashMap::new()),
            global_permits: permits,
        }
    }

    pub async fn acquire(&self, user_key: &str) -> Result<TemplateScanPermits, CloudError> {
        let user_sem = {
            let mut guard = self
                .per_user
                .lock()
                .map_err(|_| CloudError::Internal("template scan limiter lock poisoned".into()))?;
            // Bound map growth for long-lived processes.
            if guard.len() > 4096 {
                guard.retain(|_, sem| sem.available_permits() > 0 || Arc::strong_count(sem) > 1);
            }
            guard
                .entry(user_key.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(1)))
                .clone()
        };
        let user = user_sem.acquire_owned().await.map_err(|_| {
            CloudError::Internal("template scan per-user semaphore closed".into())
        })?;
        let global = self.global.clone().acquire_owned().await.map_err(|_| {
            CloudError::Internal("template scan global semaphore closed".into())
        })?;
        Ok(TemplateScanPermits {
            _user: user,
            _global: global,
        })
    }
}

impl Default for TemplateScanLimiter {
    fn default() -> Self {
        Self::new()
    }
}

fn forwarded_client_ip(headers: &axum::http::HeaderMap, trust_proxy_headers: bool) -> Option<&str> {
    if !trust_proxy_headers {
        return None;
    }
    ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"]
        .into_iter()
        .find_map(|name| {
            let raw = headers.get(name)?.to_str().ok()?;
            let ip = if name == "x-forwarded-for" {
                raw.split(',').next()?
            } else {
                raw
            }
            .trim();
            (!ip.is_empty()).then_some(ip)
        })
}

/// Resolve client IP for redeem rate-limit buckets (same proxy policy as global limiter).
pub fn client_ip_from_headers(headers: &axum::http::HeaderMap, trust_proxy_headers: bool) -> String {
    forwarded_client_ip(headers, trust_proxy_headers)
        .unwrap_or("direct")
        .to_owned()
}

#[derive(Debug)]
pub enum RateLimitCheckError {
    /// Rate limit exceeded; retry after `u64` seconds (HTTP 429).
    Limited(u64),
    /// Backing DB error while checking/updating rate-limit state (HTTP 503 on fail-closed routes).
    BackendError(String),
}

pub enum RateLimitBackend {
    Postgres(PgMirrorStore),
    Sqlite(CloudDb),
    InMemory(SlidingWindowRateLimiter),
}

pub struct SharedRateLimiter {
    limit_per_min: u32,
    window_ms: i64,
    backend: RateLimitBackend,
}

impl SharedRateLimiter {
    pub fn from_state(state: &CloudState) -> Self {
        let backend = if let Some(ref pg) = state.pg_store {
            RateLimitBackend::Postgres(pg.clone())
        } else {
            RateLimitBackend::Sqlite(state.db.clone())
        };
        Self {
            limit_per_min: state.rate_limit_per_min,
            window_ms: 60_000,
            backend,
        }
    }

    pub fn in_memory(limit_per_min: u32) -> Self {
        Self {
            limit_per_min,
            window_ms: 60_000,
            backend: RateLimitBackend::InMemory(SlidingWindowRateLimiter::new(limit_per_min)),
        }
    }

    pub async fn check_and_record(&self, key: &str) -> Result<(), RateLimitCheckError> {
        if self.limit_per_min == 0 {
            return Ok(());
        }
        match &self.backend {
            RateLimitBackend::InMemory(mem) => {
                mem.check_and_record(key).map_err(RateLimitCheckError::Limited)
            }
            RateLimitBackend::Sqlite(db) => match self.check_and_record_sqlite(db, key) {
                Ok(Ok(())) => Ok(()),
                Ok(Err(retry)) => Err(RateLimitCheckError::Limited(retry)),
                Err(err) => {
                    tracing::error!(error = %err, "rate_limit.sqlite_backend_error");
                    Err(RateLimitCheckError::BackendError(err.to_string()))
                }
            },
            RateLimitBackend::Postgres(pg) => {
                match pg
                    .check_and_record_rate_limit(key, self.limit_per_min, self.window_ms)
                    .await
                {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(retry)) => Err(RateLimitCheckError::Limited(retry)),
                    Err(err) => {
                        tracing::error!(error = %err, "rate_limit.postgres_backend_error");
                        Err(RateLimitCheckError::BackendError(err.to_string()))
                    }
                }
            }
        }
    }

    fn check_and_record_sqlite(
        &self,
        db: &CloudDb,
        key: &str,
    ) -> Result<Result<(), u64>, CloudError> {
        check_and_record_window_sqlite(db, key, self.limit_per_min, self.window_ms)
    }
}

pub(crate) fn check_and_record_window_sqlite(
    db: &CloudDb,
    key: &str,
    limit: u32,
    window_ms: i64,
) -> Result<Result<(), u64>, CloudError> {
    if limit == 0 {
        return Ok(Ok(()));
    }
    let now_ms = Utc::now().timestamp_millis();
    let window_ms = window_ms.max(1000);
    let mut conn = db.conn.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let res = check_and_record_window_sqlite_tx(&tx, key, limit, window_ms, now_ms)?;
    tx.commit()?;
    Ok(res)
}

pub(crate) fn check_and_record_window_sqlite_tx(
    tx: &rusqlite::Transaction<'_>,
    key: &str,
    limit: u32,
    window_ms: i64,
    now_ms: i64,
) -> Result<Result<(), u64>, CloudError> {
    if limit == 0 {
        return Ok(Ok(()));
    }
    let window_ms = window_ms.max(1000);

    if now_ms.rem_euclid(64) == 0 {
        tx.execute(
            "DELETE FROM rate_limit_buckets WHERE updated_at_ms < ?1",
            params![now_ms - 2 * window_ms],
        )?;
    }

    let existing: Option<(i64, i64, i64)> = tx
        .query_row(
            "SELECT window_start_ms, current_count, prev_count
             FROM rate_limit_buckets
             WHERE bucket_key = ?1",
            params![key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let (win_start, cur, prev) = match existing {
        Some((ws, c, p)) => {
            let elapsed = now_ms - ws;
            if elapsed >= 2 * window_ms {
                (now_ms, 0_i64, 0_i64)
            } else if elapsed >= window_ms {
                (ws + window_ms, 0_i64, c.max(0))
            } else {
                (ws, c.max(0), p.max(0))
            }
        }
        None => (now_ms, 0_i64, 0_i64),
    };

    let elapsed_ms = (now_ms - win_start).clamp(0, window_ms);
    let prev_weight = (window_ms - elapsed_ms) as f64 / window_ms as f64;
    let effective = cur + (prev as f64 * prev_weight).floor() as i64;

    if effective >= limit as i64 {
        let max_retry = (window_ms / 1000).max(1);
        let retry_after =
            (((win_start + window_ms - now_ms) + 999) / 1000).clamp(1, max_retry) as u64;
        return Ok(Err(retry_after));
    }

    tx.execute(
        "INSERT INTO rate_limit_buckets
         (bucket_key, window_start_ms, current_count, prev_count, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (bucket_key) DO UPDATE SET
             window_start_ms = excluded.window_start_ms,
             current_count = excluded.current_count,
             prev_count = excluded.prev_count,
             updated_at_ms = excluded.updated_at_ms",
        params![key, win_start, cur + 1, prev, now_ms],
    )?;
    Ok(Ok(()))
}

#[derive(Debug, Default)]
pub struct CloudMetrics {
    pub http_requests_total: AtomicU64,
    pub http_requests_4xx_total: AtomicU64,
    pub http_requests_5xx_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub billing_checkouts_total: AtomicU64,
    pub billing_webhooks_total: AtomicU64,
    pub templates_uploaded_total: AtomicU64,
    pub templates_quarantined_total: AtomicU64,
    pub templates_acquired_total: AtomicU64,
    /// PUB orphan cleanup: object_store.delete after persist/scan failure returned Err.
    pub cdn_orphan_cleanup_failed_total: AtomicU64,
    pub relay_tickets_issued_total: AtomicU64,
    pub wechat_cert_reloads_total: AtomicU64,
    pub wechat_cert_unknown_serial_total: AtomicU64,
    pub email_outbox_sent_total: AtomicU64,
    pub email_outbox_failed_total: AtomicU64,
}

impl CloudMetrics {
    pub fn inc_http_requests(&self) {
        self.http_requests_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_http_4xx(&self) {
        self.http_requests_4xx_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_http_5xx(&self) {
        self.http_requests_5xx_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_billing_checkouts(&self) {
        self.billing_checkouts_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_billing_webhooks(&self) {
        self.billing_webhooks_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_templates_uploaded(&self) {
        self.templates_uploaded_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_templates_quarantined(&self) {
        self.templates_quarantined_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_templates_acquired(&self) {
        self.templates_acquired_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_cdn_orphan_cleanup_failed(&self) {
        self.cdn_orphan_cleanup_failed_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_relay_tickets_issued(&self) {
        self.relay_tickets_issued_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_wechat_cert_reloads(&self) {
        self.wechat_cert_reloads_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_wechat_cert_unknown_serial(&self) {
        self.wechat_cert_unknown_serial_total
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_email_outbox_sent(&self) {
        self.email_outbox_sent_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_email_outbox_failed(&self) {
        self.email_outbox_failed_total
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub struct SecurityMiddlewareState {
    pub limiter: Arc<SharedRateLimiter>,
    pub metrics: Arc<CloudMetrics>,
    pub trust_proxy_headers: bool,
}

pub async fn rate_limit_middleware(
    State(sec): State<SecurityMiddlewareState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let is_mutation = matches!(
        method,
        Method::POST | Method::PUT | Method::DELETE | Method::PATCH
    );
    let path = req.uri().path();
    let (bucket_group, fail_closed_on_db_err) = if path.starts_with("/v1/auth/") {
        (Some("auth"), is_mutation)
    } else if path == "/v1/admin/auth/login" {
        (Some("admin_auth"), true)
    } else if path.starts_with("/v1/admin/") && is_mutation {
        (Some("admin_mutation"), true)
    } else if path.starts_with("/v1/templates/") && path.ends_with("/acquire") {
        (Some("acquire"), false)
    } else {
        (None, false)
    };

    if let Some(group) = bucket_group {
        let client_ip = extract_client_ip(&req, sec.trust_proxy_headers);
        let key = format!("{client_ip}:{group}");
        match sec.limiter.check_and_record(&key).await {
            Ok(()) => {}
            Err(RateLimitCheckError::Limited(retry_after_secs)) => {
                sec.metrics.inc_rate_limited();
                sec.metrics.inc_http_4xx();
                sec.metrics.inc_http_requests();
                return rate_limited_response(retry_after_secs);
            }
            Err(RateLimitCheckError::BackendError(err)) => {
                if fail_closed_on_db_err {
                    tracing::error!(
                        path = %path,
                        group = %group,
                        error = %err,
                        "rate_limit.fail_closed_503"
                    );
                    sec.metrics.inc_http_5xx();
                    sec.metrics.inc_http_requests();
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({
                            "ok": false,
                            "code": "SERVICE_UNAVAILABLE",
                            "error": "限流存储暂不可用，请稍后重试"
                        })),
                    )
                        .into_response();
                }
                tracing::warn!(
                    path = %path,
                    group = %group,
                    error = %err,
                    "rate_limit.backend_error_fail_open"
                );
            }
        }
    }

    let resp = next.run(req).await;
    sec.metrics.inc_http_requests();
    let st = resp.status();
    if st.is_client_error() {
        sec.metrics.inc_http_4xx();
    } else if st.is_server_error() {
        sec.metrics.inc_http_5xx();
    }
    resp
}

pub(crate) fn rate_limited_response(retry_after_secs: u64) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [("Retry-After", retry_after_secs.to_string())],
        Json(serde_json::json!({
            "ok": false,
            "code": "RATE_LIMITED",
            "error": "请求过于频繁，请稍后重试",
            "retry_after_secs": retry_after_secs
        })),
    )
        .into_response()
}

pub(crate) fn extract_client_ip(req: &Request, trust_proxy_headers: bool) -> String {
    if let Some(ip) = forwarded_client_ip(req.headers(), trust_proxy_headers)
        .and_then(|s| s.parse::<IpAddr>().ok())
    {
        return ip.to_canonical().to_string();
    }
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip().to_canonical().to_string();
    }
    "direct".to_string()
}

pub async fn prometheus_metrics(
    State(state): State<CloudState>,
) -> Result<impl IntoResponse, CloudError> {
    let ov = admin::compute_overview_data(&state).await?;
    let m = &state.metrics;
    let now_unix = Utc::now().timestamp();
    let wechat_tel = state.wechat_cert_store.telemetry(now_unix);
    let min_expiry_secs = wechat_tel.min_expiry_seconds.unwrap_or(-1);
    let outbox = auth::compute_email_outbox_counts(&state).await?;

    let body = format!(
        "# HELP wpmmcc_cloud_http_requests_total Total HTTP requests handled by cloud-api\n\
# TYPE wpmmcc_cloud_http_requests_total counter\n\
wpmmcc_cloud_http_requests_total {}\n\
# HELP wpmmcc_cloud_http_requests_4xx_total Total 4xx HTTP responses\n\
# TYPE wpmmcc_cloud_http_requests_4xx_total counter\n\
wpmmcc_cloud_http_requests_4xx_total {}\n\
# HELP wpmmcc_cloud_http_requests_5xx_total Total 5xx HTTP responses\n\
# TYPE wpmmcc_cloud_http_requests_5xx_total counter\n\
wpmmcc_cloud_http_requests_5xx_total {}\n\
# HELP wpmmcc_cloud_rate_limited_total Total requests rejected with HTTP 429\n\
# TYPE wpmmcc_cloud_rate_limited_total counter\n\
wpmmcc_cloud_rate_limited_total {}\n\
# HELP wpmmcc_cloud_billing_checkouts_total Total billing checkouts initiated\n\
# TYPE wpmmcc_cloud_billing_checkouts_total counter\n\
wpmmcc_cloud_billing_checkouts_total {}\n\
# HELP wpmmcc_cloud_billing_webhooks_total Total payment webhooks processed\n\
# TYPE wpmmcc_cloud_billing_webhooks_total counter\n\
wpmmcc_cloud_billing_webhooks_total {}\n\
# HELP wpmmcc_cloud_templates_uploaded_total Total templates published or uploaded\n\
# TYPE wpmmcc_cloud_templates_uploaded_total counter\n\
wpmmcc_cloud_templates_uploaded_total {}\n\
# HELP wpmmcc_cloud_templates_quarantined_total Total templates flagged for manual review\n\
# TYPE wpmmcc_cloud_templates_quarantined_total counter\n\
wpmmcc_cloud_templates_quarantined_total {}\n\
# HELP wpmmcc_cloud_templates_acquired_total Total template acquire requests succeeded\n\
# TYPE wpmmcc_cloud_templates_acquired_total counter\n\
wpmmcc_cloud_templates_acquired_total {}\n\
# HELP wpmmcc_cloud_cdn_orphan_cleanup_failed_total Best-effort CDN object deletes that failed after publish persist errors\n\
# TYPE wpmmcc_cloud_cdn_orphan_cleanup_failed_total counter\n\
wpmmcc_cloud_cdn_orphan_cleanup_failed_total {}\n\
# HELP wpmmcc_cloud_relay_tickets_issued_total Total Ed25519 RelayTickets issued\n\
# TYPE wpmmcc_cloud_relay_tickets_issued_total counter\n\
wpmmcc_cloud_relay_tickets_issued_total {}\n\
# HELP wpmmcc_cloud_wechat_cert_reloads_total Total WeChat Pay platform certificate store reloads\n\
# TYPE wpmmcc_cloud_wechat_cert_reloads_total counter\n\
wpmmcc_cloud_wechat_cert_reloads_total {}\n\
# HELP wpmmcc_cloud_wechat_cert_unknown_serial_total Total WeChat Pay webhooks rejected due to unknown or expired serial\n\
# TYPE wpmmcc_cloud_wechat_cert_unknown_serial_total counter\n\
wpmmcc_cloud_wechat_cert_unknown_serial_total {}\n\
# HELP wpmmcc_cloud_wechat_platform_certs_active Active WeChat Pay platform certificates\n\
# TYPE wpmmcc_cloud_wechat_platform_certs_active gauge\n\
wpmmcc_cloud_wechat_platform_certs_active {}\n\
# HELP wpmmcc_cloud_wechat_platform_certs_grace WeChat Pay platform certificates in overlap grace window\n\
# TYPE wpmmcc_cloud_wechat_platform_certs_grace gauge\n\
wpmmcc_cloud_wechat_platform_certs_grace {}\n\
# HELP wpmmcc_cloud_wechat_platform_certs_expiring_soon Active/grace WeChat Pay certificates expiring within 7 days\n\
# TYPE wpmmcc_cloud_wechat_platform_certs_expiring_soon gauge\n\
wpmmcc_cloud_wechat_platform_certs_expiring_soon {}\n\
# HELP wpmmcc_cloud_wechat_platform_cert_min_expiry_seconds Minimum seconds until expiry among active/grace WeChat Pay certificates (-1 if unset)\n\
# TYPE wpmmcc_cloud_wechat_platform_cert_min_expiry_seconds gauge\n\
wpmmcc_cloud_wechat_platform_cert_min_expiry_seconds {}\n\
# HELP wpmmcc_cloud_email_outbox_count Transactional email outbox rows by status\n\
# TYPE wpmmcc_cloud_email_outbox_count gauge\n\
wpmmcc_cloud_email_outbox_count{{status=\"pending\"}} {}\n\
wpmmcc_cloud_email_outbox_count{{status=\"sent\"}} {}\n\
wpmmcc_cloud_email_outbox_count{{status=\"failed\"}} {}\n\
# HELP wpmmcc_cloud_email_sent_total Total transactional emails delivered from outbox\n\
# TYPE wpmmcc_cloud_email_sent_total counter\n\
wpmmcc_cloud_email_sent_total {}\n\
# HELP wpmmcc_cloud_email_failed_total Total transactional emails permanently failed in outbox\n\
# TYPE wpmmcc_cloud_email_failed_total counter\n\
wpmmcc_cloud_email_failed_total {}\n\
# HELP wpmmcc_cloud_users_total Total registered users\n\
# TYPE wpmmcc_cloud_users_total gauge\n\
wpmmcc_cloud_users_total {}\n\
# HELP wpmmcc_cloud_active_paid_memberships Active paid annual memberships\n\
# TYPE wpmmcc_cloud_active_paid_memberships gauge\n\
wpmmcc_cloud_active_paid_memberships {}\n\
# HELP wpmmcc_cloud_templates_count Template inventory by status\n\
# TYPE wpmmcc_cloud_templates_count gauge\n\
wpmmcc_cloud_templates_count{{status=\"active\"}} {}\n\
wpmmcc_cloud_templates_count{{status=\"pending_review\"}} {}\n\
wpmmcc_cloud_templates_count{{status=\"suspended\"}} {}\n\
# HELP wpmmcc_cloud_orders_count Billing orders by status\n\
# TYPE wpmmcc_cloud_orders_count gauge\n\
wpmmcc_cloud_orders_count{{status=\"paid\"}} {}\n\
wpmmcc_cloud_orders_count{{status=\"refunded\"}} {}\n\
# HELP wpmmcc_cloud_revenue_cents_total Gross settled billing revenue in cents\n\
# TYPE wpmmcc_cloud_revenue_cents_total gauge\n\
wpmmcc_cloud_revenue_cents_total {}\n\
# HELP wpmmcc_cloud_relay_bytes_used_total Cumulative relay traffic billed across all users\n\
# TYPE wpmmcc_cloud_relay_bytes_used_total gauge\n\
wpmmcc_cloud_relay_bytes_used_total {}\n",
        m.http_requests_total.load(Ordering::Relaxed),
        m.http_requests_4xx_total.load(Ordering::Relaxed),
        m.http_requests_5xx_total.load(Ordering::Relaxed),
        m.rate_limited_total.load(Ordering::Relaxed),
        m.billing_checkouts_total.load(Ordering::Relaxed),
        m.billing_webhooks_total.load(Ordering::Relaxed),
        m.templates_uploaded_total.load(Ordering::Relaxed),
        m.templates_quarantined_total.load(Ordering::Relaxed),
        m.templates_acquired_total.load(Ordering::Relaxed),
        m.cdn_orphan_cleanup_failed_total.load(Ordering::Relaxed),
        m.relay_tickets_issued_total.load(Ordering::Relaxed),
        m.wechat_cert_reloads_total.load(Ordering::Relaxed),
        m.wechat_cert_unknown_serial_total.load(Ordering::Relaxed),
        wechat_tel.active_count,
        wechat_tel.grace_count,
        wechat_tel.expiring_soon_count,
        min_expiry_secs,
        outbox.pending,
        outbox.sent,
        outbox.failed,
        m.email_outbox_sent_total.load(Ordering::Relaxed),
        m.email_outbox_failed_total.load(Ordering::Relaxed),
        ov.users_total,
        ov.active_paid_memberships,
        ov.templates_active,
        ov.templates_pending,
        ov.templates_suspended,
        ov.orders_paid,
        ov.orders_refunded,
        ov.total_revenue_cents,
        ov.total_relay_bytes_used,
    );

    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    ))
}

#[cfg(test)]
mod h05_publish_upload_rate_limit_tests {
    use super::{
        CdnDownloadRateLimiter, ConnectInfo, InviteRedeemRateLimiter, PublishUploadRateLimiter,
        Request, SocketAddr, TemplateScanLimiter, extract_client_ip,
    };
    use crate::CloudError;

    #[test]
    fn h05_cdn_download_rate_limit_uses_peer_unless_proxy_trusted() {
        let req = Request::builder()
            .extension(ConnectInfo("127.0.0.1:12345".parse::<SocketAddr>().unwrap()))
            .header("X-Forwarded-For", "2001:0db8::1, 2001:db8::2")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(extract_client_ip(&req, false), "127.0.0.1");
        assert_eq!(extract_client_ip(&req, true), "2001:db8::1");
    }

    #[test]
    fn h05_cdn_download_rate_limit_zero_disables_both_buckets() {
        let lim = CdnDownloadRateLimiter::new(0);
        for _ in 0..50 {
            assert!(lim.check_user_and_ip("usr_a", "direct").is_ok());
        }
    }

    #[test]
    fn h05_publish_upload_rate_limit_fail_closes_per_user() {
        let lim = PublishUploadRateLimiter::new(2);
        assert!(lim.check_user("usr_a").is_ok());
        assert!(lim.check_user("usr_a").is_ok());
        let err = lim.check_user("usr_a").expect_err("3rd attempt over limit");
        assert!(
            matches!(err, CloudError::TooManyRequests(_)),
            "over-limit must be TooManyRequests → stable RATE_LIMITED: {err}"
        );
        // Other users keep their own window (stub is per-user, not global).
        assert!(lim.check_user("usr_b").is_ok());
    }

    #[test]
    fn h05_publish_upload_rate_limit_zero_disables() {
        let lim = PublishUploadRateLimiter::new(0);
        for _ in 0..50 {
            assert!(lim.check_user("usr_burst").is_ok());
        }
    }

    #[test]
    fn pub04_invite_redeem_rate_limit_fail_closes_per_user_and_ip() {
        let lim = InviteRedeemRateLimiter::new(2);
        assert!(lim.check_user_and_ip("usr_a", "1.1.1.1").is_ok());
        assert!(lim.check_user_and_ip("usr_a", "1.1.1.1").is_ok());
        let err = lim
            .check_user_and_ip("usr_a", "2.2.2.2")
            .expect_err("3rd user attempt over limit");
        assert!(matches!(err, CloudError::TooManyRequests(_)));

        // Fresh user still blocked when IP bucket is already exhausted.
        let lim_ip = InviteRedeemRateLimiter::new(2);
        assert!(lim_ip.check_user_and_ip("usr_x", "9.9.9.9").is_ok());
        assert!(lim_ip.check_user_and_ip("usr_y", "9.9.9.9").is_ok());
        let ip_err = lim_ip
            .check_user_and_ip("usr_z", "9.9.9.9")
            .expect_err("3rd IP attempt over limit");
        assert!(matches!(ip_err, CloudError::TooManyRequests(_)));
    }

    #[tokio::test]
    async fn pub02_template_scan_limiter_per_user_is_one() {
        // Force global>1 so the cross-user concurrency assertion is meaningful on
        // low-CPU CI runners (available_parallelism()/2 can be 1 on macos-latest).
        let lim = TemplateScanLimiter::with_global_permits(2);
        let first = lim.acquire("usr_scan").await.expect("first permit");
        // Second acquire for same user must wait; use try_acquire via timeout.
        let blocked = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            lim.acquire("usr_scan"),
        )
        .await;
        assert!(
            blocked.is_err(),
            "per-user concurrency must be 1 while first permit held"
        );
        drop(first);
        let second = lim.acquire("usr_scan").await.expect("after drop");
        // Different user can proceed concurrently when global permits remain.
        let other = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            lim.acquire("usr_other"),
        )
        .await
        .expect("other user must not hang")
        .expect("other user");
        drop(second);
        drop(other);
    }
}
