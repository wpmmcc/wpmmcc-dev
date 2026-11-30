//! Public security baseline: configurable CORS allowlist, sliding-window rate limiter & Prometheus `/metrics`.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::{CloudError, CloudState, admin};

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
            HeaderName::from_static("x-template-category"),
            HeaderName::from_static("x-template-tags"),
            HeaderName::from_static("x-template-license"),
            HeaderName::from_static("x-template-upstream-url"),
            HeaderName::from_static("x-template-changelog"),
            HeaderName::from_static("x-billing-signature"),
            HeaderName::from_static("x-grant-signature"),
        ])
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
        if self.limit_per_min == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        let mut guard = self.buckets.lock().expect("rate limiter lock");

        if guard.len() > 4096 {
            guard.retain(|_, dq| dq.back().is_some_and(|t| *t >= cutoff));
        }

        let dq = guard.entry(key.to_string()).or_default();
        while dq.front().is_some_and(|t| *t < cutoff) {
            dq.pop_front();
        }

        if dq.len() >= self.limit_per_min as usize {
            let retry_after = dq
                .front()
                .map(|oldest| {
                    self.window
                        .saturating_sub(now.duration_since(*oldest))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        dq.push_back(now);
        Ok(())
    }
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
    pub relay_tickets_issued_total: AtomicU64,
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
    pub fn inc_relay_tickets_issued(&self) {
        self.relay_tickets_issued_total
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub struct SecurityMiddlewareState {
    pub limiter: Arc<SlidingWindowRateLimiter>,
    pub metrics: Arc<CloudMetrics>,
}

pub async fn rate_limit_middleware(
    State(sec): State<SecurityMiddlewareState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let bucket_group = if path.starts_with("/v1/auth/") {
        Some("auth")
    } else if path.starts_with("/v1/templates/") && path.ends_with("/acquire") {
        Some("acquire")
    } else {
        None
    };

    if let Some(group) = bucket_group {
        let client_ip = extract_client_ip(&req);
        let key = format!("{client_ip}:{group}");
        if let Err(retry_after_secs) = sec.limiter.check_and_record(&key) {
            sec.metrics.inc_rate_limited();
            sec.metrics.inc_http_4xx();
            sec.metrics.inc_http_requests();
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [("Retry-After", retry_after_secs.to_string())],
                Json(serde_json::json!({
                    "ok": false,
                    "code": "RATE_LIMITED",
                    "error": "请求过于频繁，请稍后重试",
                    "retry_after_secs": retry_after_secs
                })),
            )
                .into_response();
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

fn extract_client_ip(req: &Request) -> String {
    let headers = req.headers();
    if let Some(v) = headers
        .get("cf-connecting-ip")
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return v.to_string();
    }
    if let Some(v) = headers
        .get("x-forwarded-for")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return v.to_string();
    }
    if let Some(v) = headers
        .get("x-real-ip")
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return v.to_string();
    }
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip().to_string();
    }
    "direct".to_string()
}

pub async fn prometheus_metrics(
    State(state): State<CloudState>,
) -> Result<impl IntoResponse, CloudError> {
    let ov = admin::compute_overview_data(&state).await?;
    let m = &state.metrics;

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
# HELP wpmmcc_cloud_relay_tickets_issued_total Total Ed25519 RelayTickets issued\n\
# TYPE wpmmcc_cloud_relay_tickets_issued_total counter\n\
wpmmcc_cloud_relay_tickets_issued_total {}\n\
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
        m.relay_tickets_issued_total.load(Ordering::Relaxed),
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
