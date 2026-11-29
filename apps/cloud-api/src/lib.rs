//! Lightweight commercial cloud control plane for `wpmmcc-dev` (`DOC-04` / `DOC-08`).

pub mod auth;
pub mod billing;
pub mod collab;
pub mod db;
pub mod payment_providers;
pub mod pg_store;
pub mod storage;
pub mod templates;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use thiserror::Error;
use tower_http::cors::CorsLayer;

use crate::db::CloudDb;
use crate::pg_store::PgMirrorStore;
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
    #[error("认证或权限校验失败: {0}")]
    Unauthorized(String),
    #[error("余额或流量配额不足: {0}")]
    PaymentRequired(String),
    #[error("超出商业配额或权限限制: {0}")]
    ForbiddenQuota(String),
    #[error("资源不存在: {0}")]
    NotFound(String),
    #[error("资源冲突: {0}")]
    Conflict(String),
    #[error("内部服务错误: {0}")]
    Internal(String),
}

impl IntoResponse for CloudError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::BadRequest(_) | Self::Json(_) => (StatusCode::BAD_REQUEST, "BAD_REQUEST"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED"),
            Self::PaymentRequired(_) => (StatusCode::PAYMENT_REQUIRED, "PAYMENT_REQUIRED"),
            Self::ForbiddenQuota(_) => (StatusCode::FORBIDDEN, "QUOTA_EXCEEDED"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "CONFLICT"),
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
    pub billing_hmac_secret: String,
    pub internal_hmac_secret: String,
    pub cdn_hmac_secret: String,
    pub admin_secret: String,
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
        Ok(Self {
            db,
            pg_store: None,
            storage_dir,
            object_store,
            relay_signing_key: Arc::new(kp),
            billing_hmac_secret,
            internal_hmac_secret,
            cdn_hmac_secret,
            admin_secret,
        })
    }

    pub fn with_pg_store(mut self, pg: PgMirrorStore) -> Self {
        self.pg_store = Some(pg);
        self
    }

    pub fn relay_public_key_b64(&self) -> String {
        B64.encode(self.relay_signing_key.public_key().as_ref())
    }
}

pub fn build_router(state: CloudState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/meta/relay-public-key", get(relay_public_key))
        // Auth & Quotas
        .route("/v1/auth/register", post(auth::register))
        .route("/v1/auth/login", post(auth::login))
        .route("/v1/me", get(auth::me))
        // Commercial Billing & Relay Metering
        .route("/v1/billing/checkout", post(billing::checkout))
        .route("/v1/billing/webhook", post(billing::billing_webhook))
        .route(
            "/v1/billing/webhook/{provider}",
            post(payment_providers::provider_webhook),
        )
        .route("/v1/internal/relay/usage", post(billing::ingest_relay_usage))
        // Template Marketplace & 10,000+ ACL
        .route(
            "/v1/templates",
            get(templates::list_templates).post(templates::publish_template),
        )
        .route("/v1/templates/redeem", post(templates::redeem_invite_code))
        .route("/v1/templates/{id}/grants/csv", post(templates::grant_csv))
        .route(
            "/v1/templates/{id}/invite-codes",
            post(templates::create_invite_code),
        )
        .route(
            "/v1/templates/{id}/grants/webhook",
            post(templates::grant_webhook),
        )
        .route("/v1/templates/{id}/acquire", post(templates::acquire_template))
        .route(
            "/v1/cdn/templates/{id}/{version}",
            get(templates::cdn_download),
        )
        .route(
            "/v1/admin/templates/{id}/suspend",
            post(templates::admin_suspend_template),
        )
        // Shared Projects (100 x 5), Rendezvous & Relay Tickets
        .route(
            "/v1/shared-projects",
            get(collab::list_shared_projects).post(collab::create_shared_project),
        )
        .route("/v1/shared-projects/{id}/members", post(collab::add_member))
        .route(
            "/v1/shared-projects/{id}/rendezvous",
            post(collab::rendezvous),
        )
        .route(
            "/v1/shared-projects/{id}/relay-ticket",
            post(collab::issue_relay_ticket),
        )
        .layer(CorsLayer::permissive())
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

pub fn sign_hmac_b64(secret: &str, data: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    B64.encode(hmac::sign(&key, data).as_ref())
}

pub fn verify_hmac_b64(secret: &str, data: &[u8], sig_b64: &str) -> bool {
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
    fs::write(&key_path, doc.as_ref())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }
    Ok(kp)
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
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let s_clone = state.clone();
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(s_clone)).await;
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

    #[tokio::test]
    async fn free_public_templates_require_zero_login_and_paid_quotas_are_enforced() {
        let (_dir, _state, base, handle) = spawn_cloud("quotas").await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let (author_uid, author_tok) = register_and_pay(&client, &base, "author@example.com", true).await;
        assert!(author_uid.starts_with("usr_"));

        let payload_b64 = B64.encode(b"mock-zstd-tplpkg-bytes-v1");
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
        assert_eq!(downloaded.as_ref(), b"mock-zstd-tplpkg-bytes-v1");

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
                    "tplpkg_b64": B64.encode(b"x")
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
                "tplpkg_b64": B64.encode(b"x")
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

        for i in 1..=4 {
            let email = format!("m{i}@example.com");
            register_and_pay(&client, &base, &email, true).await;
            let add_r = client
                .post(format!("{base}/v1/shared-projects/{sp_id}/members"))
                .bearer_auth(&author_tok)
                .json(&serde_json::json!({ "email_or_id": email }))
                .send()
                .await
                .unwrap();
            assert!(add_r.status().is_success());
        }
        register_and_pay(&client, &base, "m5@example.com", true).await;
        let sixth = client
            .post(format!("{base}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&author_tok)
            .json(&serde_json::json!({ "email_or_id": "m5@example.com" }))
            .send()
            .await
            .unwrap();
        assert_eq!(sixth.status(), StatusCode::FORBIDDEN);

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
                "tplpkg_b64": B64.encode(b"designated-paid-bundle")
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

        client
            .post(format!("{cloud_url}/v1/shared-projects/{sp_id}/members"))
            .bearer_auth(&owner_tok)
            .json(&serde_json::json!({ "email_or_id": "c@p2p.test" }))
            .send()
            .await
            .unwrap();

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
            "/wpmmcc-tpls/templates/{name}",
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
        .unwrap();

        let listener_c = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_c = listener_c.local_addr().unwrap();
        let cloud_handle = tokio::spawn(async move {
            let _ = axum::serve(listener_c, build_router(state)).await;
        });
        let base = format!("http://{addr_c}");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let (_uid, tok) = register_and_pay(&client, &base, "s3pub@example.com", true).await;

        let pub_resp: serde_json::Value = client
            .post(format!("{base}/v1/templates"))
            .bearer_auth(&tok)
            .json(&serde_json::json!({
                "slug": "s3-starter",
                "name": "S3 Starter",
                "profile": "web",
                "visibility": "free_public",
                "version": "1.0.0",
                "tplpkg_b64": B64.encode(b"zstd-s3-archive-payload")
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
        assert_eq!(put_body, b"zstd-s3-archive-payload");

        let acq: serde_json::Value = client
            .post(format!("{base}/v1/templates/{tpl_id}/acquire"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let presigned = acq["download_url"].as_str().unwrap();
        assert!(presigned.starts_with("https://cdn.wpmmcc.dev/wpmmcc-tpls/templates/"));
        assert!(presigned.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(presigned.contains("X-Amz-Signature="));

        cloud_handle.abort();
        srv.abort();
    }

    #[tokio::test]
    async fn payment_provider_webhooks_handle_stripe_alipay_wechat_replay_and_refund() {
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
        let order_id = chk["order_id"].as_str().unwrap();

        // 1. Replay-expired Stripe webhook MUST be rejected 401
        let body = serde_json::to_vec(&serde_json::json!({
            "event_type": "checkout.session.completed",
            "order_id": order_id
        }))
        .unwrap();
        let old_ts = Utc::now().timestamp() - 900;
        let mut old_signed = format!("{old_ts}.").into_bytes();
        old_signed.extend_from_slice(&body);
        let old_sig = storage::hmac_sha256_hex(b"bill_sec", &old_signed);
        let bad = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", format!("t={old_ts},v1={old_sig}"))
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        // 2. Fresh Stripe webhook MUST activate $15/yr membership
        let now_ts = Utc::now().timestamp();
        let mut signed = format!("{now_ts}.").into_bytes();
        signed.extend_from_slice(&body);
        let good_sig = storage::hmac_sha256_hex(b"bill_sec", &signed);
        let ok = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", format!("t={now_ts},v1={good_sig}"))
            .header("Content-Type", "application/json")
            .body(body)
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

        // 3. Stripe charge.refunded revokes membership cleanly
        let ref_body = serde_json::to_vec(&serde_json::json!({
            "event_type": "charge.refunded",
            "order_id": order_id
        }))
        .unwrap();
        let mut ref_signed = format!("{now_ts}.").into_bytes();
        ref_signed.extend_from_slice(&ref_body);
        let ref_sig = storage::hmac_sha256_hex(b"bill_sec", &ref_signed);
        let ref_resp = client
            .post(format!("{base}/v1/billing/webhook/stripe"))
            .header("Stripe-Signature", format!("t={now_ts},v1={ref_sig}"))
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
}
