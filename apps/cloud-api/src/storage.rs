//! Pluggable template object storage supporting LocalDisk and S3/R2-compatible SigV4 HTTP endpoints (`ring` HMAC-SHA256, zero OpenSSL).

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ring::{digest, hmac};

use crate::CloudError;

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub public_base_url: Option<String>,
}

#[derive(Clone)]
pub enum TemplateObjectStore {
    LocalDisk { base_dir: PathBuf },
    S3Compatible { client: reqwest::Client, cfg: S3Config },
}

impl TemplateObjectStore {
    pub fn local_disk(base_dir: PathBuf) -> Self {
        Self::LocalDisk { base_dir }
    }

    pub fn s3(cfg: S3Config) -> Result<Self, CloudError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .build()
            .map_err(|e| CloudError::Internal(e.to_string()))?;
        Ok(Self::S3Compatible { client, cfg })
    }

    pub fn from_env_or_local(fallback_dir: PathBuf) -> Result<Self, CloudError> {
        let endpoint = std::env::var("WPMMCC_S3_ENDPOINT").ok().filter(|s| !s.trim().is_empty());
        let bucket = std::env::var("WPMMCC_S3_BUCKET").ok().filter(|s| !s.trim().is_empty());
        let access_key = std::env::var("WPMMCC_S3_ACCESS_KEY").ok().filter(|s| !s.trim().is_empty());
        let secret_key = std::env::var("WPMMCC_S3_SECRET_KEY").ok().filter(|s| !s.trim().is_empty());

        if let (Some(endpoint), Some(bucket), Some(access_key), Some(secret_key)) =
            (endpoint, bucket, access_key, secret_key)
        {
            let region = std::env::var("WPMMCC_S3_REGION")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "us-east-1".to_string());
            let public_base_url = std::env::var("WPMMCC_S3_PUBLIC_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty());
            Self::s3(S3Config {
                endpoint: endpoint.trim_end_matches('/').to_string(),
                bucket,
                region,
                access_key,
                secret_key,
                public_base_url: public_base_url.map(|u| u.trim_end_matches('/').to_string()),
            })
        } else {
            Ok(Self::local_disk(fallback_dir))
        }
    }

    pub async fn put_object(&self, object_key: &str, bytes: &[u8]) -> Result<String, CloudError> {
        let clean_key = object_key.trim_start_matches('/');
        match self {
            Self::LocalDisk { base_dir } => {
                fs::create_dir_all(base_dir)?;
                let target = base_dir.join(clean_key);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&target, bytes)?;
                Ok(target.to_string_lossy().to_string())
            }
            Self::S3Compatible { client, cfg } => {
                let now = Utc::now();
                let canonical_uri = format!("/{}/{}", cfg.bucket, clean_key);
                let host = extract_host(&cfg.endpoint);
                let payload_hash = sha256_hex(bytes);
                let headers = sign_s3_headers(
                    cfg,
                    "PUT",
                    &canonical_uri,
                    &host,
                    &payload_hash,
                    now,
                );
                let url = format!("{}{canonical_uri}", cfg.endpoint.trim_end_matches('/'));
                let mut req = client.put(&url).body(bytes.to_vec());
                for (k, v) in headers {
                    req = req.header(&k, &v);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| CloudError::Internal(format!("S3 PUT 失败: {e}")))?;
                if !resp.status().is_success() {
                    let st = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(CloudError::Internal(format!("S3 PUT 返回 HTTP {st}: {body}")));
                }
                Ok(format!("s3://{}/{clean_key}", cfg.bucket))
            }
        }
    }

    pub fn presign_get_url(
        &self,
        object_key: &str,
        ttl_secs: u64,
        local_fallback_url: String,
    ) -> String {
        match self {
            Self::LocalDisk { .. } => local_fallback_url,
            Self::S3Compatible { cfg, .. } => {
                let clean_key = object_key.trim_start_matches('/');
                let base = cfg
                    .public_base_url
                    .as_deref()
                    .unwrap_or(&cfg.endpoint)
                    .trim_end_matches('/');
                let canonical_uri = format!("/{}/{}", cfg.bucket, clean_key);
                let host = extract_host(base);
                let now = Utc::now();
                let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
                let date_stamp = now.format("%Y%m%d").to_string();
                let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);
                let credential = percent_encode_uri(&format!("{}/{}", cfg.access_key, scope));

                let canonical_query = format!(
                    "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={credential}&X-Amz-Date={amz_date}&X-Amz-Expires={ttl_secs}&X-Amz-SignedHeaders=host"
                );
                let canonical_headers = format!("host:{host}\n");
                let canonical_request = format!(
                    "GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
                );
                let string_to_sign = format!(
                    "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
                    sha256_hex(canonical_request.as_bytes())
                );
                let signing_key = derive_aws_signing_key(&cfg.secret_key, &date_stamp, &cfg.region, "s3");
                let sig = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes());
                format!("{base}{canonical_uri}?{canonical_query}&X-Amz-Signature={sig}")
            }
        }
    }
}

/// Generate AWS Signature V4 request headers for `PUT`/`GET` S3-compatible requests.
pub fn sign_s3_headers(
    cfg: &S3Config,
    method: &str,
    canonical_uri: &str,
    host: &str,
    payload_sha256_hex: &str,
    now: DateTime<Utc>,
) -> Vec<(String, String)> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let scope = format!("{date_stamp}/{}/s3/aws4_request", cfg.region);

    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_sha256_hex}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signing_key = derive_aws_signing_key(&cfg.secret_key, &date_stamp, &cfg.region, "s3");
    let signature = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes());
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        cfg.access_key
    );

    vec![
        ("Authorization".to_string(), auth),
        ("x-amz-date".to_string(), amz_date),
        ("x-amz-content-sha256".to_string(), payload_sha256_hex.to_string()),
    ]
}

fn derive_aws_signing_key(secret: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    let k_secret = format!("AWS4{secret}");
    let k_date = hmac_sha256_raw(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes());
    let k_service = hmac_sha256_raw(&k_region, service.as_bytes());
    hmac_sha256_raw(&k_service, b"aws4_request")
}

fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    bytes_to_hex(&hmac_sha256_raw(key, data))
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    bytes_to_hex(d.as_ref())
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn extract_host(url: &str) -> String {
    let after_scheme = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url);
    after_scheme
        .split('/')
        .next()
        .unwrap_or("localhost")
        .to_string()
}

fn percent_encode_uri(input: &str) -> String {
    let mut out = String::new();
    for b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
