//! Pluggable template object storage supporting LocalDisk and S3/R2-compatible SigV4 HTTP endpoints (`ring` HMAC-SHA256, zero OpenSSL).

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use ring::{digest, hmac};
use serde::Serialize;

use crate::CloudError;

#[derive(Debug, Clone, Serialize)]
pub struct StoredObjectInfo {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified_unix: Option<i64>,
}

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

    pub fn local_base_dir(&self) -> Option<&Path> {
        match self {
            Self::LocalDisk { base_dir } => Some(base_dir.as_path()),
            Self::S3Compatible { .. } => None,
        }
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

    pub async fn delete_object(&self, object_key: &str) -> Result<bool, CloudError> {
        let bucket_hint = match self {
            Self::LocalDisk { .. } => None,
            Self::S3Compatible { cfg, .. } => Some(cfg.bucket.as_str()),
        };
        let clean_key = normalize_clean_object_key(object_key, bucket_hint)?;
        if clean_key.ends_with('/') {
            return Err(CloudError::BadRequest(
                "对象键不能指向目录前缀".to_string(),
            ));
        }
        match self {
            Self::LocalDisk { base_dir } => {
                let target = base_dir.join(&clean_key);
                match fs::remove_file(&target) {
                    Ok(()) => {
                        let stop_dir = base_dir.join("templates");
                        let mut cur = target.parent();
                        while let Some(dir) = cur {
                            if dir == base_dir.as_path() || dir == stop_dir.as_path() {
                                break;
                            }
                            if fs::remove_dir(dir).is_err() {
                                break;
                            }
                            cur = dir.parent();
                        }
                        Ok(true)
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                    Err(err) => Err(err.into()),
                }
            }
            Self::S3Compatible { client, cfg } => {
                let now = Utc::now();
                let canonical_uri = format!("/{}/{}", cfg.bucket, clean_key);
                let host = extract_host(&cfg.endpoint);
                let empty_hash = sha256_hex(b"");
                let headers =
                    sign_s3_headers(cfg, "DELETE", &canonical_uri, &host, &empty_hash, now);
                let url = format!("{}{canonical_uri}", cfg.endpoint.trim_end_matches('/'));
                let mut req = client.delete(&url);
                for (k, v) in headers {
                    req = req.header(&k, &v);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| CloudError::Internal(format!("S3 DELETE 失败: {e}")))?;
                let st = resp.status();
                if st == reqwest::StatusCode::NOT_FOUND {
                    return Ok(false);
                }
                if !st.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(CloudError::Internal(format!(
                        "S3 DELETE 返回 HTTP {st}: {body}"
                    )));
                }
                Ok(true)
            }
        }
    }

    pub async fn list_objects(&self, prefix: &str) -> Result<Vec<StoredObjectInfo>, CloudError> {
        let bucket_hint = match self {
            Self::LocalDisk { .. } => None,
            Self::S3Compatible { cfg, .. } => Some(cfg.bucket.as_str()),
        };
        let clean_prefix = normalize_clean_object_key(prefix, bucket_hint)?;
        match self {
            Self::LocalDisk { base_dir } => {
                if !base_dir.exists() {
                    return Ok(Vec::new());
                }
                let walk_root = if base_dir.join(&clean_prefix).is_dir() {
                    base_dir.join(&clean_prefix)
                } else if let Some(parent) = Path::new(&clean_prefix).parent()
                    && !parent.as_os_str().is_empty()
                {
                    base_dir.join(parent)
                } else {
                    base_dir.clone()
                };
                if !walk_root.exists() {
                    return Ok(Vec::new());
                }
                let mut out = Vec::new();
                collect_local_objects(base_dir, &walk_root, &clean_prefix, &mut out)?;
                out.sort_by(|a, b| a.key.cmp(&b.key));
                Ok(out)
            }
            Self::S3Compatible { client, cfg } => {
                let canonical_uri = format!("/{}", cfg.bucket);
                let host = extract_host(&cfg.endpoint);
                let empty_hash = sha256_hex(b"");
                let mut continuation_token: Option<String> = None;
                let mut out = Vec::new();

                loop {
                    let mut qmap: BTreeMap<&str, String> = BTreeMap::new();
                    qmap.insert("list-type", "2".to_string());
                    qmap.insert("prefix", percent_encode_uri(&clean_prefix));
                    if let Some(ref tok) = continuation_token {
                        qmap.insert("continuation-token", percent_encode_uri(tok));
                    }
                    let canonical_query = qmap
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("&");
                    let now = Utc::now();
                    let headers = sign_s3_headers_with_query(
                        cfg,
                        "GET",
                        &canonical_uri,
                        &canonical_query,
                        &host,
                        &empty_hash,
                        now,
                    );
                    let url = format!(
                        "{}{canonical_uri}?{canonical_query}",
                        cfg.endpoint.trim_end_matches('/')
                    );
                    let mut req = client.get(&url);
                    for (k, v) in headers {
                        req = req.header(&k, &v);
                    }
                    let resp = req
                        .send()
                        .await
                        .map_err(|e| CloudError::Internal(format!("S3 ListObjectsV2 失败: {e}")))?;
                    let st = resp.status();
                    let xml = resp
                        .text()
                        .await
                        .map_err(|e| CloudError::Internal(format!("读取 S3 响应失败: {e}")))?;
                    if !st.is_success() {
                        return Err(CloudError::Internal(format!(
                            "S3 ListObjectsV2 返回 HTTP {st}: {xml}"
                        )));
                    }

                    let (items, next_tok) = parse_s3_list_objects_v2_xml(&xml)?;
                    out.extend(items);
                    match next_tok {
                        Some(tok) if !tok.is_empty() => continuation_token = Some(tok),
                        _ => break,
                    }
                }
                out.sort_by(|a, b| a.key.cmp(&b.key));
                Ok(out)
            }
        }
    }
}

pub fn normalize_clean_object_key(
    raw: &str,
    bucket: Option<&str>,
) -> Result<String, CloudError> {
    let mut trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("s3://") {
        if let Some((bkt, key)) = rest.split_once('/') {
            if let Some(expected) = bucket
                && bkt != expected
            {
                return Err(CloudError::BadRequest(format!(
                    "对象存储桶 `{bkt}` 与当前配置 `{expected}` 不匹配"
                )));
            }
            trimmed = key;
        } else {
            return Err(CloudError::BadRequest("S3 URI 缺少对象键".to_string()));
        }
    }
    let clean = trimmed.trim_start_matches('/');
    if clean.is_empty() || clean.contains('\0') || clean.contains('\\') {
        return Err(CloudError::BadRequest("对象键不能为空或包含非法字符".to_string()));
    }
    for comp in Path::new(clean).components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(CloudError::BadRequest(format!(
                    "对象键包含非法路径片段: {clean}"
                )));
            }
        }
    }
    Ok(clean.to_string())
}

fn collect_local_objects(
    base_dir: &Path,
    dir: &Path,
    clean_prefix: &str,
    out: &mut Vec<StoredObjectInfo>,
) -> Result<(), CloudError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = entry.metadata()?;
        if meta.is_dir() {
            collect_local_objects(base_dir, &path, clean_prefix, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base_dir)
                .map_err(|e| CloudError::Internal(e.to_string()))?;
            let rel_key = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if rel_key.starts_with(clean_prefix) {
                let last_modified_unix = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                out.push(StoredObjectInfo {
                    key: rel_key,
                    size_bytes: meta.len(),
                    last_modified_unix,
                });
            }
        }
    }
    Ok(())
}

fn extract_xml_tag_value(fragment: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = fragment.find(&open)? + open.len();
    let rest = &fragment[start..];
    let end = rest.find(&close)?;
    Some(unescape_xml_entities(rest[..end].trim()))
}

fn unescape_xml_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_s3_list_objects_v2_xml(
    xml: &str,
) -> Result<(Vec<StoredObjectInfo>, Option<String>), CloudError> {
    let mut items = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel_start) = xml[cursor..].find("<Contents>") {
        let block_start = cursor + rel_start + "<Contents>".len();
        let Some(rel_end) = xml[block_start..].find("</Contents>") else {
            return Err(CloudError::Internal(
                "S3 ListObjectsV2 XML 缺少 </Contents>".to_string(),
            ));
        };
        let block = &xml[block_start..block_start + rel_end];
        if let Some(key) = extract_xml_tag_value(block, "Key")
            && !key.is_empty()
        {
            let size_bytes = extract_xml_tag_value(block, "Size")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let last_modified_unix = extract_xml_tag_value(block, "LastModified")
                .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                .map(|dt| dt.timestamp());
            items.push(StoredObjectInfo {
                key,
                size_bytes,
                last_modified_unix,
            });
        }
        cursor = block_start + rel_end + "</Contents>".len();
    }

    let is_truncated = extract_xml_tag_value(xml, "IsTruncated")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let next_token = if is_truncated {
        extract_xml_tag_value(xml, "NextContinuationToken")
    } else {
        None
    };
    Ok((items, next_token))
}

/// Generate AWS Signature V4 request headers for `PUT`/`GET`/`DELETE` S3-compatible requests.
pub fn sign_s3_headers(
    cfg: &S3Config,
    method: &str,
    canonical_uri: &str,
    host: &str,
    payload_sha256_hex: &str,
    now: DateTime<Utc>,
) -> Vec<(String, String)> {
    sign_s3_headers_with_query(
        cfg,
        method,
        canonical_uri,
        "",
        host,
        payload_sha256_hex,
        now,
    )
}

/// Generate AWS Signature V4 request headers with an explicit canonical query string.
pub fn sign_s3_headers_with_query(
    cfg: &S3Config,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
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
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}"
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

pub fn sha256_hex(data: &[u8]) -> String {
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
