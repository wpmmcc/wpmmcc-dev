//! Official payment provider protocols (zero OpenSSL, pure `ring` crypto):
//! - Stripe: `Stripe-Signature` (`t=<ts>,v1=<hex_hmac_sha256>`) + strict nested Event JSON
//! - Alipay: Official RSA2 (`SHA256WithRSA`) outbound & `application/x-www-form-urlencoded` async notify
//! - WeChat Pay v3: Official `WECHATPAY2-SHA256-RSA2048` + `AEAD_AES_256_GCM` decryption
//! - Custom HMAC Proxy: strictly isolated under `custom_hmac_proxy` / `/v1/billing/webhook/custom-hmac-proxy`

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::RwLock;
use std::time::Duration as StdDuration;

use axum::{
    Json,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CloudError, CloudState,
    admin::{self, AdminRole},
    billing::{self, OrderRecord},
    storage::{hmac_sha256_hex, sha256_hex},
};

const MAX_REPLAY_SKEW_SECS: i64 = 300;
/// DER value of OID `1.2.840.113549.1.1.1` (`rsaEncryption`).
const RSA_ENCRYPTION_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// DER `AlgorithmIdentifier` for `rsaEncryption` with `NULL` parameters.
const RSA_ALGORITHM_IDENTIFIER_DER: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

#[derive(Debug, Clone)]
pub enum UpstreamRefundOutcome {
    Succeeded {
        provider_refund_id: Option<String>,
    },
    Pending {
        provider_refund_id: Option<String>,
    },
    Failed {
        error: String,
        provider_refund_id: Option<String>,
        terminal_attempt: bool,
    },
}

impl UpstreamRefundOutcome {
    fn transient_failed(error: String) -> Self {
        Self::Failed {
            error,
            provider_refund_id: None,
            terminal_attempt: false,
        }
    }

    fn terminal_failed(error: String, provider_refund_id: Option<String>) -> Self {
        Self::Failed {
            error,
            provider_refund_id: provider_refund_id
                .or_else(|| Some("attempt_failed".to_string())),
            terminal_attempt: true,
        }
    }
}

#[derive(Debug, Deserialize)]
struct WechatV3Envelope {
    event_type: String,
    resource: WechatV3Resource,
}

#[derive(Debug, Deserialize)]
struct WechatV3Resource {
    algorithm: String,
    ciphertext: String,
    #[serde(default)]
    associated_data: Option<String>,
    nonce: String,
}

#[derive(Debug, Deserialize)]
struct CustomHmacProxyPayload {
    pub event_type: Option<String>,
    pub order_id: String,
    pub provider_trade_no: Option<String>,
    pub refund_provider_id: Option<String>,
}

// =============================================================================
// WeChat Pay Platform Certificate Rotation Lifecycle Store
// =============================================================================

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WechatCertStatus {
    Active,
    Grace,
    Retired,
}

fn default_wechat_cert_active() -> WechatCertStatus {
    WechatCertStatus::Active
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WechatPlatformCertEntry {
    pub serial_no: String,
    pub public_key_pem: String,
    #[serde(default = "default_wechat_cert_active")]
    pub status: WechatCertStatus,
    #[serde(default)]
    pub effective_at: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub grace_until: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WechatCertSummary {
    pub serial_no: String,
    pub status: WechatCertStatus,
    pub effective_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub grace_until: Option<i64>,
    pub seconds_until_expiry: Option<i64>,
    pub spki_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WechatCertTelemetry {
    pub active_count: usize,
    pub grace_count: usize,
    pub retired_count: usize,
    pub expiring_soon_count: usize,
    pub min_expiry_seconds: Option<i64>,
}

#[derive(Debug, Default)]
pub struct WechatCertStore {
    inner: RwLock<BTreeMap<String, WechatPlatformCertEntry>>,
}

impl WechatCertStore {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().expect("wechat cert store lock").is_empty()
    }

    pub fn parse_certs_json(raw: &str) -> Result<Vec<WechatPlatformCertEntry>, CloudError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| CloudError::BadRequest(format!("微信平台证书 JSON 解析失败: {e}")))?;

        if let Some(arr) = val.as_array() {
            let entries: Vec<WechatPlatformCertEntry> =
                serde_json::from_value(serde_json::Value::Array(arr.clone())).map_err(|e| {
                    CloudError::BadRequest(format!("微信平台证书列表格式无效: {e}"))
                })?;
            return Ok(entries);
        }

        if let Some(obj) = val.as_object() {
            if let Some(certs_val) = obj.get("certs") {
                let entries: Vec<WechatPlatformCertEntry> =
                    serde_json::from_value(certs_val.clone()).map_err(|e| {
                        CloudError::BadRequest(format!("微信平台证书 certs 数组格式无效: {e}"))
                    })?;
                return Ok(entries);
            }

            let mut entries = Vec::with_capacity(obj.len());
            for (serial, entry_val) in obj {
                if let Some(pem) = entry_val.as_str() {
                    entries.push(WechatPlatformCertEntry {
                        serial_no: serial.clone(),
                        public_key_pem: pem.to_string(),
                        status: WechatCertStatus::Active,
                        effective_at: None,
                        expires_at: None,
                        grace_until: None,
                    });
                } else if entry_val.is_object() {
                    let mut obj_clone = entry_val.clone();
                    if let Some(m) = obj_clone.as_object_mut()
                        && m.get("serial_no")
                            .and_then(|v| v.as_str())
                            .is_none_or(|s| s.trim().is_empty())
                    {
                        m.insert(
                            "serial_no".to_string(),
                            serde_json::Value::String(serial.clone()),
                        );
                    }
                    let entry: WechatPlatformCertEntry =
                        serde_json::from_value(obj_clone).map_err(|e| {
                            CloudError::BadRequest(format!(
                                "微信平台证书 `{serial}` 格式无效: {e}"
                            ))
                        })?;
                    entries.push(entry);
                } else {
                    return Err(CloudError::BadRequest(format!(
                        "微信平台证书 `{serial}` 值类型无效"
                    )));
                }
            }
            return Ok(entries);
        }

        Err(CloudError::BadRequest(
            "微信平台证书 JSON 必须为数组或对象映射".to_string(),
        ))
    }

    pub fn replace_entries(
        &self,
        entries: Vec<WechatPlatformCertEntry>,
    ) -> Result<Vec<WechatCertSummary>, CloudError> {
        let mut validated = BTreeMap::new();
        let mut seen = HashSet::new();
        for mut entry in entries {
            entry.serial_no = entry.serial_no.trim().to_string();
            entry.public_key_pem = entry.public_key_pem.trim().to_string();
            if entry.serial_no.is_empty() {
                return Err(CloudError::BadRequest(
                    "微信平台证书 serial_no 不能为空".to_string(),
                ));
            }
            if !seen.insert(entry.serial_no.clone()) {
                return Err(CloudError::BadRequest(format!(
                    "微信平台证书序列号重复: {}",
                    entry.serial_no
                )));
            }
            if let (Some(eff), Some(exp)) = (entry.effective_at, entry.expires_at)
                && eff > exp
            {
                return Err(CloudError::BadRequest(format!(
                    "微信平台证书 `{}` effective_at 不能晚于 expires_at",
                    entry.serial_no
                )));
            }
            // Atomic validate-then-swap: parse every PEM before acquiring write lock.
            let _ = parse_rsa_public_key_pkcs1_der(&entry.public_key_pem)?;
            validated.insert(entry.serial_no.clone(), entry);
        }

        {
            let mut guard = self.inner.write().expect("wechat cert store write lock");
            *guard = validated;
        }
        Ok(self.list_summaries(Utc::now().timestamp()))
    }

    pub fn reload_from_json(&self, raw: &str) -> Result<Vec<WechatCertSummary>, CloudError> {
        let entries = Self::parse_certs_json(raw)?;
        self.replace_entries(entries)
    }

    pub fn reload_from_file(&self, path: &Path) -> Result<Vec<WechatCertSummary>, CloudError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            CloudError::BadRequest(format!(
                "读取微信平台证书文件 `{}` 失败: {e}",
                path.display()
            ))
        })?;
        self.reload_from_json(&raw)
    }

    pub fn resolve_pem_for_serial(
        &self,
        serial: &str,
        now: i64,
    ) -> Result<Option<String>, CloudError> {
        let guard = self.inner.read().expect("wechat cert store read lock");
        if guard.is_empty() {
            return Ok(None);
        }
        let Some(entry) = guard.get(serial) else {
            return Err(CloudError::Unauthorized(format!(
                "未知的微信支付平台证书序列号 Wechatpay-Serial: {serial}"
            )));
        };

        if entry.status == WechatCertStatus::Retired {
            return Err(CloudError::Unauthorized(format!(
                "微信支付平台证书已退役: {serial}"
            )));
        }
        if entry.effective_at.is_some_and(|eff| now < eff) {
            return Err(CloudError::Unauthorized(format!(
                "微信支付平台证书尚未生效: {serial}"
            )));
        }
        match entry.status {
            WechatCertStatus::Active => {
                if entry.expires_at.is_some_and(|exp| now > exp)
                    && !entry.grace_until.is_some_and(|g| now <= g)
                {
                    return Err(CloudError::Unauthorized(format!(
                        "微信支付平台证书已过期且超过宽限期: {serial}"
                    )));
                }
            }
            WechatCertStatus::Grace => {
                if let Some(g) = entry.grace_until {
                    if now > g {
                        return Err(CloudError::Unauthorized(format!(
                            "微信支付平台证书宽限期已过: {serial}"
                        )));
                    }
                } else if entry.expires_at.is_some_and(|exp| now > exp) {
                    return Err(CloudError::Unauthorized(format!(
                        "微信支付平台证书已过期: {serial}"
                    )));
                }
            }
            WechatCertStatus::Retired => unreachable!(),
        }

        Ok(Some(entry.public_key_pem.clone()))
    }

    pub fn list_summaries(&self, now: i64) -> Vec<WechatCertSummary> {
        let guard = self.inner.read().expect("wechat cert store read lock");
        guard
            .values()
            .map(|e| {
                let spki_sha256 = parse_rsa_public_key_pkcs1_der(&e.public_key_pem)
                    .map(|der| sha256_hex(&der))
                    .unwrap_or_default();
                WechatCertSummary {
                    serial_no: e.serial_no.clone(),
                    status: e.status,
                    effective_at: e.effective_at,
                    expires_at: e.expires_at,
                    grace_until: e.grace_until,
                    seconds_until_expiry: e.expires_at.map(|exp| exp - now),
                    spki_sha256,
                }
            })
            .collect()
    }

    pub fn telemetry(&self, now: i64) -> WechatCertTelemetry {
        let guard = self.inner.read().expect("wechat cert store read lock");
        let mut t = WechatCertTelemetry::default();
        for e in guard.values() {
            match e.status {
                WechatCertStatus::Active => t.active_count += 1,
                WechatCertStatus::Grace => t.grace_count += 1,
                WechatCertStatus::Retired => t.retired_count += 1,
            }
            if matches!(e.status, WechatCertStatus::Active | WechatCertStatus::Grace)
                && let Some(exp) = e.expires_at
            {
                let rem = exp - now;
                if (0..=7 * 86_400).contains(&rem) {
                    t.expiring_soon_count += 1;
                }
                t.min_expiry_seconds = Some(match t.min_expiry_seconds {
                    Some(prev) => prev.min(rem),
                    None => rem,
                });
            }
        }
        t
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct ReloadWechatCertsReq {
    #[serde(default)]
    pub certs: Option<Vec<WechatPlatformCertEntry>>,
    #[serde(default)]
    pub certs_map: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub from_configured_path: bool,
}

pub async fn admin_list_wechat_certs(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = admin::verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::BillingAdmin],
    )
    .await?;
    let now = Utc::now().timestamp();
    let certs = state.wechat_cert_store.list_summaries(now);
    let telemetry = state.wechat_cert_store.telemetry(now);
    Ok(Json(serde_json::json!({
        "ok": true,
        "certs": certs,
        "telemetry": telemetry,
        "configured_path": state.wechat_platform_certs_path.as_ref().map(|p| p.display().to_string()),
    })))
}

pub async fn admin_reload_wechat_certs(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<ReloadWechatCertsReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = admin::verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::BillingAdmin],
    )
    .await?;

    let certs = if let Some(entries) = req.certs {
        state.wechat_cert_store.replace_entries(entries)?
    } else if let Some(map) = req.certs_map {
        let entries = map
            .into_iter()
            .map(|(serial_no, public_key_pem)| WechatPlatformCertEntry {
                serial_no,
                public_key_pem,
                status: WechatCertStatus::Active,
                effective_at: None,
                expires_at: None,
                grace_until: None,
            })
            .collect();
        state.wechat_cert_store.replace_entries(entries)?
    } else if req.from_configured_path {
        let Some(ref path) = state.wechat_platform_certs_path else {
            return Err(CloudError::BadRequest(
                "服务端未配置 WPMMCC_WECHAT_PLATFORM_CERTS_PATH".to_string(),
            ));
        };
        state.wechat_cert_store.reload_from_file(path)?
    } else {
        return Err(CloudError::BadRequest(
            "请提供 certs、certs_map 或设置 from_configured_path=true".to_string(),
        ));
    };

    state.metrics.inc_wechat_cert_reloads();
    let now = Utc::now().timestamp();
    let telemetry = state.wechat_cert_store.telemetry(now);
    let detail = serde_json::json!({
        "reloaded_count": certs.len(),
        "active_count": telemetry.active_count,
        "grace_count": telemetry.grace_count,
        "retired_count": telemetry.retired_count,
        "serials": certs.iter().map(|c| c.serial_no.clone()).collect::<Vec<_>>()
    });
    if let Some(ref pg) = state.pg_store {
        pg.admin_insert_audit_log(&authed.actor, "wechat_certs.reload", "wechat_certs", &detail)
            .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        admin::insert_sqlite_audit_log(
            &conn,
            &authed.actor,
            "wechat_certs.reload",
            "wechat_certs",
            &detail,
        )?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "reloaded_count": certs.len(),
        "certs": certs,
        "telemetry": telemetry,
    })))
}

pub fn spawn_wechat_cert_reloader(
    state: CloudState,
    poll_interval: StdDuration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(path) = state.wechat_platform_certs_path.clone() else {
            return;
        };
        let mut last_mtime = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok();
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let cur_mtime = match std::fs::metadata(&path).and_then(|m| m.modified()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if last_mtime.is_some_and(|prev| prev == cur_mtime) {
                continue;
            }
            match state.wechat_cert_store.reload_from_file(&path) {
                Ok(summaries) => {
                    last_mtime = Some(cur_mtime);
                    state.metrics.inc_wechat_cert_reloads();
                    tracing::info!(
                        path = %path.display(),
                        count = summaries.len(),
                        "wechat.certs.hot_reloaded"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "wechat.certs.hot_reload_failed"
                    );
                }
            }
        }
    })
}

// =============================================================================
// Pure-Rust ASN.1 DER + `ring` RSA2 / RSA2048 / AEAD_AES_256_GCM Primitives
// =============================================================================

fn decode_pem_body(pem: &str) -> Result<(Option<String>, Vec<u8>), CloudError> {
    let normalized = pem.trim().replace("\\n", "\n").replace("\r\n", "\n");
    if normalized.is_empty() {
        return Err(CloudError::BadRequest("PEM 密钥内容为空".to_string()));
    }
    let mut label: Option<String> = None;
    let mut b64_buf = String::with_capacity(normalized.len());
    for line in normalized.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") && t.ends_with("-----") {
            label = Some(
                t.trim_start_matches("-----BEGIN ")
                    .trim_end_matches("-----")
                    .trim()
                    .to_string(),
            );
            continue;
        }
        if t.starts_with("-----END ") && t.ends_with("-----") {
            continue;
        }
        for ch in t.chars() {
            if !ch.is_whitespace() {
                b64_buf.push(ch);
            }
        }
    }
    let der = B64
        .decode(b64_buf.as_bytes())
        .map_err(|e| CloudError::BadRequest(format!("PEM Base64 解码失败: {e}")))?;
    Ok((label, der))
}

/// Parse an RSA private key from either PKCS#8 (`-----BEGIN PRIVATE KEY-----`)
/// or PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`) PEM/DER using `ring`.
pub fn parse_rsa_private_key_pem(pem: &str) -> Result<RsaKeyPair, CloudError> {
    let (label, der) = decode_pem_body(pem)?;
    let is_pkcs1_hint = label
        .as_deref()
        .is_some_and(|l| l.eq_ignore_ascii_case("RSA PRIVATE KEY"));

    if is_pkcs1_hint {
        RsaKeyPair::from_der(&der)
            .or_else(|_| RsaKeyPair::from_pkcs8(&der))
            .map_err(|_| CloudError::Internal("解析 PKCS#1/PKCS#8 RSA 私钥失败（要求 >=2048 bit）".to_string()))
    } else {
        RsaKeyPair::from_pkcs8(&der)
            .or_else(|_| RsaKeyPair::from_der(&der))
            .map_err(|_| CloudError::Internal("解析 PKCS#8/PKCS#1 RSA 私钥失败（要求 >=2048 bit）".to_string()))
    }
}

/// Read one DER Tag-Length-Value element returning `(tag, value_slice, remaining_slice)`.
fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), CloudError> {
    if input.len() < 2 {
        return Err(CloudError::BadRequest("DER ASN.1 数据截断".to_string()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(CloudError::BadRequest("DER ASN.1 长度字段无效".to_string()));
        }
        let mut val = 0usize;
        for &b in &input[2..2 + num_octets] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + num_octets)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| CloudError::BadRequest("DER ASN.1 长度溢出".to_string()))?;
    if input.len() < end {
        return Err(CloudError::BadRequest("DER ASN.1 内容越界".to_string()));
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

fn validate_pkcs1_rsa_public_key_der(der: &[u8]) -> Result<(), CloudError> {
    let (seq_tag, seq_body, trailing) = read_der_tlv(der)?;
    if seq_tag != 0x30 || !trailing.is_empty() {
        return Err(CloudError::BadRequest(
            "PKCS#1 RSAPublicKey 外层 SEQUENCE 无效".to_string(),
        ));
    }
    let (n_tag, n_val, rest) = read_der_tlv(seq_body)?;
    let (e_tag, e_val, tail) = read_der_tlv(rest)?;
    if n_tag != 0x02 || e_tag != 0x02 || n_val.is_empty() || e_val.is_empty() || !tail.is_empty() {
        return Err(CloudError::BadRequest(
            "PKCS#1 RSAPublicKey 必须为 SEQUENCE { INTEGER n, INTEGER e }".to_string(),
        ));
    }
    Ok(())
}

/// Extract PKCS#1 `RSAPublicKey` DER bytes required by `ring::signature::UnparsedPublicKey`
/// from either X.509 `SubjectPublicKeyInfo` (`-----BEGIN PUBLIC KEY-----`)
/// or raw PKCS#1 (`-----BEGIN RSA PUBLIC KEY-----`).
pub fn parse_rsa_public_key_pkcs1_der(pem: &str) -> Result<Vec<u8>, CloudError> {
    let (_label, der) = decode_pem_body(pem)?;
    let (outer_tag, outer_body, outer_rest) = read_der_tlv(&der)?;
    if outer_tag != 0x30 || !outer_rest.is_empty() {
        return Err(CloudError::BadRequest("RSA 公钥 DER 外层不是有效 SEQUENCE".to_string()));
    }

    let (first_tag, first_val, after_first) = read_der_tlv(outer_body)?;
    if first_tag == 0x02 {
        // Already PKCS#1 RSAPublicKey: SEQUENCE { INTEGER n, INTEGER e }
        validate_pkcs1_rsa_public_key_der(&der)?;
        return Ok(der);
    }

    if first_tag == 0x30 {
        // X.509 SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
        let (oid_tag, oid_val, _alg_params) = read_der_tlv(first_val)?;
        if oid_tag != 0x06 || oid_val != RSA_ENCRYPTION_OID {
            return Err(CloudError::BadRequest(
                "X.509 SPKI 公钥 OID 不是 rsaEncryption (1.2.840.113549.1.1.1)".to_string(),
            ));
        }
        let (bit_tag, bit_val, spki_tail) = read_der_tlv(after_first)?;
        if bit_tag != 0x03 || !spki_tail.is_empty() || bit_val.len() < 2 || bit_val[0] != 0x00 {
            return Err(CloudError::BadRequest(
                "X.509 SPKI BIT STRING 格式无效".to_string(),
            ));
        }
        let inner_pkcs1 = &bit_val[1..];
        validate_pkcs1_rsa_public_key_der(inner_pkcs1)?;
        return Ok(inner_pkcs1.to_vec());
    }

    Err(CloudError::BadRequest(
        "无法识别的 RSA 公钥 DER 结构（仅支持 X.509 SPKI 或 PKCS#1）".to_string(),
    ))
}

fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(6 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

/// Wrap PKCS#1 `RSAPublicKey` DER bytes into a standard X.509 `-----BEGIN PUBLIC KEY-----` PEM.
pub fn wrap_pkcs1_public_key_as_spki_pem(pkcs1_der: &[u8]) -> String {
    let mut bit_string_val = Vec::with_capacity(1 + pkcs1_der.len());
    bit_string_val.push(0x00);
    bit_string_val.extend_from_slice(pkcs1_der);
    let bit_string_tlv = encode_der_tlv(0x03, &bit_string_val);

    let mut spki_body = Vec::with_capacity(RSA_ALGORITHM_IDENTIFIER_DER.len() + bit_string_tlv.len());
    spki_body.extend_from_slice(RSA_ALGORITHM_IDENTIFIER_DER);
    spki_body.extend_from_slice(&bit_string_tlv);
    let spki_der = encode_der_tlv(0x30, &spki_body);

    format_pem("PUBLIC KEY", &spki_der)
}

/// Format raw DER bytes into a 64-char-wrapped PEM block.
pub fn format_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Sign `message` using `RSA_PKCS1_SHA256` (`SHA256WithRSA` / Alipay `RSA2` / WeChat Pay v3 `SHA256-RSA2048`).
pub fn rsa_sha256_sign_b64(private_key_pem: &str, message: &[u8]) -> Result<String, CloudError> {
    let key_pair = parse_rsa_private_key_pem(private_key_pem)?;
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, message, &mut sig)
        .map_err(|_| CloudError::Internal("RSA-SHA256 签名失败".to_string()))?;
    Ok(B64.encode(&sig))
}

/// Verify a Base64-encoded `RSA_PKCS1_2048_8192_SHA256` signature against an X.509 SPKI or PKCS#1 RSA public key PEM.
pub fn rsa_sha256_verify_b64(
    public_key_pem: &str,
    message: &[u8],
    sig_b64: &str,
) -> Result<(), CloudError> {
    let pkcs1_der = parse_rsa_public_key_pkcs1_der(public_key_pem)?;
    let sig = B64
        .decode(sig_b64.trim().as_bytes())
        .map_err(|_| CloudError::Unauthorized("RSA 签名 Base64 解码失败".to_string()))?;
    let pub_key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &pkcs1_der);
    pub_key
        .verify(message, &sig)
        .map_err(|_| CloudError::Unauthorized("RSA-SHA256 签名校验失败".to_string()))
}

/// Decrypt a WeChat Pay v3 `AEAD_AES_256_GCM` resource ciphertext.
pub fn wechat_aead_aes_256_gcm_decrypt(
    api_v3_key: &str,
    nonce: &str,
    associated_data: &str,
    ciphertext_b64: &str,
) -> Result<Vec<u8>, CloudError> {
    let key_bytes = api_v3_key.as_bytes();
    if key_bytes.len() != 32 {
        return Err(CloudError::Internal(
            "WPMMCC_WECHAT_API_V3_KEY 必须为精确 32 字节".to_string(),
        ));
    }
    let nonce_bytes: [u8; 12] = nonce.as_bytes().try_into().map_err(|_| {
        CloudError::BadRequest("WeChat Pay v3 resource.nonce 必须为 12 字节".to_string())
    })?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| CloudError::Internal("初始化 AES-256-GCM 密钥失败".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = B64
        .decode(ciphertext_b64.trim().as_bytes())
        .map_err(|_| CloudError::BadRequest("WeChat Pay v3 ciphertext Base64 无效".to_string()))?;
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(associated_data.as_bytes()),
            &mut in_out,
        )
        .map_err(|_| {
            CloudError::Unauthorized("WeChat Pay v3 AEAD_AES_256_GCM 解密或认证标签校验失败".to_string())
        })?;
    Ok(plaintext.to_vec())
}

/// Encrypt plaintext with WeChat Pay v3 `AEAD_AES_256_GCM` (returning Base64 ciphertext+tag).
pub fn wechat_aead_aes_256_gcm_encrypt(
    api_v3_key: &str,
    nonce: &str,
    associated_data: &str,
    plaintext: &[u8],
) -> Result<String, CloudError> {
    let key_bytes = api_v3_key.as_bytes();
    if key_bytes.len() != 32 {
        return Err(CloudError::BadRequest(
            "APIv3 key 必须为 32 字节".to_string(),
        ));
    }
    let nonce_bytes: [u8; 12] = nonce
        .as_bytes()
        .try_into()
        .map_err(|_| CloudError::BadRequest("nonce 必须为 12 字节".to_string()))?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| CloudError::Internal("初始化 AES-256-GCM 密钥失败".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(associated_data.as_bytes()),
        &mut in_out,
    )
    .map_err(|_| CloudError::Internal("AES-256-GCM 加密失败".to_string()))?;
    Ok(B64.encode(&in_out))
}

// =============================================================================
// Alipay & WeChat Pay v3 Canonical Formatters & Outbound Helpers
// =============================================================================

/// Build Alipay outbound canonical signing string (lexicographically sorted non-empty params excluding `sign`).
pub fn alipay_outbound_sign_content(params: &BTreeMap<&str, String>) -> String {
    params
        .iter()
        .filter(|(k, v)| **k != "sign" && !v.is_empty())
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Build Alipay inbound async notify canonical signing string (URL-decoded non-empty params excluding `sign` and `sign_type`).
pub fn alipay_notify_sign_content(params: &BTreeMap<String, String>) -> String {
    params
        .iter()
        .filter(|(k, v)| k.as_str() != "sign" && k.as_str() != "sign_type" && !v.is_empty())
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Build official `WECHATPAY2-SHA256-RSA2048` Authorization header for outbound WeChat Pay v3 requests.
pub fn build_wechat_v3_authorization(
    mch_id: &str,
    serial_no: &str,
    private_key_pem: &str,
    method: &str,
    canonical_path: &str,
    body: &str,
) -> Result<String, CloudError> {
    let ts = Utc::now().timestamp();
    let nonce = Uuid::new_v4().simple().to_string();
    let canonical_msg = format!("{method}\n{canonical_path}\n{ts}\n{nonce}\n{body}\n");
    let signature_b64 = rsa_sha256_sign_b64(private_key_pem, canonical_msg.as_bytes())?;
    Ok(format!(
        "WECHATPAY2-SHA256-RSA2048 mchid=\"{mch_id}\",nonce_str=\"{nonce}\",timestamp=\"{ts}\",serial_no=\"{serial_no}\",signature=\"{signature_b64}\""
    ))
}

fn decode_form_component(raw: &str) -> Result<String, CloudError> {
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
    String::from_utf8(out)
        .map_err(|_| CloudError::BadRequest("表单参数不是有效 UTF-8 编码".to_string()))
}

pub fn parse_form_urlencoded(body: &[u8]) -> Result<BTreeMap<String, String>, CloudError> {
    let raw = std::str::from_utf8(body)
        .map_err(|_| CloudError::Unauthorized("表单回调体不是有效 UTF-8".to_string()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Err(CloudError::Unauthorized(
            "官方支付宝回调必须为 application/x-www-form-urlencoded 格式".to_string(),
        ));
    }
    let mut out = BTreeMap::new();
    for pair in trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err(CloudError::Unauthorized(
                "支付宝回调表单键值对格式无效".to_string(),
            ));
        };
        out.insert(decode_form_component(k)?, decode_form_component(v)?);
    }
    Ok(out)
}

// =============================================================================
// Upstream Channel Refund Execution (ISS-13)
// =============================================================================

pub fn has_outbound_checkout_gateway(state: &CloudState, provider: &str) -> bool {
    match provider {
        "stripe" => state
            .stripe_secret_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        "alipay" => {
            state
                .alipay_gateway_url
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && state
                    .alipay_private_key_pem
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
        }
        "wechat_pay" | "wechat" => {
            state
                .wechat_pay_api_base
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && state
                    .wechat_private_key_pem
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
        }
        "sandbox" | "custom_hmac_proxy" => true,
        _ => false,
    }
}

pub fn has_live_gateway(state: &CloudState, provider: &str) -> bool {
    match provider {
        "stripe" => state
            .stripe_secret_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        "alipay" => {
            state
                .alipay_gateway_url
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && state
                    .alipay_private_key_pem
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
        }
        "wechat_pay" | "wechat" => {
            state
                .wechat_pay_api_base
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && state
                    .wechat_private_key_pem
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
        }
        _ => false,
    }
}

pub async fn execute_upstream_refund(
    state: &CloudState,
    order: &OrderRecord,
    refund_request_id: &str,
    refund_attempt_id: &str,
    reason: &str,
) -> UpstreamRefundOutcome {
    match order.provider.as_str() {
        "stripe" => {
            execute_stripe_refund(state, order, refund_request_id, refund_attempt_id, reason).await
        }
        "alipay" => {
            execute_alipay_refund(state, order, refund_request_id, refund_attempt_id, reason).await
        }
        "wechat_pay" | "wechat" => {
            execute_wechat_v3_refund(state, order, refund_request_id, refund_attempt_id, reason)
                .await
        }
        other => UpstreamRefundOutcome::transient_failed(format!(
            "未知支付渠道不支持上游退款: {other}"
        )),
    }
}

fn extract_stripe_session_refund_target(
    val: &serde_json::Value,
) -> Option<(&'static str, String)> {
    if let Some(pi) = val
        .get("payment_intent")
        .and_then(|v| {
            v.as_str()
                .or_else(|| v.as_object().and_then(|o| o.get("id")).and_then(|s| s.as_str()))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(("payment_intent", pi.to_string()));
    }
    if let Some(ch) = val
        .get("charge")
        .and_then(|v| {
            v.as_str()
                .or_else(|| v.as_object().and_then(|o| o.get("id")).and_then(|s| s.as_str()))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(("charge", ch.to_string()));
    }
    None
}

async fn resolve_stripe_refund_target(
    client: &reqwest::Client,
    api_base: &str,
    sk: &str,
    order: &OrderRecord,
) -> Option<(&'static str, String)> {
    let raw_trade = order
        .provider_trade_no
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(tn) = raw_trade {
        if tn.starts_with("pi_") {
            return Some(("payment_intent", tn.to_string()));
        }
        if tn.starts_with("ch_") {
            return Some(("charge", tn.to_string()));
        }
        if tn.starts_with("cs_") {
            let url = format!("{api_base}/v1/checkout/sessions/{tn}");
            if let Ok(resp) = client.get(&url).bearer_auth(sk).send().await
                && resp.status().is_success()
                && let Ok(val) = resp.json::<serde_json::Value>().await
                && let Some(target) = extract_stripe_session_refund_target(&val)
            {
                return Some(target);
            }
            return None;
        }
    }

    // R-15: Legacy pre-0004 Stripe order (provider_trade_no = None) or non-standard trade ref:
    // 1. Query Stripe PaymentIntents Search API strictly by `metadata['order_id']`.
    let search_url = format!("{api_base}/v1/payment_intents/search");
    let search_query = format!("metadata['order_id']:'{}'", order.order_id);
    if let Ok(resp) = client
        .get(&search_url)
        .bearer_auth(sk)
        .query(&[("query", search_query.as_str()), ("limit", "5")])
        .send()
        .await
        && resp.status().is_success()
        && let Ok(val) = resp.json::<serde_json::Value>().await
        && let Some(pis) = val.get("data").and_then(|d| d.as_array())
        && let Some(matched_pi) = pis.iter().find(|pi| {
            pi.get("metadata")
                .and_then(|m| m.get("order_id"))
                .and_then(|v| v.as_str())
                == Some(order.order_id.as_str())
        })
        && let Some(pi_id) = matched_pi
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Some(("payment_intent", pi_id.to_string()));
    }

    // 2. Fallback: paginate `GET /v1/checkout/sessions` with valid Stripe params (`limit=100`,
    // `starting_after`) up to 3 pages — NEVER send unsupported `client_reference_id` query param
    // and NEVER fall back to an unrelated session (`sessions.first()`).
    let list_url = format!("{api_base}/v1/checkout/sessions");
    let mut starting_after: Option<String> = None;
    for _page in 0..3 {
        let mut query_params: Vec<(&str, String)> = vec![("limit", "100".to_string())];
        if let Some(ref cursor) = starting_after {
            query_params.push(("starting_after", cursor.clone()));
        }
        let Ok(resp) = client
            .get(&list_url)
            .bearer_auth(sk)
            .query(&query_params)
            .send()
            .await
        else {
            break;
        };
        if !resp.status().is_success() {
            break;
        }
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            break;
        };
        let Some(sessions) = val.get("data").and_then(|d| d.as_array()) else {
            break;
        };
        if sessions.is_empty() {
            break;
        }
        if let Some(matched) = sessions.iter().find(|s| {
            s.get("client_reference_id").and_then(|v| v.as_str()) == Some(order.order_id.as_str())
                || s.get("metadata")
                    .and_then(|m| m.get("order_id"))
                    .and_then(|v| v.as_str())
                    == Some(order.order_id.as_str())
        }) {
            return extract_stripe_session_refund_target(matched);
        }

        let has_more = val
            .get("has_more")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let last_id = sessions
            .last()
            .and_then(|s| s.get("id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if has_more && let Some(cursor) = last_id {
            starting_after = Some(cursor);
        } else {
            break;
        }
    }

    None
}

async fn execute_stripe_refund(
    state: &CloudState,
    order: &OrderRecord,
    refund_request_id: &str,
    refund_attempt_id: &str,
    reason: &str,
) -> UpstreamRefundOutcome {
    let Some(ref sk) = state.stripe_secret_key else {
        return UpstreamRefundOutcome::transient_failed("未配置 Stripe Secret Key".to_string());
    };
    let api_base = state.stripe_api_base.trim_end_matches('/');

    let client = match reqwest::Client::builder()
        .timeout(StdDuration::from_secs(15))
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "构建 Stripe 退款客户端失败: {e}"
            ));
        }
    };

    // R-15: Strictly resolve a valid `payment_intent` or `charge` before invoking `/v1/refunds`.
    let Some((target_param, target_id)) =
        resolve_stripe_refund_target(&client, api_base, sk.trim(), order).await
    else {
        return UpstreamRefundOutcome::transient_failed(
            "Stripe 订单缺少可退款的 payment_intent/charge 关联，请先完成渠道对账补录".to_string(),
        );
    };

    let endpoint = format!("{api_base}/v1/refunds");
    let mut form_params: Vec<(&str, String)> = vec![
        ("metadata[order_id]", order.order_id.clone()),
        (target_param, target_id),
    ];
    let clean_attempt = refund_attempt_id.trim();
    if !clean_attempt.is_empty() {
        form_params.push(("metadata[refund_attempt_id]", clean_attempt.to_string()));
    }
    if !reason.is_empty() {
        form_params.push(("metadata[reason]", reason.to_string()));
    }

    let resp = match client
        .post(&endpoint)
        .bearer_auth(sk.trim())
        .header("Idempotency-Key", refund_request_id)
        .form(&form_params)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "请求 Stripe 退款 API 网络失败: {e}"
            ));
        }
    };

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let msg = format!("Stripe 退款 API 返回 HTTP {status}: {body_text}");
        if status.is_client_error() {
            return UpstreamRefundOutcome::terminal_failed(
                msg,
                Some("http_4xx_cached".to_string()),
            );
        }
        return UpstreamRefundOutcome::transient_failed(msg);
    }

    let val: serde_json::Value = match serde_json::from_str(&body_text) {
        Ok(v) => v,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "解析 Stripe 退款响应 JSON 失败: {e}"
            ));
        }
    };
    let provider_refund_id = val["id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    match val["status"].as_str().unwrap_or("") {
        "succeeded" => UpstreamRefundOutcome::Succeeded { provider_refund_id },
        "pending" | "requires_action" => UpstreamRefundOutcome::Pending { provider_refund_id },
        other => UpstreamRefundOutcome::terminal_failed(
            format!("Stripe 退款返回非成功状态 `{other}`: {val}"),
            provider_refund_id.or_else(|| Some("sync_failed".to_string())),
        ),
    }
}

async fn execute_alipay_refund(
    state: &CloudState,
    order: &OrderRecord,
    refund_request_id: &str,
    refund_attempt_id: &str,
    reason: &str,
) -> UpstreamRefundOutcome {
    let (Some(gateway), Some(private_key_pem)) = (
        state.alipay_gateway_url.as_deref(),
        state.alipay_private_key_pem.as_deref(),
    ) else {
        return UpstreamRefundOutcome::transient_failed(
            "未完整配置 Alipay Gateway URL 与 RSA2 私钥".to_string(),
        );
    };

    let refundable_cents = if order.refunded_amount_cents > 0
        && order.refunded_amount_cents < order.amount_cents
    {
        order.amount_cents - order.refunded_amount_cents
    } else {
        order.amount_cents
    };

    let mut biz_obj = serde_json::json!({
        "out_trade_no": order.order_id,
        "refund_amount": format!("{:.2}", refundable_cents as f64 / 100.0),
        "out_request_no": refund_request_id,
    });
    let clean_attempt = refund_attempt_id.trim();
    if !clean_attempt.is_empty() {
        biz_obj["refund_attempt_id"] = serde_json::Value::String(clean_attempt.to_string());
    }
    if let Some(ref trade_no) = order.provider_trade_no
        && !trade_no.trim().is_empty()
    {
        biz_obj["trade_no"] = serde_json::Value::String(trade_no.trim().to_string());
    }
    if !reason.is_empty() {
        biz_obj["refund_reason"] = serde_json::Value::String(reason.to_string());
    }

    let mut params_map: BTreeMap<&str, String> = BTreeMap::new();
    params_map.insert("app_id", state.alipay_app_id.clone());
    params_map.insert("biz_content", biz_obj.to_string());
    params_map.insert("charset", "utf-8".to_string());
    params_map.insert("format", "JSON".to_string());
    params_map.insert("method", "alipay.trade.refund".to_string());
    params_map.insert("sign_type", "RSA2".to_string());
    params_map.insert(
        "timestamp",
        Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    );
    params_map.insert("version", "1.0".to_string());

    let sign_content = alipay_outbound_sign_content(&params_map);
    let sign = match rsa_sha256_sign_b64(private_key_pem, sign_content.as_bytes()) {
        Ok(s) => s,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "Alipay RSA2 退款签名失败: {e}"
            ));
        }
    };
    let mut form_vec: Vec<(&str, String)> = params_map.into_iter().collect();
    form_vec.push(("sign", sign));

    let client = match reqwest::Client::builder()
        .timeout(StdDuration::from_secs(15))
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "构建 Alipay 退款客户端失败: {e}"
            ));
        }
    };

    let resp = match client.post(gateway.trim()).form(&form_vec).send().await {
        Ok(r) => r,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "请求 Alipay 退款接口网络失败: {e}"
            ));
        }
    };

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let msg = format!("Alipay 退款接口返回 HTTP {status}: {body_text}");
        if status.is_client_error() {
            return UpstreamRefundOutcome::terminal_failed(
                msg,
                Some("http_4xx_cached".to_string()),
            );
        }
        return UpstreamRefundOutcome::transient_failed(msg);
    }

    let val: serde_json::Value = match serde_json::from_str(&body_text) {
        Ok(v) => v,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "解析 Alipay 退款响应 JSON 失败: {e}"
            ));
        }
    };
    let r = &val["alipay_trade_refund_response"];
    if r["code"].as_str() != Some("10000") {
        return UpstreamRefundOutcome::terminal_failed(
            format!("Alipay 退款业务失败: {val}"),
            r["trade_no"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
        );
    }
    let provider_refund_id = r["trade_no"]
        .as_str()
        .or_else(|| r["out_trade_no"].as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if r["refund_status"].as_str() == Some("PROCESSING")
        || r["fund_change"].as_str() == Some("PENDING")
    {
        return UpstreamRefundOutcome::Pending { provider_refund_id };
    }
    UpstreamRefundOutcome::Succeeded { provider_refund_id }
}

async fn execute_wechat_v3_refund(
    state: &CloudState,
    order: &OrderRecord,
    refund_request_id: &str,
    refund_attempt_id: &str,
    reason: &str,
) -> UpstreamRefundOutcome {
    let (Some(api_base), Some(private_key_pem)) = (
        state.wechat_pay_api_base.as_deref(),
        state.wechat_private_key_pem.as_deref(),
    ) else {
        return UpstreamRefundOutcome::transient_failed(
            "未完整配置 WeChat Pay v3 API Base 与商户 RSA 私钥".to_string(),
        );
    };

    let canonical_path = "/v3/refund/domestic/refunds";
    let endpoint = format!("{}{canonical_path}", api_base.trim().trim_end_matches('/'));
    let refundable_cents = if order.refunded_amount_cents > 0
        && order.refunded_amount_cents < order.amount_cents
    {
        order.amount_cents - order.refunded_amount_cents
    } else {
        order.amount_cents
    };
    let mut payload = serde_json::json!({
        "out_trade_no": order.order_id,
        "out_refund_no": refund_request_id,
        "amount": {
            "refund": refundable_cents,
            "total": order.amount_cents,
            "currency": order.currency
        }
    });
    let clean_attempt = refund_attempt_id.trim();
    if !clean_attempt.is_empty() {
        payload["refund_attempt_id"] = serde_json::Value::String(clean_attempt.to_string());
    }
    if !reason.is_empty() {
        payload["reason"] = serde_json::Value::String(reason.to_string());
    }
    if let Some(ref notify_url) = state.wechat_notify_url
        && !notify_url.trim().is_empty()
    {
        payload["notify_url"] = serde_json::Value::String(notify_url.trim().to_string());
    }
    let body_str = payload.to_string();

    let auth_header = match build_wechat_v3_authorization(
        &state.wechat_mch_id,
        &state.wechat_serial_no,
        private_key_pem,
        "POST",
        canonical_path,
        &body_str,
    ) {
        Ok(h) => h,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "构建 WeChat Pay v3 退款 RSA2048 签名头失败: {e}"
            ));
        }
    };

    let client = match reqwest::Client::builder()
        .timeout(StdDuration::from_secs(15))
        .no_proxy()
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "构建 WeChat Pay v3 退款客户端失败: {e}"
            ));
        }
    };

    let resp = match client
        .post(&endpoint)
        .header("Authorization", auth_header)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .body(body_str)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "请求 WeChat Pay v3 退款接口网络失败: {e}"
            ));
        }
    };

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let msg = format!("WeChat Pay v3 退款接口返回 HTTP {status}: {body_text}");
        if status.is_client_error() {
            return UpstreamRefundOutcome::terminal_failed(
                msg,
                Some("http_4xx_cached".to_string()),
            );
        }
        return UpstreamRefundOutcome::transient_failed(msg);
    }

    let val: serde_json::Value = match serde_json::from_str(&body_text) {
        Ok(v) => v,
        Err(e) => {
            return UpstreamRefundOutcome::transient_failed(format!(
                "解析 WeChat Pay v3 退款响应 JSON 失败: {e}"
            ));
        }
    };
    let provider_refund_id = val["refund_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    match val["status"].as_str().unwrap_or("") {
        "SUCCESS" => UpstreamRefundOutcome::Succeeded { provider_refund_id },
        "PROCESSING" => UpstreamRefundOutcome::Pending { provider_refund_id },
        other => UpstreamRefundOutcome::terminal_failed(
            format!("WeChat Pay v3 退款返回非成功状态 `{other}`: {val}"),
            provider_refund_id.or_else(|| Some("sync_failed".to_string())),
        ),
    }
}

// =============================================================================
// Webhook Router & Provider Handlers (ISS-11 & ISS-12)
// =============================================================================

pub async fn provider_webhook(
    State(state): State<CloudState>,
    AxumPath(provider): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, CloudError> {
    let now = Utc::now().timestamp();
    if provider == "alipay" {
        let _ = handle_alipay_webhook(&state, &headers, &body).await?;
        state.metrics.inc_billing_webhooks();
        return Ok((
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            )],
            "success",
        )
            .into_response());
    }

    let resp_json = match provider.as_str() {
        "stripe" => handle_stripe_webhook(&state, &headers, &body, now).await?,
        "wechat" | "wechat_pay" => handle_wechat_v3_webhook(&state, &headers, &body, now).await?,
        "custom-hmac-proxy" | "custom_hmac_proxy" => {
            handle_custom_hmac_proxy_webhook(&state, &headers, &body).await?
        }
        other => {
            return Err(CloudError::BadRequest(format!("不支持的支付通道: {other}")));
        }
    };

    state.metrics.inc_billing_webhooks();
    Ok(Json(resp_json).into_response())
}

fn extract_optional_i64(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<i64>, CloudError> {
    match map.get(key) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| CloudError::BadRequest(format!("回调字段 `{key}` 必须为整数"))),
    }
}

fn parse_optional_decimal_minor_units(raw: Option<&str>) -> Result<Option<i64>, CloudError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let val: f64 = trimmed
        .parse::<f64>()
        .map_err(|_| CloudError::BadRequest(format!("回调金额格式无效: {trimmed}")))?;
    if !val.is_finite() || val < 0.0 {
        return Err(CloudError::BadRequest(format!("回调金额数值无效: {trimmed}")));
    }
    Ok(Some((val * 100.0).round() as i64))
}

async fn settle_order_by_provider(
    state: &CloudState,
    order_id: &str,
    provider_trade_no: Option<&str>,
    expected_amount_cents: Option<i64>,
    expected_currency: Option<&str>,
) -> Result<&'static str, CloudError> {
    let settled = if let Some(pg) = &state.pg_store {
        pg.apply_paid_order_settlement_verified(
            order_id,
            provider_trade_no,
            expected_amount_cents,
            expected_currency,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let s = billing::apply_paid_order_settlement_verified(
            &tx,
            order_id,
            provider_trade_no,
            expected_amount_cents,
            expected_currency,
        )?;
        tx.commit()?;
        s
    };
    let action = if settled { "paid" } else { "idempotent_paid" };
    tracing::info!(
        order_id = %order_id,
        action = action,
        "billing.provider.settled"
    );
    Ok(action)
}

#[allow(clippy::too_many_arguments)]
async fn record_refund_by_provider(
    state: &CloudState,
    order_id: &str,
    refund_event_key: &str,
    refund_amount_cents: Option<i64>,
    is_cumulative: bool,
    refund_request_id: Option<&str>,
    refund_provider_id: Option<&str>,
) -> Result<&'static str, CloudError> {
    let action = if let Some(pg) = &state.pg_store {
        pg.record_partial_or_full_refund(
            order_id,
            refund_event_key,
            refund_amount_cents,
            is_cumulative,
            refund_request_id,
            refund_provider_id,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let action = billing::record_partial_or_full_refund(
            &tx,
            order_id,
            refund_event_key,
            refund_amount_cents,
            is_cumulative,
            refund_request_id,
            refund_provider_id,
        )?;
        tx.commit()?;
        action
    };
    tracing::info!(
        order_id = %order_id,
        action = action,
        is_cumulative = is_cumulative,
        "billing.provider.refund_recorded"
    );
    Ok(action)
}

async fn finalize_refund_by_provider(
    state: &CloudState,
    order_id: &str,
    refund_request_id: Option<&str>,
    refund_channel_status: Option<&str>,
    refund_provider_id: Option<&str>,
) -> Result<&'static str, CloudError> {
    let refunded = if let Some(pg) = &state.pg_store {
        pg.apply_order_refund_with_channel(
            order_id,
            refund_request_id,
            refund_channel_status,
            refund_provider_id,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let r = billing::apply_order_refund_with_channel(
            &tx,
            order_id,
            refund_request_id,
            refund_channel_status,
            refund_provider_id,
        )?;
        tx.commit()?;
        r
    };
    let action = if refunded {
        "refunded"
    } else {
        "already_refunded"
    };
    tracing::info!(
        order_id = %order_id,
        action = action,
        "billing.provider.refund_finalized"
    );
    Ok(action)
}

async fn revert_failed_refund_pending(
    state: &CloudState,
    order_id: &str,
    channel_status: &str,
    refund_provider_id: Option<&str>,
    refund_attempt_id: Option<&str>,
) -> Result<bool, CloudError> {
    let reverted = if let Some(pg) = &state.pg_store {
        pg.revert_failed_refund_pending(
            order_id,
            channel_status,
            refund_provider_id,
            refund_attempt_id,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let r = billing::revert_failed_refund_pending(
            &tx,
            order_id,
            channel_status,
            refund_provider_id,
            refund_attempt_id,
        )?;
        tx.commit()?;
        r
    };
    tracing::info!(
        order_id = %order_id,
        channel_status = %channel_status,
        reverted = reverted,
        "billing.provider.refund_failed_reverted"
    );
    Ok(reverted)
}

async fn lookup_order_id_by_ref(
    state: &CloudState,
    trade_no: Option<&str>,
    refund_request_id: Option<&str>,
    refund_provider_id: Option<&str>,
) -> Result<Option<String>, CloudError> {
    if let Some(pg) = &state.pg_store {
        pg.find_order_id_by_provider_ref(trade_no, refund_request_id, refund_provider_id)
            .await
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        billing::find_order_id_by_provider_ref(
            &conn,
            trade_no,
            refund_request_id,
            refund_provider_id,
        )
    }
}

async fn handle_stripe_webhook(
    state: &CloudState,
    headers: &HeaderMap,
    body: &[u8],
    now: i64,
) -> Result<serde_json::Value, CloudError> {
    let secret = state
        .stripe_webhook_secret
        .as_deref()
        .unwrap_or(&state.billing_hmac_secret);
    verify_stripe_header(secret, headers, body, now)?;

    let val: serde_json::Value = serde_json::from_slice(body)?;
    let Some(root) = val.as_object() else {
        return Err(CloudError::BadRequest(
            "Stripe 回调必须为标准 Event JSON 对象".to_string(),
        ));
    };

    // Explicitly reject legacy flat payloads (`{"event_type": ..., "order_id": ...}`).
    let event_type = root
        .get("type")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CloudError::BadRequest(
                "Stripe 回调缺少顶层 type 字段（已拒绝旧版扁平 event_type/order_id 载荷）"
                    .to_string(),
            )
        })?;
    let event_id = root
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let obj = root
        .get("data")
        .and_then(|d| d.get("object"))
        .and_then(|o| o.as_object())
        .ok_or_else(|| {
            CloudError::BadRequest(
                "Stripe 回调缺少标准嵌套 data.object 对象（已拒绝扁平载荷）".to_string(),
            )
        })?;

    let extract_str = |map: &serde_json::Map<String, serde_json::Value>, key: &str| {
        map.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let metadata_order_id = obj
        .get("metadata")
        .and_then(|m| m.as_object())
        .and_then(|m| extract_str(m, "order_id"));
    let metadata_refund_attempt_id = obj
        .get("metadata")
        .and_then(|m| m.as_object())
        .and_then(|m| extract_str(m, "refund_attempt_id"));
    let client_ref_order_id = extract_str(obj, "client_reference_id");

    match event_type {
        "checkout.session.completed" => {
            let payment_status = extract_str(obj, "payment_status").ok_or_else(|| {
                CloudError::BadRequest(
                    "Stripe checkout.session.completed 缺少 data.object.payment_status".to_string(),
                )
            })?;
            let order_id = metadata_order_id.or(client_ref_order_id);
            if payment_status != "paid" {
                return Ok(serde_json::json!({
                    "ok": true,
                    "provider": "stripe",
                    "event_type": event_type,
                    "order_id": order_id,
                    "payment_status": payment_status,
                    "action": "ignored_unpaid",
                    "activated": false
                }));
            }
            let order_id = order_id.ok_or_else(|| {
                CloudError::BadRequest(
                    "Stripe checkout.session.completed 缺少 metadata.order_id 或 client_reference_id"
                        .to_string(),
                )
            })?;
            let trade_no = extract_stripe_trade_no(obj);
            let expected_amount = extract_optional_i64(obj, "amount_total")?;
            let expected_currency = extract_str(obj, "currency");
            let action = settle_order_by_provider(
                state,
                &order_id,
                trade_no.as_deref(),
                expected_amount,
                expected_currency.as_deref(),
            )
            .await?;
            Ok(serde_json::json!({
                "ok": true,
                "provider": "stripe",
                "event_type": event_type,
                "order_id": order_id,
                "provider_trade_no": trade_no,
                "action": action,
                "activated": action == "paid"
            }))
        }
        "checkout.session.async_payment_succeeded" => {
            let order_id = metadata_order_id.or(client_ref_order_id).ok_or_else(|| {
                CloudError::BadRequest(
                    "Stripe checkout.session.async_payment_succeeded 缺少 metadata.order_id 或 client_reference_id"
                        .to_string(),
                )
            })?;
            let trade_no = extract_stripe_trade_no(obj);
            let expected_amount = extract_optional_i64(obj, "amount_total")?;
            let expected_currency = extract_str(obj, "currency");
            let action = settle_order_by_provider(
                state,
                &order_id,
                trade_no.as_deref(),
                expected_amount,
                expected_currency.as_deref(),
            )
            .await?;
            Ok(serde_json::json!({
                "ok": true,
                "provider": "stripe",
                "event_type": event_type,
                "order_id": order_id,
                "provider_trade_no": trade_no,
                "action": action,
                "activated": action == "paid"
            }))
        }
        "charge.refunded" => {
            let amount_refunded = extract_optional_i64(obj, "amount_refunded")?;
            let refunded_flag = obj.get("refunded").and_then(|v| v.as_bool());
            if amount_refunded == Some(0) || (amount_refunded.is_none() && refunded_flag == Some(false)) {
                return Ok(serde_json::json!({
                    "ok": true,
                    "provider": "stripe",
                    "event_type": event_type,
                    "action": "ignored_not_refunded"
                }));
            }
            let trade_no = extract_stripe_trade_no(obj);
            let refund_id = obj
                .get("refunds")
                .and_then(|r| r.get("data"))
                .and_then(|d| d.as_array())
                .and_then(|arr| arr.first())
                .and_then(|first| first.get("id"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .or_else(|| extract_str(obj, "id"));
            let order_id = match metadata_order_id {
                Some(id) => id,
                None => lookup_order_id_by_ref(
                    state,
                    trade_no.as_deref(),
                    None,
                    refund_id.as_deref(),
                )
                .await?
                .ok_or_else(|| {
                    CloudError::BadRequest(
                        "Stripe charge.refunded 无法定位关联订单（缺少 metadata.order_id 且未匹配 payment_intent）"
                            .to_string(),
                    )
                })?,
            };
            // R-11: Record any itemized succeeded refunds included in `charge.refunds.data`
            // under canonical `stripe_ref:{rid}` keys first so subsequent `refund.updated`
            // events deduplicate cleanly and never double-count.
            let mut itemized_action: Option<&'static str> = None;
            if let Some(items) = obj
                .get("refunds")
                .and_then(|r| r.get("data"))
                .and_then(|d| d.as_array())
            {
                for item in items {
                    let rid = item
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let r_amt = item
                        .get("amount")
                        .and_then(|v| v.as_i64())
                        .filter(|a| *a > 0);
                    let r_status = item
                        .get("status")
                        .and_then(|v| v.as_str())
                        .map(str::trim);
                    if let (Some(rid), Some(r_amt)) = (rid, r_amt)
                        && (r_status.is_none() || r_status == Some("succeeded"))
                    {
                        let act = record_refund_by_provider(
                            state,
                            &order_id,
                            &format!("stripe_ref:{rid}"),
                            Some(r_amt),
                            false,
                            None,
                            Some(rid),
                        )
                        .await?;
                        if act == "refunded" {
                            itemized_action = Some("refunded");
                        } else if itemized_action.is_none() {
                            itemized_action = Some(act);
                        }
                    }
                }
            }

            let base_key = if let Some(ref eid) = event_id {
                format!("stripe_evt:{eid}")
            } else {
                format!(
                    "stripe_ch:{order_id}:{}:{}",
                    refund_id.as_deref().unwrap_or("none"),
                    amount_refunded.unwrap_or(-1)
                )
            };
            let event_key = format!("stripe_cum:{base_key}");
            let cum_action = record_refund_by_provider(
                state,
                &order_id,
                &event_key,
                amount_refunded,
                true,
                None,
                refund_id.as_deref(),
            )
            .await?;
            let action = if cum_action == "already_refunded" && itemized_action == Some("refunded")
            {
                "refunded"
            } else if cum_action == "duplicate_partial_refund"
                && itemized_action == Some("partially_refunded")
            {
                "partially_refunded"
            } else {
                cum_action
            };
            Ok(serde_json::json!({
                "ok": true,
                "provider": "stripe",
                "event_type": event_type,
                "order_id": order_id,
                "refund_provider_id": refund_id,
                "action": action
            }))
        }
        "refund.updated" => {
            let ref_status = extract_str(obj, "status").unwrap_or_default();
            let refund_id = extract_str(obj, "id");
            let payment_intent = extract_str(obj, "payment_intent");
            if matches!(ref_status.as_str(), "failed" | "canceled") {
                let order_id = match metadata_order_id {
                    Some(id) => id,
                    None => lookup_order_id_by_ref(
                        state,
                        payment_intent.as_deref(),
                        None,
                        refund_id.as_deref(),
                    )
                    .await?
                    .ok_or_else(|| {
                        CloudError::BadRequest(
                            "Stripe refund.updated 无法定位关联订单".to_string(),
                        )
                    })?,
                };
                let reverted = revert_failed_refund_pending(
                    state,
                    &order_id,
                    &ref_status,
                    refund_id.as_deref(),
                    metadata_refund_attempt_id.as_deref(),
                )
                .await?;
                return Ok(serde_json::json!({
                    "ok": true,
                    "provider": "stripe",
                    "event_type": event_type,
                    "order_id": order_id,
                    "refund_provider_id": refund_id,
                    "refund_status": ref_status,
                    "reverted": reverted,
                    "action": "refund_failed_reverted"
                }));
            }
            if ref_status != "succeeded" {
                return Ok(serde_json::json!({
                    "ok": true,
                    "provider": "stripe",
                    "event_type": event_type,
                    "refund_status": ref_status,
                    "action": "ignored_refund_status"
                }));
            }
            let refund_amount = extract_optional_i64(obj, "amount")?;
            let order_id = match metadata_order_id {
                Some(id) => id,
                None => lookup_order_id_by_ref(
                    state,
                    payment_intent.as_deref(),
                    None,
                    refund_id.as_deref(),
                )
                .await?
                .ok_or_else(|| {
                    CloudError::BadRequest(
                        "Stripe refund.updated 无法定位关联订单".to_string(),
                    )
                })?,
            };
            let event_key = if let Some(ref rid) = refund_id {
                format!("stripe_ref:{rid}")
            } else if let Some(ref eid) = event_id {
                format!("stripe_ref_evt:{eid}")
            } else {
                format!("stripe_ref:{order_id}:{}", refund_amount.unwrap_or(-1))
            };
            let action = record_refund_by_provider(
                state,
                &order_id,
                &event_key,
                refund_amount,
                false,
                None,
                refund_id.as_deref(),
            )
            .await?;
            Ok(serde_json::json!({
                "ok": true,
                "provider": "stripe",
                "event_type": event_type,
                "order_id": order_id,
                "refund_provider_id": refund_id,
                "action": action
            }))
        }
        _ => Ok(serde_json::json!({
            "ok": true,
            "provider": "stripe",
            "event_type": event_type,
            "action": "ignored"
        })),
    }
}

fn extract_stripe_trade_no(obj: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    obj.get("payment_intent")
        .and_then(|v| {
            v.as_str()
                .or_else(|| v.as_object().and_then(|o| o.get("id")).and_then(|s| s.as_str()))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            obj.get("id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

async fn handle_alipay_webhook(
    state: &CloudState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<serde_json::Value, CloudError> {
    let ct = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.contains("application/json") || headers.contains_key("X-Alipay-Signature") {
        return Err(CloudError::Unauthorized(
            "官方支付宝异步通知仅接受 application/x-www-form-urlencoded RSA2 签名（自定义 HMAC 代理请使用 /v1/billing/webhook/custom-hmac-proxy）"
                .to_string(),
        ));
    }

    let params = parse_form_urlencoded(body)?;
    let sign_type = params.get("sign_type").map(String::as_str).unwrap_or("");
    let sign = params.get("sign").map(String::as_str).unwrap_or("").trim();
    if sign_type != "RSA2" || sign.is_empty() {
        return Err(CloudError::Unauthorized(
            "支付宝异步通知必须使用 sign_type=RSA2 且提供非空 sign".to_string(),
        ));
    }

    let public_key_pem = state
        .alipay_public_key_pem
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            CloudError::Unauthorized("服务端未配置 WPMMCC_ALIPAY_PUBLIC_KEY_PEM，拒绝验签".to_string())
        })?;

    let sign_content = alipay_notify_sign_content(&params);
    rsa_sha256_verify_b64(public_key_pem, sign_content.as_bytes(), sign)?;

    // S-01: Verify merchant app_id matches configured Alipay app_id.
    if let Some(raw_app_id) = params.get("app_id")
        && raw_app_id.trim() != state.alipay_app_id.trim()
    {
        return Err(CloudError::BadRequest(format!(
            "支付宝回调 app_id 与商户配置不匹配: 回调={}",
            raw_app_id.trim()
        )));
    }

    let out_trade_no = params
        .get("out_trade_no")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::BadRequest("支付宝通知缺少 out_trade_no".to_string()))?;
    let trade_no = params
        .get("trade_no")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let trade_status = params
        .get("trade_status")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::BadRequest("支付宝通知缺少 trade_status".to_string()))?;

    let refund_fee_fen = parse_optional_decimal_minor_units(
        params.get("refund_fee").map(String::as_str),
    )?;
    let out_biz_no = params
        .get("out_biz_no")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let notify_id = params
        .get("notify_id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    match trade_status {
        "TRADE_SUCCESS" | "TRADE_FINISHED" => {
            if let Some(refund_fen) = refund_fee_fen
                && refund_fen > 0
            {
                let event_key = if let Some(biz) = out_biz_no {
                    format!("alipay_ref:{out_trade_no}:{biz}")
                } else if let Some(nid) = notify_id {
                    format!("alipay_notify:{out_trade_no}:{nid}")
                } else {
                    format!(
                        "alipay_ref:{out_trade_no}:{}:{refund_fen}",
                        trade_no.unwrap_or("none")
                    )
                };
                let action = record_refund_by_provider(
                    state,
                    out_trade_no,
                    &event_key,
                    Some(refund_fen),
                    false,
                    out_biz_no,
                    trade_no,
                )
                .await?;
                return Ok(serde_json::json!({
                    "ok": true,
                    "code": "SUCCESS",
                    "alipay_ack": "success",
                    "provider": "alipay",
                    "order_id": out_trade_no,
                    "provider_trade_no": trade_no,
                    "trade_status": trade_status,
                    "action": action
                }));
            }
            let total_amount_fen = parse_optional_decimal_minor_units(
                params.get("total_amount").map(String::as_str),
            )?;
            let action = settle_order_by_provider(
                state,
                out_trade_no,
                trade_no,
                total_amount_fen,
                Some("CNY"),
            )
            .await?;
            Ok(serde_json::json!({
                "ok": true,
                "code": "SUCCESS",
                "alipay_ack": "success",
                "provider": "alipay",
                "order_id": out_trade_no,
                "provider_trade_no": trade_no,
                "trade_status": trade_status,
                "action": action
            }))
        }
        "TRADE_CLOSED" => {
            if let Some(refund_fen) = refund_fee_fen
                && refund_fen > 0
            {
                let event_key = if let Some(biz) = out_biz_no {
                    format!("alipay_ref:{out_trade_no}:{biz}")
                } else if let Some(nid) = notify_id {
                    format!("alipay_notify:{out_trade_no}:{nid}")
                } else {
                    format!(
                        "alipay_ref:{out_trade_no}:{}:{refund_fen}",
                        trade_no.unwrap_or("none")
                    )
                };
                let action = record_refund_by_provider(
                    state,
                    out_trade_no,
                    &event_key,
                    Some(refund_fen),
                    false,
                    out_biz_no,
                    trade_no,
                )
                .await?;
                Ok(serde_json::json!({
                    "ok": true,
                    "code": "SUCCESS",
                    "alipay_ack": "success",
                    "provider": "alipay",
                    "order_id": out_trade_no,
                    "provider_trade_no": trade_no,
                    "trade_status": trade_status,
                    "action": action
                }))
            } else {
                Ok(serde_json::json!({
                    "ok": true,
                    "code": "SUCCESS",
                    "alipay_ack": "success",
                    "provider": "alipay",
                    "order_id": out_trade_no,
                    "trade_status": trade_status,
                    "action": "ignored_status"
                }))
            }
        }
        _ => Ok(serde_json::json!({
            "ok": true,
            "code": "SUCCESS",
            "alipay_ack": "success",
            "provider": "alipay",
            "order_id": out_trade_no,
            "trade_status": trade_status,
            "action": "ignored_status"
        })),
    }
}

async fn handle_wechat_v3_webhook(
    state: &CloudState,
    headers: &HeaderMap,
    body: &[u8],
    now: i64,
) -> Result<serde_json::Value, CloudError> {
    if headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("WECHATPAY2-HMAC-SHA256"))
    {
        return Err(CloudError::Unauthorized(
            "官方微信支付 v3 回调拒绝自定义 WECHATPAY2-HMAC-SHA256，请使用 RSA2048 平台验签"
                .to_string(),
        ));
    }

    let ts_str = headers
        .get("Wechatpay-Timestamp")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::Unauthorized("缺少 Wechatpay-Timestamp 头".to_string()))?;
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| CloudError::Unauthorized("Wechatpay-Timestamp 格式无效".to_string()))?;
    if (now - ts).abs() > MAX_REPLAY_SKEW_SECS {
        return Err(CloudError::Unauthorized(
            "微信支付 v3 回调时间戳超出 5 分钟防重放窗口".to_string(),
        ));
    }
    let nonce = headers
        .get("Wechatpay-Nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::Unauthorized("缺少 Wechatpay-Nonce 头".to_string()))?;
    let sig = headers
        .get("Wechatpay-Signature")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::Unauthorized("缺少 Wechatpay-Signature 头".to_string()))?;
    let serial = headers
        .get("Wechatpay-Serial")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::Unauthorized("缺少 Wechatpay-Serial 头".to_string()))?;

    let resolved_pem = match state.wechat_cert_store.resolve_pem_for_serial(serial, now) {
        Ok(Some(pem)) => pem,
        Ok(None) => {
            if let Some(ref expected_serial) = state.wechat_platform_serial_no
                && serial != expected_serial.trim()
            {
                state.metrics.inc_wechat_cert_unknown_serial();
                return Err(CloudError::Unauthorized(format!(
                    "微信支付平台证书序列号 Wechatpay-Serial 不匹配: {serial}"
                )));
            }
            state
                .wechat_platform_public_key_pem
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    CloudError::Unauthorized(
                        "服务端未配置 WPMMCC_WECHAT_PLATFORM_PUBLIC_KEY_PEM，拒绝微信支付回调"
                            .to_string(),
                    )
                })?
                .to_string()
        }
        Err(err) => {
            state.metrics.inc_wechat_cert_unknown_serial();
            return Err(err);
        }
    };

    let mut message = format!("{ts_str}\n{nonce}\n").into_bytes();
    message.extend_from_slice(body);
    message.push(b'\n');
    rsa_sha256_verify_b64(&resolved_pem, &message, sig)?;

    let envelope: WechatV3Envelope = serde_json::from_slice(body).map_err(|_| {
        CloudError::BadRequest(
            "WeChat Pay v3 回调必须为标准加密 resource 信封（已拒绝明文扁平载荷）".to_string(),
        )
    })?;
    if envelope.resource.algorithm != "AEAD_AES_256_GCM" {
        return Err(CloudError::BadRequest(format!(
            "WeChat Pay v3 仅支持 AEAD_AES_256_GCM 加密算法，收到: {}",
            envelope.resource.algorithm
        )));
    }

    let api_v3_key = state
        .wechat_api_v3_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CloudError::Unauthorized("服务端未配置 WPMMCC_WECHAT_API_V3_KEY".to_string())
        })?;
    let decrypted = wechat_aead_aes_256_gcm_decrypt(
        api_v3_key,
        &envelope.resource.nonce,
        envelope.resource.associated_data.as_deref().unwrap_or(""),
        &envelope.resource.ciphertext,
    )?;
    let resource_val: serde_json::Value = serde_json::from_slice(&decrypted)
        .map_err(|e| CloudError::BadRequest(format!("解析微信解密 resource JSON 失败: {e}")))?;

    // S-01: Verify merchant mchid and appid whenever present in decrypted resource.
    if let Some(mchid) = resource_val.get("mchid").and_then(|v| v.as_str())
        && mchid.trim() != state.wechat_mch_id.trim()
    {
        return Err(CloudError::BadRequest(format!(
            "微信支付回调 mchid 与商户配置不匹配: 回调={}",
            mchid.trim()
        )));
    }
    if let Some(appid) = resource_val.get("appid").and_then(|v| v.as_str())
        && appid.trim() != state.wechat_app_id.trim()
    {
        return Err(CloudError::BadRequest(format!(
            "微信支付回调 appid 与商户配置不匹配: 回调={}",
            appid.trim()
        )));
    }

    match envelope.event_type.as_str() {
        "TRANSACTION.SUCCESS" => {
            let trade_state = resource_val["trade_state"].as_str().unwrap_or("");
            if trade_state != "SUCCESS" {
                return Ok(serde_json::json!({
                    "ok": true,
                    "code": "SUCCESS",
                    "message": "成功",
                    "provider": "wechat_pay",
                    "event_type": envelope.event_type,
                    "trade_state": trade_state,
                    "action": "ignored_trade_state"
                }));
            }
            let out_trade_no = resource_val["out_trade_no"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CloudError::BadRequest("微信解密支付通知缺少 out_trade_no".to_string())
                })?;
            let transaction_id = resource_val["transaction_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let (expected_amount, expected_currency) = if let Some(amt_obj) =
                resource_val.get("amount").and_then(|a| a.as_object())
            {
                let total = extract_optional_i64(amt_obj, "total")?;
                let cur = amt_obj
                    .get("currency")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or(Some("CNY"));
                (total, cur)
            } else {
                (None, Some("CNY"))
            };
            let action = settle_order_by_provider(
                state,
                out_trade_no,
                transaction_id,
                expected_amount,
                expected_currency,
            )
            .await?;
            Ok(serde_json::json!({
                "ok": true,
                "code": "SUCCESS",
                "message": "成功",
                "provider": "wechat_pay",
                "event_type": envelope.event_type,
                "order_id": out_trade_no,
                "provider_trade_no": transaction_id,
                "action": action
            }))
        }
        "REFUND.SUCCESS" => {
            let refund_status = resource_val["refund_status"].as_str().unwrap_or("");
            if refund_status != "SUCCESS" {
                return Ok(serde_json::json!({
                    "ok": true,
                    "code": "SUCCESS",
                    "message": "成功",
                    "provider": "wechat_pay",
                    "event_type": envelope.event_type,
                    "refund_status": refund_status,
                    "action": "ignored_refund_status"
                }));
            }
            let out_refund_no = resource_val["out_refund_no"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let transaction_id = resource_val["transaction_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let refund_id = resource_val["refund_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let refund_amount = if let Some(amt_obj) =
                resource_val.get("amount").and_then(|a| a.as_object())
            {
                extract_optional_i64(amt_obj, "refund")?
            } else {
                None
            };
            let order_id = match resource_val["out_trade_no"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(id) => id.to_string(),
                None => lookup_order_id_by_ref(state, transaction_id, out_refund_no, refund_id)
                    .await?
                    .ok_or_else(|| {
                        CloudError::BadRequest("微信解密退款通知无法定位关联订单".to_string())
                    })?,
            };
            let event_key = if let Some(rid) = refund_id {
                format!("wx_ref:{rid}")
            } else if let Some(orn) = out_refund_no {
                format!("wx_out_ref:{orn}")
            } else {
                format!("wx_ref:{order_id}:{}", refund_amount.unwrap_or(-1))
            };
            let action = record_refund_by_provider(
                state,
                &order_id,
                &event_key,
                refund_amount,
                false,
                out_refund_no,
                refund_id,
            )
            .await?;
            Ok(serde_json::json!({
                "ok": true,
                "code": "SUCCESS",
                "message": "成功",
                "provider": "wechat_pay",
                "event_type": envelope.event_type,
                "order_id": order_id,
                "refund_provider_id": refund_id,
                "action": action
            }))
        }
        "REFUND.ABNORMAL" | "REFUND.CLOSED" => {
            let out_refund_no = resource_val["out_refund_no"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let transaction_id = resource_val["transaction_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let refund_id = resource_val["refund_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let refund_attempt_id = resource_val
                .get("refund_attempt_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let order_id = match resource_val["out_trade_no"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(id) => id.to_string(),
                None => lookup_order_id_by_ref(state, transaction_id, out_refund_no, refund_id)
                    .await?
                    .ok_or_else(|| {
                        CloudError::BadRequest("微信解密退款异常通知无法定位关联订单".to_string())
                    })?,
            };
            let chan_status = if envelope.event_type == "REFUND.CLOSED" {
                "canceled"
            } else {
                "failed"
            };
            let reverted = revert_failed_refund_pending(
                state,
                &order_id,
                chan_status,
                refund_id,
                refund_attempt_id,
            )
            .await?;
            Ok(serde_json::json!({
                "ok": true,
                "code": "SUCCESS",
                "message": "成功",
                "provider": "wechat_pay",
                "event_type": envelope.event_type,
                "order_id": order_id,
                "refund_provider_id": refund_id,
                "reverted": reverted,
                "action": "refund_failed_reverted"
            }))
        }
        other => Ok(serde_json::json!({
            "ok": true,
            "code": "SUCCESS",
            "message": "成功",
            "provider": "wechat_pay",
            "event_type": other,
            "action": "ignored"
        })),
    }
}

async fn handle_custom_hmac_proxy_webhook(
    state: &CloudState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<serde_json::Value, CloudError> {
    if state.billing_hmac_secret.trim().is_empty() {
        return Err(CloudError::Unauthorized(
            "服务端未配置有效的支付回调密钥".to_string(),
        ));
    }
    let sig = headers
        .get("X-Proxy-Signature")
        .or_else(|| headers.get("X-Billing-Signature"))
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            CloudError::Unauthorized("缺少 X-Proxy-Signature 或 X-Billing-Signature 头".to_string())
        })?;
    let expected_hex = hmac_sha256_hex(state.billing_hmac_secret.as_bytes(), body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, state.billing_hmac_secret.as_bytes());
    let expected_b64 = B64.encode(hmac::sign(&key, body).as_ref());
    if !constant_time_eq_ascii(sig, &expected_hex) && !constant_time_eq_ascii(sig, &expected_b64) {
        return Err(CloudError::Unauthorized(
            "自定义 HMAC 代理回调验签失败".to_string(),
        ));
    }

    let payload: CustomHmacProxyPayload = serde_json::from_slice(body)?;
    let event = payload
        .event_type
        .as_deref()
        .unwrap_or("payment.succeeded")
        .trim();
    let is_refund = matches!(
        event,
        "charge.refunded" | "TRADE_CLOSED" | "REFUND.SUCCESS" | "payment.refunded"
    );

    let action = if is_refund {
        finalize_refund_by_provider(
            state,
            &payload.order_id,
            None,
            Some("succeeded"),
            payload.refund_provider_id.as_deref(),
        )
        .await?
    } else {
        settle_order_by_provider(
            state,
            &payload.order_id,
            payload.provider_trade_no.as_deref(),
            None,
            None,
        )
        .await?
    };

    Ok(serde_json::json!({
        "ok": true,
        "provider": "custom_hmac_proxy",
        "order_id": payload.order_id,
        "action": action
    }))
}

fn verify_stripe_header(
    secret: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: i64,
) -> Result<(), CloudError> {
    if secret.trim().is_empty() {
        return Err(CloudError::Unauthorized(
            "服务端未配置有效的 Stripe Webhook 密钥".to_string(),
        ));
    }
    let raw = headers
        .get("Stripe-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 Stripe-Signature 头".to_string()))?;

    let mut ts_opt: Option<i64> = None;
    let mut sigs: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        if k == "t" {
            ts_opt = v.parse::<i64>().ok();
        } else if k == "v1" {
            sigs.push(v.to_ascii_lowercase());
        }
    }

    let ts = ts_opt
        .ok_or_else(|| CloudError::Unauthorized("Stripe-Signature 缺少时间戳 t".to_string()))?;
    if (now - ts).abs() > MAX_REPLAY_SKEW_SECS {
        return Err(CloudError::Unauthorized(
            "Stripe 回调时间戳超出 5 分钟防重放窗口".to_string(),
        ));
    }

    let mut signed_payload = format!("{ts}.").into_bytes();
    signed_payload.extend_from_slice(body);
    let expected = hmac_sha256_hex(secret.as_bytes(), &signed_payload);
    if !sigs.iter().any(|s| constant_time_eq_ascii(s, &expected)) {
        return Err(CloudError::Unauthorized(
            "Stripe-Signature HMAC-SHA256 验签失败".to_string(),
        ));
    }
    Ok(())
}

fn constant_time_eq_ascii(a: &str, b: &str) -> bool {
    let ab = a.trim().as_bytes();
    let bb = b.trim().as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
pub(crate) mod test_keys {
    pub const MERCHANT_PKCS8_PRIV: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDDuI56MlD5GX9m
kjEV5AD/+vufWa9bUD2rgYssPemdTwbd7iG4EphuUkK0PESAOXlpjY+1zxVUvuDC
KdfR2GY0NmbctWF4PCmKFTlrpGEO1/aReWw5sMHVQ0LzSvq6Bt+2wmAt9w3/YF5b
NjOPuSrJ2QKWswKO6dbzN1Mo9d/2COFMXLRtw0bSp4f0IyvroB70YU1UaB8SH6Vc
GucJ1dUDvn2A6q5PUim5Z3VHRMgboVWlIegcR3AdIIbUFA4yHmS6u6aYuXHekQtv
xYhMOFJYpjLm1bkL32ZIKZMNodhPu0UCSkHF61Vpa8mYnQ5nd72cjTRbrfToKCHw
JKh2b07LAgMBAAECggEAISRL0ApcJso4BgzkTfIlbzM3T4T2yi4cu0F86Rl0ySP8
JDFyOULA2BGK5Q09hj71PbfwaVdvI8IMuiQuvQR5TgcWRPJb1mnNmOm+JumXW9Wb
FYgrmNtC/1Nb72m3ai/GyyI/+hiXILLXV3empIQ06CgcpZsbaErVkKrCJLH54iXT
/DYRXolC3xgZpGTEAy3vyOTRIBj/vP88R6dPr7saNw7mKS8+sNg4j+6EEUofMwgG
l3re2YJA4JdilMYQztJy14ydMpB6yshuCF4wsXYV9RJtavcWBVexW2LiC5fVy9Rt
H1hWoVifPZw6/fYKRl5PGzJvh7VUwg9fQZsbQgRanQKBgQDi4AdpVzha2/o4kZDj
9x0duD0gQGsaRLbDH6pQnkWf6dV6h9xP9fZY7GVOh9xE2RxuwNz7xgstCgLwsJur
TKbosUoIQuBI15td3Yg+3Sgn1JjG42KBdQPjA1pmzaotHn8iCiGx0OKr4/emcFBR
TZqPhvUyN+lp518Ph4CC3ZfnvQKBgQDc2K7+DJjkRg424v6ZqgaHgfR+WXqGgPZM
HETdieQzQIYZ9V4Ml9RcaAlt7eXgoAVpj8tMuvjb85wcpVpKuTFdYRTGTAdVrmg0
YwZq5wL8BKM3RTezjFhOtLgp8Y+rA/hITJDsd9kd03uTEZOoFoRkEF4rxkxhliY/
tCt63bKVJwKBgBpPQIzGwJJI0EufFd5Z2daIdw42ajUxosAd+/I9aHWS+F6tQq9D
Jr5JK7ZfqvuQ8esmEnpgDQu8DXs7/9Ftoi154cvzdW79EddgyVwA6Zc04EKwO8wn
dbvtt54UW5e/4Z5g7mdggejNFvsGK0pCZZofXG/ma/sMCcoTPKPwbp1BAoGATA5r
pZ5dATCHMKvYFr+RZBWDSAg0xCGhsPCDXvBgIK52AHaaHygiwHgr1yn44vT5KDOX
RiOWFNm+x7bCc713nLsUVn5UgFOCG5iG20YXpwdJ1n0GA9Wvi9t9GSTR34mMdgm4
V1em9Dii9DE3csneaj+gzt6J64m0PngkCTpUiD0CgYEAkamkCce1BS92JJH0bqPx
c+JTden3/Y4lkQcGYdcsJQMKXHqv7FzYc+dcGsAnMudk62qcs4s1ZF/F3NidJjEg
1e9bO+xlfDSEu1ZYrPPxw+XECF7TTsqBYZ6hdPTv/r63yB3bJaqBRykFqsnb/y9u
gFyRbOy/r3HJQJ/I9DL/kVE=
-----END PRIVATE KEY-----";

    pub const MERCHANT_PKCS1_PRIV: &str = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAw7iOejJQ+Rl/ZpIxFeQA//r7n1mvW1A9q4GLLD3pnU8G3e4h
uBKYblJCtDxEgDl5aY2Ptc8VVL7gwinX0dhmNDZm3LVheDwpihU5a6RhDtf2kXls
ObDB1UNC80r6ugbftsJgLfcN/2BeWzYzj7kqydkClrMCjunW8zdTKPXf9gjhTFy0
bcNG0qeH9CMr66Ae9GFNVGgfEh+lXBrnCdXVA759gOquT1IpuWd1R0TIG6FVpSHo
HEdwHSCG1BQOMh5kurummLlx3pELb8WITDhSWKYy5tW5C99mSCmTDaHYT7tFAkpB
xetVaWvJmJ0OZ3e9nI00W6306Cgh8CSodm9OywIDAQABAoIBACEkS9AKXCbKOAYM
5E3yJW8zN0+E9souHLtBfOkZdMkj/CQxcjlCwNgRiuUNPYY+9T238GlXbyPCDLok
Lr0EeU4HFkTyW9ZpzZjpvibpl1vVmxWIK5jbQv9TW+9pt2ovxssiP/oYlyCy11d3
pqSENOgoHKWbG2hK1ZCqwiSx+eIl0/w2EV6JQt8YGaRkxAMt78jk0SAY/7z/PEen
T6+7GjcO5ikvPrDYOI/uhBFKHzMIBpd63tmCQOCXYpTGEM7ScteMnTKQesrIbghe
MLF2FfUSbWr3FgVXsVti4guX1cvUbR9YVqFYnz2cOv32CkZeTxsyb4e1VMIPX0Gb
G0IEWp0CgYEA4uAHaVc4Wtv6OJGQ4/cdHbg9IEBrGkS2wx+qUJ5Fn+nVeofcT/X2
WOxlTofcRNkcbsDc+8YLLQoC8LCbq0ym6LFKCELgSNebXd2IPt0oJ9SYxuNigXUD
4wNaZs2qLR5/IgohsdDiq+P3pnBQUU2aj4b1MjfpaedfD4eAgt2X570CgYEA3Niu
/gyY5EYONuL+maoGh4H0fll6hoD2TBxE3YnkM0CGGfVeDJfUXGgJbe3l4KAFaY/L
TLr42/OcHKVaSrkxXWEUxkwHVa5oNGMGaucC/ASjN0U3s4xYTrS4KfGPqwP4SEyQ
7HfZHdN7kxGTqBaEZBBeK8ZMYZYmP7Qret2ylScCgYAaT0CMxsCSSNBLnxXeWdnW
iHcONmo1MaLAHfvyPWh1kvherUKvQya+SSu2X6r7kPHrJhJ6YA0LvA17O//RbaIt
eeHL83Vu/RHXYMlcAOmXNOBCsDvMJ3W77beeFFuXv+GeYO5nYIHozRb7BitKQmWa
H1xv5mv7DAnKEzyj8G6dQQKBgEwOa6WeXQEwhzCr2Ba/kWQVg0gINMQhobDwg17w
YCCudgB2mh8oIsB4K9cp+OL0+Sgzl0YjlhTZvse2wnO9d5y7FFZ+VIBTghuYhttG
F6cHSdZ9BgPVr4vbfRkk0d+JjHYJuFdXpvQ4ovQxN3LJ3mo/oM7eieuJtD54JAk6
VIg9AoGBAJGppAnHtQUvdiSR9G6j8XPiU3Xp9/2OJZEHBmHXLCUDClx6r+xc2HPn
XBrAJzLnZOtqnLOLNWRfxdzYnSYxINXvWzvsZXw0hLtWWKzz8cPlxAhe007KgWGe
oXT07/6+t8gd2yWqgUcpBarJ2/8vboBckWzsv69xyUCfyPQy/5FR
-----END RSA PRIVATE KEY-----";

    pub const MERCHANT_SPKI_PUB: &str = "\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAw7iOejJQ+Rl/ZpIxFeQA
//r7n1mvW1A9q4GLLD3pnU8G3e4huBKYblJCtDxEgDl5aY2Ptc8VVL7gwinX0dhm
NDZm3LVheDwpihU5a6RhDtf2kXlsObDB1UNC80r6ugbftsJgLfcN/2BeWzYzj7kq
ydkClrMCjunW8zdTKPXf9gjhTFy0bcNG0qeH9CMr66Ae9GFNVGgfEh+lXBrnCdXV
A759gOquT1IpuWd1R0TIG6FVpSHoHEdwHSCG1BQOMh5kurummLlx3pELb8WITDhS
WKYy5tW5C99mSCmTDaHYT7tFAkpBxetVaWvJmJ0OZ3e9nI00W6306Cgh8CSodm9O
ywIDAQAB
-----END PUBLIC KEY-----";

    pub const MERCHANT_PKCS1_PUB: &str = "\
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAw7iOejJQ+Rl/ZpIxFeQA//r7n1mvW1A9q4GLLD3pnU8G3e4huBKY
blJCtDxEgDl5aY2Ptc8VVL7gwinX0dhmNDZm3LVheDwpihU5a6RhDtf2kXlsObDB
1UNC80r6ugbftsJgLfcN/2BeWzYzj7kqydkClrMCjunW8zdTKPXf9gjhTFy0bcNG
0qeH9CMr66Ae9GFNVGgfEh+lXBrnCdXVA759gOquT1IpuWd1R0TIG6FVpSHoHEdw
HSCG1BQOMh5kurummLlx3pELb8WITDhSWKYy5tW5C99mSCmTDaHYT7tFAkpBxetV
aWvJmJ0OZ3e9nI00W6306Cgh8CSodm9OywIDAQAB
-----END RSA PUBLIC KEY-----";

    pub const PLATFORM_PKCS8_PRIV: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7RqIHzFOclXqd
xi7lm+B+0RLt8Kl3zWDxgUOLntduE8V5XgiTHAxrXMCekVy1sAuBfsrULbRuwDGk
IbY3b76CTJ+Z7YyJWvCn2hCKmHgvxgODj23Yvu1LIuNxDoEwkWj3nsb2Pb6iRk06
jHa5dsCABjebvGeh5tDP51ajX15CeBvDLdA9y09J3IDJXzeOrUUEwuW2Uy0nC2RT
j4iQcxIe5dHpKB1z19AP141JICHY6rKlHq0R0djIvbZjfR9u1w21e24AHqvojaEy
myyiLmhYJSp033szoGLakfj7E615i4u/aqYN9TGyy0zfHFB5Xxec+lpkXDviBSes
ua1T/M9vAgMBAAECggEAOJOrKb3x2JFUHMwdqOJBnS5ekKGvIPFcAznxBQI0xR2W
AAeHgaHsopa/3me94WnQ4AtFDXrNUtQfax2AJhlNLaImaWNZnLlrkNoROz26uXwR
3bH8Fon/uD5PBf3Cy8ByPLSsGQIoUG/6ruB2kastlr/KFvOBP2ky1kxmYS7TlDKe
iQt3ULeI+QUEgq+IJElJVV9uNxi/Yr9pCPZP0WGCdb4eVA7LtJDKgKqcRvAkbv7d
5HHVMqPvyLf+TnLx3K+pyQeiNvBHnbpcYmNvDLiQ8NvZxJjEMYZc9GngKTmtiH4t
LLyEp1tvYtAknLfpYUJ5QOEtaJimM1Escr8HK0PlaQKBgQDlKHA85i/ldBI5Bv4d
E/qDfzgxr5Aua5nsBF4nytuOtqqGxhg/8l938d64O2HasteEiudRYV44J/shul28
8Irv/eIohBdKlbUcZzWAgchWiQU2sD5nttHboHixigNjBjcy7/vN1GRy/5BoqlVH
6D8kU0fjTn03JJEOJ3L0v8IKOwKBgQDRNlBJeJfjNtr6nDJWio7KLRqhvJVEvc/j
IboJltU64TxJxuvsTkzE9+efit+1v+ypyUdA8asn9Q2jguyeJNqmU3a7fRvKFPnt
oj5VdINSTFQDVHfLJAXFjVtbSa5czw7q2uszJl0Aql2+vKoYUDfnJGAwLjeuiVqa
2NLKznPIXQKBgQCQpe3zAvnIxHOcO6W7hRjkWDGIa2F/a7xFFpy4UXw1oWgSmohE
FSHd/HaxpAoomisgJu3MmMF4gQQsTg9NbCjHRGK1YGuzULx5qUxESafDt8nqs2Uw
4l2lXK3So2Nv5kSBiqpPSnn9fQQSjTI3qYnxy//co3a2kAZgANa3VzOMcQKBgBS1
UpcjJ62m5V//DACC8IVUl5lAyGmofCZYVUjTtEGCv+vxk7KtQW4Rt8yT+3bLC4r2
0GW+RhnLaNExiWhR746dHliKlrCXCPIbqB3fTYxc38gAmWbzJtsaFdvgXDD1kd1v
U+6ZMoV5V5QkqpWDgzUO5bJ/MKXHFL/VDHBkpRNFAoGAUthtz+H3GB7/lvbcH37t
i6i3Mv5L9j7hJZmoMKfWKdNDDZqu/pOE+nXY6cTvGs7svAt798Np9oZXqpZQoXMI
lRvMieJOA2gcyRHnwWsLULXIAwaRCvKh/c6i7fB8y6oscTQDB3QGOHKhMbFjEdMa
inV+IPRdYPBx7wPQ52uhfdw=
-----END PRIVATE KEY-----";

    pub const PLATFORM_SPKI_PUB: &str = "\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAu0aiB8xTnJV6ncYu5Zvg
ftES7fCpd81g8YFDi57XbhPFeV4IkxwMa1zAnpFctbALgX7K1C20bsAxpCG2N2++
gkyfme2MiVrwp9oQiph4L8YDg49t2L7tSyLjcQ6BMJFo957G9j2+okZNOox2uXbA
gAY3m7xnoebQz+dWo19eQngbwy3QPctPSdyAyV83jq1FBMLltlMtJwtkU4+IkHMS
HuXR6Sgdc9fQD9eNSSAh2OqypR6tEdHYyL22Y30fbtcNtXtuAB6r6I2hMpssoi5o
WCUqdN97M6Bi2pH4+xOteYuLv2qmDfUxsstM3xxQeV8XnPpaZFw74gUnrLmtU/zP
bwIDAQAB
-----END PUBLIC KEY-----";
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_keys::*;

    #[test]
    fn rsa_pkcs8_pkcs1_spki_unwrap_and_wechat_aead_roundtrip() {
        let msg = b"app_id=2026000199998888&method=alipay.trade.precreate&sign_type=RSA2";
        // Sign with PKCS#8 private key, verify against both X.509 SPKI and PKCS#1 public keys
        let sig_p8 = rsa_sha256_sign_b64(MERCHANT_PKCS8_PRIV, msg).unwrap();
        rsa_sha256_verify_b64(MERCHANT_SPKI_PUB, msg, &sig_p8).unwrap();
        rsa_sha256_verify_b64(MERCHANT_PKCS1_PUB, msg, &sig_p8).unwrap();

        // Sign with PKCS#1 private key, verify against X.509 SPKI public key
        let sig_p1 = rsa_sha256_sign_b64(MERCHANT_PKCS1_PRIV, msg).unwrap();
        rsa_sha256_verify_b64(MERCHANT_SPKI_PUB, msg, &sig_p1).unwrap();
        assert_eq!(sig_p8, sig_p1);

        // Wrong public key or tampered message MUST fail
        assert!(rsa_sha256_verify_b64(PLATFORM_SPKI_PUB, msg, &sig_p8).is_err());
        assert!(rsa_sha256_verify_b64(MERCHANT_SPKI_PUB, b"tampered", &sig_p8).is_err());

        // SPKI wrap helper round-trips identically to OpenSSL X.509 SPKI PEM
        let pkcs1_der = parse_rsa_public_key_pkcs1_der(MERCHANT_SPKI_PUB).unwrap();
        let rewrapped = wrap_pkcs1_public_key_as_spki_pem(&pkcs1_der);
        assert_eq!(rewrapped.trim(), MERCHANT_SPKI_PUB.trim());

        // WeChat Pay v3 AEAD_AES_256_GCM roundtrip + tamper/AAD checks
        let api_v3_key = "0123456789abcdef0123456789abcdef";
        let nonce = "nonce1234567";
        let aad = "transaction";
        let plaintext = br#"{"out_trade_no":"ord_1","trade_state":"SUCCESS"}"#;
        let ct = wechat_aead_aes_256_gcm_encrypt(api_v3_key, nonce, aad, plaintext).unwrap();
        let dec = wechat_aead_aes_256_gcm_decrypt(api_v3_key, nonce, aad, &ct).unwrap();
        assert_eq!(dec, plaintext);
        assert!(wechat_aead_aes_256_gcm_decrypt(api_v3_key, nonce, "wrong_aad", &ct).is_err());
        assert!(wechat_aead_aes_256_gcm_decrypt("fedcba9876543210fedcba9876543210", nonce, aad, &ct).is_err());
    }
}
