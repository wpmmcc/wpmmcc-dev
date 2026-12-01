//! External deployment trigger adapters for 1Panel, Coolify, Dokploy (HTTPS/loopback webhooks)
//! and pure-Rust SSH (`russh`, zero OpenSSL) remote deploy execution with OpenSSH `known_hosts` verification.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use ring::hmac;
use russh::client;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::time::timeout;
use wpmmcc_protocol::DeployTriggerReport;

use crate::sha256_hex;

/// Supported external deployment targets (`1panel`, `coolify`, `dokploy`, `ssh`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployTargetKind {
    OnePanel,
    Coolify,
    Dokploy,
    Ssh,
}

impl DeployTargetKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1panel" | "onepanel" => Ok(Self::OnePanel),
            "coolify" => Ok(Self::Coolify),
            "dokploy" => Ok(Self::Dokploy),
            "ssh" => Ok(Self::Ssh),
            other => Err(format!(
                "不支持的外部部署目标 `{other}`（支持: 1panel, coolify, dokploy, ssh）"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnePanel => "1panel",
            Self::Coolify => "coolify",
            Self::Dokploy => "dokploy",
            Self::Ssh => "ssh",
        }
    }
}

struct SshClientHandler {
    host: String,
    port: u16,
    known_hosts_paths: Vec<PathBuf>,
    rejected_fingerprint: Arc<Mutex<Option<String>>>,
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let server_key = server_public_key.public_key();
        match verify_server_key_in_known_hosts(
            &self.host,
            self.port,
            &server_key,
            &self.known_hosts_paths,
        ) {
            Ok(()) => Ok(true),
            Err(reason) => {
                if let Ok(mut guard) = self.rejected_fingerprint.lock() {
                    *guard = Some(reason);
                }
                Ok(false)
            }
        }
    }
}

fn collect_known_hosts_paths(project_root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(env_path) = std::env::var("WPMMCC_SSH_KNOWN_HOSTS") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            paths.push(PathBuf::from(trimmed));
        }
    }
    paths.push(project_root.join(".wpmmcc-dev/known_hosts"));
    if let Some(home) = dirs::home_dir() {
        paths.push(home.join(".ssh/known_hosts"));
    }
    paths
}

fn known_hosts_candidates(host: &str, port: u16) -> Vec<String> {
    let clean_host = host.trim();
    if port == 22 {
        vec![clean_host.to_string(), format!("[{clean_host}]:22")]
    } else {
        vec![format!("[{clean_host}]:{port}")]
    }
}

fn match_hashed_known_host(candidate: &str, token: &str) -> bool {
    let Some(rest) = token.strip_prefix("|1|") else {
        return false;
    };
    let Some((salt_b64, hash_b64)) = rest.split_once('|') else {
        return false;
    };
    if hash_b64.contains('|') {
        return false;
    }
    let Ok(salt) = B64.decode(salt_b64.as_bytes()) else {
        return false;
    };
    let Ok(expected_hash) = B64.decode(hash_b64.as_bytes()) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
    hmac::verify(&key, candidate.as_bytes(), &expected_hash).is_ok()
}

fn host_matches_known_hosts_pattern(host: &str, port: u16, hosts_field: &str) -> bool {
    let candidates = known_hosts_candidates(host, port);
    let mut matched = false;
    for raw_pat in hosts_field.split(',') {
        let pat = raw_pat.trim();
        if pat.is_empty() {
            continue;
        }
        let (negated, pattern) = match pat.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pat),
        };
        let hit = if pattern.starts_with("|1|") {
            candidates
                .iter()
                .any(|c| match_hashed_known_host(c, pattern))
        } else {
            candidates.iter().any(|c| c.eq_ignore_ascii_case(pattern))
        };
        if hit {
            if negated {
                return false;
            }
            matched = true;
        }
    }
    matched
}

fn verify_server_key_in_known_hosts(
    host: &str,
    port: u16,
    server_key: &PublicKey,
    known_hosts_paths: &[PathBuf],
) -> Result<(), String> {
    let key_type = server_key.algorithm().as_str().to_string();
    let fingerprint = server_key.fingerprint(HashAlg::Sha256).to_string();
    let server_openssh = server_key
        .to_openssh()
        .unwrap_or_else(|_| format!("{key_type} <unencoded>"));
    let host_entry = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };

    let mut matched = false;
    let mut mismatch_location: Option<String> = None;

    for kh_path in known_hosts_paths {
        let Ok(raw) = fs::read_to_string(kh_path) else {
            continue;
        };
        for (line_idx, raw_line) in raw.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            let (marker, hosts_field) = if first.starts_with('@') {
                let Some(h) = parts.next() else {
                    continue;
                };
                (Some(first), h)
            } else {
                (None, first)
            };

            if marker == Some("@cert-authority") {
                continue;
            }
            if !host_matches_known_hosts_pattern(host, port, hosts_field) {
                continue;
            }

            let (Some(rec_type), Some(rec_b64)) = (parts.next(), parts.next()) else {
                continue;
            };
            let parsed = PublicKey::from_openssh(&format!("{rec_type} {rec_b64}"))
                .or_else(|_| russh::keys::parse_public_key_base64(rec_b64).map_err(|_| russh::keys::ssh_key::Error::FormatEncoding));
            let Ok(recorded_key) = parsed else {
                continue;
            };

            let same_key = recorded_key.key_data() == server_key.key_data();
            if marker == Some("@revoked") && same_key {
                return Err(format!(
                    "SSH 主机密钥已被吊销 (@revoked)：{host}:{port}（{key_type} {fingerprint}），命中 {}:{}",
                    kh_path.display(),
                    line_idx + 1
                ));
            }
            if same_key {
                matched = true;
            } else if mismatch_location.is_none() {
                mismatch_location = Some(format!("{}:{}", kh_path.display(), line_idx + 1));
            }
        }
    }

    if matched {
        return Ok(());
    }

    if let Some(loc) = mismatch_location {
        return Err(format!(
            "SSH 主机密钥校验失败（疑似中间人攻击或主机重装，已在认证前中止）：{host}:{port} 远端指纹 {key_type} {fingerprint} 与 {loc} 记录不一致。核实无误后请更新 known_hosts：{host_entry} {server_openssh}"
        ));
    }

    Err(format!(
        "SSH 主机密钥未受信任（已在认证前中止）：{host}:{port} 未在 known_hosts 中找到匹配记录。远端公钥指纹：{key_type} {fingerprint}。核实服务器指纹后，请将以下行写入 .wpmmcc-dev/known_hosts 或 ~/.ssh/known_hosts：{host_entry} {server_openssh}"
    ))
}

/// Validate that non-SSH HTTP webhook URLs use `https://` unless targeting strict loopback addresses,
/// and reject embedded credentials or spoofed hostnames.
pub fn validate_webhook_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("部署目标地址不能为空".to_string());
    }
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|e| format!("无效的 Webhook URL `{trimmed}`: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(format!("无效的 Webhook URL 协议: {trimmed}"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("安全门禁拦截：Webhook URL 禁止内嵌用户名或密码凭据".to_string());
    }
    let Some(host_str) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err(format!("无效的 Webhook URL（缺少主机名）: {trimmed}"));
    };
    if scheme == "https" {
        return Ok(trimmed.to_string());
    }

    let is_loopback = if host_str.eq_ignore_ascii_case("localhost") {
        true
    } else if let Ok(v4) = host_str.parse::<Ipv4Addr>() {
        v4.is_loopback()
    } else if let Some(inner) = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        v6.is_loopback()
    } else {
        false
    };

    if is_loopback {
        Ok(trimmed.to_string())
    } else {
        Err("安全门禁拦截：除本地环回地址外，外部部署 Webhook 必须使用 https:// 协议".to_string())
    }
}

/// Parse `ssh://user@host:port`, `user@host:port`, or `host:port` into `(user, host, port)`.
pub fn parse_ssh_target(raw: &str) -> Result<(String, String, u16), String> {
    let stripped = raw.trim().strip_prefix("ssh://").unwrap_or(raw.trim());
    let host_part = stripped.split('/').next().unwrap_or("").trim();
    if host_part.is_empty() {
        return Err("SSH 目标地址不能为空".to_string());
    }
    let (user, addr) = match host_part.split_once('@') {
        Some((u, h)) if !u.trim().is_empty() => (u.trim().to_string(), h.trim()),
        _ => ("deploy".to_string(), host_part),
    };
    let (host, port) = if let Some((h, p)) = addr.rsplit_once(':')
        && !h.is_empty()
        && let Ok(parsed_port) = p.parse::<u16>()
    {
        (h.to_string(), parsed_port)
    } else {
        (addr.to_string(), 22)
    };
    if host.is_empty() {
        return Err("SSH 主机名不能为空".to_string());
    }
    Ok((user, host, port))
}

/// Validate that a project slug is strictly safe for POSIX paths and shell commands:
/// 1-64 ASCII lowercase alphanumeric characters or hyphens (`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`).
pub fn validate_safe_slug(slug: &str) -> Result<String, String> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(format!(
            "无效的项目标识 `{slug}`：仅允许 1-64 位小写字母、数字与连字符"
        ));
    }
    let bytes = slug.as_bytes();
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    let last_ok =
        bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit();
    let all_ok = bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !first_ok || !last_ok || !all_ok {
        return Err(format!(
            "无效的项目标识 `{slug}`：仅允许 1-64 位小写字母、数字与连字符（禁止路径或 Shell 特殊字符）"
        ));
    }
    Ok(slug.to_string())
}

/// Pure-Rust RFC 1321 MD5 lowercase hex digest (used for 1Panel `1Panel-Token` API auth).
fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613,
        0xfd46_9501, 0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193,
        0xa679_438e, 0x49b4_0821, 0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d,
        0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8, 0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a, 0xfffa_3942, 0x8771_f681, 0x6d9d_6122,
        0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70, 0x289b_7ec6, 0xeaa1_27fa,
        0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665, 0xf429_2244,
        0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let base = i * 4;
            *word = u32::from_le_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let sum = f
                .wrapping_add(a)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for b in word.to_le_bytes() {
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

fn sanitize_excerpt(raw: &str) -> String {
    let redacted = wpmmcc_env_providers::redact_secrets(raw);
    redacted.chars().take(512).collect()
}

fn append_deploy_history(project_root: &Path, report: &DeployTriggerReport) {
    let history_dir = project_root.join(".wpmmcc-dev");
    if fs::create_dir_all(&history_dir).is_err() {
        return;
    }
    let history_path = history_dir.join("deploy-history.json");
    let mut records: Vec<serde_json::Value> = fs::read_to_string(&history_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    records.push(serde_json::json!({
        "timestamp": Utc::now().to_rfc3339(),
        "target": report.target,
        "version": report.version,
        "endpoint": report.endpoint,
        "triggered": report.triggered,
        "http_status": report.http_status,
        "command_preview": report.command_preview,
        "response_excerpt": report.response_excerpt,
    }));
    if records.len() > 200 {
        let drain_count = records.len() - 200;
        records.drain(..drain_count);
    }
    if let Ok(json) = serde_json::to_string_pretty(&records) {
        let _ = fs::write(history_path, format!("{json}\n"));
    }
}

/// Trigger deployment to `1panel`, `coolify`, `dokploy`, or `ssh` (respecting `dry_run` preview).
pub async fn trigger_external_deploy(
    project_root: &Path,
    project_slug: &str,
    target: &str,
    version: &str,
    endpoint: Option<&str>,
    token: Option<&str>,
    dry_run: bool,
) -> Result<DeployTriggerReport, String> {
    let safe_slug = validate_safe_slug(project_slug)?;
    let kind = DeployTargetKind::parse(target)?;
    let clean_ver = version.trim().trim_start_matches('v');
    if clean_ver.is_empty()
        || !clean_ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err("无效的发布版本号格式".to_string());
    }

    let clean_endpoint = endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let token_clean = token.map(str::trim).filter(|s| !s.is_empty());
    let token_configured = token_clean.is_some();

    let release_dir = project_root.join("releases").join(format!("v{clean_ver}"));
    let compose_rel = format!("releases/v{clean_ver}/deploy/docker-compose.prod.yml");
    let archive_name = format!("{safe_slug}-v{clean_ver}-delivery.tar.gz");
    let archive_path = project_root.join("releases").join(&archive_name);

    let ssh_remote_cmd = if archive_path.is_file() {
        format!(
            "mkdir -p '/srv/{safe_slug}/shared' && cd '/srv/{safe_slug}/releases/v{clean_ver}' && {{ [ -f '/srv/{safe_slug}/shared/.env' ] || [ ! -f '.env.prod.example' ] || cp '.env.prod.example' '/srv/{safe_slug}/shared/.env'; }} && {{ [ -f '.env' ] || [ ! -f '/srv/{safe_slug}/shared/.env' ] || cp '/srv/{safe_slug}/shared/.env' '.env'; }} && docker compose --env-file .env -f deploy/docker-compose.prod.yml up -d --build"
        )
    } else {
        format!(
            "cd '/srv/{safe_slug}' && {{ [ -f '.env' ] || [ ! -f 'releases/v{clean_ver}/.env.prod.example' ] || cp 'releases/v{clean_ver}/.env.prod.example' '.env'; }} && docker compose --env-file .env -f '{compose_rel}' up -d --build"
        )
    };

    let command_preview = match kind {
        DeployTargetKind::Ssh => {
            if archive_path.is_file() {
                format!(
                    "upload '{archive_name}' -> '/srv/{safe_slug}/releases/v{clean_ver}' && {ssh_remote_cmd}"
                )
            } else {
                ssh_remote_cmd.clone()
            }
        }
        _ => {
            let url_disp = clean_endpoint.as_deref().unwrap_or("<dry-run-no-endpoint>");
            format!(
                "POST {url_disp} {{\"target\":\"{}\",\"project_slug\":\"{safe_slug}\",\"version\":\"{clean_ver}\"}}",
                kind.as_str()
            )
        }
    };

    if dry_run || clean_endpoint.is_none() {
        let ep_validated = match (&kind, clean_endpoint.as_deref()) {
            (DeployTargetKind::Ssh, Some(ep)) => {
                let (u, h, p) = parse_ssh_target(ep)?;
                Some(format!("ssh://{u}@{h}:{p}"))
            }
            (_, Some(ep)) => Some(validate_webhook_url(ep)?),
            _ => None,
        };
        return Ok(DeployTriggerReport {
            target: kind.as_str().to_string(),
            version: clean_ver.to_string(),
            endpoint: ep_validated,
            dry_run: true,
            triggered: false,
            token_configured,
            http_status: None,
            command_preview,
            response_excerpt: "Dry-Run 预演完成：未发出外部网络请求或远端 SSH 执行。".to_string(),
        });
    }

    let ep = clean_endpoint.expect("checked above");
    if kind == DeployTargetKind::Ssh {
        let report = trigger_ssh_deploy(
            project_root,
            &safe_slug,
            &ep,
            token_clean,
            clean_ver,
            &archive_path,
            &ssh_remote_cmd,
            &command_preview,
        )
        .await?;
        append_deploy_history(project_root, &report);
        return Ok(report);
    }

    let valid_url = validate_webhook_url(&ep)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

    let mut payload_map = serde_json::Map::new();
    payload_map.insert(
        "project_slug".to_string(),
        serde_json::Value::String(safe_slug.clone()),
    );
    payload_map.insert(
        "version".to_string(),
        serde_json::Value::String(clean_ver.to_string()),
    );
    payload_map.insert(
        "target".to_string(),
        serde_json::Value::String(kind.as_str().to_string()),
    );
    payload_map.insert(
        "compose_file".to_string(),
        serde_json::Value::String(compose_rel.clone()),
    );
    let compose_content_opt = fs::read_to_string(project_root.join(&compose_rel)).ok();
    if let Some(ref compose_content) = compose_content_opt {
        payload_map.insert(
            "compose_content".to_string(),
            serde_json::Value::String(compose_content.clone()),
        );
    }
    if let Ok(env_example) = fs::read_to_string(release_dir.join(".env.prod.example")) {
        payload_map.insert(
            "env_example_content".to_string(),
            serde_json::Value::String(env_example),
        );
    }
    let deploy_dir = release_dir.join("deploy");
    if deploy_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&deploy_dir)
    {
        let mut df_files: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                if !ft.is_file() || ft.is_symlink() {
                    return None;
                }
                let name = e.file_name().to_string_lossy().to_string();
                name.starts_with("Dockerfile").then_some((name, e.path()))
            })
            .collect();
        df_files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut df_map = serde_json::Map::new();
        for (name, path) in df_files {
            if let Ok(content) = fs::read_to_string(&path) {
                df_map.insert(name, serde_json::Value::String(content));
            }
        }
        if !df_map.is_empty() {
            payload_map.insert("dockerfiles".to_string(), serde_json::Value::Object(df_map));
        }
    }
    if archive_path.is_file()
        && let Ok(archive_bytes) = fs::read(&archive_path)
    {
        payload_map.insert(
            "archive_sha256".to_string(),
            serde_json::Value::String(sha256_hex(&archive_bytes)),
        );
        if archive_bytes.len() <= 16 * 1024 * 1024 {
            payload_map.insert(
                "archive_filename".to_string(),
                serde_json::Value::String(archive_name.clone()),
            );
            payload_map.insert(
                "archive_base64".to_string(),
                serde_json::Value::String(B64.encode(&archive_bytes)),
            );
        }
    }

    match kind {
        DeployTargetKind::OnePanel => {
            payload_map.insert(
                "name".to_string(),
                serde_json::Value::String(safe_slug.clone()),
            );
            if let Some(ref compose_content) = compose_content_opt {
                payload_map.insert(
                    "content".to_string(),
                    serde_json::Value::String(compose_content.clone()),
                );
            }
        }
        DeployTargetKind::Coolify => {
            if let Some(ref compose_content) = compose_content_opt {
                payload_map.insert(
                    "docker_compose_raw".to_string(),
                    serde_json::Value::String(compose_content.clone()),
                );
            }
            payload_map.insert(
                "tag".to_string(),
                serde_json::Value::String(format!("v{clean_ver}")),
            );
            payload_map.insert("force".to_string(), serde_json::Value::Bool(true));
        }
        DeployTargetKind::Dokploy => {
            if let Some(ref compose_content) = compose_content_opt {
                payload_map.insert(
                    "composeRaw".to_string(),
                    serde_json::Value::String(compose_content.clone()),
                );
            }
            payload_map.insert(
                "sourceType".to_string(),
                serde_json::Value::String("raw".to_string()),
            );
        }
        DeployTargetKind::Ssh => {}
    }

    let payload = serde_json::Value::Object(payload_map);

    let mut req = client.post(&valid_url).json(&payload);
    if let Some(tok) = token_clean {
        req = match kind {
            DeployTargetKind::OnePanel => {
                let ts = Utc::now().timestamp().to_string();
                let panel_token = md5_hex(format!("1panel{tok}{ts}").as_bytes());
                req.header("1Panel-Token", panel_token)
                    .header("1Panel-Timestamp", ts)
                    .header("X-1Panel-Token", tok)
            }
            DeployTargetKind::Coolify => req.bearer_auth(tok),
            DeployTargetKind::Dokploy => req.header("X-API-Key", tok),
            DeployTargetKind::Ssh => req,
        };
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("触发 {} 部署 Webhook 失败: {e}", kind.as_str()))?;
    let status = resp.status();
    if status.is_redirection() {
        let loc = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<unknown>");
        let report = DeployTriggerReport {
            target: kind.as_str().to_string(),
            version: clean_ver.to_string(),
            endpoint: Some(valid_url),
            dry_run: false,
            triggered: false,
            token_configured,
            http_status: Some(status.as_u16() as u32),
            command_preview,
            response_excerpt: sanitize_excerpt(&format!(
                "安全门禁拦截：Webhook 返回 HTTP {} 重定向（目标 {loc}），已拒绝跟随重定向以防止认证凭据泄露或 SSRF。",
                status.as_u16()
            )),
        };
        append_deploy_history(project_root, &report);
        return Ok(report);
    }

    let body = resp.text().await.unwrap_or_default();

    let report = DeployTriggerReport {
        target: kind.as_str().to_string(),
        version: clean_ver.to_string(),
        endpoint: Some(valid_url),
        dry_run: false,
        triggered: status.is_success(),
        token_configured,
        http_status: Some(status.as_u16() as u32),
        command_preview,
        response_excerpt: sanitize_excerpt(&body),
    };
    append_deploy_history(project_root, &report);
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn trigger_ssh_deploy(
    project_root: &Path,
    project_slug: &str,
    endpoint: &str,
    token: Option<&str>,
    version: &str,
    archive_path: &Path,
    ssh_remote_cmd: &str,
    command_preview: &str,
) -> Result<DeployTriggerReport, String> {
    let (user, host, port) = parse_ssh_target(endpoint)?;
    let cfg = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        ..Default::default()
    });

    let rejected_fingerprint: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let handler = SshClientHandler {
        host: host.clone(),
        port,
        known_hosts_paths: collect_known_hosts_paths(project_root),
        rejected_fingerprint: Arc::clone(&rejected_fingerprint),
    };

    let mut session = match timeout(
        Duration::from_secs(10),
        client::connect(cfg, (host.as_str(), port), handler),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if let Some(reason) = rejected_fingerprint
                .lock()
                .ok()
                .and_then(|mut g| g.take())
            {
                return Err(reason);
            }
            return Err(format!("建立 SSH 会话失败: {e}"));
        }
        Err(_) => return Err(format!("连接 SSH {host}:{port} 超时（10s）")),
    };

    let mut authed = false;
    if let Some(tok) = token {
        if Path::new(tok).is_file()
            && let Ok(key_pair) = load_secret_key(tok, None)
        {
            let hash_alg = session
                .best_supported_rsa_hash()
                .await
                .map_err(|e| format!("协商 SSH 算法失败: {e}"))?
                .flatten();
            let res = session
                .authenticate_publickey(
                    user.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key_pair), hash_alg),
                )
                .await
                .map_err(|e| format!("SSH 公钥认证失败: {e}"))?;
            authed = res.success();
        }
        if !authed {
            let res = session
                .authenticate_password(user.clone(), tok)
                .await
                .map_err(|e| format!("SSH 密码认证失败: {e}"))?;
            authed = res.success();
        }
    }

    if !authed {
        return Err("SSH 认证未通过：请通过 --token 传入部署密码或私钥路径".to_string());
    }

    // If a release delivery archive exists locally, upload and unpack it on the remote host first.
    if archive_path.is_file() {
        let archive_bytes =
            fs::read(archive_path).map_err(|e| format!("读取本地交付归档失败: {e}"))?;
        let upload_cmd = format!(
            "mkdir -p '/srv/{project_slug}/releases/v{version}' && tar -xzf - -C '/srv/{project_slug}/releases/v{version}'"
        );
        let mut upload_ch = session
            .channel_open_session()
            .await
            .map_err(|e| format!("打开 SSH 上传通道失败: {e}"))?;
        upload_ch
            .exec(true, upload_cmd)
            .await
            .map_err(|e| format!("发起 SSH 归档上传命令失败: {e}"))?;
        upload_ch
            .data(&archive_bytes[..])
            .await
            .map_err(|e| format!("传输交付归档流失败: {e}"))?;
        upload_ch
            .eof()
            .await
            .map_err(|e| format!("结束交付归档流失败: {e}"))?;

        let mut upload_out = Vec::new();
        let mut upload_exit: Option<u32> = None;
        while let Some(msg) = upload_ch.wait().await {
            match msg {
                ChannelMsg::Data { ref data } | ChannelMsg::ExtendedData { ref data, .. } => {
                    if upload_out.len() < 2048 {
                        upload_out.extend_from_slice(data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    upload_exit = Some(exit_status);
                }
                _ => {}
            }
        }
        if upload_exit != Some(0) {
            let _ = session
                .disconnect(Disconnect::ByApplication, "upload-failed", "en")
                .await;
            return Err(format!(
                "SSH 交付归档上传解压失败（exit={upload_exit:?}）：{}",
                sanitize_excerpt(&String::from_utf8_lossy(&upload_out))
            ));
        }
    }

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|e| format!("打开 SSH 通道失败: {e}"))?;
    channel
        .exec(true, ssh_remote_cmd)
        .await
        .map_err(|e| format!("发送 SSH 部署命令失败: {e}"))?;

    let mut output = Vec::new();
    let mut exit_code: Option<u32> = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { ref data } | ChannelMsg::ExtendedData { ref data, .. } => {
                if output.len() < 2048 {
                    output.extend_from_slice(data);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = Some(exit_status);
            }
            _ => {}
        }
    }

    let _ = session
        .disconnect(Disconnect::ByApplication, "done", "en")
        .await;

    Ok(DeployTriggerReport {
        target: "ssh".to_string(),
        version: version.to_string(),
        endpoint: Some(format!("ssh://{user}@{host}:{port}")),
        dry_run: false,
        triggered: exit_code == Some(0),
        token_configured: token.is_some(),
        http_status: exit_code,
        command_preview: command_preview.to_string(),
        response_excerpt: sanitize_excerpt(&String::from_utf8_lossy(&output)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[test]
    fn enforces_https_or_loopback_and_parses_ssh_targets() {
        assert!(validate_webhook_url("https://panel.example.com/hook").is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:9000/hook").is_ok());
        assert!(validate_webhook_url("http://localhost:8080/hook").is_ok());
        assert!(validate_webhook_url("http://[::1]:9000/hook").is_ok());
        assert!(validate_webhook_url("http://remote.example.com/hook").is_err());

        // D5: Spoofed loopback subdomains & embedded userinfo credentials MUST be rejected!
        assert!(validate_webhook_url("http://127.0.0.1.evil.com/hook").is_err());
        assert!(validate_webhook_url("http://localhost.evil.com/hook").is_err());
        assert!(validate_webhook_url("http://127.0.0.1@evil.com/hook").is_err());
        assert!(validate_webhook_url("https://user:pass@panel.example.com/hook").is_err());
        assert!(validate_webhook_url("ftp://127.0.0.1/hook").is_err());

        assert_eq!(
            parse_ssh_target("ssh://ops@10.0.0.2:2222").unwrap(),
            ("ops".to_string(), "10.0.0.2".to_string(), 2222)
        );
        assert_eq!(
            parse_ssh_target("prod.server").unwrap(),
            ("deploy".to_string(), "prod.server".to_string(), 22)
        );
    }

    #[test]
    fn known_hosts_parser_supports_plain_port_comma_and_hmac_sha1_hashed_hosts() {
        use russh::keys::PrivateKey;
        use russh::keys::ssh_key::private::Ed25519Keypair;

        let mut seed = [7u8; 32];
        let k1 = PrivateKey::from(Ed25519Keypair::from_seed(&seed))
            .public_key()
            .clone();
        seed[0] = 9;
        let k2 = PrivateKey::from(Ed25519Keypair::from_seed(&seed))
            .public_key()
            .clone();

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-kh-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let kh = dir.join("known_hosts");

        // Build OpenSSH `|1|<salt>|<hmac-sha1>` hashed hostname for `[10.0.0.5]:2222`
        let salt = b"0123456789abcdef0123";
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
        let tag = hmac::sign(&hmac_key, b"[10.0.0.5]:2222");
        let hashed_entry = format!("|1|{}|{}", B64.encode(salt), B64.encode(tag.as_ref()));

        let k1_openssh = k1.to_openssh().unwrap();
        let content = format!(
            "# comment\nprod.example.com,10.0.0.1 {k1_openssh}\n{hashed_entry} {k1_openssh}\n"
        );
        fs::write(&kh, content).unwrap();

        let kh_slice = std::slice::from_ref(&kh);
        assert!(verify_server_key_in_known_hosts("prod.example.com", 22, &k1, kh_slice).is_ok());
        assert!(verify_server_key_in_known_hosts("10.0.0.1", 22, &k1, kh_slice).is_ok());
        assert!(verify_server_key_in_known_hosts("10.0.0.5", 2222, &k1, kh_slice).is_ok());

        // Mismatched key for known host is rejected with fingerprint
        let mismatch_err =
            verify_server_key_in_known_hosts("10.0.0.5", 2222, &k2, kh_slice).unwrap_err();
        assert!(mismatch_err.contains("SHA256:"), "err={mismatch_err}");
        assert!(mismatch_err.contains("不一致"), "err={mismatch_err}");

        // Unknown host is rejected with fingerprint & trust instructions
        let unknown_err =
            verify_server_key_in_known_hosts("unknown.host", 22, &k1, kh_slice).unwrap_err();
        assert!(unknown_err.contains("SHA256:"), "err={unknown_err}");
        assert!(unknown_err.contains("known_hosts"), "err={unknown_err}");

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn triggers_panel_webhooks_and_ssh_dry_run_safely() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-trigger-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("releases/v1.2.3/deploy")).unwrap();
        fs::write(
            dir.join("releases/v1.2.3/deploy/docker-compose.prod.yml"),
            "name: shop-web\nservices:\n  shop-web:\n    image: shop-web:1.2.3\n",
        )
        .unwrap();
        fs::write(
            dir.join("releases/shop-web-v1.2.3-delivery.tar.gz"),
            b"fake-tar-gz-bytes",
        )
        .unwrap();

        type CapturedHook = Arc<Mutex<Option<(String, String, serde_json::Value)>>>;
        let captured: CapturedHook = Arc::new(Mutex::new(None));
        let cap_clone = captured.clone();

        let app = Router::new()
            .route(
                "/api/v1/deploy",
                post(
                    |State(cap): State<CapturedHook>,
                     headers: HeaderMap,
                     Json(body): Json<serde_json::Value>| async move {
                        let tok = headers
                            .get("X-1Panel-Token")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let ts = headers
                            .get("1Panel-Timestamp")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        *cap.lock().unwrap() = Some((tok, ts, body));
                        Json(serde_json::json!({"deployed": true}))
                    },
                ),
            )
            .with_state(cap_clone);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let report = trigger_external_deploy(
            &dir,
            "shop-web",
            "1panel",
            "1.2.3",
            Some(&format!("http://{addr}/api/v1/deploy")),
            Some("panel-secret-tok"),
            false,
        )
        .await
        .unwrap();
        assert!(report.triggered);
        assert_eq!(report.http_status, Some(200));
        assert!(report.token_configured);
        assert!(!report.response_excerpt.contains("panel-secret-tok"));
        let (tok, ts, payload) = captured.lock().unwrap().clone().unwrap();
        assert_eq!(tok, "panel-secret-tok");
        assert!(!ts.is_empty(), "1Panel-Timestamp header must be sent");
        assert_eq!(payload["version"], "1.2.3");
        assert_eq!(payload["project_slug"], "shop-web");
        assert_eq!(
            payload["compose_file"],
            "releases/v1.2.3/deploy/docker-compose.prod.yml"
        );
        // D6: NEVER leak local absolute release_dir; include compose_content & archive_sha256
        assert!(
            payload.get("release_dir").is_none(),
            "must never leak local release_dir: {payload}"
        );
        assert!(
            payload["compose_content"]
                .as_str()
                .is_some_and(|s| s.contains("shop-web:1.2.3"))
        );
        assert_eq!(payload["archive_sha256"].as_str().unwrap().len(), 64);

        // History file written on live deploy
        let history_raw = fs::read_to_string(dir.join(".wpmmcc-dev/deploy-history.json")).unwrap();
        assert!(history_raw.contains("\"target\": \"1panel\""));

        // Dry-run SSH returns compose preview without network call
        let ssh_dry = trigger_external_deploy(
            &dir,
            "shop-web",
            "ssh",
            "1.2.3",
            Some("ssh://root@example.com:2222"),
            None,
            true,
        )
        .await
        .unwrap();
        assert!(ssh_dry.dry_run);
        assert!(!ssh_dry.triggered);
        assert!(
            ssh_dry
                .command_preview
                .contains("docker compose --env-file .env -f deploy/docker-compose.prod.yml up -d --build"),
            "preview={}",
            ssh_dry.command_preview
        );

        // Invalid SSH endpoint fails cleanly instead of hanging
        let err = trigger_external_deploy(
            &dir,
            "shop-web",
            "ssh",
            "1.2.3",
            Some("127.0.0.1:9"),
            Some("pw"),
            false,
        )
        .await
        .unwrap_err();
        assert!(err.contains("SSH"));

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn executes_real_in_process_russh_deploy_with_ed25519_pubkey_known_hosts_and_tarball_upload()
    {
        use russh::keys::ssh_key::{LineEnding, private::Ed25519Keypair};
        use russh::keys::{PrivateKey, PublicKey};
        use russh::{Channel, ChannelId, server};

        struct MockDeploySshHandler {
            expected_user: String,
            expected_pubkey: PublicKey,
            captured_cmds: Arc<Mutex<Vec<String>>>,
            captured_uploads: Arc<Mutex<Vec<u8>>>,
            current_is_upload: bool,
        }

        impl server::Handler for MockDeploySshHandler {
            type Error = russh::Error;

            async fn auth_publickey(
                &mut self,
                user: &str,
                key: server::VerifiedPublicKey<'_>,
            ) -> Result<server::Auth, Self::Error> {
                if user == self.expected_user && key.public_key == &self.expected_pubkey {
                    Ok(server::Auth::Accept)
                } else {
                    Ok(server::Auth::reject())
                }
            }

            async fn channel_open_session(
                &mut self,
                _channel: Channel<server::Msg>,
                reply: server::ChannelOpenHandle,
                _session: &mut server::Session,
            ) -> Result<(), Self::Error> {
                reply.accept().await;
                Ok(())
            }

            async fn exec_request(
                &mut self,
                channel: ChannelId,
                data: &[u8],
                session: &mut server::Session,
            ) -> Result<(), Self::Error> {
                let cmd = String::from_utf8_lossy(data).to_string();
                self.captured_cmds.lock().unwrap().push(cmd.clone());
                session.channel_success(channel)?;
                if cmd.contains("tar -xzf -") {
                    self.current_is_upload = true;
                } else {
                    self.current_is_upload = false;
                    session.data(channel, b"DEPLOY_SSH_OK\n".to_vec())?;
                    session.exit_status_request(channel, 0)?;
                    session.eof(channel)?;
                    session.close(channel)?;
                }
                Ok(())
            }

            async fn data(
                &mut self,
                _channel: ChannelId,
                data: &[u8],
                _session: &mut server::Session,
            ) -> Result<(), Self::Error> {
                if self.current_is_upload {
                    self.captured_uploads.lock().unwrap().extend_from_slice(data);
                }
                Ok(())
            }

            async fn channel_eof(
                &mut self,
                channel: ChannelId,
                session: &mut server::Session,
            ) -> Result<(), Self::Error> {
                if self.current_is_upload {
                    session.data(channel, b"UPLOAD_OK\n".to_vec())?;
                    session.exit_status_request(channel, 0)?;
                    session.eof(channel)?;
                    session.close(channel)?;
                }
                Ok(())
            }
        }

        let make_seed = || -> [u8; 32] {
            let mut seed = [0u8; 32];
            seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            seed
        };

        let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&make_seed()));
        let host_pub_openssh = host_key.public_key().to_openssh().unwrap();
        let client_key = PrivateKey::from(Ed25519Keypair::from_seed(&make_seed()));
        let expected_pubkey = client_key.public_key().clone();

        let tmp_dir = std::env::temp_dir().join(format!(
            "wpmmcc-ssh-deploy-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(tmp_dir.join("releases")).unwrap();
        let key_path = tmp_dir.join("deploy_ed25519.key");
        let pem = client_key.to_openssh(LineEnding::LF).unwrap();
        std::fs::write(&key_path, pem.as_bytes()).unwrap();

        let mock_tarball = b"MOCK_DELIVERY_TAR_GZ_PAYLOAD_BYTES";
        std::fs::write(
            tmp_dir.join("releases/shop-web-v1.0.0-delivery.tar.gz"),
            mock_tarball,
        )
        .unwrap();

        let server_cfg = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(50),
            inactivity_timeout: Some(Duration::from_secs(10)),
            ..Default::default()
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured_cmds: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_uploads: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let cmds_for_srv = captured_cmds.clone();
        let uploads_for_srv = captured_uploads.clone();

        let server_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let cfg = server_cfg.clone();
                let handler = MockDeploySshHandler {
                    expected_user: "deploy".to_string(),
                    expected_pubkey: expected_pubkey.clone(),
                    captured_cmds: cmds_for_srv.clone(),
                    captured_uploads: uploads_for_srv.clone(),
                    current_is_upload: false,
                };
                tokio::spawn(async move {
                    if let Ok(running) = server::run_stream(cfg, stream, handler).await {
                        let _ = running.await;
                    }
                });
            }
        });

        let ssh_endpoint = format!("ssh://deploy@127.0.0.1:{port}");

        // 1. Without known_hosts entry -> MUST reject BEFORE auth and return fingerprint guidance!
        let untrusted_err = trigger_external_deploy(
            &tmp_dir,
            "shop-web",
            "ssh",
            "1.0.0",
            Some(&ssh_endpoint),
            Some(key_path.to_str().unwrap()),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            untrusted_err.contains("SHA256:") && untrusted_err.contains("known_hosts"),
            "expected known_hosts rejection with fingerprint, got: {untrusted_err}"
        );
        assert!(
            captured_cmds.lock().unwrap().is_empty(),
            "must not run any command when host key is untrusted"
        );

        // 2. Trust host key in project `.wpmmcc-dev/known_hosts` -> upload + compose deploy succeeds!
        std::fs::create_dir_all(tmp_dir.join(".wpmmcc-dev")).unwrap();
        std::fs::write(
            tmp_dir.join(".wpmmcc-dev/known_hosts"),
            format!("[127.0.0.1]:{port} {host_pub_openssh}\n"),
        )
        .unwrap();

        let report = trigger_external_deploy(
            &tmp_dir,
            "shop-web",
            "ssh",
            "1.0.0",
            Some(&ssh_endpoint),
            Some(key_path.to_str().unwrap()),
            false,
        )
        .await
        .unwrap();

        assert!(!report.dry_run);
        assert!(report.triggered);
        assert!(report.token_configured);
        assert_eq!(report.http_status, Some(0));
        assert!(
            report.response_excerpt.contains("DEPLOY_SSH_OK"),
            "unexpected ssh excerpt: {}",
            report.response_excerpt
        );

        let cmds = captured_cmds.lock().unwrap().clone();
        assert_eq!(cmds.len(), 2, "expected upload + deploy execs, got: {cmds:?}");
        assert_eq!(
            cmds[0],
            "mkdir -p '/srv/shop-web/releases/v1.0.0' && tar -xzf - -C '/srv/shop-web/releases/v1.0.0'"
        );
        assert_eq!(
            cmds[1],
            "mkdir -p '/srv/shop-web/shared' && cd '/srv/shop-web/releases/v1.0.0' && { [ -f '/srv/shop-web/shared/.env' ] || [ ! -f '.env.prod.example' ] || cp '.env.prod.example' '/srv/shop-web/shared/.env'; } && { [ -f '.env' ] || [ ! -f '/srv/shop-web/shared/.env' ] || cp '/srv/shop-web/shared/.env' '.env'; } && docker compose --env-file .env -f deploy/docker-compose.prod.yml up -d --build"
        );
        assert_eq!(captured_uploads.lock().unwrap().as_slice(), mock_tarball);

        let history_raw =
            std::fs::read_to_string(tmp_dir.join(".wpmmcc-dev/deploy-history.json")).unwrap();
        assert!(history_raw.contains("\"target\": \"ssh\""));

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn n22_and_n29_validate_safe_slug_and_rfc1321_md5_vectors() {
        assert_eq!(validate_safe_slug("a").unwrap(), "a");
        assert_eq!(validate_safe_slug("shop-web-01").unwrap(), "shop-web-01");
        assert_eq!(validate_safe_slug(&"a".repeat(64)).unwrap().len(), 64);

        for bad in [
            "",
            "-leading",
            "trailing-",
            "UpperCase",
            "has space",
            "a;rm -rf /",
            "a$(id)",
            "a`id`",
            "a|b",
            "a&b",
            "../escape",
            "a/b",
            "a\\b",
            "a'b",
            "a\"b",
            &"a".repeat(65),
        ] {
            assert!(
                validate_safe_slug(bad).is_err(),
                "expected invalid slug `{bad}` to be rejected"
            );
        }

        // RFC 1321 official test vectors
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
    }

    #[tokio::test]
    async fn n06_n07_n22_n26_n29_webhook_security_redaction_and_platform_native_payloads() {
        use axum::http::StatusCode;
        use axum::response::Response;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-n29-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("releases/v2.0.0/deploy")).unwrap();
        let compose_body = "name: demo-app\nservices:\n  web:\n    image: demo-app:2.0.0\n";
        fs::write(
            dir.join("releases/v2.0.0/deploy/docker-compose.prod.yml"),
            compose_body,
        )
        .unwrap();
        fs::write(
            dir.join("releases/v2.0.0/deploy/Dockerfile"),
            "FROM nginx:1.27-alpine\nUSER nginx\n",
        )
        .unwrap();
        fs::write(
            dir.join("releases/v2.0.0/deploy/Dockerfile.api"),
            "FROM python:3.12-slim\nUSER appuser\n",
        )
        .unwrap();
        fs::write(
            dir.join("releases/v2.0.0/.env.prod.example"),
            "APP_PORT=8080\nDB_PASS=\n",
        )
        .unwrap();
        let archive_bytes = b"mock-tgz-payload-for-n29";
        fs::write(
            dir.join("releases/demo-app-v2.0.0-delivery.tar.gz"),
            archive_bytes,
        )
        .unwrap();

        // N-22: Unsafe slug MUST be rejected even in dry-run!
        let bad_slug_err = trigger_external_deploy(
            &dir,
            "evil;id",
            "ssh",
            "2.0.0",
            Some("ssh://deploy@127.0.0.1:22"),
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(bad_slug_err.contains("无效的项目标识"));

        // N-07: SSH dry-run without archive uses safe quoted non-archive .env bootstrap
        let no_archive_dir = std::env::temp_dir().join(format!(
            "wpmmcc-n07-noarc-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&no_archive_dir).unwrap();
        let ssh_no_arc = trigger_external_deploy(
            &no_archive_dir,
            "demo-app",
            "ssh",
            "2.0.0",
            Some("ssh://deploy@127.0.0.1:22"),
            None,
            true,
        )
        .await
        .unwrap();
        assert!(ssh_no_arc.command_preview.contains("cd '/srv/demo-app'"));
        assert!(
            ssh_no_arc
                .command_preview
                .contains("releases/v2.0.0/.env.prod.example")
        );
        let _ = fs::remove_dir_all(&no_archive_dir);

        // Captured webhooks across 1panel, coolify, dokploy + redirect refusal + secret redaction
        type RecMap = Arc<Mutex<Vec<(String, Vec<(String, String)>, serde_json::Value)>>>;
        let recorded: RecMap = Arc::new(Mutex::new(Vec::new()));
        let redirect_target_hit = Arc::new(AtomicBool::new(false));
        let rec_1p = recorded.clone();
        let rec_co = recorded.clone();
        let rec_dk = recorded.clone();
        let redir_hit_post = redirect_target_hit.clone();
        let redir_hit_get = redirect_target_hit.clone();

        let app = Router::new()
            .route(
                "/1panel",
                post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let r = rec_1p.clone();
                    async move {
                        let hdrs = headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect();
                        r.lock().unwrap().push(("1panel".to_string(), hdrs, body));
                        // Echo secret back in error/body to verify N-26 redaction in deploy-history.json!
                        "ok DB_PASS=\"superSecret999\" Bearer sk-live1234567890abcdef"
                    }
                }),
            )
            .route(
                "/coolify",
                post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let r = rec_co.clone();
                    async move {
                        let hdrs = headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect();
                        r.lock().unwrap().push(("coolify".to_string(), hdrs, body));
                        Json(serde_json::json!({"ok": true}))
                    }
                }),
            )
            .route(
                "/dokploy",
                post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let r = rec_dk.clone();
                    async move {
                        let hdrs = headers
                            .iter()
                            .map(|(k, v)| {
                                (k.as_str().to_string(), v.to_str().unwrap_or("").to_string())
                            })
                            .collect();
                        r.lock().unwrap().push(("dokploy".to_string(), hdrs, body));
                        Json(serde_json::json!({"ok": true}))
                    }
                }),
            )
            .route(
                "/redirect",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", "/redirect-target")
                        .body(axum::body::Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/redirect-target",
                post(move || {
                    let flag = redir_hit_post.clone();
                    async move {
                        flag.store(true, Ordering::SeqCst);
                        "should never be reached"
                    }
                })
                .get(move || {
                    let flag = redir_hit_get.clone();
                    async move {
                        flag.store(true, Ordering::SeqCst);
                        "should never be reached"
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. 1Panel
        let rep_1p = trigger_external_deploy(
            &dir,
            "demo-app",
            "1panel",
            "2.0.0",
            Some(&format!("http://{addr}/1panel")),
            Some("tok-1p"),
            false,
        )
        .await
        .unwrap();
        assert!(rep_1p.triggered);
        assert!(
            !rep_1p.response_excerpt.contains("superSecret999")
                && !rep_1p.response_excerpt.contains("sk-live1234567890abcdef"),
            "N-26 excerpt must redact secrets: {}",
            rep_1p.response_excerpt
        );

        // 2. Coolify
        let rep_co = trigger_external_deploy(
            &dir,
            "demo-app",
            "coolify",
            "2.0.0",
            Some(&format!("http://{addr}/coolify")),
            Some("tok-co"),
            false,
        )
        .await
        .unwrap();
        assert!(rep_co.triggered);

        // 3. Dokploy
        let rep_dk = trigger_external_deploy(
            &dir,
            "demo-app",
            "dokploy",
            "2.0.0",
            Some(&format!("http://{addr}/dokploy")),
            Some("tok-dk"),
            false,
        )
        .await
        .unwrap();
        assert!(rep_dk.triggered);

        // 4. N-06 Redirect MUST be refused without following
        let rep_redir = trigger_external_deploy(
            &dir,
            "demo-app",
            "coolify",
            "2.0.0",
            Some(&format!("http://{addr}/redirect")),
            Some("tok-secret"),
            false,
        )
        .await
        .unwrap();
        assert!(!rep_redir.triggered);
        assert_eq!(rep_redir.http_status, Some(302));
        assert!(rep_redir.response_excerpt.contains("重定向"));
        assert!(
            !redirect_target_hit.load(Ordering::SeqCst),
            "redirect target MUST NEVER be requested"
        );

        let items = recorded.lock().unwrap().clone();
        assert_eq!(items.len(), 3);

        // Inspect 1Panel headers & payload
        let (_, h1, p1) = &items[0];
        let get_h = |hdrs: &[(String, String)], name: &str| -> Option<String> {
            hdrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let ts1 = get_h(h1, "1panel-timestamp").expect("1Panel-Timestamp");
        assert_eq!(
            get_h(h1, "1panel-token").as_deref(),
            Some(md5_hex(format!("1paneltok-1p{ts1}").as_bytes()).as_str())
        );
        assert_eq!(get_h(h1, "x-1panel-token").as_deref(), Some("tok-1p"));
        assert!(
            get_h(h1, "authorization").is_none(),
            "1Panel must not send redundant Bearer header"
        );
        assert_eq!(p1["name"], "demo-app");
        assert_eq!(p1["content"], compose_body);
        assert_eq!(p1["env_example_content"], "APP_PORT=8080\nDB_PASS=\n");
        assert!(p1["dockerfiles"]["Dockerfile"].as_str().unwrap().contains("USER nginx"));
        assert!(p1["dockerfiles"]["Dockerfile.api"].as_str().unwrap().contains("USER appuser"));
        assert_eq!(p1["archive_filename"], "demo-app-v2.0.0-delivery.tar.gz");
        assert_eq!(p1["archive_base64"], B64.encode(archive_bytes));

        // Inspect Coolify headers & payload
        let (_, h2, p2) = &items[1];
        assert_eq!(get_h(h2, "authorization").as_deref(), Some("Bearer tok-co"));
        assert_eq!(p2["docker_compose_raw"], compose_body);
        assert_eq!(p2["tag"], "v2.0.0");
        assert_eq!(p2["force"], true);

        // Inspect Dokploy headers & payload
        let (_, h3, p3) = &items[2];
        assert_eq!(get_h(h3, "x-api-key").as_deref(), Some("tok-dk"));
        assert!(
            get_h(h3, "authorization").is_none(),
            "Dokploy must not send redundant Bearer header"
        );
        assert_eq!(p3["composeRaw"], compose_body);
        assert_eq!(p3["sourceType"], "raw");

        // N-26: deploy-history.json MUST NOT contain raw secrets
        let history_raw = fs::read_to_string(dir.join(".wpmmcc-dev/deploy-history.json")).unwrap();
        assert!(!history_raw.contains("superSecret999"));
        assert!(!history_raw.contains("sk-live1234567890abcdef"));
        assert!(history_raw.contains("***REDACTED***"));

        srv.abort();
        let _ = fs::remove_dir_all(dir);
    }
}
