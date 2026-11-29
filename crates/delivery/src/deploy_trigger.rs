//! External deployment trigger adapters for 1Panel, Coolify, Dokploy (HTTPS/loopback webhooks)
//! and pure-Rust SSH (`russh`, zero OpenSSL) remote deploy execution.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use russh::client;
use russh::keys::{PrivateKeyWithHashAlg, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::time::timeout;
use wpmmcc_protocol::DeployTriggerReport;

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

struct SshClientHandler;

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Validate that non-SSH HTTP webhook URLs use `https://` unless targeting strict loopback addresses.
pub fn validate_webhook_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("部署目标地址不能为空".to_string());
    }
    if trimmed.starts_with("https://") {
        return Ok(trimmed.to_string());
    }
    if let Some(after) = trimmed.strip_prefix("http://") {
        let host_port = after.split('/').next().unwrap_or("");
        let is_loopback = host_port.starts_with("127.0.0.1")
            || host_port.starts_with("localhost")
            || host_port.starts_with("[::1]");
        if is_loopback {
            return Ok(trimmed.to_string());
        }
        return Err(
            "安全门禁拦截：除本地环回地址外，外部部署 Webhook 必须使用 https:// 协议"
                .to_string(),
        );
    }
    Err(format!("无效的 Webhook URL 协议: {trimmed}"))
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

fn sanitize_excerpt(raw: &str) -> String {
    raw.chars().take(512).collect()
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

    let compose_rel = format!("releases/v{clean_ver}/deploy/docker-compose.prod.yml");
    let command_preview = match kind {
        DeployTargetKind::Ssh => {
            format!("cd /srv/{project_slug} && docker compose -f {compose_rel} up -d")
        }
        _ => {
            let url_disp = clean_endpoint.as_deref().unwrap_or("<dry-run-no-endpoint>");
            format!(
                "POST {url_disp} {{\"target\":\"{}\",\"project_slug\":\"{project_slug}\",\"version\":\"{clean_ver}\"}}",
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
        return trigger_ssh_deploy(&ep, token_clean, clean_ver, &command_preview).await;
    }

    let valid_url = validate_webhook_url(&ep)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

    let payload = serde_json::json!({
        "project_slug": project_slug,
        "version": clean_ver,
        "target": kind.as_str(),
        "release_dir": project_root.join("releases").join(format!("v{clean_ver}")).to_string_lossy(),
        "compose_file": compose_rel,
    });

    let mut req = client.post(&valid_url).json(&payload);
    if let Some(tok) = token_clean {
        req = match kind {
            DeployTargetKind::OnePanel => req
                .header("X-1Panel-Token", tok)
                .bearer_auth(tok),
            DeployTargetKind::Coolify => req.bearer_auth(tok),
            DeployTargetKind::Dokploy => req.header("X-API-Key", tok).bearer_auth(tok),
            DeployTargetKind::Ssh => req,
        };
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("触发 {} 部署 Webhook 失败: {e}", kind.as_str()))?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();

    Ok(DeployTriggerReport {
        target: kind.as_str().to_string(),
        version: clean_ver.to_string(),
        endpoint: Some(valid_url),
        dry_run: false,
        triggered: status.is_success(),
        token_configured,
        http_status: Some(status.as_u16() as u32),
        command_preview,
        response_excerpt: sanitize_excerpt(&body),
    })
}

async fn trigger_ssh_deploy(
    endpoint: &str,
    token: Option<&str>,
    version: &str,
    command_preview: &str,
) -> Result<DeployTriggerReport, String> {
    let (user, host, port) = parse_ssh_target(endpoint)?;
    let cfg = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(6)),
        ..Default::default()
    });

    let mut session = timeout(
        Duration::from_secs(6),
        client::connect(cfg, (host.as_str(), port), SshClientHandler),
    )
    .await
    .map_err(|_| format!("连接 SSH {host}:{port} 超时（6s）"))?
    .map_err(|e| format!("建立 SSH 会话失败: {e}"))?;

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

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|e| format!("打开 SSH 通道失败: {e}"))?;
    channel
        .exec(true, command_preview)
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
        assert!(validate_webhook_url("http://remote.example.com/hook").is_err());

        assert_eq!(
            parse_ssh_target("ssh://ops@10.0.0.2:2222").unwrap(),
            ("ops".to_string(), "10.0.0.2".to_string(), 2222)
        );
        assert_eq!(
            parse_ssh_target("prod.server").unwrap(),
            ("deploy".to_string(), "prod.server".to_string(), 22)
        );
    }

    #[tokio::test]
    async fn triggers_panel_webhooks_and_ssh_dry_run_safely() {
        let dir = std::env::temp_dir().join(format!("wpmmcc-trigger-{}", uuid::Uuid::new_v4().simple()));
        type CapturedHook = Arc<Mutex<Option<(String, serde_json::Value)>>>;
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
                        *cap.lock().unwrap() = Some((tok, body));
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
        let (tok, payload) = captured.lock().unwrap().clone().unwrap();
        assert_eq!(tok, "panel-secret-tok");
        assert_eq!(payload["version"], "1.2.3");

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
        assert!(ssh_dry.command_preview.contains("docker compose -f releases/v1.2.3/deploy/docker-compose.prod.yml up -d"));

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
    }
}
