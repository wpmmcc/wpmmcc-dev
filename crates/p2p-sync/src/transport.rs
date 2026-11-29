//! Direct peer TCP/LAN/IPv6 delivery with automatic metered official relay fallback (`DOC-08`).

use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::P2pError;
use crate::e2ee::SealedEnvelope;

const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Short-lived Ed25519-signed relay admission ticket issued by `cloud-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTicket {
    pub ticket_id: String,
    pub user_id: String,
    pub shared_project_id: String,
    pub node_id: String,
    pub max_bps: u64,
    pub remaining_bytes: u64,
    pub expires_at: i64,
    pub signature_b64: String,
}

impl RelayTicket {
    /// Deterministic payload string signed by `cloud-api` and verified offline by `relay-server`.
    pub fn canonical_signing_message(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.ticket_id,
            self.user_id,
            self.shared_project_id,
            self.node_id,
            self.max_bps,
            self.remaining_bytes,
            self.expires_at
        )
    }

    pub fn to_header_b64(&self) -> Result<String, P2pError> {
        let json = serde_json::to_vec(self)?;
        Ok(B64.encode(json))
    }

    pub fn from_header_b64(raw: &str) -> Result<Self, P2pError> {
        let bytes = B64
            .decode(raw.as_bytes())
            .map_err(|e| P2pError::Transport(format!("解码 RelayTicket Base64 失败: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| P2pError::Transport(format!("解析 RelayTicket JSON 失败: {e}")))
    }
}

/// Selected transport route taken by `send_envelope_smart`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportPath {
    DirectP2p { addr: String, bytes: usize },
    OfficialRelay { relay_url: String, bytes_relayed: usize },
}

/// Direct peer receiver listening on a local/LAN/IPv6 TCP socket (zero relay cost).
pub struct DirectPeerServer {
    pub addr: String,
    inbox: Arc<Mutex<Vec<SealedEnvelope>>>,
    task: JoinHandle<()>,
}

impl DirectPeerServer {
    pub async fn bind(listen_addr: &str) -> Result<Self, P2pError> {
        let listener = TcpListener::bind(listen_addr)
            .await
            .map_err(|e| P2pError::Transport(format!("绑定 P2P 直连端口失败: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| P2pError::Transport(format!("读取直连地址失败: {e}")))?
            .to_string();
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let inbox_bg = inbox.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let target = inbox_bg.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    if len == 0 || len > MAX_FRAME_BYTES {
                        return;
                    }
                    let mut body = vec![0u8; len];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if let Ok(env) = serde_json::from_slice::<SealedEnvelope>(&body) {
                        target.lock().await.push(env);
                    }
                });
            }
        });

        Ok(Self {
            addr: local_addr,
            inbox,
            task,
        })
    }

    pub async fn drain_inbox(&self) -> Vec<SealedEnvelope> {
        let mut guard = self.inbox.lock().await;
        std::mem::take(&mut *guard)
    }
}

impl Drop for DirectPeerServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Prefer free unlimited direct peer delivery; fall back cleanly to metered official relay when unreachable.
pub async fn send_envelope_smart(
    direct_addr: Option<&str>,
    relay_url: Option<&str>,
    relay_ticket: Option<&RelayTicket>,
    env: &SealedEnvelope,
) -> Result<TransportPath, P2pError> {
    let payload = serde_json::to_vec(env)?;

    if let Some(addr) = direct_addr.filter(|s| !s.trim().is_empty())
        && let Ok(Ok(mut stream)) = tokio::time::timeout(
            Duration::from_millis(400),
            TcpStream::connect(addr),
        )
        .await
    {
        let len_prefix = (payload.len() as u32).to_be_bytes();
        if stream.write_all(&len_prefix).await.is_ok()
            && stream.write_all(&payload).await.is_ok()
            && stream.flush().await.is_ok()
        {
            return Ok(TransportPath::DirectP2p {
                addr: addr.to_string(),
                bytes: payload.len(),
            });
        }
    }

    let r_url = relay_url
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| P2pError::Transport("直连不可达且未配置官方中转节点".to_string()))?;
    let ticket = relay_ticket
        .ok_or_else(|| P2pError::Transport("直连不可达且缺少有效的 RelayTicket 票据".to_string()))?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .map_err(|e| P2pError::Transport(e.to_string()))?;

    let endpoint = format!("{}/v1/relay/send", r_url.trim_end_matches('/'));
    let resp = client
        .post(&endpoint)
        .header("X-Relay-Ticket", ticket.to_header_b64()?)
        .header("Content-Type", "application/json")
        .body(payload.clone())
        .send()
        .await
        .map_err(|e| P2pError::Transport(format!("连接官方中转失败: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let err_body = resp.text().await.unwrap_or_default();
        return Err(P2pError::Transport(format!(
            "官方中转拒绝 ({status}): {err_body}"
        )));
    }

    Ok(TransportPath::OfficialRelay {
        relay_url: r_url.to_string(),
        bytes_relayed: payload.len(),
    })
}

/// Pull queued E2EE envelopes for this device from `relay-server`.
pub async fn poll_relay_inbox(
    relay_url: &str,
    relay_ticket: &RelayTicket,
) -> Result<Vec<SealedEnvelope>, P2pError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .no_proxy()
        .build()
        .map_err(|e| P2pError::Transport(e.to_string()))?;

    let endpoint = format!("{}/v1/relay/poll", relay_url.trim_end_matches('/'));
    let resp = client
        .get(&endpoint)
        .header("X-Relay-Ticket", relay_ticket.to_header_b64()?)
        .send()
        .await
        .map_err(|e| P2pError::Transport(format!("拉取中转信箱失败: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(P2pError::Transport(format!(
            "拉取中转信箱失败 ({status}): {body}"
        )));
    }

    #[derive(Deserialize)]
    struct PollResp {
        envelopes: Vec<SealedEnvelope>,
    }
    let parsed: PollResp = resp
        .json()
        .await
        .map_err(|e| P2pError::Transport(format!("解析中转响应失败: {e}")))?;
    Ok(parsed.envelopes)
}
