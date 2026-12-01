//! Direct peer TCP/LAN/IPv6 delivery with automatic metered official relay fallback (`DOC-08`).

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::P2pError;
use crate::e2ee::{
    SealedEnvelope, e2ee_key_fingerprint, open_e2ee_bundle, peek_e2ee_bundle_meta,
    verify_e2ee_bundle_signature,
};
use crate::identity::{DeviceIdentity, derive_node_id, verify_ed25519};

pub const DEFAULT_MAX_TRANSPORT_BUNDLE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DIRECT_LINE_BYTES: usize = 2048;

pub fn max_transport_bundle_bytes_from_env() -> u64 {
    if let Ok(raw) = std::env::var("WPMMCC_P2P_MAX_BUNDLE_BYTES")
        && let Ok(v) = raw.trim().parse::<u64>()
        && v > 0
    {
        return v;
    }
    DEFAULT_MAX_TRANSPORT_BUNDLE_BYTES
}
pub const DIRECT_PULL_MAX_SKEW_SECS: i64 = 60;
pub const DIRECT_PULL_REPLAY_TTL_SECS: i64 = 120;
pub const MAX_DIRECT_PULL_NONCES: usize = 4096;

pub const RELAY_TICKET_VERSION_V2: u32 = 2;

fn default_relay_ticket_version_legacy() -> u32 {
    1
}

/// Short-lived Ed25519-signed relay admission ticket issued by `cloud-api`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTicket {
    #[serde(default = "default_relay_ticket_version_legacy")]
    pub version: u32,
    pub ticket_id: String,
    #[serde(default)]
    pub reservation_id: String,
    #[serde(default)]
    pub relay_id: String,
    pub user_id: String,
    pub shared_project_id: String,
    pub node_id: String,
    pub max_bps: u64,
    #[serde(default)]
    pub reserved_bytes: u64,
    pub remaining_bytes: u64,
    #[serde(default)]
    pub issued_used_bytes: u64,
    pub expires_at: i64,
    pub signature_b64: String,
}

impl RelayTicket {
    /// Deterministic payload string signed by `cloud-api` and verified offline by `relay-server`.
    pub fn canonical_signing_message(&self) -> String {
        format!(
            "v{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.version,
            self.ticket_id,
            self.reservation_id,
            self.relay_id,
            self.user_id,
            self.shared_project_id,
            self.node_id,
            self.max_bps,
            self.reserved_bytes,
            self.remaining_bytes,
            self.issued_used_bytes,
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
                    let len = u32::from_be_bytes(len_buf) as u64;
                    let limit = max_transport_bundle_bytes_from_env();
                    if len == 0 || len > limit {
                        return;
                    }
                    let Ok(alloc_len) = usize::try_from(len) else {
                        return;
                    };
                    let mut body = vec![0u8; alloc_len];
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

/// Leased E2EE envelope returned by `GET /v1/relay/poll` awaiting explicit ACK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolledRelayEnvelope {
    pub envelope_id: String,
    pub envelope: SealedEnvelope,
}

/// Pull leased E2EE envelopes for this device from `relay-server` WITHOUT deleting them yet.
/// Call `ack_relay_envelopes` after durable local processing to remove them from the relay mailbox.
pub async fn poll_relay_inbox_leased(
    relay_url: &str,
    relay_ticket: &RelayTicket,
) -> Result<Vec<PolledRelayEnvelope>, P2pError> {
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
        #[serde(default)]
        items: Vec<PolledRelayEnvelope>,
        #[serde(default)]
        envelopes: Vec<SealedEnvelope>,
    }
    let parsed: PollResp = resp
        .json()
        .await
        .map_err(|e| P2pError::Transport(format!("解析中转响应失败: {e}")))?;
    if !parsed.items.is_empty() {
        return Ok(parsed.items);
    }
    Ok(parsed
        .envelopes
        .into_iter()
        .map(|envelope| PolledRelayEnvelope {
            envelope_id: String::new(),
            envelope,
        })
        .collect())
}

/// Explicitly acknowledge processed relay mailbox envelopes so `relay-server` deletes them.
pub async fn ack_relay_envelopes(
    relay_url: &str,
    relay_ticket: &RelayTicket,
    envelope_ids: &[String],
) -> Result<u64, P2pError> {
    let ids: Vec<String> = envelope_ids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() {
        return Ok(0);
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .no_proxy()
        .build()
        .map_err(|e| P2pError::Transport(e.to_string()))?;

    let endpoint = format!("{}/v1/relay/ack", relay_url.trim_end_matches('/'));
    let resp = client
        .post(&endpoint)
        .header("X-Relay-Ticket", relay_ticket.to_header_b64()?)
        .json(&serde_json::json!({ "envelope_ids": ids }))
        .send()
        .await
        .map_err(|e| P2pError::Transport(format!("确认中转信箱消息失败: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(P2pError::Transport(format!(
            "确认中转信箱消息失败 ({status}): {body}"
        )));
    }
    let val: serde_json::Value = resp.json().await.unwrap_or_default();
    Ok(val["acked_count"].as_u64().unwrap_or(0))
}

/// Pull queued E2EE envelopes for this device from `relay-server` and ACK them on receipt.
pub async fn poll_relay_inbox(
    relay_url: &str,
    relay_ticket: &RelayTicket,
) -> Result<Vec<SealedEnvelope>, P2pError> {
    let items = poll_relay_inbox_leased(relay_url, relay_ticket).await?;
    let ack_ids: Vec<String> = items
        .iter()
        .map(|i| i.envelope_id.clone())
        .filter(|id| !id.is_empty())
        .collect();
    if !ack_ids.is_empty() {
        let _ = ack_relay_envelopes(relay_url, relay_ticket, &ack_ids).await;
    }
    Ok(items.into_iter().map(|i| i.envelope).collect())
}

/// Optional callback resolving a locally known 256-bit E2EE project key by `shared_project_id`
/// so `DirectSyncListener` can verify ChaCha20-Poly1305 AEAD tags before replying `OK`.
pub type ProjectKeyResolver = Arc<dyn Fn(&str) -> Option<[u8; 32]> + Send + Sync>;

/// Active project member metadata returned by [`DirectPullMemberVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPullMember {
    pub public_key_b64: String,
    pub current_key_epoch: u64,
}

/// Fail-closed authorization error returned by [`DirectPullMemberVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectPullVerifyError {
    NotMember(String),
    Unavailable(String),
}

/// Async verifier checking that `(shared_project_id, requester_node_id, requested_key_epoch)`
/// belongs to an active shared-project member before serving `PULL_V2`.
pub type DirectPullMemberVerifier = Arc<
    dyn Fn(
            String,
            String,
            u64,
        )
            -> Pin<Box<dyn Future<Output = Result<VerifiedPullMember, DirectPullVerifyError>> + Send>>
        + Send
        + Sync,
>;

#[derive(Default)]
struct NonceReplayCache {
    order: VecDeque<(String, String, i64)>,
    seen: HashSet<(String, String)>,
}

impl NonceReplayCache {
    fn check_and_insert(&mut self, node_id: &str, nonce: &str, now_unix: i64) -> bool {
        while let Some((old_node, old_nonce, seen_ts)) = self.order.front() {
            if now_unix.saturating_sub(*seen_ts) > DIRECT_PULL_REPLAY_TTL_SECS
                || self.order.len() >= MAX_DIRECT_PULL_NONCES
            {
                let key = (old_node.clone(), old_nonce.clone());
                self.order.pop_front();
                self.seen.remove(&key);
            } else {
                break;
            }
        }
        let key = (node_id.to_string(), nonce.to_string());
        if self.seen.contains(&key) {
            return false;
        }
        self.seen.insert(key.clone());
        self.order.push_back((key.0, key.1, now_unix));
        true
    }
}

/// Canonical signing payload for `DirectSyncListener` `PULL_V2` requester authentication.
pub fn direct_pull_signing_message(
    shared_project_id: &str,
    transfer_id: &str,
    node_id: &str,
    key_epoch: u64,
    ts_unix: i64,
    nonce: &str,
) -> String {
    format!(
        "WPMPULL2|{shared_project_id}|{transfer_id}|{node_id}|{key_epoch}|{ts_unix}|{nonce}"
    )
}

fn is_valid_pull_token(tok: &str) -> bool {
    !tok.is_empty()
        && !tok.contains('|')
        && !tok.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Discover candidate direct-P2P TCP addresses (`ip:port`) to advertise in cloud rendezvous.
///
/// Order:
/// 1. Explicit `WPMMCC_P2P_ADVERTISE_ADDR` env override (comma-separated) if non-empty.
/// 2. Active non-loopback LAN IPv4 discovered via pure-Rust connected UDP socket routing probe
///    (zero packets transmitted on the wire, zero unsafe code).
/// 3. `127.0.0.1:<bound_port>` fallback ONLY when no explicit or non-loopback LAN IP exists.
fn is_routable_lan_candidate(ip: std::net::IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            // Exclude link-local (169.254.0.0/16) and RFC 2544 TUN/fake-ip ranges (198.18.0.0/15).
            !(a == 169 && b == 254) && !(a == 198 && (b == 18 || b == 19))
        }
        std::net::IpAddr::V6(_) => true,
    }
}

pub fn discover_candidate_direct_addrs(bound_port: u16) -> Vec<String> {
    let mut addrs: Vec<String> = Vec::new();
    if let Ok(raw) = std::env::var("WPMMCC_P2P_ADVERTISE_ADDR") {
        for item in raw.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() && !addrs.iter().any(|a| a == trimmed) {
                addrs.push(trimmed.to_string());
            }
        }
    }
    if bound_port > 0 {
        for probe in [
            "192.168.1.1:80",
            "192.168.0.1:80",
            "10.0.0.1:80",
            "10.255.255.255:80",
            "172.16.0.1:80",
            "198.51.100.1:80",
        ] {
            if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
                && sock.connect(probe).is_ok()
                && let Ok(local) = sock.local_addr()
            {
                let ip = local.ip();
                if is_routable_lan_candidate(ip) {
                    let candidate = format!("{ip}:{bound_port}");
                    if !addrs.iter().any(|a| a == &candidate) {
                        addrs.push(candidate);
                    }
                    break;
                }
            }
        }
        if addrs.is_empty() {
            addrs.push(format!("127.0.0.1:{bound_port}"));
        }
    }
    addrs
}

/// An encrypted E2EE sync bundle stored in the local direct-P2P listener inbox/cache.
#[derive(Debug, Clone)]
pub struct DirectReceivedBundle {
    pub shared_project_id: String,
    pub transfer_id: String,
    pub wire_bytes: Vec<u8>,
    pub bundle_blake3: String,
    pub sender_node_id: String,
    pub e2ee_key_fingerprint: Option<String>,
    pub files_packed: u32,
    pub received_at: String,
    pub is_incoming: bool,
}

/// Direct TCP sync server accepting/serving `WPME2EE1` encrypted bundles without Relay quota.
pub struct DirectSyncListener {
    pub addr: String,
    port: u16,
    bundles: Arc<Mutex<BTreeMap<(String, String), DirectReceivedBundle>>>,
    task: JoinHandle<()>,
}

impl DirectSyncListener {
    pub async fn bind(listen_addr: &str) -> Result<Self, P2pError> {
        Self::bind_with_auth(listen_addr, None, None).await
    }

    pub async fn bind_with_key_resolver(
        listen_addr: &str,
        key_resolver: Option<ProjectKeyResolver>,
    ) -> Result<Self, P2pError> {
        Self::bind_with_auth(listen_addr, key_resolver, None).await
    }

    pub async fn bind_with_auth(
        listen_addr: &str,
        key_resolver: Option<ProjectKeyResolver>,
        member_verifier: Option<DirectPullMemberVerifier>,
    ) -> Result<Self, P2pError> {
        Self::bind_with_limits(
            listen_addr,
            key_resolver,
            member_verifier,
            max_transport_bundle_bytes_from_env(),
        )
        .await
    }

    pub async fn bind_with_limits(
        listen_addr: &str,
        key_resolver: Option<ProjectKeyResolver>,
        member_verifier: Option<DirectPullMemberVerifier>,
        max_bundle_bytes: u64,
    ) -> Result<Self, P2pError> {
        let max_bundle_bytes = max_bundle_bytes.max(1);
        let listener = TcpListener::bind(listen_addr)
            .await
            .map_err(|e| P2pError::Transport(format!("绑定 P2P 同步直连端口失败: {e}")))?;
        let sock_addr = listener
            .local_addr()
            .map_err(|e| P2pError::Transport(format!("读取直连监听地址失败: {e}")))?;
        let local_addr = sock_addr.to_string();
        let port = sock_addr.port();
        let bundles: Arc<Mutex<BTreeMap<(String, String), DirectReceivedBundle>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let replay_cache = Arc::new(Mutex::new(NonceReplayCache::default()));
        let bundles_bg = bundles.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let store = bundles_bg.clone();
                let resolver = key_resolver.clone();
                let verifier = member_verifier.clone();
                let replay = replay_cache.clone();
                tokio::spawn(async move {
                    let _ = handle_direct_sync_conn(
                        stream,
                        store,
                        resolver,
                        verifier,
                        replay,
                        max_bundle_bytes,
                    )
                    .await;
                });
            }
        });

        Ok(Self {
            addr: local_addr,
            port,
            bundles,
            task,
        })
    }

    /// Return the bound TCP port number for LAN candidate address discovery.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Stage an outgoing E2EE bundle locally so remote peers may also `PULL` it directly.
    pub async fn stage_outgoing(
        &self,
        shared_project_id: &str,
        transfer_id: &str,
        wire_bytes: Vec<u8>,
        files_packed: u32,
        e2ee_key_fingerprint: Option<String>,
    ) {
        let bundle_blake3 = blake3::hash(&wire_bytes).to_hex().to_string();
        let sender_node_id = peek_e2ee_bundle_meta(&wire_bytes)
            .map(|m| m.sender_node_id)
            .unwrap_or_default();
        self.bundles.lock().await.insert(
            (shared_project_id.to_string(), transfer_id.to_string()),
            DirectReceivedBundle {
                shared_project_id: shared_project_id.to_string(),
                transfer_id: transfer_id.to_string(),
                wire_bytes,
                bundle_blake3,
                sender_node_id,
                e2ee_key_fingerprint,
                files_packed,
                received_at: Utc::now().to_rfc3339(),
                is_incoming: false,
            },
        );
    }

    /// List incoming bundles pushed directly to this peer for `shared_project_id`.
    pub async fn list_inbox(&self, shared_project_id: &str) -> Vec<DirectReceivedBundle> {
        let guard = self.bundles.lock().await;
        guard
            .values()
            .filter(|b| b.shared_project_id == shared_project_id && b.is_incoming)
            .cloned()
            .collect()
    }

    /// Fetch a cached direct bundle (incoming or staged) by `(shared_project_id, transfer_id)`.
    pub async fn get_bundle(
        &self,
        shared_project_id: &str,
        transfer_id: &str,
    ) -> Option<DirectReceivedBundle> {
        self.bundles
            .lock()
            .await
            .get(&(shared_project_id.to_string(), transfer_id.to_string()))
            .cloned()
    }

    /// Remove a direct bundle from the local inbox cache after it has been applied.
    pub async fn remove_inbox_item(&self, shared_project_id: &str, transfer_id: &str) {
        self.bundles
            .lock()
            .await
            .remove(&(shared_project_id.to_string(), transfer_id.to_string()));
    }
}

impl Drop for DirectSyncListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn write_direct_err(stream: &mut TcpStream, msg: &[u8]) {
    let _ = stream.write_all(msg).await;
    let _ = stream.flush().await;
}

async fn handle_direct_sync_conn(
    stream: TcpStream,
    store: Arc<Mutex<BTreeMap<(String, String), DirectReceivedBundle>>>,
    key_resolver: Option<ProjectKeyResolver>,
    member_verifier: Option<DirectPullMemberVerifier>,
    replay_cache: Arc<Mutex<NonceReplayCache>>,
    max_bundle_bytes: u64,
) -> Result<(), P2pError> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .map_err(|_| P2pError::Transport("直连请求头超时".to_string()))?
        .map_err(P2pError::Io)?;
    if n == 0 || line.len() > MAX_DIRECT_LINE_BYTES {
        return Ok(());
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["PUSH", shared_project_id, transfer_id, files_packed_s, len_s] => {
            let files_packed = files_packed_s.parse::<u32>().unwrap_or(0);
            let len = len_s
                .parse::<u64>()
                .map_err(|_| P2pError::Transport("无效的 PUSH 长度".to_string()))?;
            if len == 0 {
                write_direct_err(reader.get_mut(), b"ERR INVALID_LEN\n").await;
                return Ok(());
            }
            if len > max_bundle_bytes {
                write_direct_err(reader.get_mut(), b"ERR BUNDLE_TOO_LARGE\n").await;
                return Ok(());
            }
            let Ok(alloc_len) = usize::try_from(len) else {
                write_direct_err(reader.get_mut(), b"ERR BUNDLE_TOO_LARGE\n").await;
                return Ok(());
            };
            let mut body = vec![0u8; alloc_len];
            tokio::time::timeout(Duration::from_secs(15), reader.read_exact(&mut body))
                .await
                .map_err(|_| P2pError::Transport("直连读取同步包超时".to_string()))?
                .map_err(P2pError::Io)?;

            // R-08: Always verify Ed25519 signature & project/transfer binding BEFORE accepting or replying OK.
            let header = match verify_e2ee_bundle_signature(&body, shared_project_id) {
                Ok(h) if h.transfer_id == *transfer_id => h,
                _ => {
                    write_direct_err(reader.get_mut(), b"ERR AUTH_FAILED\n").await;
                    return Ok(());
                }
            };

            // R-08: If local project E2EE key is available, also authenticate ChaCha20-Poly1305 AEAD tag.
            let mut verified_key_fp: Option<String> = None;
            if let Some(ref resolver) = key_resolver
                && let Some(key) = resolver(shared_project_id)
            {
                if open_e2ee_bundle(&body, &key, shared_project_id).is_err() {
                    write_direct_err(reader.get_mut(), b"ERR AUTH_FAILED\n").await;
                    return Ok(());
                }
                verified_key_fp = Some(e2ee_key_fingerprint(&key));
            }

            let bundle_blake3 = blake3::hash(&body).to_hex().to_string();
            store.lock().await.insert(
                ((*shared_project_id).to_string(), (*transfer_id).to_string()),
                DirectReceivedBundle {
                    shared_project_id: (*shared_project_id).to_string(),
                    transfer_id: (*transfer_id).to_string(),
                    wire_bytes: body,
                    bundle_blake3: bundle_blake3.clone(),
                    sender_node_id: header.sender_node_id,
                    e2ee_key_fingerprint: verified_key_fp,
                    files_packed,
                    received_at: Utc::now().to_rfc3339(),
                    is_incoming: true,
                },
            );
            let reply = format!("OK {bundle_blake3}\n");
            let _ = reader.get_mut().write_all(reply.as_bytes()).await;
            let _ = reader.get_mut().flush().await;
        }
        ["PULL", ..] => {
            write_direct_err(reader.get_mut(), b"ERR AUTH_REQUIRED\n").await;
        }
        [
            "PULL_V2",
            shared_project_id,
            transfer_id,
            node_id,
            key_epoch_s,
            ts_unix_s,
            nonce,
            sig_b64,
        ] => {
            if !is_valid_pull_token(shared_project_id)
                || !is_valid_pull_token(transfer_id)
                || !is_valid_pull_token(node_id)
                || !is_valid_pull_token(nonce)
                || !(16..=128).contains(&nonce.len())
                || !is_valid_pull_token(sig_b64)
            {
                write_direct_err(reader.get_mut(), b"ERR INVALID_REQUEST\n").await;
                return Ok(());
            }
            let Ok(key_epoch) = key_epoch_s.parse::<u64>() else {
                write_direct_err(reader.get_mut(), b"ERR INVALID_REQUEST\n").await;
                return Ok(());
            };
            let Ok(ts_unix) = ts_unix_s.parse::<i64>() else {
                write_direct_err(reader.get_mut(), b"ERR INVALID_REQUEST\n").await;
                return Ok(());
            };

            let now_unix = Utc::now().timestamp();
            if now_unix.abs_diff(ts_unix) > DIRECT_PULL_MAX_SKEW_SECS as u64 {
                write_direct_err(reader.get_mut(), b"ERR TIMESTAMP_EXPIRED\n").await;
                return Ok(());
            }

            let Some(ref verifier) = member_verifier else {
                write_direct_err(reader.get_mut(), b"ERR AUTH_REQUIRED\n").await;
                return Ok(());
            };

            let member = match verifier(
                (*shared_project_id).to_string(),
                (*node_id).to_string(),
                key_epoch,
            )
            .await
            {
                Ok(m) => m,
                Err(DirectPullVerifyError::NotMember(_)) => {
                    write_direct_err(reader.get_mut(), b"ERR NOT_MEMBER\n").await;
                    return Ok(());
                }
                Err(DirectPullVerifyError::Unavailable(_)) => {
                    write_direct_err(reader.get_mut(), b"ERR AUTH_UNAVAILABLE\n").await;
                    return Ok(());
                }
            };

            if member.current_key_epoch > 0 && key_epoch != member.current_key_epoch {
                write_direct_err(reader.get_mut(), b"ERR STALE_EPOCH\n").await;
                return Ok(());
            }

            let Ok(pub_bytes) = B64.decode(member.public_key_b64.as_bytes()) else {
                write_direct_err(reader.get_mut(), b"ERR AUTH_FAILED\n").await;
                return Ok(());
            };
            if derive_node_id(&pub_bytes) != *node_id {
                write_direct_err(reader.get_mut(), b"ERR AUTH_FAILED\n").await;
                return Ok(());
            }

            let signing_msg = direct_pull_signing_message(
                shared_project_id,
                transfer_id,
                node_id,
                key_epoch,
                ts_unix,
                nonce,
            );
            if !verify_ed25519(&member.public_key_b64, signing_msg.as_bytes(), sig_b64) {
                write_direct_err(reader.get_mut(), b"ERR AUTH_FAILED\n").await;
                return Ok(());
            }

            // Insert into bounded replay LRU strictly AFTER Ed25519 signature verification
            // so unauthenticated callers cannot pollute the nonce cache.
            if !replay_cache
                .lock()
                .await
                .check_and_insert(node_id, nonce, now_unix)
            {
                write_direct_err(reader.get_mut(), b"ERR REPLAY_DETECTED\n").await;
                return Ok(());
            }

            let found = store
                .lock()
                .await
                .get(&((*shared_project_id).to_string(), (*transfer_id).to_string()))
                .cloned();
            match found {
                Some(item) => {
                    let hdr = format!("OK {}\n", item.wire_bytes.len());
                    reader.get_mut().write_all(hdr.as_bytes()).await?;
                    reader.get_mut().write_all(&item.wire_bytes).await?;
                    reader.get_mut().flush().await?;
                }
                None => {
                    write_direct_err(reader.get_mut(), b"ERR NOT_FOUND\n").await;
                }
            }
        }
        _ => {
            write_direct_err(reader.get_mut(), b"ERR UNKNOWN_CMD\n").await;
        }
    }
    Ok(())
}

/// Push an encrypted `WPME2EE1` wire bundle directly to a peer's `DirectSyncListener` over TCP.
pub async fn direct_push_bundle(
    addr: &str,
    shared_project_id: &str,
    transfer_id: &str,
    files_packed: u32,
    wire_bytes: &[u8],
) -> Result<String, P2pError> {
    direct_push_bundle_with_limit(
        addr,
        shared_project_id,
        transfer_id,
        files_packed,
        wire_bytes,
        max_transport_bundle_bytes_from_env(),
    )
    .await
}

/// Push an encrypted `WPME2EE1` wire bundle directly with explicit `max_bundle_bytes` bound.
pub async fn direct_push_bundle_with_limit(
    addr: &str,
    shared_project_id: &str,
    transfer_id: &str,
    files_packed: u32,
    wire_bytes: &[u8],
    max_bundle_bytes: u64,
) -> Result<String, P2pError> {
    if (wire_bytes.len() as u64) > max_bundle_bytes {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 直连推送包体积 {} bytes 超出上限 {} bytes",
            wire_bytes.len(),
            max_bundle_bytes
        )));
    }
    let stream = tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(addr))
        .await
        .map_err(|_| P2pError::Transport(format!("直连节点 {addr} 超时")))?
        .map_err(|e| P2pError::Transport(format!("直连节点 {addr} 失败: {e}")))?;

    let mut reader = BufReader::new(stream);
    let header = format!(
        "PUSH {shared_project_id} {transfer_id} {files_packed} {}\n",
        wire_bytes.len()
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        reader.get_mut().write_all(header.as_bytes()).await?;
        reader.get_mut().write_all(wire_bytes).await?;
        reader.get_mut().flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| P2pError::Transport(format!("直连推送至 {addr} 写入超时")))?
    .map_err(P2pError::Io)?;

    let mut reply = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut reply))
        .await
        .map_err(|_| P2pError::Transport(format!("等待直连节点 {addr} 确认超时")))?
        .map_err(P2pError::Io)?;

    let trimmed = reply.trim();
    if let Some(remote_hash) = trimmed.strip_prefix("OK ") {
        let local_hash = blake3::hash(wire_bytes).to_hex().to_string();
        if !remote_hash.eq_ignore_ascii_case(&local_hash) {
            return Err(P2pError::Transport(format!(
                "直连对端返回摘要不一致: expected {local_hash}, got {remote_hash}"
            )));
        }
        Ok(local_hash)
    } else {
        Err(P2pError::Transport(format!(
            "直连节点 {addr} 拒收同步包: {trimmed}"
        )))
    }
}

/// Pull an encrypted `WPME2EE1` wire bundle directly from a peer's `DirectSyncListener` over TCP
/// using legacy unauthenticated `PULL` (rejected by listeners with `ERR AUTH_REQUIRED`).
pub async fn direct_pull_bundle(
    addr: &str,
    shared_project_id: &str,
    transfer_id: &str,
) -> Result<Vec<u8>, P2pError> {
    let req = format!("PULL {shared_project_id} {transfer_id}\n");
    send_direct_pull_line(addr, &req, max_transport_bundle_bytes_from_env()).await
}

/// Pull an encrypted `WPME2EE1` wire bundle directly from a peer's `DirectSyncListener` over TCP
/// with Ed25519 requester authentication (`PULL_V2`).
pub async fn direct_pull_bundle_v2(
    addr: &str,
    shared_project_id: &str,
    transfer_id: &str,
    identity: &DeviceIdentity,
    key_epoch: u64,
) -> Result<Vec<u8>, P2pError> {
    direct_pull_bundle_v2_with_limit(
        addr,
        shared_project_id,
        transfer_id,
        identity,
        key_epoch,
        max_transport_bundle_bytes_from_env(),
    )
    .await
}

/// Pull an encrypted `WPME2EE1` wire bundle directly (`PULL_V2`) with explicit `max_bundle_bytes` bound.
pub async fn direct_pull_bundle_v2_with_limit(
    addr: &str,
    shared_project_id: &str,
    transfer_id: &str,
    identity: &DeviceIdentity,
    key_epoch: u64,
    max_bundle_bytes: u64,
) -> Result<Vec<u8>, P2pError> {
    let ts_unix = Utc::now().timestamp();
    let nonce = Uuid::new_v4().simple().to_string();
    let msg = direct_pull_signing_message(
        shared_project_id,
        transfer_id,
        &identity.node_id,
        key_epoch,
        ts_unix,
        &nonce,
    );
    let sig_b64 = B64.encode(identity.sign(msg.as_bytes()));
    let req = format!(
        "PULL_V2 {shared_project_id} {transfer_id} {} {key_epoch} {ts_unix} {nonce} {sig_b64}\n",
        identity.node_id
    );
    send_direct_pull_line(addr, &req, max_bundle_bytes).await
}

async fn send_direct_pull_line(
    addr: &str,
    req: &str,
    max_bundle_bytes: u64,
) -> Result<Vec<u8>, P2pError> {
    let stream = tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(addr))
        .await
        .map_err(|_| P2pError::Transport(format!("直连节点 {addr} 超时")))?
        .map_err(|e| P2pError::Transport(format!("直连节点 {addr} 失败: {e}")))?;

    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(req.as_bytes()).await?;
    reader.get_mut().flush().await?;

    let mut reply = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut reply))
        .await
        .map_err(|_| P2pError::Transport(format!("直连拉取响应头超时 ({addr})")))?
        .map_err(P2pError::Io)?;

    let trimmed = reply.trim();
    let Some(len_s) = trimmed.strip_prefix("OK ") else {
        return Err(P2pError::Transport(format!(
            "直连拉取失败 ({addr}): {trimmed}"
        )));
    };
    let len = len_s
        .parse::<u64>()
        .map_err(|_| P2pError::Transport(format!("直连拉取返回无效长度: {len_s}")))?;
    if len == 0 {
        return Err(P2pError::Transport(format!("直连同步包大小非法: {len}")));
    }
    if len > max_bundle_bytes {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 直连拉取包体积 {len} bytes 超出上限 {max_bundle_bytes} bytes"
        )));
    }
    let Ok(alloc_len) = usize::try_from(len) else {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 直连拉取包体积 {len} bytes 超出平台内存寻址限制"
        )));
    };
    let mut body = vec![0u8; alloc_len];
    tokio::time::timeout(Duration::from_secs(15), reader.read_exact(&mut body))
        .await
        .map_err(|_| P2pError::Transport(format!("直连读取同步包体超时 ({addr})")))?
        .map_err(P2pError::Io)?;
    Ok(body)
}
