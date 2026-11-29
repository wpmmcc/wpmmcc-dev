//! RFC 5389 STUN Binding discovery + simultaneous UDP hole-punching for direct NAT-traversed E2EE sync.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::P2pError;
use crate::e2ee::SealedEnvelope;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

const PUNCH_PROBE: &[u8] = b"WPMMCC_PUNCH_V1";
const PUNCH_ACK: &[u8] = b"WPMMCC_PUNCH_ACK";
const DATA_MAGIC: &[u8] = b"WPMC1";

/// Build a canonical 20-byte RFC 5389 STUN Binding Request.
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Encode an RFC 5389 STUN Binding Success Response with `XOR-MAPPED-ADDRESS` (`0x0020`).
pub fn encode_stun_xor_mapped_response(tx_id: [u8; 12], peer: SocketAddr) -> Vec<u8> {
    let mut attr_val = Vec::new();
    attr_val.push(0x00);
    let xport = peer.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    match peer.ip() {
        IpAddr::V4(ipv4) => {
            attr_val.push(0x01);
            attr_val.extend_from_slice(&xport.to_be_bytes());
            let raw_ip = u32::from(ipv4);
            let xip = raw_ip ^ STUN_MAGIC_COOKIE;
            attr_val.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(ipv6) => {
            attr_val.push(0x02);
            attr_val.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(&tx_id);
            let octets = ipv6.octets();
            for i in 0..16 {
                attr_val.push(octets[i] ^ mask[i]);
            }
        }
    }

    let attr_len = attr_val.len() as u16;
    let total_attr_block = 4 + attr_val.len();
    let mut pkt = Vec::with_capacity(20 + total_attr_block);
    pkt.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    pkt.extend_from_slice(&(total_attr_block as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    pkt.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    pkt.extend_from_slice(&attr_len.to_be_bytes());
    pkt.extend_from_slice(&attr_val);
    pkt
}

/// Decode an RFC 5389 STUN Binding Success Response extracting reflexive public `SocketAddr`.
pub fn parse_stun_binding_response(
    pkt: &[u8],
    expected_tx_id: &[u8; 12],
) -> Result<SocketAddr, P2pError> {
    if pkt.len() < 20 {
        return Err(P2pError::Transport("STUN 响应长度不足 20 字节".to_string()));
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_SUCCESS || cookie != STUN_MAGIC_COOKIE {
        return Err(P2pError::Transport("无效的 STUN Binding Success 响应头".to_string()));
    }
    if &pkt[8..20] != expected_tx_id {
        return Err(P2pError::Transport("STUN 事务 ID 不匹配".to_string()));
    }
    let body_end = (20 + msg_len).min(pkt.len());
    let mut pos = 20usize;
    let mut mapped_fallback: Option<SocketAddr> = None;

    while pos + 4 <= body_end {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > body_end {
            break;
        }
        let val = &pkt[pos..pos + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS && let Some(addr) = decode_addr_attr(val, true, expected_tx_id) {
            return Ok(addr);
        } else if attr_type == ATTR_MAPPED_ADDRESS && let Some(addr) = decode_addr_attr(val, false, expected_tx_id) {
            mapped_fallback = Some(addr);
        }
        let padded = (attr_len + 3) & !3;
        pos += padded;
    }

    mapped_fallback.ok_or_else(|| P2pError::Transport("STUN 响应缺少映射地址属性".to_string()))
}

fn decode_addr_attr(val: &[u8], xor: bool, tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };
    match family {
        0x01 if val.len() >= 8 => {
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = if xor { raw_ip ^ STUN_MAGIC_COOKIE } else { raw_ip };
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if xor {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    octets[i] ^= cookie_bytes[i];
                }
                for i in 4..16 {
                    octets[i] ^= tx_id[i - 4];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

/// Discover this socket's reflexive address via a STUN server.
pub async fn discover_reflexive_addr(
    sock: &UdpSocket,
    stun_addr: SocketAddr,
) -> Result<SocketAddr, P2pError> {
    let mut tx_id = [0u8; 12];
    let rng = ring::rand::SystemRandom::new();
    ring::rand::SecureRandom::fill(&rng, &mut tx_id)
        .map_err(|_| P2pError::Crypto("生成 STUN 事务 ID 失败".to_string()))?;

    let req = build_stun_binding_request(tx_id);
    sock.send_to(&req, stun_addr).await?;

    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .map_err(|_| P2pError::Transport("STUN Binding 请求超时".to_string()))??;
    parse_stun_binding_response(&buf[..n], &tx_id)
}

/// Spawn a lightweight local RFC 5389 STUN responder for automated NAT-mapping tests.
pub async fn spawn_mock_stun_server() -> Result<(SocketAddr, JoinHandle<()>), P2pError> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = sock.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            if n >= 20
                && u16::from_be_bytes([buf[0], buf[1]]) == STUN_BINDING_REQUEST
                && u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) == STUN_MAGIC_COOKIE
            {
                let mut tx_id = [0u8; 12];
                tx_id.copy_from_slice(&buf[8..20]);
                let resp = encode_stun_xor_mapped_response(tx_id, peer);
                let _ = sock.send_to(&resp, peer).await;
            }
        }
    });
    Ok((addr, handle))
}

/// User-space UDP hole-punching & framed E2EE packet transport (zero relay cost when reachable).
pub struct UdpPeerTransport {
    sock: Arc<UdpSocket>,
    pub local_addr: SocketAddr,
}

impl UdpPeerTransport {
    pub async fn bind(listen_addr: &str) -> Result<Self, P2pError> {
        let sock = UdpSocket::bind(listen_addr).await?;
        let local_addr = sock.local_addr()?;
        Ok(Self {
            sock: Arc::new(sock),
            local_addr,
        })
    }

    pub async fn discover_via_stun(&self, stun_addr: SocketAddr) -> Result<SocketAddr, P2pError> {
        discover_reflexive_addr(&self.sock, stun_addr).await
    }

    /// Perform simultaneous UDP hole-punch handshake with `peer_addr`.
    pub async fn punch_peer(&self, peer_addr: SocketAddr, timeout: Duration) -> Result<(), P2pError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = [0u8; 256];

        loop {
            let _ = self.sock.send_to(PUNCH_PROBE, peer_addr).await;
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(P2pError::Transport(format!(
                    "UDP NAT 打洞超时，未能与对等节点 {peer_addr} 建立直连"
                )));
            }
            let step = Duration::from_millis(120).min(deadline - now);
            if let Ok(Ok((n, src))) = tokio::time::timeout(step, self.sock.recv_from(&mut buf)).await {
                if src == peer_addr && &buf[..n] == PUNCH_PROBE {
                    let _ = self.sock.send_to(PUNCH_ACK, peer_addr).await;
                    return Ok(());
                }
                if src == peer_addr && &buf[..n] == PUNCH_ACK {
                    return Ok(());
                }
            }
        }
    }

    pub async fn send_envelope_udp(
        &self,
        peer_addr: SocketAddr,
        env: &SealedEnvelope,
    ) -> Result<usize, P2pError> {
        let json = serde_json::to_vec(env)?;
        if json.len() > 60_000 {
            return Err(P2pError::Transport(
                "单个 UDP E2EE 包超出 MTU 安全阈值，请走分片传输".to_string(),
            ));
        }
        let mut frame = Vec::with_capacity(DATA_MAGIC.len() + 4 + json.len());
        frame.extend_from_slice(DATA_MAGIC);
        frame.extend_from_slice(&(json.len() as u32).to_be_bytes());
        frame.extend_from_slice(&json);
        self.sock.send_to(&frame, peer_addr).await?;
        Ok(frame.len())
    }

    pub async fn recv_envelope_udp(&self, timeout: Duration) -> Result<SealedEnvelope, P2pError> {
        let mut buf = vec![0u8; 65_535];
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(P2pError::Transport("UDP 接收 E2EE 信封超时".to_string()));
            }
            let (n, src) = tokio::time::timeout(deadline - now, self.sock.recv_from(&mut buf))
                .await
                .map_err(|_| P2pError::Transport("UDP 接收 E2EE 信封超时".to_string()))??;
            if n >= PUNCH_PROBE.len() && &buf[..PUNCH_PROBE.len()] == PUNCH_PROBE {
                let _ = self.sock.send_to(PUNCH_ACK, src).await;
                continue;
            }
            if n >= PUNCH_ACK.len() && &buf[..PUNCH_ACK.len()] == PUNCH_ACK {
                continue;
            }
            if n >= DATA_MAGIC.len() + 4 && &buf[..DATA_MAGIC.len()] == DATA_MAGIC {
                let len = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) as usize;
                let end = DATA_MAGIC.len() + 4 + len;
                if end <= n {
                    return Ok(serde_json::from_slice(&buf[DATA_MAGIC.len() + 4..end])?);
                }
            }
        }
    }
}
