//! Offline Ed25519 admission ticket verification (`RelayTicket`).

use ring::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use wpmmcc_p2p_sync::transport::RelayTicket;

use crate::RelayError;

/// Verify ticket signature against the Cloud Control Plane Ed25519 public key and validate expiry/quota.
pub fn verify_relay_ticket(
    cloud_pub_b64: &str,
    ticket: &RelayTicket,
    now_unix: i64,
) -> Result<(), RelayError> {
    if ticket.ticket_id.is_empty()
        || ticket.user_id.is_empty()
        || ticket.shared_project_id.is_empty()
        || ticket.node_id.is_empty()
    {
        return Err(RelayError::Unauthorized("票据必要字段缺失".to_string()));
    }
    if now_unix > ticket.expires_at {
        return Err(RelayError::Unauthorized("RelayTicket 已过期，请重新向云端申请".to_string()));
    }
    if ticket.remaining_bytes == 0 {
        return Err(RelayError::QuotaExhausted(
            "官方中转流量包剩余为 0，请通过 P2P 直连或在官网购买 $3/1TB 流量包".to_string(),
        ));
    }

    let pub_bytes = B64
        .decode(cloud_pub_b64.as_bytes())
        .map_err(|_| RelayError::Unauthorized("服务端公钥配置无效".to_string()))?;
    let sig_bytes = B64
        .decode(ticket.signature_b64.as_bytes())
        .map_err(|_| RelayError::Unauthorized("票据签名编码无效".to_string()))?;

    let msg = ticket.canonical_signing_message();
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(msg.as_bytes(), &sig_bytes)
        .map_err(|_| RelayError::Unauthorized("RelayTicket Ed25519 验签失败".to_string()))?;

    Ok(())
}
