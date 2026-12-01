//! Offline Ed25519 admission ticket verification (`RelayTicket`).

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::signature::{ED25519, UnparsedPublicKey};
use wpmmcc_p2p_sync::transport::{RELAY_TICKET_VERSION_V2, RelayTicket};

use crate::RelayError;

/// Verify ticket version (`v2`), audience (`relay_id`), reservation bounds, expiry, and Ed25519 signature.
pub fn verify_relay_ticket(
    cloud_pub_b64: &str,
    expected_relay_id: &str,
    ticket: &RelayTicket,
    now_unix: i64,
) -> Result<(), RelayError> {
    if ticket.version != RELAY_TICKET_VERSION_V2 {
        return Err(RelayError::Unauthorized(format!(
            "不支持的 RelayTicket 版本 v{}，需要 v{RELAY_TICKET_VERSION_V2}",
            ticket.version
        )));
    }
    if ticket.ticket_id.trim().is_empty()
        || ticket.reservation_id.trim().is_empty()
        || ticket.relay_id.trim().is_empty()
        || ticket.user_id.trim().is_empty()
        || ticket.shared_project_id.trim().is_empty()
        || ticket.node_id.trim().is_empty()
    {
        return Err(RelayError::Unauthorized("票据必要字段缺失".to_string()));
    }
    if ticket.relay_id != expected_relay_id {
        return Err(RelayError::Unauthorized(format!(
            "RelayTicket 目标节点 `{}` 与当前中转节点 `{expected_relay_id}` 不匹配",
            ticket.relay_id
        )));
    }
    if now_unix > ticket.expires_at {
        return Err(RelayError::Unauthorized("RelayTicket 已过期，请重新向云端申请".to_string()));
    }
    if ticket.reserved_bytes == 0 || ticket.remaining_bytes == 0 {
        return Err(RelayError::QuotaExhausted(
            "官方中转流量包预留或剩余为 0，请通过 P2P 直连或在官网购买 $3/1TB 流量包".to_string(),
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
