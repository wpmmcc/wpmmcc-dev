//! Metered commercial relay server enforcing Ed25519 tickets, 10 Mbps token bucket, and exact byte metering (`DOC-08`).

pub mod limiter;
pub mod metering;
pub mod store;
pub mod ticket;

use std::path::Path;
use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use thiserror::Error;
use wpmmcc_p2p_sync::{e2ee::SealedEnvelope, transport::RelayTicket};

use crate::{
    limiter::TokenBucketRegistry,
    metering::{UsageMeter, flush_to_cloud},
    store::RelayStore,
    ticket::verify_relay_ticket,
};

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("鉴权失败: {0}")]
    Unauthorized(String),
    #[error("中转额度不足: {0}")]
    QuotaExhausted(String),
    #[error("请求参数错误: {0}")]
    BadRequest(String),
    #[error("内部服务错误: {0}")]
    Internal(String),
}

impl IntoResponse for RelayError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "RELAY_TICKET_INVALID"),
            Self::QuotaExhausted(_) => (StatusCode::PAYMENT_REQUIRED, "RELAY_QUOTA_EXHAUSTED"),
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "RELAY_BAD_REQUEST"),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "RELAY_INTERNAL_ERROR"),
        };
        let body = serde_json::json!({
            "ok": false,
            "code": code,
            "error": self.to_string()
        });
        (status, Json(body)).into_response()
    }
}

#[derive(Clone)]
pub struct RelayState {
    pub cloud_pub_b64: String,
    pub cloud_api_url: Option<String>,
    pub internal_hmac_secret: String,
    pub limiter: Arc<TokenBucketRegistry>,
    pub meter: Arc<UsageMeter>,
    pub store: Arc<RelayStore>,
}

impl RelayState {
    pub fn new(
        cloud_pub_b64: String,
        cloud_api_url: Option<String>,
        internal_hmac_secret: String,
    ) -> Self {
        Self::new_with_data_dir(cloud_pub_b64, cloud_api_url, internal_hmac_secret, None)
            .expect("in-memory relay sqlite store")
    }

    pub fn new_with_data_dir(
        cloud_pub_b64: String,
        cloud_api_url: Option<String>,
        internal_hmac_secret: String,
        data_dir: Option<&Path>,
    ) -> Result<Self, RelayError> {
        let store = match data_dir {
            Some(dir) => RelayStore::open(&dir.join("relay.sqlite"))?,
            None => RelayStore::open_in_memory()?,
        };
        Ok(Self {
            cloud_pub_b64,
            cloud_api_url,
            internal_hmac_secret,
            limiter: Arc::new(TokenBucketRegistry::new()),
            meter: Arc::new(UsageMeter::new()),
            store: Arc::new(store),
        })
    }
}

/// Construct the Axum router for `app-relay`.
pub fn build_router(state: RelayState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/relay/send", post(relay_send))
        .route("/v1/relay/poll", get(relay_poll))
        .route("/v1/relay/chunks/{transfer_id}/status", get(chunk_status))
        .route(
            "/v1/relay/chunks/{transfer_id}/{chunk_index}",
            post(chunk_upload).get(chunk_download),
        )
        .route("/v1/relay/flush", post(relay_flush))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "wpmmcc-relay-server",
        "max_bps": 10_000_000u64
    }))
}

async fn relay_send(
    State(state): State<RelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let env: SealedEnvelope = serde_json::from_slice(&body)
        .map_err(|e| RelayError::BadRequest(format!("无法解析 E2EE 信封: {e}")))?;

    if env.shared_project_id != ticket.shared_project_id || env.sender_node_id != ticket.node_id {
        return Err(RelayError::Unauthorized(
            "信封的共享项目或发送节点与 RelayTicket 不一致".to_string(),
        ));
    }

    let payload_bytes = body.len() as u64;
    state
        .limiter
        .consume(&ticket.user_id, ticket.max_bps, payload_bytes)
        .await;
    state.meter.record(
        &ticket.user_id,
        &ticket.shared_project_id,
        payload_bytes,
        ticket.remaining_bytes,
    )?;

    state
        .store
        .push_envelope(&env.shared_project_id, &env.recipient_node_id, &env)?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "bytes_metered": payload_bytes
    })))
}

async fn relay_poll(
    State(state): State<RelayState>,
    headers: HeaderMap,
) -> Result<Response, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let envelopes = state
        .store
        .drain_envelopes(&ticket.shared_project_id, &ticket.node_id)?;

    if envelopes.is_empty() {
        return Ok(Json(serde_json::json!({ "envelopes": envelopes })).into_response());
    }

    let raw_bytes = serde_json::to_vec(&serde_json::json!({ "envelopes": envelopes }))
        .map_err(|e| RelayError::Internal(e.to_string()))?;
    let resp_len = raw_bytes.len() as u64;

    state
        .limiter
        .consume(&ticket.user_id, ticket.max_bps, resp_len)
        .await;
    state.meter.record(
        &ticket.user_id,
        &ticket.shared_project_id,
        resp_len,
        ticket.remaining_bytes,
    )?;

    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        raw_bytes,
    )
        .into_response())
}

async fn chunk_status(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath(transfer_id): AxumPath<String>,
) -> Result<impl IntoResponse, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let received_chunks = state
        .store
        .list_chunk_indices(&transfer_id, &ticket.shared_project_id)?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "transfer_id": transfer_id,
        "received_chunks": received_chunks
    })))
}

async fn chunk_upload(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath((transfer_id, chunk_index)): AxumPath<(String, u32)>,
    body: Bytes,
) -> Result<impl IntoResponse, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let computed_hash = blake3::hash(&body).to_hex().to_string();
    if let Some(expected_hdr) = headers
        .get("X-Chunk-Blake3")
        .and_then(|v| v.to_str().ok())
        && !computed_hash.eq_ignore_ascii_case(expected_hdr.trim())
    {
        return Err(RelayError::BadRequest(format!(
            "分片 {chunk_index} BLAKE3 校验不一致"
        )));
    }

    let wire_bytes = body.len() as u64;
    state
        .limiter
        .consume(&ticket.user_id, ticket.max_bps, wire_bytes)
        .await;
    state.meter.record(
        &ticket.user_id,
        &ticket.shared_project_id,
        wire_bytes,
        ticket.remaining_bytes,
    )?;

    state.store.put_chunk(
        &transfer_id,
        chunk_index,
        &ticket.shared_project_id,
        &computed_hash,
        &body,
    )?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "transfer_id": transfer_id,
        "chunk_index": chunk_index,
        "chunk_blake3": computed_hash,
        "bytes_metered": wire_bytes
    })))
}

async fn chunk_download(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath((transfer_id, chunk_index)): AxumPath<(String, u32)>,
) -> Result<Response, RelayError> {
    let ticket = extract_and_verify_ticket(&state, &headers)?;
    let Some((data, chunk_blake3)) =
        state
            .store
            .get_chunk(&transfer_id, chunk_index, &ticket.shared_project_id)?
    else {
        return Err(RelayError::BadRequest(format!(
            "分片不存在: {transfer_id}/{chunk_index}"
        )));
    };

    let wire_bytes = data.len() as u64;
    state
        .limiter
        .consume(&ticket.user_id, ticket.max_bps, wire_bytes)
        .await;
    state.meter.record(
        &ticket.user_id,
        &ticket.shared_project_id,
        wire_bytes,
        ticket.remaining_bytes,
    )?;

    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                axum::http::header::HeaderName::from_static("x-chunk-blake3"),
                chunk_blake3,
            ),
        ],
        data,
    )
        .into_response())
}

async fn relay_flush(State(state): State<RelayState>) -> Result<impl IntoResponse, RelayError> {
    let reports = state.meter.drain_usage_batch();
    let drained_count = reports.len() as u32;
    let flushed_count = if let Some(url) = &state.cloud_api_url {
        flush_to_cloud(url, &state.internal_hmac_secret, reports).await?
    } else {
        0
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "drained_reports": drained_count,
        "flushed_reports": flushed_count
    })))
}

fn extract_and_verify_ticket(
    state: &RelayState,
    headers: &HeaderMap,
) -> Result<RelayTicket, RelayError> {
    let raw = headers
        .get("X-Relay-Ticket")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| RelayError::Unauthorized("缺少 X-Relay-Ticket 鉴权头".to_string()))?;
    let ticket = RelayTicket::from_header_b64(raw)
        .map_err(|e| RelayError::Unauthorized(e.to_string()))?;
    verify_relay_ticket(&state.cloud_pub_b64, &ticket, Utc::now().timestamp())?;
    Ok(ticket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::time::Instant;
    use tokio::net::TcpListener;
    use wpmmcc_p2p_sync::{
        e2ee::{generate_project_e2ee_key, open_e2ee_payload, seal_e2ee_payload},
        identity::DeviceIdentity,
        transport::{TransportPath, poll_relay_inbox, send_envelope_smart},
    };

    fn test_signing_key() -> (Ed25519KeyPair, String) {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap();
        let pub_b64 = B64.encode(kp.public_key().as_ref());
        (kp, pub_b64)
    }

    fn sign_ticket(
        kp: &Ed25519KeyPair,
        user_id: &str,
        proj: &str,
        node_id: &str,
        max_bps: u64,
        remaining_bytes: u64,
        expires_at: i64,
    ) -> RelayTicket {
        let mut t = RelayTicket {
            ticket_id: "tkt_1".into(),
            user_id: user_id.into(),
            shared_project_id: proj.into(),
            node_id: node_id.into(),
            max_bps,
            remaining_bytes,
            expires_at,
            signature_b64: String::new(),
        };
        let sig = kp.sign(t.canonical_signing_message().as_bytes());
        t.signature_b64 = B64.encode(sig.as_ref());
        t
    }

    #[test]
    fn offline_ticket_verification_rejects_expired_tampered_and_zero_quota() {
        let (kp, pub_b64) = test_signing_key();
        let now = 1_700_000_000i64;

        let valid = sign_ticket(&kp, "u1", "p1", "nd_1", 10_000_000, 1024, now + 600);
        assert!(verify_relay_ticket(&pub_b64, &valid, now).is_ok());

        let expired = sign_ticket(&kp, "u1", "p1", "nd_1", 10_000_000, 1024, now - 1);
        assert!(matches!(
            verify_relay_ticket(&pub_b64, &expired, now),
            Err(RelayError::Unauthorized(_))
        ));

        let zero_q = sign_ticket(&kp, "u1", "p1", "nd_1", 10_000_000, 0, now + 600);
        assert!(matches!(
            verify_relay_ticket(&pub_b64, &zero_q, now),
            Err(RelayError::QuotaExhausted(_))
        ));

        let mut tampered = valid.clone();
        tampered.remaining_bytes = 999_999_999;
        assert!(matches!(
            verify_relay_ticket(&pub_b64, &tampered, now),
            Err(RelayError::Unauthorized(_))
        ));
    }

    #[tokio::test]
    async fn token_bucket_enforces_bandwidth_ceiling() {
        let limiter = TokenBucketRegistry::new();
        let start = Instant::now();
        // 800_000 bps = 100_000 bytes/sec. Sending 60_000 bytes after initial burst (~1 KB)
        // MUST sleep >= 0.45s proving active shaper throttling.
        limiter.consume("usr_shape", 800_000, 60_000).await;
        let elapsed = start.elapsed().as_secs_f64();
        assert!(
            elapsed >= 0.40,
            "Expected token bucket throttle >= 0.40s, got {elapsed:.3}s"
        );
    }

    #[tokio::test]
    async fn relay_forwards_opaque_e2ee_and_meters_exact_bytes() {
        let (kp, pub_b64) = test_signing_key();
        let state = RelayState::new(pub_b64, None, "internal_sec".into());
        let state_ref = state.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        let relay_url = format!("http://{addr}");

        let sender = DeviceIdentity::generate_ephemeral().unwrap();
        let receiver = DeviceIdentity::generate_ephemeral().unwrap();
        let proj_key = generate_project_e2ee_key().unwrap();
        let payload_plain = vec![b'A'; 4096];

        let sealed = seal_e2ee_payload(
            &sender,
            &proj_key,
            "shr_relay_1",
            &receiver.node_id,
            &payload_plain,
        )
        .unwrap();
        let expected_wire_bytes = serde_json::to_vec(&sealed).unwrap().len() as u64;

        let now = Utc::now().timestamp();
        let sender_ticket = sign_ticket(
            &kp,
            "usr_sender",
            "shr_relay_1",
            &sender.node_id,
            10_000_000,
            10_000_000,
            now + 600,
        );
        let recv_ticket = sign_ticket(
            &kp,
            "usr_recv",
            "shr_relay_1",
            &receiver.node_id,
            10_000_000,
            10_000_000,
            now + 600,
        );

        // Unreachable direct address triggers automatic fallback to official relay
        let route = send_envelope_smart(
            Some("127.0.0.1:9"),
            Some(&relay_url),
            Some(&sender_ticket),
            &sealed,
        )
        .await
        .unwrap();
        assert!(matches!(route, TransportPath::OfficialRelay { .. }));
        assert_eq!(state_ref.meter.total_for_user("usr_sender"), expected_wire_bytes);

        let polled = poll_relay_inbox(&relay_url, &recv_ticket).await.unwrap();
        assert_eq!(polled.len(), 1);
        let opened = open_e2ee_payload(&proj_key, &polled[0]).unwrap();
        assert_eq!(opened, payload_plain);
        assert!(state_ref.meter.total_for_user("usr_recv") > expected_wire_bytes);

        srv_handle.abort();
    }

    #[tokio::test]
    async fn chunked_relay_supports_resume_persistence_and_exact_metering() {
        let (kp, pub_b64) = test_signing_key();
        let data_dir = std::env::temp_dir().join(format!(
            "wpmmcc-relay-persist-{}",
            uuid::Uuid::new_v4().simple()
        ));

        let payload: Vec<u8> = (0..12_000).map(|i| (i % 241) as u8).collect();
        let expected_hash = blake3::hash(&payload).to_hex().to_string();
        let transfer_id = "xfer_resume_01";

        let now = Utc::now().timestamp();
        let sender_ticket = sign_ticket(
            &kp,
            "usr_chunk_send",
            "shr_chunk",
            "nd_s",
            10_000_000,
            10_000_000,
            now + 600,
        );
        let recv_ticket = sign_ticket(
            &kp,
            "usr_chunk_recv",
            "shr_chunk",
            "nd_r",
            10_000_000,
            10_000_000,
            now + 600,
        );

        // Phase A: seed chunk 0 on first relay server instance, then drop server (simulating crash/restart)
        let state_a =
            RelayState::new_with_data_dir(pub_b64.clone(), None, "sec".into(), Some(&data_dir))
                .unwrap();
        let chunks = wpmmcc_p2p_sync::chunked::split_into_chunks(&payload, 4096);
        assert_eq!(chunks.len(), 3);
        let c0_hash = blake3::hash(&chunks[0]).to_hex().to_string();
        state_a
            .store
            .put_chunk(transfer_id, 0, "shr_chunk", &c0_hash, &chunks[0])
            .unwrap();
        drop(state_a);

        // Phase B: spin up new server on same persistent SQLite directory; chunk 0 MUST be skipped!
        let state_b =
            RelayState::new_with_data_dir(pub_b64, None, "sec".into(), Some(&data_dir)).unwrap();
        let state_ref = state_b.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state_b)).await;
        });
        let relay_url = format!("http://{addr}");

        let (total_chunks, total_hash) = wpmmcc_p2p_sync::chunked::send_chunked_via_relay(
            &relay_url,
            &sender_ticket,
            transfer_id,
            &payload,
            4096,
        )
        .await
        .unwrap();
        assert_eq!(total_chunks, 3);
        assert_eq!(total_hash, expected_hash);

        // Only chunks 1 and 2 should have been metered on resume!
        let expected_resumed_bytes = (chunks[1].len() + chunks[2].len()) as u64;
        assert_eq!(
            state_ref.meter.total_for_user("usr_chunk_send"),
            expected_resumed_bytes
        );

        let downloaded = wpmmcc_p2p_sync::chunked::download_chunked_via_relay(
            &relay_url,
            &recv_ticket,
            transfer_id,
            total_chunks,
            &expected_hash,
        )
        .await
        .unwrap();
        assert_eq!(downloaded, payload);
        assert_eq!(
            state_ref.meter.total_for_user("usr_chunk_recv"),
            payload.len() as u64
        );

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }
}
