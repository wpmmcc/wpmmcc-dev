//! BLAKE3-verified resumable chunked relay transport & read-only conflict diff preview (`DOC-08`).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wpmmcc_protocol::SyncDiffReport;

use crate::P2pError;
use crate::sync_bundle::{SyncApplyOptions, preview_sync_bundle_unified};
use crate::transport::RelayTicket;

pub const DEFAULT_CHUNK_BYTES: usize = 262_144;

/// Hard upper bound on relay transfer chunk count preventing OOM allocations from malicious metadata (`G04`).
pub const MAX_RELAY_CHUNKS: u32 = 16_384;

/// Split a payload buffer cleanly into fixed-size chunks.
pub fn split_into_chunks(data: &[u8], chunk_size: usize) -> Vec<Vec<u8>> {
    let cs = chunk_size.max(1024);
    if data.is_empty() {
        return vec![vec![]];
    }
    data.chunks(cs).map(|c| c.to_vec()).collect()
}

/// Reassemble ordered chunks and verify exact full-payload BLAKE3 integrity.
pub fn reassemble_verified_chunks(
    chunks: &[Vec<u8>],
    expected_blake3: &str,
) -> Result<Vec<u8>, P2pError> {
    let total_len: usize = chunks.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total_len);
    for c in chunks {
        out.extend_from_slice(c);
    }
    let actual = blake3::hash(&out).to_hex().to_string();
    if !actual.eq_ignore_ascii_case(expected_blake3.trim()) {
        return Err(P2pError::SyncBundle(format!(
            "分片重组后 BLAKE3 校验失败: expected {expected_blake3}, got {actual}"
        )));
    }
    Ok(out)
}

#[derive(Debug, Default, Deserialize)]
struct ChunkStatusResp {
    #[serde(default)]
    received_chunks: Vec<u32>,
    #[serde(default)]
    bundle_blake3: Option<String>,
    #[serde(default)]
    total_chunks: Option<u32>,
    #[serde(default)]
    chunk_digests: BTreeMap<u32, String>,
}

/// Upload missing chunks for `transfer_id` to `relay-server` with digest-verified resumption,
/// strict conflict detection against reused `transfer_id`s, chunk bounds, and `402 QuotaExhausted` signaling (`F-05`).
pub async fn send_chunked_via_relay(
    relay_url: &str,
    ticket: &RelayTicket,
    transfer_id: &str,
    data: &[u8],
    chunk_size: usize,
) -> Result<(u32, String), P2pError> {
    let effective_chunk_size = chunk_size.max(1024);
    let chunks = split_into_chunks(data, effective_chunk_size);
    if chunks.len() > MAX_RELAY_CHUNKS as usize {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 分片总数 {} 超出上限 {MAX_RELAY_CHUNKS}",
            chunks.len()
        )));
    }
    let total_blake3 = blake3::hash(data).to_hex().to_string();
    let total_chunks = chunks.len() as u32;
    let ticket_hdr = ticket.to_header_b64()?;
    let base = relay_url.trim_end_matches('/');

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .map_err(|e| P2pError::Transport(e.to_string()))?;

    let status_url = format!("{base}/v1/relay/chunks/{transfer_id}/status");
    let status_info: ChunkStatusResp = match client
        .get(&status_url)
        .header("X-Relay-Ticket", &ticket_hdr)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp
            .json::<ChunkStatusResp>()
            .await
            .unwrap_or_default(),
        _ => ChunkStatusResp::default(),
    };

    if let Some(remote_bundle) = status_info
        .bundle_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !remote_bundle.eq_ignore_ascii_case(&total_blake3)
    {
        return Err(P2pError::SyncBundle(format!(
            "传输批次 `{transfer_id}` 摘要冲突 (remote={remote_bundle}, local={total_blake3})，禁止复用旧 transfer_id 覆盖或混拼分片"
        )));
    }
    if let Some(remote_total) = status_info.total_chunks
        && remote_total > 0
        && remote_total != total_chunks
    {
        return Err(P2pError::SyncBundle(format!(
            "传输批次 `{transfer_id}` 分片总数冲突 (remote={remote_total}, local={total_chunks})，拒绝错误续传"
        )));
    }

    for (idx, chunk) in chunks.iter().enumerate() {
        let idx_u32 = idx as u32;
        let chunk_hash = blake3::hash(chunk).to_hex().to_string();
        if let Some(remote_digest) = status_info.chunk_digests.get(&idx_u32) {
            if remote_digest.eq_ignore_ascii_case(&chunk_hash) {
                continue;
            }
            return Err(P2pError::SyncBundle(format!(
                "分片 {idx_u32} 远端 BLAKE3 摘要不匹配 (remote={remote_digest}, local={chunk_hash})，拒绝混拼不同传输"
            )));
        }
        // Never skip blindly based solely on `received_chunks` index when no digest was returned.
        let _ = &status_info.received_chunks;

        let url = format!("{base}/v1/relay/chunks/{transfer_id}/{idx_u32}");
        let resp = client
            .post(&url)
            .header("X-Relay-Ticket", &ticket_hdr)
            .header("X-Chunk-Blake3", &chunk_hash)
            .header("X-Bundle-Blake3", &total_blake3)
            .header("X-Total-Chunks", total_chunks.to_string())
            .header("X-Chunk-Size", effective_chunk_size.to_string())
            .header("Content-Type", "application/octet-stream")
            .body(chunk.clone())
            .send()
            .await
            .map_err(|e| P2pError::Transport(format!("分片上传失败 ({idx_u32}): {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::PAYMENT_REQUIRED {
                return Err(P2pError::QuotaExhausted(format!(
                    "上传分片 {idx_u32} 配额不足 ({status}): {err_body}"
                )));
            }
            if status == reqwest::StatusCode::CONFLICT {
                return Err(P2pError::SyncBundle(format!(
                    "中转检测到 transfer_id 冲突 ({status}): {err_body}"
                )));
            }
            return Err(P2pError::Transport(format!(
                "中转拒绝分片 {idx_u32} ({status}): {err_body}"
            )));
        }
    }

    Ok((total_chunks, total_blake3))
}

/// Download all chunks for `transfer_id` from `relay-server`, enforcing `MAX_RELAY_CHUNKS`
/// before allocating memory, verifying per-chunk & total BLAKE3 digests, and surfacing HTTP `402`
/// as `P2pError::QuotaExhausted` (`G04`, `F-05`).
pub async fn download_chunked_via_relay(
    relay_url: &str,
    ticket: &RelayTicket,
    transfer_id: &str,
    total_chunks: u32,
    expected_total_blake3: &str,
) -> Result<Vec<u8>, P2pError> {
    if total_chunks == 0 || total_chunks > MAX_RELAY_CHUNKS {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 分片总数 {total_chunks} 超出允许范围 (1..={MAX_RELAY_CHUNKS})"
        )));
    }

    let ticket_hdr = ticket.to_header_b64()?;
    let base = relay_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .map_err(|e| P2pError::Transport(e.to_string()))?;

    let mut chunks = Vec::with_capacity(total_chunks as usize);
    for idx in 0..total_chunks {
        let url = format!("{base}/v1/relay/chunks/{transfer_id}/{idx}");
        let resp = client
            .get(&url)
            .header("X-Relay-Ticket", &ticket_hdr)
            .send()
            .await
            .map_err(|e| P2pError::Transport(format!("分片下载失败 ({idx}): {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::PAYMENT_REQUIRED {
                return Err(P2pError::QuotaExhausted(format!(
                    "拉取分片 {idx} 配额不足 ({status}): {err_body}"
                )));
            }
            return Err(P2pError::Transport(format!(
                "拉取分片 {idx} 失败 ({status}): {err_body}"
            )));
        }
        let expected_chunk_hash = resp
            .headers()
            .get("X-Chunk-Blake3")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| P2pError::Transport(e.to_string()))?
            .to_vec();
        if let Some(exp) = expected_chunk_hash {
            let got = blake3::hash(&bytes).to_hex().to_string();
            if !got.eq_ignore_ascii_case(exp.trim()) {
                return Err(P2pError::SyncBundle(format!(
                    "分片 {idx} BLAKE3 校验失败: expected {exp}, got {got}"
                )));
            }
        }
        chunks.push(bytes);
    }

    reassemble_verified_chunks(&chunks, expected_total_blake3)
}

/// Preview incoming `.tar.zst` sync bundle changes & conflicts against `root` without modifying disk.
pub fn diff_sync_bundle_against_workspace(
    root: &Path,
    bundle_path: &Path,
) -> Result<SyncDiffReport, P2pError> {
    diff_sync_bundle_against_workspace_with_options(root, bundle_path, &SyncApplyOptions::default())
}

/// Preview incoming `.tar.zst` sync bundle changes & conflicts using the unified 3-way planner.
pub fn diff_sync_bundle_against_workspace_with_options(
    root: &Path,
    bundle_path: &Path,
    opts: &SyncApplyOptions,
) -> Result<SyncDiffReport, P2pError> {
    preview_sync_bundle_unified(root, bundle_path, opts)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChunkTransferMeta {
    pub transfer_id: String,
    pub total_chunks: u32,
    pub total_blake3: String,
}
