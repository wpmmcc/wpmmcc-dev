//! BLAKE3-verified resumable chunked relay transport & read-only conflict diff preview (`DOC-08`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wpmmcc_pm_engine::normalize_safe_rel_path;
use wpmmcc_protocol::{SyncDiffEntry, SyncDiffReport};

use crate::P2pError;
use crate::sync_bundle::is_protected_sync_target;
use crate::transport::RelayTicket;

pub const DEFAULT_CHUNK_BYTES: usize = 262_144;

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

#[derive(Debug, Deserialize)]
struct ChunkStatusResp {
    received_chunks: Vec<u32>,
}

/// Upload missing chunks for `transfer_id` to `relay-server` with automatic resume skipping already-stored chunks.
pub async fn send_chunked_via_relay(
    relay_url: &str,
    ticket: &RelayTicket,
    transfer_id: &str,
    data: &[u8],
    chunk_size: usize,
) -> Result<(u32, String), P2pError> {
    let chunks = split_into_chunks(data, chunk_size);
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
    let already_received: BTreeSet<u32> = match client
        .get(&status_url)
        .header("X-Relay-Ticket", &ticket_hdr)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp
            .json::<ChunkStatusResp>()
            .await
            .map(|s| s.received_chunks.into_iter().collect())
            .unwrap_or_default(),
        _ => BTreeSet::new(),
    };

    for (idx, chunk) in chunks.iter().enumerate() {
        let idx_u32 = idx as u32;
        if already_received.contains(&idx_u32) {
            continue;
        }
        let chunk_hash = blake3::hash(chunk).to_hex().to_string();
        let url = format!("{base}/v1/relay/chunks/{transfer_id}/{idx_u32}");
        let resp = client
            .post(&url)
            .header("X-Relay-Ticket", &ticket_hdr)
            .header("X-Chunk-Blake3", &chunk_hash)
            .header("Content-Type", "application/octet-stream")
            .body(chunk.clone())
            .send()
            .await
            .map_err(|e| P2pError::Transport(format!("分片上传失败 ({idx_u32}): {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(P2pError::Transport(format!(
                "中转拒绝分片 {idx_u32} ({status}): {err_body}"
            )));
        }
    }

    Ok((total_chunks, total_blake3))
}

/// Download all chunks for `transfer_id` from `relay-server`, verifying per-chunk & total BLAKE3 digests.
pub async fn download_chunked_via_relay(
    relay_url: &str,
    ticket: &RelayTicket,
    transfer_id: &str,
    total_chunks: u32,
    expected_total_blake3: &str,
) -> Result<Vec<u8>, P2pError> {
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
    if !bundle_path.is_file() {
        return Err(P2pError::SyncBundle(format!(
            "同步包不存在: {}",
            bundle_path.display()
        )));
    }
    let canonical_root = fs::canonicalize(root)?;
    let raw = fs::read(bundle_path)?;
    let bundle_blake3 = blake3::hash(&raw).to_hex().to_string();

    let decoder = zstd::stream::Decoder::new(raw.as_slice())
        .map_err(|e| P2pError::SyncBundle(format!("解压 zstd 同步包失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);

    let mut incoming: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut deleted: Vec<String> = Vec::new();
    let mut skipped_protected: Vec<String> = Vec::new();

    for entry_res in archive
        .entries()
        .map_err(|e| P2pError::SyncBundle(format!("读取同步归档条目失败: {e}")))?
    {
        let mut entry = entry_res
            .map_err(|e| P2pError::SyncBundle(format!("读取同步归档成员失败: {e}")))?;
        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() || (!kind.is_file() && !kind.is_dir()) {
            return Err(P2pError::Security(
                "同步包包含禁止的符号链接、硬链接或特殊文件类型".to_string(),
            ));
        }
        let raw_path = entry
            .path()
            .map_err(|e| P2pError::SyncBundle(format!("读取归档路径失败: {e}")))?;
        let norm = normalize_safe_rel_path(&raw_path)?;
        if kind.is_dir() {
            continue;
        }
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;

        if norm == "deleted.json" {
            deleted = serde_json::from_slice(&buf)?;
        } else if let Some(rel) = norm.strip_prefix("files/") {
            let safe_rel = normalize_safe_rel_path(Path::new(rel))?;
            if is_protected_sync_target(&safe_rel) {
                skipped_protected.push(safe_rel);
            } else {
                incoming.insert(safe_rel, buf);
            }
        }
    }

    let mut added_count = 0u32;
    let mut modified_count = 0u32;
    let mut deleted_count = 0u32;
    let mut conflict_count = 0u32;
    let mut entries = Vec::new();

    for (rel, inc_bytes) in incoming {
        let inc_hash = blake3::hash(&inc_bytes).to_hex().to_string();
        let inc_len = inc_bytes.len().min(u32::MAX as usize) as u32;
        let local_path = canonical_root.join(&rel);
        if local_path.is_file() {
            let local_norm = read_normalized_lf(&local_path)?;
            let local_hash = blake3::hash(&local_norm).to_hex().to_string();
            let local_len = local_norm.len().min(u32::MAX as usize) as u32;
            if local_hash != inc_hash {
                modified_count = modified_count.saturating_add(1);
                conflict_count = conflict_count.saturating_add(1);
                entries.push(SyncDiffEntry {
                    path: rel,
                    action: "modify".to_string(),
                    conflict: true,
                    local_bytes: Some(local_len),
                    incoming_bytes: Some(inc_len),
                    local_blake3: Some(local_hash),
                    incoming_blake3: Some(inc_hash),
                });
            }
        } else {
            added_count = added_count.saturating_add(1);
            entries.push(SyncDiffEntry {
                path: rel,
                action: "add".to_string(),
                conflict: false,
                local_bytes: None,
                incoming_bytes: Some(inc_len),
                local_blake3: None,
                incoming_blake3: Some(inc_hash),
            });
        }
    }

    for del_rel in deleted {
        let Ok(safe_rel) = normalize_safe_rel_path(Path::new(&del_rel)) else {
            continue;
        };
        if is_protected_sync_target(&safe_rel) {
            skipped_protected.push(safe_rel);
            continue;
        }
        let local_path = canonical_root.join(&safe_rel);
        if local_path.is_file() {
            let local_norm = read_normalized_lf(&local_path)?;
            let local_hash = blake3::hash(&local_norm).to_hex().to_string();
            let local_len = local_norm.len().min(u32::MAX as usize) as u32;
            deleted_count = deleted_count.saturating_add(1);
            conflict_count = conflict_count.saturating_add(1);
            entries.push(SyncDiffEntry {
                path: safe_rel,
                action: "delete".to_string(),
                conflict: true,
                local_bytes: Some(local_len),
                incoming_bytes: None,
                local_blake3: Some(local_hash),
                incoming_blake3: None,
            });
        }
    }

    Ok(SyncDiffReport {
        bundle_blake3,
        added_count,
        modified_count,
        deleted_count,
        conflict_count,
        skipped_protected_files: skipped_protected,
        entries,
    })
}

fn read_normalized_lf(path: &Path) -> Result<Vec<u8>, P2pError> {
    let raw = fs::read(path)?;
    match std::str::from_utf8(&raw) {
        Ok(text) if text.contains("\r\n") => Ok(text.replace("\r\n", "\n").into_bytes()),
        _ => Ok(raw),
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChunkTransferMeta {
    pub transfer_id: String,
    pub total_chunks: u32,
    pub total_blake3: String,
}
