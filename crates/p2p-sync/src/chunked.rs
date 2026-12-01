//! BLAKE3-verified resumable chunked relay transport & read-only conflict diff preview (`DOC-08`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wpmmcc_pm_engine::{normalize_safe_rel_path, resolve_sandbox_path_no_symlink};
use wpmmcc_protocol::{SyncDiffEntry, SyncDiffReport};

use crate::P2pError;
use crate::sync_bundle::{
    SyncApplyOptions, SyncManifest, is_protected_sync_target, read_bounded_json_entry,
    stream_blake3_file, stream_hash_workspace_file, verify_omitted_baseline_files_with_bounds,
};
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

/// Upload missing chunks for `transfer_id` to `relay-server` with digest-verified resumption
/// and strict conflict detection against reused `transfer_id`s.
pub async fn send_chunked_via_relay(
    relay_url: &str,
    ticket: &RelayTicket,
    transfer_id: &str,
    data: &[u8],
    chunk_size: usize,
) -> Result<(u32, String), P2pError> {
    let effective_chunk_size = chunk_size.max(1024);
    let chunks = split_into_chunks(data, effective_chunk_size);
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
    diff_sync_bundle_against_workspace_with_options(root, bundle_path, &SyncApplyOptions::default())
}

/// Preview incoming `.tar.zst` sync bundle changes & conflicts using streaming bounds and optional 3-way base manifest.
pub fn diff_sync_bundle_against_workspace_with_options(
    root: &Path,
    bundle_path: &Path,
    opts: &SyncApplyOptions,
) -> Result<SyncDiffReport, P2pError> {
    if !bundle_path.is_file() {
        return Err(P2pError::SyncBundle(format!(
            "同步包不存在: {}",
            bundle_path.display()
        )));
    }
    let bundle_len = fs::metadata(bundle_path)?.len();
    if bundle_len > opts.bounds.max_bundle_bytes {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 同步包体积 {bundle_len} bytes 超出上限 {} bytes",
            opts.bounds.max_bundle_bytes
        )));
    }
    let canonical_root = fs::canonicalize(root)?;
    let chunk_size = opts.bounds.stream_chunk_bytes.max(4096);
    let (_, bundle_blake3) = stream_blake3_file(bundle_path, chunk_size)?;

    let file = BufReader::with_capacity(chunk_size, File::open(bundle_path)?);
    let decoder = zstd::stream::Decoder::new(file)
        .map_err(|e| P2pError::SyncBundle(format!("解压 zstd 同步包失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);

    let mut incoming: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut incoming_rel_paths: BTreeSet<String> = BTreeSet::new();
    let mut sync_manifest: Option<SyncManifest> = None;
    let mut deleted: Vec<String> = Vec::new();
    let mut skipped_protected: Vec<String> = Vec::new();
    let mut running_uncompressed: u64 = 0;
    let mut stream_buf = vec![0u8; chunk_size];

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
        let declared_size = entry
            .header()
            .size()
            .map_err(|e| P2pError::SyncBundle(format!("读取归档文件大小失败: {e}")))?;

        if norm == "sync-manifest.json" {
            let buf = read_bounded_json_entry(entry, opts.bounds.max_metadata_json_bytes, &norm)?;
            sync_manifest = Some(serde_json::from_slice(&buf)?);
        } else if norm == "deleted.json" {
            let buf = read_bounded_json_entry(entry, opts.bounds.max_metadata_json_bytes, &norm)?;
            deleted = serde_json::from_slice(&buf)?;
        } else if let Some(rel) = norm.strip_prefix("files/") {
            if declared_size > opts.bounds.max_file_bytes {
                return Err(P2pError::SyncBundle(format!(
                    "SYNC_FILE_TOO_LARGE: 归档文件 `{rel}` 体积 {declared_size} bytes 超出单文件上限 {} bytes",
                    opts.bounds.max_file_bytes
                )));
            }
            let safe_rel = normalize_safe_rel_path(Path::new(rel))?;
            incoming_rel_paths.insert(safe_rel.clone());
            if is_protected_sync_target(&safe_rel) {
                skipped_protected.push(safe_rel);
            } else {
                let mut hasher = blake3::Hasher::new();
                let mut actual_size: u64 = 0;
                loop {
                    let n = entry.read(&mut stream_buf)?;
                    if n == 0 {
                        break;
                    }
                    actual_size = actual_size.saturating_add(n as u64);
                    if actual_size > opts.bounds.max_file_bytes {
                        return Err(P2pError::SyncBundle(format!(
                            "SYNC_FILE_TOO_LARGE: 归档文件 `{safe_rel}` 实际体积超出单文件上限 {} bytes",
                            opts.bounds.max_file_bytes
                        )));
                    }
                    running_uncompressed = running_uncompressed.saturating_add(n as u64);
                    if running_uncompressed > opts.bounds.max_uncompressed_total_bytes {
                        return Err(P2pError::SyncBundle(format!(
                            "SYNC_BUNDLE_TOO_LARGE: 归档解压总体积超出上限 {} bytes",
                            opts.bounds.max_uncompressed_total_bytes
                        )));
                    }
                    hasher.update(&stream_buf[..n]);
                }
                incoming.insert(
                    safe_rel,
                    (actual_size, hasher.finalize().to_hex().to_string()),
                );
            }
        }
    }

    let mut added_count = 0u32;
    let mut modified_count = 0u32;
    let mut deleted_count = 0u32;
    let mut conflict_count = 0u32;
    let mut entries = Vec::new();

    for (rel, (inc_len, inc_hash)) in incoming {
        let local_path = resolve_sandbox_path_no_symlink(&canonical_root, &rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if let Ok(meta) = fs::symlink_metadata(&local_path)
            && meta.is_file()
        {
            let local_stats = stream_hash_workspace_file(&local_path, chunk_size)?;
            let local_hash = local_stats.effective_blake3().to_string();
            let local_len = local_stats.effective_len();
            if !local_hash.eq_ignore_ascii_case(&inc_hash) {
                modified_count = modified_count.saturating_add(1);
                let is_conflict = match &opts.local_base_manifest {
                    Some(base) => !base
                        .files
                        .get(&rel)
                        .is_some_and(|e| e.blake3.eq_ignore_ascii_case(&local_hash)),
                    None => true,
                };
                if is_conflict {
                    conflict_count = conflict_count.saturating_add(1);
                }
                entries.push(SyncDiffEntry {
                    path: rel,
                    action: "modify".to_string(),
                    conflict: is_conflict,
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
        let safe_rel = normalize_safe_rel_path(Path::new(&del_rel))
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if is_protected_sync_target(&safe_rel) {
            skipped_protected.push(safe_rel);
            continue;
        }
        let local_path = resolve_sandbox_path_no_symlink(&canonical_root, &safe_rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if let Ok(meta) = fs::symlink_metadata(&local_path)
            && meta.is_file()
        {
            let local_stats = stream_hash_workspace_file(&local_path, chunk_size)?;
            let local_hash = local_stats.effective_blake3().to_string();
            let local_len = local_stats.effective_len();
            deleted_count = deleted_count.saturating_add(1);
            let is_conflict = match &opts.local_base_manifest {
                Some(base) => !base
                    .files
                    .get(&safe_rel)
                    .is_some_and(|e| e.blake3.eq_ignore_ascii_case(&local_hash)),
                None => true,
            };
            if is_conflict {
                conflict_count = conflict_count.saturating_add(1);
            }
            entries.push(SyncDiffEntry {
                path: safe_rel,
                action: "delete".to_string(),
                conflict: is_conflict,
                local_bytes: Some(local_len),
                incoming_bytes: None,
                local_blake3: Some(local_hash),
                incoming_blake3: None,
            });
        }
    }

    // S-05 dry-run completeness check: verify omitted baseline files exist locally with matching hash.
    let manifest = sync_manifest
        .ok_or_else(|| P2pError::SyncBundle("同步包缺少 sync-manifest.json".to_string()))?;
    verify_omitted_baseline_files_with_bounds(
        &canonical_root,
        &manifest,
        &incoming_rel_paths,
        opts.bounds,
    )?;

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

#[derive(Debug, Serialize, Deserialize)]
pub struct ChunkTransferMeta {
    pub transfer_id: String,
    pub total_chunks: u32,
    pub total_blake3: String,
}
