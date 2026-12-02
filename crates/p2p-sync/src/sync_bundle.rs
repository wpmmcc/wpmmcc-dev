//! `.syncignore` + cross-OS LF-normalized incremental workspace diff bundles (`.tar.zst`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_pm_engine::{
    checkpoint, is_secret_env_filename, is_workspace_excluded, normalize_safe_rel_path,
    remove_file_in_sandbox, resolve_sandbox_path_no_symlink,
};
use wpmmcc_protocol::{SyncApplyReport, SyncConflictCopy, SyncFileEntry, SyncPackReport};

use crate::P2pError;

pub const DEFAULT_MAX_SYNC_FILE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const DEFAULT_MAX_SYNC_BUNDLE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const DEFAULT_MAX_SYNC_UNCOMPRESSED_TOTAL_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const DEFAULT_MAX_SYNC_METADATA_JSON_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const DEFAULT_SYNC_STREAM_CHUNK_BYTES: usize = 64 * 1024; // 64 KiB

/// Configurable size & streaming limits for P2P sync pack/diff/apply operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncBoundsConfig {
    pub max_file_bytes: u64,
    pub max_bundle_bytes: u64,
    pub max_uncompressed_total_bytes: u64,
    pub max_metadata_json_bytes: u64,
    pub stream_chunk_bytes: usize,
}

impl Default for SyncBoundsConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_SYNC_FILE_BYTES,
            max_bundle_bytes: DEFAULT_MAX_SYNC_BUNDLE_BYTES,
            max_uncompressed_total_bytes: DEFAULT_MAX_SYNC_UNCOMPRESSED_TOTAL_BYTES,
            max_metadata_json_bytes: DEFAULT_MAX_SYNC_METADATA_JSON_BYTES,
            stream_chunk_bytes: DEFAULT_SYNC_STREAM_CHUNK_BYTES,
        }
    }
}

impl SyncBoundsConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(raw) = std::env::var("WPMMCC_P2P_MAX_FILE_BYTES")
            && let Ok(v) = raw.trim().parse::<u64>()
            && v > 0
        {
            cfg.max_file_bytes = v;
        }
        if let Ok(raw) = std::env::var("WPMMCC_P2P_MAX_BUNDLE_BYTES")
            && let Ok(v) = raw.trim().parse::<u64>()
            && v > 0
        {
            cfg.max_bundle_bytes = v;
        }
        if let Ok(raw) = std::env::var("WPMMCC_P2P_MAX_UNCOMPRESSED_BYTES")
            && let Ok(v) = raw.trim().parse::<u64>()
            && v > 0
        {
            cfg.max_uncompressed_total_bytes = v;
        }
        cfg
    }
}

/// Options controlling conflict preservation and size bounds when applying a `.tar.zst` sync bundle.
#[derive(Debug, Clone)]
pub struct SyncApplyOptions {
    pub local_base_manifest: Option<SyncManifest>,
    pub conflict_node_id: Option<String>,
    pub preserve_unbased_conflicts: bool,
    pub bounds: SyncBoundsConfig,
}

impl Default for SyncApplyOptions {
    fn default() -> Self {
        Self {
            local_base_manifest: None,
            conflict_node_id: None,
            preserve_unbased_conflicts: true,
            bounds: SyncBoundsConfig::from_env(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncManifest {
    pub schema_version: String,
    pub files: BTreeMap<String, SyncFileEntry>,
    #[serde(default)]
    pub base_manifest_blake3: Option<String>,
}

/// Compute a deterministic BLAKE3 hex digest over sorted non-protected `(rel, entry.blake3, entry.bytes)` entries.
/// Protected local-only targets (`wpmmcc.json`, `standards/constitution.md`, `.env*`, `.wpmmcc-dev/`)
/// are never synced across peers and are excluded so synchronized peers converge to identical baseline hashes.
pub fn compute_manifest_blake3(manifest: &SyncManifest) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wpmmcc-sync-manifest-v1\n");
    for (rel, entry) in &manifest.files {
        if is_protected_sync_target(rel) {
            continue;
        }
        hasher.update(&(rel.len() as u32).to_be_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(b":");
        hasher.update(entry.blake3.as_bytes());
        hasher.update(b":");
        hasher.update(&entry.bytes.to_be_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

pub(crate) fn read_bounded_json_entry<R: Read>(
    entry: R,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, P2pError> {
    let mut buf = Vec::new();
    let mut limited = entry.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 元数据 `{label}` 超出大小限制 ({max_bytes} bytes)"
        )));
    }
    Ok(buf)
}

/// Extract `sync-manifest.json` from raw `.tar.zst` sync bundle bytes without writing to disk.
pub fn extract_sync_manifest_from_bytes(bundle_bytes: &[u8]) -> Result<SyncManifest, P2pError> {
    let bounds = SyncBoundsConfig::from_env();
    if (bundle_bytes.len() as u64) > bounds.max_bundle_bytes {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 同步包体积 {} bytes 超出上限 {} bytes",
            bundle_bytes.len(),
            bounds.max_bundle_bytes
        )));
    }
    let decoder = zstd::stream::Decoder::new(bundle_bytes)
        .map_err(|e| P2pError::SyncBundle(format!("解压 zstd 同步包失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);
    for entry_res in archive
        .entries()
        .map_err(|e| P2pError::SyncBundle(format!("读取同步归档条目失败: {e}")))?
    {
        let entry = entry_res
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
        if kind.is_file() && norm == "sync-manifest.json" {
            let buf = read_bounded_json_entry(entry, bounds.max_metadata_json_bytes, &norm)?;
            let manifest: SyncManifest = serde_json::from_slice(&buf)?;
            return Ok(manifest);
        }
    }
    Err(P2pError::SyncBundle(
        "同步包缺少 sync-manifest.json".to_string(),
    ))
}

/// Stream-extract `sync-manifest.json` from a `.tar.zst` sync bundle file on disk without reading the full bundle into RAM.
pub fn extract_sync_manifest_from_path(bundle_path: &Path) -> Result<SyncManifest, P2pError> {
    let bounds = SyncBoundsConfig::from_env();
    if !bundle_path.is_file() {
        return Err(P2pError::SyncBundle(format!(
            "同步包不存在: {}",
            bundle_path.display()
        )));
    }
    let bundle_len = fs::metadata(bundle_path)?.len();
    if bundle_len > bounds.max_bundle_bytes {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 同步包体积 {bundle_len} bytes 超出上限 {} bytes",
            bounds.max_bundle_bytes
        )));
    }
    let chunk_size = bounds.stream_chunk_bytes.max(4096);
    let file = BufReader::with_capacity(chunk_size, File::open(bundle_path)?);
    let decoder = zstd::stream::Decoder::new(file)
        .map_err(|e| P2pError::SyncBundle(format!("解压 zstd 同步包失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);
    for entry_res in archive
        .entries()
        .map_err(|e| P2pError::SyncBundle(format!("读取同步归档条目失败: {e}")))?
    {
        let entry = entry_res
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
        if kind.is_file() && norm == "sync-manifest.json" {
            let buf = read_bounded_json_entry(entry, bounds.max_metadata_json_bytes, &norm)?;
            let manifest: SyncManifest = serde_json::from_slice(&buf)?;
            return Ok(manifest);
        }
    }
    Err(P2pError::SyncBundle(
        "同步包缺少 sync-manifest.json".to_string(),
    ))
}

/// Advance `previous_base` selectively ONLY for files cleanly accepted or deleted in `report` (`R-14`).
/// Unresolved conflict files and skipped protected files NEVER advance their baseline entry, ensuring
/// consecutive sync rounds detect and preserve unresolved conflicts consistently.
pub fn advance_sync_baseline_selective(
    previous_base: Option<&SyncManifest>,
    incoming_manifest: &SyncManifest,
    report: &SyncApplyReport,
) -> SyncManifest {
    let conflict_set: BTreeSet<&str> = report.conflict_files.iter().map(String::as_str).collect();
    let skipped_set: BTreeSet<&str> = report
        .skipped_protected_files
        .iter()
        .map(String::as_str)
        .collect();

    let mut next = previous_base.cloned().unwrap_or_else(|| SyncManifest {
        schema_version: if incoming_manifest.schema_version.is_empty() {
            "1.0".to_string()
        } else {
            incoming_manifest.schema_version.clone()
        },
        files: BTreeMap::new(),
        base_manifest_blake3: None,
    });
    if next.schema_version.is_empty() {
        next.schema_version = "1.0".to_string();
    }

    for rel in &report.applied_files {
        if conflict_set.contains(rel.as_str()) || skipped_set.contains(rel.as_str()) {
            continue;
        }
        if let Some(entry) = incoming_manifest.files.get(rel) {
            next.files.insert(rel.clone(), entry.clone());
        }
    }

    // Record omitted-and-verified-identical baseline files from incremental bundles without
    // advancing any conflicted or protected path.
    for (rel, entry) in &incoming_manifest.files {
        if conflict_set.contains(rel.as_str()) || skipped_set.contains(rel.as_str()) {
            continue;
        }
        next.files.entry(rel.clone()).or_insert_with(|| entry.clone());
    }

    for rel in &report.deleted_files {
        if !conflict_set.contains(rel.as_str()) && !skipped_set.contains(rel.as_str()) {
            next.files.remove(rel);
        }
    }

    next.base_manifest_blake3 = previous_base.map(compute_manifest_blake3);
    next
}

#[derive(Debug, Clone)]
pub(crate) struct StreamHashStats {
    pub raw_blake3: String,
    pub raw_len: u64,
    pub lf_blake3: String,
    pub lf_len: u64,
    pub is_utf8: bool,
    pub has_crlf: bool,
}

impl StreamHashStats {
    pub fn effective_blake3(&self) -> &str {
        if self.is_utf8 && self.has_crlf {
            &self.lf_blake3
        } else {
            &self.raw_blake3
        }
    }

    pub fn effective_len(&self) -> u64 {
        if self.is_utf8 && self.has_crlf {
            self.lf_len
        } else {
            self.raw_len
        }
    }

    pub fn needs_lf_norm(&self) -> bool {
        self.is_utf8 && self.has_crlf
    }
}

/// Stream-hash a workspace file in bounded chunks (`O(1)` RAM), computing both raw BLAKE3 and
/// LF-normalized BLAKE3 (when the file is valid UTF-8 with `\r\n`).
pub(crate) fn stream_hash_workspace_file(
    path: &Path,
    chunk_size: usize,
) -> Result<StreamHashStats, P2pError> {
    let chunk_size = chunk_size.max(4096);
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(chunk_size, file);
    let mut buf = vec![0u8; chunk_size];

    let mut raw_hasher = blake3::Hasher::new();
    let mut raw_len: u64 = 0;

    let mut lf_hasher = blake3::Hasher::new();
    let mut lf_len: u64 = 0;
    let mut lf_out = Vec::with_capacity(chunk_size);
    let mut pending_cr = false;
    let mut has_crlf = false;

    let mut is_utf8 = true;
    let mut utf8_carry = [0u8; 4];
    let mut utf8_carry_len = 0usize;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        raw_hasher.update(slice);
        raw_len = raw_len.saturating_add(n as u64);

        if is_utf8 {
            // Validate UTF-8 across chunk boundaries using up to 3 trailing incomplete bytes.
            let mut pos = 0usize;
            if utf8_carry_len > 0 {
                let need = (4 - utf8_carry_len).min(slice.len());
                let mut combined = [0u8; 8];
                combined[..utf8_carry_len].copy_from_slice(&utf8_carry[..utf8_carry_len]);
                combined[utf8_carry_len..utf8_carry_len + need].copy_from_slice(&slice[..need]);
                let total = utf8_carry_len + need;
                match std::str::from_utf8(&combined[..total]) {
                    Ok(_) => {
                        utf8_carry_len = 0;
                        pos = need;
                    }
                    Err(e) => {
                        if e.error_len().is_some() {
                            is_utf8 = false;
                        } else if e.valid_up_to() >= utf8_carry_len {
                            pos = e.valid_up_to() - utf8_carry_len;
                            utf8_carry_len = 0;
                        } else {
                            // `total < 4` and the multi-byte sequence is still incomplete
                            utf8_carry[..total].copy_from_slice(&combined[..total]);
                            utf8_carry_len = total;
                            pos = need;
                        }
                    }
                }
            }

            if is_utf8 && pos < slice.len() {
                match std::str::from_utf8(&slice[pos..]) {
                    Ok(_) => {}
                    Err(e) if e.error_len().is_none() => {
                        let tail = &slice[pos + e.valid_up_to()..];
                        utf8_carry[..tail.len()].copy_from_slice(tail);
                        utf8_carry_len = tail.len();
                    }
                    Err(_) => {
                        is_utf8 = false;
                    }
                }
            }

            if is_utf8 {
                lf_out.clear();
                for &b in slice {
                    if pending_cr {
                        if b == b'\n' {
                            lf_out.push(b'\n');
                            has_crlf = true;
                            pending_cr = false;
                        } else if b == b'\r' {
                            lf_out.push(b'\r');
                            // remain pending_cr = true
                        } else {
                            lf_out.push(b'\r');
                            lf_out.push(b);
                            pending_cr = false;
                        }
                    } else if b == b'\r' {
                        pending_cr = true;
                    } else {
                        lf_out.push(b);
                    }
                }
                if !lf_out.is_empty() {
                    lf_hasher.update(&lf_out);
                    lf_len = lf_len.saturating_add(lf_out.len() as u64);
                }
            }
        }
    }

    if utf8_carry_len > 0 {
        is_utf8 = false;
    }
    if is_utf8 && pending_cr {
        lf_hasher.update(b"\r");
        lf_len = lf_len.saturating_add(1);
    }

    let raw_blake3 = raw_hasher.finalize().to_hex().to_string();
    let (lf_blake3, lf_len) = if is_utf8 {
        (lf_hasher.finalize().to_hex().to_string(), lf_len)
    } else {
        (raw_blake3.clone(), raw_len)
    };

    Ok(StreamHashStats {
        raw_blake3,
        raw_len,
        lf_blake3,
        lf_len,
        is_utf8,
        has_crlf: is_utf8 && has_crlf,
    })
}

pub(crate) fn stream_blake3_file(path: &Path, chunk_size: usize) -> Result<(u64, String), P2pError> {
    let chunk_size = chunk_size.max(4096);
    let mut reader = BufReader::with_capacity(chunk_size, File::open(path)?);
    let mut buf = vec![0u8; chunk_size];
    let mut hasher = blake3::Hasher::new();
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize().to_hex().to_string()))
}

struct LfNormalizingReader<R: Read> {
    inner: R,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_len: usize,
    eof: bool,
    pending_cr: bool,
}

impl<R: Read> LfNormalizingReader<R> {
    fn new(inner: R, chunk_size: usize) -> Self {
        Self {
            inner,
            in_buf: vec![0u8; chunk_size.max(4096)],
            in_pos: 0,
            in_len: 0,
            eof: false,
            pending_cr: false,
        }
    }
}

impl<R: Read> Read for LfNormalizingReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut out_pos = 0usize;
        while out_pos < out.len() {
            if self.in_pos == self.in_len {
                if self.eof {
                    if self.pending_cr {
                        out[out_pos] = b'\r';
                        out_pos += 1;
                        self.pending_cr = false;
                    }
                    break;
                }
                let n = self.inner.read(&mut self.in_buf)?;
                if n == 0 {
                    self.eof = true;
                    continue;
                }
                self.in_pos = 0;
                self.in_len = n;
            }

            while self.in_pos < self.in_len && out_pos < out.len() {
                let b = self.in_buf[self.in_pos];
                if self.pending_cr {
                    if b == b'\n' {
                        out[out_pos] = b'\n';
                        out_pos += 1;
                        self.pending_cr = false;
                        self.in_pos += 1;
                    } else if b == b'\r' {
                        out[out_pos] = b'\r';
                        out_pos += 1;
                        self.in_pos += 1;
                    } else {
                        // Emit buffered '\r' first; leave current byte `b` for next iteration so we don't overflow `out`.
                        out[out_pos] = b'\r';
                        out_pos += 1;
                        self.pending_cr = false;
                    }
                } else if b == b'\r' {
                    self.pending_cr = true;
                    self.in_pos += 1;
                } else {
                    out[out_pos] = b;
                    out_pos += 1;
                    self.in_pos += 1;
                }
            }
        }
        Ok(out_pos)
    }
}

/// Verify that every non-protected file listed in `manifest.files` but omitted from `incoming_rel_paths`
/// already exists in `canonical_root` with an identical LF-normalized BLAKE3 digest.
pub(crate) fn verify_omitted_baseline_files_with_bounds(
    canonical_root: &Path,
    manifest: &SyncManifest,
    incoming_rel_paths: &BTreeSet<String>,
    bounds: SyncBoundsConfig,
) -> Result<(), P2pError> {
    for (rel, expected_entry) in &manifest.files {
        let safe_rel = normalize_safe_rel_path(Path::new(rel))
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if incoming_rel_paths.contains(&safe_rel) || is_protected_sync_target(&safe_rel) {
            continue;
        }
        let local_path = resolve_sandbox_path_no_symlink(canonical_root, &safe_rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        let meta = match fs::symlink_metadata(&local_path) {
            Ok(m) if m.is_file() => m,
            _ => {
                return Err(P2pError::SyncBundle(format!(
                    "SYNC_BASELINE_MISMATCH: 本地缺少或偏离基线文件 `{safe_rel}`，请要求发送方执行全量同步 (--full)"
                )));
            }
        };
        if meta.len() > bounds.max_file_bytes {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_FILE_TOO_LARGE: 基线文件 `{safe_rel}` 体积 {} bytes 超出单文件上限 {} bytes",
                meta.len(),
                bounds.max_file_bytes
            )));
        }
        let stats = stream_hash_workspace_file(&local_path, bounds.stream_chunk_bytes)?;
        if !stats
            .effective_blake3()
            .eq_ignore_ascii_case(&expected_entry.blake3)
        {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BASELINE_MISMATCH: 本地缺少或偏离基线文件 `{safe_rel}`，请要求发送方执行全量同步 (--full)"
            )));
        }
    }
    Ok(())
}

struct ScannedWorkspaceFile {
    abs_path: PathBuf,
    needs_lf_norm: bool,
    bytes: u64,
}

struct WalkSummary {
    manifest: SyncManifest,
    files_meta: BTreeMap<String, ScannedWorkspaceFile>,
    lf_normalized_files: u32,
    ignored_count: u32,
}

/// Build an LF-normalized, `.syncignore`-filtered workspace file manifest with BLAKE3 hashes.
pub fn build_sync_manifest(root: &Path) -> Result<(SyncManifest, u32), P2pError> {
    let bounds = SyncBoundsConfig::from_env();
    let summary = scan_syncable_workspace(root, bounds)?;
    Ok((summary.manifest, summary.lf_normalized_files))
}

/// Pack incremental changed/added files (normalized to LF) + deleted list into a `.tar.zst` bundle.
pub fn pack_incremental_sync_bundle(
    root: &Path,
    output_path: &Path,
    base_manifest: Option<&SyncManifest>,
) -> Result<SyncPackReport, P2pError> {
    let (report, _) = pack_incremental_sync_bundle_with_manifest(root, output_path, base_manifest)?;
    Ok(report)
}

/// Pack incremental changed/added files (normalized to LF) + deleted list into a `.tar.zst` bundle
/// and return the resulting workspace `SyncManifest` for incremental baseline persistence.
pub fn pack_incremental_sync_bundle_with_manifest(
    root: &Path,
    output_path: &Path,
    base_manifest: Option<&SyncManifest>,
) -> Result<(SyncPackReport, SyncManifest), P2pError> {
    pack_incremental_sync_bundle_with_options(
        root,
        output_path,
        base_manifest,
        SyncBoundsConfig::from_env(),
    )
}

/// Pack incremental changed/added files with explicit `SyncBoundsConfig` using O(1)-RAM streaming I/O.
pub fn pack_incremental_sync_bundle_with_options(
    root: &Path,
    output_path: &Path,
    base_manifest: Option<&SyncManifest>,
    bounds: SyncBoundsConfig,
) -> Result<(SyncPackReport, SyncManifest), P2pError> {
    let mut summary = scan_syncable_workspace(root, bounds)?;
    if let Some(base) = base_manifest {
        summary.manifest.base_manifest_blake3 = Some(compute_manifest_blake3(base));
    }

    let mut changed_files: Vec<String> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    for (rel, entry) in &summary.manifest.files {
        let same = base_manifest
            .and_then(|m| m.files.get(rel))
            .is_some_and(|prev| prev.blake3 == entry.blake3 && prev.bytes == entry.bytes);
        if !same {
            total_uncompressed = total_uncompressed.saturating_add(entry.bytes);
            if total_uncompressed > bounds.max_uncompressed_total_bytes {
                return Err(P2pError::SyncBundle(format!(
                    "SYNC_BUNDLE_TOO_LARGE: 待同步未压缩文件总大小超出上限 {} bytes",
                    bounds.max_uncompressed_total_bytes
                )));
            }
            changed_files.push(rel.clone());
        }
    }

    let mut deleted: Vec<String> = Vec::new();
    if let Some(prev) = base_manifest {
        for prev_rel in prev.files.keys() {
            if !summary.manifest.files.contains_key(prev_rel) {
                deleted.push(prev_rel.clone());
            }
        }
    }

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = output_path.with_extension(format!("synctmp-{}", Uuid::new_v4().simple()));
    let pack_res = (|| -> Result<(), P2pError> {
        let out_file = BufWriter::with_capacity(bounds.stream_chunk_bytes.max(4096), File::create(&tmp_path)?);
        let encoder = zstd::stream::Encoder::new(out_file, 3)
            .map_err(|e| P2pError::SyncBundle(format!("初始化 zstd 同步编码器失败: {e}")))?;
        let mut builder = tar::Builder::new(encoder);

        let manifest_bytes = serde_json::to_vec_pretty(&summary.manifest)?;
        if (manifest_bytes.len() as u64) > bounds.max_metadata_json_bytes {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BUNDLE_TOO_LARGE: sync-manifest.json 大小超出上限 {} bytes",
                bounds.max_metadata_json_bytes
            )));
        }
        append_bytes(&mut builder, "sync-manifest.json", &manifest_bytes)?;
        let deleted_bytes = serde_json::to_vec_pretty(&deleted)?;
        if (deleted_bytes.len() as u64) > bounds.max_metadata_json_bytes {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BUNDLE_TOO_LARGE: deleted.json 大小超出上限 {} bytes",
                bounds.max_metadata_json_bytes
            )));
        }
        append_bytes(&mut builder, "deleted.json", &deleted_bytes)?;

        for rel in &changed_files {
            if let Some(meta) = summary.files_meta.get(rel) {
                append_streaming_file(
                    &mut builder,
                    &format!("files/{rel}"),
                    &meta.abs_path,
                    meta.bytes,
                    meta.needs_lf_norm,
                    bounds.stream_chunk_bytes,
                )?;
            }
        }

        let encoder = builder
            .into_inner()
            .map_err(|e| P2pError::SyncBundle(format!("封装 tar 同步包失败: {e}")))?;
        let mut writer = encoder
            .finish()
            .map_err(|e| P2pError::SyncBundle(format!("完成 zstd 同步流失败: {e}")))?;
        writer.flush()?;
        Ok(())
    })();

    if let Err(err) = pack_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let (bundle_bytes, bundle_blake3) =
        match stream_blake3_file(&tmp_path, bounds.stream_chunk_bytes) {
            Ok(res) => res,
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        };
    if bundle_bytes > bounds.max_bundle_bytes {
        let _ = fs::remove_file(&tmp_path);
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 打包后同步包体积 {bundle_bytes} bytes 超出上限 {} bytes",
            bounds.max_bundle_bytes
        )));
    }
    fs::rename(&tmp_path, output_path)?;

    let report = SyncPackReport {
        bundle_path: output_path.to_string_lossy().to_string(),
        bundle_blake3,
        files_packed: changed_files.len().min(u32::MAX as usize) as u32,
        deleted_count: deleted.len().min(u32::MAX as usize) as u32,
        bundle_bytes,
        lf_normalized_files: summary.lf_normalized_files,
        ignored_count: summary.ignored_count,
    };
    Ok((report, summary.manifest))
}

/// Safely apply an incoming `.tar.zst` sync bundle after automatically saving a shadow checkpoint.
pub fn apply_sync_bundle_safe(root: &Path, bundle_path: &Path) -> Result<SyncApplyReport, P2pError> {
    apply_sync_bundle_with_options(root, bundle_path, &SyncApplyOptions::default())
}

pub(crate) fn sanitize_conflict_node_id(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("")
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(24)
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "peer".to_string()
    } else {
        trimmed.to_string()
    }
}

fn allocate_conflict_copy_path(
    canonical_root: &Path,
    rel: &str,
    node_tag: &str,
    incoming_blake3: &str,
    reserved: &mut BTreeSet<String>,
    chunk_size: usize,
) -> Result<String, P2pError> {
    let base = format!("{rel}.sync-conflict-{node_tag}");
    for idx in 1..=1000u32 {
        let candidate = if idx == 1 {
            base.clone()
        } else {
            format!("{base}-{idx}")
        };
        let safe_cand = normalize_safe_rel_path(Path::new(&candidate))
            .map_err(|e| P2pError::Security(e.to_string()))?;
        let abs = resolve_sandbox_path_no_symlink(canonical_root, &safe_cand)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if reserved.contains(&safe_cand) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&abs) {
            if meta.is_file() {
                if let Ok(stats) = stream_hash_workspace_file(&abs, chunk_size)
                    && stats.effective_blake3().eq_ignore_ascii_case(incoming_blake3)
                {
                    reserved.insert(safe_cand.clone());
                    return Ok(safe_cand);
                }
                continue;
            }
            continue;
        }
        reserved.insert(safe_cand.clone());
        return Ok(safe_cand);
    }
    Err(P2pError::SyncBundle(format!(
        "无法为冲突文件 `{rel}` 分配可用的冲突副本路径"
    )))
}

fn stream_copy_to_sandbox_file<R: Read>(
    canonical_root: &Path,
    rel_posix: &str,
    reader: &mut R,
    chunk_size: usize,
) -> Result<(), P2pError> {
    let target = resolve_sandbox_path_no_symlink(canonical_root, rel_posix)
        .map_err(|e| P2pError::Security(e.to_string()))?;
    let parent = target
        .parent()
        .ok_or_else(|| P2pError::Security("目标路径缺少父目录".to_string()))?;
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.synctmp-{}", Uuid::new_v4().simple()));
    let write_res = (|| -> Result<(), P2pError> {
        let mut writer = BufWriter::with_capacity(chunk_size.max(4096), File::create(&tmp_path)?);
        let mut buf = vec![0u8; chunk_size.max(4096)];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

/// Apply an incoming `.tar.zst` sync bundle with 3-way divergence conflict preservation and size bounds.
pub fn apply_sync_bundle_with_options(
    root: &Path,
    bundle_path: &Path,
    opts: &SyncApplyOptions,
) -> Result<SyncApplyReport, P2pError> {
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

    // Pass 1: Read-only validation & streaming BLAKE3 inspection (O(1) RAM).
    let mut incoming_meta: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut incoming_rel_paths: BTreeSet<String> = BTreeSet::new();
    let mut sync_manifest: Option<SyncManifest> = None;
    let mut deleted_candidates: Vec<String> = Vec::new();
    let mut skipped_protected: Vec<String> = Vec::new();
    let mut running_uncompressed: u64 = 0;

    {
        let file = BufReader::with_capacity(chunk_size, File::open(bundle_path)?);
        let decoder = zstd::stream::Decoder::new(file)
            .map_err(|e| P2pError::SyncBundle(format!("解压 zstd 同步包失败: {e}")))?;
        let mut archive = tar::Archive::new(decoder);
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
                let buf =
                    read_bounded_json_entry(entry, opts.bounds.max_metadata_json_bytes, &norm)?;
                sync_manifest = Some(serde_json::from_slice(&buf)?);
            } else if norm == "deleted.json" {
                let buf =
                    read_bounded_json_entry(entry, opts.bounds.max_metadata_json_bytes, &norm)?;
                deleted_candidates = serde_json::from_slice(&buf)?;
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
                    continue;
                }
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
                incoming_meta.insert(
                    safe_rel,
                    (actual_size, hasher.finalize().to_hex().to_string()),
                );
            }
        }
    }

    let manifest = sync_manifest
        .ok_or_else(|| P2pError::SyncBundle("同步包缺少 sync-manifest.json".to_string()))?;

    // S-05 receiver completeness guard before checkpoint or disk mutation.
    verify_omitted_baseline_files_with_bounds(
        &canonical_root,
        &manifest,
        &incoming_rel_paths,
        opts.bounds,
    )?;

    // Pre-validate paths & decide clean overwrites vs `.sync-conflict-<node>` copies.
    enum WritePlan {
        Direct,
        ConflictCopy {
            conflict_rel: String,
            reason: String,
            local_blake3: String,
            incoming_blake3: String,
        },
        UnchangedSkip,
    }

    let node_tag = sanitize_conflict_node_id(opts.conflict_node_id.as_deref());
    let mut reserved_conflicts = BTreeSet::new();
    let mut write_plans: BTreeMap<String, WritePlan> = BTreeMap::new();

    for (rel, (_inc_len, inc_hash)) in &incoming_meta {
        let local_path = resolve_sandbox_path_no_symlink(&canonical_root, rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        let local_meta = fs::symlink_metadata(&local_path).ok();
        if local_meta.as_ref().is_some_and(|m| m.is_file()) {
            let local_stats = stream_hash_workspace_file(&local_path, chunk_size)?;
            let local_hash = local_stats.effective_blake3().to_string();
            if local_hash.eq_ignore_ascii_case(inc_hash) {
                if local_stats.needs_lf_norm() {
                    write_plans.insert(rel.clone(), WritePlan::Direct);
                } else {
                    write_plans.insert(rel.clone(), WritePlan::UnchangedSkip);
                }
                continue;
            }
            let conflict_reason: Option<&'static str> = match &opts.local_base_manifest {
                Some(base) => match base.files.get(rel) {
                    Some(base_entry) if base_entry.blake3.eq_ignore_ascii_case(&local_hash) => None,
                    Some(_) => Some("local_diverged_vs_base"),
                    None => Some("both_created_differently"),
                },
                None => {
                    if opts.preserve_unbased_conflicts {
                        Some("both_created_differently")
                    } else {
                        None
                    }
                }
            };
            if let Some(reason) = conflict_reason {
                let conflict_rel = allocate_conflict_copy_path(
                    &canonical_root,
                    rel,
                    &node_tag,
                    inc_hash,
                    &mut reserved_conflicts,
                    chunk_size,
                )?;
                write_plans.insert(
                    rel.clone(),
                    WritePlan::ConflictCopy {
                        conflict_rel,
                        reason: reason.to_string(),
                        local_blake3: local_hash,
                        incoming_blake3: inc_hash.clone(),
                    },
                );
            } else {
                write_plans.insert(rel.clone(), WritePlan::Direct);
            }
        } else {
            write_plans.insert(rel.clone(), WritePlan::Direct);
        }
    }

    let mut validated_deletes: Vec<String> = Vec::new();
    let mut conflict_files: Vec<String> = Vec::new();
    let mut conflict_copies: Vec<SyncConflictCopy> = Vec::new();

    for rel in deleted_candidates {
        let safe_rel = normalize_safe_rel_path(Path::new(&rel))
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
            let delete_conflict_hash = match &opts.local_base_manifest {
                Some(base) => {
                    let local_stats = stream_hash_workspace_file(&local_path, chunk_size)?;
                    let local_hash = local_stats.effective_blake3().to_string();
                    let unchanged_vs_base = base
                        .files
                        .get(&safe_rel)
                        .is_some_and(|e| e.blake3.eq_ignore_ascii_case(&local_hash));
                    if unchanged_vs_base {
                        None
                    } else {
                        Some(local_hash)
                    }
                }
                None if opts.preserve_unbased_conflicts => {
                    let local_stats = stream_hash_workspace_file(&local_path, chunk_size)?;
                    Some(local_stats.effective_blake3().to_string())
                }
                None => None,
            };
            if let Some(local_hash) = delete_conflict_hash {
                conflict_files.push(safe_rel.clone());
                conflict_copies.push(SyncConflictCopy {
                    path: safe_rel,
                    conflict_copy_path: None,
                    reason: "local_modified_vs_remote_delete".to_string(),
                    local_blake3: Some(local_hash),
                    incoming_blake3: None,
                });
                continue;
            }
        }
        validated_deletes.push(safe_rel);
    }

    // Always snapshot local state BEFORE applying remote peer changes.
    let safety = checkpoint::create_checkpoint(
        &canonical_root,
        "Auto safety snapshot before applying P2P sync bundle",
    )?;

    // Pass 2: Stream incoming file payloads directly to target or `.sync-conflict-<node>` paths.
    let mut applied_files = Vec::new();
    {
        let file = BufReader::with_capacity(chunk_size, File::open(bundle_path)?);
        let decoder = zstd::stream::Decoder::new(file)
            .map_err(|e| P2pError::SyncBundle(format!("解压 zstd 同步包失败: {e}")))?;
        let mut archive = tar::Archive::new(decoder);

        for entry_res in archive
            .entries()
            .map_err(|e| P2pError::SyncBundle(format!("读取同步归档条目失败: {e}")))?
        {
            let mut entry = entry_res
                .map_err(|e| P2pError::SyncBundle(format!("读取同步归档成员失败: {e}")))?;
            if entry.header().entry_type().is_dir() {
                continue;
            }
            let raw_path = entry
                .path()
                .map_err(|e| P2pError::SyncBundle(format!("读取归档路径失败: {e}")))?;
            let norm = normalize_safe_rel_path(&raw_path)?;
            let Some(rel) = norm.strip_prefix("files/") else {
                continue;
            };
            let safe_rel = normalize_safe_rel_path(Path::new(rel))?;
            let Some(plan) = write_plans.get(&safe_rel) else {
                continue;
            };
            match plan {
                WritePlan::Direct => {
                    stream_copy_to_sandbox_file(&canonical_root, &safe_rel, &mut entry, chunk_size)?;
                    applied_files.push(safe_rel);
                }
                WritePlan::UnchangedSkip => {
                    applied_files.push(safe_rel);
                }
                WritePlan::ConflictCopy {
                    conflict_rel,
                    reason,
                    local_blake3,
                    incoming_blake3,
                } => {
                    stream_copy_to_sandbox_file(
                        &canonical_root,
                        conflict_rel,
                        &mut entry,
                        chunk_size,
                    )?;
                    conflict_files.push(safe_rel.clone());
                    conflict_copies.push(SyncConflictCopy {
                        path: safe_rel,
                        conflict_copy_path: Some(conflict_rel.clone()),
                        reason: reason.clone(),
                        local_blake3: Some(local_blake3.clone()),
                        incoming_blake3: Some(incoming_blake3.clone()),
                    });
                }
            }
        }
    }

    let mut deleted_files = Vec::new();
    for safe_rel in validated_deletes {
        if remove_file_in_sandbox(&canonical_root, &safe_rel)
            .map_err(|e| P2pError::Security(e.to_string()))?
        {
            deleted_files.push(safe_rel);
        }
    }

    Ok(SyncApplyReport {
        safety_checkpoint_id: safety.checkpoint_id,
        applied_files,
        deleted_files,
        skipped_protected_files: skipped_protected,
        conflict_files,
        conflict_copies,
    })
}

fn scan_syncable_workspace(
    root: &Path,
    bounds: SyncBoundsConfig,
) -> Result<WalkSummary, P2pError> {
    let canonical_root = fs::canonicalize(root)?;
    let custom_rules = load_syncignore_rules(&canonical_root);
    let mut files = BTreeMap::new();
    let mut files_meta = BTreeMap::new();
    let mut lf_normalized_files = 0u32;
    let mut ignored_count = 0u32;

    let mut collected: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in WalkDir::new(&canonical_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !e.file_type().is_symlink())
    {
        let entry = entry_res.map_err(|e| P2pError::SyncBundle(e.to_string()))?;
        if entry.depth() == 0 || entry.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&canonical_root) else {
            continue;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if is_hard_ignored(&rel_posix, &custom_rules) {
            ignored_count = ignored_count.saturating_add(1);
            continue;
        }
        if entry.file_type().is_file() {
            let safe_rel = normalize_safe_rel_path(rel)?;
            let verified = resolve_sandbox_path_no_symlink(&canonical_root, &safe_rel)
                .map_err(|e| P2pError::Security(e.to_string()))?;
            collected.push((safe_rel, verified));
        }
    }

    collected.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel, abs_path) in collected {
        let meta = fs::symlink_metadata(&abs_path)?;
        if meta.len() > bounds.max_file_bytes {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_FILE_TOO_LARGE: 工作区文件 `{rel}` 体积 {} bytes 超出单文件上限 {} bytes",
                meta.len(),
                bounds.max_file_bytes
            )));
        }
        let stats = stream_hash_workspace_file(&abs_path, bounds.stream_chunk_bytes)?;
        if stats.needs_lf_norm() {
            lf_normalized_files = lf_normalized_files.saturating_add(1);
        }
        let bytes = stats.effective_len();
        let digest = stats.effective_blake3().to_string();
        files.insert(
            rel.clone(),
            SyncFileEntry {
                path: rel.clone(),
                blake3: digest,
                bytes,
            },
        );
        files_meta.insert(
            rel,
            ScannedWorkspaceFile {
                abs_path,
                needs_lf_norm: stats.needs_lf_norm(),
                bytes,
            },
        );
    }

    Ok(WalkSummary {
        manifest: SyncManifest {
            schema_version: "1.0".to_string(),
            files,
            base_manifest_blake3: None,
        },
        files_meta,
        lf_normalized_files,
        ignored_count,
    })
}

fn load_syncignore_rules(root: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(root.join(".syncignore")) else {
        return vec![];
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToString::to_string)
        .collect()
}

fn is_hard_ignored(rel_posix: &str, custom_rules: &[String]) -> bool {
    if is_workspace_excluded(rel_posix) {
        return true;
    }
    let segments: BTreeSet<&str> = rel_posix.split('/').collect();
    if segments.iter().any(|seg| {
        matches!(
            *seg,
            "build" | "dist" | ".next" | "vendor" | ".pio" | ".pixi" | "__pycache__"
        )
    }) {
        return true;
    }
    let lower = rel_posix.to_ascii_lowercase();
    if lower.ends_with(".gguf") || lower.ends_with(".safetensors") {
        return true;
    }
    for rule in custom_rules {
        let r = rule.trim_start_matches('/').trim_end_matches('/');
        if r.is_empty() {
            continue;
        }
        if let Some(ext) = r.strip_prefix("*.") {
            if lower.ends_with(&format!(".{}", ext.to_ascii_lowercase())) {
                return true;
            }
        } else if rel_posix == r || rel_posix.starts_with(&format!("{r}/")) || segments.contains(r) {
            return true;
        }
    }
    false
}

pub(crate) fn is_protected_sync_target(rel_posix: &str) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or("");
    is_workspace_excluded(rel_posix)
        || is_secret_env_filename(file_name)
        || lower == "standards/constitution.md"
        || lower == "wpmmcc.json"
}

fn append_bytes<W: Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
) -> Result<(), P2pError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .map_err(|e| P2pError::SyncBundle(format!("写入归档条目 {path} 失败: {e}")))?;
    Ok(())
}

fn append_streaming_file<W: Write>(
    builder: &mut tar::Builder<W>,
    archive_path: &str,
    disk_path: &Path,
    expected_bytes: u64,
    needs_lf_norm: bool,
    chunk_size: usize,
) -> Result<(), P2pError> {
    let file = BufReader::with_capacity(chunk_size.max(4096), File::open(disk_path)?);
    let mut header = tar::Header::new_gnu();
    header.set_size(expected_bytes);
    header.set_mode(0o644);
    header.set_cksum();
    if needs_lf_norm {
        let reader = LfNormalizingReader::new(file, chunk_size);
        builder
            .append_data(&mut header, archive_path, reader)
            .map_err(|e| P2pError::SyncBundle(format!("流式写入归档条目 {archive_path} 失败: {e}")))?;
    } else {
        builder
            .append_data(&mut header, archive_path, file)
            .map_err(|e| P2pError::SyncBundle(format!("流式写入归档条目 {archive_path} 失败: {e}")))?;
    }
    Ok(())
}
