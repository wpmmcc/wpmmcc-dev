//! `.syncignore` + cross-OS LF-normalized incremental workspace diff bundles (`.tar.zst`)
//! with unified 3-way planner, causal lineage verification (`I01`), local-delete protection (`F-02`),
//! bounded tombstone log (`F-03`), `.syncignore` untracking (`G01`/`H03`), case-only rename pairing (`H01`),
//! `file<->dir` transitions & conflict copies (`H02`/`G02`), strict manifest verification (`G05`),
//! selective baseline advancement (`N-03`), and pruned workspace walking (`J03`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_pm_engine::fs_atomic::TempFileGuard;
use wpmmcc_pm_engine::{
    atomic_write_json, checkpoint, create_dir_in_sandbox, is_secret_env_filename,
    is_workspace_excluded, normalize_workspace_rel_path, remove_file_in_sandbox,
    resolve_sandbox_path_no_symlink,
};
use wpmmcc_protocol::{
    SyncApplyReport, SyncConflictCopy, SyncDiffEntry, SyncDiffReport, SyncFileEntry, SyncPackReport,
};

use crate::P2pError;

pub const DEFAULT_MAX_SYNC_FILE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const DEFAULT_MAX_SYNC_BUNDLE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const DEFAULT_MAX_SYNC_UNCOMPRESSED_TOTAL_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const DEFAULT_MAX_SYNC_METADATA_JSON_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const DEFAULT_SYNC_STREAM_CHUNK_BYTES: usize = 64 * 1024; // 64 KiB

/// Maximum bounded tombstone entries retained for lagging peers (`F-03`).
pub const MAX_SYNC_TOMBSTONES: usize = 500;

/// Persistent deletion tombstone recording the exact file digest a path was deleted from (`F-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneEntry {
    pub path: String,
    pub deleted_from_blake3: String,
    pub deleted_at: String,
}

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

/// Options controlling incremental vs full-content packing decoupled from deletion tombstones (`F-03`).
#[derive(Debug, Clone)]
pub struct SyncPackOptions<'a> {
    /// When `true`, include ALL syncable files in the archive (full fallback bundle) while still
    /// emitting deletions derived from `tombstone_base` and `tombstones`.
    pub include_all_files: bool,
    /// Optional previous sync baseline used to compute deletions, untracked paths, and lineage.
    pub tombstone_base: Option<&'a SyncManifest>,
    /// Historical bounded tombstone log entries propagated to lagging peers.
    pub tombstones: &'a [TombstoneEntry],
    /// Streaming size bounds.
    pub bounds: SyncBoundsConfig,
}

impl<'a> Default for SyncPackOptions<'a> {
    fn default() -> Self {
        Self {
            include_all_files: false,
            tombstone_base: None,
            tombstones: &[],
            bounds: SyncBoundsConfig::from_env(),
        }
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

/// Load a bounded tombstone log JSON file, returning an empty list if absent or unreadable.
pub fn load_tombstone_log(path: &Path) -> Vec<TombstoneEntry> {
    let mut entries: Vec<TombstoneEntry> = fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if entries.len() > MAX_SYNC_TOMBSTONES {
        let drop_n = entries.len() - MAX_SYNC_TOMBSTONES;
        entries.drain(0..drop_n);
    }
    entries
}

/// Atomically persist a bounded tombstone log (retaining at most `MAX_SYNC_TOMBSTONES` = 500 entries) (`F-03`).
pub fn save_tombstone_log(path: &Path, entries: &[TombstoneEntry]) -> Result<(), P2pError> {
    let start = entries.len().saturating_sub(MAX_SYNC_TOMBSTONES);
    let bounded = &entries[start..];
    atomic_write_json(path, &bounded)?;
    Ok(())
}

/// Update an existing tombstone log with newly deleted paths and prune any resurrected paths (`F-03`).
pub fn update_tombstone_log(
    existing: &[TombstoneEntry],
    base_manifest: &SyncManifest,
    newly_deleted_paths: &[String],
    current_present_paths: &BTreeSet<String>,
) -> Vec<TombstoneEntry> {
    let now = Utc::now().to_rfc3339();
    let newly_set: BTreeSet<&str> = newly_deleted_paths.iter().map(String::as_str).collect();
    let mut out: Vec<TombstoneEntry> = existing
        .iter()
        .filter(|t| {
            !current_present_paths.contains(&t.path) && !newly_set.contains(t.path.as_str())
        })
        .cloned()
        .collect();

    for path in newly_deleted_paths {
        if let Some(entry) = base_manifest.files.get(path) {
            out.push(TombstoneEntry {
                path: path.clone(),
                deleted_from_blake3: entry.blake3.clone(),
                deleted_at: now.clone(),
            });
        }
    }

    if out.len() > MAX_SYNC_TOMBSTONES {
        let drop_n = out.len() - MAX_SYNC_TOMBSTONES;
        out.drain(0..drop_n);
    }
    out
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
        let norm = normalize_workspace_rel_path(&raw_path)?;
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
        let norm = normalize_workspace_rel_path(&raw_path)?;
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

/// Advance `previous_base` selectively ONLY for files cleanly accepted (`applied_files` + `verified_identical_files`),
/// deleted (`deleted_files`), or untracked (`untracked_files`) (`R-14`, `N-03`, `G01`, `F-02`).
/// NEVER blindly re-inserts locally deleted files or advances conflicted/protected paths.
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
    let untracked_set: BTreeSet<&str> =
        report.untracked_files.iter().map(String::as_str).collect();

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

    // N-03: Update ONLY explicitly applied files AND verified-identical (omitted or unchanged) files!
    for rel in report
        .applied_files
        .iter()
        .chain(report.verified_identical_files.iter())
    {
        if conflict_set.contains(rel.as_str())
            || skipped_set.contains(rel.as_str())
            || untracked_set.contains(rel.as_str())
        {
            continue;
        }
        if let Some(entry) = incoming_manifest.files.get(rel) {
            next.files.insert(rel.clone(), entry.clone());
        }
    }

    // Remove deleted files AND untracked (.syncignore-d) files so both sides converge cleanly (`G01`/`H03`).
    for rel in report
        .deleted_files
        .iter()
        .chain(report.untracked_files.iter())
    {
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

/// Check exact case-sensitive path existence inside `canonical_root` (crucial on APFS / NTFS for `H01` & `G01`).
fn exists_case_sensitive(canonical_root: &Path, rel_posix: &str) -> bool {
    let mut cur = canonical_root.to_path_buf();
    for seg in rel_posix.split('/') {
        let Ok(entries) = fs::read_dir(&cur) else {
            return false;
        };
        let target = OsStr::new(seg);
        let mut found = false;
        for entry in entries.flatten() {
            if entry.file_name() == target {
                found = true;
                break;
            }
        }
        if !found {
            return false;
        }
        cur.push(seg);
    }
    true
}

/// Check that NO existing path component along `rel_posix` inside `canonical_root` is a symlink.
/// Returns `Ok(Some((ancestor_rel, true)))` if a strict ancestor is a regular file (`file->dir`),
/// `Ok(None)` if all existing ancestors are regular directories.
fn check_no_symlink_ancestors_or_target(
    canonical_root: &Path,
    rel_posix: &str,
) -> Result<Option<String>, P2pError> {
    let parts: Vec<&str> = rel_posix.split('/').collect();
    let mut cur = canonical_root.to_path_buf();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == parts.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(P2pError::Security(format!(
                        "检测到符号链接逃逸风险，拒绝访问路径 `{rel_posix}`"
                    )));
                }
                if !is_last && !meta.is_dir() {
                    return Ok(Some(parts[..=idx].join("/")));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(P2pError::Io(e)),
        }
    }
    Ok(None)
}

/// Check whether every entry inside directory `dir_path` is a non-excluded regular file in `delete_set`
/// (with zero symlinks, zero excluded files, and zero retained files) (`H02` `dir -> file`).
fn dir_is_fully_replaceable_by_deletes(
    canonical_root: &Path,
    dir_path: &Path,
    delete_set: &BTreeSet<String>,
) -> Result<bool, P2pError> {
    for entry_res in fs::read_dir(dir_path)? {
        let entry = entry_res?;
        let path = entry.path();
        let rel = path
            .strip_prefix(canonical_root)
            .map_err(|e| P2pError::SyncBundle(e.to_string()))?;
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        let ft = entry.file_type()?;
        if ft.is_symlink() || is_protected_sync_target(&rel_posix) {
            return Ok(false);
        }
        if ft.is_dir() {
            if !dir_is_fully_replaceable_by_deletes(canonical_root, &path, delete_set)? {
                return Ok(false);
            }
        } else if !delete_set.contains(&rel_posix) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn remove_empty_dir_tree(dir_path: &Path) -> Result<(), P2pError> {
    if !dir_path.is_dir() {
        return Ok(());
    }
    for entry_res in fs::read_dir(dir_path)? {
        let entry = entry_res?;
        if entry.file_type()?.is_dir() {
            remove_empty_dir_tree(&entry.path())?;
        }
    }
    fs::remove_dir(dir_path)?;
    Ok(())
}

fn prune_empty_sync_ancestors(canonical_root: &Path, rel_posix: &str) {
    let mut cur = canonical_root.join(rel_posix);
    while let Some(parent) = cur.parent() {
        if parent == canonical_root || !parent.starts_with(canonical_root) {
            break;
        }
        if let Ok(rel) = parent.strip_prefix(canonical_root) {
            let p_rel = rel.to_string_lossy().replace('\\', "/");
            if is_protected_sync_target(&p_rel) {
                break;
            }
        }
        if fs::remove_dir(parent).is_err() {
            break;
        }
        cur = parent.to_path_buf();
    }
}

struct ScannedWorkspaceFile {
    abs_path: PathBuf,
    needs_lf_norm: bool,
    bytes: u64,
}

struct WalkSummary {
    manifest: SyncManifest,
    files_meta: BTreeMap<String, ScannedWorkspaceFile>,
    custom_rules: Vec<String>,
    lf_normalized_files: u32,
    ignored_count: u32,
}

/// Build an LF-normalized, `.syncignore`-filtered workspace file manifest with BLAKE3 hashes.
pub fn build_sync_manifest(root: &Path) -> Result<(SyncManifest, u32), P2pError> {
    let bounds = SyncBoundsConfig::from_env();
    let summary = scan_syncable_workspace(root, bounds)?;
    Ok((summary.manifest, summary.lf_normalized_files))
}

/// Pack sync bundle (backward-compatible wrapper defaulting to incremental when `base_manifest` is `Some`).
pub fn pack_sync_bundle(
    root: &Path,
    output_path: &Path,
    base_manifest: Option<&SyncManifest>,
) -> Result<(SyncPackReport, SyncManifest), P2pError> {
    pack_incremental_sync_bundle_with_manifest(root, output_path, base_manifest)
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
    pack_sync_bundle_with_options(
        root,
        output_path,
        &SyncPackOptions {
            include_all_files: false,
            tombstone_base: base_manifest,
            tombstones: &[],
            bounds,
        },
    )
}

/// Pack a sync bundle with decoupled `include_all_files`, `tombstone_base`, and bounded `tombstones` (`F-03`, `G01`, `H03`).
pub fn pack_sync_bundle_with_options(
    root: &Path,
    output_path: &Path,
    opts: &SyncPackOptions<'_>,
) -> Result<(SyncPackReport, SyncManifest), P2pError> {
    let canonical_root = fs::canonicalize(root)?;
    let bounds = opts.bounds;
    let mut summary = scan_syncable_workspace(&canonical_root, bounds)?;
    if let Some(base) = opts.tombstone_base {
        summary.manifest.base_manifest_blake3 = Some(compute_manifest_blake3(base));
    }

    let mut changed_files: Vec<String> = Vec::new();
    let mut total_uncompressed: u64 = 0;
    for (rel, entry) in &summary.manifest.files {
        let same = if opts.include_all_files {
            false
        } else {
            opts.tombstone_base
                .and_then(|m| m.files.get(rel))
                .is_some_and(|prev| prev.blake3 == entry.blake3 && prev.bytes == entry.bytes)
        };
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

    // Build lowercase lookup of present files so case-only renames (H01) are NEVER misclassified as untracked!
    let present_lower: BTreeMap<String, String> = summary
        .manifest
        .files
        .keys()
        .map(|k| (k.to_ascii_lowercase(), k.clone()))
        .collect();

    let mut deleted_set: BTreeSet<String> = BTreeSet::new();
    let mut untracked_set: BTreeSet<String> = BTreeSet::new();
    let mut tombstone_map: BTreeMap<String, TombstoneEntry> = BTreeMap::new();
    let now = Utc::now().to_rfc3339();

    if let Some(prev) = opts.tombstone_base {
        for (prev_rel, prev_entry) in &prev.files {
            if summary.manifest.files.contains_key(prev_rel) {
                continue;
            }
            if is_protected_sync_target(prev_rel) {
                continue;
            }
            let lower = prev_rel.to_ascii_lowercase();
            let is_case_rename = present_lower.get(&lower).is_some_and(|cur| cur != prev_rel);
            if is_case_rename {
                // H01: Case-only rename -> definitely deleted under old casing + added under new casing.
                deleted_set.insert(prev_rel.clone());
                tombstone_map.insert(
                    prev_rel.clone(),
                    TombstoneEntry {
                        path: prev_rel.clone(),
                        deleted_from_blake3: prev_entry.blake3.clone(),
                        deleted_at: now.clone(),
                    },
                );
                continue;
            }
            // G01 / H03: If the path matches `.syncignore`/hard-ignore OR still exists on disk as a
            // non-directory (regular file or symlink), emit it in `untracked.json` (NEVER `deleted.json`!).
            // If it became a directory (H02 `file -> dir`, e.g., `config` -> `config/app.json`),
            // the old regular file WAS deleted and MUST go into `deleted.json`!
            let still_exists_as_non_dir = exists_case_sensitive(&canonical_root, prev_rel)
                && fs::symlink_metadata(canonical_root.join(prev_rel))
                    .map(|m| !m.is_dir())
                    .unwrap_or(false);
            if is_hard_ignored(prev_rel, &summary.custom_rules) || still_exists_as_non_dir {
                untracked_set.insert(prev_rel.clone());
            } else {
                deleted_set.insert(prev_rel.clone());
                tombstone_map.insert(
                    prev_rel.clone(),
                    TombstoneEntry {
                        path: prev_rel.clone(),
                        deleted_from_blake3: prev_entry.blake3.clone(),
                        deleted_at: now.clone(),
                    },
                );
            }
        }
    }

    // F-03: Merge historical tombstones (bounded to MAX_SYNC_TOMBSTONES) for lagging peers,
    // excluding any resurrected, ignored, untracked, or protected path.
    let start_idx = opts.tombstones.len().saturating_sub(MAX_SYNC_TOMBSTONES);
    for tomb in &opts.tombstones[start_idx..] {
        let Ok(safe_rel) = normalize_workspace_rel_path(Path::new(&tomb.path)) else {
            continue;
        };
        if summary.manifest.files.contains_key(&safe_rel)
            || untracked_set.contains(&safe_rel)
            || is_protected_sync_target(&safe_rel)
            || is_hard_ignored(&safe_rel, &summary.custom_rules)
        {
            continue;
        }
        deleted_set.insert(safe_rel.clone());
        tombstone_map
            .entry(safe_rel.clone())
            .or_insert_with(|| TombstoneEntry {
                path: safe_rel,
                deleted_from_blake3: tomb.deleted_from_blake3.clone(),
                deleted_at: tomb.deleted_at.clone(),
            });
    }

    let deleted: Vec<String> = deleted_set.into_iter().collect();
    let untracked: Vec<String> = untracked_set.into_iter().collect();
    let tombstones_vec: Vec<TombstoneEntry> = tombstone_map.into_values().collect();

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = output_path.with_extension(format!("synctmp-{}", Uuid::new_v4().simple()));
    let mut tmp_guard = TempFileGuard::new(tmp_path);

    {
        let out_file = BufWriter::with_capacity(
            bounds.stream_chunk_bytes.max(4096),
            File::create(tmp_guard.path())?,
        );
        let encoder = zstd::stream::Encoder::new(out_file, 3)
            .map_err(|e| P2pError::SyncBundle(format!("初始化 zstd 同步编码器失败: {e}")))?;
        let mut builder = tar::Builder::new(encoder);

        let manifest_bytes = serde_json::to_vec_pretty(&summary.manifest)?;
        check_metadata_size(&manifest_bytes, bounds.max_metadata_json_bytes, "sync-manifest.json")?;
        append_bytes(&mut builder, "sync-manifest.json", &manifest_bytes)?;

        let deleted_bytes = serde_json::to_vec_pretty(&deleted)?;
        check_metadata_size(&deleted_bytes, bounds.max_metadata_json_bytes, "deleted.json")?;
        append_bytes(&mut builder, "deleted.json", &deleted_bytes)?;

        if !untracked.is_empty() {
            let untracked_bytes = serde_json::to_vec_pretty(&untracked)?;
            check_metadata_size(&untracked_bytes, bounds.max_metadata_json_bytes, "untracked.json")?;
            append_bytes(&mut builder, "untracked.json", &untracked_bytes)?;
        }

        if !tombstones_vec.is_empty() {
            let tomb_bytes = serde_json::to_vec_pretty(&tombstones_vec)?;
            check_metadata_size(&tomb_bytes, bounds.max_metadata_json_bytes, "tombstones.json")?;
            append_bytes(&mut builder, "tombstones.json", &tomb_bytes)?;
        }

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
    }

    let (bundle_bytes, bundle_blake3) =
        stream_blake3_file(tmp_guard.path(), bounds.stream_chunk_bytes)?;
    if bundle_bytes > bounds.max_bundle_bytes {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: 打包后同步包体积 {bundle_bytes} bytes 超出上限 {} bytes",
            bounds.max_bundle_bytes
        )));
    }
    fs::rename(tmp_guard.path(), output_path)?;
    tmp_guard.defuse();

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

fn check_metadata_size(bytes: &[u8], limit: u64, label: &str) -> Result<(), P2pError> {
    if (bytes.len() as u64) > limit {
        return Err(P2pError::SyncBundle(format!(
            "SYNC_BUNDLE_TOO_LARGE: {label} 大小超出上限 {limit} bytes"
        )));
    }
    Ok(())
}

/// Safely apply an incoming `.tar.zst` sync bundle after automatically saving a shadow Delta checkpoint.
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
    // If an ancestor of `rel` is currently a regular file on disk, flatten the obstructed suffix
    // so conflict copy creation NEVER hits ENOTDIR (`H02`).
    let effective_base_rel = match check_no_symlink_ancestors_or_target(canonical_root, rel)? {
        Some(_) => rel.replace('/', "__"),
        None => rel.to_string(),
    };

    let base = format!("{effective_base_rel}.sync-conflict-{node_tag}");
    for idx in 1..=1000u32 {
        let candidate = if idx == 1 {
            base.clone()
        } else {
            format!("{base}-{idx}")
        };
        let safe_cand = normalize_workspace_rel_path(Path::new(&candidate))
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
    if let Some(parent_rel) = rel_posix.rsplit_once('/').map(|(p, _)| p)
        && !parent_rel.is_empty()
    {
        create_dir_in_sandbox(canonical_root, parent_rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
    }
    let parent = target
        .parent()
        .ok_or_else(|| P2pError::Security("目标路径缺少父目录".to_string()))?;

    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.synctmp-{}", Uuid::new_v4().simple()));
    let mut guard = TempFileGuard::new(tmp_path);
    {
        let mut writer = BufWriter::with_capacity(chunk_size.max(4096), File::create(guard.path())?);
        let mut buf = vec![0u8; chunk_size.max(4096)];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
    }
    fs::rename(guard.path(), &target)?;
    guard.defuse();
    Ok(())
}

/// Safely execute a case-only rename (`old_rel` -> `new_rel`) across APFS, NTFS, and ext4 (`H01`)
/// by streaming to a temporary file at the workspace root, deleting `old_rel` (+ empty ancestors),
/// creating `new_rel`'s parent directory, and atomically renaming the temporary file into `new_rel`.
fn stream_case_rename_to_sandbox_file<R: Read>(
    canonical_root: &Path,
    old_rel: &str,
    new_rel: &str,
    reader: &mut R,
    chunk_size: usize,
) -> Result<bool, P2pError> {
    let tmp_path = canonical_root.join(format!(".wpmmcc-caserename-{}.tmp", Uuid::new_v4().simple()));
    let mut guard = TempFileGuard::new(tmp_path);
    {
        let mut writer = BufWriter::with_capacity(chunk_size.max(4096), File::create(guard.path())?);
        let mut buf = vec![0u8; chunk_size.max(4096)];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
    }

    let removed_old = if exists_case_sensitive(canonical_root, old_rel) {
        let removed = remove_file_in_sandbox(canonical_root, old_rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        prune_empty_sync_ancestors(canonical_root, old_rel);
        removed
    } else {
        false
    };

    if let Some(parent_rel) = new_rel.rsplit_once('/').map(|(p, _)| p)
        && !parent_rel.is_empty()
    {
        create_dir_in_sandbox(canonical_root, parent_rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
    }
    let target = resolve_sandbox_path_no_symlink(canonical_root, new_rel)
        .map_err(|e| P2pError::Security(e.to_string()))?;
    fs::rename(guard.path(), &target)?;
    guard.defuse();
    Ok(removed_old)
}

// -----------------------------------------------------------------------------
// Unified 3-Way Sync Bundle Parser & Planner (shared by `diff` and `apply`)
// -----------------------------------------------------------------------------

struct ParsedSyncBundle {
    bundle_blake3: String,
    manifest: SyncManifest,
    incoming_meta: BTreeMap<String, (u64, String)>,
    incoming_rel_paths: BTreeSet<String>,
    deleted_candidates: Vec<String>,
    untracked_from_bundle: Vec<String>,
    tombstones: BTreeMap<String, TombstoneEntry>,
    skipped_protected: Vec<String>,
}

/// Pass 1 read-only streaming validation enforcing `G05` (no duplicate tar members, no `files/` vs
/// `deleted.json` overlap, every `files/*` actual `(bytes, blake3)` matches `sync-manifest.json`)
/// and `H01` (rejecting unrepresentable dual-case collisions inside a single bundle).
fn parse_and_validate_bundle_pass1(
    bundle_path: &Path,
    bounds: SyncBoundsConfig,
) -> Result<ParsedSyncBundle, P2pError> {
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
    let (_, bundle_blake3) = stream_blake3_file(bundle_path, chunk_size)?;

    let mut seen_tar_paths: BTreeSet<String> = BTreeSet::new();
    let mut incoming_meta: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut incoming_rel_paths: BTreeSet<String> = BTreeSet::new();
    let mut sync_manifest: Option<SyncManifest> = None;
    let mut deleted_raw: Vec<String> = Vec::new();
    let mut untracked_raw: Vec<String> = Vec::new();
    let mut tombstones_raw: Vec<TombstoneEntry> = Vec::new();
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
            let norm = normalize_workspace_rel_path(&raw_path)?;
            if kind.is_dir() {
                continue;
            }
            // G05: Reject duplicate tar member paths strictly!
            if !seen_tar_paths.insert(norm.clone()) {
                return Err(P2pError::SyncBundle(format!(
                    "SYNC_BUNDLE_INTEGRITY: 同步包包含重复归档成员路径 `{norm}`"
                )));
            }

            let declared_size = entry
                .header()
                .size()
                .map_err(|e| P2pError::SyncBundle(format!("读取归档文件大小失败: {e}")))?;

            if norm == "sync-manifest.json" {
                let buf =
                    read_bounded_json_entry(entry, bounds.max_metadata_json_bytes, &norm)?;
                sync_manifest = Some(serde_json::from_slice(&buf)?);
            } else if norm == "deleted.json" {
                let buf =
                    read_bounded_json_entry(entry, bounds.max_metadata_json_bytes, &norm)?;
                deleted_raw = serde_json::from_slice(&buf)?;
            } else if norm == "untracked.json" {
                let buf =
                    read_bounded_json_entry(entry, bounds.max_metadata_json_bytes, &norm)?;
                untracked_raw = serde_json::from_slice(&buf)?;
            } else if norm == "tombstones.json" {
                let buf =
                    read_bounded_json_entry(entry, bounds.max_metadata_json_bytes, &norm)?;
                tombstones_raw = serde_json::from_slice(&buf)?;
            } else if let Some(rel) = norm.strip_prefix("files/") {
                if declared_size > bounds.max_file_bytes {
                    return Err(P2pError::SyncBundle(format!(
                        "SYNC_FILE_TOO_LARGE: 归档文件 `{rel}` 体积 {declared_size} bytes 超出单文件上限 {} bytes",
                        bounds.max_file_bytes
                    )));
                }
                let safe_rel = normalize_workspace_rel_path(Path::new(rel))?;
                if !incoming_rel_paths.insert(safe_rel.clone()) {
                    return Err(P2pError::SyncBundle(format!(
                        "SYNC_BUNDLE_INTEGRITY: 同步包包含重复文件路径 `{safe_rel}`"
                    )));
                }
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
                    if actual_size > bounds.max_file_bytes {
                        return Err(P2pError::SyncBundle(format!(
                            "SYNC_FILE_TOO_LARGE: 归档文件 `{safe_rel}` 实际体积超出单文件上限 {} bytes",
                            bounds.max_file_bytes
                        )));
                    }
                    running_uncompressed = running_uncompressed.saturating_add(n as u64);
                    if running_uncompressed > bounds.max_uncompressed_total_bytes {
                        return Err(P2pError::SyncBundle(format!(
                            "SYNC_BUNDLE_TOO_LARGE: 归档解压总体积超出上限 {} bytes",
                            bounds.max_uncompressed_total_bytes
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

    // G05: Verify every non-protected `files/*` payload's actual (bytes, blake3) matches `sync-manifest.json`!
    for (rel, (actual_size, actual_b3)) in &incoming_meta {
        let Some(declared) = manifest.files.get(rel) else {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BUNDLE_INTEGRITY: 归档文件 `files/{rel}` 未在 sync-manifest.json 中声明"
            )));
        };
        if declared.bytes != *actual_size || !declared.blake3.eq_ignore_ascii_case(actual_b3) {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BUNDLE_INTEGRITY: 归档文件 `files/{rel}` 实际大小/BLAKE3 ({actual_size}, {actual_b3}) 与 sync-manifest.json 声明 ({}, {}) 不一致",
                declared.bytes, declared.blake3
            )));
        }
    }

    // H01: Reject unrepresentable dual-case collisions inside the same bundle (`src/App.ts` + `src/app.ts` both present).
    let mut lower_seen: BTreeMap<String, String> = BTreeMap::new();
    for rel in manifest.files.keys() {
        if is_protected_sync_target(rel) {
            continue;
        }
        let lower = rel.to_ascii_lowercase();
        if let Some(prev) = lower_seen.insert(lower, rel.clone())
            && prev != *rel
        {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_CASE_COLLISION: 同步包同时包含仅大小写不同的跨平台冲突路径 `{prev}` 与 `{rel}`"
            )));
        }
    }

    // Normalize deleted paths and reject overlap between `files/` and `deleted.json` (`G05`).
    let mut deleted_candidates = Vec::with_capacity(deleted_raw.len());
    let mut deleted_seen = BTreeSet::new();
    for raw_del in deleted_raw {
        let safe_rel = normalize_workspace_rel_path(Path::new(&raw_del))
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if incoming_rel_paths.contains(&safe_rel) {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BUNDLE_INTEGRITY: 路径 `{safe_rel}` 同时出现在 files/ 与 deleted.json 中"
            )));
        }
        if deleted_seen.insert(safe_rel.clone()) {
            deleted_candidates.push(safe_rel);
        }
    }

    let mut untracked_from_bundle = Vec::with_capacity(untracked_raw.len());
    for raw_u in untracked_raw {
        let safe_rel = normalize_workspace_rel_path(Path::new(&raw_u))
            .map_err(|e| P2pError::Security(e.to_string()))?;
        untracked_from_bundle.push(safe_rel);
    }

    let mut tombstones = BTreeMap::new();
    for t in tombstones_raw {
        if let Ok(safe_rel) = normalize_workspace_rel_path(Path::new(&t.path)) {
            tombstones.insert(
                safe_rel.clone(),
                TombstoneEntry {
                    path: safe_rel,
                    deleted_from_blake3: t.deleted_from_blake3,
                    deleted_at: t.deleted_at,
                },
            );
        }
    }

    Ok(ParsedSyncBundle {
        bundle_blake3,
        manifest,
        incoming_meta,
        incoming_rel_paths,
        deleted_candidates,
        untracked_from_bundle,
        tombstones,
        skipped_protected,
    })
}

#[derive(Debug, Clone)]
enum WritePlan {
    Direct {
        existed_on_disk: bool,
    },
    CaseRename {
        old_rel: String,
    },
    ConflictCopy {
        conflict_rel: String,
        reason: String,
        local_blake3: Option<String>,
        incoming_blake3: String,
    },
    UnchangedSkip,
    LocalDeletedSkip,
}

struct UnifiedSyncPlan {
    bundle_blake3: String,
    write_plans: BTreeMap<String, WritePlan>,
    validated_deletes: Vec<String>,
    dirs_to_prune_before_write: Vec<String>,
    delete_conflicts: Vec<SyncConflictCopy>,
    skipped_protected: Vec<String>,
    verified_identical_files: Vec<String>,
    untracked_files: Vec<String>,
    diff_entries: Vec<SyncDiffEntry>,
    added_count: u32,
    modified_count: u32,
    deleted_count: u32,
    conflict_count: u32,
}

/// Unified read-only 3-way sync planner used identically by BOTH `diff` and `apply`!
fn plan_sync_bundle_against_workspace(
    canonical_root: &Path,
    bundle_path: &Path,
    opts: &SyncApplyOptions,
) -> Result<UnifiedSyncPlan, P2pError> {
    let chunk_size = opts.bounds.stream_chunk_bytes.max(4096);
    let parsed = parse_and_validate_bundle_pass1(bundle_path, opts.bounds)?;
    let receiver_ignore_rules = load_syncignore_rules(canonical_root);

    let local_base_b3 = opts.local_base_manifest.as_ref().map(compute_manifest_blake3);
    // I01: Strict receiver causal lineage verification!
    let lineage_matches = match (&local_base_b3, &parsed.manifest.base_manifest_blake3) {
        (Some(local_b3), Some(inc_b3)) => local_b3.eq_ignore_ascii_case(inc_b3),
        _ => false,
    };

    let mut skipped_protected = parsed.skipped_protected;
    let mut untracked_set: BTreeSet<String> = parsed.untracked_from_bundle.into_iter().collect();
    let mut verified_identical_set: BTreeSet<String> = BTreeSet::new();

    // S-05 + N-03 + F-02: Verify omitted baseline files!
    for (rel, expected_entry) in &parsed.manifest.files {
        let safe_rel = normalize_workspace_rel_path(Path::new(rel))
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if parsed.incoming_rel_paths.contains(&safe_rel) || is_protected_sync_target(&safe_rel) {
            continue;
        }
        // G01/H03: Receiver's local `.syncignore` protects locally ignored files!
        if is_hard_ignored(&safe_rel, &receiver_ignore_rules) {
            untracked_set.insert(safe_rel);
            continue;
        }

        let ancestor_file = check_no_symlink_ancestors_or_target(canonical_root, &safe_rel)?;
        let local_path = canonical_root.join(&safe_rel);
        let in_matching_local_base = lineage_matches
            && opts
                .local_base_manifest
                .as_ref()
                .and_then(|b| b.files.get(&safe_rel))
                .is_some_and(|e| e.blake3.eq_ignore_ascii_case(&expected_entry.blake3));

        if ancestor_file.is_none()
            && exists_case_sensitive(canonical_root, &safe_rel)
            && let Ok(meta) = fs::symlink_metadata(&local_path)
            && meta.is_file()
        {
            if meta.len() > opts.bounds.max_file_bytes {
                return Err(P2pError::SyncBundle(format!(
                    "SYNC_FILE_TOO_LARGE: 基线文件 `{safe_rel}` 体积 {} bytes 超出单文件上限 {} bytes",
                    meta.len(),
                    opts.bounds.max_file_bytes
                )));
            }
            let stats = stream_hash_workspace_file(&local_path, chunk_size)?;
            if stats
                .effective_blake3()
                .eq_ignore_ascii_case(&expected_entry.blake3)
            {
                verified_identical_set.insert(safe_rel);
                continue;
            }
            // Local file diverged while remote left it unchanged vs shared lineage -> keep local edit (F-02/N-03).
            if in_matching_local_base {
                continue;
            }
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BASELINE_MISMATCH: 本地缺少或偏离基线文件 `{safe_rel}`，请要求发送方执行全量同步 (--full)"
            )));
        } else if in_matching_local_base {
            // F-02: Local user deleted `safe_rel` while remote left it unchanged vs matching base -> keep deleted!
            continue;
        } else {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BASELINE_MISMATCH: 本地缺少或偏离基线文件 `{safe_rel}`，请要求发送方执行全量同步 (--full)"
            )));
        }
    }

    // H01: Pair case-only renames (`old_rel` in deleted, `new_rel` in incoming with identical lowercase).
    let mut del_lower_map: BTreeMap<String, String> = BTreeMap::new();
    for del_rel in &parsed.deleted_candidates {
        if !is_protected_sync_target(del_rel) && !is_hard_ignored(del_rel, &receiver_ignore_rules) {
            del_lower_map.insert(del_rel.to_ascii_lowercase(), del_rel.clone());
        }
    }
    let mut case_rename_new_to_old: BTreeMap<String, String> = BTreeMap::new();
    let mut paired_case_rename_deletes: BTreeSet<String> = BTreeSet::new();
    for new_rel in parsed.incoming_meta.keys() {
        if is_hard_ignored(new_rel, &receiver_ignore_rules) {
            continue;
        }
        let lower = new_rel.to_ascii_lowercase();
        if let Some(old_rel) = del_lower_map.get(&lower)
            && old_rel != new_rel
        {
            case_rename_new_to_old.insert(new_rel.clone(), old_rel.clone());
            paired_case_rename_deletes.insert(old_rel.clone());
        }
    }

    let mut validated_deletes: Vec<String> = Vec::new();
    let mut delete_conflicts: Vec<SyncConflictCopy> = Vec::new();
    let mut diff_entries: Vec<SyncDiffEntry> = Vec::new();
    let mut added_count = 0u32;
    let mut modified_count = 0u32;
    let mut deleted_count = 0u32;
    let mut conflict_count = 0u32;

    // Phase A: Evaluate non-case-rename deletes FIRST so `H02` knows which files/dirs WILL be deleted!
    for del_rel in &parsed.deleted_candidates {
        if paired_case_rename_deletes.contains(del_rel) {
            continue;
        }
        if is_protected_sync_target(del_rel) {
            skipped_protected.push(del_rel.clone());
            continue;
        }
        if is_hard_ignored(del_rel, &receiver_ignore_rules) {
            // G01/H03: Never delete a file ignored by receiver's `.syncignore`!
            untracked_set.insert(del_rel.clone());
            continue;
        }

        let ancestor_file = check_no_symlink_ancestors_or_target(canonical_root, del_rel)?;
        if ancestor_file.is_some() {
            // Parent is currently a regular file -> `del_rel` does not exist on disk.
            validated_deletes.push(del_rel.clone());
            continue;
        }

        let local_path = canonical_root.join(del_rel);
        if exists_case_sensitive(canonical_root, del_rel)
            && let Ok(meta) = fs::symlink_metadata(&local_path)
            && meta.is_file()
        {
            let local_stats = stream_hash_workspace_file(&local_path, chunk_size)?;
            let local_hash = local_stats.effective_blake3().to_string();
            let local_len = local_stats.effective_len();
            let tombstone_matches = parsed
                .tombstones
                .get(del_rel)
                .is_some_and(|t| t.deleted_from_blake3.eq_ignore_ascii_case(&local_hash));

            let is_conflict = match &opts.local_base_manifest {
                Some(base) => {
                    let base_matches_local = base
                        .files
                        .get(del_rel)
                        .is_some_and(|e| e.blake3.eq_ignore_ascii_case(&local_hash));
                    !(base_matches_local
                        && (lineage_matches
                            || tombstone_matches
                            || !opts.preserve_unbased_conflicts))
                }
                None => opts.preserve_unbased_conflicts,
            };

            deleted_count = deleted_count.saturating_add(1);
            if is_conflict {
                conflict_count = conflict_count.saturating_add(1);
                delete_conflicts.push(SyncConflictCopy {
                    path: del_rel.clone(),
                    conflict_copy_path: None,
                    reason: "local_modified_vs_remote_delete".to_string(),
                    local_blake3: Some(local_hash.clone()),
                    incoming_blake3: None,
                });
            } else {
                validated_deletes.push(del_rel.clone());
            }
            diff_entries.push(SyncDiffEntry {
                path: del_rel.clone(),
                action: "delete".to_string(),
                conflict: is_conflict,
                local_bytes: Some(local_len),
                incoming_bytes: None,
                local_blake3: Some(local_hash),
                incoming_blake3: None,
            });
        } else {
            validated_deletes.push(del_rel.clone());
        }
    }

    let validated_delete_set: BTreeSet<String> = validated_deletes.iter().cloned().collect();

    // Phase B: Evaluate all incoming files (handling `H01`, `H02`, `G02`, `I01`, `F-02`, `G01`/`H03`).
    let node_tag = sanitize_conflict_node_id(opts.conflict_node_id.as_deref());
    let mut reserved_conflicts = BTreeSet::new();
    let mut write_plans: BTreeMap<String, WritePlan> = BTreeMap::new();
    let mut dirs_to_prune_before_write: Vec<String> = Vec::new();

    for (rel, (inc_len, inc_hash)) in &parsed.incoming_meta {
        if is_hard_ignored(rel, &receiver_ignore_rules) {
            // G01/H03: Receiver's local `.syncignore` protects local ignored files from overwrite!
            untracked_set.insert(rel.clone());
            continue;
        }

        // Check symlink safety along all existing path components.
        let blocking_ancestor_file = check_no_symlink_ancestors_or_target(canonical_root, rel)?;

        // H01: Handle paired case-only rename (`old_rel` -> `rel`)!
        if let Some(old_rel) = case_rename_new_to_old.get(rel) {
            let _ = check_no_symlink_ancestors_or_target(canonical_root, old_rel)?;
            if exists_case_sensitive(canonical_root, old_rel) {
                let old_path = canonical_root.join(old_rel);
                if let Ok(old_meta) = fs::symlink_metadata(&old_path)
                    && old_meta.is_file()
                {
                    let old_stats = stream_hash_workspace_file(&old_path, chunk_size)?;
                    let old_hash = old_stats.effective_blake3().to_string();
                    let old_len = old_stats.effective_len();

                    let conflict_reason = if old_hash.eq_ignore_ascii_case(inc_hash) {
                        // Content identical; renaming cleanly never loses any user edits!
                        None
                    } else {
                        classify_three_way_modify_conflict(
                            opts,
                            &parsed.manifest,
                            lineage_matches,
                            old_rel,
                            &old_hash,
                        )
                    };

                    if let Some(reason) = conflict_reason {
                        let conflict_rel = allocate_conflict_copy_path(
                            canonical_root,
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
                                local_blake3: Some(old_hash.clone()),
                                incoming_blake3: inc_hash.clone(),
                            },
                        );
                        modified_count = modified_count.saturating_add(1);
                        conflict_count = conflict_count.saturating_add(1);
                        diff_entries.push(SyncDiffEntry {
                            path: rel.clone(),
                            action: "modify".to_string(),
                            conflict: true,
                            local_bytes: Some(old_len),
                            incoming_bytes: Some(*inc_len),
                            local_blake3: Some(old_hash),
                            incoming_blake3: Some(inc_hash.clone()),
                        });
                    } else {
                        write_plans.insert(
                            rel.clone(),
                            WritePlan::CaseRename {
                                old_rel: old_rel.clone(),
                            },
                        );
                        added_count = added_count.saturating_add(1);
                        deleted_count = deleted_count.saturating_add(1);
                        diff_entries.push(SyncDiffEntry {
                            path: old_rel.clone(),
                            action: "delete".to_string(),
                            conflict: false,
                            local_bytes: Some(old_len),
                            incoming_bytes: None,
                            local_blake3: Some(old_hash),
                            incoming_blake3: None,
                        });
                        diff_entries.push(SyncDiffEntry {
                            path: rel.clone(),
                            action: "add".to_string(),
                            conflict: false,
                            local_bytes: None,
                            incoming_bytes: Some(*inc_len),
                            local_blake3: None,
                            incoming_blake3: Some(inc_hash.clone()),
                        });
                    }
                    continue;
                }
            }
        }

        // H02 Case A: An ancestor of `rel` is currently a regular file (`file -> dir`).
        if let Some(anc_rel) = blocking_ancestor_file {
            if validated_delete_set.contains(&anc_rel) {
                // Ancestor regular file is scheduled for deletion BEFORE writing `rel` -> clean transition!
                write_plans.insert(
                    rel.clone(),
                    WritePlan::Direct {
                        existed_on_disk: false,
                    },
                );
                added_count = added_count.saturating_add(1);
                diff_entries.push(SyncDiffEntry {
                    path: rel.clone(),
                    action: "add".to_string(),
                    conflict: false,
                    local_bytes: None,
                    incoming_bytes: Some(*inc_len),
                    local_blake3: None,
                    incoming_blake3: Some(inc_hash.clone()),
                });
            } else {
                // Local regular file ancestor is NOT deleted -> emit conflict copy cleanly without ENOTDIR!
                let conflict_rel = allocate_conflict_copy_path(
                    canonical_root,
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
                        reason: "local_file_blocks_incoming_dir".to_string(),
                        local_blake3: None,
                        incoming_blake3: inc_hash.clone(),
                    },
                );
                modified_count = modified_count.saturating_add(1);
                conflict_count = conflict_count.saturating_add(1);
                diff_entries.push(SyncDiffEntry {
                    path: rel.clone(),
                    action: "modify".to_string(),
                    conflict: true,
                    local_bytes: None,
                    incoming_bytes: Some(*inc_len),
                    local_blake3: None,
                    incoming_blake3: Some(inc_hash.clone()),
                });
            }
            continue;
        }

        let local_path = canonical_root.join(rel);
        let local_exists_exact = exists_case_sensitive(canonical_root, rel);
        let local_meta = if local_exists_exact {
            fs::symlink_metadata(&local_path).ok()
        } else {
            None
        };

        // H02 / G02 Case B: Target `rel` is currently a directory on disk (`dir -> file` or local-dir conflict)!
        if local_meta.as_ref().is_some_and(|m| m.is_dir()) {
            if dir_is_fully_replaceable_by_deletes(canonical_root, &local_path, &validated_delete_set)?
            {
                // All files under `rel/` are in `validated_deletes` -> clean `dir -> file` transition!
                dirs_to_prune_before_write.push(rel.clone());
                write_plans.insert(
                    rel.clone(),
                    WritePlan::Direct {
                        existed_on_disk: false,
                    },
                );
                added_count = added_count.saturating_add(1);
                diff_entries.push(SyncDiffEntry {
                    path: rel.clone(),
                    action: "add".to_string(),
                    conflict: false,
                    local_bytes: None,
                    incoming_bytes: Some(*inc_len),
                    local_blake3: None,
                    incoming_blake3: Some(inc_hash.clone()),
                });
            } else {
                // G02: Non-deleted files/dirs remain inside `rel/` -> emit conflict copy cleanly!
                let conflict_rel = allocate_conflict_copy_path(
                    canonical_root,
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
                        reason: "local_dir_vs_incoming_file".to_string(),
                        local_blake3: None,
                        incoming_blake3: inc_hash.clone(),
                    },
                );
                modified_count = modified_count.saturating_add(1);
                conflict_count = conflict_count.saturating_add(1);
                diff_entries.push(SyncDiffEntry {
                    path: rel.clone(),
                    action: "modify".to_string(),
                    conflict: true,
                    local_bytes: None,
                    incoming_bytes: Some(*inc_len),
                    local_blake3: None,
                    incoming_blake3: Some(inc_hash.clone()),
                });
            }
            continue;
        }

        // Case C: Target `rel` exists as a regular file on disk.
        if local_meta.as_ref().is_some_and(|m| m.is_file()) {
            let local_stats = stream_hash_workspace_file(&local_path, chunk_size)?;
            let local_hash = local_stats.effective_blake3().to_string();
            let local_len = local_stats.effective_len();
            if local_hash.eq_ignore_ascii_case(inc_hash) {
                if local_stats.needs_lf_norm() {
                    write_plans.insert(
                        rel.clone(),
                        WritePlan::Direct {
                            existed_on_disk: true,
                        },
                    );
                } else {
                    write_plans.insert(rel.clone(), WritePlan::UnchangedSkip);
                    verified_identical_set.insert(rel.clone());
                }
                continue;
            }

            let conflict_reason = classify_three_way_modify_conflict(
                opts,
                &parsed.manifest,
                lineage_matches,
                rel,
                &local_hash,
            );
            modified_count = modified_count.saturating_add(1);
            if let Some(reason) = conflict_reason {
                conflict_count = conflict_count.saturating_add(1);
                let conflict_rel = allocate_conflict_copy_path(
                    canonical_root,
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
                        local_blake3: Some(local_hash.clone()),
                        incoming_blake3: inc_hash.clone(),
                    },
                );
                diff_entries.push(SyncDiffEntry {
                    path: rel.clone(),
                    action: "modify".to_string(),
                    conflict: true,
                    local_bytes: Some(local_len),
                    incoming_bytes: Some(*inc_len),
                    local_blake3: Some(local_hash),
                    incoming_blake3: Some(inc_hash.clone()),
                });
            } else {
                write_plans.insert(
                    rel.clone(),
                    WritePlan::Direct {
                        existed_on_disk: true,
                    },
                );
                diff_entries.push(SyncDiffEntry {
                    path: rel.clone(),
                    action: "modify".to_string(),
                    conflict: false,
                    local_bytes: Some(local_len),
                    incoming_bytes: Some(*inc_len),
                    local_blake3: Some(local_hash),
                    incoming_blake3: Some(inc_hash.clone()),
                });
            }
            continue;
        }

        // Case D: Target `rel` does NOT exist on disk -> check `F-02` (was it locally deleted since base?).
        if let Some(base_entry) = opts
            .local_base_manifest
            .as_ref()
            .and_then(|b| b.files.get(rel))
        {
            if inc_hash.eq_ignore_ascii_case(&base_entry.blake3) {
                // F-02: Local user deleted `rel`, remote did NOT modify it -> keep deleted!
                write_plans.insert(rel.clone(), WritePlan::LocalDeletedSkip);
                continue;
            }
            // F-02: Local user deleted `rel`, remote MODIFIED it -> delete/modify conflict!
            // Keep path deleted and write incoming version to a conflict copy!
            let conflict_rel = allocate_conflict_copy_path(
                canonical_root,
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
                    reason: "local_deleted_vs_remote_modified".to_string(),
                    local_blake3: None,
                    incoming_blake3: inc_hash.clone(),
                },
            );
            added_count = added_count.saturating_add(1);
            conflict_count = conflict_count.saturating_add(1);
            diff_entries.push(SyncDiffEntry {
                path: rel.clone(),
                action: "add".to_string(),
                conflict: true,
                local_bytes: None,
                incoming_bytes: Some(*inc_len),
                local_blake3: None,
                incoming_blake3: Some(inc_hash.clone()),
            });
            continue;
        }

        // Brand-new file not in local base and absent on disk -> clean add!
        write_plans.insert(
            rel.clone(),
            WritePlan::Direct {
                existed_on_disk: false,
            },
        );
        added_count = added_count.saturating_add(1);
        diff_entries.push(SyncDiffEntry {
            path: rel.clone(),
            action: "add".to_string(),
            conflict: false,
            local_bytes: None,
            incoming_bytes: Some(*inc_len),
            local_blake3: None,
            incoming_blake3: Some(inc_hash.clone()),
        });
    }

    Ok(UnifiedSyncPlan {
        bundle_blake3: parsed.bundle_blake3,
        write_plans,
        validated_deletes,
        dirs_to_prune_before_write,
        delete_conflicts,
        skipped_protected,
        verified_identical_files: verified_identical_set.into_iter().collect(),
        untracked_files: untracked_set.into_iter().collect(),
        diff_entries,
        added_count,
        modified_count,
        deleted_count,
        conflict_count,
    })
}

fn classify_three_way_modify_conflict(
    opts: &SyncApplyOptions,
    incoming_manifest: &SyncManifest,
    lineage_matches: bool,
    base_lookup_rel: &str,
    local_hash: &str,
) -> Option<&'static str> {
    match &opts.local_base_manifest {
        Some(base) => {
            // I01: Enforce receiver causal lineage! If incoming bundle lacks a matching
            // `base_manifest_blake3`, NEVER silently overwrite a differing local file!
            if opts.preserve_unbased_conflicts && !lineage_matches {
                return Some(if incoming_manifest.base_manifest_blake3.is_none() {
                    "unbased_remote_bundle"
                } else {
                    "base_manifest_lineage_mismatch"
                });
            }
            match base.files.get(base_lookup_rel) {
                Some(base_entry) if base_entry.blake3.eq_ignore_ascii_case(local_hash) => None,
                Some(_) => Some("local_diverged_vs_base"),
                None => Some("both_created_differently"),
            }
        }
        None => {
            if opts.preserve_unbased_conflicts {
                Some("both_created_differently")
            } else {
                None
            }
        }
    }
}

/// Preview incoming `.tar.zst` sync bundle changes & conflicts using the unified 3-way planner
/// without mutating disk (delegated to by `chunked::diff_sync_bundle_against_workspace_with_options`).
pub(crate) fn preview_sync_bundle_unified(
    root: &Path,
    bundle_path: &Path,
    opts: &SyncApplyOptions,
) -> Result<SyncDiffReport, P2pError> {
    let canonical_root = fs::canonicalize(root)?;
    let plan = plan_sync_bundle_against_workspace(&canonical_root, bundle_path, opts)?;
    Ok(SyncDiffReport {
        bundle_blake3: plan.bundle_blake3,
        added_count: plan.added_count,
        modified_count: plan.modified_count,
        deleted_count: plan.deleted_count,
        conflict_count: plan.conflict_count,
        skipped_protected_files: plan.skipped_protected,
        entries: plan.diff_entries,
    })
}

/// Apply an incoming `.tar.zst` sync bundle using the unified 3-way planner and a lightweight
/// pre-sync `Delta` safety checkpoint (`I01`, `I03`, `F-02`, `F-03`, `N-03`, `G01`–`G05`, `H01`–`H03`).
pub fn apply_sync_bundle_with_options(
    root: &Path,
    bundle_path: &Path,
    opts: &SyncApplyOptions,
) -> Result<SyncApplyReport, P2pError> {
    let canonical_root = fs::canonicalize(root)?;
    let chunk_size = opts.bounds.stream_chunk_bytes.max(4096);
    let plan = plan_sync_bundle_against_workspace(&canonical_root, bundle_path, opts)?;

    // Build minimal Delta pre-sync safety checkpoint covering ONLY affected paths (`I03` + `J03`)!
    let mut affected_existing: Vec<String> = Vec::new();
    let mut paths_to_delete_on_restore: Vec<String> = Vec::new();

    for del_rel in &plan.validated_deletes {
        if exists_case_sensitive(&canonical_root, del_rel) {
            affected_existing.push(del_rel.clone());
        }
    }
    for (rel, wp) in &plan.write_plans {
        match wp {
            WritePlan::Direct { existed_on_disk } => {
                if *existed_on_disk {
                    affected_existing.push(rel.clone());
                } else {
                    paths_to_delete_on_restore.push(rel.clone());
                }
            }
            WritePlan::CaseRename { old_rel } => {
                if exists_case_sensitive(&canonical_root, old_rel) {
                    affected_existing.push(old_rel.clone());
                }
                paths_to_delete_on_restore.push(rel.clone());
            }
            WritePlan::ConflictCopy { conflict_rel, .. } => {
                if !exists_case_sensitive(&canonical_root, conflict_rel) {
                    paths_to_delete_on_restore.push(conflict_rel.clone());
                } else {
                    affected_existing.push(conflict_rel.clone());
                }
            }
            WritePlan::UnchangedSkip | WritePlan::LocalDeletedSkip => {}
        }
    }

    let safety = checkpoint::create_delta_checkpoint(
        &canonical_root,
        "Auto safety snapshot before applying P2P sync bundle",
        &affected_existing,
        &paths_to_delete_on_restore,
    )?;

    let apply_res = (|| -> Result<SyncApplyReport, P2pError> {
        let mut deleted_files = Vec::new();
        let mut applied_files = Vec::new();
        let mut conflict_files: Vec<String> = plan
            .delete_conflicts
            .iter()
            .map(|c| c.path.clone())
            .collect();
        let mut conflict_copies: Vec<SyncConflictCopy> = plan.delete_conflicts.clone();

        // Step 1: Execute validated deletes FIRST (unlocking `file->dir` and `dir->file` transitions, `H02`)!
        for safe_rel in &plan.validated_deletes {
            if exists_case_sensitive(&canonical_root, safe_rel)
                && remove_file_in_sandbox(&canonical_root, safe_rel)
                    .map_err(|e| P2pError::Security(e.to_string()))?
            {
                prune_empty_sync_ancestors(&canonical_root, safe_rel);
                deleted_files.push(safe_rel.clone());
            } else {
                // Already absent on disk; still record in deleted_files so baseline drops it cleanly.
                deleted_files.push(safe_rel.clone());
            }
        }

        // Prune empty managed directories that are transitioning `dir -> file` (`H02`).
        for dir_rel in &plan.dirs_to_prune_before_write {
            let dir_path = canonical_root.join(dir_rel);
            if dir_path.is_dir() {
                remove_empty_dir_tree(&dir_path)?;
            }
        }

        // Step 2: Stream incoming file payloads directly to target, case-rename, or conflict copy.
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
                let norm = normalize_workspace_rel_path(&raw_path)?;
                let Some(rel) = norm.strip_prefix("files/") else {
                    continue;
                };
                let safe_rel = normalize_workspace_rel_path(Path::new(rel))?;
                let Some(wp) = plan.write_plans.get(&safe_rel) else {
                    continue;
                };
                match wp {
                    WritePlan::Direct { .. } => {
                        stream_copy_to_sandbox_file(&canonical_root, &safe_rel, &mut entry, chunk_size)?;
                        applied_files.push(safe_rel);
                    }
                    WritePlan::CaseRename { old_rel } => {
                        let _ = stream_case_rename_to_sandbox_file(
                            &canonical_root,
                            old_rel,
                            &safe_rel,
                            &mut entry,
                            chunk_size,
                        )?;
                        deleted_files.push(old_rel.clone());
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
                            local_blake3: local_blake3.clone(),
                            incoming_blake3: Some(incoming_blake3.clone()),
                        });
                    }
                    WritePlan::UnchangedSkip | WritePlan::LocalDeletedSkip => {}
                }
            }
        }

        Ok(SyncApplyReport {
            safety_checkpoint_id: safety.checkpoint_id.clone(),
            applied_files,
            deleted_files,
            skipped_protected_files: plan.skipped_protected,
            conflict_files,
            conflict_copies,
            verified_identical_files: plan.verified_identical_files,
            untracked_files: plan.untracked_files,
        })
    })();

    apply_res.map_err(|err| {
        P2pError::SyncBundle(format!(
            "应用同步包失败 (safety_checkpoint_id={}): {err}",
            safety.checkpoint_id
        ))
    })
}

/// Walk syncable workspace files using manual `WalkDir` iteration that calls `it.skip_current_dir()`
/// on ignored directories while incrementing `ignored_count` (`J03`).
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
    let mut it = WalkDir::new(&canonical_root).follow_links(false).into_iter();
    while let Some(entry_res) = it.next() {
        let entry = entry_res.map_err(|e| P2pError::SyncBundle(e.to_string()))?;
        if entry.depth() == 0 {
            continue;
        }
        if entry.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(&canonical_root) else {
            continue;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if is_hard_ignored(&rel_posix, &custom_rules) {
            ignored_count = ignored_count.saturating_add(1);
            // J03: Prune ignored directories immediately so unreadable subdirs inside them never abort sync!
            if entry.file_type().is_dir() {
                it.skip_current_dir();
            }
            continue;
        }
        if entry.file_type().is_file() {
            let safe_rel = normalize_workspace_rel_path(rel)?;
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
        custom_rules,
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
        } else if rel_posix == r || rel_posix.starts_with(&format!("{r}/")) || segments.contains(r)
        {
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
