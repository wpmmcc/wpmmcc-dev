//! `.syncignore` + cross-OS LF-normalized incremental workspace diff bundles (`.tar.zst`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;
use wpmmcc_pm_engine::{
    atomic_write_bytes_in_sandbox, checkpoint, is_secret_env_filename, is_workspace_excluded,
    normalize_safe_rel_path, remove_file_in_sandbox, resolve_sandbox_path_no_symlink,
};
use wpmmcc_protocol::{SyncApplyReport, SyncFileEntry, SyncPackReport};

use crate::P2pError;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncManifest {
    pub schema_version: String,
    pub files: BTreeMap<String, SyncFileEntry>,
    #[serde(default)]
    pub base_manifest_blake3: Option<String>,
}

/// Compute a deterministic BLAKE3 hex digest over sorted `(rel, entry.blake3, entry.bytes)` entries.
pub fn compute_manifest_blake3(manifest: &SyncManifest) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wpmmcc-sync-manifest-v1\n");
    for (rel, entry) in &manifest.files {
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

/// Extract `sync-manifest.json` from raw `.tar.zst` sync bundle bytes without writing to disk.
pub fn extract_sync_manifest_from_bytes(bundle_bytes: &[u8]) -> Result<SyncManifest, P2pError> {
    let decoder = zstd::stream::Decoder::new(bundle_bytes)
        .map_err(|e| P2pError::SyncBundle(format!("解压 zstd 同步包失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);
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
        if kind.is_file() && norm == "sync-manifest.json" {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            let manifest: SyncManifest = serde_json::from_slice(&buf)?;
            return Ok(manifest);
        }
    }
    Err(P2pError::SyncBundle(
        "同步包缺少 sync-manifest.json".to_string(),
    ))
}

/// Verify that every non-protected file listed in `manifest.files` but omitted from `incoming_rel_paths`
/// already exists in `canonical_root` with an identical LF-normalized BLAKE3 digest.
pub(crate) fn verify_omitted_baseline_files(
    canonical_root: &Path,
    manifest: &SyncManifest,
    incoming_rel_paths: &BTreeSet<String>,
) -> Result<(), P2pError> {
    for (rel, expected_entry) in &manifest.files {
        let safe_rel = normalize_safe_rel_path(Path::new(rel))
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if incoming_rel_paths.contains(&safe_rel) || is_protected_sync_target(&safe_rel) {
            continue;
        }
        let local_path = resolve_sandbox_path_no_symlink(canonical_root, &safe_rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        let is_file = fs::symlink_metadata(&local_path)
            .map(|m| m.is_file())
            .unwrap_or(false);
        if !is_file {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BASELINE_MISMATCH: 本地缺少或偏离基线文件 `{safe_rel}`，请要求发送方执行全量同步 (--full)"
            )));
        }
        let raw = fs::read(&local_path)?;
        let normalized = normalize_lf_bytes(raw);
        let actual_blake3 = blake3::hash(&normalized).to_hex().to_string();
        if !actual_blake3.eq_ignore_ascii_case(&expected_entry.blake3) {
            return Err(P2pError::SyncBundle(format!(
                "SYNC_BASELINE_MISMATCH: 本地缺少或偏离基线文件 `{safe_rel}`，请要求发送方执行全量同步 (--full)"
            )));
        }
    }
    Ok(())
}

fn normalize_lf_bytes(raw: Vec<u8>) -> Vec<u8> {
    match std::str::from_utf8(&raw) {
        Ok(text) if text.contains("\r\n") => text.replace("\r\n", "\n").into_bytes(),
        _ => raw,
    }
}

struct WalkSummary {
    manifest: SyncManifest,
    contents: BTreeMap<String, Vec<u8>>,
    lf_normalized_files: u32,
    ignored_count: u32,
}

/// Build an LF-normalized, `.syncignore`-filtered workspace file manifest with BLAKE3 hashes.
pub fn build_sync_manifest(root: &Path) -> Result<(SyncManifest, u32), P2pError> {
    let summary = scan_syncable_workspace(root)?;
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
    let mut summary = scan_syncable_workspace(root)?;
    if let Some(base) = base_manifest {
        summary.manifest.base_manifest_blake3 = Some(compute_manifest_blake3(base));
    }
    let mut changed_files: Vec<(String, Vec<u8>)> = Vec::new();

    for (rel, entry) in &summary.manifest.files {
        let same = base_manifest
            .and_then(|m| m.files.get(rel))
            .is_some_and(|prev| prev.blake3 == entry.blake3 && prev.bytes == entry.bytes);
        if !same
            && let Some(bytes) = summary.contents.get(rel)
        {
            changed_files.push((rel.clone(), bytes.clone()));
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
    let tmp_path = output_path.with_extension("synctmp");
    {
        let out_file = File::create(&tmp_path)?;
        let encoder = zstd::stream::Encoder::new(out_file, 3)
            .map_err(|e| P2pError::SyncBundle(format!("初始化 zstd 同步编码器失败: {e}")))?;
        let mut builder = tar::Builder::new(encoder);

        let manifest_bytes = serde_json::to_vec_pretty(&summary.manifest)?;
        append_bytes(&mut builder, "sync-manifest.json", &manifest_bytes)?;
        let deleted_bytes = serde_json::to_vec_pretty(&deleted)?;
        append_bytes(&mut builder, "deleted.json", &deleted_bytes)?;

        for (rel, bytes) in &changed_files {
            append_bytes(&mut builder, &format!("files/{rel}"), bytes)?;
        }

        let encoder = builder
            .into_inner()
            .map_err(|e| P2pError::SyncBundle(format!("封装 tar 同步包失败: {e}")))?;
        encoder
            .finish()
            .map_err(|e| P2pError::SyncBundle(format!("完成 zstd 同步流失败: {e}")))?;
    }

    let bundle_bytes_vec = fs::read(&tmp_path)?;
    let bundle_blake3 = blake3::hash(&bundle_bytes_vec).to_hex().to_string();
    let bundle_bytes = bundle_bytes_vec.len().min(u32::MAX as usize) as u32;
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
    if !bundle_path.is_file() {
        return Err(P2pError::SyncBundle(format!(
            "同步包不存在: {}",
            bundle_path.display()
        )));
    }
    let canonical_root = fs::canonicalize(root)?;
    let raw = fs::read(bundle_path)?;

    let decoder = zstd::stream::Decoder::new(raw.as_slice())
        .map_err(|e| P2pError::SyncBundle(format!("解压 zstd 同步包失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);

    let mut incoming_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut incoming_rel_paths: BTreeSet<String> = BTreeSet::new();
    let mut sync_manifest: Option<SyncManifest> = None;
    let mut deleted_candidates: Vec<String> = Vec::new();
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

        if norm == "sync-manifest.json" {
            sync_manifest = Some(serde_json::from_slice(&buf)?);
        } else if norm == "deleted.json" {
            deleted_candidates = serde_json::from_slice(&buf)?;
        } else if let Some(rel) = norm.strip_prefix("files/") {
            let safe_rel = normalize_safe_rel_path(Path::new(rel))?;
            incoming_rel_paths.insert(safe_rel.clone());
            if is_protected_sync_target(&safe_rel) {
                skipped_protected.push(safe_rel);
            } else {
                incoming_files.push((safe_rel, buf));
            }
        }
    }

    // Pre-validate every target write and deletion path against symlink escapes BEFORE mutating disk.
    for (rel, _) in &incoming_files {
        resolve_sandbox_path_no_symlink(&canonical_root, rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
    }
    let mut validated_deletes: Vec<String> = Vec::new();
    for rel in deleted_candidates {
        let safe_rel = normalize_safe_rel_path(Path::new(&rel))
            .map_err(|e| P2pError::Security(e.to_string()))?;
        if is_protected_sync_target(&safe_rel) {
            skipped_protected.push(safe_rel);
            continue;
        }
        resolve_sandbox_path_no_symlink(&canonical_root, &safe_rel)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        validated_deletes.push(safe_rel);
    }

    // S-05 receiver completeness guard: verify all omitted baseline files exist locally with matching
    // BLAKE3 digests BEFORE creating any checkpoint or mutating any file on disk.
    let manifest = sync_manifest
        .ok_or_else(|| P2pError::SyncBundle("同步包缺少 sync-manifest.json".to_string()))?;
    verify_omitted_baseline_files(&canonical_root, &manifest, &incoming_rel_paths)?;

    // Always snapshot local state BEFORE applying remote peer changes.
    let safety = checkpoint::create_checkpoint(
        &canonical_root,
        "Auto safety snapshot before applying P2P sync bundle",
    )?;

    let mut applied_files = Vec::new();
    for (rel, bytes) in incoming_files {
        atomic_write_bytes_in_sandbox(&canonical_root, &rel, &bytes)
            .map_err(|e| P2pError::Security(e.to_string()))?;
        applied_files.push(rel);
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
    })
}

fn scan_syncable_workspace(root: &Path) -> Result<WalkSummary, P2pError> {
    let canonical_root = fs::canonicalize(root)?;
    let custom_rules = load_syncignore_rules(&canonical_root);
    let mut files = BTreeMap::new();
    let mut contents = BTreeMap::new();
    let mut lf_normalized_files = 0u32;
    let mut ignored_count = 0u32;

    let mut collected: Vec<(String, std::path::PathBuf)> = Vec::new();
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
        let raw = fs::read(&abs_path)?;
        let normalized = match std::str::from_utf8(&raw) {
            Ok(text) => {
                if text.contains("\r\n") {
                    lf_normalized_files = lf_normalized_files.saturating_add(1);
                    text.replace("\r\n", "\n").into_bytes()
                } else {
                    raw
                }
            }
            Err(_) => raw,
        };
        let digest = blake3::hash(&normalized).to_hex().to_string();
        let bytes = normalized.len().min(u32::MAX as usize) as u32;
        files.insert(
            rel.clone(),
            SyncFileEntry {
                path: rel.clone(),
                blake3: digest,
                bytes,
            },
        );
        contents.insert(rel, normalized);
    }

    Ok(WalkSummary {
        manifest: SyncManifest {
            schema_version: "1.0".to_string(),
            files,
            base_manifest_blake3: None,
        },
        contents,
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
    if lower.ends_with(".gguf") || lower.ends_with(".safetensors") || lower.ends_with(".bin") {
        // Keep small config/json, drop large LLM weights
        if lower.ends_with(".gguf") || lower.ends_with(".safetensors") {
            return true;
        }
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

fn append_bytes<W: std::io::Write>(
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
