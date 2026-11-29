//! `.syncignore` + cross-OS LF-normalized incremental workspace diff bundles (`.tar.zst`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;
use wpmmcc_pm_engine::{
    atomic_write_bytes, checkpoint, is_secret_env_filename, is_workspace_excluded,
    normalize_safe_rel_path,
};
use wpmmcc_protocol::{SyncApplyReport, SyncFileEntry, SyncPackReport};

use crate::P2pError;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncManifest {
    pub schema_version: String,
    pub files: BTreeMap<String, SyncFileEntry>,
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
    let summary = scan_syncable_workspace(root)?;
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

    Ok(SyncPackReport {
        bundle_path: output_path.to_string_lossy().to_string(),
        bundle_blake3,
        files_packed: changed_files.len().min(u32::MAX as usize) as u32,
        deleted_count: deleted.len().min(u32::MAX as usize) as u32,
        bundle_bytes,
        lf_normalized_files: summary.lf_normalized_files,
        ignored_count: summary.ignored_count,
    })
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

        if norm == "deleted.json" {
            deleted_candidates = serde_json::from_slice(&buf)?;
        } else if let Some(rel) = norm.strip_prefix("files/") {
            let safe_rel = normalize_safe_rel_path(Path::new(rel))?;
            if is_protected_sync_target(&safe_rel) {
                skipped_protected.push(safe_rel);
            } else {
                incoming_files.push((safe_rel, buf));
            }
        }
    }

    // Always snapshot local state BEFORE applying remote peer changes.
    let safety = checkpoint::create_checkpoint(
        &canonical_root,
        "Auto safety snapshot before applying P2P sync bundle",
    )?;

    let mut applied_files = Vec::new();
    for (rel, bytes) in incoming_files {
        atomic_write_bytes(&canonical_root.join(&rel), &bytes)?;
        applied_files.push(rel);
    }

    let mut deleted_files = Vec::new();
    for rel in deleted_candidates {
        let Ok(safe_rel) = normalize_safe_rel_path(Path::new(&rel)) else {
            continue;
        };
        if is_protected_sync_target(&safe_rel) {
            skipped_protected.push(safe_rel);
            continue;
        }
        let target = canonical_root.join(&safe_rel);
        if target.is_file() && fs::remove_file(&target).is_ok() {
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
    for entry_res in WalkDir::new(&canonical_root).follow_links(false) {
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
            collected.push((safe_rel, entry.path().to_path_buf()));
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
