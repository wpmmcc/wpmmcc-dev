//! Shadow Time-Machine checkpoints (`.tar.zst`) with atomic pre-restore safety backups.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::Utc;
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_protocol::{CheckpointRestoreReport, VcsCheckpointRecord};

use crate::{
    PmError, atomic_write_bytes, atomic_write_json, is_workspace_excluded,
    normalize_safe_rel_path, sha256_hex, validate_safe_id,
};

const CHECKPOINTS_REL_DIR: &str = ".wpmmcc-dev/checkpoints";

/// Create a zstd-compressed `.tar.zst` shadow checkpoint of the workspace and record its manifest.
pub fn create_checkpoint(root: &Path, note: &str) -> Result<VcsCheckpointRecord, PmError> {
    let clean_note = if note.trim().is_empty() {
        "Manual checkpoint".to_string()
    } else {
        note.trim().to_string()
    };

    let canonical_root = fs::canonicalize(root)?;
    let cp_dir = canonical_root.join(CHECKPOINTS_REL_DIR);
    fs::create_dir_all(&cp_dir)?;

    let id = format!("CP-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let tmp_archive = cp_dir.join(format!("{id}.tar.zst.tmp"));
    let final_archive = cp_dir.join(format!("{id}.tar.zst"));

    let mut files = collect_snapshot_files(&canonical_root)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let file_count = files.len().min(u32::MAX as usize) as u32;
    {
        let out_file = File::create(&tmp_archive)?;
        let encoder = zstd::stream::Encoder::new(out_file, 3)
            .map_err(|e| PmError::ArchiveError(format!("初始化 zstd 压缩失败: {e}")))?;
        let mut tar_builder = tar::Builder::new(encoder);

        for (rel_posix, abs_path) in &files {
            tar_builder
                .append_path_with_name(abs_path, rel_posix)
                .map_err(|e| {
                    PmError::ArchiveError(format!("写入快照归档成员 {rel_posix} 失败: {e}"))
                })?;
        }

        let encoder = tar_builder
            .into_inner()
            .map_err(|e| PmError::ArchiveError(format!("结束 tar 归档失败: {e}")))?;
        encoder
            .finish()
            .map_err(|e| PmError::ArchiveError(format!("完成 zstd 流失败: {e}")))?;
    }

    let archive_bytes_vec = fs::read(&tmp_archive)?;
    let archive_bytes = archive_bytes_vec.len().min(u32::MAX as usize) as u32;
    let sha256 = sha256_hex(&archive_bytes_vec);
    fs::rename(&tmp_archive, &final_archive)?;

    let rec = VcsCheckpointRecord {
        checkpoint_id: id.clone(),
        note: clean_note,
        created_at: Utc::now().to_rfc3339(),
        file_count,
        archive_bytes,
        sha256: Some(sha256),
    };
    atomic_write_json(&cp_dir.join(format!("{id}.json")), &rec)?;
    Ok(rec)
}

/// List shadow checkpoints sorted newest-first.
pub fn list_checkpoints(root: &Path) -> Vec<VcsCheckpointRecord> {
    let cp_dir = root.join(CHECKPOINTS_REL_DIR);
    let Ok(entries) = fs::read_dir(cp_dir) else {
        return vec![];
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json")
            && let Ok(raw) = fs::read_to_string(&p)
            && let Ok(rec) = serde_json::from_str::<VcsCheckpointRecord>(&raw)
        {
            out.push(rec);
        }
    }
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    out
}

/// Restore a checkpoint into `root` after integrity checks and creating a pre-restore safety checkpoint.
pub fn restore_checkpoint(
    root: &Path,
    checkpoint_id: &str,
) -> Result<CheckpointRestoreReport, PmError> {
    let clean_id = validate_safe_id(checkpoint_id, "checkpoint_id")?;
    let canonical_root = fs::canonicalize(root)?;
    let cp_dir = canonical_root.join(CHECKPOINTS_REL_DIR);
    let meta_path = cp_dir.join(format!("{clean_id}.json"));
    let archive_path = cp_dir.join(format!("{clean_id}.tar.zst"));

    let meta_raw = fs::read_to_string(&meta_path)
        .map_err(|_| PmError::NotFound(format!("未找到快照记录 {clean_id}")))?;
    let meta: VcsCheckpointRecord = serde_json::from_str(&meta_raw)?;
    if !archive_path.is_file() {
        return Err(PmError::NotFound(format!(
            "快照压缩包不存在: {}",
            archive_path.display()
        )));
    }

    let archive_bytes = fs::read(&archive_path)?;
    if let Some(expected_sha) = &meta.sha256 {
        let actual_sha = sha256_hex(&archive_bytes);
        if &actual_sha != expected_sha {
            return Err(PmError::ArchiveError(format!(
                "快照 {clean_id} SHA256 校验失败，可能已损坏或被篡改"
            )));
        }
    }

    // Pre-validate every archive entry in memory before mutating the workspace.
    let extracted_entries = read_and_validate_archive(&archive_bytes)?;

    // Capture a pre-restore safety snapshot before changing workspace files.
    let safety = create_checkpoint(
        &canonical_root,
        &format!("Auto safety snapshot before restoring {clean_id}"),
    )?;

    clear_non_excluded_workspace(&canonical_root)?;

    let mut restored_files_count = 0u32;
    for (rel_posix, data_opt) in extracted_entries {
        if is_workspace_excluded(&rel_posix) {
            continue;
        }
        let target = canonical_root.join(&rel_posix);
        match data_opt {
            None => fs::create_dir_all(&target)?,
            Some(bytes) => {
                atomic_write_bytes(&target, &bytes)?;
                restored_files_count = restored_files_count.saturating_add(1);
            }
        }
    }

    Ok(CheckpointRestoreReport {
        restored_checkpoint_id: clean_id,
        safety_checkpoint_id: safety.checkpoint_id,
        restored_files_count,
    })
}

fn collect_snapshot_files(canonical_root: &Path) -> Result<Vec<(String, PathBuf)>, PmError> {
    let mut files = Vec::new();
    let walker = WalkDir::new(canonical_root).follow_links(false);
    for entry in walker.into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let Ok(rel) = e.path().strip_prefix(canonical_root) else {
            return false;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        !is_workspace_excluded(&rel_posix)
    }) {
        let entry = entry.map_err(|e| PmError::ArchiveError(e.to_string()))?;
        if entry.depth() == 0 || entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(canonical_root)
            .map_err(|e| PmError::ArchiveError(e.to_string()))?;
        let rel_posix = normalize_safe_rel_path(rel)?;
        if !is_workspace_excluded(&rel_posix) {
            files.push((rel_posix, entry.path().to_path_buf()));
        }
    }
    Ok(files)
}

type ValidatedArchiveEntry = (String, Option<Vec<u8>>);

fn read_and_validate_archive(bytes: &[u8]) -> Result<Vec<ValidatedArchiveEntry>, PmError> {
    let decoder = zstd::stream::Decoder::new(bytes)
        .map_err(|e| PmError::ArchiveError(format!("解压 zstd 失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);
    let mut out = Vec::new();

    for entry_res in archive
        .entries()
        .map_err(|e| PmError::ArchiveError(format!("读取 tar 归档项失败: {e}")))?
    {
        let mut entry =
            entry_res.map_err(|e| PmError::ArchiveError(format!("读取归档成员失败: {e}")))?;
        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() || (!kind.is_file() && !kind.is_dir()) {
            return Err(PmError::SecurityBlocked(
                "快照归档包含禁止的符号链接、硬链接或特殊设备节点".to_string(),
            ));
        }
        let raw_path = entry
            .path()
            .map_err(|e| PmError::ArchiveError(format!("读取成员路径失败: {e}")))?;
        let rel_posix = normalize_safe_rel_path(&raw_path)?;
        if kind.is_dir() {
            out.push((rel_posix, None));
        } else {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            out.push((rel_posix, Some(buf)));
        }
    }
    Ok(out)
}

fn clear_non_excluded_workspace(canonical_root: &Path) -> Result<(), PmError> {
    let mut to_remove_files = Vec::new();
    let mut to_remove_dirs = Vec::new();

    let walker = WalkDir::new(canonical_root)
        .follow_links(false)
        .contents_first(true);
    for entry in walker.into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let Ok(rel) = e.path().strip_prefix(canonical_root) else {
            return false;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        !is_workspace_excluded(&rel_posix)
    }) {
        let entry = entry.map_err(|e| PmError::ArchiveError(e.to_string()))?;
        if entry.depth() == 0 {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(canonical_root)
            .map_err(|e| PmError::ArchiveError(e.to_string()))?;
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if is_workspace_excluded(&rel_posix) {
            continue;
        }
        if entry.file_type().is_dir() {
            to_remove_dirs.push(entry.path().to_path_buf());
        } else {
            to_remove_files.push(entry.path().to_path_buf());
        }
    }

    for f in to_remove_files {
        let _ = fs::remove_file(f);
    }
    for d in to_remove_dirs {
        let _ = fs::remove_dir(d);
    }
    Ok(())
}
