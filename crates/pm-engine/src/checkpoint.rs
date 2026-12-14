//! Shadow Time-Machine checkpoints (`.tar.zst`) with streaming SHA-256, Delta pre-sync snapshots,
//! retention pruning, safe two-pass restore, POSIX mode preservation (`K27`), symlink preservation (`I02`),
//! and crash-recovery protection (`J01`, `I03`, `A7`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_protocol::{CheckpointRestoreConflict, CheckpointRestoreReport, VcsCheckpointRecord};

use crate::fs_atomic::{
    TempFileGuard, read_file_mode, sha256_and_len_streaming, sha256_file_streaming,
};
use crate::{
    PmError, atomic_write_json, atomic_write_reader_in_sandbox_with_mode, create_dir_in_sandbox,
    is_workspace_excluded, normalize_workspace_rel_path, remove_file_in_sandbox, validate_safe_id,
};

const CHECKPOINTS_REL_DIR: &str = ".wpmmcc-dev/checkpoints";
const RESTORE_IN_PROGRESS_REL: &str = ".wpmmcc-dev/restore-in-progress.json";
const NEEDS_RECOVERY_REL: &str = ".wpmmcc-dev/needs-recovery.json";
const WORKSPACE_VERSION_REL: &str = ".wpmmcc-dev/workspace-version.json";

/// Default maximum number of automatic checkpoints retained per workspace (`I03`).
pub const DEFAULT_MAX_AUTO_CHECKPOINTS: usize = 20;
/// Default maximum cumulative bytes of automatic checkpoints retained per workspace (2 GiB, `I03`).
pub const DEFAULT_MAX_AUTO_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RestoreInProgressMarker {
    restoring_checkpoint_id: String,
    safety_checkpoint_id: String,
    started_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NeedsRecoveryMarker {
    reason: String,
    #[serde(default)]
    safety_checkpoint_id: Option<String>,
    recorded_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct WorkspaceVersionFile {
    version: u64,
    #[serde(default)]
    updated_at: String,
}

/// Return `Some(reason)` if the workspace is marked as requiring recovery after an interrupted restore (`A7`).
pub fn is_workspace_needs_recovery(root: &Path) -> Option<String> {
    let marker_path = root.join(NEEDS_RECOVERY_REL);
    let raw = fs::read_to_string(&marker_path).ok()?;
    if let Ok(marker) = serde_json::from_str::<NeedsRecoveryMarker>(&raw) {
        if let Some(cp) = marker.safety_checkpoint_id {
            return Some(format!("{} (safety_checkpoint_id={cp})", marker.reason));
        }
        return Some(marker.reason);
    }
    Some("工作区存在未完成的恢复标记，请先从安全快照恢复".to_string())
}

/// Persist `.wpmmcc-dev/needs-recovery.json` to block non-recovery writes until resolved (`A7`).
pub fn mark_workspace_needs_recovery(
    root: &Path,
    reason: &str,
    safety_checkpoint_id: Option<&str>,
) -> Result<(), PmError> {
    let marker = NeedsRecoveryMarker {
        reason: reason.to_string(),
        safety_checkpoint_id: safety_checkpoint_id.map(ToString::to_string),
        recorded_at: Utc::now().to_rfc3339(),
    };
    atomic_write_json(&root.join(NEEDS_RECOVERY_REL), &marker)
}

/// Build `RecoveryRequired` after attempting to persist the needs-recovery marker (STAB-02).
/// Marker write failures are surfaced in the error instead of being swallowed.
pub(crate) fn recovery_required_after_marker_write(
    root: &Path,
    reason: &str,
    safety_checkpoint_id: &str,
) -> PmError {
    match mark_workspace_needs_recovery(root, reason, Some(safety_checkpoint_id)) {
        Ok(()) => PmError::RecoveryRequired(format!(
            "{reason} (safety_checkpoint_id={safety_checkpoint_id})"
        )),
        Err(marker_err) => PmError::RecoveryRequired(format!(
            "{reason} (safety_checkpoint_id={safety_checkpoint_id}; needs_recovery_marker_write_failed={marker_err})"
        )),
    }
}

/// Clear `.wpmmcc-dev/needs-recovery.json` and any stale `restore-in-progress.json` marker (`A7`).
pub fn clear_workspace_needs_recovery(root: &Path) {
    let _ = fs::remove_file(root.join(NEEDS_RECOVERY_REL));
    let _ = fs::remove_file(root.join(RESTORE_IN_PROGRESS_REL));
}

/// Return the monotonic workspace version counter stored in `.wpmmcc-dev/workspace-version.json` (`A7`).
pub fn current_workspace_version(root: &Path) -> u64 {
    let path = root.join(WORKSPACE_VERSION_REL);
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<WorkspaceVersionFile>(&s).ok())
        .map(|v| v.version)
        .unwrap_or(0)
}

/// Atomically increment `.wpmmcc-dev/workspace-version.json` and return the new monotonic version (`A7`).
pub fn bump_workspace_version(root: &Path) -> Result<u64, PmError> {
    let next = current_workspace_version(root).saturating_add(1);
    let data = WorkspaceVersionFile {
        version: next,
        updated_at: Utc::now().to_rfc3339(),
    };
    atomic_write_json(&root.join(WORKSPACE_VERSION_REL), &data)?;
    Ok(next)
}

pub(crate) fn write_restore_in_progress(
    canonical_root: &Path,
    restoring_id: &str,
    safety_id: &str,
) -> Result<(), PmError> {
    let marker = RestoreInProgressMarker {
        restoring_checkpoint_id: restoring_id.to_string(),
        safety_checkpoint_id: safety_id.to_string(),
        started_at: Utc::now().to_rfc3339(),
    };
    atomic_write_json(&canonical_root.join(RESTORE_IN_PROGRESS_REL), &marker)
}

pub(crate) fn clear_restore_in_progress(canonical_root: &Path) {
    let _ = fs::remove_file(canonical_root.join(RESTORE_IN_PROGRESS_REL));
}

fn is_auto_checkpoint(rec: &VcsCheckpointRecord) -> bool {
    rec.scope == "delta" || rec.note.starts_with("Auto ")
}

fn record_archive_bytes(rec: &VcsCheckpointRecord) -> u64 {
    if rec.archive_bytes_u64 > 0 {
        rec.archive_bytes_u64
    } else {
        u64::from(rec.archive_bytes)
    }
}

/// Prune oldest automatic checkpoints exceeding `max_auto_count` or `max_auto_bytes`,
/// ALWAYS preserving manual checkpoints and the newest safety/auto checkpoint (`I03`).
pub fn prune_auto_checkpoints(root: &Path, max_auto_count: usize, max_auto_bytes: u64) -> usize {
    prune_auto_checkpoints_except(root, max_auto_count, max_auto_bytes, None)
}

fn prune_auto_checkpoints_except(
    root: &Path,
    max_auto_count: usize,
    max_auto_bytes: u64,
    protected_id: Option<&str>,
) -> usize {
    let cp_dir = root.join(CHECKPOINTS_REL_DIR);
    let all = list_checkpoints(root);
    let auto_cps: Vec<VcsCheckpointRecord> = all
        .into_iter()
        .filter(is_auto_checkpoint)
        .collect();

    let mut kept_count = 0usize;
    let mut kept_bytes = 0u64;
    let mut pruned = 0usize;

    for (idx, rec) in auto_cps.into_iter().enumerate() {
        let size = record_archive_bytes(&rec);
        let is_newest_safety = idx == 0;
        let is_explicitly_protected = protected_id == Some(rec.checkpoint_id.as_str());
        let fits_budget =
            kept_count < max_auto_count && kept_bytes.saturating_add(size) <= max_auto_bytes;

        if is_newest_safety || is_explicitly_protected || fits_budget {
            kept_count += 1;
            kept_bytes = kept_bytes.saturating_add(size);
        } else {
            let _ = fs::remove_file(cp_dir.join(format!("{}.tar.zst", rec.checkpoint_id)));
            let _ = fs::remove_file(cp_dir.join(format!("{}.json", rec.checkpoint_id)));
            pruned += 1;
        }
    }

    pruned
}

/// Create a zstd-compressed `.tar.zst` full shadow checkpoint of the workspace using streaming SHA-256.
pub fn create_checkpoint(root: &Path, note: &str) -> Result<VcsCheckpointRecord, PmError> {
    create_checkpoint_internal(root, note, None)
}

/// PERF-06: prefer an incremental (delta) checkpoint over `managed_paths`; on failure or empty
/// coverage fall back to a **full** checkpoint (full remains the safety baseline — never removed).
pub fn create_upgrade_safety_checkpoint(
    root: &Path,
    note: &str,
    managed_paths: &[String],
) -> Result<VcsCheckpointRecord, PmError> {
    if managed_paths.is_empty() {
        return create_checkpoint(root, note);
    }
    match create_delta_checkpoint(root, note, managed_paths, &[]) {
        Ok(rec) if rec.file_count > 0 => Ok(rec),
        Ok(_) => {
            // Incremental produced an empty archive (paths missing on disk) — full is safer.
            create_checkpoint(root, note)
        }
        Err(_err) => create_checkpoint(root, note),
    }
}

fn create_checkpoint_internal(
    root: &Path,
    note: &str,
    protected_from_prune: Option<&str>,
) -> Result<VcsCheckpointRecord, PmError> {
    let clean_note = if note.trim().is_empty() {
        "Manual checkpoint".to_string()
    } else {
        note.trim().to_string()
    };

    let canonical_root = fs::canonicalize(root)?;
    let cp_dir = canonical_root.join(CHECKPOINTS_REL_DIR);
    fs::create_dir_all(&cp_dir)?;

    let mut files = collect_snapshot_files(&canonical_root)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let rec = write_tar_zst_checkpoint(
        &cp_dir,
        clean_note,
        "full",
        &files,
        Vec::new(),
    )?;

    if is_auto_checkpoint(&rec) {
        let _ = prune_auto_checkpoints_except(
            &canonical_root,
            DEFAULT_MAX_AUTO_CHECKPOINTS,
            DEFAULT_MAX_AUTO_BYTES,
            protected_from_prune,
        );
    }

    Ok(rec)
}

/// Create a lightweight `Delta` pre-sync checkpoint archiving ONLY `affected_existing_paths`
/// and recording `paths_to_delete_on_restore` for newly created paths (`I03`, `J03`).
/// Never scans or archives `.syncignore`, large model files, or untouched directories.
pub fn create_delta_checkpoint(
    root: &Path,
    note: &str,
    affected_existing_paths: &[String],
    paths_to_delete_on_restore: &[String],
) -> Result<VcsCheckpointRecord, PmError> {
    let clean_note = if note.trim().is_empty() {
        "Auto delta checkpoint".to_string()
    } else {
        note.trim().to_string()
    };

    let canonical_root = fs::canonicalize(root)?;
    let cp_dir = canonical_root.join(CHECKPOINTS_REL_DIR);
    fs::create_dir_all(&cp_dir)?;

    let mut files_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for raw_rel in affected_existing_paths {
        let Ok(rel_posix) = normalize_workspace_rel_path(Path::new(raw_rel)) else {
            continue;
        };
        if is_workspace_excluded(&rel_posix) {
            continue;
        }
        if let Ok(abs) = crate::resolve_sandbox_path_no_symlink(&canonical_root, &rel_posix)
            && let Ok(meta) = fs::symlink_metadata(&abs)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            files_map.insert(rel_posix, abs);
        }
    }
    let files: Vec<(String, PathBuf)> = files_map.into_iter().collect();

    let mut delete_set: BTreeSet<String> = BTreeSet::new();
    for raw_rel in paths_to_delete_on_restore {
        let Ok(rel_posix) = normalize_workspace_rel_path(Path::new(raw_rel)) else {
            continue;
        };
        if !is_workspace_excluded(&rel_posix) && !files.iter().any(|(p, _)| p == &rel_posix) {
            delete_set.insert(rel_posix);
        }
    }
    let clean_deletes: Vec<String> = delete_set.into_iter().collect();

    let rec = write_tar_zst_checkpoint(&cp_dir, clean_note, "delta", &files, clean_deletes)?;
    let _ = prune_auto_checkpoints_except(
        &canonical_root,
        DEFAULT_MAX_AUTO_CHECKPOINTS,
        DEFAULT_MAX_AUTO_BYTES,
        Some(&rec.checkpoint_id),
    );
    Ok(rec)
}

fn write_tar_zst_checkpoint(
    cp_dir: &Path,
    note: String,
    scope: &str,
    files: &[(String, PathBuf)],
    paths_to_delete_on_restore: Vec<String>,
) -> Result<VcsCheckpointRecord, PmError> {
    let id = format!("CP-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let tmp_archive = cp_dir.join(format!(".{id}.{}.tar.zst.tmp", Uuid::new_v4().simple()));
    let final_archive = cp_dir.join(format!("{id}.tar.zst"));
    let mut tmp_guard = TempFileGuard::new(tmp_archive);

    let file_count = files.len().min(u32::MAX as usize) as u32;
    {
        let out_file = File::create(tmp_guard.path())?;
        let encoder = zstd::stream::Encoder::new(out_file, 3)
            .map_err(|e| PmError::ArchiveError(format!("初始化 zstd 压缩失败: {e}")))?;
        let mut tar_builder = tar::Builder::new(encoder);

        for (rel_posix, abs_path) in files {
            tar_builder
                .append_path_with_name(abs_path, rel_posix)
                .map_err(|e| {
                    PmError::ArchiveError(format!("写入快照归档成员 {rel_posix} 失败: {e}"))
                })?;
        }

        let encoder = tar_builder
            .into_inner()
            .map_err(|e| PmError::ArchiveError(format!("结束 tar 归档失败: {e}")))?;
        let out_file = encoder
            .finish()
            .map_err(|e| PmError::ArchiveError(format!("完成 zstd 流失败: {e}")))?;
        out_file.sync_all()?;
    }

    let (archive_len_u64, sha256) = sha256_and_len_streaming(tmp_guard.path())?;
    let archive_bytes = archive_len_u64.min(u64::from(u32::MAX)) as u32;
    fs::rename(tmp_guard.path(), &final_archive)?;
    tmp_guard.defuse();

    let rec = VcsCheckpointRecord {
        checkpoint_id: id.clone(),
        note,
        created_at: Utc::now().to_rfc3339(),
        file_count,
        archive_bytes,
        sha256: Some(sha256),
        scope: scope.to_string(),
        paths_to_delete_on_restore,
        storage_engine: "tar_zst".to_string(),
        archive_bytes_u64: archive_len_u64,
    };
    atomic_write_json(&cp_dir.join(format!("{id}.json")), &rec)?;
    Ok(rec)
}

/// List shadow `.tar.zst` checkpoints sorted newest-first.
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

#[derive(Debug, Clone)]
pub(crate) struct ValidatedRestoreTarget {
    pub rel_posix: String,
    pub is_dir: bool,
    pub blake3: Option<String>,
}

/// Preview conflicts and mutations that would occur when restoring `checkpoint_id` (`A7`).
pub fn preview_restore_conflicts(
    root: &Path,
    checkpoint_id: &str,
) -> Result<Vec<CheckpointRestoreConflict>, PmError> {
    let clean_id = validate_safe_id(checkpoint_id, "checkpoint_id")?;
    let canonical_root = fs::canonicalize(root)?;
    let (meta, archive_path) = load_checkpoint_meta_and_verify_sha(&canonical_root, &clean_id)?;
    let targets = validate_tar_zst_pass1(&archive_path, true)?;
    let clean_deletes = normalize_delete_list(&meta.paths_to_delete_on_restore)?;
    compute_restore_conflicts(&canonical_root, &meta.scope, &targets, &clean_deletes)
}

pub(crate) fn compute_restore_conflicts(
    canonical_root: &Path,
    scope: &str,
    targets: &[ValidatedRestoreTarget],
    paths_to_delete_on_restore: &[String],
) -> Result<Vec<CheckpointRestoreConflict>, PmError> {
    let mut conflicts: BTreeMap<String, String> = BTreeMap::new();
    let mut restored_files: BTreeSet<String> = BTreeSet::new();

    for t in targets {
        if is_workspace_excluded(&t.rel_posix) {
            continue;
        }
        if !t.is_dir {
            restored_files.insert(t.rel_posix.clone());
        }
        if let Err(err) = check_single_target_precondition(
            canonical_root,
            &t.rel_posix,
            t.is_dir,
            scope,
            paths_to_delete_on_restore,
        ) {
            let reason = match err {
                PmError::SecurityBlocked(_) => "symlink_conflict",
                _ => "excluded_subtree_conflict",
            };
            conflicts.insert(t.rel_posix.clone(), reason.to_string());
            continue;
        }

        let target_path = canonical_root.join(&t.rel_posix);
        match fs::symlink_metadata(&target_path) {
            Ok(meta) => {
                if (t.is_dir && meta.is_file()) || (!t.is_dir && meta.is_dir()) {
                    conflicts.insert(t.rel_posix.clone(), "type_change_will_replace".to_string());
                } else if !t.is_dir
                    && meta.is_file()
                    && let Some(expected_b3) = &t.blake3
                {
                    let actual_b3 = stream_blake3_path(&target_path)?;
                    if !actual_b3.eq_ignore_ascii_case(expected_b3) {
                        conflicts.insert(
                            t.rel_posix.clone(),
                            "modified_will_overwrite".to_string(),
                        );
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(PmError::Io(e)),
        }
    }

    if scope == "delta" {
        for del_rel in paths_to_delete_on_restore {
            if is_workspace_excluded(del_rel) {
                continue;
            }
            let abs = canonical_root.join(del_rel);
            if let Ok(meta) = fs::symlink_metadata(&abs)
                && meta.is_file()
                && !meta.file_type().is_symlink()
            {
                conflicts
                    .entry(del_rel.clone())
                    .or_insert_with(|| "added_since_delta_will_delete".to_string());
            }
        }
    } else {
        for (rel_posix, _) in collect_snapshot_files(canonical_root)? {
            if !restored_files.contains(&rel_posix) {
                conflicts
                    .entry(rel_posix)
                    .or_insert_with(|| "local_only_will_delete".to_string());
            }
        }
    }

    Ok(conflicts
        .into_iter()
        .map(|(path, reason)| CheckpointRestoreConflict { path, reason })
        .collect())
}

/// Restore a `.tar.zst` checkpoint into `root` with read-only Pass 1 pre-checks, non-destructive
/// overwrite-then-prune (preserving excluded files and non-conflicting symlinks `I02`), POSIX mode
/// restoration (`K27`), automatic rollback on mid-restore failure, `needs_recovery` guarding (`A7`),
/// and guaranteed `safety_checkpoint_id` reporting (`J01`).
pub fn restore_checkpoint(
    root: &Path,
    checkpoint_id: &str,
) -> Result<CheckpointRestoreReport, PmError> {
    restore_checkpoint_with_hook(root, checkpoint_id, None)
}

#[cfg(test)]
type MidRestoreFaultHook<'a> = Option<&'a dyn Fn(&Path, usize) -> Result<(), PmError>>;
#[cfg(not(test))]
type MidRestoreFaultHook<'a> = Option<&'a dyn Fn(&Path, usize) -> Result<(), PmError>>;

fn restore_checkpoint_with_hook(
    root: &Path,
    checkpoint_id: &str,
    fault_hook: MidRestoreFaultHook<'_>,
) -> Result<CheckpointRestoreReport, PmError> {
    let clean_id = validate_safe_id(checkpoint_id, "checkpoint_id")?;
    let canonical_root = fs::canonicalize(root)?;

    // Pass 1 (strictly read-only, streaming): verify SHA-256, validate tar members, pre-check all conflicts.
    let (meta, archive_path) = load_checkpoint_meta_and_verify_sha(&canonical_root, &clean_id)?;
    let targets = validate_tar_zst_pass1(&archive_path, false)?;
    let clean_deletes = normalize_delete_list(&meta.paths_to_delete_on_restore)?;
    precheck_restore_targets(&canonical_root, &meta.scope, &targets, &clean_deletes)?;

    // Capture a pre-restore safety snapshot before mutating any workspace file.
    let safety = create_checkpoint_internal(
        &canonical_root,
        &format!("Auto safety snapshot before restoring {clean_id}"),
        Some(&clean_id),
    )?;

    write_restore_in_progress(&canonical_root, &clean_id, &safety.checkpoint_id)?;

    let apply_res = apply_validated_tar_zst_restore(
        &canonical_root,
        &archive_path,
        &meta.scope,
        &targets,
        &clean_deletes,
        fault_hook,
    );

    match apply_res {
        Ok(restored_files_count) => {
            clear_restore_in_progress(&canonical_root);
            clear_workspace_needs_recovery(&canonical_root);
            let _ = bump_workspace_version(&canonical_root)?;
            Ok(CheckpointRestoreReport {
                restored_checkpoint_id: clean_id,
                safety_checkpoint_id: safety.checkpoint_id,
                restored_files_count,
            })
        }
        Err(orig_err) => {
            // Attempt automatic rollback from the just-created safety checkpoint (no nested safety backup).
            let rollback_res = rollback_from_tar_zst_safety(&canonical_root, &safety.checkpoint_id);
            match rollback_res {
                Ok(()) => {
                    clear_restore_in_progress(&canonical_root);
                    Err(PmError::ArchiveError(format!(
                        "恢复快照 {clean_id} 中途失败（已自动回滚至安全快照 safety_checkpoint_id={}）: {orig_err}",
                        safety.checkpoint_id
                    )))
                }
                Err(rb_err) => {
                    let reason = format!(
                        "恢复快照 {clean_id} 失败且自动回滚失败: orig={orig_err}; rollback={rb_err}"
                    );
                    Err(recovery_required_after_marker_write(
                        &canonical_root,
                        &reason,
                        &safety.checkpoint_id,
                    ))
                }
            }
        }
    }
}

fn rollback_from_tar_zst_safety(canonical_root: &Path, safety_id: &str) -> Result<(), PmError> {
    let (meta, archive_path) = load_checkpoint_meta_and_verify_sha(canonical_root, safety_id)?;
    let targets = validate_tar_zst_pass1(&archive_path, false)?;
    let clean_deletes = normalize_delete_list(&meta.paths_to_delete_on_restore)?;
    precheck_restore_targets(canonical_root, &meta.scope, &targets, &clean_deletes)?;
    let _ = apply_validated_tar_zst_restore(
        canonical_root,
        &archive_path,
        &meta.scope,
        &targets,
        &clean_deletes,
        None,
    )?;
    Ok(())
}

fn load_checkpoint_meta_and_verify_sha(
    canonical_root: &Path,
    clean_id: &str,
) -> Result<(VcsCheckpointRecord, PathBuf), PmError> {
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

    if let Some(expected_sha) = &meta.sha256 {
        let actual_sha = sha256_file_streaming(&archive_path)?;
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            return Err(PmError::ArchiveError(format!(
                "快照 {clean_id} SHA256 校验失败，可能已损坏或被篡改"
            )));
        }
    }
    Ok((meta, archive_path))
}

fn normalize_delete_list(raw_list: &[String]) -> Result<Vec<String>, PmError> {
    let mut out = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let norm = normalize_workspace_rel_path(Path::new(raw))?;
        if !is_workspace_excluded(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn validate_tar_zst_pass1(
    archive_path: &Path,
    compute_blake3: bool,
) -> Result<Vec<ValidatedRestoreTarget>, PmError> {
    let reader = BufReader::with_capacity(64 * 1024, File::open(archive_path)?);
    let decoder = zstd::stream::Decoder::new(reader)
        .map_err(|e| PmError::ArchiveError(format!("解压 zstd 失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];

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
        let rel_posix = normalize_workspace_rel_path(&raw_path)?;

        let digest = if !kind.is_dir() && compute_blake3 {
            let mut hasher = blake3::Hasher::new();
            loop {
                let n = entry.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Some(hasher.finalize().to_hex().to_string())
        } else {
            None
        };

        out.push(ValidatedRestoreTarget {
            rel_posix,
            is_dir: kind.is_dir(),
            blake3: digest,
        });
    }
    Ok(out)
}

/// Check whether a directory on disk contains any entry that MUST survive restore
/// (excluded subtrees such as `.env` / `.DS_Store` / `node_modules` OR any symlink under `I02`).
pub(crate) fn dir_contains_surviving_items(
    canonical_root: &Path,
    dir_path: &Path,
    allowed_delete_set: Option<&BTreeSet<String>>,
) -> Result<bool, PmError> {
    for entry_res in fs::read_dir(dir_path)? {
        let entry = entry_res?;
        let path = entry.path();
        let rel = path
            .strip_prefix(canonical_root)
            .map_err(|e| PmError::ArchiveError(e.to_string()))?;
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if is_workspace_excluded(&rel_posix) {
            return Ok(true);
        }
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Ok(true);
        }
        if ft.is_dir() {
            if dir_contains_surviving_items(canonical_root, &path, allowed_delete_set)? {
                return Ok(true);
            }
        } else if let Some(allowed) = allowed_delete_set
            && !allowed.contains(&rel_posix)
        {
            // Under delta restore, non-listed regular files inside the directory must not be silently wiped.
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn check_single_target_precondition(
    canonical_root: &Path,
    rel_posix: &str,
    target_is_dir: bool,
    scope: &str,
    paths_to_delete_on_restore: &[String],
) -> Result<(), PmError> {
    let parts: Vec<&str> = rel_posix.split('/').collect();
    let delete_set: BTreeSet<String> = paths_to_delete_on_restore.iter().cloned().collect();
    let mut cur = canonical_root.to_path_buf();

    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == parts.len();
        let prefix_rel = parts[..=idx].join("/");

        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PmError::SecurityBlocked(format!(
                        "检测到符号链接冲突或逃逸风险，拒绝恢复路径 `{rel_posix}`（符号链接位于 `{prefix_rel}`）"
                    )));
                }
                if !is_last {
                    // Ancestor MUST become a directory.
                    if !meta.is_dir() {
                        // Inverse dir->file transition (`J01`): allowed if non-excluded regular file
                        // AND either full restore or explicitly listed in delta deletions.
                        let removable = !is_workspace_excluded(&prefix_rel)
                            && meta.is_file()
                            && (scope != "delta" || delete_set.contains(&prefix_rel));
                        if !removable {
                            return Err(PmError::ArchiveError(format!(
                                "恢复冲突：目标 `{rel_posix}` 的父路径 `{prefix_rel}` 当前是受保护或非预期文件"
                            )));
                        }
                        // No deeper existing components can exist below a regular file.
                        return Ok(());
                    }
                } else if !target_is_dir && meta.is_dir() {
                    // Target is a regular file in snapshot, but currently a directory on disk (`J01`).
                    let allowed = if scope == "delta" {
                        Some(&delete_set)
                    } else {
                        None
                    };
                    if dir_contains_surviving_items(canonical_root, &cur, allowed)? {
                        return Err(PmError::ArchiveError(format!(
                            "恢复冲突：目标文件 `{rel_posix}` 在当前工作区是一个包含排除文件或符号链接的目录，无法直接覆盖"
                        )));
                    }
                } else if target_is_dir && !meta.is_dir() {
                    let removable = !is_workspace_excluded(&prefix_rel)
                        && meta.is_file()
                        && (scope != "delta" || delete_set.contains(&prefix_rel));
                    if !removable {
                        return Err(PmError::ArchiveError(format!(
                            "恢复冲突：目标目录 `{rel_posix}` 当前是无法移除的文件"
                        )));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(e) => return Err(PmError::Io(e)),
        }
    }
    Ok(())
}

/// Pre-check ALL targets and delta delete paths in Pass 1 before ANY disk mutation occurs (`J01`, `I02`).
pub(crate) fn precheck_restore_targets(
    canonical_root: &Path,
    scope: &str,
    targets: &[ValidatedRestoreTarget],
    paths_to_delete_on_restore: &[String],
) -> Result<(), PmError> {
    for t in targets {
        if is_workspace_excluded(&t.rel_posix) {
            continue;
        }
        check_single_target_precondition(
            canonical_root,
            &t.rel_posix,
            t.is_dir,
            scope,
            paths_to_delete_on_restore,
        )?;
    }

    if scope == "delta" {
        for del_rel in paths_to_delete_on_restore {
            if is_workspace_excluded(del_rel) {
                continue;
            }
            // Reject symlink traversal on delta delete paths without rejecting missing parents.
            let parts: Vec<&str> = del_rel.split('/').collect();
            let mut cur = canonical_root.to_path_buf();
            for part in parts {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(PmError::SecurityBlocked(format!(
                            "拒绝通过符号链接执行增量快照清理: `{del_rel}`"
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(PmError::Io(e)),
                }
            }
        }
    }

    Ok(())
}

/// Remove pre-checked removable blocking files or directories where path type flipped (`file<->dir`) (`J01`).
pub(crate) fn prepare_type_flips(
    canonical_root: &Path,
    targets: &[ValidatedRestoreTarget],
) -> Result<(), PmError> {
    let mut blocking_files: BTreeSet<String> = BTreeSet::new();
    let mut blocking_dirs: BTreeSet<String> = BTreeSet::new();

    for t in targets {
        if is_workspace_excluded(&t.rel_posix) {
            continue;
        }
        let parts: Vec<&str> = t.rel_posix.split('/').collect();
        let mut cur = canonical_root.to_path_buf();
        for (idx, part) in parts.iter().enumerate() {
            cur.push(part);
            let is_last = idx + 1 == parts.len();
            let prefix_rel = parts[..=idx].join("/");
            let Ok(meta) = fs::symlink_metadata(&cur) else {
                break;
            };
            if meta.file_type().is_symlink() {
                return Err(PmError::SecurityBlocked(format!(
                    "类型切换前检测到符号链接: `{prefix_rel}`"
                )));
            }
            if (!is_last || t.is_dir) && meta.is_file() {
                blocking_files.insert(prefix_rel);
                break;
            }
            if is_last && !t.is_dir && meta.is_dir() {
                blocking_dirs.insert(prefix_rel);
            }
        }
    }

    for file_rel in blocking_files {
        let _ = remove_file_in_sandbox(canonical_root, &file_rel)?;
    }
    for dir_rel in blocking_dirs {
        let abs = canonical_root.join(&dir_rel);
        if let Ok(meta) = fs::symlink_metadata(&abs)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            remove_non_excluded_removable_dir(canonical_root, &abs)?;
        }
    }
    Ok(())
}

fn remove_non_excluded_removable_dir(canonical_root: &Path, dir_path: &Path) -> Result<(), PmError> {
    for entry_res in fs::read_dir(dir_path)? {
        let entry = entry_res?;
        let path = entry.path();
        let rel = path
            .strip_prefix(canonical_root)
            .map_err(|e| PmError::ArchiveError(e.to_string()))?;
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        let ft = entry.file_type()?;
        if is_workspace_excluded(&rel_posix) || ft.is_symlink() {
            return Err(PmError::ArchiveError(format!(
                "目录 `{}` 内存在不可删除的受保护项或符号链接 `{rel_posix}`",
                dir_path.display()
            )));
        }
        if ft.is_dir() {
            remove_non_excluded_removable_dir(canonical_root, &path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    fs::remove_dir(dir_path)?;
    Ok(())
}

/// Remove empty non-excluded parent directories upward towards `canonical_root`.
pub(crate) fn prune_empty_ancestors(canonical_root: &Path, rel_posix: &str) {
    let mut cur = canonical_root.join(rel_posix);
    while let Some(parent) = cur.parent() {
        if parent == canonical_root || !parent.starts_with(canonical_root) {
            break;
        }
        if let Ok(rel) = parent.strip_prefix(canonical_root) {
            let p_rel = rel.to_string_lossy().replace('\\', "/");
            if is_workspace_excluded(&p_rel) {
                break;
            }
        }
        if fs::remove_dir(parent).is_err() {
            break;
        }
        cur = parent.to_path_buf();
    }
}

/// Prune ONLY extra non-excluded regular files and empty dirs NOT in `restored_paths`.
/// NEVER deletes symlinks (`I02`) and NEVER touches excluded files/dirs!
pub(crate) fn prune_extra_workspace_entries(
    canonical_root: &Path,
    current_dir: &Path,
    restored_paths: &BTreeSet<String>,
) -> Result<(), PmError> {
    for entry_res in fs::read_dir(current_dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let rel = path
            .strip_prefix(canonical_root)
            .map_err(|e| PmError::ArchiveError(e.to_string()))?;
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if is_workspace_excluded(&rel_posix) {
            continue;
        }
        let ft = entry.file_type()?;
        // I02: ALWAYS preserve non-conflicting symlinks in place!
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            prune_extra_workspace_entries(canonical_root, &path, restored_paths)?;
            if !restored_paths.contains(&rel_posix) {
                // Only succeeds if truly empty (automatically keeps dirs containing excluded files or symlinks).
                let _ = fs::remove_dir(&path);
            }
        } else if !restored_paths.contains(&rel_posix) {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn apply_validated_tar_zst_restore(
    canonical_root: &Path,
    archive_path: &Path,
    scope: &str,
    targets: &[ValidatedRestoreTarget],
    clean_deletes: &[String],
    fault_hook: MidRestoreFaultHook<'_>,
) -> Result<u32, PmError> {
    if scope == "delta" {
        for del_rel in clean_deletes {
            let abs = canonical_root.join(del_rel);
            if let Ok(meta) = fs::symlink_metadata(&abs)
                && meta.is_file()
                && !meta.file_type().is_symlink()
            {
                let _ = remove_file_in_sandbox(canonical_root, del_rel)?;
                prune_empty_ancestors(canonical_root, del_rel);
            }
        }
    }

    // Resolve pre-checked file<->dir transitions before writing restored paths.
    prepare_type_flips(canonical_root, targets)?;

    let mut restored_paths: BTreeSet<String> = BTreeSet::new();
    let mut restored_files_count = 0u32;

    // Pass 2: streaming extraction writing directly into sandbox with preserved POSIX mode (`K27`).
    let reader = BufReader::with_capacity(64 * 1024, File::open(archive_path)?);
    let decoder = zstd::stream::Decoder::new(reader)
        .map_err(|e| PmError::ArchiveError(format!("解压 zstd 失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);

    for (idx, entry_res) in archive
        .entries()
        .map_err(|e| PmError::ArchiveError(format!("读取 tar 归档项失败: {e}")))?
        .enumerate()
    {
        if let Some(hook) = fault_hook {
            hook(canonical_root, idx)?;
        }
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
        let rel_posix = normalize_workspace_rel_path(&raw_path)?;
        if is_workspace_excluded(&rel_posix) {
            continue;
        }
        let mode = entry
            .header()
            .mode()
            .map(|m| m & 0o777)
            .unwrap_or(if kind.is_dir() { 0o755 } else { 0o644 });

        record_path_and_ancestors(&mut restored_paths, &rel_posix);

        if kind.is_dir() {
            create_dir_in_sandbox(canonical_root, &rel_posix)?;
        } else {
            atomic_write_reader_in_sandbox_with_mode(
                canonical_root,
                &rel_posix,
                &mut entry,
                Some(mode),
            )?;
            restored_files_count = restored_files_count.saturating_add(1);
        }
    }

    if scope != "delta" {
        prune_extra_workspace_entries(canonical_root, canonical_root, &restored_paths)?;
    }

    Ok(restored_files_count)
}

pub(crate) fn record_path_and_ancestors(set: &mut BTreeSet<String>, rel_posix: &str) {
    set.insert(rel_posix.to_string());
    let mut slice = rel_posix;
    while let Some((parent, _)) = slice.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        set.insert(parent.to_string());
        slice = parent;
    }
}

pub(crate) fn stream_blake3_path(path: &Path) -> Result<String, PmError> {
    let mut reader = BufReader::with_capacity(64 * 1024, File::open(path)?);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub(crate) fn collect_snapshot_files(
    canonical_root: &Path,
) -> Result<Vec<(String, PathBuf)>, PmError> {
    let mut files = Vec::new();
    let walker = WalkDir::new(canonical_root).follow_links(false);
    for entry in walker.into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        if e.file_type().is_symlink() {
            return false;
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
        let rel_posix = normalize_workspace_rel_path(rel)?;
        if !is_workspace_excluded(&rel_posix) {
            files.push((rel_posix, entry.path().to_path_buf()));
        }
    }
    Ok(files)
}

#[allow(dead_code)]
pub(crate) fn mode_or_default(path: &Path) -> u32 {
    read_file_mode(path).unwrap_or(0o644)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic_write_bytes;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct DirGuard(PathBuf);
    impl DirGuard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("wpmmcc-cp-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn j01_non_empty_excluded_dir_conflict_blocks_without_wiping_and_inverse_dir_to_file_succeeds() {
        let dir = DirGuard::new("j01");
        let root = &dir.0;

        // Seed state v1: `config/app.json` (directory `config/`) and regular file `assets`
        atomic_write_bytes(&root.join("config/app.json"), b"{\"v\":1}\n").unwrap();
        atomic_write_bytes(&root.join("assets"), b"regular-assets-file\n").unwrap();
        atomic_write_bytes(&root.join("keep.txt"), b"original-keep\n").unwrap();

        let cp = create_checkpoint(root, "v1 baseline").unwrap();
        assert_eq!(cp.scope, "full");
        assert_eq!(cp.storage_engine, "tar_zst");
        assert_eq!(cp.archive_bytes_u64, u64::from(cp.archive_bytes));

        // 1. Replace regular file `assets` with a directory containing an excluded `.env` file -> Pass 1 MUST reject WITHOUT wiping workspace!
        fs::remove_file(root.join("assets")).unwrap();
        atomic_write_bytes(&root.join("assets/.env"), b"SECRET=1\n").unwrap();
        atomic_write_bytes(&root.join("keep.txt"), b"mutated-before-failed-restore\n").unwrap();

        let conflicts = preview_restore_conflicts(root, &cp.checkpoint_id).unwrap();
        assert!(
            conflicts
                .iter()
                .any(|c| c.path == "assets" && c.reason == "excluded_subtree_conflict"),
            "expected excluded_subtree_conflict preview, got {conflicts:?}"
        );

        let err = restore_checkpoint(root, &cp.checkpoint_id).unwrap_err();
        assert!(matches!(err, PmError::ArchiveError(_)), "got {err:?}");
        // Workspace MUST NOT have been wiped!
        assert_eq!(
            fs::read_to_string(root.join("keep.txt")).unwrap(),
            "mutated-before-failed-restore\n"
        );
        assert_eq!(fs::read_to_string(root.join("assets/.env")).unwrap(), "SECRET=1\n");

        // 2. Remove the excluded `.env` inside `assets/`, AND turn `config/` into a regular file `config` (inverse dir->file!)
        fs::remove_file(root.join("assets/.env")).unwrap();
        atomic_write_bytes(&root.join("assets/temp_normal.txt"), b"removable").unwrap();
        fs::remove_dir_all(root.join("config")).unwrap();
        atomic_write_bytes(&root.join("config"), b"i am a regular file now").unwrap();

        // Restore MUST succeed cleanly (removing blocking regular file `config` & removable dir `assets/`)!
        let rep = restore_checkpoint(root, &cp.checkpoint_id).unwrap();
        assert_eq!(rep.restored_checkpoint_id, cp.checkpoint_id);
        assert!(rep.safety_checkpoint_id.starts_with("CP-"));
        assert_eq!(
            fs::read_to_string(root.join("config/app.json")).unwrap(),
            "{\"v\":1}\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("assets")).unwrap(),
            "regular-assets-file\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("keep.txt")).unwrap(),
            "original-keep\n"
        );
        assert_eq!(current_workspace_version(root), 1);
    }

    #[cfg(unix)]
    #[test]
    fn stab02_recovery_marker_write_failure_is_surfaced_in_error() {
        use std::os::unix::fs::PermissionsExt;

        let dir = DirGuard::new("stab02-marker");
        let root = &dir.0;
        fs::create_dir_all(root.join(".wpmmcc-dev")).unwrap();
        // Make needs-recovery.json unwritable by removing write on the parent dir.
        let meta_dir = root.join(".wpmmcc-dev");
        let mut perms = fs::metadata(&meta_dir).unwrap().permissions();
        perms.set_mode(0o555);
        fs::set_permissions(&meta_dir, perms).unwrap();

        let err = recovery_required_after_marker_write(root, "rollback also failed", "CP-deadbeef");
        let msg = err.to_string();
        assert!(
            msg.contains("needs_recovery_marker_write_failed=")
                && msg.contains("safety_checkpoint_id=CP-deadbeef")
                && msg.contains("rollback also failed"),
            "marker write failure must surface: {msg}"
        );

        let mut restore = fs::metadata(&meta_dir).unwrap().permissions();
        restore.set_mode(0o755);
        let _ = fs::set_permissions(&meta_dir, restore);
    }

    #[test]
    fn j01_a7_mid_restore_failure_rolls_back_embeds_safety_id_and_needs_recovery_blocks() {
        let dir = DirGuard::new("j01-midfail");
        let root = &dir.0;

        atomic_write_bytes(&root.join("a.txt"), b"v1-a\n").unwrap();
        atomic_write_bytes(&root.join("b.txt"), b"v1-b\n").unwrap();
        let cp = create_checkpoint(root, "v1").unwrap();

        atomic_write_bytes(&root.join("a.txt"), b"v2-a\n").unwrap();
        atomic_write_bytes(&root.join("b.txt"), b"v2-b\n").unwrap();

        // Simulate a failure AFTER the first file has been written (idx == 1)
        let fired = AtomicBool::new(false);
        let hook = |_root: &Path, idx: usize| -> Result<(), PmError> {
            if idx == 1 && !fired.swap(true, Ordering::SeqCst) {
                return Err(PmError::Io(std::io::Error::other("simulated mid-restore disk full")));
            }
            Ok(())
        };

        let err = restore_checkpoint_with_hook(root, &cp.checkpoint_id, Some(&hook)).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("safety_checkpoint_id=CP-"),
            "error MUST embed safety_checkpoint_id, got: {msg}"
        );
        // Automatic rollback restored v2 cleanly!
        assert_eq!(fs::read_to_string(root.join("a.txt")).unwrap(), "v2-a\n");
        assert_eq!(fs::read_to_string(root.join("b.txt")).unwrap(), "v2-b\n");
        assert!(is_workspace_needs_recovery(root).is_none());

        // Verify needs-recovery marker lifecycle (A7)
        mark_workspace_needs_recovery(root, "rollback also failed", Some("CP-deadbeef")).unwrap();
        let reason = is_workspace_needs_recovery(root).expect("must report needs_recovery");
        assert!(reason.contains("CP-deadbeef"));
        // Successful restore clears needs_recovery and increments workspace_version
        let rep = restore_checkpoint(root, &cp.checkpoint_id).unwrap();
        assert!(rep.safety_checkpoint_id.starts_with("CP-"));
        assert!(is_workspace_needs_recovery(root).is_none());
        assert_eq!(current_workspace_version(root), 1);
    }

    #[cfg(unix)]
    #[test]
    fn i02_and_k27_preserve_non_conflicting_symlinks_and_restore_posix_modes() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use crate::fs_atomic::{AtomicWriteOptions, atomic_write_bytes_with_options};

        let dir = DirGuard::new("i02-k27");
        let root = dir.0.join("proj");
        let outside = dir.0.join("outside_assets");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("big.bin"), b"external-asset").unwrap();

        // Create files with 0755 and 0600 modes
        let script = root.join("scripts/deploy.sh");
        atomic_write_bytes_with_options(
            &script,
            b"#!/bin/sh\necho deploy\n",
            &AtomicWriteOptions {
                mode: Some(0o755),
                ..Default::default()
            },
        )
        .unwrap();
        let key_tpl = root.join("config/private.cfg");
        atomic_write_bytes_with_options(
            &key_tpl,
            b"mode=strict\n",
            &AtomicWriteOptions {
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .unwrap();

        // Non-conflicting symlink pointing outside sandbox (`I02`)
        let link_path = root.join("shared_assets");
        symlink(&outside, &link_path).unwrap();

        let cp = create_checkpoint(&root, "modes + symlink").unwrap();

        // Delete original files and add junk
        fs::remove_file(&script).unwrap();
        fs::remove_file(&key_tpl).unwrap();
        atomic_write_bytes(&root.join("junk.txt"), b"remove me").unwrap();

        restore_checkpoint(&root, &cp.checkpoint_id).unwrap();

        // K27: exact modes restored!
        assert_eq!(
            fs::symlink_metadata(&script).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::symlink_metadata(&key_tpl).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Junk removed, I02 symlink preserved intact!
        assert!(!root.join("junk.txt").exists());
        assert!(
            fs::symlink_metadata(&link_path).unwrap().file_type().is_symlink(),
            "non-conflicting symlink must be preserved untouched"
        );
        assert_eq!(
            fs::read_to_string(outside.join("big.bin")).unwrap(),
            "external-asset"
        );
    }

    #[test]
    fn i03_delta_checkpoint_skips_untouched_files_restores_without_wiping_and_prunes_auto() {
        let dir = DirGuard::new("i03-delta");
        let root = &dir.0;

        atomic_write_bytes(&root.join("src/existing.txt"), b"before-sync\n").unwrap();
        atomic_write_bytes(&root.join("untouched_big.bin"), b"HUGE_LOCAL_MODEL_BYTES").unwrap();

        let delta = create_delta_checkpoint(
            root,
            "Auto safety snapshot before P2P sync",
            &["src/existing.txt".to_string()],
            &["src/newly_added.txt".to_string()],
        )
        .unwrap();
        assert_eq!(delta.scope, "delta");
        assert_eq!(delta.file_count, 1);
        assert_eq!(delta.paths_to_delete_on_restore, vec!["src/newly_added.txt"]);

        // Simulate P2P sync mutating existing.txt and creating newly_added.txt
        atomic_write_bytes(&root.join("src/existing.txt"), b"after-sync\n").unwrap();
        atomic_write_bytes(&root.join("src/newly_added.txt"), b"added-by-peer\n").unwrap();

        // Restore delta checkpoint -> reverts existing.txt, removes newly_added.txt, KEEPS untouched_big.bin!
        restore_checkpoint(root, &delta.checkpoint_id).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("src/existing.txt")).unwrap(),
            "before-sync\n"
        );
        assert!(!root.join("src/newly_added.txt").exists());
        assert_eq!(
            fs::read_to_string(root.join("untouched_big.bin")).unwrap(),
            "HUGE_LOCAL_MODEL_BYTES"
        );

        // Retention pruning: create 1 manual + 5 auto checkpoints, prune with max_auto_count = 2
        let manual = create_checkpoint(root, "Manual release checkpoint").unwrap();
        for i in 0..5 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            create_delta_checkpoint(
                root,
                &format!("Auto sync #{i}"),
                &["src/existing.txt".to_string()],
                &[],
            )
            .unwrap();
        }
        let pruned = prune_auto_checkpoints(root, 2, u64::MAX);
        assert!(pruned >= 3, "expected at least 3 pruned auto checkpoints, got {pruned}");
        let remaining = list_checkpoints(root);
        assert!(
            remaining.iter().any(|c| c.checkpoint_id == manual.checkpoint_id),
            "manual checkpoint must never be pruned"
        );
        let auto_remaining: Vec<_> = remaining.iter().filter(|c| is_auto_checkpoint(c)).collect();
        assert_eq!(auto_remaining.len(), 2);
    }

    #[test]
    fn perf06_upgrade_safety_prefers_incremental_falls_back_to_full() {
        let dir = DirGuard::new("perf06-upgrade-safety");
        let root = &dir.0;
        atomic_write_bytes(&root.join("wpmmcc.json"), b"{\"schema_version\":\"1.0\"}\n").unwrap();
        atomic_write_bytes(&root.join("workspace.toml"), b"[project]\nname=\"t\"\n").unwrap();
        atomic_write_bytes(&root.join("untouched.bin"), b"KEEP_ME_LARGE").unwrap();

        let incremental = create_upgrade_safety_checkpoint(
            root,
            "Auto checkpoint before template upgrade to 2.0.0",
            &["wpmmcc.json".to_string(), "workspace.toml".to_string()],
        )
        .unwrap();
        assert_eq!(incremental.scope, "delta");
        assert_eq!(incremental.file_count, 2);

        // Empty managed_paths → full baseline (disagreement: do not remove full as sole path).
        let full = create_upgrade_safety_checkpoint(root, "full fallback path", &[]).unwrap();
        assert_eq!(full.scope, "full");
        assert!(full.file_count >= 3);

        // Missing paths → empty delta coverage → fall back to full.
        let fallback = create_upgrade_safety_checkpoint(
            root,
            "missing managed paths",
            &["does-not-exist.toml".to_string()],
        )
        .unwrap();
        assert_eq!(fallback.scope, "full");
    }
}
