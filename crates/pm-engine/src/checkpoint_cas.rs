//! Phase 2 BLAKE3 Content-Addressable Storage (CAS) checkpoint engine (`B4`).
//!
//! Stores deduplicated zstd-compressed file blobs outside the project directory at:
//! `<profile_data_dir>/checkpoints/<project_id>/objects/<first2>/<blake3>.zst`
//! and lightweight JSON manifests at:
//! `<profile_data_dir>/checkpoints/<project_id>/manifests/<cp_id>.json`.
//!
//! Supports `.gitignore` filtering, mandatory secret/system exclusions, `I02` symlink preservation,
//! `K27` POSIX mode preservation (`mode & 0o777`), 24-hour protected GC, and transparent fallback
//! for reading/restoring legacy `.wpmmcc-dev/checkpoints/*.tar.zst` snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_protocol::{CheckpointRestoreConflict, CheckpointRestoreReport, VcsCheckpointRecord};

use crate::checkpoint::{
    self, ValidatedRestoreTarget, bump_workspace_version, clear_restore_in_progress,
    clear_workspace_needs_recovery, compute_restore_conflicts, mark_workspace_needs_recovery,
    mode_or_default, precheck_restore_targets, prepare_type_flips, record_path_and_ancestors,
    stream_blake3_path, write_restore_in_progress,
};
use crate::fs_atomic::TempFileGuard;
use crate::{
    PmError, atomic_write_json, atomic_write_reader_in_sandbox_with_mode, is_workspace_excluded,
    normalize_safe_rel_path, sha256_hex, validate_safe_id,
};

/// Default object garbage-collection grace period (24 hours) protecting concurrent snapshot writers (`B4`).
pub const DEFAULT_CAS_GC_PROTECT_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CasFileEntry {
    pub path: String,
    pub blake3: String,
    pub size: u64,
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CasCheckpointManifest {
    pub schema_version: String,
    pub record: VcsCheckpointRecord,
    pub entries: Vec<CasFileEntry>,
}

/// Summary returned by `gc_cas_objects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasGcReport {
    pub scanned_objects: u32,
    pub live_objects: u32,
    pub removed_objects: u32,
    pub protected_recent_objects: u32,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone)]
struct GitIgnoreRule {
    negated: bool,
    dir_only: bool,
    regex: Regex,
}

#[derive(Debug, Clone, Default)]
struct GitIgnoreMatcher {
    rules: Vec<GitIgnoreRule>,
}

impl GitIgnoreMatcher {
    fn from_workspace_root(canonical_root: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(canonical_root.join(".gitignore")) else {
            return Self::default();
        };
        Self::parse(&raw)
    }

    fn parse(raw: &str) -> Self {
        let mut rules = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (negated, pattern_raw) = if let Some(rest) = trimmed.strip_prefix('!') {
                (true, rest)
            } else {
                (false, trimmed)
            };
            let dir_only = pattern_raw.ends_with('/');
            let pat = pattern_raw.trim_end_matches('/');
            if pat.is_empty() {
                continue;
            }
            if let Some(regex) = compile_gitignore_pattern(pat) {
                rules.push(GitIgnoreRule {
                    negated,
                    dir_only,
                    regex,
                });
            }
        }
        Self { rules }
    }

    fn is_ignored(&self, rel_posix: &str, is_dir: bool) -> bool {
        if is_workspace_excluded(rel_posix) {
            return true;
        }
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                // Also match files inside an ignored directory prefix (e.g. `dist/app.js` for `dist/`).
                let matched_ancestor = ancestor_prefixes(rel_posix)
                    .iter()
                    .any(|anc| rule.regex.is_match(anc));
                if matched_ancestor {
                    ignored = !rule.negated;
                }
                continue;
            }
            if rule.regex.is_match(rel_posix) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn ancestor_prefixes(rel_posix: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut cur = rel_posix;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if parent.is_empty() {
            break;
        }
        out.push(parent);
        cur = parent;
    }
    out
}

fn compile_gitignore_pattern(pattern: &str) -> Option<Regex> {
    let anchored = pattern.starts_with('/') || pattern.contains('/');
    let clean = pattern.trim_start_matches('/');
    let mut regex_str = String::new();
    if anchored {
        regex_str.push('^');
    } else {
        regex_str.push_str("(^|.*/)");
    }

    let chars: Vec<char> = clean.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 2;
                    if i < chars.len() && chars[i] == '/' {
                        regex_str.push_str("(.*/)?");
                        i += 1;
                    } else {
                        regex_str.push_str(".*");
                    }
                } else {
                    regex_str.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                regex_str.push_str("[^/]");
                i += 1;
            }
            other => {
                regex_str.push_str(&regex::escape(&other.to_string()));
                i += 1;
            }
        }
    }
    regex_str.push_str("($|/.*)");
    Regex::new(&regex_str).ok()
}

fn cas_project_dir(profile_data_dir: &Path, project_id: &str) -> Result<PathBuf, PmError> {
    let clean_pid = validate_safe_id(project_id, "project_id")?;
    Ok(profile_data_dir.join("checkpoints").join(clean_pid))
}

fn cas_objects_dir(profile_data_dir: &Path, project_id: &str) -> Result<PathBuf, PmError> {
    Ok(cas_project_dir(profile_data_dir, project_id)?.join("objects"))
}

fn cas_manifests_dir(profile_data_dir: &Path, project_id: &str) -> Result<PathBuf, PmError> {
    Ok(cas_project_dir(profile_data_dir, project_id)?.join("manifests"))
}

fn cas_object_path(objects_dir: &Path, blake3_hex: &str) -> Result<PathBuf, PmError> {
    if blake3_hex.len() < 4 || !blake3_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(PmError::ArchiveError(format!(
            "无效的 CAS 对象 BLAKE3 摘要: {blake3_hex}"
        )));
    }
    let prefix = &blake3_hex[..2];
    Ok(objects_dir.join(prefix).join(format!("{blake3_hex}.zst")))
}

/// Store a deduplicated zstd-compressed blob for `abs_path` under `objects_dir/<first2>/<blake3>.zst`.
/// Returns `(blake3_hex, raw_size, compressed_bytes_stored_on_disk)`.
fn store_cas_blob(objects_dir: &Path, abs_path: &Path) -> Result<(String, u64, u64), PmError> {
    let raw_size = fs::symlink_metadata(abs_path)?.len();
    let digest = stream_blake3_path(abs_path)?;
    let obj_path = cas_object_path(objects_dir, &digest)?;

    if let Ok(meta) = fs::symlink_metadata(&obj_path)
        && meta.is_file()
    {
        return Ok((digest, raw_size, meta.len()));
    }

    if let Some(parent) = obj_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = obj_path.with_extension(format!("zst.{}.tmp", Uuid::new_v4().simple()));
    let mut guard = TempFileGuard::new(tmp_path);

    {
        let mut src = BufReader::with_capacity(64 * 1024, File::open(abs_path)?);
        let out_file = File::create(guard.path())?;
        let mut encoder = zstd::stream::Encoder::new(out_file, 3)
            .map_err(|e| PmError::ArchiveError(format!("初始化 CAS zstd 压缩失败: {e}")))?;
        io::copy(&mut src, &mut encoder)?;
        let out_file = encoder
            .finish()
            .map_err(|e| PmError::ArchiveError(format!("完成 CAS zstd 压缩失败: {e}")))?;
        out_file.sync_all()?;
    }

    let compressed_len = fs::metadata(guard.path())?.len();
    // Atomic deduplication: if another writer raced to create the exact same content-addressed blob,
    // rename replaces it atomically on Unix (or we can skip if already present).
    if obj_path.is_file() {
        drop(guard);
        let existing_len = fs::metadata(&obj_path).map(|m| m.len()).unwrap_or(compressed_len);
        return Ok((digest, raw_size, existing_len));
    }
    fs::rename(guard.path(), &obj_path)?;
    guard.defuse();
    Ok((digest, raw_size, compressed_len))
}

fn collect_cas_workspace_files(
    canonical_root: &Path,
    gitignore: &GitIgnoreMatcher,
) -> Result<Vec<(String, PathBuf)>, PmError> {
    let mut files = Vec::new();
    let mut it = WalkDir::new(canonical_root).follow_links(false).into_iter();
    while let Some(entry_res) = it.next() {
        let entry = entry_res.map_err(|e| PmError::ArchiveError(e.to_string()))?;
        if entry.depth() == 0 {
            continue;
        }
        // I02: NEVER follow or archive symlinks.
        if entry.file_type().is_symlink() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(canonical_root) else {
            continue;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        let is_dir = entry.file_type().is_dir();
        if gitignore.is_ignored(&rel_posix, is_dir) {
            if is_dir {
                it.skip_current_dir();
            }
            continue;
        }
        if entry.file_type().is_file() {
            let safe_rel = normalize_safe_rel_path(rel)?;
            files.push((safe_rel, entry.path().to_path_buf()));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// Create a deduplicated BLAKE3 CAS checkpoint stored in `<profile_data_dir>/checkpoints/<project_id>/` (`B4`).
pub fn create_cas_checkpoint(
    root: &Path,
    profile_data_dir: &Path,
    project_id: &str,
    note: &str,
) -> Result<VcsCheckpointRecord, PmError> {
    let clean_note = if note.trim().is_empty() {
        "Manual CAS checkpoint".to_string()
    } else {
        note.trim().to_string()
    };

    let canonical_root = fs::canonicalize(root)?;
    let objects_dir = cas_objects_dir(profile_data_dir, project_id)?;
    let manifests_dir = cas_manifests_dir(profile_data_dir, project_id)?;
    fs::create_dir_all(&objects_dir)?;
    fs::create_dir_all(&manifests_dir)?;

    let gitignore = GitIgnoreMatcher::from_workspace_root(&canonical_root);
    let files = collect_cas_workspace_files(&canonical_root, &gitignore)?;

    let mut entries = Vec::with_capacity(files.len());
    let mut total_compressed_bytes = 0u64;
    let mut seen_objects = BTreeSet::new();

    for (rel_posix, abs_path) in files {
        let mode = mode_or_default(&abs_path) & 0o777;
        let (digest, raw_size, compressed_len) = store_cas_blob(&objects_dir, &abs_path)?;
        if seen_objects.insert(digest.clone()) {
            total_compressed_bytes = total_compressed_bytes.saturating_add(compressed_len);
        }
        entries.push(CasFileEntry {
            path: rel_posix,
            blake3: digest,
            size: raw_size,
            mode,
        });
    }

    let entries_json = serde_json::to_vec(&entries)?;
    let manifest_sha256 = sha256_hex(&entries_json);

    let id = format!("CP-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let file_count = entries.len().min(u32::MAX as usize) as u32;
    let archive_bytes = total_compressed_bytes.min(u64::from(u32::MAX)) as u32;

    let record = VcsCheckpointRecord {
        checkpoint_id: id.clone(),
        note: clean_note,
        created_at: Utc::now().to_rfc3339(),
        file_count,
        archive_bytes,
        sha256: Some(manifest_sha256),
        scope: "full".to_string(),
        paths_to_delete_on_restore: Vec::new(),
        storage_engine: "blake3_cas".to_string(),
        archive_bytes_u64: total_compressed_bytes,
    };

    let manifest = CasCheckpointManifest {
        schema_version: "1.0".to_string(),
        record: record.clone(),
        entries,
    };
    atomic_write_json(&manifests_dir.join(format!("{id}.json")), &manifest)?;
    Ok(record)
}

/// List ALL checkpoints across both BLAKE3 CAS manifests and legacy `.wpmmcc-dev/checkpoints/*.tar.zst`,
/// sorted newest-first (`B4`).
pub fn list_checkpoints_merged(
    root: &Path,
    profile_data_dir: &Path,
    project_id: &str,
) -> Vec<VcsCheckpointRecord> {
    let mut by_id: BTreeMap<String, VcsCheckpointRecord> = BTreeMap::new();

    for legacy in checkpoint::list_checkpoints(root) {
        by_id.insert(legacy.checkpoint_id.clone(), legacy);
    }

    if let Ok(manifests_dir) = cas_manifests_dir(profile_data_dir, project_id)
        && let Ok(entries) = fs::read_dir(&manifests_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json")
                && let Ok(raw) = fs::read_to_string(&p)
                && let Ok(manifest) = serde_json::from_str::<CasCheckpointManifest>(&raw)
            {
                by_id.insert(manifest.record.checkpoint_id.clone(), manifest.record);
            }
        }
    }

    let mut out: Vec<VcsCheckpointRecord> = by_id.into_values().collect();
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    out
}

fn load_and_verify_cas_manifest(
    profile_data_dir: &Path,
    project_id: &str,
    clean_id: &str,
) -> Result<Option<(CasCheckpointManifest, PathBuf)>, PmError> {
    let manifests_dir = cas_manifests_dir(profile_data_dir, project_id)?;
    let manifest_path = manifests_dir.join(format!("{clean_id}.json"));
    if !manifest_path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&manifest_path)?;
    let manifest: CasCheckpointManifest = serde_json::from_str(&raw)?;
    if let Some(expected_sha) = &manifest.record.sha256 {
        let actual_sha = sha256_hex(&serde_json::to_vec(&manifest.entries)?);
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            return Err(PmError::ArchiveError(format!(
                "CAS 快照 {clean_id} 清单校验失败，可能已损坏或被篡改"
            )));
        }
    }
    let objects_dir = cas_objects_dir(profile_data_dir, project_id)?;
    Ok(Some((manifest, objects_dir)))
}

fn validate_cas_targets(
    manifest: &CasCheckpointManifest,
    objects_dir: &Path,
) -> Result<Vec<ValidatedRestoreTarget>, PmError> {
    let mut targets = Vec::with_capacity(manifest.entries.len());
    let mut verified_blobs = BTreeSet::new();

    for entry in &manifest.entries {
        let rel_posix = normalize_safe_rel_path(Path::new(&entry.path))?;
        let obj_path = cas_object_path(objects_dir, &entry.blake3)?;
        if !obj_path.is_file() {
            return Err(PmError::NotFound(format!(
                "CAS 快照对象缺失: {} (path={rel_posix})",
                entry.blake3
            )));
        }
        // Verify each unique blob decompresses and matches its content-addressed BLAKE3 hash before mutating disk!
        if verified_blobs.insert(entry.blake3.clone()) {
            let file = BufReader::with_capacity(64 * 1024, File::open(&obj_path)?);
            let mut decoder = zstd::stream::Decoder::new(file)
                .map_err(|e| PmError::ArchiveError(format!("CAS 对象 zstd 解压失败: {e}")))?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = decoder.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let got = hasher.finalize().to_hex().to_string();
            if !got.eq_ignore_ascii_case(&entry.blake3) {
                return Err(PmError::ArchiveError(format!(
                    "CAS 对象 {} BLAKE3 完整性校验失败 (actual={got})",
                    entry.blake3
                )));
            }
        }
        targets.push(ValidatedRestoreTarget {
            rel_posix,
            is_dir: false,
            blake3: Some(entry.blake3.clone()),
        });
    }
    Ok(targets)
}

/// Preview conflicts for either a BLAKE3 CAS checkpoint or a legacy `.tar.zst` checkpoint (`A7`, `B4`).
pub fn preview_restore_conflicts_merged(
    root: &Path,
    profile_data_dir: &Path,
    project_id: &str,
    checkpoint_id: &str,
) -> Result<Vec<CheckpointRestoreConflict>, PmError> {
    let clean_id = validate_safe_id(checkpoint_id, "checkpoint_id")?;
    if let Some((manifest, objects_dir)) =
        load_and_verify_cas_manifest(profile_data_dir, project_id, &clean_id)?
    {
        let canonical_root = fs::canonicalize(root)?;
        let targets = validate_cas_targets(&manifest, &objects_dir)?;
        return compute_restore_conflicts(&canonical_root, &manifest.record.scope, &targets, &[]);
    }
    checkpoint::preview_restore_conflicts(root, &clean_id)
}

/// Restore EITHER a BLAKE3 CAS checkpoint OR a legacy `.wpmmcc-dev/checkpoints/<id>.tar.zst` checkpoint (`B4`).
pub fn restore_checkpoint_merged(
    root: &Path,
    profile_data_dir: &Path,
    project_id: &str,
    checkpoint_id: &str,
) -> Result<CheckpointRestoreReport, PmError> {
    let clean_id = validate_safe_id(checkpoint_id, "checkpoint_id")?;
    let Some((manifest, objects_dir)) =
        load_and_verify_cas_manifest(profile_data_dir, project_id, &clean_id)?
    else {
        return checkpoint::restore_checkpoint(root, &clean_id);
    };

    let canonical_root = fs::canonicalize(root)?;
    let targets = validate_cas_targets(&manifest, &objects_dir)?;
    precheck_restore_targets(&canonical_root, &manifest.record.scope, &targets, &[])?;

    // Capture a pre-restore CAS safety snapshot before modifying any workspace files.
    let safety = create_cas_checkpoint(
        &canonical_root,
        profile_data_dir,
        project_id,
        &format!("Auto safety snapshot before restoring {clean_id}"),
    )?;

    write_restore_in_progress(&canonical_root, &clean_id, &safety.checkpoint_id)?;

    let apply_res = apply_validated_cas_restore(&canonical_root, &objects_dir, &manifest, &targets);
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
            let rb_res = rollback_from_cas_safety(
                &canonical_root,
                profile_data_dir,
                project_id,
                &safety.checkpoint_id,
            );
            match rb_res {
                Ok(()) => {
                    clear_restore_in_progress(&canonical_root);
                    Err(PmError::ArchiveError(format!(
                        "恢复 CAS 快照 {clean_id} 中途失败（已自动回滚至安全快照 safety_checkpoint_id={}）: {orig_err}",
                        safety.checkpoint_id
                    )))
                }
                Err(rb_err) => {
                    let reason = format!(
                        "恢复 CAS 快照 {clean_id} 失败且自动回滚失败: orig={orig_err}; rollback={rb_err}"
                    );
                    let _ = mark_workspace_needs_recovery(
                        &canonical_root,
                        &reason,
                        Some(&safety.checkpoint_id),
                    );
                    Err(PmError::RecoveryRequired(format!(
                        "{reason} (safety_checkpoint_id={})",
                        safety.checkpoint_id
                    )))
                }
            }
        }
    }
}

fn rollback_from_cas_safety(
    canonical_root: &Path,
    profile_data_dir: &Path,
    project_id: &str,
    safety_id: &str,
) -> Result<(), PmError> {
    let Some((manifest, objects_dir)) =
        load_and_verify_cas_manifest(profile_data_dir, project_id, safety_id)?
    else {
        return Err(PmError::NotFound(format!("未找到安全 CAS 快照 {safety_id}")));
    };
    let targets = validate_cas_targets(&manifest, &objects_dir)?;
    precheck_restore_targets(canonical_root, &manifest.record.scope, &targets, &[])?;
    let _ = apply_validated_cas_restore(canonical_root, &objects_dir, &manifest, &targets)?;
    Ok(())
}

fn apply_validated_cas_restore(
    canonical_root: &Path,
    objects_dir: &Path,
    manifest: &CasCheckpointManifest,
    targets: &[ValidatedRestoreTarget],
) -> Result<u32, PmError> {
    prepare_type_flips(canonical_root, targets)?;

    let mut restored_paths: BTreeSet<String> = BTreeSet::new();
    let mut restored_files_count = 0u32;

    for entry in &manifest.entries {
        let rel_posix = normalize_safe_rel_path(Path::new(&entry.path))?;
        if is_workspace_excluded(&rel_posix) {
            continue;
        }
        let obj_path = cas_object_path(objects_dir, &entry.blake3)?;
        let file = BufReader::with_capacity(64 * 1024, File::open(&obj_path)?);
        let mut decoder = zstd::stream::Decoder::new(file)
            .map_err(|e| PmError::ArchiveError(format!("解压 CAS 对象失败: {e}")))?;
        atomic_write_reader_in_sandbox_with_mode(
            canonical_root,
            &rel_posix,
            &mut decoder,
            Some(entry.mode & 0o777),
        )?;
        record_path_and_ancestors(&mut restored_paths, &rel_posix);
        restored_files_count = restored_files_count.saturating_add(1);
    }

    // Prune extra non-excluded, non-gitignored regular files and empty dirs, NEVER deleting symlinks (`I02`).
    let gitignore = GitIgnoreMatcher::from_workspace_root(canonical_root);
    prune_extra_cas_workspace_entries(canonical_root, canonical_root, &restored_paths, &gitignore)?;
    Ok(restored_files_count)
}

fn prune_extra_cas_workspace_entries(
    canonical_root: &Path,
    current_dir: &Path,
    restored_paths: &BTreeSet<String>,
    gitignore: &GitIgnoreMatcher,
) -> Result<(), PmError> {
    for entry_res in fs::read_dir(current_dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let rel = path
            .strip_prefix(canonical_root)
            .map_err(|e| PmError::ArchiveError(e.to_string()))?;
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if is_workspace_excluded(&rel_posix) || gitignore.is_ignored(&rel_posix, ft.is_dir()) {
            continue;
        }
        if ft.is_dir() {
            prune_extra_cas_workspace_entries(canonical_root, &path, restored_paths, gitignore)?;
            if !restored_paths.contains(&rel_posix) {
                let _ = fs::remove_dir(&path);
            }
        } else if !restored_paths.contains(&rel_posix) {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

/// Garbage-collect unreferenced CAS blobs older than `protect_secs` (default 24h) (`B4`).
pub fn gc_cas_objects(
    profile_data_dir: &Path,
    project_id: &str,
    protect_secs: u64,
) -> Result<CasGcReport, PmError> {
    let objects_dir = cas_objects_dir(profile_data_dir, project_id)?;
    let manifests_dir = cas_manifests_dir(profile_data_dir, project_id)?;

    let mut live_hashes: BTreeSet<String> = BTreeSet::new();
    if manifests_dir.is_dir() {
        for entry in fs::read_dir(&manifests_dir)?.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json")
                && let Ok(raw) = fs::read_to_string(&p)
                && let Ok(manifest) = serde_json::from_str::<CasCheckpointManifest>(&raw)
            {
                for item in manifest.entries {
                    live_hashes.insert(item.blake3.to_ascii_lowercase());
                }
            }
        }
    }

    let mut scanned_objects = 0u32;
    let mut live_objects = 0u32;
    let mut removed_objects = 0u32;
    let mut protected_recent_objects = 0u32;
    let mut reclaimed_bytes = 0u64;

    let now = SystemTime::now();
    let protect_dur = Duration::from_secs(protect_secs);

    if objects_dir.is_dir() {
        for entry_res in WalkDir::new(&objects_dir).follow_links(false) {
            let entry = entry_res.map_err(|e| PmError::ArchiveError(e.to_string()))?;
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("zst") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            scanned_objects = scanned_objects.saturating_add(1);
            let hash_lower = stem.to_ascii_lowercase();
            if live_hashes.contains(&hash_lower) {
                live_objects = live_objects.saturating_add(1);
                continue;
            }
            let meta = fs::symlink_metadata(path)?;
            let age = meta
                .modified()
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .unwrap_or(Duration::ZERO);
            if protect_secs > 0 && age < protect_dur {
                protected_recent_objects = protected_recent_objects.saturating_add(1);
                continue;
            }
            let len = meta.len();
            fs::remove_file(path)?;
            removed_objects = removed_objects.saturating_add(1);
            reclaimed_bytes = reclaimed_bytes.saturating_add(len);
        }
    }

    Ok(CasGcReport {
        scanned_objects,
        live_objects,
        removed_objects,
        protected_recent_objects,
        reclaimed_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic_write_bytes;
    use crate::fs_atomic::{AtomicWriteOptions, atomic_write_bytes_with_options};

    struct DirGuard(PathBuf);
    impl DirGuard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("wpmmcc-cas-{label}-{}", Uuid::new_v4().simple()));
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
    fn b4_cas_dedup_gitignore_modes_symlink_gc_and_legacy_tar_restore() {
        let dir = DirGuard::new("b4-full");
        let root = dir.0.join("workspace");
        let data_dir = dir.0.join("profile-data");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        atomic_write_bytes(&root.join(".gitignore"), b"*.log\nignored_cache/\n").unwrap();
        atomic_write_bytes(&root.join("ignored.log"), b"should-not-archive\n").unwrap();
        atomic_write_bytes(&root.join("ignored_cache/model.bin"), b"HUGE_IGNORED\n").unwrap();
        atomic_write_bytes(&root.join(".env"), b"SECRET=keep\n").unwrap();
        atomic_write_bytes(&root.join("src/shared.txt"), b"identical-payload-12345\n").unwrap();
        atomic_write_bytes_with_options(
            &root.join("scripts/run.sh"),
            b"#!/bin/sh\necho v1\n",
            &AtomicWriteOptions {
                mode: Some(0o755),
                ..Default::default()
            },
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = dir.0.join("ext");
            fs::create_dir_all(&outside).unwrap();
            symlink(&outside, root.join("ext_link")).unwrap();
        }

        // 1. Legacy .tar.zst checkpoint created first
        let legacy_cp = checkpoint::create_checkpoint(&root, "Legacy tar checkpoint").unwrap();
        assert_eq!(legacy_cp.storage_engine, "tar_zst");

        // 2. CAS checkpoint v1 (deduplicated, respects .gitignore)
        std::thread::sleep(std::time::Duration::from_millis(5));
        let cas_v1 = create_cas_checkpoint(&root, &data_dir, "proj_b4", "CAS v1").unwrap();
        assert_eq!(cas_v1.storage_engine, "blake3_cas");

        // Duplicate identical file into second path and create CAS v2 -> zero duplicate blobs stored!
        atomic_write_bytes(&root.join("src/shared_copy.txt"), b"identical-payload-12345\n").unwrap();
        atomic_write_bytes(&root.join("scripts/run.sh"), b"#!/bin/sh\necho v2\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let cas_v2 = create_cas_checkpoint(&root, &data_dir, "proj_b4", "CAS v2").unwrap();

        // Merged listing includes both CAS and legacy sorted newest-first
        let merged = list_checkpoints_merged(&root, &data_dir, "proj_b4");
        assert!(merged.len() >= 3);
        assert_eq!(merged[0].checkpoint_id, cas_v2.checkpoint_id);
        assert!(merged.iter().any(|c| c.checkpoint_id == legacy_cp.checkpoint_id));

        // Verify .gitignore excluded ignored.log & ignored_cache/model.bin from CAS v1 manifest
        let (m1, _) = load_and_verify_cas_manifest(&data_dir, "proj_b4", &cas_v1.checkpoint_id)
            .unwrap()
            .unwrap();
        assert!(!m1.entries.iter().any(|e| e.path.contains("ignored")));

        // 3. Restore CAS v1 -> restores v1 script (0755!), removes shared_copy.txt, preserves .gitignore files & symlinks!
        let rep = restore_checkpoint_merged(&root, &data_dir, "proj_b4", &cas_v1.checkpoint_id)
            .unwrap();
        assert_eq!(rep.restored_checkpoint_id, cas_v1.checkpoint_id);
        assert_eq!(
            fs::read_to_string(root.join("scripts/run.sh")).unwrap(),
            "#!/bin/sh\necho v1\n"
        );
        assert!(!root.join("src/shared_copy.txt").exists());
        assert_eq!(
            fs::read_to_string(root.join("ignored_cache/model.bin")).unwrap(),
            "HUGE_IGNORED\n"
        );
        assert_eq!(fs::read_to_string(root.join(".env")).unwrap(), "SECRET=keep\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(root.join("scripts/run.sh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
            assert!(
                fs::symlink_metadata(root.join("ext_link"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }

        // 4. Transparently restore legacy `.tar.zst` checkpoint via restore_checkpoint_merged!
        atomic_write_bytes(&root.join("src/shared.txt"), b"changed-before-legacy\n").unwrap();
        let leg_rep = restore_checkpoint_merged(&root, &data_dir, "proj_b4", &legacy_cp.checkpoint_id)
            .unwrap();
        assert_eq!(leg_rep.restored_checkpoint_id, legacy_cp.checkpoint_id);
        assert_eq!(
            fs::read_to_string(root.join("src/shared.txt")).unwrap(),
            "identical-payload-12345\n"
        );

        // 5. GC with 24h protection keeps recently orphaned blobs; GC with 0s reclaims them!
        let m2_path = cas_manifests_dir(&data_dir, "proj_b4")
            .unwrap()
            .join(format!("{}.json", cas_v2.checkpoint_id));
        fs::remove_file(&m2_path).unwrap();
        // Also remove the safety snapshot manifest created during CAS v1 restore so v2's unique blob is orphaned
        let safety_path = cas_manifests_dir(&data_dir, "proj_b4")
            .unwrap()
            .join(format!("{}.json", rep.safety_checkpoint_id));
        let _ = fs::remove_file(&safety_path);

        let gc_protected =
            gc_cas_objects(&data_dir, "proj_b4", DEFAULT_CAS_GC_PROTECT_SECS).unwrap();
        assert!(
            gc_protected.protected_recent_objects >= 1,
            "24h GC window must protect recently orphaned objects: {gc_protected:?}"
        );
        assert_eq!(gc_protected.removed_objects, 0);

        let gc_now = gc_cas_objects(&data_dir, "proj_b4", 0).unwrap();
        assert!(
            gc_now.removed_objects >= 1 && gc_now.reclaimed_bytes > 0,
            "GC with protect_secs=0 must reclaim unreferenced blobs: {gc_now:?}"
        );
    }
}
