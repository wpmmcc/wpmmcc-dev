//! Profile path & instance isolation (`--profile <name>`) enabling safe dogfooding and E2E runs.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_json_with_options};
use wpmmcc_protocol::{ProfileRuntimeInfo, StorageMigrationReport};

const STORAGE_OVERRIDE_FILE: &str = "storage-override.json";
const ACTIVE_MEMBERSHIP_FILE: &str = "active-membership.json";
const MIRROR_PRESET_FILE: &str = "mirror-preset.json";
const PROJECTS_DIR_OVERRIDE_FILE: &str = "projects-dir-override.json";
/// Offline / guest membership key used before cloud sign-in.
pub const LOCAL_MEMBERSHIP_KEY: &str = "local";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MirrorPresetOverride {
    preset: String,
    #[serde(default)]
    updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StorageOverride {
    runtimes_dir: String,
    models_cache_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProjectsDirOverride {
    default_projects_dir: String,
    #[serde(default)]
    updated_at: String,
}

/// Outcome of staging bundled CLI & MCP sidecar binaries into `bin_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StagingOutcome {
    pub staged: Vec<String>,
    pub up_to_date: Vec<String>,
    pub not_bundled: Vec<String>,
}

impl StagingOutcome {
    pub fn is_empty(&self) -> bool {
        self.staged.is_empty()
    }
}

/// Structured diagnostic entry for a single sidecar staging failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingFailure {
    pub binary: String,
    pub source_path: Option<PathBuf>,
    pub dest_path: PathBuf,
    pub step: &'static str,
    pub message: String,
}

/// Diagnosable error returned when sidecar binary staging fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("sidecar staging failed: {summary}")]
pub struct StagingError {
    pub summary: String,
    pub outcome: StagingOutcome,
    pub failures: Vec<StagingFailure>,
}

/// Resolved directory & lock layout for a single `wpmmcc-dev` profile.
#[derive(Debug, Clone)]
pub struct ProfileConfig {
    pub profile_name: String,
    pub instance_id: String,
    pub data_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub runtimes_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub backups_dir: PathBuf,
    pub daemon_file: PathBuf,
    pub index_db_file: PathBuf,
    pub control_db_file: PathBuf,
    pub owner_lock_file: PathBuf,
    /// Builtin (profile-derived) default projects root. Prefer `effective_projects_dir()`.
    pub projects_dir: PathBuf,
    live_runtimes_dir: Arc<RwLock<PathBuf>>,
    live_mirror_preset: Arc<RwLock<String>>,
    live_projects_dir: Arc<RwLock<PathBuf>>,
}

impl ProfileConfig {
    /// Resolve isolated paths from an optional `--profile <name>` flag using the user home directory.
    pub fn resolve(profile: Option<&str>) -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        Self::resolve_with_home(&home, profile)
    }

    /// Resolve isolated paths relative to an explicit base home directory (used in tests).
    pub fn resolve_with_home(home: &Path, profile: Option<&str>) -> Self {
        let clean = sanitize_profile(profile);
        let (profile_name, folder, projects_folder, instance_id) = match clean.as_deref() {
            None | Some("default") => (
                "default".to_string(),
                ".wpmmcc-dev".to_string(),
                "wpmmcc-projects".to_string(),
                "dev.wpmmcc.app".to_string(),
            ),
            Some(name) => (
                name.to_string(),
                format!(".wpmmcc-dev-{name}"),
                format!("wpmmcc-projects-{name}"),
                format!("dev.wpmmcc.app.{name}"),
            ),
        };

        let data_dir = home.join(folder);
        let bin_dir = data_dir.join("bin");
        let default_runtimes = data_dir.join("runtimes");
        let runtimes_dir = read_storage_override(&data_dir).unwrap_or(default_runtimes);
        let logs_dir = data_dir.join("logs");
        let backups_dir = data_dir.join("backups");
        let daemon_file = data_dir.join("daemon.json");
        let index_db_file = data_dir.join("index.sqlite");
        let control_db_file = data_dir.join("control.sqlite");
        let owner_lock_file = data_dir.join("owner.lock");
        let builtin_projects_dir = home.join(projects_folder);
        let projects_dir =
            read_projects_dir_override(&data_dir).unwrap_or_else(|| builtin_projects_dir.clone());

        let live_runtimes_dir = Arc::new(RwLock::new(runtimes_dir.clone()));
        let mirror_preset = read_mirror_preset_override(&data_dir);
        let live_mirror_preset = Arc::new(RwLock::new(mirror_preset));
        let live_projects_dir = Arc::new(RwLock::new(projects_dir.clone()));

        Self {
            profile_name,
            instance_id,
            data_dir,
            bin_dir,
            runtimes_dir,
            logs_dir,
            backups_dir,
            daemon_file,
            index_db_file,
            control_db_file,
            owner_lock_file,
            projects_dir: builtin_projects_dir,
            live_runtimes_dir,
            live_mirror_preset,
            live_projects_dir,
        }
    }

    /// Return the `<data_dir>/registry` root (holds `official/` + `custom/` children).
    pub fn registry_dir(&self) -> PathBuf {
        self.data_dir.join("registry")
    }

    /// Official Track-B sync state + assets (`registry.sync_official` → `registry/official/`).
    ///
    /// REG-01: kept separate from [`Self::custom_registry_dir`] so a custom refresh
    /// cannot freeze official anti-rollback / ETag state. Official keys never override
    /// custom-signed content (disagreements doc); isolation is by directory only.
    pub fn official_registry_dir(&self) -> PathBuf {
        wpmmcc_runtime_mgr::signed_registry::official_registry_dir(&self.registry_dir())
    }

    /// Custom signed Track-B refresh state + assets (`registry.refresh` → `registry/custom/`).
    pub fn custom_registry_dir(&self) -> PathBuf {
        wpmmcc_runtime_mgr::signed_registry::custom_registry_dir(&self.registry_dir())
    }

    /// Prefer custom overlay, then `official/`, then legacy flat `registry/<file>` (pre-migrate).
    pub fn resolve_registry_asset(&self, filename: &str) -> PathBuf {
        let custom = self.custom_registry_dir().join(filename);
        if custom.is_file() {
            return custom;
        }
        let official = self.official_registry_dir().join(filename);
        if official.is_file() {
            return official;
        }
        // Legacy flat layout until [`wpmmcc_runtime_mgr::signed_registry::migrate_legacy_flat_registry_into_official`].
        self.registry_dir().join(filename)
    }

    /// Directory used by synthesizers that load sibling Track-B files from one folder.
    pub fn effective_registry_dir(&self) -> PathBuf {
        let custom = self.custom_registry_dir();
        if custom.join("mirrors.json").is_file()
            || custom.join("capability-catalog.json").is_file()
            || custom.join("agent-adapters.json").is_file()
        {
            return custom;
        }
        let official = self.official_registry_dir();
        if official.join("mirrors.json").is_file()
            || official.join("capability-catalog.json").is_file()
            || official.join("agent-adapters.json").is_file()
        {
            return official;
        }
        // Pre-migration flat root (treated as official once migrate runs).
        self.registry_dir()
    }

    /// Return effective `mirrors.json` path (custom overlay wins when present).
    pub fn mirrors_override_path(&self) -> PathBuf {
        self.resolve_registry_asset("mirrors.json")
    }

    /// Return the active network mirror region preset (`"auto" | "china_mainland" | "global"`).
    pub fn effective_mirror_preset(&self) -> String {
        self.live_mirror_preset
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return the live default projects directory for *new* projects (may differ from builtin).
    pub fn effective_projects_dir(&self) -> PathBuf {
        self.live_projects_dir
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Persist a new default projects directory without relocating existing projects (T07 / A07).
    ///
    /// Only writes `projects-dir-override.json` and updates the live value. Never moves files,
    /// rewrites indexes, or touches remote Git remotes.
    pub fn set_default_projects_dir(&self, raw_dir: &str) -> Result<(PathBuf, PathBuf), String> {
        let trimmed = raw_dir.trim();
        if trimmed.is_empty() {
            return Err("默认项目目录不能为空".to_string());
        }
        let expanded = expand_user_path(trimmed);
        if !expanded.is_absolute() {
            return Err(format!(
                "默认项目目录必须是绝对路径（收到: {}）",
                expanded.display()
            ));
        }
        // Reject path traversal / empty components after normalization attempt.
        let clean = normalize_absolute_dir(&expanded)?;
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("创建 profile 数据目录失败: {e}"))?;
        // Create the *new* default root if missing so subsequent init can land there.
        fs::create_dir_all(&clean)
            .map_err(|e| format!("创建默认项目目录失败: {e}"))?;
        let previous = self.effective_projects_dir();
        let path = self.data_dir.join(PROJECTS_DIR_OVERRIDE_FILE);
        let payload = ProjectsDirOverride {
            default_projects_dir: clean.to_string_lossy().to_string(),
            updated_at: chrono_like_now(),
        };
        let opts = AtomicWriteOptions {
            mode: Some(0o600),
            inherit_existing_mode: false,
            symlink_policy: SymlinkPolicy::RejectSymlink,
            sync_all: true,
        };
        atomic_write_json_with_options(&path, &payload, &opts)
            .map_err(|e| format!("原子写入 projects-dir-override.json 失败: {e}"))?;
        let mut guard = self
            .live_projects_dir
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = clean.clone();
        Ok((previous, clean))
    }

    /// Atomically persist the active mirror region preset (`mirror-preset.json`) and update live state.
    pub fn set_mirror_preset(&self, raw_preset: &str) -> Result<String, String> {
        let normalized = wpmmcc_runtime_mgr::normalize_mirror_preset(raw_preset).to_string();
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("创建 profile 数据目录失败: {e}"))?;
        let path = self.data_dir.join(MIRROR_PRESET_FILE);
        let payload = MirrorPresetOverride {
            preset: normalized.clone(),
            updated_at: chrono_like_now(),
        };
        let opts = AtomicWriteOptions {
            mode: Some(0o600),
            inherit_existing_mode: false,
            symlink_policy: SymlinkPolicy::RejectSymlink,
            sync_all: true,
        };
        atomic_write_json_with_options(&path, &payload, &opts)
            .map_err(|e| format!("原子写入 mirror-preset.json 失败: {e}"))?;
        let mut guard = self
            .live_mirror_preset
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = normalized.clone();
        Ok(normalized)
    }

    /// Return the live effective runtimes directory, reflecting in-process storage migrations (`K26`).
    pub fn effective_runtimes_dir(&self) -> PathBuf {
        self.live_runtimes_dir
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return `true` when the user has configured an explicit storage override (`storage-override.json`).
    pub fn has_storage_override(&self) -> bool {
        self.data_dir.join(STORAGE_OVERRIDE_FILE).is_file()
    }

    /// Update the live effective runtimes directory shared across all cloned handles of this profile (`K26`).
    pub fn set_effective_runtimes_dir(&self, new_dir: PathBuf) {
        let mut guard = self
            .live_runtimes_dir
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = new_dir;
    }

    /// Cross-OS path to the managed `wpmmcc-dev-mcp` executable inside `bin_dir`.
    pub fn mcp_binary_path(&self) -> PathBuf {
        self.bin_dir
            .join(format!("wpmmcc-dev-mcp{}", std::env::consts::EXE_SUFFIX))
    }

    /// Cross-OS path to the managed `wpmmcc-dev` CLI executable inside `bin_dir`.
    pub fn cli_binary_path(&self) -> PathBuf {
        self.bin_dir
            .join(format!("wpmmcc-dev{}", std::env::consts::EXE_SUFFIX))
    }

    /// Stage bundled CLI & MCP sidecar binaries sitting alongside the running executable into `bin_dir`.
    pub fn stage_bundled_binaries(&self) -> Result<StagingOutcome, StagingError> {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("failed to resolve current executable path: {e}");
                return Err(StagingError {
                    summary: format!("wpmmcc-dev [resolve_current_exe]: {msg}"),
                    outcome: StagingOutcome::default(),
                    failures: vec![StagingFailure {
                        binary: "wpmmcc-dev".to_string(),
                        source_path: None,
                        dest_path: self.bin_dir.clone(),
                        step: "resolve_current_exe",
                        message: msg,
                    }],
                });
            }
        };
        let Some(exe_dir) = exe.parent() else {
            let msg = format!("current executable `{}` has no parent directory", exe.display());
            return Err(StagingError {
                summary: format!("wpmmcc-dev [resolve_current_exe]: {msg}"),
                outcome: StagingOutcome::default(),
                failures: vec![StagingFailure {
                    binary: "wpmmcc-dev".to_string(),
                    source_path: Some(exe),
                    dest_path: self.bin_dir.clone(),
                    step: "resolve_current_exe",
                    message: msg,
                }],
            });
        };
        self.stage_binaries_from_dir(exe_dir)
    }

    /// Stage CLI & MCP binaries (direct names or Tauri target-triple sidecars) from `source_dir` into `bin_dir`.
    pub fn stage_binaries_from_dir(&self, source_dir: &Path) -> Result<StagingOutcome, StagingError> {
        let mut outcome = StagingOutcome::default();
        if let Err(e) = fs::create_dir_all(&self.bin_dir) {
            let msg = format!(
                "failed to create sidecar bin dir `{}`: {e}",
                self.bin_dir.display()
            );
            return Err(StagingError {
                summary: format!("bin_dir [create_bin_dir]: {msg}"),
                outcome,
                failures: vec![StagingFailure {
                    binary: "bin_dir".to_string(),
                    source_path: Some(source_dir.to_path_buf()),
                    dest_path: self.bin_dir.clone(),
                    step: "create_bin_dir",
                    message: msg,
                }],
            });
        }
        let mut source_read_dir = match fs::read_dir(source_dir) {
            Ok(rd) => Some(rd),
            Err(e) => {
                let msg = format!(
                    "failed to read sidecar source dir `{}`: {e}",
                    source_dir.display()
                );
                return Err(StagingError {
                    summary: format!("source_dir [read_source_dir]: {msg}"),
                    outcome,
                    failures: vec![StagingFailure {
                        binary: "source_dir".to_string(),
                        source_path: Some(source_dir.to_path_buf()),
                        dest_path: self.bin_dir.clone(),
                        step: "read_source_dir",
                        message: msg,
                    }],
                });
            }
        };
        let suffix = std::env::consts::EXE_SUFFIX;
        let is_cargo_deps_dir = source_dir.file_name() == Some(std::ffi::OsStr::new("deps"));
        if is_cargo_deps_dir {
            // Never iterate Cargo's `target/*/deps` (which can hold hundreds of thousands of
            // artifacts); `deps/` only ever matches exact binary names via O(1) path probes.
            drop(source_read_dir.take());
        }
        let mut prefixed_candidates: Option<Vec<(String, PathBuf)>> = None;

        let mut failures = Vec::new();
        for (base_name, dest_path) in [
            ("wpmmcc-dev-mcp", self.mcp_binary_path()),
            ("wpmmcc-dev", self.cli_binary_path()),
        ] {
            let exact_name = format!("{base_name}{suffix}");
            let exact_path = source_dir.join(&exact_name);
            let exact_match = exact_path.is_file().then_some(exact_path);

            let chosen = exact_match.or_else(|| {
                if is_cargo_deps_dir {
                    return None;
                }
                let candidates = prefixed_candidates.get_or_insert_with(|| {
                    let mut found = Vec::new();
                    if let Some(rd) = source_read_dir.take() {
                        for entry in rd.flatten() {
                            let fname_os = entry.file_name();
                            let Some(fname) = fname_os.to_str() else {
                                continue;
                            };
                            // Filter by filename prefix BEFORE calling `is_file()` so unrelated
                            // entries in large directories are never `stat()`-ed.
                            if !fname.starts_with("wpmmcc-dev-") {
                                continue;
                            }
                            let path = entry.path();
                            if path.is_file() {
                                found.push((fname.to_string(), path));
                            }
                        }
                    }
                    found.sort_by(|a, b| a.0.cmp(&b.0));
                    found
                });
                let prefix = format!("{base_name}-");
                candidates.iter().find_map(|(fname, path)| {
                    if !fname.starts_with(&prefix) {
                        return None;
                    }
                    if !suffix.is_empty() && !fname.ends_with(suffix) {
                        return None;
                    }
                    // Ensure `wpmmcc-dev-` never accidentally matches `wpmmcc-dev-mcp*`
                    if base_name == "wpmmcc-dev" && fname.starts_with("wpmmcc-dev-mcp") {
                        return None;
                    }
                    // Skip Cargo's `*-<16hex>` hashed test-runner / artifact executables
                    if is_cargo_hashed_binary(fname, suffix) {
                        return None;
                    }
                    Some(path.clone())
                })
            });

            let Some(src) = chosen else {
                outcome.not_bundled.push(base_name.to_string());
                continue;
            };
            let src = src.as_path();
            let src_meta = match fs::metadata(src) {
                Ok(m) => m,
                Err(e) => {
                    failures.push(StagingFailure {
                        binary: base_name.to_string(),
                        source_path: Some(src.to_path_buf()),
                        dest_path: dest_path.clone(),
                        step: "stat_source",
                        message: format!("failed to stat source `{}`: {e}", src.display()),
                    });
                    continue;
                }
            };
            match fs::symlink_metadata(&dest_path) {
                Ok(dst_meta) => {
                    if dst_meta.is_dir() {
                        failures.push(StagingFailure {
                            binary: base_name.to_string(),
                            source_path: Some(src.to_path_buf()),
                            dest_path: dest_path.clone(),
                            step: "inspect_dest",
                            message: format!(
                                "destination `{}` is a directory, expected regular file",
                                dest_path.display()
                            ),
                        });
                        continue;
                    }
                    let src_hash = match blake3_file(src) {
                        Ok(h) => h,
                        Err(e) => {
                            failures.push(StagingFailure {
                                binary: base_name.to_string(),
                                source_path: Some(src.to_path_buf()),
                                dest_path: dest_path.clone(),
                                step: "hash_source",
                                message: format!(
                                    "failed to hash source `{}`: {e}",
                                    src.display()
                                ),
                            });
                            continue;
                        }
                    };
                    let up_to_date = dst_meta.is_file()
                        && dst_meta.len() == src_meta.len()
                        && matches!(blake3_file(&dest_path), Ok(dst_hash) if dst_hash == src_hash);
                    if up_to_date {
                        if let Some(name) = dest_path.file_name().and_then(|s| s.to_str()) {
                            outcome.up_to_date.push(name.to_string());
                        }
                        continue;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    failures.push(StagingFailure {
                        binary: base_name.to_string(),
                        source_path: Some(src.to_path_buf()),
                        dest_path: dest_path.clone(),
                        step: "inspect_dest",
                        message: format!(
                            "failed to inspect destination `{}`: {e}",
                            dest_path.display()
                        ),
                    });
                    continue;
                }
            }

            let tmp = dest_path.with_extension("stage.tmp");
            if let Err(e) = fs::copy(src, &tmp) {
                let _ = fs::remove_file(&tmp);
                failures.push(StagingFailure {
                    binary: base_name.to_string(),
                    source_path: Some(src.to_path_buf()),
                    dest_path: dest_path.clone(),
                    step: "copy_temp",
                    message: format!(
                        "failed to copy `{}` to temp `{}`: {e}",
                        src.display(),
                        tmp.display()
                    ),
                });
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)) {
                    let _ = fs::remove_file(&tmp);
                    failures.push(StagingFailure {
                        binary: base_name.to_string(),
                        source_path: Some(src.to_path_buf()),
                        dest_path: dest_path.clone(),
                        step: "set_permissions",
                        message: format!(
                            "failed to chmod 0755 on temp `{}`: {e}",
                            tmp.display()
                        ),
                    });
                    continue;
                }
            }
            let mut rename_res = fs::rename(&tmp, &dest_path);
            for _ in 0..2 {
                match &rename_res {
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                        rename_res = fs::rename(&tmp, &dest_path);
                    }
                    _ => break,
                }
            }
            match rename_res {
                Ok(()) => {
                    if let Some(name) = dest_path.file_name().and_then(|s| s.to_str()) {
                        outcome.staged.push(name.to_string());
                    }
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    failures.push(StagingFailure {
                        binary: base_name.to_string(),
                        source_path: Some(src.to_path_buf()),
                        dest_path: dest_path.clone(),
                        step: "rename_dest",
                        message: format!(
                            "failed to rename `{}` -> `{}`: {e}",
                            tmp.display(),
                            dest_path.display()
                        ),
                    });
                }
            }
        }
        if failures.is_empty() {
            Ok(outcome)
        } else {
            let summary = failures
                .iter()
                .map(|f| format!("{} [{}]: {}", f.binary, f.step, f.message))
                .collect::<Vec<_>>()
                .join("; ");
            Err(StagingError {
                summary,
                outcome,
                failures,
            })
        }
    }

    /// Ensure runtime directories exist on disk when needed.
    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        let runtimes_dir = self.effective_runtimes_dir();
        for dir in [
            &self.data_dir,
            &self.bin_dir,
            &runtimes_dir,
            &self.logs_dir,
            &self.backups_dir,
            &self.memberships_root(),
        ] {
            fs::create_dir_all(dir)?;
        }
        // REG-01: create official/ + custom/ and adopt legacy flat registry assets once.
        let registry_root = self.registry_dir();
        if let Err(e) =
            wpmmcc_runtime_mgr::signed_registry::ensure_registry_namespace_layout(&registry_root)
        {
            return Err(std::io::Error::other(e.to_string()));
        }
        // Always ensure the active (or default local) membership tree exists.
        let key = self.read_active_membership_key();
        self.ensure_membership_dirs(&key)?;
        // One-shot migration: root-level cloud-session → memberships/local.
        self.migrate_legacy_cloud_session_if_needed()?;
        Ok(())
    }

    /// Root directory that holds per-account membership homes under the app data dir.
    pub fn memberships_root(&self) -> PathBuf {
        self.data_dir.join("memberships")
    }

    /// Absolute path to a single membership home (`memberships/<key>`).
    pub fn membership_home(&self, key: &str) -> PathBuf {
        self.memberships_root().join(sanitize_membership_key(key))
    }

    /// Agent plugin staging directory for a membership.
    pub fn membership_plugins_dir(&self, key: &str) -> PathBuf {
        self.membership_home(key).join("plugins")
    }

    /// Adapter/config backup directory scoped to a membership.
    pub fn membership_backups_dir(&self, key: &str) -> PathBuf {
        self.membership_home(key).join("backups")
    }

    /// Cloud session meta file for a membership.
    pub fn membership_cloud_session_path(&self, key: &str) -> PathBuf {
        self.membership_home(key).join("cloud-session.json")
    }

    /// Ensure membership home + plugins + backups exist.
    pub fn ensure_membership_dirs(&self, key: &str) -> std::io::Result<()> {
        let home = self.membership_home(key);
        fs::create_dir_all(home.join("plugins"))?;
        fs::create_dir_all(home.join("backups"))?;
        Ok(())
    }

    /// Read the active membership key (defaults to `local`).
    pub fn read_active_membership_key(&self) -> String {
        let path = self.data_dir.join(ACTIVE_MEMBERSHIP_FILE);
        let Ok(raw) = fs::read_to_string(&path) else {
            return LOCAL_MEMBERSHIP_KEY.to_string();
        };
        let Ok(parsed) = serde_json::from_str::<ActiveMembershipFile>(&raw) else {
            return LOCAL_MEMBERSHIP_KEY.to_string();
        };
        let key = sanitize_membership_key(parsed.key.trim());
        if key.is_empty() {
            LOCAL_MEMBERSHIP_KEY.to_string()
        } else {
            key
        }
    }

    /// Persist the active membership pointer and ensure its directories exist.
    pub fn set_active_membership_key(&self, key: &str) -> std::io::Result<String> {
        let clean = sanitize_membership_key(key);
        let key = if clean.is_empty() {
            LOCAL_MEMBERSHIP_KEY.to_string()
        } else {
            clean
        };
        self.ensure_membership_dirs(&key)?;
        let payload = ActiveMembershipFile {
            key: key.clone(),
            updated_at: chrono_like_now(),
        };
        let path = self.data_dir.join(ACTIVE_MEMBERSHIP_FILE);
        let atomic_opts = AtomicWriteOptions {
            mode: Some(0o600),
            inherit_existing_mode: false,
            symlink_policy: SymlinkPolicy::RejectSymlink,
            sync_all: true,
        };
        atomic_write_json_with_options(&path, &payload, &atomic_opts)
            .map_err(|e| std::io::Error::other(format!("写入 active-membership.json 失败: {e}")))?;
        Ok(key)
    }

    /// Move legacy root `cloud-session.json` into `memberships/local/` once.
    fn migrate_legacy_cloud_session_if_needed(&self) -> std::io::Result<()> {
        let legacy = self.data_dir.join("cloud-session.json");
        if !legacy.is_file() {
            return Ok(());
        }
        let local_home = self.membership_home(LOCAL_MEMBERSHIP_KEY);
        fs::create_dir_all(&local_home)?;
        let dest = local_home.join("cloud-session.json");
        if !dest.exists() {
            fs::rename(&legacy, &dest)?;
        } else {
            // Keep the newer membership copy; drop the legacy duplicate.
            let _ = fs::remove_file(&legacy);
        }
        let _ = self.set_active_membership_key(LOCAL_MEMBERSHIP_KEY);
        Ok(())
    }

    /// Derive a stable filesystem membership key from a cloud `user_id`.
    pub fn membership_key_for_user_id(user_id: &str) -> String {
        let clean = sanitize_membership_key(user_id);
        if clean.is_empty() {
            LOCAL_MEMBERSHIP_KEY.to_string()
        } else if clean.starts_with("u_") {
            clean
        } else {
            format!("u_{clean}")
        }
    }

    /// Persist a migrated runtimes storage directory outside the default home path (e.g. off Windows C:).
    pub fn migrate_storage_dir(&self, target_root: &Path) -> Result<StorageMigrationReport, String> {
        self.migrate_storage_dir_with_running_services(target_root, false)
    }

    /// Persist a migrated runtimes storage directory, preserving in-tree relative symlinks,
    /// atomically updating `storage-override.json` and the live in-process `effective_runtimes_dir()` (`K26`).
    pub fn migrate_storage_dir_with_running_services(
        &self,
        target_root: &Path,
        has_running_services: bool,
    ) -> Result<StorageMigrationReport, String> {
        if !target_root.is_absolute() {
            return Err("目标迁移路径必须是绝对路径".to_string());
        }
        fs::create_dir_all(target_root).map_err(|e| format!("创建目标目录失败: {e}"))?;
        let canon_target = fs::canonicalize(target_root)
            .map_err(|e| format!("解析目标路径失败: {e}"))?;
        let new_runtimes = canon_target.join("runtimes");
        let new_models = canon_target.join("models");

        let current_runtimes = self.effective_runtimes_dir();
        let canon_prev_opt = if current_runtimes.exists() {
            let canon_prev = fs::canonicalize(&current_runtimes)
                .map_err(|e| format!("解析原存储目录失败: {e}"))?;
            if canon_prev == canon_target
                || canon_prev == new_runtimes
                || new_runtimes.starts_with(&canon_prev)
                || canon_prev.starts_with(&new_runtimes)
            {
                return Err("目标迁移路径不能与当前 runtimes 目录重叠或嵌套".to_string());
            }
            Some(canon_prev)
        } else {
            None
        };

        let prev_str = current_runtimes.to_string_lossy().to_string();
        let mut migrated_files = 0u32;
        let mut migrated_bytes = 0u64;
        let mut skipped_symlinks = 0u32;

        fs::create_dir_all(&new_runtimes).map_err(|e| format!("创建目标 runtimes 失败: {e}"))?;
        fs::create_dir_all(&new_models).map_err(|e| format!("创建目标 models 失败: {e}"))?;

        if let Some(ref canon_prev) = canon_prev_opt
            && current_runtimes.is_dir()
        {
            copy_dir_recursive(
                canon_prev,
                canon_prev,
                &new_runtimes,
                &mut migrated_files,
                &mut migrated_bytes,
                &mut skipped_symlinks,
            )?;
        }

        fs::create_dir_all(&self.data_dir).map_err(|e| format!("创建配置目录失败: {e}"))?;
        let override_path = self.data_dir.join(STORAGE_OVERRIDE_FILE);
        let payload = StorageOverride {
            runtimes_dir: new_runtimes.to_string_lossy().to_string(),
            models_cache_dir: new_models.to_string_lossy().to_string(),
        };
        let atomic_opts = AtomicWriteOptions {
            mode: Some(0o600),
            inherit_existing_mode: false,
            symlink_policy: SymlinkPolicy::RejectSymlink,
            sync_all: true,
        };
        atomic_write_json_with_options(&override_path, &payload, &atomic_opts)
            .map_err(|e| format!("原子写入存储重定向配置失败: {e}"))?;

        self.set_effective_runtimes_dir(new_runtimes);

        let cleanup_hint = if skipped_symlinks > 0 {
            Some(format!(
                "旧运行时目录保留在 `{prev_str}`（已安全复制未删除，跳过 {skipped_symlinks} 个指向目录树外的符号链接）；确认新目录运行正常后可手动清理旧目录以释放磁盘空间。"
            ))
        } else {
            Some(format!(
                "旧运行时目录保留在 `{prev_str}`（已安全复制未删除）；确认新目录运行正常后可手动清理旧目录以释放磁盘空间。"
            ))
        };

        Ok(StorageMigrationReport {
            previous_dir: prev_str,
            new_runtimes_dir: payload.runtimes_dir,
            migrated_files,
            migrated_kb: migrated_bytes.div_ceil(1024).min(u32::MAX as u64) as u32,
            config_path: override_path.to_string_lossy().to_string(),
            cleanup_hint,
            restart_recommended: has_running_services,
            skipped_symlinks,
        })
    }

    /// Convert to serializable runtime descriptor exposed to the UI and CLI.
    pub fn to_runtime_info(&self) -> ProfileRuntimeInfo {
        self.to_runtime_info_with_membership(&self.read_active_membership_key())
    }

    /// Runtime descriptor with an explicit active membership key (used by CommandBus).
    pub fn to_runtime_info_with_membership(&self, membership_key: &str) -> ProfileRuntimeInfo {
        let runtimes_dir = self.effective_runtimes_dir();
        let key = {
            let clean = sanitize_membership_key(membership_key);
            if clean.is_empty() {
                LOCAL_MEMBERSHIP_KEY.to_string()
            } else {
                clean
            }
        };
        let membership_dir = self.membership_home(&key);
        let plugins_dir = self.membership_plugins_dir(&key);
        ProfileRuntimeInfo {
            profile_name: self.profile_name.clone(),
            instance_id: self.instance_id.clone(),
            data_dir: self.data_dir.to_string_lossy().to_string(),
            bin_dir: self.bin_dir.to_string_lossy().to_string(),
            runtimes_dir: runtimes_dir.to_string_lossy().to_string(),
            logs_dir: self.logs_dir.to_string_lossy().to_string(),
            daemon_file: self.daemon_file.to_string_lossy().to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            default_projects_dir: self.effective_projects_dir().to_string_lossy().to_string(),
            membership_key: key,
            membership_dir: membership_dir.to_string_lossy().to_string(),
            plugins_dir: plugins_dir.to_string_lossy().to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveMembershipFile {
    key: String,
    #[serde(default)]
    updated_at: String,
}

fn sanitize_membership_key(raw: &str) -> String {
    let filtered: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    filtered.chars().take(80).collect()
}

fn chrono_like_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

fn read_storage_override(data_dir: &Path) -> Option<PathBuf> {
    let raw = fs::read_to_string(data_dir.join(STORAGE_OVERRIDE_FILE)).ok()?;
    let parsed: StorageOverride = serde_json::from_str(&raw).ok()?;
    let trimmed = parsed.runtimes_dir.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn read_mirror_preset_override(data_dir: &Path) -> String {
    let Ok(raw) = fs::read_to_string(data_dir.join(MIRROR_PRESET_FILE)) else {
        return "auto".to_string();
    };
    let Ok(parsed) = serde_json::from_str::<MirrorPresetOverride>(&raw) else {
        return "auto".to_string();
    };
    wpmmcc_runtime_mgr::normalize_mirror_preset(&parsed.preset).to_string()
}

fn read_projects_dir_override(data_dir: &Path) -> Option<PathBuf> {
    let raw = fs::read_to_string(data_dir.join(PROJECTS_DIR_OVERRIDE_FILE)).ok()?;
    let parsed: ProjectsDirOverride = serde_json::from_str(&raw).ok()?;
    let trimmed = parsed.default_projects_dir.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn expand_user_path(raw: &str) -> PathBuf {
    if raw == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        return home.join(rest);
    }
    PathBuf::from(raw)
}

fn normalize_absolute_dir(path: &Path) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return Err("默认项目目录包含非法的 `..` 路径段".to_string());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if !out.is_absolute() {
        return Err(format!(
            "默认项目目录必须是绝对路径（收到: {}）",
            out.display()
        ));
    }
    Ok(out)
}

fn is_in_tree_relative_symlink(
    src_root_canon: &Path,
    link_path: &Path,
    link_target: &Path,
) -> bool {
    if link_target.is_absolute() {
        return false;
    }
    let Some(link_parent) = link_path.parent() else {
        return false;
    };
    let Ok(parent_rel) = link_parent.strip_prefix(src_root_canon) else {
        return false;
    };
    let mut depth: Vec<std::ffi::OsString> = Vec::new();
    for comp in parent_rel.components() {
        if let Component::Normal(seg) = comp {
            depth.push(seg.to_os_string());
        }
    }
    for comp in link_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => depth.push(seg.to_os_string()),
            Component::ParentDir => {
                if depth.pop().is_none() {
                    return false;
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    let joined = link_parent.join(link_target);
    if let Ok(canon_resolved) = fs::canonicalize(&joined)
        && !canon_resolved.starts_with(src_root_canon)
    {
        return false;
    }
    true
}

fn copy_dir_recursive(
    src_root_canon: &Path,
    src: &Path,
    dst: &Path,
    files: &mut u32,
    bytes: &mut u64,
    skipped_symlinks: &mut u32,
) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("创建目录 {} 失败: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("读取目录 {} 失败: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&path)
                .map_err(|e| format!("读取符号链接 {} 失败: {e}", path.display()))?;
            if is_in_tree_relative_symlink(src_root_canon, &path, &link_target) {
                if target.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&target);
                }
                #[cfg(unix)]
                {
                    std::os::unix::fs::symlink(&link_target, &target).map_err(|e| {
                        format!(
                            "保留内部符号链接 {} -> {} 失败: {e}",
                            target.display(),
                            link_target.display()
                        )
                    })?;
                    *files = files.saturating_add(1);
                }
                #[cfg(windows)]
                {
                    let is_dir_link = fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false);
                    let res = if is_dir_link {
                        std::os::windows::fs::symlink_dir(&link_target, &target)
                    } else {
                        std::os::windows::fs::symlink_file(&link_target, &target)
                    };
                    if res.is_ok() {
                        *files = files.saturating_add(1);
                    } else {
                        *skipped_symlinks = skipped_symlinks.saturating_add(1);
                    }
                }
            } else {
                *skipped_symlinks = skipped_symlinks.saturating_add(1);
            }
            continue;
        }
        if meta.is_dir() {
            copy_dir_recursive(src_root_canon, &path, &target, files, bytes, skipped_symlinks)?;
        } else if meta.is_file() {
            fs::copy(&path, &target).map_err(|e| format!("复制 {} 失败: {e}", path.display()))?;
            *files = files.saturating_add(1);
            *bytes = bytes.saturating_add(meta.len());
        }
    }
    Ok(())
}

fn blake3_file(path: &Path) -> std::io::Result<blake3::Hash> {
    use std::io::Read;

    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn sanitize_profile(profile: Option<&str>) -> Option<String> {
    let raw = profile?.trim();
    if raw.is_empty() {
        return None;
    }
    let filtered: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if filtered.is_empty() {
        None
    } else {
        Some(filtered)
    }
}

fn is_cargo_hashed_binary(fname: &str, suffix: &str) -> bool {
    let stem = if !suffix.is_empty() {
        fname.strip_suffix(suffix).unwrap_or(fname)
    } else {
        fname
    };
    let Some((_, tail)) = stem.rsplit_once('-') else {
        return false;
    };
    tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_01_official_and_custom_registry_dirs_are_separated() {
        let home = std::env::temp_dir().join(format!(
            "wpmmcc-reg01-prof-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let cfg = ProfileConfig::resolve_with_home(&home, Some("reg01"));
        cfg.ensure_dirs().unwrap();

        assert_eq!(
            cfg.official_registry_dir(),
            cfg.registry_dir().join("official")
        );
        assert_eq!(
            cfg.custom_registry_dir(),
            cfg.registry_dir().join("custom")
        );
        assert_ne!(cfg.official_registry_dir(), cfg.custom_registry_dir());
        assert!(cfg.official_registry_dir().is_dir());
        assert!(cfg.custom_registry_dir().is_dir());

        // Without assets, resolve still points at official path (create-on-write).
        assert_eq!(
            cfg.resolve_registry_asset("mirrors.json"),
            cfg.registry_dir().join("mirrors.json") // flat fallback until official file exists
        );

        // Official asset resolves under official/.
        let official_mirrors = cfg.official_registry_dir().join("mirrors.json");
        fs::write(&official_mirrors, b"{\"schema_version\":\"2.0\",\"catalog\":[]}\n").unwrap();
        assert_eq!(cfg.resolve_registry_asset("mirrors.json"), official_mirrors);
        assert_eq!(cfg.effective_registry_dir(), cfg.official_registry_dir());

        // Custom overlay wins when present.
        let custom_mirrors = cfg.custom_registry_dir().join("mirrors.json");
        fs::write(&custom_mirrors, b"{\"schema_version\":\"2.0\",\"catalog\":[]}\n").unwrap();
        assert_eq!(cfg.resolve_registry_asset("mirrors.json"), custom_mirrors);
        assert_eq!(cfg.effective_registry_dir(), cfg.custom_registry_dir());
        assert_eq!(cfg.mirrors_override_path(), custom_mirrors);

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn reg_01_ensure_dirs_migrates_flat_registry_into_official() {
        let home = std::env::temp_dir().join(format!(
            "wpmmcc-reg01-mig-prof-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let cfg = ProfileConfig::resolve_with_home(&home, Some("reg01mig"));
        // Seed legacy flat before ensure_dirs.
        fs::create_dir_all(cfg.registry_dir()).unwrap();
        fs::write(
            cfg.registry_dir().join("mirrors.json"),
            b"{\"schema_version\":\"2.0\",\"flat\":true}\n",
        )
        .unwrap();
        fs::create_dir_all(cfg.custom_registry_dir()).unwrap();
        fs::write(
            cfg.custom_registry_dir().join("mirrors.json"),
            b"{\"schema_version\":\"2.0\",\"custom\":true}\n",
        )
        .unwrap();

        cfg.ensure_dirs().unwrap();
        assert!(cfg.official_registry_dir().join("mirrors.json").is_file());
        assert!(!cfg.registry_dir().join("mirrors.json").is_file());
        assert_eq!(
            fs::read_to_string(cfg.custom_registry_dir().join("mirrors.json")).unwrap(),
            "{\"schema_version\":\"2.0\",\"custom\":true}\n"
        );
        // resolve prefers custom overlay.
        assert_eq!(
            cfg.resolve_registry_asset("mirrors.json"),
            cfg.custom_registry_dir().join("mirrors.json")
        );

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn membership_dirs_isolate_accounts_under_app_data() {
        let home = std::env::temp_dir().join(format!(
            "wpmmcc-membership-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let cfg = ProfileConfig::resolve_with_home(&home, Some("acctiso"));
        cfg.ensure_dirs().unwrap();

        // Legacy root session migrates into memberships/local.
        let legacy = cfg.data_dir.join("cloud-session.json");
        fs::write(&legacy, r#"{"api_base_url":"http://127.0.0.1:8787","email":"a@example.com","updated_at":"t"}"#)
            .unwrap();
        cfg.ensure_dirs().unwrap();
        assert!(!legacy.exists());
        assert!(cfg.membership_cloud_session_path(LOCAL_MEMBERSHIP_KEY).is_file());

        let user_key = ProfileConfig::membership_key_for_user_id("usr_abc-123");
        assert_eq!(user_key, "u_usr_abc-123");
        let activated = cfg.set_active_membership_key(&user_key).unwrap();
        assert_eq!(activated, user_key);
        assert_eq!(cfg.read_active_membership_key(), user_key);
        assert!(cfg.membership_plugins_dir(&user_key).is_dir());
        assert!(cfg.membership_backups_dir(&user_key).is_dir());

        let info = cfg.to_runtime_info_with_membership(&user_key);
        assert_eq!(info.membership_key, user_key);
        assert!(info.membership_dir.contains("memberships"));
        assert!(info.plugins_dir.ends_with("plugins"));

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn migrate_storage_dir_copies_runtimes_and_persists_override() {
        let home = std::env::temp_dir().join(format!(
            "wpmmcc-prof-mig-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let target = home.join("external-drive");
        let prof_home = home.join("user-home");

        let cfg = ProfileConfig::resolve_with_home(&prof_home, Some("migtest"));
        cfg.ensure_dirs().unwrap();
        let sample_bin = cfg.runtimes_dir.join("uv").join("0.5.0").join("uv");
        fs::create_dir_all(sample_bin.parent().unwrap()).unwrap();
        fs::write(&sample_bin, b"dummy-uv-binary").unwrap();

        let report = cfg.migrate_storage_dir(&target).unwrap();
        assert_eq!(report.migrated_files, 1);
        assert!(PathBuf::from(&report.new_runtimes_dir).join("uv/0.5.0/uv").is_file());

        let reloaded = ProfileConfig::resolve_with_home(&prof_home, Some("migtest"));
        assert_eq!(
            reloaded.runtimes_dir,
            PathBuf::from(&report.new_runtimes_dir)
        );
        // K26: live effective_runtimes_dir updates immediately on existing ProfileConfig clones!
        assert_eq!(
            cfg.effective_runtimes_dir(),
            PathBuf::from(&report.new_runtimes_dir)
        );
        assert_eq!(
            cfg.to_runtime_info().runtimes_dir,
            report.new_runtimes_dir
        );

        let _ = fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn k26_migrate_storage_preserves_in_tree_relative_symlinks_and_counts_out_of_tree_skipped() {
        let home = std::env::temp_dir().join(format!(
            "wpmmcc-prof-k26-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let prof_home = home.join("home");
        let target = home.join("ext");
        let outside_file = home.join("outside.txt");
        fs::create_dir_all(&prof_home).unwrap();
        fs::write(&outside_file, b"outside").unwrap();

        let cfg = ProfileConfig::resolve_with_home(&prof_home, Some("k26sym"));
        let cloned = cfg.clone();
        cfg.ensure_dirs().unwrap();

        let bin_dir = cfg.effective_runtimes_dir().join("node/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("node-real"), b"node-bin").unwrap();
        std::os::unix::fs::symlink("node-real", bin_dir.join("node")).unwrap();
        std::os::unix::fs::symlink(&outside_file, bin_dir.join("escape-abs")).unwrap();
        std::os::unix::fs::symlink("../../../../../outside.txt", bin_dir.join("escape-rel")).unwrap();

        let report = cfg
            .migrate_storage_dir_with_running_services(&target, true)
            .unwrap();
        assert_eq!(report.skipped_symlinks, 2);
        assert!(report.restart_recommended);
        assert!(report.cleanup_hint.as_deref().unwrap_or("").contains("跳过 2"));

        let new_rt = PathBuf::from(&report.new_runtimes_dir);
        assert_eq!(cloned.effective_runtimes_dir(), new_rt);
        assert_eq!(cloned.to_runtime_info().runtimes_dir, report.new_runtimes_dir);

        let migrated_link = new_rt.join("node/bin/node");
        assert!(fs::symlink_metadata(&migrated_link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_link(&migrated_link).unwrap(), PathBuf::from("node-real"));
        assert!(!new_rt.join("node/bin/escape-abs").exists());
        assert!(!new_rt.join("node/bin/escape-rel").exists());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn stages_sidecar_binaries_and_resolves_default_projects_dir() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-prof-stage-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let src = root.join("bundle");
        fs::create_dir_all(&src).unwrap();

        let suffix = std::env::consts::EXE_SUFFIX;
        let cli_sidecar = src.join(format!("wpmmcc-dev-x86_64-pc-target{suffix}"));
        let mcp_sidecar = src.join(format!("wpmmcc-dev-mcp-x86_64-pc-target{suffix}"));
        fs::write(&cli_sidecar, b"cli-payload-bytes").unwrap();
        fs::write(&mcp_sidecar, b"mcp-payload-bytes-longer").unwrap();

        let cfg = ProfileConfig::resolve_with_home(&home, Some("beta0"));
        assert_eq!(cfg.projects_dir, home.join("wpmmcc-projects-beta0"));
        assert_eq!(cfg.index_db_file, cfg.data_dir.join("index.sqlite"));
        assert_eq!(cfg.control_db_file, cfg.data_dir.join("control.sqlite"));
        assert_eq!(cfg.owner_lock_file, cfg.data_dir.join("owner.lock"));
        let info = cfg.to_runtime_info();
        assert_eq!(
            info.default_projects_dir,
            home.join("wpmmcc-projects-beta0").to_string_lossy()
        );

        let staged = cfg.stage_binaries_from_dir(&src).unwrap();
        assert_eq!(staged.staged.len(), 2);
        assert_eq!(fs::read(cfg.cli_binary_path()).unwrap(), b"cli-payload-bytes");
        assert_eq!(
            fs::read(cfg.mcp_binary_path()).unwrap(),
            b"mcp-payload-bytes-longer"
        );

        // Second run is idempotent when content BLAKE3 matches
        let second = cfg.stage_binaries_from_dir(&src).unwrap();
        assert!(second.is_empty());
        assert_eq!(second.up_to_date.len(), 2);

        // Same-length content mutation MUST be detected by BLAKE3 and re-staged
        let replacement = b"cli-payload-V2000";
        assert_eq!(replacement.len(), b"cli-payload-bytes".len());
        fs::write(&cli_sidecar, replacement).unwrap();
        let restaged = cfg.stage_binaries_from_dir(&src).unwrap();
        assert_eq!(restaged.staged.len(), 1);
        assert_eq!(restaged.up_to_date.len(), 1);
        assert_eq!(fs::read(cfg.cli_binary_path()).unwrap(), replacement);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn m05_stage_binaries_reports_directory_collision_and_readonly_dest_with_path_and_cause() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-m05-fail-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home_fail = root.join("home_fail");
        let home_noop = root.join("home_noop");
        let src_both = root.join("bundle_both");
        let src_empty = root.join("bundle_empty");
        fs::create_dir_all(&src_both).unwrap();
        fs::create_dir_all(&src_empty).unwrap();

        let suffix = std::env::consts::EXE_SUFFIX;
        let cli_sidecar = src_both.join(format!("wpmmcc-dev-x86_64-pc-target{suffix}"));
        let mcp_sidecar = src_both.join(format!("wpmmcc-dev-mcp-x86_64-pc-target{suffix}"));
        fs::write(&cli_sidecar, b"cli-payload-bytes").unwrap();
        fs::write(&mcp_sidecar, b"mcp-payload-bytes").unwrap();

        let cfg_fail = ProfileConfig::resolve_with_home(&home_fail, Some("m05fail"));
        let cfg_noop = ProfileConfig::resolve_with_home(&home_noop, Some("m05noop"));

        // Case A: Create a directory at mcp_binary_path() to trigger a staging collision.
        fs::create_dir_all(cfg_fail.mcp_binary_path()).unwrap();
        let sentinel = cfg_fail.mcp_binary_path().join("keep.txt");
        fs::write(&sentinel, b"important").unwrap();

        let err = cfg_fail.stage_binaries_from_dir(&src_both).unwrap_err();
        assert_eq!(err.failures.len(), 1);
        assert_eq!(err.failures[0].binary, "wpmmcc-dev-mcp");
        assert_eq!(err.failures[0].step, "inspect_dest");
        assert_eq!(err.failures[0].dest_path, cfg_fail.mcp_binary_path());
        assert!(
            err.failures[0].message.contains("directory"),
            "msg={}",
            err.failures[0].message
        );
        assert_eq!(fs::read(&sentinel).unwrap(), b"important");
        assert_eq!(err.outcome.staged.len(), 1);
        assert_eq!(fs::read(cfg_fail.cli_binary_path()).unwrap(), b"cli-payload-bytes");

        // Case B: Missing source_dir returns read_source_dir failure
        let missing_err = cfg_noop
            .stage_binaries_from_dir(&root.join("does-not-exist"))
            .unwrap_err();
        assert_eq!(missing_err.failures[0].step, "read_source_dir");

        // Case C: Empty readable source_dir returns Ok with not_bundled
        let noop_ok = cfg_noop.stage_binaries_from_dir(&src_empty).unwrap();
        assert!(noop_ok.staged.is_empty());
        assert_eq!(noop_ok.not_bundled.len(), 2);

        // Case D (Unix): Read-only bin_dir returns copy_temp permission failure with path & OS cause
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cfg_ro = ProfileConfig::resolve_with_home(&root.join("home_ro"), Some("m05ro"));
            fs::create_dir_all(&cfg_ro.bin_dir).unwrap();
            fs::set_permissions(&cfg_ro.bin_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let ro_err = cfg_ro.stage_binaries_from_dir(&src_both).unwrap_err();
            let _ = fs::set_permissions(&cfg_ro.bin_dir, fs::Permissions::from_mode(0o755));
            assert!(!ro_err.failures.is_empty());
            assert_eq!(ro_err.failures[0].step, "copy_temp");
            assert!(
                ro_err.failures[0].message.contains("Permission denied")
                    || ro_err.failures[0].message.to_lowercase().contains("permission"),
                "ro msg={}",
                ro_err.failures[0].message
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stage_binaries_skips_cargo_deps_and_hashed_test_executables_while_keeping_sidecars() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-profile-deps-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let suffix = std::env::consts::EXE_SUFFIX;

        // 1. Source dir named `deps` with hashed Cargo binaries MUST be skipped (neither staged nor errored)
        let deps_dir = root.join("target/debug/deps");
        fs::create_dir_all(&deps_dir).unwrap();
        fs::write(
            deps_dir.join(format!("wpmmcc-dev-0123456789abcdef{suffix}")),
            b"hashed-cli-runner",
        )
        .unwrap();
        fs::write(
            deps_dir.join(format!("wpmmcc-dev-mcp-fedcba9876543210{suffix}")),
            b"hashed-mcp-runner",
        )
        .unwrap();

        let cfg_deps = ProfileConfig::resolve_with_home(&root.join("home_deps"), Some("deps-skip"));
        let deps_out = cfg_deps.stage_binaries_from_dir(&deps_dir).unwrap();
        assert!(deps_out.staged.is_empty(), "deps/ prefix binaries must not be staged: {deps_out:?}");
        assert_eq!(deps_out.not_bundled.len(), 2);
        assert!(!cfg_deps.cli_binary_path().exists());
        assert!(!cfg_deps.mcp_binary_path().exists());

        // 2. Non-deps bundle dir containing both hashed Cargo binaries and real target-triple sidecars:
        //    hashed Cargo binaries are skipped, while target-triple sidecars ARE staged.
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).unwrap();
        fs::write(
            bundle_dir.join(format!("wpmmcc-dev-0123456789abcdef{suffix}")),
            b"hashed-cli-runner",
        )
        .unwrap();
        fs::write(
            bundle_dir.join(format!("wpmmcc-dev-mcp-fedcba9876543210{suffix}")),
            b"hashed-mcp-runner",
        )
        .unwrap();
        fs::write(
            bundle_dir.join(format!("wpmmcc-dev-x86_64-pc-target{suffix}")),
            b"real-cli-sidecar",
        )
        .unwrap();
        fs::write(
            bundle_dir.join(format!("wpmmcc-dev-mcp-x86_64-pc-target{suffix}")),
            b"real-mcp-sidecar",
        )
        .unwrap();

        let cfg_bundle =
            ProfileConfig::resolve_with_home(&root.join("home_bundle"), Some("bundle-ok"));
        let bundle_out = cfg_bundle.stage_binaries_from_dir(&bundle_dir).unwrap();
        assert_eq!(bundle_out.staged.len(), 2);
        assert_eq!(
            fs::read(cfg_bundle.cli_binary_path()).unwrap(),
            b"real-cli-sidecar"
        );
        assert_eq!(
            fs::read(cfg_bundle.mcp_binary_path()).unwrap(),
            b"real-mcp-sidecar"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stage_binaries_o1_exact_probe_and_deps_skips_directory_iteration() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-profile-o1-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let suffix = std::env::consts::EXE_SUFFIX;

        // 1. Inside `deps/`, exact binary names are staged via O(1) probe while hashed/unrelated
        //    entries do not trigger scanning or staging.
        let deps_dir = root.join("target/debug/deps");
        fs::create_dir_all(&deps_dir).unwrap();
        for i in 0..200 {
            fs::write(deps_dir.join(format!("unrelated_crate_{i:04}.rlib")), b"x").unwrap();
        }
        fs::write(
            deps_dir.join(format!("wpmmcc-dev-0123456789abcdef{suffix}")),
            b"hashed-cli",
        )
        .unwrap();
        fs::write(
            deps_dir.join(format!("wpmmcc-dev-mcp{suffix}")),
            b"exact-mcp-in-deps",
        )
        .unwrap();

        let cfg_deps = ProfileConfig::resolve_with_home(&root.join("home_deps"), Some("o1-deps"));
        let deps_out = cfg_deps.stage_binaries_from_dir(&deps_dir).unwrap();
        assert_eq!(deps_out.staged.len(), 1);
        assert_eq!(deps_out.not_bundled, vec!["wpmmcc-dev".to_string()]);
        assert_eq!(
            fs::read(cfg_deps.mcp_binary_path()).unwrap(),
            b"exact-mcp-in-deps"
        );
        assert!(!cfg_deps.cli_binary_path().exists());

        // 2. Outside `deps/`, exact matches win in O(1), and lazy prefix scan finds sidecars
        //    while ignoring unrelated files and non-file directories matching prefix.
        let bundle_dir = root.join("bundle");
        fs::create_dir_all(&bundle_dir).unwrap();
        fs::create_dir_all(bundle_dir.join("wpmmcc-dev-dir-entry")).unwrap();
        fs::write(bundle_dir.join("unrelated.bin"), b"ignored").unwrap();
        fs::write(
            bundle_dir.join(format!("wpmmcc-dev{suffix}")),
            b"exact-cli-wins",
        )
        .unwrap();
        fs::write(
            bundle_dir.join(format!("wpmmcc-dev-aarch64-apple-darwin{suffix}")),
            b"triple-cli-fallback",
        )
        .unwrap();
        fs::write(
            bundle_dir.join(format!("wpmmcc-dev-mcp-aarch64-apple-darwin{suffix}")),
            b"triple-mcp-sidecar",
        )
        .unwrap();

        let cfg_bundle =
            ProfileConfig::resolve_with_home(&root.join("home_bundle"), Some("o1-bundle"));
        let bundle_out = cfg_bundle.stage_binaries_from_dir(&bundle_dir).unwrap();
        assert_eq!(bundle_out.staged.len(), 2);
        assert_eq!(
            fs::read(cfg_bundle.cli_binary_path()).unwrap(),
            b"exact-cli-wins"
        );
        assert_eq!(
            fs::read(cfg_bundle.mcp_binary_path()).unwrap(),
            b"triple-mcp-sidecar"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mirror_preset_persistence_updates_live_clones_and_reloads_cleanly() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-preset-prof-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let cfg = ProfileConfig::resolve_with_home(&root, Some("preset-test"));
        let cloned = cfg.clone();
        assert_eq!(cfg.effective_mirror_preset(), "auto");

        let saved = cfg.set_mirror_preset("china_mainland").unwrap();
        assert_eq!(saved, "china_mainland");
        assert_eq!(cloned.effective_mirror_preset(), "china_mainland");

        let reloaded = ProfileConfig::resolve_with_home(&root, Some("preset-test"));
        assert_eq!(reloaded.effective_mirror_preset(), "china_mainland");

        let _ = fs::remove_dir_all(&root);
    }
}
