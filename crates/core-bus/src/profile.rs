//! Profile path & instance isolation (`--profile <name>`) enabling safe dogfooding and E2E runs.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wpmmcc_protocol::{ProfileRuntimeInfo, StorageMigrationReport};

const STORAGE_OVERRIDE_FILE: &str = "storage-override.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StorageOverride {
    runtimes_dir: String,
    models_cache_dir: String,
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
    pub projects_dir: PathBuf,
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
        let projects_dir = home.join(projects_folder);

        Self {
            profile_name,
            instance_id,
            data_dir,
            bin_dir,
            runtimes_dir,
            logs_dir,
            backups_dir,
            daemon_file,
            projects_dir,
        }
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
    pub fn stage_bundled_binaries(&self) -> Vec<String> {
        let Ok(exe) = std::env::current_exe() else {
            return vec![];
        };
        let Some(exe_dir) = exe.parent() else {
            return vec![];
        };
        self.stage_binaries_from_dir(exe_dir)
    }

    /// Stage CLI & MCP binaries (direct names or Tauri target-triple sidecars) from `source_dir` into `bin_dir`.
    pub fn stage_binaries_from_dir(&self, source_dir: &Path) -> Vec<String> {
        if fs::create_dir_all(&self.bin_dir).is_err() {
            return vec![];
        }
        let Ok(entries) = fs::read_dir(source_dir) else {
            return vec![];
        };
        let suffix = std::env::consts::EXE_SUFFIX;
        let files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();

        let mut staged = Vec::new();
        for (base_name, dest_path) in [
            ("wpmmcc-dev-mcp", self.mcp_binary_path()),
            ("wpmmcc-dev", self.cli_binary_path()),
        ] {
            let exact_name = format!("{base_name}{suffix}");
            let exact_match = files
                .iter()
                .find(|p| p.file_name().and_then(|s| s.to_str()) == Some(exact_name.as_str()));

            let chosen = exact_match.or_else(|| {
                let prefix = format!("{base_name}-");
                files.iter().find(|p| {
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        return false;
                    };
                    if !fname.starts_with(&prefix) {
                        return false;
                    }
                    if !suffix.is_empty() && !fname.ends_with(suffix) {
                        return false;
                    }
                    // Ensure `wpmmcc-dev-` never accidentally matches `wpmmcc-dev-mcp*`
                    !(base_name == "wpmmcc-dev" && fname.starts_with("wpmmcc-dev-mcp"))
                })
            });

            let Some(src) = chosen else {
                continue;
            };
            let Ok(src_meta) = fs::metadata(src) else {
                continue;
            };
            let needs_copy = match fs::metadata(&dest_path) {
                Ok(dst_meta) => {
                    dst_meta.len() != src_meta.len()
                        || match (blake3_file(&dest_path), blake3_file(src)) {
                            (Ok(dst_hash), Ok(src_hash)) => dst_hash != src_hash,
                            _ => true,
                        }
                }
                Err(_) => true,
            };
            if !needs_copy {
                continue;
            }
            let tmp = dest_path.with_extension("stage.tmp");
            if fs::copy(src, &tmp).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
                }
                if fs::rename(&tmp, &dest_path).is_ok()
                    && let Some(name) = dest_path.file_name().and_then(|s| s.to_str())
                {
                    staged.push(name.to_string());
                } else {
                    let _ = fs::remove_file(&tmp);
                }
            }
        }
        staged
    }

    /// Ensure runtime directories exist on disk when needed.
    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        for dir in [
            &self.data_dir,
            &self.bin_dir,
            &self.runtimes_dir,
            &self.logs_dir,
            &self.backups_dir,
        ] {
            fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    /// Persist a migrated runtimes storage directory outside the default home path (e.g. off Windows C:).
    pub fn migrate_storage_dir(&self, target_root: &Path) -> Result<StorageMigrationReport, String> {
        if !target_root.is_absolute() {
            return Err("目标迁移路径必须是绝对路径".to_string());
        }
        fs::create_dir_all(target_root).map_err(|e| format!("创建目标目录失败: {e}"))?;
        let canon_target = fs::canonicalize(target_root)
            .map_err(|e| format!("解析目标路径失败: {e}"))?;
        let new_runtimes = canon_target.join("runtimes");
        let new_models = canon_target.join("models");

        if self.runtimes_dir.exists() {
            let canon_prev = fs::canonicalize(&self.runtimes_dir)
                .map_err(|e| format!("解析原存储目录失败: {e}"))?;
            if canon_prev == canon_target
                || canon_prev == new_runtimes
                || new_runtimes.starts_with(&canon_prev)
                || canon_prev.starts_with(&new_runtimes)
            {
                return Err("目标迁移路径不能与当前 runtimes 目录重叠或嵌套".to_string());
            }
        }

        let prev_str = self.runtimes_dir.to_string_lossy().to_string();
        let mut migrated_files = 0u32;
        let mut migrated_bytes = 0u64;

        fs::create_dir_all(&new_runtimes).map_err(|e| format!("创建目标 runtimes 失败: {e}"))?;
        fs::create_dir_all(&new_models).map_err(|e| format!("创建目标 models 失败: {e}"))?;

        if self.runtimes_dir.is_dir() {
            copy_dir_recursive(
                &self.runtimes_dir,
                &new_runtimes,
                &mut migrated_files,
                &mut migrated_bytes,
            )?;
        }

        fs::create_dir_all(&self.data_dir).map_err(|e| format!("创建配置目录失败: {e}"))?;
        let override_path = self.data_dir.join(STORAGE_OVERRIDE_FILE);
        let tmp_path = self.data_dir.join(format!("{STORAGE_OVERRIDE_FILE}.tmp"));
        let payload = StorageOverride {
            runtimes_dir: new_runtimes.to_string_lossy().to_string(),
            models_cache_dir: new_models.to_string_lossy().to_string(),
        };
        let json = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        fs::write(&tmp_path, json).map_err(|e| format!("写入存储重定向配置失败: {e}"))?;
        fs::rename(&tmp_path, &override_path).map_err(|e| format!("提交存储重定向配置失败: {e}"))?;

        Ok(StorageMigrationReport {
            previous_dir: prev_str,
            new_runtimes_dir: payload.runtimes_dir,
            migrated_files,
            migrated_kb: migrated_bytes.div_ceil(1024).min(u32::MAX as u64) as u32,
            config_path: override_path.to_string_lossy().to_string(),
        })
    }

    /// Convert to serializable runtime descriptor exposed to the UI and CLI.
    pub fn to_runtime_info(&self) -> ProfileRuntimeInfo {
        ProfileRuntimeInfo {
            profile_name: self.profile_name.clone(),
            instance_id: self.instance_id.clone(),
            data_dir: self.data_dir.to_string_lossy().to_string(),
            bin_dir: self.bin_dir.to_string_lossy().to_string(),
            runtimes_dir: self.runtimes_dir.to_string_lossy().to_string(),
            logs_dir: self.logs_dir.to_string_lossy().to_string(),
            daemon_file: self.daemon_file.to_string_lossy().to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            default_projects_dir: self.projects_dir.to_string_lossy().to_string(),
        }
    }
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

fn copy_dir_recursive(
    src: &Path,
    dst: &Path,
    files: &mut u32,
    bytes: &mut u64,
) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("创建目录 {} 失败: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("读取目录 {} 失败: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            copy_dir_recursive(&path, &target, files, bytes)?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let info = cfg.to_runtime_info();
        assert_eq!(
            info.default_projects_dir,
            home.join("wpmmcc-projects-beta0").to_string_lossy()
        );

        let staged = cfg.stage_binaries_from_dir(&src);
        assert_eq!(staged.len(), 2);
        assert_eq!(fs::read(cfg.cli_binary_path()).unwrap(), b"cli-payload-bytes");
        assert_eq!(
            fs::read(cfg.mcp_binary_path()).unwrap(),
            b"mcp-payload-bytes-longer"
        );

        // Second run is idempotent when content BLAKE3 matches
        assert!(cfg.stage_binaries_from_dir(&src).is_empty());

        // Same-length content mutation MUST be detected by BLAKE3 and re-staged
        let replacement = b"cli-payload-V2000";
        assert_eq!(replacement.len(), b"cli-payload-bytes".len());
        fs::write(&cli_sidecar, replacement).unwrap();
        let restaged = cfg.stage_binaries_from_dir(&src);
        assert_eq!(restaged.len(), 1);
        assert_eq!(fs::read(cfg.cli_binary_path()).unwrap(), replacement);

        let _ = fs::remove_dir_all(&root);
    }
}
