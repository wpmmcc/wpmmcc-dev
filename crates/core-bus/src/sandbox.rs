//! Path sandbox guardrails, project root discovery (`J02`), and atomic file persistence (`A2`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options};
use wpmmcc_pm_engine::{PmError, resolve_sandbox_path_no_symlink};
use wpmmcc_protocol::{CommandError, ErrorCode};

/// Resolution outcome when searching upward for a project root (`J02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectRootResolution {
    /// Valid project root containing `wpmmcc.json`.
    Found(PathBuf),
    /// Damaged project root missing `wpmmcc.json` but containing project-only recovery markers
    /// (`.wpmmcc-dev/checkpoints`, `.wpmmcc-dev/write.lock`, or `.wpmmcc-dev/needs-recovery.json`).
    DamagedProject(PathBuf),
    /// No project root found in any ancestor directory.
    NotFound,
}

fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn is_profile_data_dir(dot_dir: &Path, profile_data_dir: Option<&Path>, home_dot_dir: Option<&Path>) -> bool {
    if let Some(pdd) = profile_data_dir
        && paths_refer_to_same_dir(dot_dir, pdd)
    {
        return true;
    }
    if let Some(hdd) = home_dot_dir
        && paths_refer_to_same_dir(dot_dir, hdd)
    {
        return true;
    }
    // Additional structural safeguard: profile data dirs own owner.lock / index.sqlite / control.sqlite / daemon.json.
    dot_dir.join("owner.lock").is_file()
        || dot_dir.join("index.sqlite").is_file()
        || dot_dir.join("control.sqlite").is_file()
        || dot_dir.join("daemon.json").is_file()
}

fn has_project_only_damage_marker(dot_dir: &Path) -> bool {
    dot_dir.join("checkpoints").is_dir()
        || dot_dir.join("write.lock").is_file()
        || dot_dir.join("needs-recovery.json").is_file()
}

/// Locate the nearest ancestor project root, stopping immediately at any damaged project boundary
/// while strictly excluding `profile_data_dir` and `$HOME/.wpmmcc-dev` (`J02`).
pub fn find_project_root_with_data_dir(
    start: &Path,
    profile_data_dir: Option<&Path>,
) -> ProjectRootResolution {
    let mut cur = if start.is_file() {
        let Some(p) = start.parent() else {
            return ProjectRootResolution::NotFound;
        };
        p.to_path_buf()
    } else {
        start.to_path_buf()
    };

    let home_dot_dir = dirs::home_dir().map(|h| h.join(".wpmmcc-dev"));

    loop {
        if cur.join("wpmmcc.json").is_file() {
            return ProjectRootResolution::Found(cur);
        }

        let dot_dir = cur.join(".wpmmcc-dev");
        if dot_dir.is_dir()
            && !is_profile_data_dir(&dot_dir, profile_data_dir, home_dot_dir.as_deref())
            && has_project_only_damage_marker(&dot_dir)
        {
            return ProjectRootResolution::DamagedProject(cur);
        }

        if !cur.pop() {
            return ProjectRootResolution::NotFound;
        }
    }
}

/// Locate the nearest ancestor directory containing `wpmmcc.json`, without jumping past
/// a damaged inner project into an outer ancestor project (`J02`).
pub fn find_project_root(start: &Path) -> Option<PathBuf> {
    match find_project_root_with_data_dir(start, None) {
        ProjectRootResolution::Found(root) => Some(root),
        ProjectRootResolution::DamagedProject(_) | ProjectRootResolution::NotFound => None,
    }
}

/// Resolve `rel_path` strictly inside `project_root`, blocking `..` traversal and ANY symlink
/// on intermediate ancestors or the final target (including dangling symlinks).
pub fn safe_join_in_sandbox(project_root: &Path, rel_path: &str) -> Result<PathBuf, CommandError> {
    let canonical_root = fs::canonicalize(project_root).map_err(|e| CommandError {
        code: ErrorCode::ProjectNotFound,
        message: format!("无法解析项目根目录: {e}"),
        hint: "请确认项目目录存在且包含 wpmmcc.json。".to_string(),
        retryable: false,
    })?;

    resolve_sandbox_path_no_symlink(&canonical_root, rel_path).map_err(|err| match err {
        PmError::SecurityBlocked(msg) | PmError::InvalidParam(msg) => sandbox_err(&msg),
        other => sandbox_err(&other.to_string()),
    })
}

/// Check if a path targets read-only governance or sensitive secret files protected from Agent writes.
pub fn is_protected_read_only_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    let trimmed = norm.trim_start_matches("./");
    trimmed == "standards/constitution.md"
        || trimmed.ends_with("/constitution.md")
        || trimmed == ".env"
        || trimmed.starts_with(".env.")
        || trimmed.contains("/.env")
        || trimmed == "wpmmcc.json"
}

/// Atomically write UTF-8 text via `pm-engine::fs_atomic` (preserving existing file mode,
/// rejecting symlink destinations, and providing RAII temp-file cleanup) (`A2`).
pub fn atomic_write_str(path: &Path, content: &str) -> std::io::Result<()> {
    let opts = AtomicWriteOptions {
        mode: None,
        inherit_existing_mode: true,
        symlink_policy: SymlinkPolicy::RejectSymlink,
        sync_all: true,
    };
    atomic_write_bytes_with_options(path, content.as_bytes(), &opts).map_err(|err| match err {
        PmError::Io(io_err) => io_err,
        PmError::SecurityBlocked(msg) => {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg)
        }
        other => std::io::Error::other(other.to_string()),
    })
}

/// Atomically serialize JSON with pretty formatting.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write_str(path, &(json + "\n"))
}

fn sandbox_err(detail: &str) -> CommandError {
    CommandError {
        code: ErrorCode::GuardrailPathOutOfSandbox,
        message: format!("路径沙箱拦截: {detail}"),
        hint: "所有文件操作路径必须严格为项目根目录内的合法相对路径。".to_string(),
        retryable: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn j02_damaged_inner_project_stops_walk_and_never_confuses_profile_data_dir() {
        let base = std::env::temp_dir().join(format!(
            "wpmmcc-sandbox-j02-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let outer = base.join("outer-proj");
        let inner = outer.join("inner-damaged");
        let sub = inner.join("src/nested");
        fs::create_dir_all(&sub).unwrap();
        fs::write(outer.join("wpmmcc.json"), b"{}").unwrap();
        fs::create_dir_all(inner.join(".wpmmcc-dev/checkpoints")).unwrap();

        // Walking from inner damaged project MUST NOT jump out to `outer`!
        assert_eq!(find_project_root(&sub), None);
        assert_eq!(
            find_project_root_with_data_dir(&sub, None),
            ProjectRootResolution::DamagedProject(inner.clone())
        );

        // A fake home directory with a profile data_dir `.wpmmcc-dev` (containing checkpoints dir)
        // MUST NOT be falsely treated as a DamagedProject when passed as `profile_data_dir`.
        let fake_home = base.join("fake-home");
        let profile_data = fake_home.join(".wpmmcc-dev");
        let stray_dir = fake_home.join("work/subdir");
        fs::create_dir_all(profile_data.join("checkpoints")).unwrap();
        fs::create_dir_all(&stray_dir).unwrap();
        assert_eq!(
            find_project_root_with_data_dir(&stray_dir, Some(&profile_data)),
            ProjectRootResolution::NotFound
        );

        // Even with profile_data_dir=None, if `.wpmmcc-dev/owner.lock` exists it's recognized as a profile dir.
        fs::write(profile_data.join("owner.lock"), b"123").unwrap();
        assert_eq!(
            find_project_root_with_data_dir(&stray_dir, None),
            ProjectRootResolution::NotFound
        );

        let _ = fs::remove_dir_all(&base);
    }
}
