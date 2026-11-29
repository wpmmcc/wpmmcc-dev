//! Path sandbox guardrails, project root discovery, and atomic file persistence.

use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use wpmmcc_protocol::{CommandError, ErrorCode};

/// Locate the nearest ancestor directory containing `wpmmcc.json`.
pub fn find_project_root(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    loop {
        if cur.join("wpmmcc.json").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

/// Resolve `rel_path` strictly inside `project_root`, blocking `..` traversal and symlink escapes.
pub fn safe_join_in_sandbox(project_root: &Path, rel_path: &str) -> Result<PathBuf, CommandError> {
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(sandbox_err("不允许传入绝对路径"));
    }
    for comp in rel.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(sandbox_err("路径包含越界片段 `..` 或根目录前缀"));
            }
            _ => {}
        }
    }

    let canonical_root = fs::canonicalize(project_root).map_err(|e| CommandError {
        code: ErrorCode::ProjectNotFound,
        message: format!("无法解析项目根目录: {e}"),
        hint: "请确认项目目录存在且包含 wpmmcc.json。".to_string(),
        retryable: false,
    })?;

    let target = canonical_root.join(rel);
    if target.exists() {
        let canonical_target = fs::canonicalize(&target)
            .map_err(|e| sandbox_err(&format!("无法解析目标路径: {e}")))?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(sandbox_err("检测到符号链接逃逸出项目沙箱目录"));
        }
        return Ok(canonical_target);
    }

    // Check existing ancestor for symlink escape even when leaf doesn't exist yet.
    let mut probe = target.clone();
    while let Some(parent) = probe.parent() {
        if parent.exists() {
            let canonical_parent = fs::canonicalize(parent)
                .map_err(|e| sandbox_err(&format!("无法解析父级目录: {e}")))?;
            if !canonical_parent.starts_with(&canonical_root) {
                return Err(sandbox_err("检测到父目录符号链接逃逸出项目沙箱"));
            }
            break;
        }
        probe = parent.to_path_buf();
    }

    Ok(target)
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

/// Atomically write UTF-8 text via temp file + rename inside the same parent directory.
pub fn atomic_write_str(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("wpmmcc"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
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
