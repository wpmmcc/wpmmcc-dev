//! Phase 3 multi-agent parallel Git Worktree manager isolated strictly inside `.wpmmcc-dev/worktrees/<card_id>`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use wpmmcc_protocol::WorktreeInfo;

use crate::{
    PmError, atomic_write_bytes, atomic_write_json, lock::ProjectWriteLock, validate_safe_id,
};

const WORKTREE_ENV_FILE: &str = ".wpmmcc-worktree.env";
const WORKTREE_ENV_HEADER_PREFIX: &str = "# Auto-generated isolated port hint for worktree ";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WorktreeRegistry {
    #[serde(default)]
    entries: Vec<WorktreeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WorktreeEntry {
    card_id: String,
    branch: String,
    path: String,
    created_at: String,
    #[serde(default)]
    allocated_port_base: Option<u32>,
}

fn validate_branch_name(raw: &str) -> Result<String, PmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err(PmError::InvalidParam(format!(
            "无效的 Git 分支名称: {raw}"
        )));
    }
    Ok(trimmed.to_string())
}

fn ensure_git_repo(project_root: &Path) -> Result<(), PmError> {
    let out = Command::new("git")
        .args([
            "-C",
            &project_root.to_string_lossy(),
            "rev-parse",
            "--is-inside-work-tree",
        ])
        .output()?;
    if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != "true" {
        return Err(PmError::InvalidParam(
            "当前项目目录尚未初始化为 Git 仓库，请先执行 git init 并提交至少一次 commit。"
                .to_string(),
        ));
    }
    Ok(())
}

/// Idempotently append `.wpmmcc-worktree.env` to `$GIT_COMMON_DIR/info/exclude` so generated
/// worktree port hint files never dirty `git status` or block clean `git worktree remove` (`K17`).
fn ensure_worktree_env_excluded(project_root: &Path) -> Result<(), PmError> {
    let out = Command::new("git")
        .args([
            "-C",
            &project_root.to_string_lossy(),
            "rev-parse",
            "--git-common-dir",
        ])
        .output()?;
    if !out.status.success() {
        return Err(PmError::CommandFailed(format!(
            "解析 Git 公共目录失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let raw_common = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw_common.is_empty() {
        return Err(PmError::CommandFailed(
            "git rev-parse --git-common-dir 返回空路径".to_string(),
        ));
    }
    let common_path = {
        let p = PathBuf::from(&raw_common);
        if p.is_absolute() {
            p
        } else {
            project_root.join(p)
        }
    };
    let info_dir = common_path.join("info");
    fs::create_dir_all(&info_dir)?;
    let exclude_path = info_dir.join("exclude");

    let existing = match fs::read_to_string(&exclude_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(PmError::Io(e)),
    };

    if existing.lines().any(|line| line.trim() == WORKTREE_ENV_FILE) {
        return Ok(());
    }

    let mut next = existing;
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(WORKTREE_ENV_FILE);
    next.push('\n');
    atomic_write_bytes(&exclude_path, next.as_bytes())
}

fn worktrees_base_dir(project_root: &Path) -> PathBuf {
    project_root.join(".wpmmcc-dev/worktrees")
}

fn registry_path(project_root: &Path) -> PathBuf {
    worktrees_base_dir(project_root).join("registry.json")
}

fn load_registry(project_root: &Path) -> WorktreeRegistry {
    fs::read_to_string(registry_path(project_root))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn inspect_entry(entry: &WorktreeEntry) -> WorktreeInfo {
    let path = Path::new(&entry.path);
    let exists_on_disk = path.is_dir();
    let dirty = if exists_on_disk {
        Command::new("git")
            .args(["-C", &entry.path, "status", "--porcelain"])
            .output()
            .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
            .unwrap_or(false)
    } else {
        false
    };
    WorktreeInfo {
        card_id: entry.card_id.clone(),
        branch: entry.branch.clone(),
        path: entry.path.clone(),
        exists_on_disk,
        dirty,
        created_at: entry.created_at.clone(),
        allocated_port_base: entry.allocated_port_base,
    }
}

/// Check if a worktree has zero uncommitted/untracked changes other than an optional managed `.wpmmcc-worktree.env`.
fn worktree_clean_except_managed_env(wt_path: &Path) -> bool {
    let Ok(out) = Command::new("git")
        .args(["-C", &wt_path.to_string_lossy(), "status", "--porcelain"])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout.lines().all(|line| {
        let trimmed = line.trim();
        trimmed.is_empty() || trimmed == format!("?? {WORKTREE_ENV_FILE}")
    })
}

/// Remove the auto-generated `.wpmmcc-worktree.env` when a worktree is otherwise clean so
/// `git worktree remove` (without `--force`) succeeds cleanly (`K17`).
fn cleanup_managed_worktree_env_if_clean(wt_path: &Path) {
    let env_file = wt_path.join(WORKTREE_ENV_FILE);
    let Ok(meta) = fs::symlink_metadata(&env_file) else {
        return;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return;
    }
    if !worktree_clean_except_managed_env(wt_path) {
        return;
    }
    if let Ok(content) = fs::read_to_string(&env_file)
        && content.starts_with(WORKTREE_ENV_HEADER_PREFIX)
    {
        let _ = fs::remove_file(&env_file);
    }
}

/// Create an isolated `.wpmmcc-dev/worktrees/<card_id>` Git worktree for parallel Agent execution.
pub fn create_card_worktree(
    project_root: &Path,
    card_id: &str,
    branch_name: Option<&str>,
) -> Result<WorktreeInfo, PmError> {
    let cid = validate_safe_id(card_id, "card_id")?;
    ensure_git_repo(project_root)?;

    let branch = match branch_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => validate_branch_name(custom)?,
        None => format!("agent/{cid}"),
    };

    let _lock = ProjectWriteLock::acquire(project_root)?;
    ensure_worktree_env_excluded(project_root)?;

    let base_dir = worktrees_base_dir(project_root);
    fs::create_dir_all(&base_dir)?;
    let wt_path = base_dir.join(&cid);
    if wt_path.exists() {
        return Err(PmError::InvalidParam(format!(
            "任务 `{cid}` 对应的隔离 Worktree 已存在: {}",
            wt_path.display()
        )));
    }

    let root_str = project_root.to_string_lossy().to_string();
    let wt_str = wt_path.to_string_lossy().to_string();

    let add_new_branch = Command::new("git")
        .args(["-C", &root_str, "worktree", "add", "-b", &branch, &wt_str])
        .output()?;
    if !add_new_branch.status.success() {
        let add_existing = Command::new("git")
            .args(["-C", &root_str, "worktree", "add", &wt_str, &branch])
            .output()?;
        if !add_existing.status.success() {
            return Err(PmError::CommandFailed(format!(
                "创建 Git Worktree 失败: {}",
                String::from_utf8_lossy(&add_existing.stderr).trim()
            )));
        }
    }

    let mut reg = load_registry(project_root);
    reg.entries.retain(|e| e.card_id != cid);
    let entry = WorktreeEntry {
        card_id: cid,
        branch,
        path: wt_str,
        created_at: Utc::now().to_rfc3339(),
        allocated_port_base: None,
    };
    reg.entries.push(entry.clone());
    atomic_write_json(&registry_path(project_root), &reg)?;
    Ok(inspect_entry(&entry))
}

/// Persist an isolated port base (`18100-18999`) for a card worktree and write `.wpmmcc-worktree.env`.
pub fn set_worktree_port_base(
    project_root: &Path,
    card_id: &str,
    port_base: u32,
) -> Result<Option<WorktreeInfo>, PmError> {
    let cid = validate_safe_id(card_id, "card_id")?;
    let _lock = ProjectWriteLock::acquire(project_root)?;
    ensure_worktree_env_excluded(project_root)?;

    let mut reg = load_registry(project_root);
    let Some(entry) = reg.entries.iter_mut().find(|e| e.card_id == cid) else {
        return Ok(None);
    };
    entry.allocated_port_base = Some(port_base);

    let wt_path = Path::new(&entry.path);
    if wt_path.is_dir() {
        let env_hint = format!(
            "{WORKTREE_ENV_HEADER_PREFIX}{cid}\nWPMMCC_WORKTREE_PORT_BASE={port_base}\nPORT={port_base}\n"
        );
        atomic_write_bytes(&wt_path.join(WORKTREE_ENV_FILE), env_hint.as_bytes())?;
    }

    // K17: Inspect worktree status AFTER writing `.wpmmcc-worktree.env` and updating git exclude.
    let updated = inspect_entry(entry);
    atomic_write_json(&registry_path(project_root), &reg)?;
    Ok(Some(updated))
}

/// List all tracked per-card Git worktrees with live `dirty` git status probing.
pub fn list_card_worktrees(project_root: &Path) -> Result<Vec<WorktreeInfo>, PmError> {
    let reg = load_registry(project_root);
    Ok(reg.entries.iter().map(inspect_entry).collect())
}

/// Safely remove an isolated `<project>/.wpmmcc-dev/worktrees/<card_id>` worktree without touching main source.
pub fn remove_card_worktree(
    project_root: &Path,
    card_id: &str,
    force: bool,
) -> Result<WorktreeInfo, PmError> {
    let cid = validate_safe_id(card_id, "card_id")?;
    ensure_git_repo(project_root)?;

    let _lock = ProjectWriteLock::acquire(project_root)?;
    let expected_path = worktrees_base_dir(project_root).join(&cid);
    let mut reg = load_registry(project_root);
    let existing = reg
        .entries
        .iter()
        .find(|e| e.card_id == cid)
        .cloned()
        .unwrap_or_else(|| WorktreeEntry {
            card_id: cid.clone(),
            branch: format!("agent/{cid}"),
            path: expected_path.to_string_lossy().to_string(),
            created_at: Utc::now().to_rfc3339(),
            allocated_port_base: None,
        });

    let wt_path = Path::new(&existing.path);
    if wt_path.exists() {
        if !force {
            cleanup_managed_worktree_env_if_clean(wt_path);
        }
        let root_str = project_root.to_string_lossy().to_string();
        let mut args = vec!["-C", root_str.as_str(), "worktree", "remove"];
        if force {
            args.push("--force");
        }
        args.push(existing.path.as_str());
        let out = Command::new("git").args(&args).output()?;
        if !out.status.success() {
            return Err(PmError::CommandFailed(format!(
                "移除 Git Worktree `{cid}` 失败（如有未提交改动可传 force）: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }

    reg.entries.retain(|e| e.card_id != cid);
    atomic_write_json(&registry_path(project_root), &reg)?;
    Ok(WorktreeInfo {
        card_id: existing.card_id,
        branch: existing.branch,
        path: existing.path,
        exists_on_disk: false,
        dirty: false,
        created_at: existing.created_at,
        allocated_port_base: existing.allocated_port_base,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn creates_parallel_card_worktrees_detects_dirty_and_removes_cleanly() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-wt-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        git(&root, &["init"]);
        git(&root, &["config", "user.email", "test@wpmmcc.dev"]);
        git(&root, &["config", "user.name", "Wpmmcc Tester"]);
        fs::write(root.join("README.md"), "# Root Repo\n").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        let wt1 = create_card_worktree(&root, "TASK-101", None).unwrap();
        let wt2 = create_card_worktree(&root, "TASK-102", Some("feat/task-102")).unwrap();
        assert!(wt1.exists_on_disk && !wt1.dirty);
        assert!(wt2.exists_on_disk && wt2.branch == "feat/task-102");

        // Modify only inside TASK-101 worktree
        fs::write(Path::new(&wt1.path).join("agent_change.txt"), "wip").unwrap();

        let listed = list_card_worktrees(&root).unwrap();
        assert_eq!(listed.len(), 2);
        let l1 = listed.iter().find(|w| w.card_id == "TASK-101").unwrap();
        let l2 = listed.iter().find(|w| w.card_id == "TASK-102").unwrap();
        assert!(l1.dirty);
        assert!(!l2.dirty);

        // Removing dirty worktree without force MUST fail with CommandFailed, then succeed with force=true
        let err = remove_card_worktree(&root, "TASK-101", false).unwrap_err();
        assert!(matches!(err, PmError::CommandFailed(_)), "got {err:?}");
        let rem1 = remove_card_worktree(&root, "TASK-101", true).unwrap();
        assert!(!rem1.exists_on_disk);
        let rem2 = remove_card_worktree(&root, "TASK-102", false).unwrap();
        assert!(!rem2.exists_on_disk);
        assert!(root.join("README.md").is_file());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn k17_worktree_with_port_base_stays_clean_and_removes_without_force() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-wt-k17-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        git(&root, &["init"]);
        git(&root, &["config", "user.email", "test@wpmmcc.dev"]);
        git(&root, &["config", "user.name", "Wpmmcc Tester"]);
        fs::write(root.join("README.md"), "# K17 Repo\n").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-m", "init"]);

        let wt = create_card_worktree(&root, "TASK-K17", None).unwrap();
        assert!(wt.exists_on_disk && !wt.dirty);

        // Set port base writes .wpmmcc-worktree.env -> MUST remain clean (dirty == false)!
        let updated = set_worktree_port_base(&root, "TASK-K17", 18420)
            .unwrap()
            .expect("worktree entry must exist");
        assert_eq!(updated.allocated_port_base, Some(18420));
        assert!(!updated.dirty, "set_worktree_port_base must report dirty=false");
        assert!(Path::new(&updated.path).join(WORKTREE_ENV_FILE).is_file());

        // Idempotent exclude entry appears only once in .git/info/exclude
        let exclude = fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        assert_eq!(
            exclude
                .lines()
                .filter(|l| l.trim() == WORKTREE_ENV_FILE)
                .count(),
            1
        );

        // list_card_worktrees MUST also report dirty == false
        let listed = list_card_worktrees(&root).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].dirty);

        // Removing without force MUST succeed cleanly!
        let removed = remove_card_worktree(&root, "TASK-K17", false).unwrap();
        assert!(!removed.exists_on_disk);
        assert!(!Path::new(&updated.path).exists());

        let _ = fs::remove_dir_all(root);
    }
}
