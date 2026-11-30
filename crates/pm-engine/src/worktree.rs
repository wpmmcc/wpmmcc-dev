//! Phase 3 multi-agent parallel Git Worktree manager isolated strictly inside `.wpmmcc-dev/worktrees/<card_id>`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use wpmmcc_protocol::WorktreeInfo;

use crate::{PmError, atomic_write_json, lock::ProjectWriteLock, validate_safe_id};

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
        .args(["-C", &project_root.to_string_lossy(), "rev-parse", "--is-inside-work-tree"])
        .output()?;
    if !out.status.success() || String::from_utf8_lossy(&out.stdout).trim() != "true" {
        return Err(PmError::InvalidParam(
            "当前项目目录尚未初始化为 Git 仓库，请先执行 git init 并提交至少一次 commit。".to_string(),
        ));
    }
    Ok(())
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
            return Err(PmError::ArchiveError(format!(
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
    let mut reg = load_registry(project_root);
    let Some(entry) = reg.entries.iter_mut().find(|e| e.card_id == cid) else {
        return Ok(None);
    };
    entry.allocated_port_base = Some(port_base);
    let updated = inspect_entry(entry);
    let wt_path = Path::new(&entry.path);
    if wt_path.is_dir() {
        let env_hint = format!(
            "# Auto-generated isolated port hint for worktree {cid}\nWPMMCC_WORKTREE_PORT_BASE={port_base}\nPORT={port_base}\n"
        );
        let _ = fs::write(wt_path.join(".wpmmcc-worktree.env"), env_hint);
    }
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
        let root_str = project_root.to_string_lossy().to_string();
        let mut args = vec!["-C", root_str.as_str(), "worktree", "remove"];
        if force {
            args.push("--force");
        }
        args.push(existing.path.as_str());
        let out = Command::new("git").args(&args).output()?;
        if !out.status.success() {
            return Err(PmError::ArchiveError(format!(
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

        // Removing dirty worktree without force MUST fail, then succeed with force=true
        assert!(remove_card_worktree(&root, "TASK-101", false).is_err());
        let rem1 = remove_card_worktree(&root, "TASK-101", true).unwrap();
        assert!(!rem1.exists_on_disk);
        let rem2 = remove_card_worktree(&root, "TASK-102", false).unwrap();
        assert!(!rem2.exists_on_disk);
        assert!(root.join("README.md").is_file());

        let _ = fs::remove_dir_all(root);
    }
}
