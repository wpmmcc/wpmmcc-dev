//! Local persistence engine for `wpmmcc-dev`:
//! - SQLite WAL + FTS5 reconstructible index and port lease registry
//! - Compressed `.tar.zst` shadow time-machine snapshots and safe restore
//! - `.tplpkg` living templates (pack, security preview, import, non-destructive upgrade)
//! - OS Keyring + isolated profile vault secret store
//! - Cross-process advisory locks and echo-suppressed file watcher

pub mod checkpoint;
pub mod index;
pub mod issue_sync;
pub mod lock;
pub mod official_templates;
pub mod secrets;
pub mod template;
pub mod watcher;
pub mod worktree;

use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum PmError {
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON 解析/序列化错误: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SQLite 错误: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("参数无效: {0}")]
    InvalidParam(String),
    #[error("安全策略拦截: {0}")]
    SecurityBlocked(String),
    #[error("检测到疑似明文密钥或敏感凭据: {0}")]
    SecretDetected(String),
    #[error("压缩包校验或读写失败: {0}")]
    ArchiveError(String),
    #[error("未找到目标记录: {0}")]
    NotFound(String),
    #[error("项目写锁繁忙，请稍后重试: {0}")]
    LockBusy(String),
}

/// Compute lowercase hex SHA-256 digest of a byte slice.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

/// Validate that a slug/ID string contains only `[A-Za-z0-9_-]`.
pub(crate) fn validate_safe_id(raw: &str, label: &str) -> Result<String, PmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(PmError::InvalidParam(format!(
            "{label} 仅允许字母、数字、连字符和下划线: {raw}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Normalize a relative path inside an archive or workspace, rejecting `..` or root prefixes.
pub fn normalize_safe_rel_path(path: &Path) -> Result<String, PmError> {
    if path.is_absolute() {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝绝对路径: {}",
            path.display()
        )));
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains('\0') {
                    return Err(PmError::SecurityBlocked("路径包含非法空字节".to_string()));
                }
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PmError::SecurityBlocked(format!(
                    "拒绝路径越界片段: {}",
                    path.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(PmError::InvalidParam("相对路径不能为空".to_string()));
    }
    Ok(parts.join("/"))
}

/// Canonical project slug generator.
pub fn slugify_name(name: &str) -> String {
    let s: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = s.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "wpmmcc-project".to_string()
    } else {
        trimmed
    }
}

/// Return true if a relative POSIX workspace path should be excluded from snapshots and templates.
pub fn is_workspace_excluded(rel_posix: &str) -> bool {
    let norm = rel_posix.trim_start_matches("./");
    if norm.is_empty() {
        return false;
    }
    let segments: Vec<&str> = norm.split('/').collect();
    for seg in &segments {
        if matches!(
            *seg,
            ".wpmmcc-dev"
                | ".git"
                | "node_modules"
                | "target"
                | ".venv"
                | "venv"
                | "releases"
                | ".DS_Store"
        ) {
            return true;
        }
    }
    let file_name = segments.last().copied().unwrap_or("");
    is_secret_env_filename(file_name)
}

/// Identify actual `.env*` secret files while allowing non-secret templates such as `.env.prod.example`.
pub fn is_secret_env_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if lower.starts_with(".env.") {
        return !(lower.ends_with(".example") || lower.ends_with(".sample"));
    }
    false
}

/// Parse and strictly validate a sandbox-relative path string into clean path segments.
/// Rejects empty paths, leading slashes, Windows drive/prefix paths, `..`, `.`, and null bytes.
fn parse_strict_sandbox_components(rel: &str) -> Result<Vec<String>, PmError> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(PmError::SecurityBlocked(
            "沙箱相对路径不能为空或包含非法空字节".to_string(),
        ));
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝以根目录分隔符开头的路径: {rel}"
        )));
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝包含 Windows 盘符前缀的路径: {rel}"
        )));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(PmError::SecurityBlocked(format!("拒绝绝对路径: {rel}")));
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::CurDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(PmError::SecurityBlocked(format!(
                "拒绝路径越界或非法片段: {rel}"
            )));
        }
    }

    let mut parts = Vec::new();
    for seg in rel.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PmError::SecurityBlocked(format!(
                "拒绝包含 `.`、`..` 或空片段的路径: {rel}"
            )));
        }
        parts.push(seg.to_string());
    }
    if parts.is_empty() {
        return Err(PmError::InvalidParam("相对路径不能为空".to_string()));
    }
    Ok(parts)
}

/// Resolve `rel` strictly inside `root` while rejecting ANY symlink on intermediate directories
/// or the final target (including dangling symlinks).
pub fn resolve_sandbox_path_no_symlink(root: &Path, rel: &str) -> Result<PathBuf, PmError> {
    let canonical_root = fs::canonicalize(root)?;
    if !canonical_root.is_dir() {
        return Err(PmError::InvalidParam(format!(
            "沙箱根目录不存在或不是目录: {}",
            root.display()
        )));
    }

    let parts = parse_strict_sandbox_components(rel)?;
    let mut cur = canonical_root.clone();
    let mut deepest_existing = canonical_root.clone();
    let total = parts.len();

    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == total;
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PmError::SecurityBlocked(format!(
                        "检测到符号链接逃逸风险，拒绝访问路径 `{rel}`"
                    )));
                }
                if !is_last && !meta.is_dir() {
                    return Err(PmError::SecurityBlocked(format!(
                        "路径 `{rel}` 的中间组件 `{part}` 不是目录"
                    )));
                }
                deepest_existing = cur.clone();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                for rest in &parts[idx + 1..] {
                    cur.push(rest);
                }
                break;
            }
            Err(err) => return Err(PmError::Io(err)),
        }
    }

    let canonical_ancestor = fs::canonicalize(&deepest_existing)?;
    if !canonical_ancestor.starts_with(&canonical_root) {
        return Err(PmError::SecurityBlocked(format!(
            "检测到路径逃逸出沙箱根目录: {rel}"
        )));
    }

    Ok(cur)
}

/// Safely create missing directories inside `root` one component at a time while checking every
/// component with `symlink_metadata` to prevent symlink traversal.
pub fn create_dir_in_sandbox(root: &Path, rel: &str) -> Result<PathBuf, PmError> {
    let canonical_root = fs::canonicalize(root)?;
    let target = resolve_sandbox_path_no_symlink(&canonical_root, rel)?;
    let parts = parse_strict_sandbox_components(rel)?;

    let mut cur = canonical_root.clone();
    for part in &parts {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PmError::SecurityBlocked(format!(
                        "目录创建被拦截：路径组件 `{part}` 为符号链接 ({rel})"
                    )));
                }
                if !meta.is_dir() {
                    return Err(PmError::SecurityBlocked(format!(
                        "目录创建被拦截：路径组件 `{part}` 不是目录 ({rel})"
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match fs::create_dir(&cur) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur)?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(PmError::SecurityBlocked(format!(
                                "目录创建并发检查失败：`{part}` 为非法文件或符号链接 ({rel})"
                            )));
                        }
                    }
                    Err(e) => return Err(PmError::Io(e)),
                }
            }
            Err(err) => return Err(PmError::Io(err)),
        }
    }

    let canonical_target = fs::canonicalize(&cur)?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(PmError::SecurityBlocked(format!(
            "目录路径逃逸出沙箱根目录: {rel}"
        )));
    }
    Ok(target)
}

/// Atomically write raw bytes strictly inside `root` at `rel`, creating missing parent directories
/// component-by-component with symlink checks and verifying parent + target before atomic rename.
pub fn atomic_write_bytes_in_sandbox(
    root: &Path,
    rel: &str,
    bytes: &[u8],
) -> Result<PathBuf, PmError> {
    let canonical_root = fs::canonicalize(root)?;
    let target = resolve_sandbox_path_no_symlink(&canonical_root, rel)?;
    let parts = parse_strict_sandbox_components(rel)?;

    if parts.len() > 1 {
        let parent_rel = parts[..parts.len() - 1].join("/");
        create_dir_in_sandbox(&canonical_root, &parent_rel)?;
    }

    // Re-verify full path after parent creation and before touching the target.
    let verified_target = resolve_sandbox_path_no_symlink(&canonical_root, rel)?;
    if let Ok(meta) = fs::symlink_metadata(&verified_target) {
        if meta.file_type().is_symlink() {
            return Err(PmError::SecurityBlocked(format!(
                "拒绝向符号链接目标写入文件: {rel}"
            )));
        }
        if meta.is_dir() {
            return Err(PmError::SecurityBlocked(format!(
                "目标路径已存在且为目录，无法作为文件写入: {rel}"
            )));
        }
    }

    let parent = verified_target
        .parent()
        .ok_or_else(|| PmError::SecurityBlocked(format!("无法定位父目录: {rel}")))?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(PmError::SecurityBlocked(format!(
            "父目录不是沙箱内普通目录: {rel}"
        )));
    }
    let canonical_parent = fs::canonicalize(parent)?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(PmError::SecurityBlocked(format!(
            "父目录逃逸出沙箱根目录: {rel}"
        )));
    }

    let tmp_name = format!(
        ".{}.{}.tmp",
        verified_target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("wpmmcc"),
        Uuid::new_v4()
    );
    let tmp_path = canonical_parent.join(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }

    if let Ok(meta) = fs::symlink_metadata(&verified_target)
        && meta.file_type().is_symlink()
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(PmError::SecurityBlocked(format!(
            "重命名前检测到目标变为符号链接: {rel}"
        )));
    }

    fs::rename(&tmp_path, &verified_target)?;
    Ok(target)
}

/// Safely remove a regular file strictly inside `root` at `rel`, rejecting symlinks or escapes.
/// Returns `Ok(true)` if the file existed and was deleted, `Ok(false)` if it did not exist.
pub fn remove_file_in_sandbox(root: &Path, rel: &str) -> Result<bool, PmError> {
    let canonical_root = fs::canonicalize(root)?;
    let target = resolve_sandbox_path_no_symlink(&canonical_root, rel)?;

    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(PmError::Io(err)),
    };

    if meta.file_type().is_symlink() {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝删除符号链接目标: {rel}"
        )));
    }
    if !meta.is_file() {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝删除非普通文件目标: {rel}"
        )));
    }

    let parent = target
        .parent()
        .ok_or_else(|| PmError::SecurityBlocked(format!("无法定位父目录: {rel}")))?;
    let canonical_parent = fs::canonicalize(parent)?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(PmError::SecurityBlocked(format!(
            "删除目标父目录逃逸出沙箱根目录: {rel}"
        )));
    }

    fs::remove_file(&target)?;
    Ok(true)
}

/// Atomically write raw bytes to `path` via sibling temp file + sync + rename.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), PmError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("wpmmcc"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Atomically serialize JSON with pretty formatting.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), PmError> {
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    atomic_write_bytes(path, json.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use tempfile_helper::TempDirGuard;
    use wpmmcc_env_providers::redact_secrets;
    use wpmmcc_protocol::{
        BoardCard, BoardColumn, ChangeDeltaCard, IssueRecord, IssueStatus, ProjectMode,
        ProjectProfile, SpecDocument, WpmmccProject,
    };

    mod tempfile_helper {
        use std::fs;
        use std::path::PathBuf;
        use uuid::Uuid;

        pub struct TempDirGuard(pub PathBuf);

        impl TempDirGuard {
            pub fn new(label: &str) -> Self {
                let p = std::env::temp_dir()
                    .join(format!("wpmmcc-pm-{label}-{}", Uuid::new_v4().simple()));
                fs::create_dir_all(&p).unwrap();
                Self(p)
            }
        }

        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    fn seed_sample_project(root: &Path, name: &str) -> WpmmccProject {
        let proj = WpmmccProject {
            schema_version: "1.0".to_string(),
            project_id: format!("proj_{}", Uuid::new_v4().simple()),
            slug: slugify_name(name),
            name: name.to_string(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".to_string(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: false,
        };
        for d in [
            "specs",
            "changes",
            "standards",
            "board",
            "issues",
            "decisions",
            "knowledge",
            "docs",
            ".agents/skills/wpmmcc-workflow",
            ".wpmmcc-dev/checkpoints",
            ".wpmmcc-dev/logs",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        atomic_write_json(&root.join("wpmmcc.json"), &proj).unwrap();
        atomic_write_bytes(
            &root.join("AGENTS.md"),
            b"# AGENTS for {{project_name}}\nRule v1\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join("run.json"),
            b"{\"schema_version\":\"1.0\",\"targets\":[]}\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join("standards/constitution.md"),
            b"# Constitution v1\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join(".env.prod.example"),
            b"APP_PORT=8080\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join(".agents/skills/wpmmcc-workflow/SKILL.md"),
            b"# Workflow\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join("src/app.ts"),
            b"export const greeting = 'hello {{project_name}}';\n",
        )
        .unwrap();
        proj
    }

    #[test]
    fn sqlite_fts5_reindex_and_punctuation_safe_search() {
        let dir = TempDirGuard::new("fts5");
        let db_path = dir.0.join("index.sqlite");
        let proj_dir = dir.0.join("proj");
        fs::create_dir_all(&proj_dir).unwrap();
        let proj = seed_sample_project(&proj_dir, "FTS Search Demo");

        let spec = SpecDocument {
            title: "用户登录规格".to_string(),
            summary_plain: "支持 auth-token:v1 令牌与手机号验证".to_string(),
            acceptance_criteria: vec!["登录返回会话".to_string()],
            frozen: false,
            updated_at: Utc::now().to_rfc3339(),
        };
        atomic_write_json(&proj_dir.join("specs/baseline.json"), &spec).unwrap();

        let card = BoardCard {
            card_id: "TASK-101".to_string(),
            title: "实现支付回调签名".to_string(),
            column: BoardColumn::Doing,
            note: Some("对账接口幂等处理".to_string()),
            updated_by: "agent".to_string(),
            updated_at: Utc::now().to_rfc3339(),
            checklist: vec![],
        };
        atomic_write_json(&proj_dir.join("board/TASK-101.json"), &card).unwrap();

        let issue = IssueRecord {
            issue_id: "ISS-901".to_string(),
            status: IssueStatus::Open,
            title: "Safari 样式错位".to_string(),
            description: "顶部导航折行".to_string(),
            fix_summary_plain: None,
            claimed_by: None,
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        };
        atomic_write_json(&proj_dir.join("issues/ISS-901.json"), &issue).unwrap();

        let delta = ChangeDeltaCard {
            change_id: "CHG-201".to_string(),
            title: "新增微信扫码".to_string(),
            summary_plain: "补充 auth-token:v1 扫码桥接".to_string(),
            impacted_specs: vec!["specs/baseline.json".to_string()],
            status: "proposed".to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        atomic_write_json(&proj_dir.join("changes/CHG-201/delta.json"), &delta).unwrap();

        let idx = index::LocalIndex::open(&db_path).unwrap();
        let indexed = idx.reindex_project_from_fs(&proj_dir).unwrap();
        assert_eq!(indexed.project_id, proj.project_id);
        assert!(indexed.exists_on_disk);

        let projects = idx.list_projects().unwrap();
        assert_eq!(projects.len(), 1);

        // Punctuation inside FTS5 query must never error
        let hits = idx
            .search(Some(&proj.project_id), "auth-token:v1", 10)
            .unwrap();
        assert!(hits.len() >= 2, "Expected spec + change hits, got {hits:?}");

        let card_hits = idx.search(None, "支付回调", 10).unwrap();
        assert!(card_hits.iter().any(|h| h.item_id == "TASK-101"));
    }

    #[test]
    fn port_leases_are_unique_idempotent_and_within_range() {
        let dir = TempDirGuard::new("ports");
        let idx = index::LocalIndex::open(&dir.0.join("index.sqlite")).unwrap();

        let p1 = idx.allocate_port("proj_a", "web").unwrap();
        assert!((18100..=18999).contains(&p1));

        // Idempotent for same (project, service)
        let p1_again = idx.allocate_port("proj_a", "web").unwrap();
        assert_eq!(p1, p1_again);

        // Distinct service or project gets another free port
        let p2 = idx.allocate_port("proj_a", "api").unwrap();
        let p3 = idx.allocate_port("proj_b", "web").unwrap();
        assert_ne!(p1, p2);
        assert_ne!(p2, p3);
        assert_ne!(p1, p3);

        let leases = idx.list_port_leases("proj_a").unwrap();
        assert_eq!(leases.len(), 2);
    }

    #[test]
    fn shadow_checkpoint_restore_recovers_files_and_preserves_env_and_metadata() {
        let dir = TempDirGuard::new("cp");
        let proj = &dir.0;
        seed_sample_project(proj, "Checkpoint Demo");
        atomic_write_bytes(&proj.join(".env"), b"LOCAL_SECRET=keep_me_intact\n").unwrap();

        let cp = checkpoint::create_checkpoint(proj, "Initial clean state").unwrap();
        assert!(cp.checkpoint_id.starts_with("CP-"));
        assert!(cp.file_count > 0);
        assert!(cp.sha256.is_some());

        // Mutate and add an extra file, plus delete src/app.ts
        fs::remove_file(proj.join("src/app.ts")).unwrap();
        atomic_write_bytes(&proj.join("extra_dirty.txt"), b"remove on restore").unwrap();
        atomic_write_bytes(&proj.join("AGENTS.md"), b"corrupted").unwrap();

        let report = checkpoint::restore_checkpoint(proj, &cp.checkpoint_id).unwrap();
        assert_eq!(report.restored_checkpoint_id, cp.checkpoint_id);
        assert!(report.safety_checkpoint_id.starts_with("CP-"));
        assert!(report.restored_files_count > 0);

        // Original files restored; dirty file gone; .env intact; safety checkpoint saved
        assert!(proj.join("src/app.ts").is_file());
        assert!(!proj.join("extra_dirty.txt").exists());
        assert!(
            fs::read_to_string(proj.join("AGENTS.md"))
                .unwrap()
                .contains("Rule v1")
        );
        assert_eq!(
            fs::read_to_string(proj.join(".env")).unwrap(),
            "LOCAL_SECRET=keep_me_intact\n"
        );
        let all_cps = checkpoint::list_checkpoints(proj);
        assert!(all_cps.len() >= 2);
    }

    #[test]
    fn template_pack_blocks_secrets_and_living_upgrade_preserves_user_code() {
        let dir = TempDirGuard::new("tpl");
        let tpl_src = dir.0.join("src_tpl");
        fs::create_dir_all(&tpl_src).unwrap();
        seed_sample_project(&tpl_src, "Template Source");

        // Inject a secret pattern into source code -> pack MUST fail
        atomic_write_bytes(
            &tpl_src.join("src/leak.ts"),
            b"export const k = 'sk-secretkey1234567890abcdef';\n",
        )
        .unwrap();
        let blocked_pkg = dir.0.join("blocked.tplpkg");
        let pack_err = template::pack_template(
            &tpl_src,
            &blocked_pkg,
            "web-starter",
            "Web Starter",
            "1.0.0",
            "Starter template",
        )
        .unwrap_err();
        assert!(matches!(pack_err, PmError::SecretDetected(_)));

        // Remove leak and pack v1
        fs::remove_file(tpl_src.join("src/leak.ts")).unwrap();
        let pkg_v1 = dir.0.join("starter-v1.tplpkg");
        let m1 = template::pack_template(
            &tpl_src,
            &pkg_v1,
            "web-starter",
            "Web Starter",
            "1.0.0",
            "Starter v1",
        )
        .unwrap();
        assert_eq!(m1.version, "1.0.0");

        let preview = template::preview_template(&pkg_v1).unwrap();
        assert!(preview.safe_to_import);
        assert!(preview.file_count >= 6);

        // Import v1 into customer workspace
        let dest = dir.0.join("customer_app");
        let import_rep = template::import_template(&pkg_v1, &dest, "My Customer Shop").unwrap();
        assert_eq!(import_rep.project.name, "My Customer Shop");
        assert!(dest.join(".template-lock.json").is_file());
        assert!(
            fs::read_to_string(dest.join("AGENTS.md"))
                .unwrap()
                .contains("My Customer Shop")
        );

        // Customer adds custom business code
        atomic_write_bytes(
            &dest.join("src/customer_logic.ts"),
            b"export const vipDiscount = 0.85;\n",
        )
        .unwrap();

        // Author updates template to v2 (updates AGENTS.md and scaffold/src/app.ts)
        atomic_write_bytes(
            &tpl_src.join("AGENTS.md"),
            b"# AGENTS for {{project_name}}\nRule v2 (upgraded)\n",
        )
        .unwrap();
        atomic_write_bytes(
            &tpl_src.join("src/app.ts"),
            b"// Template author changed non-managed src/app.ts in v2\n",
        )
        .unwrap();
        let pkg_v2 = dir.0.join("starter-v2.tplpkg");
        template::pack_template(
            &tpl_src,
            &pkg_v2,
            "web-starter",
            "Web Starter",
            "2.0.0",
            "Starter v2",
        )
        .unwrap();

        // Living upgrade MUST update managed AGENTS.md, create checkpoint, and preserve customer_logic.ts & non-managed src/app.ts!
        let upg = template::upgrade_template(&dest, &pkg_v2).unwrap();
        assert_eq!(upg.from_version, "1.0.0");
        assert_eq!(upg.to_version, "2.0.0");
        assert!(upg.updated_files.iter().any(|p| p == "AGENTS.md"));
        assert!(upg.preserved_user_files.iter().any(|p| p == "src/customer_logic.ts"));
        assert!(upg.preserved_user_files.iter().any(|p| p == "src/app.ts"));
        assert!(
            fs::read_to_string(dest.join("AGENTS.md"))
                .unwrap()
                .contains("Rule v2 (upgraded)")
        );
        assert_eq!(
            fs::read_to_string(dest.join("src/customer_logic.ts")).unwrap(),
            "export const vipDiscount = 0.85;\n"
        );
        // Verify redact_secrets sanity
        assert_ne!(redact_secrets("sk-1234567890abcdef"), "sk-1234567890abcdef");
    }

    #[test]
    fn secret_store_never_writes_values_into_project_dir_and_lists_keys_only() {
        let dir = TempDirGuard::new("secrets");
        let proj = dir.0.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let p = seed_sample_project(&proj, "Secrets Demo");

        let backend = secrets::SecretBackend::ProfileFileVault {
            vault_path: dir.0.join("isolated-vault.json"),
        };

        let secret_val = "super_secret_token_998877";
        let status = secrets::set_secret(
            &backend,
            &proj,
            &p.project_id,
            "dev",
            "OPENAI_API_KEY",
            secret_val,
        )
        .unwrap();
        assert!(status.configured);
        assert_eq!(status.revision, 1);

        // Verify project directory contains ZERO trace of raw secret value
        let schema_raw = fs::read_to_string(proj.join(".wpmmcc-dev/env-schema.json")).unwrap();
        assert!(!schema_raw.contains(secret_val));
        assert!(schema_raw.contains("OPENAI_API_KEY"));

        // L0 list returns key metadata without raw value
        let keys = secrets::list_secret_keys(&backend, &proj, &p.project_id, Some("dev")).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key, "OPENAI_API_KEY");
        assert!(keys[0].configured);

        // Internal runtime resolution succeeds
        let resolved = secrets::resolve_runtime_secrets(&backend, &proj, &p.project_id, "dev");
        assert_eq!(
            resolved.get("OPENAI_API_KEY").map(String::as_str),
            Some(secret_val)
        );
    }

    #[test]
    fn echo_suppressor_gates_recent_self_writes_and_write_lock_serializes() {
        let dir = TempDirGuard::new("watch-lock");
        let proj = dir.0.join("proj");
        fs::create_dir_all(proj.join("board")).unwrap();

        let _lock = lock::ProjectWriteLock::acquire(&proj).unwrap();

        let suppressor = watcher::EchoSuppressor::new();
        let file = proj.join("board/TASK-1.json");
        suppressor.mark_self_write(&file);
        assert!(suppressor.is_suppressed(&file, std::time::Duration::from_millis(500)));
        assert!(!suppressor.is_suppressed(
            &proj.join("issues/ISS-1.json"),
            std::time::Duration::from_millis(500)
        ));
    }

    #[test]
    fn official_templates_all_pack_import_and_support_living_upgrade() {
        use std::collections::HashMap;
        use walkdir::WalkDir;

        let dir = TempDirGuard::new("official-tpls");
        let list = official_templates::list_official_templates();
        assert_eq!(list.len(), 15);
        assert!(list.iter().all(|t| !t.requires_login));
        assert!(list.iter().all(|t| !t.category.trim().is_empty()));

        let mut counts: HashMap<String, usize> = HashMap::new();
        for tpl in &list {
            *counts.entry(tpl.profile.as_str().to_string()).or_default() += 1;
        }
        assert_eq!(counts.get("web").copied(), Some(5));
        assert_eq!(counts.get("script").copied(), Some(2));
        assert_eq!(counts.get("ai-llm").copied(), Some(2));
        assert_eq!(counts.get("monorepo").copied(), Some(2));
        assert_eq!(counts.get("app").copied(), Some(2));
        assert_eq!(counts.get("hardware").copied(), Some(2));

        let expected_ids = [
            "official-web-vite-api",
            "official-web-wordpress-cms",
            "official-web-headless-cms",
            "official-web-astro-docs",
            "official-web-admin-saas",
            "official-script-python-uv",
            "official-script-etl-batch",
            "official-ai-llm-rag",
            "official-ai-mcp-agent",
            "official-monorepo-fullstack",
            "official-monorepo-cms-store",
            "official-app-flutter",
            "official-app-tauri-desktop",
            "official-hardware-pio",
            "official-hardware-iot-telemetry",
        ];
        for expected_id in expected_ids {
            assert!(
                list.iter().any(|t| t.template_id == expected_id),
                "missing official template {expected_id}"
            );
        }

        for tpl in &list {
            let dest = dir.0.join(&tpl.template_id);
            let rep = official_templates::instantiate_official_template(
                &tpl.template_id,
                &dest,
                "官方模板测试项目",
            )
            .unwrap();
            assert_eq!(rep.template_id, tpl.template_id);
            assert!(dest.join("wpmmcc.json").is_file());
            assert!(dest.join("workspace.toml").is_file());
            assert!(dest.join("run.json").is_file());
            assert!(dest.join(".env.prod.example").is_file());
            assert!(dest.join("AGENTS.md").is_file());
            assert!(dest.join(".template-lock.json").is_file());
            assert!(!dest.join(".env").exists());

            // Verify zero secret leakage across all generated files
            for entry in WalkDir::new(&dest).into_iter().filter_map(Result::ok) {
                if entry.file_type().is_file()
                    && let Ok(text) = fs::read_to_string(entry.path())
                {
                    assert_eq!(
                        redact_secrets(&text),
                        text,
                        "secret pattern leaked in {} ({})",
                        entry.path().display(),
                        tpl.template_id
                    );
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn iss02_sandbox_blocks_parent_nested_target_and_delete_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = TempDirGuard::new("iss02-sandbox");
        let root = dir.0.join("workspace");
        let outside = dir.0.join("outside");
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let outside_victim = outside.join("victim.txt");
        fs::write(&outside_victim, "ORIGINAL_OUTSIDE").unwrap();

        // 1. Pre-existing parent symlink escaping sandbox: linked/marker.txt
        symlink(&outside, root.join("linked")).unwrap();
        assert!(matches!(
            resolve_sandbox_path_no_symlink(&root, "linked/marker.txt"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(matches!(
            atomic_write_bytes_in_sandbox(&root, "linked/marker.txt", b"pwned"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!outside.join("marker.txt").exists());

        // 2. Nested symlink: a/b/linked/file.txt
        symlink(&outside, root.join("a/b/linked")).unwrap();
        assert!(matches!(
            atomic_write_bytes_in_sandbox(&root, "a/b/linked/file.txt", b"pwned"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!outside.join("file.txt").exists());

        // 3. Symlinked target file (live and dangling)
        symlink(&outside_victim, root.join("sym_live.txt")).unwrap();
        symlink(outside.join("dangling_new.txt"), root.join("sym_dangling.txt")).unwrap();
        assert!(matches!(
            atomic_write_bytes_in_sandbox(&root, "sym_live.txt", b"overwrite"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(matches!(
            atomic_write_bytes_in_sandbox(&root, "sym_dangling.txt", b"create"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert_eq!(fs::read_to_string(&outside_victim).unwrap(), "ORIGINAL_OUTSIDE");
        assert!(!outside.join("dangling_new.txt").exists());

        // 4. Symlinked deletion target (direct symlink AND via symlinked parent)
        assert!(matches!(
            remove_file_in_sandbox(&root, "sym_live.txt"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(matches!(
            remove_file_in_sandbox(&root, "linked/victim.txt"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert_eq!(fs::read_to_string(&outside_victim).unwrap(), "ORIGINAL_OUTSIDE");

        // 5. Template import into directory containing symlink parent MUST fail without writing outside
        let tpl_src = dir.0.join("tpl-src");
        fs::create_dir_all(&tpl_src).unwrap();
        seed_sample_project(&tpl_src, "Symlink Tpl");
        atomic_write_bytes(&tpl_src.join("linked/marker.txt"), b"from-template").unwrap();
        let pkg = dir.0.join("sym.tplpkg");
        template::pack_template(&tpl_src, &pkg, "sym-tpl", "Sym Tpl", "1.0.0", "test").unwrap();

        let imp_dest = dir.0.join("imp-dest");
        fs::create_dir_all(&imp_dest).unwrap();
        symlink(&outside, imp_dest.join("linked")).unwrap();
        assert!(matches!(
            template::import_template(&pkg, &imp_dest, "Dest"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!outside.join("marker.txt").exists());

        // 6. Checkpoint restore blocked when target path becomes a symlink
        let cp_proj = dir.0.join("cp-proj");
        fs::create_dir_all(&cp_proj).unwrap();
        seed_sample_project(&cp_proj, "CP Sym");
        atomic_write_bytes(&cp_proj.join("linked/marker.txt"), b"inside-safe").unwrap();
        let cp = checkpoint::create_checkpoint(&cp_proj, "before-sym").unwrap();
        fs::remove_dir_all(cp_proj.join("linked")).unwrap();
        symlink(&outside, cp_proj.join("linked")).unwrap();
        assert!(matches!(
            checkpoint::restore_checkpoint(&cp_proj, &cp.checkpoint_id),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!outside.join("marker.txt").exists());
    }

    #[test]
    fn iss01_l3_tickets_sqlite_single_use_and_strict_binding() {
        let dir = TempDirGuard::new("l3-tickets");
        let idx = index::LocalIndex::open(&dir.0.join("index.sqlite")).unwrap();

        idx.insert_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_a", 1000, 5000)
            .unwrap();
        assert_eq!(idx.get_l3_ticket_expiry("l3t_1").unwrap(), Some(5000));

        // Wrong command / project / params / expired all fail without consuming!
        assert!(!idx.consume_l3_ticket("l3t_1", "secret.set", "/proj/a", "hash_a", 2000).unwrap());
        assert!(!idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/b", "hash_a", 2000).unwrap());
        assert!(!idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_b", 2000).unwrap());
        assert!(!idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_a", 5001).unwrap());

        // Valid consume succeeds ONCE
        assert!(idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_a", 2000).unwrap());
        // Replay MUST fail
        assert!(!idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_a", 2001).unwrap());
    }

    #[test]
    fn iss21_allocate_port_with_hint_avoids_leased_and_live_bound_ports() {
        let dir = TempDirGuard::new("port-hints");
        let idx = index::LocalIndex::open(&dir.0.join("index.sqlite")).unwrap();

        // Bind a live TCP listener on a port in 18100..=18999
        let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = u32::from(live_listener.local_addr().unwrap().port());

        // Hinting a live-bound port must fall back to a free port in 18100..=18999
        let p_live_fallback = idx
            .allocate_port_with_hint("proj_live", "web", Some(live_port))
            .unwrap();
        assert_ne!(p_live_fallback, live_port);
        assert!((18100..=18999).contains(&p_live_fallback));

        // Hinting a free preferred port honors it for Project 1, then allocates a different port for Project 2
        let free_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pref = u32::from(free_probe.local_addr().unwrap().port());
        drop(free_probe);

        let p1 = idx
            .allocate_port_with_hint("proj_1", "db", Some(pref))
            .unwrap();
        assert_eq!(p1, pref);

        let p2 = idx
            .allocate_port_with_hint("proj_2", "db", Some(pref))
            .unwrap();
        assert_ne!(p2, pref);
        assert!((18100..=18999).contains(&p2));
    }
}
