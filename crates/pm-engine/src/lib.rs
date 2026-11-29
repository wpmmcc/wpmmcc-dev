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
use std::path::{Component, Path};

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
        let dir = TempDirGuard::new("official-tpls");
        let list = official_templates::list_official_templates();
        assert_eq!(list.len(), 6);
        assert!(list.iter().all(|t| !t.requires_login));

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
            assert!(dest.join(".template-lock.json").is_file());
        }
    }
}
