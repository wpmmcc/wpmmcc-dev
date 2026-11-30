//! Living `.tplpkg` template engine:
//! - Secret-safe `.tplpkg` (`.tar.zst`) packing
//! - Zero-write dry-run preview with Zip-Slip / symlink / script hook detection
//! - Initial import with `.template-lock.json` provenance tracking
//! - Copier-inspired non-destructive living upgrade preserving user business code

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_env_providers::redact_secrets;
use wpmmcc_protocol::{
    ProjectMode, ProjectProfile, TemplateImportReport, TemplateManifest, TemplatePreviewReport,
    TemplateUpgradeReport, WpmmccProject,
};

use crate::{
    PmError, atomic_write_bytes_in_sandbox, checkpoint, create_dir_in_sandbox,
    is_workspace_excluded, normalize_safe_rel_path, resolve_sandbox_path_no_symlink, sha256_hex,
    slugify_name, validate_safe_id,
};

const TEMPLATE_LOCK_FILE: &str = ".template-lock.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateLock {
    pub schema_version: String,
    pub template_id: String,
    pub template_version: String,
    pub source_path: String,
    pub managed_files: BTreeMap<String, String>,
    pub updated_at: String,
}

/// Default scaffold files owned by living template upgrades (never user business code).
pub fn default_managed_paths() -> Vec<String> {
    vec![
        "workspace.toml".to_string(),
        "run.json".to_string(),
        "AGENTS.md".to_string(),
        ".agents/skills/wpmmcc-workflow/SKILL.md".to_string(),
        "standards/constitution.md".to_string(),
        ".env.prod.example".to_string(),
    ]
}

/// Pack a clean local workspace into a `.tplpkg` archive after blocking any leaked secrets.
pub fn pack_template(
    project_root: &Path,
    output_path: &Path,
    template_id: &str,
    name: &str,
    version: &str,
    description: &str,
) -> Result<TemplateManifest, PmError> {
    let clean_id = validate_safe_id(template_id, "template_id")?;
    let clean_name = name.trim();
    if clean_name.is_empty() {
        return Err(PmError::InvalidParam("模板名称不能为空".to_string()));
    }
    let clean_ver = version.trim();
    if clean_ver.is_empty() {
        return Err(PmError::InvalidParam("模板版本号不能为空".to_string()));
    }

    let canonical_root = fs::canonicalize(project_root)?;
    let profile = load_project_profile(&canonical_root);
    let managed_paths = default_managed_paths();
    let manifest = TemplateManifest {
        schema_version: "1.0".to_string(),
        template_id: clean_id,
        name: clean_name.to_string(),
        version: clean_ver.to_string(),
        profile,
        description: description.trim().to_string(),
        author: "local-author".to_string(),
        managed_paths,
        created_at: Utc::now().to_rfc3339(),
    };

    let wizard_schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": manifest.name,
        "type": "object",
        "required": ["project_name"],
        "properties": {
            "project_name": {
                "type": "string",
                "title": "项目名称",
                "default": manifest.name
            },
            "profile": {
                "type": "string",
                "title": "项目领域类型",
                "default": manifest.profile.as_str()
            }
        }
    });

    let mut files = collect_template_source_files(&canonical_root)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    // Secret firewall: abort packing if any UTF-8 file appears to contain credentials.
    for (rel_posix, abs_path) in &files {
        let bytes = fs::read(abs_path)?;
        if let Ok(text) = std::str::from_utf8(&bytes)
            && redact_secrets(text) != text
        {
            return Err(PmError::SecretDetected(format!(
                "文件 `{rel_posix}` 含疑似明文密钥，禁止打包进可分发模板"
            )));
        }
    }

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = output_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".tplpkg.{}.tmp", Uuid::new_v4()));

    {
        let out_file = File::create(&tmp_path)?;
        let encoder = zstd::stream::Encoder::new(out_file, 3)
            .map_err(|e| PmError::ArchiveError(format!("初始化 zstd 编码器失败: {e}")))?;
        let mut builder = tar::Builder::new(encoder);

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        append_in_memory_file(&mut builder, "template.json", &manifest_bytes)?;
        let wizard_bytes = serde_json::to_vec_pretty(&wizard_schema)?;
        append_in_memory_file(&mut builder, "wizard.schema.json", &wizard_bytes)?;

        for (rel_posix, abs_path) in &files {
            builder
                .append_path_with_name(abs_path, format!("scaffold/{rel_posix}"))
                .map_err(|e| {
                    PmError::ArchiveError(format!("写入模板文件 scaffold/{rel_posix} 失败: {e}"))
                })?;
        }

        let encoder = builder
            .into_inner()
            .map_err(|e| PmError::ArchiveError(format!("封装模板归档失败: {e}")))?;
        encoder
            .finish()
            .map_err(|e| PmError::ArchiveError(format!("完成 zstd 模板流失败: {e}")))?;
    }

    fs::rename(&tmp_path, output_path)?;
    Ok(manifest)
}

/// Inspect a `.tplpkg` archive in memory without touching target workspace files.
pub fn preview_template(tplpkg_path: &Path) -> Result<TemplatePreviewReport, PmError> {
    if !tplpkg_path.is_file() {
        return Err(PmError::NotFound(format!(
            "模板包不存在: {}",
            tplpkg_path.display()
        )));
    }
    let bytes = fs::read(tplpkg_path)?;
    let parsed = inspect_archive_bytes(&bytes)?;
    Ok(parsed.report)
}

/// Import a verified `.tplpkg` into `dest_dir` with placeholder substitution and `.template-lock.json`.
pub fn import_template(
    tplpkg_path: &Path,
    dest_dir: &Path,
    project_name: &str,
) -> Result<TemplateImportReport, PmError> {
    let clean_name = project_name.trim();
    if clean_name.is_empty() {
        return Err(PmError::InvalidParam("导入项目名称不能为空".to_string()));
    }
    let bytes = fs::read(tplpkg_path)?;
    let parsed = inspect_archive_bytes(&bytes)?;
    if !parsed.report.safe_to_import {
        return Err(PmError::SecurityBlocked(format!(
            "模板安全预检未通过: {}",
            parsed.report.safety_warnings.join("; ")
        )));
    }

    fs::create_dir_all(dest_dir)?;
    let canonical_dest = fs::canonicalize(dest_dir)?;
    let slug = slugify_name(clean_name);

    // Pre-validate every destination path against pre-existing symlinks before writing any file.
    for (rel_posix, _) in &parsed.scaffold_files {
        if is_workspace_excluded(rel_posix) {
            continue;
        }
        resolve_sandbox_path_no_symlink(&canonical_dest, rel_posix)?;
    }

    let managed_set: BTreeSet<String> = parsed.report.manifest.managed_paths.iter().cloned().collect();
    let mut managed_hashes = BTreeMap::new();
    let mut imported_files_count = 0u32;

    for (rel_posix, raw_content) in &parsed.scaffold_files {
        if is_workspace_excluded(rel_posix) {
            continue;
        }
        let rendered = render_placeholders(raw_content, clean_name, &slug);
        atomic_write_bytes_in_sandbox(&canonical_dest, rel_posix, &rendered)?;
        imported_files_count = imported_files_count.saturating_add(1);
        if managed_set.contains(rel_posix) {
            managed_hashes.insert(rel_posix.clone(), sha256_hex(&rendered));
        }
    }

    // Ensure project governance skeleton & fresh unique identity
    for sub in [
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
        ".wpmmcc-dev/artifacts",
    ] {
        create_dir_in_sandbox(&canonical_dest, sub)?;
    }

    let project_id = format!("proj_{}", Uuid::new_v4().simple());
    let mut project = WpmmccProject {
        schema_version: "1.0".to_string(),
        project_id: project_id.clone(),
        slug: slug.clone(),
        name: clean_name.to_string(),
        profile: parsed.report.manifest.profile,
        mode: ProjectMode::DevLocal,
        governance_level: "soft_advisory".to_string(),
        created_at: Utc::now().to_rfc3339(),
        spec_frozen: false,
    };
    let proj_json_path = resolve_sandbox_path_no_symlink(&canonical_dest, "wpmmcc.json")?;
    if let Ok(existing_raw) = fs::read_to_string(&proj_json_path)
        && let Ok(mut existing_proj) = serde_json::from_str::<WpmmccProject>(&existing_raw)
    {
        existing_proj.project_id = project_id;
        existing_proj.slug = slug;
        existing_proj.name = clean_name.to_string();
        existing_proj.created_at = Utc::now().to_rfc3339();
        project = existing_proj;
    }
    let proj_bytes = format!("{}\n", serde_json::to_string_pretty(&project)?);
    atomic_write_bytes_in_sandbox(&canonical_dest, "wpmmcc.json", proj_bytes.as_bytes())?;

    let lock = TemplateLock {
        schema_version: "1.0".to_string(),
        template_id: parsed.report.manifest.template_id.clone(),
        template_version: parsed.report.manifest.version.clone(),
        source_path: tplpkg_path.to_string_lossy().to_string(),
        managed_files: managed_hashes,
        updated_at: Utc::now().to_rfc3339(),
    };
    let lock_bytes = format!("{}\n", serde_json::to_string_pretty(&lock)?);
    atomic_write_bytes_in_sandbox(&canonical_dest, TEMPLATE_LOCK_FILE, lock_bytes.as_bytes())?;

    Ok(TemplateImportReport {
        project,
        project_dir: canonical_dest.to_string_lossy().to_string(),
        template_id: lock.template_id,
        template_version: lock.template_version,
        imported_files_count,
        managed_files_count: lock.managed_files.len().min(u32::MAX as usize) as u32,
    })
}

/// Perform a living upgrade on an imported project: creates a shadow checkpoint,
/// updates ONLY `managed_paths`, and preserves all user business code.
pub fn upgrade_template(
    project_root: &Path,
    tplpkg_path: &Path,
) -> Result<TemplateUpgradeReport, PmError> {
    let canonical_root = fs::canonicalize(project_root)?;
    let lock_path = canonical_root.join(TEMPLATE_LOCK_FILE);
    let lock_raw = fs::read_to_string(&lock_path)
        .map_err(|_| PmError::NotFound("当前项目缺少 .template-lock.json，无法执行模板平滑升级".to_string()))?;
    let mut lock: TemplateLock = serde_json::from_str(&lock_raw)?;

    let proj_raw = fs::read_to_string(canonical_root.join("wpmmcc.json"))?;
    let project: WpmmccProject = serde_json::from_str(&proj_raw)?;

    let bytes = fs::read(tplpkg_path)?;
    let parsed = inspect_archive_bytes(&bytes)?;
    if !parsed.report.safe_to_import {
        return Err(PmError::SecurityBlocked(format!(
            "新模板包安全预检未通过: {}",
            parsed.report.safety_warnings.join("; ")
        )));
    }

    let from_version = lock.template_version.clone();
    let to_version = parsed.report.manifest.version.clone();

    let managed_set: BTreeSet<String> = parsed.report.manifest.managed_paths.iter().cloned().collect();
    // Pre-validate every managed path before creating checkpoint or mutating workspace.
    for (rel_posix, _) in &parsed.scaffold_files {
        if !managed_set.contains(rel_posix) || is_workspace_excluded(rel_posix) {
            continue;
        }
        resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)?;
    }

    // Always capture an automatic shadow snapshot first so user customizations remain recoverable.
    let safety_cp = checkpoint::create_checkpoint(
        &canonical_root,
        &format!("Auto checkpoint before template upgrade to {to_version}"),
    )?;

    let mut updated_files = Vec::new();
    let mut conflict_warnings = Vec::new();

    for (rel_posix, raw_content) in &parsed.scaffold_files {
        if !managed_set.contains(rel_posix) || is_workspace_excluded(rel_posix) {
            continue;
        }
        let target = resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)?;
        if target.is_file()
            && let Some(prev_hash) = lock.managed_files.get(rel_posix)
        {
            let cur_bytes = fs::read(&target)?;
            if &sha256_hex(&cur_bytes) != prev_hash {
                conflict_warnings.push(format!(
                    "受控文件 `{rel_posix}` 存在本地改动，已通过升级前快照 `{}` 保留备份后更新。",
                    safety_cp.checkpoint_id
                ));
            }
        }
        let rendered = render_placeholders(raw_content, &project.name, &project.slug);
        atomic_write_bytes_in_sandbox(&canonical_root, rel_posix, &rendered)?;
        lock.managed_files
            .insert(rel_posix.clone(), sha256_hex(&rendered));
        updated_files.push(rel_posix.clone());
    }

    let updated_set: BTreeSet<&str> = updated_files.iter().map(String::as_str).collect();
    let preserved_user_files = collect_template_source_files(&canonical_root)?
        .into_iter()
        .map(|(rel, _)| rel)
        .filter(|rel| !updated_set.contains(rel.as_str()))
        .collect::<Vec<_>>();

    lock.template_id = parsed.report.manifest.template_id;
    lock.template_version = to_version.clone();
    lock.source_path = tplpkg_path.to_string_lossy().to_string();
    lock.updated_at = Utc::now().to_rfc3339();
    let lock_bytes = format!("{}\n", serde_json::to_string_pretty(&lock)?);
    atomic_write_bytes_in_sandbox(&canonical_root, TEMPLATE_LOCK_FILE, lock_bytes.as_bytes())?;

    Ok(TemplateUpgradeReport {
        template_id: lock.template_id,
        from_version,
        to_version,
        safety_checkpoint_id: safety_cp.checkpoint_id,
        updated_files,
        preserved_user_files,
        conflict_warnings,
    })
}

struct ParsedTemplateArchive {
    report: TemplatePreviewReport,
    scaffold_files: Vec<(String, Vec<u8>)>,
}

fn inspect_archive_bytes(bytes: &[u8]) -> Result<ParsedTemplateArchive, PmError> {
    let decoder = zstd::stream::Decoder::new(bytes)
        .map_err(|e| PmError::ArchiveError(format!("解压模板 .tplpkg 失败: {e}")))?;
    let mut archive = tar::Archive::new(decoder);

    let mut manifest_opt: Option<TemplateManifest> = None;
    let mut scaffold_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut safety_warnings: Vec<String> = Vec::new();
    let mut security_fatal = false;

    for entry_res in archive
        .entries()
        .map_err(|e| PmError::ArchiveError(format!("读取模板归档失败: {e}")))?
    {
        let mut entry =
            entry_res.map_err(|e| PmError::ArchiveError(format!("读取模板成员失败: {e}")))?;
        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() || (!kind.is_file() && !kind.is_dir()) {
            security_fatal = true;
            safety_warnings.push("包含禁止的符号链接/硬链接条目".to_string());
            continue;
        }
        let Ok(raw_path) = entry.path() else {
            security_fatal = true;
            safety_warnings.push("存在无法解析路径的归档条目".to_string());
            continue;
        };
        let norm = match normalize_safe_rel_path(&raw_path) {
            Ok(p) => p,
            Err(err) => {
                security_fatal = true;
                safety_warnings.push(err.to_string());
                continue;
            }
        };
        if kind.is_dir() {
            continue;
        }

        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;

        if norm == "template.json" {
            manifest_opt = Some(serde_json::from_slice(&buf)?);
        } else if let Some(rel) = norm.strip_prefix("scaffold/") {
            let lower = rel.to_ascii_lowercase();
            if lower.ends_with(".sh")
                || lower.ends_with(".ps1")
                || lower.ends_with(".bat")
                || lower.ends_with(".exe")
                || lower.contains("postinstall")
            {
                safety_warnings.push(format!(
                    "包含脚本或可执行文件 `{rel}`（wpmmcc-dev 导入时绝不自动执行）"
                ));
            }
            scaffold_files.push((rel.to_string(), buf));
        }
    }

    let manifest = manifest_opt
        .ok_or_else(|| PmError::ArchiveError("模板包缺少必需的 template.json 元数据".to_string()))?;
    let files: Vec<String> = scaffold_files.iter().map(|(p, _)| p.clone()).collect();
    let file_count = files.len().min(u32::MAX as usize) as u32;

    let report = TemplatePreviewReport {
        managed_paths: manifest.managed_paths.clone(),
        manifest,
        file_count,
        files,
        safety_warnings,
        safe_to_import: !security_fatal,
    };

    Ok(ParsedTemplateArchive {
        report,
        scaffold_files,
    })
}

fn append_in_memory_file<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
) -> Result<(), PmError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .map_err(|e| PmError::ArchiveError(format!("写入模板元数据 {path} 失败: {e}")))?;
    Ok(())
}

fn collect_template_source_files(canonical_root: &Path) -> Result<Vec<(String, PathBuf)>, PmError> {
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
        let rel_posix = normalize_safe_rel_path(rel)?;
        if rel_posix == TEMPLATE_LOCK_FILE || is_workspace_excluded(&rel_posix) {
            continue;
        }
        files.push((rel_posix, entry.path().to_path_buf()));
    }
    Ok(files)
}

fn render_placeholders(raw: &[u8], project_name: &str, project_slug: &str) -> Vec<u8> {
    match std::str::from_utf8(raw) {
        Ok(text) => text
            .replace("{{project_name}}", project_name)
            .replace("{{project_slug}}", project_slug)
            .into_bytes(),
        Err(_) => raw.to_vec(),
    }
}

fn load_project_profile(project_root: &Path) -> ProjectProfile {
    fs::read_to_string(project_root.join("wpmmcc.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<WpmmccProject>(&raw).ok())
        .map(|p| p.profile)
        .unwrap_or(ProjectProfile::Web)
}
