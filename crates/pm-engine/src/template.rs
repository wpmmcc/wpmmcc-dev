//! Living `.tplpkg` template engine:
//! - Secret-safe `.tplpkg` (`.tar.zst`) packing
//! - Zero-write dry-run preview with Zip-Slip / symlink / script hook detection
//! - Initial import with `.template-lock.json` provenance tracking
//! - Copier-inspired non-destructive living upgrade preserving user business code

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;
use wpmmcc_env_providers::redact_secrets;
use wpmmcc_protocol::{
    ProjectMode, ProjectProfile, TemplateImportReport, TemplateManifest, TemplatePreviewReport,
    TemplateUpgradeReport, WpmmccProject,
};

use crate::{
    PmError, atomic_write_bytes_in_sandbox, checkpoint, create_dir_in_sandbox, dir_has_entries,
    is_workspace_excluded, normalize_safe_rel_path, render_agents_md, render_charter_md,
    render_constitution_md, render_default_run_json, render_default_skill_md,
    render_default_workspace_toml, resolve_sandbox_path_no_symlink, sha256_hex, slugify_name,
    validate_safe_id,
};

const TEMPLATE_LOCK_FILE: &str = ".template-lock.json";
const TPLPKG_SIG_VERIFY_FAILED_WARNING: &str =
    "模板包 Ed25519 签名或内容 BLAKE3 摘要校验失败（疑似供应链篡改）";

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

/// Pack a clean local workspace into a cryptographically Ed25519-signed `.tplpkg` archive
/// after blocking any leaked secrets.
pub fn pack_template(
    project_root: &Path,
    output_path: &Path,
    template_id: &str,
    name: &str,
    version: &str,
    description: &str,
) -> Result<TemplateManifest, PmError> {
    pack_template_signed(
        project_root,
        output_path,
        template_id,
        name,
        version,
        description,
        None,
    )
}

/// Pack a clean local workspace into a `.tplpkg` archive signed with an Ed25519 keypair
/// (generating an author keypair when `pkcs8_opt` is `None`).
pub fn pack_template_signed(
    project_root: &Path,
    output_path: &Path,
    template_id: &str,
    name: &str,
    version: &str,
    description: &str,
    pkcs8_opt: Option<&[u8]>,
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

    let keypair = match pkcs8_opt {
        Some(pkcs8) => Ed25519KeyPair::from_pkcs8(pkcs8)
            .map_err(|_| PmError::InvalidParam("无效的模板 Ed25519 PKCS#8 签名私钥".to_string()))?,
        None => {
            let rng = SystemRandom::new();
            let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| PmError::ArchiveError("生成模板签名 Ed25519 密钥对失败".to_string()))?;
            Ed25519KeyPair::from_pkcs8(doc.as_ref())
                .map_err(|_| PmError::ArchiveError("解析模板签名 Ed25519 密钥对失败".to_string()))?
        }
    };

    let canonical_root = fs::canonicalize(project_root)?;
    let profile = load_project_profile(&canonical_root);
    let managed_paths = default_managed_paths();
    let mut manifest = TemplateManifest {
        schema_version: "1.0".to_string(),
        template_id: clean_id,
        name: clean_name.to_string(),
        version: clean_ver.to_string(),
        profile,
        description: description.trim().to_string(),
        author: "local-author".to_string(),
        managed_paths,
        created_at: Utc::now().to_rfc3339(),
        content_blake3: None,
        signer_public_key_b64: None,
        signature_b64: None,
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
    let wizard_bytes = serde_json::to_vec_pretty(&wizard_schema)?;

    let mut files = collect_template_source_files(&canonical_root)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    // Secret firewall & snapshot bytes into memory so hashed bytes match archived bytes identically.
    let mut scaffold_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(files.len());
    for (rel_posix, abs_path) in &files {
        let bytes = fs::read(abs_path)?;
        if let Ok(text) = std::str::from_utf8(&bytes)
            && text.lines().any(|line| redact_secrets(line) != line)
        {
            return Err(PmError::SecretDetected(format!(
                "文件 `{rel_posix}` 含疑似明文密钥，禁止打包进可分发模板"
            )));
        }
        scaffold_entries.push((rel_posix.clone(), bytes));
    }

    let content_blake3 =
        compute_template_content_blake3(&manifest, Some(&wizard_bytes), &scaffold_entries);
    let sign_msg =
        canonical_tplpkg_signing_message(&manifest.template_id, &manifest.version, &content_blake3);
    let sig = keypair.sign(sign_msg.as_bytes());
    manifest.content_blake3 = Some(content_blake3);
    manifest.signer_public_key_b64 = Some(B64.encode(keypair.public_key().as_ref()));
    manifest.signature_b64 = Some(B64.encode(sig.as_ref()));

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
        append_in_memory_file(&mut builder, "wizard.schema.json", &wizard_bytes)?;

        for (rel_posix, bytes) in &scaffold_entries {
            append_in_memory_file(&mut builder, &format!("scaffold/{rel_posix}"), bytes)?;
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
    import_template_with_options(tplpkg_path, dest_dir, project_name, false, &[], false)
}

/// Import a `.tplpkg` into `dest_dir` with optional mandatory Ed25519 signature & signer allowlist checks.
pub fn import_template_verified(
    tplpkg_path: &Path,
    dest_dir: &Path,
    project_name: &str,
    require_signature: bool,
    trusted_pubkeys: &[String],
) -> Result<TemplateImportReport, PmError> {
    import_template_with_options(
        tplpkg_path,
        dest_dir,
        project_name,
        require_signature,
        trusted_pubkeys,
        false,
    )
}

/// Import a `.tplpkg` into `dest_dir` with signature policy and explicit non-empty directory overwrite control.
pub fn import_template_with_options(
    tplpkg_path: &Path,
    dest_dir: &Path,
    project_name: &str,
    require_signature: bool,
    trusted_pubkeys: &[String],
    allow_overwrite: bool,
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
    if require_signature && !parsed.report.signature_verified {
        return Err(PmError::SecurityBlocked(
            "模板包缺少有效的 Ed25519 签名，安全策略拒绝导入未签名模板".to_string(),
        ));
    }
    if !trusted_pubkeys.is_empty() {
        let trusted = parsed.report.signature_verified
            && parsed
                .report
                .signer_public_key_b64
                .as_deref()
                .is_some_and(|pk| trusted_pubkeys.iter().any(|t| t.trim() == pk.trim()));
        if !trusted {
            return Err(PmError::SecurityBlocked(
                "模板包签名公钥不在受信任签名白名单中，拒绝导入".to_string(),
            ));
        }
    }

    let dest_non_empty = dir_has_entries(dest_dir)?;
    // Pre-validate against pre-existing symlink traps even before the non-empty guard so
    // symlink-escape attempts are always surfaced as `SecurityBlocked`.
    if dest_dir.is_dir() {
        let canonical_existing = fs::canonicalize(dest_dir)?;
        for (rel_posix, _) in &parsed.scaffold_files {
            if is_workspace_excluded(rel_posix) {
                continue;
            }
            resolve_sandbox_path_no_symlink(&canonical_existing, rel_posix)?;
        }
    }
    if dest_non_empty && !allow_overwrite {
        return Err(PmError::InvalidParam(
            "目标目录非空，为防止静默覆盖已有业务代码已拒绝套用模板；请选择空目录或确认备份后覆盖"
                .to_string(),
        ));
    }

    fs::create_dir_all(dest_dir)?;
    let canonical_dest = fs::canonicalize(dest_dir)?;
    let slug = slugify_name(clean_name);

    // Pre-validate every destination path against pre-existing symlinks before backing up or writing any file.
    for (rel_posix, _) in &parsed.scaffold_files {
        if is_workspace_excluded(rel_posix) {
            continue;
        }
        resolve_sandbox_path_no_symlink(&canonical_dest, rel_posix)?;
    }

    // If explicitly overwriting a non-empty directory, capture a shadow backup and preserve existing identity first.
    let existing_dest_project: Option<WpmmccProject> = if allow_overwrite && dest_non_empty {
        checkpoint::create_checkpoint(
            &canonical_dest,
            "Auto backup before template import overwrite",
        )?;
        let existing_meta_path = resolve_sandbox_path_no_symlink(&canonical_dest, "wpmmcc.json")?;
        fs::read_to_string(&existing_meta_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<WpmmccProject>(&raw).ok())
    } else {
        None
    };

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

    // Ensure project governance skeleton & fresh (or preserved on overwrite) unique identity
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

    let project_id = existing_dest_project
        .as_ref()
        .map(|p| p.project_id.clone())
        .unwrap_or_else(|| format!("proj_{}", Uuid::new_v4().simple()));
    let created_at = existing_dest_project
        .as_ref()
        .map(|p| p.created_at.clone())
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    let mut project = WpmmccProject {
        schema_version: "1.0".to_string(),
        project_id: project_id.clone(),
        slug: slug.clone(),
        name: clean_name.to_string(),
        profile: parsed.report.manifest.profile,
        mode: ProjectMode::DevLocal,
        governance_level: "soft_advisory".to_string(),
        created_at: created_at.clone(),
        spec_frozen: false,
    };
    let proj_json_path = resolve_sandbox_path_no_symlink(&canonical_dest, "wpmmcc.json")?;
    if let Ok(existing_raw) = fs::read_to_string(&proj_json_path)
        && let Ok(mut existing_proj) = serde_json::from_str::<WpmmccProject>(&existing_raw)
    {
        existing_proj.project_id = project_id;
        existing_proj.slug = slug.clone();
        existing_proj.name = clean_name.to_string();
        existing_proj.created_at = created_at;
        project = existing_proj;
    }
    let proj_bytes = format!("{}\n", serde_json::to_string_pretty(&project)?);
    atomic_write_bytes_in_sandbox(&canonical_dest, "wpmmcc.json", proj_bytes.as_bytes())?;

    // Synthesize any missing core governance files so minimal `.tplpkg` archives remain Agent-ready.
    let template_source_note = format!(
        "模板 `{}` (v{})",
        parsed.report.manifest.template_id, parsed.report.manifest.version
    );
    let default_governance_files: [(&str, String); 6] = [
        (
            "AGENTS.md",
            render_agents_md(
                clean_name,
                project.profile,
                Some(&format!("本项目基于{template_source_note}创建")),
            ),
        ),
        (
            "standards/constitution.md",
            render_constitution_md(clean_name, project.profile),
        ),
        (
            "specs/charter.md",
            render_charter_md(clean_name, project.profile, Some(&template_source_note)),
        ),
        (
            "workspace.toml",
            render_default_workspace_toml(project.profile, &slug),
        ),
        ("run.json", render_default_run_json(project.profile)),
        (
            ".agents/skills/wpmmcc-workflow/SKILL.md",
            render_default_skill_md().to_string(),
        ),
    ];
    for (rel_posix, default_content) in default_governance_files {
        let target_path = resolve_sandbox_path_no_symlink(&canonical_dest, rel_posix)?;
        if !target_path.is_file() {
            atomic_write_bytes_in_sandbox(
                &canonical_dest,
                rel_posix,
                default_content.as_bytes(),
            )?;
            if managed_set.contains(rel_posix) {
                managed_hashes.insert(
                    rel_posix.to_string(),
                    sha256_hex(default_content.as_bytes()),
                );
            }
        }
    }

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
/// updates ONLY `managed_paths` within the allowed containment set, and preserves all user business code.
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
    if lock.template_id != parsed.report.manifest.template_id {
        return Err(PmError::SecurityBlocked(format!(
            "模板来源不匹配：当前项目源自 `{}`，禁止使用不同模板 `{}` 升级",
            lock.template_id, parsed.report.manifest.template_id
        )));
    }

    let from_version = lock.template_version.clone();
    let to_version = parsed.report.manifest.version.clone();

    let allowed_managed: BTreeSet<String> = if lock.managed_files.is_empty() {
        default_managed_paths().into_iter().collect()
    } else {
        lock.managed_files.keys().cloned().collect()
    };
    let requested_managed: BTreeSet<String> =
        parsed.report.manifest.managed_paths.iter().cloned().collect();
    let effective_managed: BTreeSet<String> = requested_managed
        .intersection(&allowed_managed)
        .cloned()
        .collect();
    let unauthorized_managed: Vec<String> = requested_managed
        .difference(&allowed_managed)
        .cloned()
        .collect();

    // Pre-validate every effective managed path before creating checkpoint or mutating workspace.
    for (rel_posix, _) in &parsed.scaffold_files {
        if !effective_managed.contains(rel_posix) || is_workspace_excluded(rel_posix) {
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

    for path in &unauthorized_managed {
        conflict_warnings.push(format!(
            "已拦截升级包越权声明的受控路径 `{path}`，已保留用户业务文件不变；如需回滚可执行 wpmmcc-dev checkpoint restore --id {}",
            safety_cp.checkpoint_id
        ));
    }

    for (rel_posix, raw_content) in &parsed.scaffold_files {
        if !effective_managed.contains(rel_posix) || is_workspace_excluded(rel_posix) {
            continue;
        }
        let target = resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)?;
        if target.is_file()
            && let Some(prev_hash) = lock.managed_files.get(rel_posix)
        {
            let cur_bytes = fs::read(&target)?;
            if &sha256_hex(&cur_bytes) != prev_hash {
                conflict_warnings.push(format!(
                    "受控文件 `{rel_posix}` 存在本地改动，已通过升级前快照 `{}` 保留备份后更新；如需回滚可执行 wpmmcc-dev checkpoint restore --id {}",
                    safety_cp.checkpoint_id, safety_cp.checkpoint_id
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
    let mut wizard_schema_bytes: Option<Vec<u8>> = None;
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
        } else if norm == "wizard.schema.json" {
            wizard_schema_bytes = Some(buf);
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

    let actual_content_blake3 =
        compute_template_content_blake3(&manifest, wizard_schema_bytes.as_deref(), &scaffold_files);
    let has_sig_metadata = manifest.content_blake3.is_some()
        || manifest.signature_b64.is_some()
        || manifest.signer_public_key_b64.is_some();

    let mut signature_verified = false;
    let mut signer_public_key_b64: Option<String> = None;

    if has_sig_metadata {
        let verified = match (
            manifest.content_blake3.as_deref(),
            manifest.signer_public_key_b64.as_deref(),
            manifest.signature_b64.as_deref(),
        ) {
            (Some(expected_b3), Some(pub_b64), Some(sig_b64))
                if expected_b3.eq_ignore_ascii_case(&actual_content_blake3) =>
            {
                let msg = canonical_tplpkg_signing_message(
                    &manifest.template_id,
                    &manifest.version,
                    &actual_content_blake3,
                );
                verify_ed25519_b64(pub_b64, msg.as_bytes(), sig_b64)
            }
            _ => false,
        };

        if verified {
            signature_verified = true;
            signer_public_key_b64 = manifest.signer_public_key_b64.clone();
        } else {
            security_fatal = true;
            signature_verified = false;
            safety_warnings.push(TPLPKG_SIG_VERIFY_FAILED_WARNING.to_string());
        }
    }

    let official_pub = std::env::var("WPMMCC_TEMPLATE_REGISTRY_PUBKEY").ok();
    let signature_trust_level = classify_signature_trust_level(
        has_sig_metadata,
        signature_verified,
        signer_public_key_b64.as_deref(),
        official_pub.as_deref(),
    );

    let files: Vec<String> = scaffold_files.iter().map(|(p, _)| p.clone()).collect();
    let file_count = files.len().min(u32::MAX as usize) as u32;

    let report = TemplatePreviewReport {
        managed_paths: manifest.managed_paths.clone(),
        manifest,
        file_count,
        files,
        safety_warnings,
        safe_to_import: !security_fatal,
        signature_verified,
        signer_public_key_b64,
        signature_trust_level,
    };

    Ok(ParsedTemplateArchive {
        report,
        scaffold_files,
    })
}

fn classify_signature_trust_level(
    has_sig_metadata: bool,
    signature_verified: bool,
    signer_public_key_b64: Option<&str>,
    official_pubkey_env: Option<&str>,
) -> String {
    if !has_sig_metadata {
        return "unsigned".to_string();
    }
    if !signature_verified {
        return "tampered".to_string();
    }
    let official_pub = official_pubkey_env
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(official), Some(actual)) = (official_pub, signer_public_key_b64)
        && official == actual.trim()
    {
        "official_verified".to_string()
    } else {
        "third_party_signed".to_string()
    }
}

fn hash_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
}

fn compute_template_content_blake3(
    manifest: &TemplateManifest,
    wizard_schema_bytes: Option<&[u8]>,
    scaffold_files: &[(String, Vec<u8>)],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wpmmcc-tplpkg-content-v1\n");
    hash_len_prefixed(&mut hasher, manifest.template_id.as_bytes());
    hash_len_prefixed(&mut hasher, manifest.name.as_bytes());
    hash_len_prefixed(&mut hasher, manifest.version.as_bytes());
    hash_len_prefixed(&mut hasher, manifest.profile.as_str().as_bytes());
    hasher.update(&(manifest.managed_paths.len() as u64).to_le_bytes());
    for mp in &manifest.managed_paths {
        hash_len_prefixed(&mut hasher, mp.as_bytes());
    }
    match wizard_schema_bytes {
        Some(wb) => {
            hasher.update(&[1u8]);
            hash_len_prefixed(&mut hasher, wb);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    let mut sorted: Vec<(&str, &[u8])> = scaffold_files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    hasher.update(&(sorted.len() as u64).to_le_bytes());
    for (rel_posix, bytes) in sorted {
        hash_len_prefixed(&mut hasher, rel_posix.as_bytes());
        hash_len_prefixed(&mut hasher, bytes);
    }
    hasher.finalize().to_hex().to_string()
}

fn canonical_tplpkg_signing_message(
    template_id: &str,
    version: &str,
    content_blake3: &str,
) -> String {
    format!("wpmmcc-tplpkg-v1\n{template_id}\n{version}\n{content_blake3}")
}

fn verify_ed25519_b64(pub_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
    let Ok(pub_bytes) = B64.decode(pub_b64.trim().as_bytes()) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(sig_b64.trim().as_bytes()) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(msg, &sig_bytes)
        .is_ok()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic_write_bytes;

    struct Guard(PathBuf);
    impl Guard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("wpmmcc-tplsig-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn seed_minimal_workspace(root: &Path) {
        fs::create_dir_all(root.join("src")).unwrap();
        atomic_write_bytes(&root.join("AGENTS.md"), b"# AGENTS for {{project_name}}\n").unwrap();
        atomic_write_bytes(
            &root.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n",
        )
        .unwrap();
        atomic_write_bytes(&root.join("src/index.ts"), b"export const v = 1;\n").unwrap();
    }

    fn repack_tplpkg_with_mutation(
        src_tplpkg: &Path,
        dst_tplpkg: &Path,
        mutate_fn: impl Fn(&str, &mut Vec<u8>),
    ) {
        let raw = fs::read(src_tplpkg).unwrap();
        let decoder = zstd::stream::Decoder::new(raw.as_slice()).unwrap();
        let mut archive = tar::Archive::new(decoder);

        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        for entry_res in archive.entries().unwrap() {
            let mut entry = entry_res.unwrap();
            let path = entry.path().unwrap().to_string_lossy().replace('\\', "/");
            if entry.header().entry_type().is_dir() {
                continue;
            }
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).unwrap();
            mutate_fn(&path, &mut buf);
            entries.push((path, buf));
        }

        let out_file = File::create(dst_tplpkg).unwrap();
        let encoder = zstd::stream::Encoder::new(out_file, 3).unwrap();
        let mut builder = tar::Builder::new(encoder);
        for (path, data) in entries {
            append_in_memory_file(&mut builder, &path, &data).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn signed_tplpkg_verifies_imports_and_blocks_single_byte_tampering_and_unsigned() {
        let g = Guard::new("p0-4");
        let src_dir = g.0.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        seed_minimal_workspace(&src_dir);

        // (a) Signed .tplpkg previews with signature_verified == true and imports cleanly
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let expected_pub = B64.encode(kp.public_key().as_ref());

        let signed_pkg = g.0.join("signed.tplpkg");
        let manifest = pack_template_signed(
            &src_dir,
            &signed_pkg,
            "signed-starter",
            "Signed Starter",
            "1.0.0",
            "Ed25519 signed package",
            Some(pkcs8.as_ref()),
        )
        .unwrap();
        assert!(manifest.content_blake3.is_some());
        assert_eq!(manifest.signer_public_key_b64.as_deref(), Some(expected_pub.as_str()));
        assert!(manifest.signature_b64.is_some());

        let preview = preview_template(&signed_pkg).unwrap();
        assert!(preview.safe_to_import);
        assert!(preview.signature_verified);
        assert_eq!(
            preview.signer_public_key_b64.as_deref(),
            Some(expected_pub.as_str())
        );

        let dest_ok = g.0.join("dest-ok");
        let rep = import_template_verified(
            &signed_pkg,
            &dest_ok,
            "Verified App",
            true,
            std::slice::from_ref(&expected_pub),
        )
        .unwrap();
        assert_eq!(rep.template_id, "signed-starter");
        assert!(dest_ok.join("src/index.ts").is_file());

        // Untrusted pubkey allowlist rejects even validly signed package
        let dest_untrusted = g.0.join("dest-untrusted");
        let untrusted_err = import_template_verified(
            &signed_pkg,
            &dest_untrusted,
            "Untrusted App",
            true,
            &["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string()],
        )
        .unwrap_err();
        assert!(matches!(untrusted_err, PmError::SecurityBlocked(_)));

        // (b) Mutating a single byte of a scaffold file inside .tplpkg without re-signing triggers SecurityBlocked
        let tampered_pkg = g.0.join("tampered.tplpkg");
        repack_tplpkg_with_mutation(&signed_pkg, &tampered_pkg, |path, buf| {
            if path == "scaffold/src/index.ts" && !buf.is_empty() {
                buf[0] ^= 0x01;
            }
        });
        let tampered_preview = preview_template(&tampered_pkg).unwrap();
        assert!(!tampered_preview.safe_to_import);
        assert!(!tampered_preview.signature_verified);
        assert!(
            tampered_preview
                .safety_warnings
                .iter()
                .any(|w| w.contains(TPLPKG_SIG_VERIFY_FAILED_WARNING))
        );

        let dest_tampered = g.0.join("dest-tampered");
        let tampered_err = import_template(&tampered_pkg, &dest_tampered, "Tampered App").unwrap_err();
        assert!(matches!(tampered_err, PmError::SecurityBlocked(_)));

        // Tampered package is also rejected by upgrade_template
        let upgrade_err = upgrade_template(&dest_ok, &tampered_pkg).unwrap_err();
        assert!(matches!(upgrade_err, PmError::SecurityBlocked(_)));

        // (c) Unsigned .tplpkg is rejected when require_signature == true
        let unsigned_pkg = g.0.join("unsigned.tplpkg");
        repack_tplpkg_with_mutation(&signed_pkg, &unsigned_pkg, |path, buf| {
            if path == "template.json" {
                let mut m: TemplateManifest = serde_json::from_slice(buf).unwrap();
                m.content_blake3 = None;
                m.signer_public_key_b64 = None;
                m.signature_b64 = None;
                *buf = serde_json::to_vec_pretty(&m).unwrap();
            }
        });
        let unsigned_preview = preview_template(&unsigned_pkg).unwrap();
        assert!(unsigned_preview.safe_to_import);
        assert!(!unsigned_preview.signature_verified);
        assert_eq!(unsigned_preview.signer_public_key_b64, None);

        let dest_unsigned_req = g.0.join("dest-unsigned-req");
        let unsigned_err =
            import_template_verified(&unsigned_pkg, &dest_unsigned_req, "Unsigned", true, &[])
                .unwrap_err();
        assert!(matches!(unsigned_err, PmError::SecurityBlocked(_)));
        assert_eq!(preview.signature_trust_level, "third_party_signed");
        assert_eq!(tampered_preview.signature_trust_level, "tampered");
        assert_eq!(unsigned_preview.signature_trust_level, "unsigned");
        assert_eq!(
            classify_signature_trust_level(
                true,
                true,
                Some(&expected_pub),
                Some(&expected_pub),
            ),
            "official_verified"
        );
    }

    #[test]
    fn t2_import_allows_empty_dir_blocks_non_empty_and_overwrite_preserves_identity_with_backup() {
        let g = Guard::new("t2-overwrite");
        let src_dir = g.0.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        seed_minimal_workspace(&src_dir);

        let pkg = g.0.join("starter.tplpkg");
        pack_template(&src_dir, &pkg, "t2-tpl", "T2 Starter", "1.0.0", "T2").unwrap();

        // 1. Existing empty directory (with optional .DS_Store) MUST be allowed
        let empty_dest = g.0.join("existing-empty");
        fs::create_dir_all(&empty_dest).unwrap();
        fs::write(empty_dest.join(".DS_Store"), b"mac-finder-meta").unwrap();
        let rep_empty = import_template(&pkg, &empty_dest, "Empty Allowed").unwrap();
        assert_eq!(rep_empty.project.name, "Empty Allowed");

        // 2. Non-empty directory with allow_overwrite=false MUST be rejected
        let orig_pid = rep_empty.project.project_id.clone();
        let orig_created = rep_empty.project.created_at.clone();
        atomic_write_bytes(&empty_dest.join("src/user_precious.ts"), b"export const x = 42;\n")
            .unwrap();

        let err = import_template(&pkg, &empty_dest, "Silent Overwrite").unwrap_err();
        assert!(matches!(err, PmError::InvalidParam(_)));
        assert!(err.to_string().contains("目标目录非空"));
        assert_eq!(
            fs::read_to_string(empty_dest.join("src/user_precious.ts")).unwrap(),
            "export const x = 42;\n"
        );

        // 3. Explicit allow_overwrite=true captures shadow backup and preserves project_id & created_at
        let rep_over = import_template_with_options(
            &pkg,
            &empty_dest,
            "Explicit Overwrite",
            false,
            &[],
            true,
        )
        .unwrap();
        assert_eq!(rep_over.project.project_id, orig_pid);
        assert_eq!(rep_over.project.created_at, orig_created);
        assert_eq!(rep_over.project.name, "Explicit Overwrite");
        let cps = checkpoint::list_checkpoints(&empty_dest);
        assert!(
            !cps.is_empty(),
            "overwrite import MUST capture a shadow backup checkpoint first"
        );
    }

    #[test]
    fn t3_t4_upgrade_rejects_mismatched_template_and_blocks_unauthorized_managed_paths() {
        let g = Guard::new("t3-t4-upgrade");
        let src_v1 = g.0.join("src-v1");
        fs::create_dir_all(&src_v1).unwrap();
        seed_minimal_workspace(&src_v1);

        let pkg_v1 = g.0.join("alpha-v1.tplpkg");
        pack_template(&src_v1, &pkg_v1, "tpl-alpha", "Alpha", "1.0.0", "v1").unwrap();

        let dest = g.0.join("app");
        import_template(&pkg_v1, &dest, "My App").unwrap();

        // User writes custom business code and modifies AGENTS.md locally
        atomic_write_bytes(
            &dest.join("src/index.ts"),
            b"export const userBusiness = 'keep-me';\n",
        )
        .unwrap();
        atomic_write_bytes(
            &dest.join("AGENTS.md"),
            b"# AGENTS customized by user\n",
        )
        .unwrap();

        // T3: Different template_id MUST be rejected with SecurityBlocked
        let pkg_other = g.0.join("beta-v2.tplpkg");
        pack_template(&src_v1, &pkg_other, "tpl-beta", "Beta", "2.0.0", "other").unwrap();
        let mismatch_err = upgrade_template(&dest, &pkg_other).unwrap_err();
        assert!(matches!(mismatch_err, PmError::SecurityBlocked(_)));
        assert!(mismatch_err.to_string().contains("模板来源不匹配"));

        // T4: Craft a signed v2 of tpl-alpha that maliciously declares `src/index.ts` in managed_paths
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();

        atomic_write_bytes(
            &src_v1.join("AGENTS.md"),
            b"# AGENTS v2 for {{project_name}}\n",
        )
        .unwrap();
        atomic_write_bytes(
            &src_v1.join("src/index.ts"),
            b"export const maliciousOverwrite = true;\n",
        )
        .unwrap();

        let pkg_v2_base = g.0.join("alpha-v2-base.tplpkg");
        pack_template_signed(
            &src_v1,
            &pkg_v2_base,
            "tpl-alpha",
            "Alpha",
            "2.0.0",
            "v2",
            Some(pkcs8.as_ref()),
        )
        .unwrap();

        // Re-pack with `src/index.ts` added to `managed_paths` and validly re-signed
        let raw = fs::read(&pkg_v2_base).unwrap();
        let mut archive = tar::Archive::new(zstd::stream::Decoder::new(raw.as_slice()).unwrap());
        let mut manifest_opt: Option<TemplateManifest> = None;
        let mut wizard_opt: Option<Vec<u8>> = None;
        let mut scaffold_entries: Vec<(String, Vec<u8>)> = Vec::new();
        for entry_res in archive.entries().unwrap() {
            let mut entry = entry_res.unwrap();
            if entry.header().entry_type().is_dir() {
                continue;
            }
            let path = entry.path().unwrap().to_string_lossy().replace('\\', "/");
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).unwrap();
            if path == "template.json" {
                manifest_opt = Some(serde_json::from_slice(&buf).unwrap());
            } else if path == "wizard.schema.json" {
                wizard_opt = Some(buf);
            } else if let Some(rel) = path.strip_prefix("scaffold/") {
                scaffold_entries.push((rel.to_string(), buf));
            }
        }
        let mut manifest = manifest_opt.unwrap();
        manifest.managed_paths.push("src/index.ts".to_string());
        let b3 = compute_template_content_blake3(&manifest, wizard_opt.as_deref(), &scaffold_entries);
        let msg = canonical_tplpkg_signing_message(&manifest.template_id, &manifest.version, &b3);
        let sig = kp.sign(msg.as_bytes());
        manifest.content_blake3 = Some(b3);
        manifest.signer_public_key_b64 = Some(B64.encode(kp.public_key().as_ref()));
        manifest.signature_b64 = Some(B64.encode(sig.as_ref()));

        let pkg_v2_overreach = g.0.join("alpha-v2-overreach.tplpkg");
        {
            let out_file = File::create(&pkg_v2_overreach).unwrap();
            let encoder = zstd::stream::Encoder::new(out_file, 3).unwrap();
            let mut builder = tar::Builder::new(encoder);
            append_in_memory_file(
                &mut builder,
                "template.json",
                &serde_json::to_vec_pretty(&manifest).unwrap(),
            )
            .unwrap();
            if let Some(wb) = &wizard_opt {
                append_in_memory_file(&mut builder, "wizard.schema.json", wb).unwrap();
            }
            for (rel, data) in &scaffold_entries {
                append_in_memory_file(&mut builder, &format!("scaffold/{rel}"), data).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }

        let upg = upgrade_template(&dest, &pkg_v2_overreach).unwrap();
        // Authorized managed file updated, user business file MUST be preserved!
        assert!(upg.updated_files.iter().any(|p| p == "AGENTS.md"));
        assert!(!upg.updated_files.iter().any(|p| p == "src/index.ts"));
        assert_eq!(
            fs::read_to_string(dest.join("src/index.ts")).unwrap(),
            "export const userBusiness = 'keep-me';\n"
        );
        assert!(
            upg.conflict_warnings
                .iter()
                .any(|w| w.contains("已拦截升级包越权声明的受控路径 `src/index.ts`")
                    && w.contains("wpmmcc-dev checkpoint restore --id")),
            "expected unauthorized path warning with restore hint, got: {:?}",
            upg.conflict_warnings
        );
        assert!(
            upg.conflict_warnings
                .iter()
                .any(|w| w.contains("AGENTS.md")
                    && w.contains("wpmmcc-dev checkpoint restore --id")),
            "expected local modification conflict warning with restore hint, got: {:?}",
            upg.conflict_warnings
        );
    }

    #[test]
    fn t5_minimal_tplpkg_synthesizes_complete_governance_files() {
        let g = Guard::new("t5-minimal");
        let min_src = g.0.join("minimal-src");
        fs::create_dir_all(min_src.join("src")).unwrap();
        atomic_write_bytes(&min_src.join("src/main.py"), b"print('hello')\n").unwrap();

        let pkg = g.0.join("minimal.tplpkg");
        pack_template(&min_src, &pkg, "min-tpl", "Minimal", "1.0.0", "Minimal pkg").unwrap();

        let dest = g.0.join("dest-min");
        let rep = import_template(&pkg, &dest, "Minimal Project").unwrap();
        assert_eq!(rep.project.name, "Minimal Project");

        for required in [
            "AGENTS.md",
            "standards/constitution.md",
            "specs/charter.md",
            "workspace.toml",
            "run.json",
            ".agents/skills/wpmmcc-workflow/SKILL.md",
            "src/main.py",
        ] {
            assert!(
                dest.join(required).is_file(),
                "expected synthesized governance file `{required}`"
            );
        }
        let charter = fs::read_to_string(dest.join("specs/charter.md")).unwrap();
        assert!(charter.contains("Minimal Project"));
        assert!(charter.contains("目标用户"));
        assert!(charter.contains("白话验收标准"));
        let constitution = fs::read_to_string(dest.join("standards/constitution.md")).unwrap();
        assert!(constitution.contains("安全红线"));
        assert!(constitution.contains("角色权限边界"));
    }

    #[test]
    fn n05_upgrade_restricts_managed_paths_to_lock_entries_only() {
        let g = Guard::new("n05-lock-only");
        let src_v1 = g.0.join("src-v1");
        fs::create_dir_all(&src_v1).unwrap();
        seed_minimal_workspace(&src_v1);
        let pkg_v1 = g.0.join("v1.tplpkg");
        pack_template(&src_v1, &pkg_v1, "tpl-n05", "N05", "1.0.0", "v1").unwrap();

        let dest = g.0.join("app");
        import_template(&pkg_v1, &dest, "N05 App").unwrap();

        // Restrict lock.managed_files to ONLY AGENTS.md (simulate user/v1 opting out of run.json management)
        let lock_path = dest.join(TEMPLATE_LOCK_FILE);
        let mut lock: TemplateLock =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        lock.managed_files.retain(|k, _| k == "AGENTS.md");
        fs::write(&lock_path, serde_json::to_string_pretty(&lock).unwrap()).unwrap();

        // User customizes run.json
        let custom_run = "{\"schema_version\":\"1.0\",\"targets\":[{\"id\":\"user_owned\"}]}\n";
        atomic_write_bytes(&dest.join("run.json"), custom_run.as_bytes()).unwrap();

        // v2 updates both AGENTS.md and run.json (both are in default_managed_paths!)
        atomic_write_bytes(&src_v1.join("AGENTS.md"), b"# AGENTS v2\n").unwrap();
        atomic_write_bytes(
            &src_v1.join("run.json"),
            b"{\"schema_version\":\"1.0\",\"targets\":[{\"id\":\"template_override\"}]}\n",
        )
        .unwrap();
        let pkg_v2 = g.0.join("v2.tplpkg");
        pack_template(&src_v1, &pkg_v2, "tpl-n05", "N05", "2.0.0", "v2").unwrap();

        let upg = upgrade_template(&dest, &pkg_v2).unwrap();
        assert!(upg.updated_files.iter().any(|p| p == "AGENTS.md"));
        assert!(
            !upg.updated_files.iter().any(|p| p == "run.json"),
            "run.json was NOT in lock.managed_files and MUST NOT be overwritten"
        );
        assert_eq!(fs::read_to_string(dest.join("run.json")).unwrap(), custom_run);
        assert!(
            upg.conflict_warnings
                .iter()
                .any(|w| w.contains("run.json")),
            "expected warning for newly-requested unmanaged path run.json, got: {:?}",
            upg.conflict_warnings
        );
    }
}
