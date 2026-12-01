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
    ProjectMode, ProjectProfile, RunTargetDef, TemplateConflictItem, TemplateImportReport,
    TemplateManifest, TemplatePreviewReport, TemplateUpgradeReport, TemplateWizardField,
    WpmmccProject,
};

use crate::{
    PmError, atomic_write_bytes_in_sandbox, checkpoint, create_dir_in_sandbox, dir_has_entries,
    is_workspace_excluded, normalize_safe_rel_path, remove_file_in_sandbox, render_agents_md,
    render_charter_md, render_constitution_md, render_default_run_json, render_default_skill_md,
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
    #[serde(default)]
    pub wizard_answers: BTreeMap<String, String>,
    #[serde(default)]
    pub pending_target_version: Option<String>,
    #[serde(default)]
    pub pending_managed_paths: Vec<String>,
}

/// Options controlling `.tplpkg` packing (clean skeleton stripping & managed path extension).
#[derive(Debug, Clone)]
pub struct TemplatePackOptions {
    pub clean_skeleton: bool,
    pub extra_managed_paths: Vec<String>,
    pub include_deploy_managed: bool,
}

impl Default for TemplatePackOptions {
    fn default() -> Self {
        Self {
            clean_skeleton: false,
            extra_managed_paths: Vec::new(),
            include_deploy_managed: true,
        }
    }
}

/// Options controlling `.tplpkg` import (overwrite, signature enforcement, wizard answers).
#[derive(Debug, Clone, Default)]
pub struct TemplateImportOptions {
    pub overwrite: bool,
    pub require_signature: bool,
    pub wizard_answers: BTreeMap<String, String>,
}

/// Options controlling living `.tplpkg` upgrade (conflict acceptance, opt-in managed paths, wizard overrides).
#[derive(Debug, Clone, Default)]
pub struct TemplateUpgradeOptions {
    pub accept_conflicts: Vec<String>,
    pub accept_new_managed_paths: Vec<String>,
    pub wizard_answers: BTreeMap<String, String>,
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

fn is_safe_template_manageable_path(rel_posix: &str) -> bool {
    default_managed_paths().iter().any(|p| p == rel_posix)
        || rel_posix.starts_with("deploy/")
        || rel_posix.starts_with(".agents/")
        || rel_posix.starts_with("standards/")
        || rel_posix == "specs/charter.md"
}

fn is_clean_skeleton_excluded(rel_posix: &str) -> bool {
    rel_posix == "wpmmcc.json"
        || (rel_posix.starts_with("board/") && rel_posix.ends_with(".json"))
        || (rel_posix.starts_with("issues/") && rel_posix.ends_with(".json"))
        || (rel_posix.starts_with("decisions/") && rel_posix.ends_with(".json"))
        || rel_posix.starts_with("changes/")
}

fn parameterize_governance_file(
    rel_posix: &str,
    bytes: Vec<u8>,
    src_project: Option<&WpmmccProject>,
) -> Vec<u8> {
    let Some(proj) = src_project else {
        return bytes;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return bytes;
    };
    let src_name = proj.name.trim();
    let src_slug = proj.slug.trim();
    let can_rep_name = !src_name.is_empty() && src_name != "{{project_name}}";
    let can_rep_slug = !src_slug.is_empty() && src_slug != "{{project_slug}}";

    if rel_posix == "workspace.toml" {
        let mut out_lines = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim_start();
            let structural = [
                "schema_version",
                "profile",
                "provider",
                "id",
                "workdir",
                "compose_file",
                "compose_service",
            ]
            .iter()
            .any(|key| {
                trimmed
                    .strip_prefix(key)
                    .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('='))
            });
            if structural {
                out_lines.push(line.to_string());
                continue;
            }
            let mut updated = line.to_string();
            if can_rep_slug {
                updated = updated.replace(src_slug, "{{project_slug}}");
            }
            if can_rep_name && src_name != src_slug {
                updated = updated.replace(src_name, "{{project_name}}");
            }
            out_lines.push(updated);
        }
        let mut out = out_lines.join("\n");
        if text.ends_with('\n') {
            out.push('\n');
        }
        return out.into_bytes();
    }

    if matches!(
        rel_posix,
        "AGENTS.md" | "specs/charter.md" | "standards/constitution.md"
    ) {
        let mut out = text.to_string();
        if can_rep_name && can_rep_slug && src_name != src_slug {
            if src_name.len() >= src_slug.len() {
                out = out.replace(src_name, "{{project_name}}");
                out = out.replace(src_slug, "{{project_slug}}");
            } else {
                out = out.replace(src_slug, "{{project_slug}}");
                out = out.replace(src_name, "{{project_name}}");
            }
        } else if can_rep_name {
            out = out.replace(src_name, "{{project_name}}");
        } else if can_rep_slug {
            out = out.replace(src_slug, "{{project_slug}}");
        }
        return out.into_bytes();
    }

    bytes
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
    pack_template_with_options(
        project_root,
        output_path,
        template_id,
        name,
        version,
        description,
        None,
        &TemplatePackOptions::default(),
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
    pack_template_with_options(
        project_root,
        output_path,
        template_id,
        name,
        version,
        description,
        pkcs8_opt,
        &TemplatePackOptions::default(),
    )
}

/// Pack a local workspace into a signed `.tplpkg` archive with configurable skeleton hygiene and managed paths.
#[allow(clippy::too_many_arguments)]
pub fn pack_template_with_options(
    project_root: &Path,
    output_path: &Path,
    template_id: &str,
    name: &str,
    version: &str,
    description: &str,
    pkcs8_opt: Option<&[u8]>,
    opts: &TemplatePackOptions,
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
    let src_project: Option<WpmmccProject> = fs::read_to_string(canonical_root.join("wpmmcc.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<WpmmccProject>(&raw).ok());
    let profile = src_project
        .as_ref()
        .map(|p| p.profile)
        .unwrap_or_else(|| load_project_profile(&canonical_root));

    let mut files = collect_template_source_files(&canonical_root)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    // Secret firewall & snapshot bytes into memory so hashed bytes match archived bytes identically.
    let mut scaffold_entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(files.len());
    let mut custom_wizard_bytes: Option<Vec<u8>> = None;
    for (rel_posix, abs_path) in &files {
        if rel_posix == "wizard.schema.json" {
            let bytes = fs::read(abs_path)?;
            if let Ok(text) = std::str::from_utf8(&bytes)
                && text.lines().any(|line| redact_secrets(line) != line)
            {
                return Err(PmError::SecretDetected(
                    "文件 `wizard.schema.json` 含疑似明文密钥，禁止打包进可分发模板".to_string(),
                ));
            }
            let _: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                PmError::InvalidParam(format!("wizard.schema.json 不是合法 JSON: {e}"))
            })?;
            custom_wizard_bytes = Some(bytes);
            continue;
        }
        if opts.clean_skeleton && is_clean_skeleton_excluded(rel_posix) {
            continue;
        }
        let mut bytes = fs::read(abs_path)?;
        if let Ok(text) = std::str::from_utf8(&bytes)
            && text.lines().any(|line| redact_secrets(line) != line)
        {
            return Err(PmError::SecretDetected(format!(
                "文件 `{rel_posix}` 含疑似明文密钥，禁止打包进可分发模板"
            )));
        }
        if opts.clean_skeleton {
            bytes = parameterize_governance_file(rel_posix, bytes, src_project.as_ref());
        }
        scaffold_entries.push((rel_posix.clone(), bytes));
    }

    // Build managed_paths: default governance + existing `deploy/*` + safe `extra_managed_paths`.
    let mut managed_paths = default_managed_paths();
    let mut managed_seen: BTreeSet<String> = managed_paths.iter().cloned().collect();
    if opts.include_deploy_managed {
        for (rel_posix, _) in &scaffold_entries {
            if rel_posix.starts_with("deploy/") && managed_seen.insert(rel_posix.clone()) {
                managed_paths.push(rel_posix.clone());
            }
        }
    }
    for extra in &opts.extra_managed_paths {
        let trimmed = extra.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_safe_rel_path(Path::new(trimmed))?;
        if !is_safe_template_manageable_path(&norm) {
            return Err(PmError::SecurityBlocked(format!(
                "extra_managed_paths 禁止将业务代码路径 `{norm}` 纳入模板托管"
            )));
        }
        if managed_seen.insert(norm.clone()) {
            managed_paths.push(norm);
        }
    }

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

    let wizard_bytes = match custom_wizard_bytes {
        Some(wb) => wb,
        None => {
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
            serde_json::to_vec_pretty(&wizard_schema)?
        }
    };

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
    import_template_with_wizard(
        tplpkg_path,
        dest_dir,
        project_name,
        &[],
        &TemplateImportOptions::default(),
    )
}

/// Import a `.tplpkg` into `dest_dir` with optional mandatory Ed25519 signature & signer allowlist checks.
pub fn import_template_verified(
    tplpkg_path: &Path,
    dest_dir: &Path,
    project_name: &str,
    require_signature: bool,
    trusted_pubkeys: &[String],
) -> Result<TemplateImportReport, PmError> {
    import_template_with_wizard(
        tplpkg_path,
        dest_dir,
        project_name,
        trusted_pubkeys,
        &TemplateImportOptions {
            overwrite: false,
            require_signature,
            wizard_answers: BTreeMap::new(),
        },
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
    import_template_with_wizard(
        tplpkg_path,
        dest_dir,
        project_name,
        trusted_pubkeys,
        &TemplateImportOptions {
            overwrite: allow_overwrite,
            require_signature,
            wizard_answers: BTreeMap::new(),
        },
    )
}

/// Import a `.tplpkg` into `dest_dir` with full `TemplateImportOptions` including `wizard_answers`.
pub fn import_template_with_wizard(
    tplpkg_path: &Path,
    dest_dir: &Path,
    project_name: &str,
    trusted_pubkeys: &[String],
    opts: &TemplateImportOptions,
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
    if opts.require_signature && !parsed.report.signature_verified {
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

    let slug = slugify_name(clean_name);
    let effective_answers = resolve_and_validate_wizard_answers(
        &parsed.report.wizard_fields,
        &opts.wizard_answers,
        clean_name,
        &slug,
    )?;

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
    if dest_non_empty && !opts.overwrite {
        return Err(PmError::InvalidParam(
            "目标目录非空，为防止静默覆盖已有业务代码已拒绝套用模板；请选择空目录或确认备份后覆盖"
                .to_string(),
        ));
    }

    fs::create_dir_all(dest_dir)?;
    let canonical_dest = fs::canonicalize(dest_dir)?;

    // Pre-validate every destination path against pre-existing symlinks before backing up or writing any file.
    for (rel_posix, _) in &parsed.scaffold_files {
        if is_workspace_excluded(rel_posix) {
            continue;
        }
        resolve_sandbox_path_no_symlink(&canonical_dest, rel_posix)?;
    }

    // If explicitly overwriting a non-empty directory, capture a shadow backup and preserve existing identity first.
    let existing_dest_project: Option<WpmmccProject> = if opts.overwrite && dest_non_empty {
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
        let rendered = render_placeholders_with_answers(
            raw_content,
            clean_name,
            &slug,
            &effective_answers,
        );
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
        wizard_answers: effective_answers,
        pending_target_version: None,
        pending_managed_paths: Vec::new(),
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

/// Perform a living upgrade on an imported project using safe defaults (preserving user-modified files
/// and requiring explicit opt-in for newly introduced managed paths).
pub fn upgrade_template(
    project_root: &Path,
    tplpkg_path: &Path,
) -> Result<TemplateUpgradeReport, PmError> {
    upgrade_template_with_options(project_root, tplpkg_path, &TemplateUpgradeOptions::default())
}

/// Perform a living upgrade on an imported project with conflict acceptance, opt-in new managed paths,
/// and saved/overridden wizard answers.
pub fn upgrade_template_with_options(
    project_root: &Path,
    tplpkg_path: &Path,
    opts: &TemplateUpgradeOptions,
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

    let mut merged_answers = lock.wizard_answers.clone();
    for (k, v) in &opts.wizard_answers {
        merged_answers.insert(k.clone(), v.clone());
    }
    let effective_answers = resolve_and_validate_wizard_answers(
        &parsed.report.wizard_fields,
        &merged_answers,
        &project.name,
        &project.slug,
    )?;

    let from_version = lock.template_version.clone();
    let to_version = parsed.report.manifest.version.clone();

    let lock_managed: BTreeSet<String> = if lock.managed_files.is_empty() {
        default_managed_paths().into_iter().collect()
    } else {
        lock.managed_files.keys().cloned().collect()
    };
    let requested_managed: BTreeSet<String> =
        parsed.report.manifest.managed_paths.iter().cloned().collect();
    let accept_conflicts_set: BTreeSet<&str> =
        opts.accept_conflicts.iter().map(String::as_str).collect();
    let accept_new_set: BTreeSet<&str> = opts
        .accept_new_managed_paths
        .iter()
        .map(String::as_str)
        .collect();

    let scaffold_paths: BTreeSet<&str> = parsed
        .scaffold_files
        .iter()
        .map(|(p, _)| p.as_str())
        .collect();
    let mut effective_managed: BTreeSet<String> = BTreeSet::new();
    let mut pending_managed_paths: Vec<String> = Vec::new();
    let mut unauthorized_overreach: Vec<String> = Vec::new();

    for path in &requested_managed {
        if lock_managed.contains(path) {
            effective_managed.insert(path.clone());
        } else if is_safe_template_manageable_path(path) {
            if !scaffold_paths.contains(path.as_str()) {
                continue;
            }
            if accept_new_set.contains(path.as_str()) {
                effective_managed.insert(path.clone());
            } else {
                pending_managed_paths.push(path.clone());
            }
        } else {
            unauthorized_overreach.push(path.clone());
        }
    }

    // Pre-validate every effective managed path (and potential `.template-new` sibling) before mutating.
    for (rel_posix, _) in &parsed.scaffold_files {
        if !effective_managed.contains(rel_posix) || is_workspace_excluded(rel_posix) {
            continue;
        }
        resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)?;
        resolve_sandbox_path_no_symlink(&canonical_root, &format!("{rel_posix}.template-new"))?;
    }

    // Always capture an automatic shadow snapshot first so user customizations remain recoverable.
    let safety_cp = checkpoint::create_checkpoint(
        &canonical_root,
        &format!("Auto checkpoint before template upgrade to {to_version}"),
    )?;

    let mut updated_files = Vec::new();
    let mut conflict_warnings = Vec::new();
    let mut conflicted_files: Vec<TemplateConflictItem> = Vec::new();

    for path in &unauthorized_overreach {
        conflict_warnings.push(format!(
            "已拦截升级包越权声明的受控路径 `{path}`，已保留用户业务文件不变；如需回滚可执行 wpmmcc-dev checkpoint restore --id {}",
            safety_cp.checkpoint_id
        ));
    }

    for path in &pending_managed_paths {
        conflict_warnings.push(format!(
            "新版本模板新增受控路径 `{path}`，默认不自动写入；确认接管后请通过 accept_new_managed_paths 授权（回滚命令：wpmmcc-dev checkpoint restore --id {}）",
            safety_cp.checkpoint_id
        ));
    }

    for (rel_posix, raw_content) in &parsed.scaffold_files {
        if !effective_managed.contains(rel_posix) || is_workspace_excluded(rel_posix) {
            continue;
        }
        let target = resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)?;
        let rendered = render_placeholders_with_answers(
            raw_content,
            &project.name,
            &project.slug,
            &effective_answers,
        );
        let new_rel = format!("{rel_posix}.template-new");

        let user_modified_bytes: Option<Vec<u8>> = if target.is_file()
            && let Some(prev_hash) = lock.managed_files.get(rel_posix)
        {
            let cur_bytes = fs::read(&target)?;
            if &sha256_hex(&cur_bytes) != prev_hash && cur_bytes != rendered {
                Some(cur_bytes)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(cur_bytes) = user_modified_bytes {
            if accept_conflicts_set.contains(rel_posix.as_str()) {
                atomic_write_bytes_in_sandbox(&canonical_root, rel_posix, &rendered)?;
                let _ = remove_file_in_sandbox(&canonical_root, &new_rel);
                lock.managed_files
                    .insert(rel_posix.clone(), sha256_hex(&rendered));
                updated_files.push(rel_posix.clone());
            } else {
                // TL-08: Safe conflict preservation — NEVER overwrite user's file; emit `.template-new` + diff preview!
                atomic_write_bytes_in_sandbox(&canonical_root, &new_rel, &rendered)?;
                let diff_preview = build_concise_unified_diff(rel_posix, &cur_bytes, &rendered);
                conflicted_files.push(TemplateConflictItem {
                    path: rel_posix.clone(),
                    new_file_path: new_rel.clone(),
                    diff_preview,
                });
                conflict_warnings.push(format!(
                    "受控文件 `{rel_posix}` 存在本地改动，已保留原文件并将新模板内容写入 `{new_rel}`；审核后可通过 accept_conflicts 确认覆盖，如需回滚可执行 wpmmcc-dev checkpoint restore --id {}",
                    safety_cp.checkpoint_id
                ));
            }
        } else {
            atomic_write_bytes_in_sandbox(&canonical_root, rel_posix, &rendered)?;
            let _ = remove_file_in_sandbox(&canonical_root, &new_rel);
            lock.managed_files
                .insert(rel_posix.clone(), sha256_hex(&rendered));
            updated_files.push(rel_posix.clone());
        }
    }

    let updated_set: BTreeSet<&str> = updated_files.iter().map(String::as_str).collect();
    let preserved_user_files = collect_template_source_files(&canonical_root)?
        .into_iter()
        .map(|(rel, _)| rel)
        .filter(|rel| !updated_set.contains(rel.as_str()) && !rel.ends_with(".template-new"))
        .collect::<Vec<_>>();

    let fully_applied = conflicted_files.is_empty()
        && pending_managed_paths.is_empty()
        && unauthorized_overreach.is_empty();

    lock.template_id = parsed.report.manifest.template_id;
    lock.wizard_answers = effective_answers;
    if fully_applied {
        lock.template_version = to_version.clone();
        lock.pending_target_version = None;
        lock.pending_managed_paths.clear();
    } else {
        lock.template_version = from_version.clone();
        lock.pending_target_version = Some(to_version.clone());
        lock.pending_managed_paths = pending_managed_paths.clone();
    }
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
        conflicted_files,
        pending_managed_paths,
        fully_applied,
    })
}

fn json_scalar_to_string(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_wizard_schema(bytes: &[u8]) -> Result<Vec<TemplateWizardField>, String> {
    let val: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("wizard.schema.json 解析失败: {e}"))?;
    let Some(obj) = val.as_object() else {
        return Err("wizard.schema.json 根节点必须为 JSON 对象".to_string());
    };

    // Format A: `{"fields": [...]}`
    if let Some(fields_val) = obj.get("fields") {
        let Some(arr) = fields_val.as_array() else {
            return Err("wizard.schema.json `fields` 必须为数组".to_string());
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(fobj) = item.as_object() else {
                continue;
            };
            let key = fobj
                .get("key")
                .or_else(|| fobj.get("name"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "wizard.schema.json 字段缺少 `key`".to_string())?
                .to_string();
            let title = fobj
                .get("title")
                .or_else(|| fobj.get("label"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&key)
                .to_string();
            let field_type = fobj
                .get("field_type")
                .or_else(|| fobj.get("type"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("string")
                .to_string();
            let default_value = fobj
                .get("default_value")
                .or_else(|| fobj.get("default"))
                .and_then(json_scalar_to_string);
            let options = fobj
                .get("options")
                .or_else(|| fobj.get("enum"))
                .and_then(|v| v.as_array())
                .map(|opts| opts.iter().filter_map(json_scalar_to_string).collect())
                .unwrap_or_default();
            let required = fobj
                .get("required")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            out.push(TemplateWizardField {
                key,
                title,
                field_type,
                default_value,
                options,
                required,
            });
        }
        return Ok(out);
    }

    // Format B: JSON Schema `properties` + `required`
    let required_set: BTreeSet<String> = obj
        .get("required")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut out = Vec::new();
    if let Some(props) = obj.get("properties").and_then(|v| v.as_object()) {
        let mut keys: Vec<&String> = props.keys().collect();
        keys.sort();
        for key in keys {
            let Some(pobj) = props.get(key).and_then(|v| v.as_object()) else {
                continue;
            };
            let title = pobj
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(key.as_str())
                .to_string();
            let field_type = pobj
                .get("type")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("string")
                .to_string();
            let default_value = pobj.get("default").and_then(json_scalar_to_string);
            let options = pobj
                .get("enum")
                .or_else(|| pobj.get("options"))
                .and_then(|v| v.as_array())
                .map(|opts| opts.iter().filter_map(json_scalar_to_string).collect())
                .unwrap_or_default();
            let required = required_set.contains(key);
            out.push(TemplateWizardField {
                key: key.clone(),
                title,
                field_type,
                default_value,
                options,
                required,
            });
        }
    }
    Ok(out)
}

fn resolve_and_validate_wizard_answers(
    wizard_fields: &[TemplateWizardField],
    provided: &BTreeMap<String, String>,
    project_name: &str,
    project_slug: &str,
) -> Result<BTreeMap<String, String>, PmError> {
    let mut resolved = provided.clone();
    resolved.insert("project_name".to_string(), project_name.to_string());
    resolved.insert("project_slug".to_string(), project_slug.to_string());

    for field in wizard_fields {
        let candidate = provided
            .get(&field.key)
            .cloned()
            .filter(|v| !v.is_empty())
            .or_else(|| match field.key.as_str() {
                "project_name" => Some(project_name.to_string()),
                "project_slug" => Some(project_slug.to_string()),
                _ => field.default_value.clone(),
            });

        if field.required
            && candidate
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            return Err(PmError::InvalidParam(format!(
                "模板向导必填参数 `{}` ({}) 不能为空",
                field.title, field.key
            )));
        }

        if let Some(val) = candidate {
            if !field.options.is_empty() && !field.options.iter().any(|opt| opt == &val) {
                return Err(PmError::InvalidParam(format!(
                    "模板向导参数 `{}` ({}) 的值 `{val}` 不在允许选项中: {}",
                    field.title,
                    field.key,
                    field.options.join(", ")
                )));
            }
            resolved.insert(field.key.clone(), val);
        }
    }

    Ok(resolved)
}

fn validate_template_recipes(
    scaffold_files: &[(String, Vec<u8>)],
    safety_warnings: &mut Vec<String>,
) -> bool {
    let mut valid = true;
    let mut parsed_workspace: Option<wpmmcc_env_providers::WorkspaceRecipe> = None;

    // 1. Validate `scaffold/wpmmcc.json` when present
    if let Some((_, bytes)) = scaffold_files.iter().find(|(p, _)| p == "wpmmcc.json") {
        match std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        {
            Some(serde_json::Value::Object(map)) => {
                match map.get("schema_version").and_then(|v| v.as_str()) {
                    Some("1.0") => {}
                    Some(other) => {
                        valid = false;
                        safety_warnings.push(format!(
                            "模板内置 wpmmcc.json schema_version `{other}` 不受支持（仅支持 \"1.0\"）"
                        ));
                    }
                    None => {
                        valid = false;
                        safety_warnings.push(
                            "模板内置 wpmmcc.json 缺少有效的 schema_version: \"1.0\"".to_string(),
                        );
                    }
                }
            }
            _ => {
                valid = false;
                safety_warnings.push("模板内置 wpmmcc.json 不是合法的 JSON 对象".to_string());
            }
        }
    }

    // 2. Validate `scaffold/workspace.toml` when present
    if let Some((_, bytes)) = scaffold_files.iter().find(|(p, _)| p == "workspace.toml") {
        match std::str::from_utf8(bytes) {
            Ok(text) => match wpmmcc_env_providers::parse_and_validate_workspace_recipe(text) {
                Ok(recipe) => parsed_workspace = Some(recipe),
                Err(err) => {
                    valid = false;
                    safety_warnings.push(format!("模板内置 workspace.toml 校验失败: {err}"));
                }
            },
            Err(_) => {
                valid = false;
                safety_warnings.push("模板内置 workspace.toml 不是合法 UTF-8 文本".to_string());
            }
        }
    }

    // 3. Validate `scaffold/run.json` when present (schema_version, targets, and service_id cross-check)
    if let Some((_, bytes)) = scaffold_files.iter().find(|(p, _)| p == "run.json") {
        match std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        {
            Some(serde_json::Value::Object(map)) => {
                if let Some(sv) = map.get("schema_version")
                    && sv.as_str().map(str::trim) != Some("1.0")
                {
                    valid = false;
                    safety_warnings.push(format!(
                        "模板内置 run.json schema_version 不受支持: {sv}"
                    ));
                }
                let unknown_keys: Vec<&str> = map
                    .keys()
                    .map(String::as_str)
                    .filter(|k| !matches!(*k, "schema_version" | "targets" | "extensions"))
                    .collect();
                if !unknown_keys.is_empty() {
                    valid = false;
                    safety_warnings.push(format!(
                        "模板内置 run.json 包含不支持的顶级字段: {}",
                        unknown_keys.join(", ")
                    ));
                }
                if let Some(targets_val) = map.get("targets") {
                    match serde_json::from_value::<Vec<RunTargetDef>>(targets_val.clone()) {
                        Ok(targets) => {
                            for target in targets {
                                if let Some(ref wd) = target.workdir {
                                    let trimmed = wd.trim();
                                    if !trimmed.is_empty()
                                        && (trimmed.starts_with('/')
                                            || trimmed.starts_with('\\')
                                            || trimmed.split(['/', '\\']).any(|seg| seg == ".."))
                                    {
                                        valid = false;
                                        safety_warnings.push(format!(
                                            "模板内置 run.json 目标 `{}` 的 workdir 越界: `{trimmed}`",
                                            target.id
                                        ));
                                    }
                                }
                                if let Some(svc_id) = target
                                    .service_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    && let Some(ref recipe) = parsed_workspace
                                    && !recipe.services.iter().any(|s| s.id == svc_id)
                                {
                                    valid = false;
                                    safety_warnings.push(format!(
                                        "模板内置 run.json 目标 `{}` 引用的 service_id `{svc_id}` 未在 workspace.toml 中声明",
                                        target.id
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            valid = false;
                            safety_warnings
                                .push(format!("模板内置 run.json `targets` 结构非法: {e}"));
                        }
                    }
                }
            }
            _ => {
                valid = false;
                safety_warnings.push("模板内置 run.json 不是合法的 JSON 对象".to_string());
            }
        }
    }

    valid
}

fn build_concise_unified_diff(rel_posix: &str, local_bytes: &[u8], new_bytes: &[u8]) -> String {
    let (Ok(old_str), Ok(new_str)) = (
        std::str::from_utf8(local_bytes),
        std::str::from_utf8(new_bytes),
    ) else {
        return format!(
            "--- local/{rel_posix}\n+++ template/{rel_posix}\n@@ binary files differ ({} bytes vs {} bytes) @@\n",
            local_bytes.len(),
            new_bytes.len()
        );
    };
    let old_lines: Vec<&str> = old_str.lines().collect();
    let new_lines: Vec<&str> = new_str.lines().collect();
    let mut out = format!("--- local/{rel_posix}\n+++ template/{rel_posix}\n");
    let mut emitted = 0usize;
    const MAX_DIFF_LINES: usize = 60;
    let max_len = old_lines.len().max(new_lines.len());
    for idx in 0..max_len {
        let a = old_lines.get(idx).copied();
        let b = new_lines.get(idx).copied();
        if a == b {
            continue;
        }
        if emitted >= MAX_DIFF_LINES {
            out.push_str("... [diff preview truncated]\n");
            break;
        }
        out.push_str(&format!("@@ line {} @@\n", idx + 1));
        if let Some(la) = a {
            out.push_str(&format!("-{la}\n"));
            emitted += 1;
        }
        if let Some(lb) = b {
            out.push_str(&format!("+{lb}\n"));
            emitted += 1;
        }
    }
    out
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

    // TL-06: Parse wizard.schema.json into strongly-typed `TemplateWizardField` list.
    let mut recipe_valid = true;
    let wizard_fields = if let Some(ref wb) = wizard_schema_bytes {
        match parse_wizard_schema(wb) {
            Ok(fields) => fields,
            Err(err) => {
                recipe_valid = false;
                security_fatal = true;
                safety_warnings.push(err);
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    // TL-04: Strictly validate bundled wpmmcc.json, workspace.toml, and run.json BEFORE import/upgrade.
    if !validate_template_recipes(&scaffold_files, &mut safety_warnings) {
        recipe_valid = false;
        security_fatal = true;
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
        safe_to_import: !security_fatal && recipe_valid,
        signature_verified,
        signer_public_key_b64,
        signature_trust_level,
        wizard_fields,
        recipe_valid,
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

fn render_placeholders_with_answers(
    raw: &[u8],
    project_name: &str,
    project_slug: &str,
    answers: &BTreeMap<String, String>,
) -> Vec<u8> {
    match std::str::from_utf8(raw) {
        Ok(text) => {
            let mut rendered = text
                .replace("{{project_name}}", project_name)
                .replace("{{PROJECT_NAME}}", project_name)
                .replace("{{project_slug}}", project_slug)
                .replace("{{PROJECT_SLUG}}", project_slug);
            for (k, v) in answers {
                if matches!(
                    k.as_str(),
                    "project_name" | "PROJECT_NAME" | "project_slug" | "PROJECT_SLUG"
                ) {
                    continue;
                }
                rendered = rendered.replace(&format!("{{{{{k}}}}}"), v);
            }
            rendered.into_bytes()
        }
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
        // TL-08: User-modified AGENTS.md is safely preserved (NOT overwritten) and written to AGENTS.md.template-new,
        // while unauthorized business file `src/index.ts` is ALWAYS blocked!
        assert!(!upg.fully_applied);
        assert!(!upg.updated_files.iter().any(|p| p == "AGENTS.md"));
        assert_eq!(
            fs::read_to_string(dest.join("AGENTS.md")).unwrap(),
            "# AGENTS customized by user\n"
        );
        assert!(dest.join("AGENTS.md.template-new").is_file());
        assert!(upg.conflicted_files.iter().any(|c| c.path == "AGENTS.md" && c.new_file_path == "AGENTS.md.template-new"));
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
        let custom_run = "{\"schema_version\":\"1.0\",\"targets\":[{\"id\":\"user_owned\",\"label\":\"User\",\"command\":\"echo user\"}]}\n";
        atomic_write_bytes(&dest.join("run.json"), custom_run.as_bytes()).unwrap();

        // v2 updates both AGENTS.md and run.json (both are in default_managed_paths!)
        atomic_write_bytes(&src_v1.join("AGENTS.md"), b"# AGENTS v2\n").unwrap();
        atomic_write_bytes(
            &src_v1.join("run.json"),
            b"{\"schema_version\":\"1.0\",\"targets\":[{\"id\":\"template_override\",\"label\":\"Override\",\"command\":\"echo tpl\"}]}\n",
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
        assert!(upg.pending_managed_paths.iter().any(|p| p == "run.json"));
        assert!(!upg.fully_applied);
        assert_eq!(fs::read_to_string(dest.join("run.json")).unwrap(), custom_run);
        assert!(
            upg.conflict_warnings
                .iter()
                .any(|w| w.contains("run.json")),
            "expected warning for newly-requested unmanaged path run.json, got: {:?}",
            upg.conflict_warnings
        );

        // Lock version stays at 1.0.0 until pending managed paths are resolved
        let lock_mid: TemplateLock =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        assert_eq!(lock_mid.template_version, "1.0.0");
        assert_eq!(lock_mid.pending_target_version.as_deref(), Some("2.0.0"));
    }

    #[test]
    fn tl04_invalid_recipes_in_tplpkg_are_rejected_before_writing_any_disk_file() {
        let g = Guard::new("tl04-invalid-recipe");
        let src = g.0.join("src-bad");
        fs::create_dir_all(&src).unwrap();
        seed_minimal_workspace(&src);

        // 1. Bad workspace.toml (unsupported provider `pixi` + unknown field `internal_port`)
        atomic_write_bytes(
            &src.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"api\"\nlabel = \"API\"\nprovider = \"pixi\"\ninternal_port = 8000\n",
        )
        .unwrap();
        let pkg_bad_ws = g.0.join("bad-ws.tplpkg");
        pack_template(&src, &pkg_bad_ws, "bad-ws", "Bad WS", "1.0.0", "bad").unwrap();

        let preview_ws = preview_template(&pkg_bad_ws).unwrap();
        assert!(!preview_ws.recipe_valid);
        assert!(!preview_ws.safe_to_import);
        assert!(preview_ws.safety_warnings.iter().any(|w| w.contains("workspace.toml")));

        let dest_ws = g.0.join("dest-bad-ws");
        let err_ws = import_template(&pkg_bad_ws, &dest_ws, "Will Fail").unwrap_err();
        assert!(matches!(err_ws, PmError::SecurityBlocked(_)));
        assert!(!dest_ws.exists(), "invalid template MUST NOT create or write destination dir!");

        // 2. Valid workspace.toml + run.json referencing undeclared service_id -> rejected!
        atomic_write_bytes(
            &src.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &src.join("run.json"),
            b"{\"schema_version\":\"1.0\",\"targets\":[{\"id\":\"t1\",\"label\":\"T1\",\"command\":\"echo ok\",\"service_id\":\"ghost_svc\"}]}\n",
        )
        .unwrap();
        let pkg_bad_run = g.0.join("bad-run.tplpkg");
        pack_template(&src, &pkg_bad_run, "bad-run", "Bad Run", "1.0.0", "bad run").unwrap();

        let preview_run = preview_template(&pkg_bad_run).unwrap();
        assert!(!preview_run.recipe_valid);
        assert!(!preview_run.safe_to_import);
        assert!(preview_run.safety_warnings.iter().any(|w| w.contains("ghost_svc")));

        let dest_run = g.0.join("dest-bad-run");
        assert!(matches!(
            import_template(&pkg_bad_run, &dest_run, "Fail Run"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!dest_run.exists());
    }

    #[test]
    fn tl06_tl07_tl08_tl09_wizard_clean_skeleton_deploy_managed_and_conflict_workflow() {
        let g = Guard::new("tl06-09");
        let author_dir = g.0.join("author-proj");
        fs::create_dir_all(author_dir.join("deploy")).unwrap();
        fs::create_dir_all(author_dir.join("board")).unwrap();
        fs::create_dir_all(author_dir.join("issues")).unwrap();
        fs::create_dir_all(author_dir.join("decisions")).unwrap();
        fs::create_dir_all(author_dir.join("changes/CHG-001")).unwrap();
        fs::create_dir_all(author_dir.join("specs")).unwrap();
        fs::create_dir_all(author_dir.join("standards")).unwrap();
        fs::create_dir_all(author_dir.join("src")).unwrap();

        let author_proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_author123".into(),
            slug: "author-shop".into(),
            name: "Author Shop".into(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: false,
        };
        atomic_write_bytes(
            &author_dir.join("wpmmcc.json"),
            serde_json::to_string_pretty(&author_proj).unwrap().as_bytes(),
        )
        .unwrap();
        atomic_write_bytes(&author_dir.join("board/TASK-1.json"), b"{}").unwrap();
        atomic_write_bytes(&author_dir.join("issues/ISS-1.json"), b"{}").unwrap();
        atomic_write_bytes(&author_dir.join("decisions/DEC-1.json"), b"{}").unwrap();
        atomic_write_bytes(&author_dir.join("changes/CHG-001/delta.json"), b"{}").unwrap();

        atomic_write_bytes(
            &author_dir.join("AGENTS.md"),
            b"# AGENTS for Author Shop ({{db_engine}})\nRule v1\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_dir.join("specs/charter.md"),
            b"# Charter Author Shop\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_dir.join("standards/constitution.md"),
            b"# Constitution Author Shop\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_dir.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Author Shop Web\"\nprovider = \"mise\"\nhealth_url = \"https://author-shop.localhost/health\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_dir.join("deploy/docker-compose.yml"),
            b"services:\n  app:\n    image: alpine:3.20\n    environment:\n      DB_ENGINE: {{db_engine}}\n      SITE: {{PROJECT_SLUG}}\n",
        )
        .unwrap();
        atomic_write_bytes(&author_dir.join("src/index.ts"), b"export const ok = true;\n").unwrap();
        atomic_write_bytes(
            &author_dir.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "type": "object",
                "required": ["db_engine"],
                "properties": {
                    "db_engine": {
                        "type": "string",
                        "title": "数据库引擎",
                        "enum": ["postgres", "mariadb"],
                        "default": "postgres"
                    },
                    "region": {
                        "type": "string",
                        "title": "区域",
                        "default": "cn"
                    }
                }
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();

        // TL-09 & TL-07: Pack v1 with clean_skeleton=true & include_deploy_managed=true
        let pkg_v1 = g.0.join("clean-v1.tplpkg");
        let pack_opts = TemplatePackOptions {
            clean_skeleton: true,
            extra_managed_paths: vec![],
            include_deploy_managed: true,
        };
        let m1 = pack_template_with_options(
            &author_dir,
            &pkg_v1,
            "clean-shop",
            "Clean Shop",
            "1.0.0",
            "v1",
            None,
            &pack_opts,
        )
        .unwrap();
        assert!(m1.managed_paths.iter().any(|p| p == "deploy/docker-compose.yml"));

        let prev = preview_template(&pkg_v1).unwrap();
        assert!(prev.safe_to_import && prev.recipe_valid);
        assert!(prev.wizard_fields.iter().any(|f| f.key == "db_engine" && f.required));
        // Author history & wpmmcc.json MUST be stripped in clean_skeleton mode!
        for stripped in [
            "wpmmcc.json",
            "board/TASK-1.json",
            "issues/ISS-1.json",
            "decisions/DEC-1.json",
            "changes/CHG-001/delta.json",
        ] {
            assert!(!prev.files.iter().any(|f| f == stripped), "{stripped} leaked into clean skeleton");
        }

        // TL-06: Invalid wizard option rejected before writing!
        let dest_bad_opt = g.0.join("dest-bad-opt");
        let mut bad_ans = BTreeMap::new();
        bad_ans.insert("db_engine".into(), "oracle".into());
        assert!(matches!(
            import_template_with_wizard(
                &pkg_v1,
                &dest_bad_opt,
                "Customer Shop",
                &[],
                &TemplateImportOptions {
                    overwrite: false,
                    require_signature: false,
                    wizard_answers: bad_ans,
                }
            ),
            Err(PmError::InvalidParam(_))
        ));
        assert!(!dest_bad_opt.exists());

        // Valid import with wizard answer `db_engine=mariadb`
        let dest = g.0.join("customer-shop");
        let mut ans = BTreeMap::new();
        ans.insert("db_engine".into(), "mariadb".into());
        let imp = import_template_with_wizard(
            &pkg_v1,
            &dest,
            "Customer Shop",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: ans,
            },
        )
        .unwrap();
        assert_eq!(imp.project.name, "Customer Shop");

        // Parameterized governance files now reflect Customer Shop & customer-shop & mariadb!
        let agents_v1 = fs::read_to_string(dest.join("AGENTS.md")).unwrap();
        assert!(agents_v1.contains("Customer Shop") && agents_v1.contains("mariadb"), "agents={agents_v1}");
        assert!(!agents_v1.contains("Author Shop"), "author name leaked: {agents_v1}");
        let ws_v1 = fs::read_to_string(dest.join("workspace.toml")).unwrap();
        assert!(ws_v1.contains("https://customer-shop.localhost/health"), "ws={ws_v1}");
        let compose_v1 = fs::read_to_string(dest.join("deploy/docker-compose.yml")).unwrap();
        assert!(compose_v1.contains("DB_ENGINE: mariadb") && compose_v1.contains("SITE: customer-shop"), "compose={compose_v1}");

        // User edits AGENTS.md locally; author releases v2 updating AGENTS.md, deploy/docker-compose.yml, and adding deploy/Caddyfile
        atomic_write_bytes(&dest.join("AGENTS.md"), b"# My Custom AGENTS\n").unwrap();
        atomic_write_bytes(
            &author_dir.join("AGENTS.md"),
            b"# AGENTS v2 for Author Shop ({{db_engine}} / {{region}})\nRule v2\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_dir.join("deploy/docker-compose.yml"),
            b"services:\n  app:\n    image: alpine:3.21\n    environment:\n      DB_ENGINE: {{db_engine}}\n      REGION: {{region}}\n",
        )
        .unwrap();
        atomic_write_bytes(&author_dir.join("deploy/Caddyfile"), b":8080 {\n  respond \"ok\"\n}\n").unwrap();

        let pkg_v2 = g.0.join("clean-v2.tplpkg");
        pack_template_with_options(
            &author_dir,
            &pkg_v2,
            "clean-shop",
            "Clean Shop",
            "2.0.0",
            "v2",
            None,
            &pack_opts,
        )
        .unwrap();

        // First upgrade (no accept flags):
        // - Unmodified deploy/docker-compose.yml auto-updated WITH persisted `db_engine=mariadb`!
        // - Modified AGENTS.md preserved + AGENTS.md.template-new created with diff_preview!
        // - New deploy/Caddyfile NOT written yet -> pending_managed_paths!
        // - fully_applied == false, lock stays at 1.0.0 with pending_target_version = Some("2.0.0")!
        let upg1 = upgrade_template(&dest, &pkg_v2).unwrap();
        assert!(!upg1.fully_applied);
        assert!(upg1.updated_files.iter().any(|p| p == "deploy/docker-compose.yml"));
        let compose_v2 = fs::read_to_string(dest.join("deploy/docker-compose.yml")).unwrap();
        assert!(compose_v2.contains("alpine:3.21") && compose_v2.contains("DB_ENGINE: mariadb") && compose_v2.contains("REGION: cn"));
        assert_eq!(fs::read_to_string(dest.join("AGENTS.md")).unwrap(), "# My Custom AGENTS\n");
        assert!(dest.join("AGENTS.md.template-new").is_file());
        assert_eq!(upg1.conflicted_files.len(), 1);
        assert!(upg1.conflicted_files[0].diff_preview.contains("-# My Custom AGENTS"));
        assert!(upg1.pending_managed_paths.iter().any(|p| p == "deploy/Caddyfile"));
        assert!(!dest.join("deploy/Caddyfile").exists());

        let lock_mid: TemplateLock =
            serde_json::from_str(&fs::read_to_string(dest.join(TEMPLATE_LOCK_FILE)).unwrap())
                .unwrap();
        assert_eq!(lock_mid.template_version, "1.0.0");
        assert_eq!(lock_mid.pending_target_version.as_deref(), Some("2.0.0"));

        // Second upgrade: accept conflict AGENTS.md + accept new managed path deploy/Caddyfile + override region=us
        let mut override_ans = BTreeMap::new();
        override_ans.insert("region".into(), "us".into());
        let upg2 = upgrade_template_with_options(
            &dest,
            &pkg_v2,
            &TemplateUpgradeOptions {
                accept_conflicts: vec!["AGENTS.md".into()],
                accept_new_managed_paths: vec!["deploy/Caddyfile".into()],
                wizard_answers: override_ans,
            },
        )
        .unwrap();
        assert!(upg2.fully_applied, "expected fully_applied: {upg2:?}");
        assert!(upg2.conflicted_files.is_empty());
        assert!(upg2.pending_managed_paths.is_empty());
        assert!(!dest.join("AGENTS.md.template-new").exists(), ".template-new must be cleaned up");
        assert!(dest.join("deploy/Caddyfile").is_file());
        let agents_v2 = fs::read_to_string(dest.join("AGENTS.md")).unwrap();
        assert!(agents_v2.contains("Customer Shop (mariadb / us)"), "agents_v2={agents_v2}");

        let lock_done: TemplateLock =
            serde_json::from_str(&fs::read_to_string(dest.join(TEMPLATE_LOCK_FILE)).unwrap())
                .unwrap();
        assert_eq!(lock_done.template_version, "2.0.0");
        assert_eq!(lock_done.pending_target_version, None);
        assert!(lock_done.pending_managed_paths.is_empty());
        assert_eq!(lock_done.wizard_answers.get("region").map(String::as_str), Some("us"));
        assert_eq!(lock_done.wizard_answers.get("db_engine").map(String::as_str), Some("mariadb"));
    }
}
