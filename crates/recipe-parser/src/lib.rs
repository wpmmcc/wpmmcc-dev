//! Leaf recipe parser: `workspace.toml` types + provider whitelist + validation.
//!
//! Depends only on `wpmmcc-protocol` (plus serde/toml/json/yaml). Used by `env-providers`,
//! `pm-engine` (via env-providers re-exports), and `cloud-api` static scan so the
//! provider allow-list and Compose H03 rules are not hand-copied (C-09 / W3.5).

mod compose_security;

pub use compose_security::{
    parse_compose_config_text, validate_compose_file_text, validate_compose_file_text_in_dir,
    validate_compose_least_privilege, validate_compose_security,
    validate_compose_security_with_options, ComposeSecurityOptions,
};

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wpmmcc_protocol::ProjectProfile;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct RecipeError(pub String);

impl RecipeError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WorkspaceRecipe {
    pub schema_version: String,
    pub profile: ProjectProfile,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, toml::Value>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_unknown_fields: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServiceSpec {
    pub id: String,
    pub label: String,
    pub provider: String,
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default)]
    pub prepare_cmd: Option<String>,
    #[serde(default)]
    pub start_cmd: Option<String>,
    #[serde(default)]
    pub health_url: Option<String>,
    #[serde(default)]
    pub compose_file: Option<String>,
    #[serde(default, alias = "service_name")]
    pub compose_service: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub port: Option<u32>,
    #[serde(default)]
    pub runtimes: BTreeMap<String, String>,
    #[serde(default)]
    pub exec_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, toml::Value>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_unknown_fields: BTreeMap<String, toml::Value>,
}

fn default_workdir() -> String {
    ".".to_string()
}

/// All accepted raw provider aliases (shared by cloud static scan tests).
pub const SUPPORTED_PROVIDER_ALIASES: &[&str] = &[
    "mise",
    "local-process",
    "native",
    "uv",
    "podman-compose",
    "docker-compose",
    "compose",
    "caddy",
    "ollama",
    "flutter",
    "fvm",
    "gradle-android",
    "gradle",
    "android",
    "platformio",
    "pio",
    "embedded-hw",
    "arduino-cli",
    "arduino",
];

/// Return true if `provider` refers to an OCI Compose provider.
pub fn is_compose_provider(provider: &str) -> bool {
    matches!(
        provider.trim(),
        "podman-compose" | "docker-compose" | "compose"
    )
}

/// Canonical provider id, or error if unsupported.
/// All OCI Compose providers (`compose`, `docker-compose`, `podman-compose`) normalize
/// to the unified Docker Compose backend slot (2026-12-05 Q20; `"podman-compose"` is
/// kept as a backwards-compatible internal token and workspace alias).
pub fn normalize_provider_name(provider: &str) -> Result<&'static str, RecipeError> {
    match provider.trim() {
        "mise" | "local-process" | "native" => Ok("mise"),
        "uv" => Ok("uv"),
        "podman-compose" | "docker-compose" | "compose" => Ok("podman-compose"),
        "caddy" => Ok("caddy"),
        "ollama" => Ok("ollama"),
        "flutter" | "fvm" => Ok("flutter"),
        "gradle-android" | "gradle" | "android" => Ok("gradle-android"),
        "platformio" | "pio" | "embedded-hw" => Ok("platformio"),
        "arduino-cli" | "arduino" => Ok("arduino-cli"),
        other => Err(RecipeError::new(format!(
            "不支持或未实现的环境引擎 `{other}`；仅支持 compose (推荐) / docker-compose / podman-compose (兼容别名) / mise / uv / caddy / ollama / flutter / gradle-android / platformio / arduino-cli"
        ))),
    }
}

/// True if the raw provider string (including aliases) is on the shared allow-list.
pub fn is_supported_provider_alias(provider: &str) -> bool {
    normalize_provider_name(provider).is_ok()
}

fn validate_relative_recipe_path(
    raw: &str,
    field_name: &str,
    service_id: &str,
) -> Result<(), RecipeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RecipeError::new(format!(
            "服务 `{service_id}` 的 `{field_name}` 不能为空"
        )));
    }
    if trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
    {
        return Err(RecipeError::new(format!(
            "服务 `{service_id}` 的 `{field_name}` 必须为项目内相对路径，禁止绝对路径: {trimmed}"
        )));
    }
    let p = Path::new(trimmed);
    if p.is_absolute()
        || p.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(RecipeError::new(format!(
            "服务 `{service_id}` 的 `{field_name}` 包含越界路径片段 `..`: {trimmed}"
        )));
    }
    Ok(())
}

/// Strictly validate a parsed `WorkspaceRecipe`.
pub fn validate_workspace_recipe(recipe: &WorkspaceRecipe) -> Result<(), RecipeError> {
    if recipe.schema_version.trim() != "1.0" {
        return Err(RecipeError::new(format!(
            "不支持的 workspace.toml schema_version `{}`，当前仅支持 \"1.0\"",
            recipe.schema_version
        )));
    }
    if !recipe.extra_unknown_fields.is_empty() {
        let keys: Vec<&str> = recipe
            .extra_unknown_fields
            .keys()
            .map(String::as_str)
            .collect();
        return Err(RecipeError::new(format!(
            "workspace.toml 包含不支持的顶级字段: {}（扩展元数据请放入 [extensions]）",
            keys.join(", ")
        )));
    }
    for svc in &recipe.services {
        if svc.id.trim().is_empty() {
            return Err(RecipeError::new(
                "workspace.toml 服务 id 不能为空".to_string(),
            ));
        }
        if !svc.extra_unknown_fields.is_empty() {
            let keys: Vec<&str> = svc
                .extra_unknown_fields
                .keys()
                .map(String::as_str)
                .collect();
            return Err(RecipeError::new(format!(
                "workspace.toml 服务 `{}` 包含不支持的字段: {}（扩展字段请放入 [services.extensions]）",
                svc.id,
                keys.join(", ")
            )));
        }
        normalize_provider_name(&svc.provider)?;
        validate_relative_recipe_path(&svc.workdir, "workdir", &svc.id)?;
        if let Some(cf) = svc
            .compose_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            validate_relative_recipe_path(cf, "compose_file", &svc.id)?;
        }
        if let Some(cs) = svc
            .compose_service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && (cs.starts_with('-')
                || !cs
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        {
            return Err(RecipeError::new(format!(
                "服务 `{}` 的 compose_service `{cs}` 包含非法字符",
                svc.id
            )));
        }
    }
    Ok(())
}

/// Parse and strictly validate raw `workspace.toml` text.
pub fn parse_and_validate_workspace_recipe(raw: &str) -> Result<WorkspaceRecipe, RecipeError> {
    let recipe: WorkspaceRecipe = toml::from_str(raw).map_err(|e| RecipeError::new(e.to_string()))?;
    validate_workspace_recipe(&recipe)?;
    Ok(recipe)
}

/// Cloud / pack static scan: schema_version + provider allow-list only.
///
/// Intentionally **does not** require full typed fields (`profile` / `label`) so
/// incomplete scaffold drafts can still be rejected for unsupported engines.
pub fn collect_workspace_toml_scan_errors(raw: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let val = match toml::from_str::<toml::Value>(raw) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("scaffold/workspace.toml TOML 解析失败: {e}"));
            return errors;
        }
    };
    let Some(table) = val.as_table() else {
        errors.push("scaffold/workspace.toml 根结构必须为 TOML 表".to_string());
        return errors;
    };
    match table.get("schema_version").and_then(|v| v.as_str()) {
        Some("1.0") => {}
        Some(other) => errors.push(format!(
            "scaffold/workspace.toml 的 schema_version 必须为 \"1.0\"（收到: `{other}`）"
        )),
        None => errors.push(
            "scaffold/workspace.toml 缺少必需的字符串字段 `schema_version = \"1.0\"`".to_string(),
        ),
    }
    if let Some(services_val) = table.get("services") {
        let Some(services) = services_val.as_array() else {
            errors.push(
                "scaffold/workspace.toml 的 `services` 字段必须为表数组 `[[services]]`".to_string(),
            );
            return errors;
        };
        for (idx, svc) in services.iter().enumerate() {
            let Some(svc_tbl) = svc.as_table() else {
                errors.push(format!(
                    "scaffold/workspace.toml 的 services[{idx}] 必须为 TOML 表"
                ));
                continue;
            };
            match svc_tbl
                .get("provider")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(prov) if is_supported_provider_alias(prov) => {}
                Some(unsupported) => errors.push(format!(
                    "scaffold/workspace.toml 的 services[{idx}].provider `{unsupported}` 不在受支持白名单内"
                )),
                None => errors.push(format!(
                    "scaffold/workspace.toml 的 services[{idx}] 缺少有效的字符串字段 `provider`"
                )),
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_aliases() {
        assert_eq!(normalize_provider_name("compose").unwrap(), "podman-compose");
        assert_eq!(normalize_provider_name("fvm").unwrap(), "flutter");
        assert!(normalize_provider_name("pixi").is_err());
    }

    #[test]
    fn static_scan_accepts_minimal_service() {
        let raw = r#"
schema_version = "1.0"
[[services]]
id = "llm"
provider = "ollama"
"#;
        assert!(collect_workspace_toml_scan_errors(raw).is_empty());
    }

    #[test]
    fn static_scan_rejects_bad_provider() {
        let raw = r#"
schema_version = "1.0"
[[services]]
id = "py"
provider = "pixi"
"#;
        let errs = collect_workspace_toml_scan_errors(raw);
        assert!(errs.iter().any(|e| e.contains("pixi")));
    }

    #[test]
    fn strict_parse_requires_profile_and_label() {
        let raw = r#"
schema_version = "1.0"
profile = "web"
[[services]]
id = "web"
label = "Web"
provider = "mise"
"#;
        assert!(parse_and_validate_workspace_recipe(raw).is_ok());
    }
}
