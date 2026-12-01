//! External Agent scanner and surgical 5-step MCP config installer/uninstaller (DOC-06).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::Deserialize;
use toml_edit::{Array, DocumentMut, Item, Table, Value as TomlValue};
use wpmmcc_protocol::AgentAdapterStatus;

const EMBEDDED_ADAPTERS_JSON: &str = include_str!("../../../registry/agent-adapters.json");
const MAX_BACKUPS_PER_AGENT: usize = 5;
const RULE_BRIDGE_BEGIN: &str = "<!-- wpmmcc-dev:begin -->";
const RULE_BRIDGE_END: &str = "<!-- wpmmcc-dev:end -->";
const CURSOR_MDC_FRONTMATTER: &str =
    "---\ndescription: wpmmcc-dev governance and MCP workflow\nalwaysApply: true\n---";

#[derive(Debug, Clone, Deserialize)]
struct AdapterRegistry {
    adapters: Vec<AdapterEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum DesktopPaths {
    List(Vec<String>),
    ByOs(BTreeMap<String, Vec<String>>),
}

impl Default for DesktopPaths {
    fn default() -> Self {
        Self::List(Vec::new())
    }
}

impl DesktopPaths {
    fn for_current_os(&self) -> &[String] {
        match self {
            Self::List(list) => list.as_slice(),
            Self::ByOs(map) => map
                .get(std::env::consts::OS)
                .map(Vec::as_slice)
                .unwrap_or(&[]),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct AdapterEntry {
    id: String,
    name: String,
    region: String,
    #[serde(default)]
    cli_names: Vec<String>,
    #[serde(default)]
    config_dirs: Vec<String>,
    #[serde(default)]
    desktop_paths: DesktopPaths,
    #[serde(default)]
    skills_dir: Option<String>,
    #[serde(default)]
    rule_bridge_path: Option<String>,
    mcp: McpSpec,
}

#[derive(Debug, Clone, Deserialize)]
struct McpSpec {
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    global_path: Option<String>,
    #[serde(default)]
    global_paths_by_os: BTreeMap<String, String>,
    #[serde(default)]
    project_path: Option<String>,
    format: String,
    root_key: String,
    #[serde(default)]
    server_key: Option<String>,
    install_mode: String,
}

fn mcp_server_entry_key(entry: &AdapterEntry) -> &str {
    entry
        .mcp
        .server_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("wpmmcc-dev")
}

fn effective_supported_scopes(entry: &AdapterEntry) -> String {
    if let Some(ref s) = entry.mcp.scope
        && !s.trim().is_empty()
    {
        return s.trim().to_string();
    }
    match (
        entry.mcp.global_path.is_some() || !entry.mcp.global_paths_by_os.is_empty(),
        entry.mcp.project_path.is_some(),
    ) {
        (true, true) => "global_and_project".to_string(),
        (false, true) => "project".to_string(),
        _ => "global_only".to_string(),
    }
}

fn is_recommended_adapter(agent_id: &str) -> bool {
    matches!(
        agent_id,
        "cursor" | "claude-code" | "trae" | "vscode" | "windsurf" | "antigravity"
    )
}

fn load_registry(override_path: Option<&Path>) -> Vec<AdapterEntry> {
    if let Some(p) = override_path
        && p.is_file()
        && let Ok(raw) = fs::read_to_string(p)
        && let Ok(parsed) = serde_json::from_str::<AdapterRegistry>(&raw)
    {
        return parsed.adapters;
    }
    serde_json::from_str::<AdapterRegistry>(EMBEDDED_ADAPTERS_JSON)
        .map(|r| r.adapters)
        .unwrap_or_default()
}

/// Read-only scan of locally installed external Agent tools (using embedded defaults).
pub fn scan_agents(home_dir: &Path, mcp_bin_path: &Path) -> Vec<AgentAdapterStatus> {
    scan_agents_with_override(home_dir, mcp_bin_path, None)
}

/// Read-only scan using an optional signed Track-B override `agent-adapters.json`.
pub fn scan_agents_with_override(
    home_dir: &Path,
    mcp_bin_path: &Path,
    override_path: Option<&Path>,
) -> Vec<AgentAdapterStatus> {
    scan_agents_scoped(home_dir, None, mcp_bin_path, override_path)
}

/// Read-only scan supporting both project-scoped and global Agent MCP configurations.
pub fn scan_agents_scoped(
    home_dir: &Path,
    project_dir: Option<&Path>,
    mcp_bin_path: &Path,
    override_path: Option<&Path>,
) -> Vec<AgentAdapterStatus> {
    load_registry(override_path)
        .into_iter()
        .map(|entry| inspect_entry_scoped(&entry, home_dir, project_dir, mcp_bin_path))
        .collect()
}

/// Surgical 5-step MCP installation into the selected external Agent config.
pub fn install_adapter(
    home_dir: &Path,
    backups_dir: &Path,
    mcp_bin_path: &Path,
    agent_id: &str,
) -> Result<AgentAdapterStatus, String> {
    install_adapter_with_override(home_dir, backups_dir, mcp_bin_path, agent_id, None)
}

/// Surgical 5-step MCP installation with optional signed override registry.
pub fn install_adapter_with_override(
    home_dir: &Path,
    backups_dir: &Path,
    mcp_bin_path: &Path,
    agent_id: &str,
    override_path: Option<&Path>,
) -> Result<AgentAdapterStatus, String> {
    install_adapter_scoped(
        home_dir,
        None,
        backups_dir,
        mcp_bin_path,
        &[],
        agent_id,
        "global",
        override_path,
    )
}

/// Scoped surgical MCP installation (`scope`: `"project"` or `"global"`), supporting
/// extra CLI arguments (e.g. `["--profile", "beta0"]`) and native Antigravity plugin bundles.
#[allow(clippy::too_many_arguments)]
pub fn install_adapter_scoped(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    mcp_bin_path: &Path,
    extra_args: &[String],
    agent_id: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<AgentAdapterStatus, String> {
    let registry = load_registry(override_path);
    let entry = registry
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let server_key = mcp_server_entry_key(&entry);
    let rule_path_override = rule_bridge_rel_path_for_entry(&entry);

    let is_project = scope.trim().eq_ignore_ascii_case("project");
    if is_project {
        if entry.mcp.scope.as_deref() == Some("global_only") {
            return Err(format!(
                "适配器 `{}` 仅支持全局安装 (global_only)，不支持项目级 (project) 配置",
                entry.id
            ));
        }
        let pdir = project_dir
            .ok_or_else(|| "项目级接入需要先打开或指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target_path = pdir.join(target_rel);

        backup_if_exists(&target_path, backups_dir, agent_id)?;

        let existing = fs::read_to_string(&target_path).unwrap_or_default();
        let updated = match entry.mcp.format.as_str() {
            "toml" => upsert_toml_mcp(
                &existing,
                &entry.mcp.root_key,
                server_key,
                mcp_bin_path,
                extra_args,
            )?,
            _ => upsert_json_mcp(
                &existing,
                &entry.mcp.root_key,
                server_key,
                mcp_bin_path,
                extra_args,
                entry.id == "opencode",
            )?,
        };
        atomic_write(&target_path, &updated)?;

        let project_skill_path = pdir.join(".agents/skills/wpmmcc-dev/SKILL.md");
        atomic_write(&project_skill_path, render_wpmmcc_skill_md())?;

        sync_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;

        if entry.id == "antigravity" {
            let plugin_root = pdir.join(".agents/plugins/wpmmcc-dev");
            let write_mcp = target_path != plugin_root.join("mcp_config.json");
            write_antigravity_plugin_bundle(
                &plugin_root,
                backups_dir,
                mcp_bin_path,
                extra_args,
                write_mcp,
            )?;
        }

        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            Some(pdir),
            mcp_bin_path,
        ));
    }

    if entry.mcp.scope.as_deref() == Some("project") {
        return Err(format!(
            "适配器 `{}` 仅支持项目级接入 (project)，请先打开项目目录并执行项目级安装",
            entry.id
        ));
    }

    if entry.mcp.install_mode == "guided_manual_global" {
        let _ = sync_skill_file(&entry, home_dir);
        if let Some(pdir) = project_dir {
            sync_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;
        }
        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            project_dir,
            mcp_bin_path,
        ));
    }

    let target_path = resolve_global_mcp_path(&entry, home_dir)
        .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;

    backup_if_exists(&target_path, backups_dir, agent_id)?;

    let existing = fs::read_to_string(&target_path).unwrap_or_default();
    let updated = match entry.mcp.format.as_str() {
        "toml" => upsert_toml_mcp(
            &existing,
            &entry.mcp.root_key,
            server_key,
            mcp_bin_path,
            extra_args,
        )?,
        _ => upsert_json_mcp(
            &existing,
            &entry.mcp.root_key,
            server_key,
            mcp_bin_path,
            extra_args,
            entry.id == "opencode",
        )?,
    };

    atomic_write(&target_path, &updated)?;
    sync_skill_file(&entry, home_dir)?;
    if let Some(pdir) = project_dir {
        sync_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;
    }

    if entry.id == "antigravity" {
        let plugin_root = home_dir.join(".gemini/config/plugins/wpmmcc-dev");
        let write_mcp = target_path != plugin_root.join("mcp_config.json");
        write_antigravity_plugin_bundle(
            &plugin_root,
            backups_dir,
            mcp_bin_path,
            extra_args,
            write_mcp,
        )?;
    }

    Ok(inspect_entry_scoped(
        &entry,
        home_dir,
        project_dir,
        mcp_bin_path,
    ))
}

/// Surgical removal of only the `wpmmcc-dev` entry while preserving all user MCP servers.
pub fn uninstall_adapter(
    home_dir: &Path,
    backups_dir: &Path,
    agent_id: &str,
) -> Result<AgentAdapterStatus, String> {
    uninstall_adapter_with_override(home_dir, backups_dir, agent_id, None)
}

/// Surgical removal with optional signed override registry.
pub fn uninstall_adapter_with_override(
    home_dir: &Path,
    backups_dir: &Path,
    agent_id: &str,
    override_path: Option<&Path>,
) -> Result<AgentAdapterStatus, String> {
    uninstall_adapter_scoped(home_dir, None, backups_dir, agent_id, "global", override_path)
}

/// Scoped surgical removal of `wpmmcc-dev` (`scope`: `"project"` or `"global"`),
/// cleaning up Antigravity native plugin bundles when applicable.
pub fn uninstall_adapter_scoped(
    home_dir: &Path,
    project_dir: Option<&Path>,
    backups_dir: &Path,
    agent_id: &str,
    scope: &str,
    override_path: Option<&Path>,
) -> Result<AgentAdapterStatus, String> {
    let registry = load_registry(override_path);
    let entry = registry
        .iter()
        .find(|a| a.id == agent_id)
        .cloned()
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;
    let server_key = mcp_server_entry_key(&entry);
    let rule_path_override = rule_bridge_rel_path_for_entry(&entry);

    let is_project = scope.trim().eq_ignore_ascii_case("project");
    if is_project {
        if entry.mcp.scope.as_deref() == Some("global_only") {
            return Err(format!(
                "适配器 `{}` 仅支持全局卸载 (global_only)，不支持项目级 (project) 配置",
                entry.id
            ));
        }
        let pdir = project_dir
            .ok_or_else(|| "项目级卸载需要先打开或指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target_path = pdir.join(target_rel);

        if target_path.is_file() {
            backup_if_exists(&target_path, backups_dir, agent_id)?;
            let existing = fs::read_to_string(&target_path).map_err(|e| e.to_string())?;
            let updated = match entry.mcp.format.as_str() {
                "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key, server_key)?,
                _ => remove_json_mcp(
                    &existing,
                    &entry.mcp.root_key,
                    server_key,
                    entry.id == "opencode",
                )?,
            };
            atomic_write(&target_path, &updated)?;
        }

        if !any_other_project_adapter_active(&registry, &entry.id, pdir) {
            let project_skill_path = pdir.join(".agents/skills/wpmmcc-dev/SKILL.md");
            if project_skill_path.is_file() {
                let _ = fs::remove_file(&project_skill_path);
                if let Some(parent) = project_skill_path.parent() {
                    let _ = fs::remove_dir(parent);
                }
            }
        }

        if !any_other_adapter_shares_rule_bridge(&registry, &entry, home_dir, Some(pdir)) {
            remove_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;
        }

        if entry.id == "antigravity" {
            let plugin_root = pdir.join(".agents/plugins/wpmmcc-dev");
            remove_antigravity_plugin_bundle(&plugin_root, backups_dir)?;
        }

        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            Some(pdir),
            Path::new("wpmmcc-dev-mcp"),
        ));
    }

    if entry.mcp.scope.as_deref() == Some("project") {
        return Err(format!(
            "适配器 `{}` 仅支持项目级接入 (project)，请先打开项目目录并执行项目级安装",
            entry.id
        ));
    }

    let target_path = resolve_global_mcp_path(&entry, home_dir)
        .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;

    if target_path.is_file() {
        backup_if_exists(&target_path, backups_dir, agent_id)?;
        let existing = fs::read_to_string(&target_path).map_err(|e| e.to_string())?;
        let updated = match entry.mcp.format.as_str() {
            "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key, server_key)?,
            _ => remove_json_mcp(
                &existing,
                &entry.mcp.root_key,
                server_key,
                entry.id == "opencode",
            )?,
        };
        atomic_write(&target_path, &updated)?;
    }

    if !any_other_global_adapter_shares_skill(&registry, &entry, home_dir) {
        remove_skill_file(&entry, home_dir);
    }
    if let Some(pdir) = project_dir
        && !any_other_adapter_shares_rule_bridge(&registry, &entry, home_dir, Some(pdir))
    {
        remove_agent_rule_bridge_with_backup(pdir, &entry.id, rule_path_override, backups_dir)?;
    }
    if entry.id == "antigravity" {
        let plugin_root = home_dir.join(".gemini/config/plugins/wpmmcc-dev");
        remove_antigravity_plugin_bundle(&plugin_root, backups_dir)?;
    }

    Ok(inspect_entry_scoped(
        &entry,
        home_dir,
        project_dir,
        Path::new("wpmmcc-dev-mcp"),
    ))
}

fn any_other_project_adapter_active(
    registry: &[AdapterEntry],
    exclude_agent_id: &str,
    project_dir: &Path,
) -> bool {
    registry.iter().any(|other| {
        if other.id == exclude_agent_id || other.mcp.scope.as_deref() == Some("global_only") {
            return false;
        }
        let Some(proj_rel) = other.mcp.project_path.as_deref() else {
            return false;
        };
        let proj_path = project_dir.join(proj_rel);
        fs::read_to_string(proj_path).ok().is_some_and(|content| {
            has_wpmmcc_entry(
                &content,
                &other.mcp.format,
                &other.mcp.root_key,
                mcp_server_entry_key(other),
            )
        })
    })
}

fn any_other_global_adapter_shares_skill(
    registry: &[AdapterEntry],
    current: &AdapterEntry,
    home_dir: &Path,
) -> bool {
    let Some(my_skill) = resolve_skills_md_path(current, home_dir) else {
        return false;
    };
    registry.iter().any(|other| {
        if other.id == current.id {
            return false;
        }
        if resolve_skills_md_path(other, home_dir).as_ref() != Some(&my_skill) {
            return false;
        }
        let other_key = mcp_server_entry_key(other);
        resolve_global_mcp_path(other, home_dir)
            .and_then(|p| fs::read_to_string(p).ok())
            .is_some_and(|c| {
                has_wpmmcc_entry(&c, &other.mcp.format, &other.mcp.root_key, other_key)
            })
    })
}

fn any_other_adapter_shares_rule_bridge(
    registry: &[AdapterEntry],
    current: &AdapterEntry,
    home_dir: &Path,
    project_dir: Option<&Path>,
) -> bool {
    let Some(my_bridge) = rule_bridge_rel_path_for_entry(current) else {
        return false;
    };
    registry.iter().any(|other| {
        if other.id == current.id {
            return false;
        }
        if rule_bridge_rel_path_for_entry(other) != Some(my_bridge) {
            return false;
        }
        let other_key = mcp_server_entry_key(other);
        let project_active = project_dir.is_some_and(|pdir| {
            other.mcp.scope.as_deref() != Some("global_only")
                && other
                    .mcp
                    .project_path
                    .as_deref()
                    .and_then(|rel| fs::read_to_string(pdir.join(rel)).ok())
                    .is_some_and(|c| {
                        has_wpmmcc_entry(&c, &other.mcp.format, &other.mcp.root_key, other_key)
                    })
        });
        if project_active {
            return true;
        }
        resolve_global_mcp_path(other, home_dir)
            .and_then(|p| fs::read_to_string(p).ok())
            .is_some_and(|c| {
                has_wpmmcc_entry(&c, &other.mcp.format, &other.mcp.root_key, other_key)
            })
    })
}

fn inspect_entry_scoped(
    entry: &AdapterEntry,
    home_dir: &Path,
    project_dir: Option<&Path>,
    mcp_bin_path: &Path,
) -> AgentAdapterStatus {
    let server_key = mcp_server_entry_key(entry);
    let supported_scopes = effective_supported_scopes(entry);
    let recommended = is_recommended_adapter(&entry.id);
    let mcp_binary_exists =
        mcp_bin_path.is_file() || binary_in_path(&mcp_bin_path.to_string_lossy());

    let installed_dir = entry
        .config_dirs
        .iter()
        .any(|d| expand_path_vars(d, home_dir).exists());
    let installed_desktop = entry
        .desktop_paths
        .for_current_os()
        .iter()
        .any(|d| expand_path_vars(d, home_dir).exists());
    let installed_cli = entry.cli_names.iter().any(|c| binary_in_path(c));

    // Check project-scoped MCP config first ONLY for adapters that actually support project scope.
    if let Some(pdir) = project_dir
        && entry.mcp.scope.as_deref() != Some("global_only")
        && let Some(proj_rel) = entry.mcp.project_path.as_deref()
    {
        let proj_cfg_path = pdir.join(proj_rel);
        if let Ok(content) = fs::read_to_string(&proj_cfg_path)
            && has_wpmmcc_entry(&content, &entry.mcp.format, &entry.mcp.root_key, server_key)
        {
            let status = if mcp_binary_exists
                && matches_expected_mcp_command(
                    &content,
                    &entry.mcp.format,
                    &entry.mcp.root_key,
                    server_key,
                    mcp_bin_path,
                )
            {
                "connected_healthy"
            } else {
                "connected_needs_update"
            };
            let plugin_skill = (entry.id == "antigravity")
                .then(|| pdir.join(".agents/plugins/wpmmcc-dev/skills/wpmmcc-dev/SKILL.md"));
            let proj_skill = pdir.join(".agents/skills/wpmmcc-dev/SKILL.md");
            let skill_md_path = if plugin_skill.as_ref().is_some_and(|p| p.is_file()) {
                plugin_skill
            } else {
                Some(proj_skill)
            };
            let skills_synced = skill_md_path.as_ref().is_some_and(|p| p.is_file());

            return AgentAdapterStatus {
                id: entry.id.clone(),
                name: entry.name.clone(),
                region: entry.region.clone(),
                status: status.to_string(),
                install_mode: entry.mcp.install_mode.clone(),
                config_path: Some(proj_cfg_path.to_string_lossy().to_string()),
                guided_snippet: (entry.mcp.install_mode == "guided_manual_global")
                    .then(|| guided_json_snippet(mcp_bin_path)),
                skills_synced,
                skills_path: skill_md_path.map(|p| p.to_string_lossy().to_string()),
                mcp_binary_exists,
                mcp_handshake_ok: mcp_binary_exists,
                supported_scopes,
                recommended,
            };
        }
    }

    let cfg_path = resolve_global_mcp_path(entry, home_dir);
    let installed_dir = installed_dir
        || (entry.id == "claude-desktop"
            && cfg!(target_os = "windows")
            && cfg_path
                .as_ref()
                .and_then(|p| p.parent())
                .is_some_and(|d| d.exists()));

    let skill_md_path = resolve_skills_md_path(entry, home_dir);
    let global_plugin_skill = (entry.id == "antigravity")
        .then(|| home_dir.join(".gemini/config/plugins/wpmmcc-dev/skills/wpmmcc-dev/SKILL.md"));
    let skills_synced = skill_md_path.as_ref().is_some_and(|p| p.is_file())
        || global_plugin_skill.as_ref().is_some_and(|p| p.is_file());

    let status = if entry.mcp.install_mode == "guided_manual_global" {
        if installed_dir || installed_desktop || installed_cli {
            "guided_manual_ready"
        } else {
            "not_detected"
        }
    } else {
        match cfg_path.as_ref().and_then(|p| fs::read_to_string(p).ok()) {
            Some(content)
                if has_wpmmcc_entry(
                    &content,
                    &entry.mcp.format,
                    &entry.mcp.root_key,
                    server_key,
                ) =>
            {
                if mcp_binary_exists
                    && matches_expected_mcp_command(
                        &content,
                        &entry.mcp.format,
                        &entry.mcp.root_key,
                        server_key,
                        mcp_bin_path,
                    )
                {
                    "connected_healthy"
                } else {
                    "connected_needs_update"
                }
            }
            _ if installed_dir || installed_desktop || installed_cli => "installed_not_connected",
            _ => "not_detected",
        }
    };

    AgentAdapterStatus {
        id: entry.id.clone(),
        name: entry.name.clone(),
        region: entry.region.clone(),
        status: status.to_string(),
        install_mode: entry.mcp.install_mode.clone(),
        config_path: cfg_path.map(|p| p.to_string_lossy().to_string()),
        guided_snippet: (entry.mcp.install_mode == "guided_manual_global")
            .then(|| guided_json_snippet(mcp_bin_path)),
        skills_synced,
        skills_path: skill_md_path.map(|p| p.to_string_lossy().to_string()),
        mcp_binary_exists,
        mcp_handshake_ok: mcp_binary_exists,
        supported_scopes,
        recommended,
    }
}

fn has_wpmmcc_entry(content: &str, format: &str, root_key: &str, server_key: &str) -> bool {
    if format == "toml" {
        if let Ok(doc) = content.parse::<DocumentMut>() {
            return doc
                .get(root_key)
                .and_then(|v| v.as_table())
                .and_then(|t| t.get(server_key))
                .is_some();
        }
        return false;
    }
    let stripped = strip_json_comments(content);
    serde_json::from_str::<serde_json::Value>(&stripped)
        .ok()
        .and_then(|v| v.get(root_key)?.get(server_key).cloned())
        .is_some()
}

/// Normalize executable paths for cross-platform equality comparison:
/// trims surrounding whitespace/quotes, converts `\` to `/`, collapses duplicate slashes,
/// and lowercases Windows-style drive paths (`C:\Users\...` == `c:/users/...`).
pub fn normalize_path_for_compare(p: &str) -> String {
    let mut s = p.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s = &s[1..s.len() - 1];
    }
    let s = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix("//?/"))
        .unwrap_or(s);

    let replaced = s.replace('\\', "/");
    let mut collapsed = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for ch in replaced.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }

    let bytes = collapsed.as_bytes();
    let is_windows_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/';

    while collapsed.len() > 1 && collapsed.ends_with('/') {
        if is_windows_drive && collapsed.len() == 3 {
            break;
        }
        collapsed.pop();
    }

    if is_windows_drive || cfg!(target_os = "windows") {
        collapsed.to_ascii_lowercase()
    } else {
        collapsed
    }
}

fn extract_configured_command(
    content: &str,
    format: &str,
    root_key: &str,
    server_key: &str,
) -> Option<String> {
    if format == "toml" {
        let doc = content.parse::<DocumentMut>().ok()?;
        let srv = doc
            .get(root_key)?
            .as_table()?
            .get(server_key)?
            .as_table()?;
        let cmd_item = srv.get("command")?;
        if let Some(s) = cmd_item.as_str() {
            return Some(s.to_string());
        }
        if let Some(arr) = cmd_item.as_array() {
            return arr.get(0).and_then(|v| v.as_str()).map(ToString::to_string);
        }
        return None;
    }

    let stripped = strip_json_comments(content);
    let val = serde_json::from_str::<serde_json::Value>(&stripped).ok()?;
    let cmd_val = val.get(root_key)?.get(server_key)?.get("command")?;
    match cmd_val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(arr) => arr
            .first()
            .and_then(|v| v.as_str())
            .map(ToString::to_string),
        _ => None,
    }
}

fn matches_expected_mcp_command(
    content: &str,
    format: &str,
    root_key: &str,
    server_key: &str,
    mcp_bin_path: &Path,
) -> bool {
    let Some(configured) = extract_configured_command(content, format, root_key, server_key) else {
        return false;
    };
    normalize_path_for_compare(&configured)
        == normalize_path_for_compare(&mcp_bin_path.to_string_lossy())
}

fn upsert_json_mcp(
    existing: &str,
    root_key: &str,
    server_key: &str,
    mcp_bin_path: &Path,
    extra_args: &[String],
    opencode_style: bool,
) -> Result<String, String> {
    let mut root: serde_json::Value = if existing.trim().is_empty() {
        serde_json::json!({})
    } else {
        let clean = strip_json_comments(existing);
        serde_json::from_str(&clean).map_err(|e| format!("解析 JSON 配置失败: {e}"))?
    };

    let obj = root
        .as_object_mut()
        .ok_or_else(|| "配置根节点必须是 JSON 对象".to_string())?;
    let servers = obj
        .entry(root_key.to_string())
        .or_insert_with(|| serde_json::json!({}));
    let servers_map = servers
        .as_object_mut()
        .ok_or_else(|| format!("节点 `{root_key}` 必须是 JSON 对象"))?;

    let bin_str = mcp_bin_path.to_string_lossy().to_string();
    let entry_val = if opencode_style {
        let mut cmd = Vec::with_capacity(1 + extra_args.len());
        cmd.push(bin_str);
        cmd.extend(extra_args.iter().cloned());
        serde_json::json!({
            "type": "local",
            "command": cmd
        })
    } else {
        serde_json::json!({
            "command": bin_str,
            "args": extra_args
        })
    };

    if opencode_style
        && (existing.contains("//") || existing.contains("/*"))
        && let Some(spliced) =
            try_surgical_jsonc_upsert(existing, root_key, server_key, &entry_val)
    {
        return Ok(spliced);
    }

    servers_map.insert(server_key.to_string(), entry_val);
    serde_json::to_string_pretty(&root)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

fn remove_json_mcp(
    existing: &str,
    root_key: &str,
    server_key: &str,
    opencode_style: bool,
) -> Result<String, String> {
    let clean = strip_json_comments(existing);
    let mut root: serde_json::Value =
        serde_json::from_str(&clean).map_err(|e| format!("解析 JSON 配置失败: {e}"))?;

    if opencode_style
        && (existing.contains("//") || existing.contains("/*"))
        && let Some(spliced) = try_surgical_jsonc_remove(existing, root_key, server_key)
    {
        return Ok(spliced);
    }

    if let Some(servers) = root
        .as_object_mut()
        .and_then(|o| o.get_mut(root_key))
        .and_then(|v| v.as_object_mut())
    {
        servers.remove(server_key);
    }
    serde_json::to_string_pretty(&root)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone)]
struct JsoncPropSpan {
    key: String,
    key_start: usize,
    value_start: usize,
    value_end: usize,
    comma_after: Option<usize>,
}

fn skip_ws_and_comments(src: &str, mut i: usize) -> usize {
    let bytes = src.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        break;
    }
    i
}

fn scan_json_string(src: &str, start: usize) -> Option<(usize, String)> {
    let bytes = src.as_bytes();
    if *bytes.get(start)? != b'"' {
        return None;
    }
    let mut i = start + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            let decoded: String = serde_json::from_str(&src[start..=i]).ok()?;
            return Some((i + 1, decoded));
        }
        i += 1;
    }
    None
}

fn scan_balanced_container(src: &str, start: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = src.as_bytes();
    if *bytes.get(start)? != open {
        return None;
    }
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let (next, _) = scan_json_string(src, i)?;
            i = next;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= bytes.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

fn scan_json_value(src: &str, start: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let i = skip_ws_and_comments(src, start);
    let b = *bytes.get(i)?;
    match b {
        b'"' => scan_json_string(src, i).map(|(end, _)| end),
        b'{' => scan_balanced_container(src, i, b'{', b'}'),
        b'[' => scan_balanced_container(src, i, b'[', b']'),
        _ => {
            let mut end = i;
            while end < bytes.len() {
                let cur = bytes[end];
                if matches!(cur, b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']') {
                    break;
                }
                if cur == b'/'
                    && matches!(bytes.get(end + 1), Some(&b'/') | Some(&b'*'))
                {
                    break;
                }
                end += 1;
            }
            (end > i).then_some(end)
        }
    }
}

fn find_object_entries(src: &str, obj_open: usize) -> Option<(usize, Vec<JsoncPropSpan>)> {
    let bytes = src.as_bytes();
    if *bytes.get(obj_open)? != b'{' {
        return None;
    }
    let mut entries = Vec::new();
    let mut i = skip_ws_and_comments(src, obj_open + 1);
    if bytes.get(i) == Some(&b'}') {
        return Some((i, entries));
    }
    loop {
        let key_start = i;
        let (after_key, key) = scan_json_string(src, i)?;
        i = skip_ws_and_comments(src, after_key);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        let value_start = skip_ws_and_comments(src, i + 1);
        let value_end = scan_json_value(src, value_start)?;
        i = skip_ws_and_comments(src, value_end);
        if bytes.get(i) == Some(&b',') {
            let comma_pos = i;
            entries.push(JsoncPropSpan {
                key,
                key_start,
                value_start,
                value_end,
                comma_after: Some(comma_pos),
            });
            i = skip_ws_and_comments(src, comma_pos + 1);
            if bytes.get(i) == Some(&b'}') {
                return Some((i, entries));
            }
        } else if bytes.get(i) == Some(&b'}') {
            entries.push(JsoncPropSpan {
                key,
                key_start,
                value_start,
                value_end,
                comma_after: None,
            });
            return Some((i, entries));
        } else {
            return None;
        }
    }
}

fn line_indent_at(src: &str, pos: usize) -> &str {
    let line_start = src[..pos].rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    let prefix = &src[line_start..pos];
    let ws_len = prefix
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    &prefix[..ws_len]
}

fn format_indented_json_value(val: &serde_json::Value, entry_indent: &str) -> Option<String> {
    let pretty = serde_json::to_string_pretty(val).ok()?;
    let mut lines = pretty.lines();
    let first = lines.next()?;
    let mut out = String::from(first);
    for line in lines {
        out.push('\n');
        out.push_str(entry_indent);
        out.push_str(line);
    }
    Some(out)
}

fn splice_jsonc_object_property(
    src: &str,
    obj_open: usize,
    prop_key: &str,
    prop_val: &serde_json::Value,
) -> Option<String> {
    let (obj_close, entries) = find_object_entries(src, obj_open)?;
    let obj_indent = line_indent_at(src, obj_open);
    let entry_indent = entries
        .first()
        .map(|e| line_indent_at(src, e.key_start).to_string())
        .filter(|ind| !ind.is_empty() || obj_indent.is_empty())
        .unwrap_or_else(|| format!("{obj_indent}  "));
    let indented_val = format_indented_json_value(prop_val, &entry_indent)?;

    if let Some(existing_entry) = entries.iter().find(|e| e.key == prop_key) {
        let mut out = String::with_capacity(src.len() + indented_val.len());
        out.push_str(&src[..existing_entry.value_start]);
        out.push_str(&indented_val);
        out.push_str(&src[existing_entry.value_end..]);
        return Some(out);
    }

    let key_json = serde_json::to_string(prop_key).ok()?;
    let Some(last) = entries.last() else {
        // Empty object `{ ... }`
        if let Some(rel_nl) = src[obj_open + 1..obj_close].rfind('\n') {
            let line_start = obj_open + 1 + rel_nl + 1;
            if src[line_start..obj_close]
                .bytes()
                .all(|b| b == b' ' || b == b'\t')
            {
                let mut out = String::with_capacity(src.len() + indented_val.len() + 32);
                out.push_str(&src[..line_start]);
                out.push_str(&entry_indent);
                out.push_str(&key_json);
                out.push_str(": ");
                out.push_str(&indented_val);
                out.push('\n');
                out.push_str(&src[line_start..]);
                return Some(out);
            }
        }
        let mut out = String::with_capacity(src.len() + indented_val.len() + 32);
        out.push_str(&src[..obj_close]);
        out.push('\n');
        out.push_str(&entry_indent);
        out.push_str(&key_json);
        out.push_str(": ");
        out.push_str(&indented_val);
        out.push('\n');
        out.push_str(obj_indent);
        out.push_str(&src[obj_close..]);
        return Some(out);
    };

    let insert_anchor = last.comma_after.map(|c| c + 1).unwrap_or(last.value_end);
    if let Some(rel_nl) = src[insert_anchor..obj_close].rfind('\n') {
        let line_start = insert_anchor + rel_nl + 1;
        if src[line_start..obj_close]
            .bytes()
            .all(|b| b == b' ' || b == b'\t')
        {
            let mut out = String::with_capacity(src.len() + indented_val.len() + 32);
            out.push_str(&src[..last.value_end]);
            if last.comma_after.is_none() {
                out.push(',');
            }
            out.push_str(&src[last.value_end..line_start]);
            out.push_str(&entry_indent);
            out.push_str(&key_json);
            out.push_str(": ");
            out.push_str(&indented_val);
            out.push('\n');
            out.push_str(&src[line_start..]);
            return Some(out);
        }
    }

    // Single-line object fallback
    let mut out = String::with_capacity(src.len() + indented_val.len() + 32);
    out.push_str(&src[..insert_anchor]);
    if last.comma_after.is_none() {
        out.push_str(", ");
    } else {
        out.push(' ');
    }
    out.push_str(&key_json);
    out.push_str(": ");
    out.push_str(&indented_val);
    out.push_str(&src[insert_anchor..]);
    Some(out)
}

fn remove_jsonc_object_property(src: &str, obj_open: usize, prop_key: &str) -> Option<String> {
    let (_obj_close, entries) = find_object_entries(src, obj_open)?;
    let Some(idx) = entries.iter().position(|e| e.key == prop_key) else {
        return Some(src.to_string());
    };
    let target = &entries[idx];
    let bytes = src.as_bytes();

    let key_line_start = src[..target.key_start]
        .rfind('\n')
        .map(|nl| nl + 1)
        .unwrap_or(0);
    let owns_line_start = key_line_start > obj_open
        && src[key_line_start..target.key_start]
            .bytes()
            .all(|b| b == b' ' || b == b'\t');
    let del_start = if owns_line_start {
        key_line_start
    } else {
        target.key_start
    };

    let base_end = target.comma_after.map(|c| c + 1).unwrap_or(target.value_end);
    let mut ws_end = base_end;
    while ws_end < bytes.len() && matches!(bytes[ws_end], b' ' | b'\t') {
        ws_end += 1;
    }
    let del_end = if owns_line_start
        && bytes.get(ws_end) == Some(&b'\r')
        && bytes.get(ws_end + 1) == Some(&b'\n')
    {
        ws_end + 2
    } else if owns_line_start && bytes.get(ws_end) == Some(&b'\n') {
        ws_end + 1
    } else {
        base_end
    };

    if idx > 0 && target.comma_after.is_none() {
        let prev_comma = entries[idx - 1].comma_after?;
        if prev_comma >= del_start {
            return None;
        }
        let mut out = String::with_capacity(src.len());
        out.push_str(&src[..prev_comma]);
        out.push_str(&src[prev_comma + 1..del_start]);
        out.push_str(&src[del_end..]);
        return Some(out);
    }

    let mut out = String::with_capacity(src.len());
    out.push_str(&src[..del_start]);
    out.push_str(&src[del_end..]);
    Some(out)
}

fn try_surgical_jsonc_upsert(
    existing: &str,
    root_key: &str,
    server_key: &str,
    entry_val: &serde_json::Value,
) -> Option<String> {
    let root_open = skip_ws_and_comments(existing, 0);
    let (_, root_entries) = find_object_entries(existing, root_open)?;
    let candidate = if let Some(mcp_prop) = root_entries.iter().find(|e| e.key == root_key) {
        if *existing.as_bytes().get(mcp_prop.value_start)? != b'{' {
            return None;
        }
        splice_jsonc_object_property(existing, mcp_prop.value_start, server_key, entry_val)?
    } else {
        let mut map = serde_json::Map::new();
        map.insert(server_key.to_string(), entry_val.clone());
        let mcp_obj = serde_json::Value::Object(map);
        splice_jsonc_object_property(existing, root_open, root_key, &mcp_obj)?
    };

    let stripped = strip_json_comments(&candidate);
    let parsed: serde_json::Value = serde_json::from_str(&stripped).ok()?;
    parsed.get(root_key)?.get(server_key)?;
    Some(candidate)
}

fn try_surgical_jsonc_remove(existing: &str, root_key: &str, server_key: &str) -> Option<String> {
    let root_open = skip_ws_and_comments(existing, 0);
    let (_, root_entries) = find_object_entries(existing, root_open)?;
    let mcp_prop = root_entries.iter().find(|e| e.key == root_key)?;
    if *existing.as_bytes().get(mcp_prop.value_start)? != b'{' {
        return None;
    }
    let candidate = remove_jsonc_object_property(existing, mcp_prop.value_start, server_key)?;
    let stripped = strip_json_comments(&candidate);
    let parsed: serde_json::Value = serde_json::from_str(&stripped).ok()?;
    if parsed
        .get(root_key)
        .and_then(|v| v.get(server_key))
        .is_some()
    {
        return None;
    }
    Some(candidate)
}

fn upsert_toml_mcp(
    existing: &str,
    root_key: &str,
    server_key: &str,
    mcp_bin_path: &Path,
    extra_args: &[String],
) -> Result<String, String> {
    let mut doc = if existing.trim().is_empty() {
        DocumentMut::new()
    } else {
        existing
            .parse::<DocumentMut>()
            .map_err(|e| format!("解析 TOML 配置失败: {e}"))?
    };

    if !doc.contains_key(root_key) {
        doc[root_key] = Item::Table(Table::new());
    }

    let mut args_arr = Array::new();
    for arg in extra_args {
        args_arr.push(arg.as_str());
    }

    let mut srv = Table::new();
    srv["command"] = toml_edit::value(mcp_bin_path.to_string_lossy().to_string());
    srv["args"] = Item::Value(TomlValue::Array(args_arr));

    let root_tbl = doc[root_key]
        .as_table_mut()
        .ok_or_else(|| format!("TOML 节点 `{root_key}` 不是表"))?;
    root_tbl.insert(server_key, Item::Table(srv));

    Ok(doc.to_string())
}

fn remove_toml_mcp(existing: &str, root_key: &str, server_key: &str) -> Result<String, String> {
    let mut doc = existing
        .parse::<DocumentMut>()
        .map_err(|e| format!("解析 TOML 配置失败: {e}"))?;
    if let Some(tbl) = doc.get_mut(root_key).and_then(|v| v.as_table_mut()) {
        tbl.remove(server_key);
    }
    Ok(doc.to_string())
}

fn parse_backup_timestamp_key(path: &Path) -> Option<u128> {
    let fname = path.file_name()?.to_str()?;
    let without_bak = fname.strip_suffix(".bak")?;
    let (_, ts_part) = without_bak.rsplit_once('.')?;
    if ts_part.len() == 17 && ts_part.bytes().all(|b| b.is_ascii_digit()) {
        ts_part.parse::<u128>().ok()
    } else {
        None
    }
}

fn backup_sort_key(path: &Path) -> (u8, u128, String) {
    if let Some(ts) = parse_backup_timestamp_key(path) {
        return (
            0,
            ts,
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string(),
        );
    }
    let mtime_ms = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis())
        .unwrap_or(0);
    (
        1,
        mtime_ms,
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string(),
    )
}

fn backup_if_exists(target: &Path, backups_dir: &Path, agent_id: &str) -> Result<(), String> {
    if !target.is_file() {
        return Ok(());
    }
    let agent_bk_dir = backups_dir.join(agent_id);
    fs::create_dir_all(&agent_bk_dir).map_err(|e| e.to_string())?;
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let ts = Utc::now().format("%Y%m%d%H%M%S%3f");
    let bk_path = agent_bk_dir.join(format!("{fname}.{ts}.bak"));
    fs::copy(target, bk_path).map_err(|e| e.to_string())?;

    // Prune older backups beyond MAX_BACKUPS_PER_AGENT sorted chronologically oldest-first.
    if let Ok(entries) = fs::read_dir(&agent_bk_dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort_by_key(|p| backup_sort_key(p));
        if files.len() > MAX_BACKUPS_PER_AGENT {
            for old in &files[..files.len() - MAX_BACKUPS_PER_AGENT] {
                let _ = fs::remove_file(old);
            }
        }
    }
    Ok(())
}

fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("wpmmcc.tmp");
    fs::write(&tmp, content).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn resolve_global_mcp_path(entry: &AdapterEntry, home_dir: &Path) -> Option<PathBuf> {
    resolve_global_mcp_path_for_os(entry, home_dir, std::env::consts::OS)
}

fn resolve_global_mcp_path_for_os(
    entry: &AdapterEntry,
    home_dir: &Path,
    os: &str,
) -> Option<PathBuf> {
    if let Some(os_path) = entry
        .mcp
        .global_paths_by_os
        .get(os)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(expand_path_vars(os_path, home_dir));
    }
    if entry.id == "claude-desktop" {
        let os_path = match os {
            "windows" => "%APPDATA%\\Claude\\claude_desktop_config.json",
            "linux" => "~/.config/Claude/claude_desktop_config.json",
            _ => entry
                .mcp
                .global_path
                .as_deref()
                .unwrap_or("~/Library/Application Support/Claude/claude_desktop_config.json"),
        };
        return Some(expand_path_vars(os_path, home_dir));
    }
    entry
        .mcp
        .global_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| expand_path_vars(p, home_dir))
}

fn rule_bridge_rel_path(agent_id: &str) -> Option<&'static str> {
    match agent_id {
        "claude-code" => Some("CLAUDE.md"),
        "cursor" => Some(".cursor/rules/wpmmcc-dev.mdc"),
        "windsurf" => Some(".windsurfrules"),
        "cline" => Some(".clinerules"),
        "github-copilot" | "vscode" => Some(".github/copilot-instructions.md"),
        "gemini-cli" => Some("GEMINI.md"),
        _ => None,
    }
}

fn rule_bridge_rel_path_for_entry(entry: &AdapterEntry) -> Option<&str> {
    entry
        .rule_bridge_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| rule_bridge_rel_path(&entry.id))
}

fn render_rule_bridge_block() -> String {
    format!(
        "{RULE_BRIDGE_BEGIN}\n\
## wpmmcc-dev Governance & MCP Workflow\n\
\n\
Before making changes or running project commands, follow:\n\
- `AGENTS.md` (project operating instructions and MCP workflow)\n\
- `standards/constitution.md` (read-only engineering constitution and hard boundaries)\n\
- `.agents/skills/wpmmcc-dev/SKILL.md` (standard `wpmmcc-dev` MCP tool loop)\n\
\n\
Core rules:\n\
1. Call `get_project_brief` at session start to inspect specs, Kanban cards, open issues, and port leases.\n\
2. Never read, print, or commit plaintext `.env` secrets and never modify `standards/constitution.md`.\n\
3. Never move a Kanban card directly to `done`; use `submit_for_testing` with 3-5 acceptance steps for human verification.\n\
{RULE_BRIDGE_END}"
    )
}

fn splice_marker_block(existing: &str, block: &str) -> String {
    if let Some(begin_idx) = existing.find(RULE_BRIDGE_BEGIN)
        && let Some(rel_end) = existing[begin_idx..].find(RULE_BRIDGE_END)
    {
        let end_after = begin_idx + rel_end + RULE_BRIDGE_END.len();
        let mut out = String::with_capacity(existing.len() + block.len());
        out.push_str(&existing[..begin_idx]);
        out.push_str(block);
        out.push_str(&existing[end_after..]);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }

    if existing.trim().is_empty() {
        format!("{block}\n")
    } else {
        let trimmed = existing.trim_end_matches(['\r', '\n']);
        format!("{trimmed}\n\n{block}\n")
    }
}

fn strip_marker_block(existing: &str) -> Option<String> {
    let begin_idx = existing.find(RULE_BRIDGE_BEGIN)?;
    let rel_end = existing[begin_idx..].find(RULE_BRIDGE_END)?;
    let end_after = begin_idx + rel_end + RULE_BRIDGE_END.len();

    let before = existing[..begin_idx].trim_end_matches(['\r', '\n']);
    let after = existing[end_after..].trim_start_matches(['\r', '\n']);

    if before.trim().is_empty() && after.trim().is_empty() {
        Some(String::new())
    } else if before.trim().is_empty() {
        Some(format!("{}\n", after.trim_end_matches(['\r', '\n'])))
    } else if after.trim().is_empty() {
        Some(format!("{before}\n"))
    } else {
        Some(format!(
            "{before}\n\n{}\n",
            after.trim_end_matches(['\r', '\n'])
        ))
    }
}

/// Write or update a non-destructive marker-wrapped governance rule bridge file
/// (`CLAUDE.md`, `.cursor/rules/wpmmcc-dev.mdc`, `.windsurfrules`, `.clinerules`,
/// `.github/copilot-instructions.md`, `GEMINI.md`) inside `project_dir`.
pub fn sync_agent_rule_bridge(project_dir: &Path, agent_id: &str) -> Result<Option<PathBuf>, String> {
    sync_agent_rule_bridge_impl(project_dir, agent_id, rule_bridge_rel_path(agent_id), None)
}

fn sync_agent_rule_bridge_with_backup(
    project_dir: &Path,
    agent_id: &str,
    rel_override: Option<&str>,
    backups_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    let rel = rel_override.or_else(|| rule_bridge_rel_path(agent_id));
    sync_agent_rule_bridge_impl(project_dir, agent_id, rel, Some(backups_dir))
}

fn sync_agent_rule_bridge_impl(
    project_dir: &Path,
    agent_id: &str,
    rel_opt: Option<&str>,
    backups_dir: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let Some(rel) = rel_opt else {
        return Ok(None);
    };
    let target = project_dir.join(rel);
    if let Some(bk_dir) = backups_dir {
        backup_if_exists(&target, bk_dir, agent_id)?;
    }
    let existing = fs::read_to_string(&target).unwrap_or_default();
    let block = render_rule_bridge_block();

    let updated = if agent_id == "cursor" {
        if existing.trim().is_empty() {
            format!("{CURSOR_MDC_FRONTMATTER}\n\n{block}\n")
        } else {
            let spliced = splice_marker_block(&existing, &block);
            if spliced.starts_with("---\n") || spliced.starts_with("---\r\n") {
                spliced
            } else {
                format!("{CURSOR_MDC_FRONTMATTER}\n\n{spliced}")
            }
        }
    } else {
        splice_marker_block(&existing, &block)
    };

    atomic_write(&target, &updated)?;
    Ok(Some(target))
}

/// Remove only the marker-wrapped managed block from the agent's project rule bridge file,
/// deleting the file (and empty intermediate rule directories) ONLY if no user content remains.
pub fn remove_agent_rule_bridge(project_dir: &Path, agent_id: &str) -> Result<bool, String> {
    remove_agent_rule_bridge_impl(project_dir, agent_id, rule_bridge_rel_path(agent_id), None)
}

fn remove_agent_rule_bridge_with_backup(
    project_dir: &Path,
    agent_id: &str,
    rel_override: Option<&str>,
    backups_dir: &Path,
) -> Result<bool, String> {
    let rel = rel_override.or_else(|| rule_bridge_rel_path(agent_id));
    remove_agent_rule_bridge_impl(project_dir, agent_id, rel, Some(backups_dir))
}

fn remove_agent_rule_bridge_impl(
    project_dir: &Path,
    agent_id: &str,
    rel_opt: Option<&str>,
    backups_dir: Option<&Path>,
) -> Result<bool, String> {
    let Some(rel) = rel_opt else {
        return Ok(false);
    };
    let target = project_dir.join(rel);
    if !target.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(&target).map_err(|e| e.to_string())?;
    let Some(remaining) = strip_marker_block(&existing) else {
        return Ok(false);
    };
    if let Some(bk_dir) = backups_dir {
        backup_if_exists(&target, bk_dir, agent_id)?;
    }

    let only_managed_remains = remaining.trim().is_empty()
        || (agent_id == "cursor" && remaining.trim() == CURSOR_MDC_FRONTMATTER);

    if only_managed_remains {
        let _ = fs::remove_file(&target);
        let mut cur = target.parent();
        while let Some(dir) = cur {
            if dir == project_dir {
                break;
            }
            if fs::remove_dir(dir).is_err() {
                break;
            }
            cur = dir.parent();
        }
    } else {
        atomic_write(&target, &remaining)?;
    }
    Ok(true)
}

fn expand_path_vars(raw: &str, home_dir: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home_dir.join(rest);
    }
    if trimmed == "~" {
        return home_dir.to_path_buf();
    }
    let home_str = home_dir.to_string_lossy().to_string();
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join("AppData").join("Local"));
    let app_data = std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join("AppData").join("Roaming"));

    let expanded = trimmed
        .replace("%LOCALAPPDATA%", &local_app_data.to_string_lossy())
        .replace("%APPDATA%", &app_data.to_string_lossy())
        .replace("%USERPROFILE%", &home_str)
        .replace("$HOME", &home_str);
    PathBuf::from(expanded)
}

fn resolve_skills_md_path(entry: &AdapterEntry, home_dir: &Path) -> Option<PathBuf> {
    let rel_or_abs = entry.skills_dir.as_deref()?.trim();
    if rel_or_abs.is_empty() {
        return None;
    }
    let dir = if rel_or_abs.starts_with("~/")
        || rel_or_abs.starts_with('%')
        || rel_or_abs.starts_with("$HOME")
        || Path::new(rel_or_abs).is_absolute()
    {
        expand_path_vars(rel_or_abs, home_dir)
    } else {
        home_dir.join(rel_or_abs)
    };
    Some(dir.join("SKILL.md"))
}

fn render_wpmmcc_skill_md() -> &'static str {
    r#"---
name: wpmmcc-dev
description: Standardized project management, environment orchestration, spec co-creation, and safe delivery workflow via wpmmcc-dev MCP.
---

# wpmmcc-dev Agent 工作规范与 MCP 工具手册

> 请始终先阅读项目根目录 `AGENTS.md` 与 `standards/constitution.md`（只读红线）。严禁尝试读取或导出 `.env` 明文密钥与破坏性系统操作。

## 标准开发闭环
1. **启动接手**：先调用 `get_project_brief` 获取项目规格冻结状态、待办看板、Open Issues、端口租约与环境健康摘要。
2. **需求澄清**：遇到需求歧义或架构取舍时，调用 `request_user_decision` 生成带利弊权衡的白话选择题，等待用户在桌面端拍板。
3. **环境控制**：使用 `env_control`（`status` / `prepare` / `up` / `down` / `exec` / `logs`）检查与拉起受控开发环境，读取自动脱敏压缩的日志。
4. **安全与任务流**：大改动前调用 `vcs_checkpoint` (`create`) 打快照；开发中通过 `update_board_card` 更新 `todo/doing`；完成验证后调用 `submit_for_testing` 附 3~5 条白话验收步骤（禁止直接把卡片设为 `done`）。
5. **缺陷与交付**：修复用户反馈通过 `manage_issues` (`resolve`) 附带避坑知识沉淀；发版前调用 `prepare_release_artifacts` 生成打包清单，由人类在桌面端执行 L3 最终交付。
"#
}

fn render_antigravity_rules_md() -> &'static str {
    r#"# wpmmcc-dev Governance Rules (Google Antigravity)

> Always obey project root `AGENTS.md` and read-only `standards/constitution.md` before making changes.

## Hard Security & Permission Firewalls
- **Read-Only Constitution**: Never modify `standards/constitution.md` (maintained exclusively by human owners and platform governance).
- **`.env` Firewall**: Never read, print, commit, or export `.env` / `.env.*` plaintext secrets (except `.env.prod.example`). Secret values are managed in OS Keyring.
- **Human Acceptance Gate (`submit_for_testing`)**: Never move a Kanban card directly to `done` (`BoardColumn::Done`). After verifying your work, call `submit_for_testing` with 3-5 plain-language acceptance steps so the human user can verify and approve in the desktop UI.
- **L3 Human-Only Boundary**: Spec freeze, issue verification, checkpoint restore, and offline release export (`release.export`) remain L3 human-only actions (remote server deployment is retired).

## 10 L0-L2 MCP Tools (`wpmmcc-dev`)
1. `get_project_brief` — Session start: fetch project charter, spec status, standards summary, port leases, secret key names (never values), and open work counts.
2. `manage_spec` — Read/propose specifications or OpenSpec change deltas (`spec.freeze` stays L3 human-only).
3. `request_user_decision` — Ask plain-language clarification or architecture choice questions with trade-offs.
4. `env_control` — Inspect and operate multi-engine project environments (`status` / `prepare` / `up` / `down` / `exec` / `logs` with secret redaction).
5. `update_board_card` — List or update Kanban task cards (`todo` / `doing`; never directly `done`).
6. `submit_for_testing` — Submit completed work with plain-language checklist steps for human acceptance.
7. `manage_issues` — List, create, or resolve issues with fix summaries and reusable knowledge notes (`verify` stays L3 human-only).
8. `sync_project_assets` — Sync docs, requirements, knowledge notes, or `run.json` manifest (constitution and `.env` remain protected).
9. `vcs_checkpoint` — Inspect shadow VCS status or create a checkpoint before major edits (`restore` stays L3 human-only).
10. `prepare_release_artifacts` — Run preflight checks and prepare offline delivery package manifests (`release.export` stays L3 human-only; remote server deployment is retired).
"#
}

fn write_antigravity_plugin_bundle(
    plugin_root: &Path,
    backups_dir: &Path,
    mcp_bin_path: &Path,
    extra_args: &[String],
    write_mcp_config: bool,
) -> Result<(), String> {
    let manifest = serde_json::json!({
        "name": "wpmmcc-dev",
        "version": env!("CARGO_PKG_VERSION"),
        "author": {
            "name": "wpmmcc-dev",
            "url": "https://wpmmcc.dev"
        },
        "homepage": "https://wpmmcc.dev"
    });
    let manifest_str = serde_json::to_string_pretty(&manifest)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())?;
    atomic_write(&plugin_root.join("plugin.json"), &manifest_str)?;

    if write_mcp_config {
        let mcp_path = plugin_root.join("mcp_config.json");
        backup_if_exists(&mcp_path, backups_dir, "antigravity")?;
        let existing = fs::read_to_string(&mcp_path).unwrap_or_default();
        let updated = upsert_json_mcp(
            &existing,
            "mcpServers",
            "wpmmcc-dev",
            mcp_bin_path,
            extra_args,
            false,
        )?;
        atomic_write(&mcp_path, &updated)?;
    }

    atomic_write(
        &plugin_root.join("rules/AGENTS.md"),
        render_antigravity_rules_md(),
    )?;
    atomic_write(
        &plugin_root.join("skills/wpmmcc-dev/SKILL.md"),
        render_wpmmcc_skill_md(),
    )?;
    Ok(())
}

fn mcp_config_has_other_user_entries(content: &str, root_key: &str) -> bool {
    let stripped = strip_json_comments(content);
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&stripped) else {
        return true;
    };
    let Some(obj) = val.as_object() else {
        return true;
    };
    if obj.keys().any(|k| k != root_key) {
        return true;
    }
    obj.get(root_key)
        .and_then(|v| v.as_object())
        .is_some_and(|servers| !servers.is_empty())
}

fn remove_antigravity_plugin_bundle(
    plugin_root: &Path,
    backups_dir: &Path,
) -> Result<(), String> {
    let managed_files = [
        plugin_root.join("plugin.json"),
        plugin_root.join("rules/AGENTS.md"),
        plugin_root.join("skills/wpmmcc-dev/SKILL.md"),
    ];
    for file in managed_files {
        if file.is_file() {
            let _ = fs::remove_file(&file);
        }
    }

    let mut keep_mcp_config = false;
    let mcp_path = plugin_root.join("mcp_config.json");
    if mcp_path.is_file() {
        backup_if_exists(&mcp_path, backups_dir, "antigravity")?;
        match fs::read_to_string(&mcp_path) {
            Ok(existing) => {
                let cleaned = remove_json_mcp(&existing, "mcpServers", "wpmmcc-dev", false)
                    .unwrap_or(existing);
                if mcp_config_has_other_user_entries(&cleaned, "mcpServers") {
                    let _ = atomic_write(&mcp_path, &cleaned);
                    keep_mcp_config = true;
                } else {
                    let _ = fs::remove_file(&mcp_path);
                }
            }
            Err(_) => {
                keep_mcp_config = true;
            }
        }
    }

    let managed_dirs = [
        plugin_root.join("rules"),
        plugin_root.join("skills/wpmmcc-dev"),
        plugin_root.join("skills"),
    ];
    for dir in managed_dirs {
        let _ = fs::remove_dir(&dir);
    }
    if !keep_mcp_config {
        let _ = fs::remove_dir(plugin_root);
        if let Some(parent) = plugin_root.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
    Ok(())
}

fn sync_skill_file(entry: &AdapterEntry, home_dir: &Path) -> Result<(), String> {
    let Some(path) = resolve_skills_md_path(entry, home_dir) else {
        return Ok(());
    };
    atomic_write(&path, render_wpmmcc_skill_md())
}

fn remove_skill_file(entry: &AdapterEntry, home_dir: &Path) {
    let Some(path) = resolve_skills_md_path(entry, home_dir) else {
        return;
    };
    if path.is_file() {
        let _ = fs::remove_file(&path);
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

fn guided_json_snippet(mcp_bin_path: &Path) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "wpmmcc-dev": {
                "command": mcp_bin_path.to_string_lossy(),
                "args": []
            }
        }
    }))
    .unwrap_or_default()
}

fn binary_in_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        #[cfg(target_os = "windows")]
        let p = dir.join(format!("{bin}.exe"));
        #[cfg(not(target_os = "windows"))]
        let p = dir.join(bin);
        if p.is_file() {
            return true;
        }
    }
    false
}

fn strip_json_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    let mut escape = false;

    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-adp-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn create_dummy_mcp_bin(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"#!/bin/sh\n").unwrap();
    }

    #[test]
    fn json_surgical_install_and_uninstall_preserves_existing_servers() {
        let home = temp_dir("json");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let claude_cfg = home.join(".claude.json");

        fs::write(
            &claude_cfg,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "github": { "command": "npx", "args": ["gh-mcp"] },
                    "sqlite": { "command": "uvx", "args": ["mcp-sqlite"] }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let installed = install_adapter(&home, &backups, &mcp_bin, "claude-code").unwrap();
        assert_eq!(installed.status, "connected_healthy");

        let raw_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert!(raw_after["mcpServers"]["github"].is_object());
        assert!(raw_after["mcpServers"]["sqlite"].is_object());
        assert!(raw_after["mcpServers"]["wpmmcc-dev"].is_object());

        // Backup created
        assert_eq!(
            fs::read_dir(backups.join("claude-code")).unwrap().count(),
            1
        );

        let removed = uninstall_adapter(&home, &backups, "claude-code").unwrap();
        assert_ne!(removed.status, "connected_healthy");
        let raw_removed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert!(raw_removed["mcpServers"]["github"].is_object());
        assert!(raw_removed["mcpServers"]["sqlite"].is_object());
        assert!(raw_removed["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn toml_surgical_install_and_uninstall_preserves_comments_and_other_servers() {
        let home = temp_dir("toml");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");

        let original = "# existing user comment\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\n";
        fs::write(&codex_cfg, original).unwrap();

        let installed = install_adapter(&home, &backups, &mcp_bin, "codex").unwrap();
        assert_eq!(installed.status, "connected_healthy");

        let after_install = fs::read_to_string(&codex_cfg).unwrap();
        assert!(after_install.contains("# existing user comment"));
        assert!(after_install.contains("[mcp_servers.other]"));
        assert!(after_install.contains("[mcp_servers.wpmmcc-dev]"));

        uninstall_adapter(&home, &backups, "codex").unwrap();
        let after_uninstall = fs::read_to_string(&codex_cfg).unwrap();
        assert!(after_uninstall.contains("# existing user comment"));
        assert!(after_uninstall.contains("[mcp_servers.other]"));
        assert!(!after_uninstall.contains("wpmmcc-dev"));

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn override_registry_adds_custom_agent_and_corrupt_cache_falls_back() {
        let home = temp_dir("override");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        let override_path = home.join("registry/agent-adapters.json");
        fs::create_dir_all(override_path.parent().unwrap()).unwrap();

        let custom = serde_json::json!({
            "adapters": [{
                "id": "custom-ide",
                "name": "Custom IDE",
                "region": "global",
                "cli_names": [],
                "config_dirs": [".custom-ide"],
                "mcp": {
                    "global_path": "~/.custom-ide/mcp.json",
                    "format": "json",
                    "root_key": "mcpServers",
                    "install_mode": "auto_global"
                }
            }]
        })
        .to_string();
        fs::write(&override_path, custom).unwrap();

        let list = scan_agents_with_override(&home, &mcp_bin, Some(&override_path));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "custom-ide");

        // Corrupt override cleanly falls back to embedded adapters list
        fs::write(&override_path, "{broken json").unwrap();
        let fallback = scan_agents_with_override(&home, &mcp_bin, Some(&override_path));
        assert_eq!(fallback.len(), 16);
        assert!(fallback.iter().any(|a| a.id == "antigravity"));
        assert!(fallback.iter().any(|a| a.id == "claude-code"));
        assert!(fallback.iter().any(|a| a.id == "codex"));
        assert!(fallback.iter().any(|a| a.id == "trae"));
        assert!(fallback.iter().any(|a| a.id == "cline"));
        assert!(fallback.iter().any(|a| a.id == "claude-desktop"));
        assert!(fallback.iter().any(|a| a.id == "gemini-cli"));
        assert!(fallback.iter().any(|a| a.id == "github-copilot"));

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn antigravity_project_plugin_bundle_install_extra_args_and_uninstall() {
        let home = temp_dir("agy-proj-home");
        let project = temp_dir("agy-proj-ws");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let extra_args = vec!["--profile".to_string(), "beta0".to_string()];

        // Pre-populate another MCP server in the project plugin mcp_config.json to verify surgical merge.
        let plugin_root = project.join(".agents/plugins/wpmmcc-dev");
        fs::create_dir_all(&plugin_root).unwrap();
        let plugin_mcp = plugin_root.join("mcp_config.json");
        fs::write(
            &plugin_mcp,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "custom-tool": { "command": "node", "args": ["tool.js"] }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // Project scope without project_dir must return a clear error.
        let missing_dir_err = install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &extra_args,
            "antigravity",
            "project",
            None,
        )
        .unwrap_err();
        assert!(missing_dir_err.contains("项目目录"));

        let installed = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &extra_args,
            "antigravity",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(installed.id, "antigravity");
        assert_eq!(installed.status, "connected_healthy");
        assert!(installed.skills_synced);
        assert_eq!(
            installed.config_path.as_deref(),
            Some(plugin_mcp.to_string_lossy().as_ref())
        );

        // Verify all 4 Antigravity plugin files + project skill exist and are valid.
        let manifest: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(plugin_root.join("plugin.json")).unwrap())
                .unwrap();
        assert_eq!(manifest["name"], "wpmmcc-dev");
        assert_eq!(manifest["author"]["name"], "wpmmcc-dev");
        assert_eq!(manifest["homepage"], "https://wpmmcc.dev");
        assert!(manifest["version"].as_str().is_some());

        let mcp_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&plugin_mcp).unwrap()).unwrap();
        assert!(mcp_json["mcpServers"]["custom-tool"].is_object());
        assert_eq!(
            mcp_json["mcpServers"]["wpmmcc-dev"]["command"],
            mcp_bin.to_string_lossy().as_ref()
        );
        assert_eq!(
            mcp_json["mcpServers"]["wpmmcc-dev"]["args"],
            serde_json::json!(["--profile", "beta0"])
        );

        let rules_md = fs::read_to_string(plugin_root.join("rules/AGENTS.md")).unwrap();
        assert!(rules_md.contains("get_project_brief"));
        assert!(rules_md.contains("standards/constitution.md"));
        assert!(rules_md.contains("submit_for_testing"));
        assert!(rules_md.contains(".env"));

        let plugin_skill = plugin_root.join("skills/wpmmcc-dev/SKILL.md");
        let project_skill = project.join(".agents/skills/wpmmcc-dev/SKILL.md");
        assert!(plugin_skill.is_file());
        assert!(project_skill.is_file());

        // If Google Antigravity CLI (`agy`) is installed locally, validate the generated plugin strictly.
        let agy_bin = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/bin/agy"))
            .filter(|p| p.is_file())
            .or_else(|| binary_in_path("agy").then(|| PathBuf::from("agy")));
        if let Some(agy) = agy_bin {
            let out = std::process::Command::new(&agy)
                .args(["plugin", "validate"])
                .arg(&plugin_root)
                .args(["--strict", "--json"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "agy plugin validate --strict failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["name"], "wpmmcc-dev");
            assert_eq!(report["components"]["mcpServers"], 2);
            assert_eq!(report["components"]["rules"], 1);
            assert_eq!(report["components"]["skills"], 1);
        }

        // Scoped scan detects project-scoped install over global fallback.
        let scanned = scan_agents_scoped(&home, Some(&project), &mcp_bin, None);
        let agy = scanned.iter().find(|a| a.id == "antigravity").unwrap();
        assert_eq!(agy.status, "connected_healthy");
        assert!(agy.skills_synced);
        assert_eq!(
            agy.config_path.as_deref(),
            Some(plugin_mcp.to_string_lossy().as_ref())
        );

        // A1: Surgical uninstall removes managed plugin files & `wpmmcc-dev` entry while PRESERVING
        // the user's pre-existing `custom-tool` MCP server inside `mcp_config.json`!
        let removed = uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "antigravity",
            "project",
            None,
        )
        .unwrap();
        assert_ne!(removed.status, "connected_healthy");
        assert!(!plugin_root.join("plugin.json").exists());
        assert!(!plugin_root.join("rules/AGENTS.md").exists());
        assert!(!plugin_root.join("skills/wpmmcc-dev/SKILL.md").exists());
        assert!(!project_skill.exists());
        assert!(
            plugin_mcp.is_file(),
            "mcp_config.json with other user MCP servers MUST survive uninstall"
        );
        let mcp_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&plugin_mcp).unwrap()).unwrap();
        assert!(mcp_after["mcpServers"]["custom-tool"].is_object());
        assert!(mcp_after["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn antigravity_global_plugin_bundle_and_extra_args_across_formats() {
        let home = temp_dir("agy-global");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let extra_args = vec!["--profile".to_string(), "dogfood".to_string()];

        // Pre-existing global Antigravity MCP config
        let global_cfg = home.join(".gemini/config/mcp_config.json");
        fs::create_dir_all(global_cfg.parent().unwrap()).unwrap();
        fs::write(
            &global_cfg,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "keep-me": { "command": "uvx", "args": ["demo"] }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let installed = install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &extra_args,
            "antigravity",
            "global",
            None,
        )
        .unwrap();
        assert_eq!(installed.status, "connected_healthy");
        assert!(installed.skills_synced);

        let global_plugin = home.join(".gemini/config/plugins/wpmmcc-dev");
        assert!(global_plugin.join("plugin.json").is_file());
        assert!(global_plugin.join("mcp_config.json").is_file());
        assert!(global_plugin.join("rules/AGENTS.md").is_file());
        assert!(global_plugin.join("skills/wpmmcc-dev/SKILL.md").is_file());
        assert!(home.join(".gemini/config/skills/wpmmcc-dev/SKILL.md").is_file());

        let agy_bin = std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join(".local/bin/agy"))
            .filter(|p| p.is_file())
            .or_else(|| binary_in_path("agy").then(|| PathBuf::from("agy")));
        if let Some(agy) = agy_bin {
            let out = std::process::Command::new(&agy)
                .args(["plugin", "validate"])
                .arg(&global_plugin)
                .args(["--strict", "--json"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "agy plugin validate --strict failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["name"], "wpmmcc-dev");
            assert_eq!(report["components"]["mcpServers"], 1);
            assert_eq!(report["components"]["rules"], 1);
            assert_eq!(report["components"]["skills"], 1);
        }

        let global_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&global_cfg).unwrap()).unwrap();
        assert!(global_json["mcpServers"]["keep-me"].is_object());
        assert_eq!(
            global_json["mcpServers"]["wpmmcc-dev"]["args"],
            serde_json::json!(["--profile", "dogfood"])
        );

        // Verify extra_args in opencode (command array) and codex (TOML args array)
        let oc = install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &extra_args,
            "opencode",
            "global",
            None,
        )
        .unwrap();
        assert_eq!(oc.status, "connected_healthy");
        let oc_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(home.join(".config/opencode/opencode.jsonc")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            oc_json["mcp"]["wpmmcc-dev"]["command"],
            serde_json::json!([mcp_bin.to_string_lossy().as_ref(), "--profile", "dogfood"])
        );

        let cx = install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &extra_args,
            "codex",
            "global",
            None,
        )
        .unwrap();
        assert_eq!(cx.status, "connected_healthy");
        let cx_toml = fs::read_to_string(home.join(".codex/config.toml")).unwrap();
        assert!(cx_toml.contains("\"--profile\""));
        assert!(cx_toml.contains("\"dogfood\""));

        // Global uninstall removes plugin dir & wpmmcc-dev entry while preserving keep-me.
        uninstall_adapter_scoped(&home, None, &backups, "antigravity", "global", None).unwrap();
        assert!(!global_plugin.exists());
        assert!(!home.join(".gemini/config/skills/wpmmcc-dev/SKILL.md").exists());
        let after_rm: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&global_cfg).unwrap()).unwrap();
        assert!(after_rm["mcpServers"]["keep-me"].is_object());
        assert!(after_rm["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn expands_windows_vars_detects_desktop_paths_and_syncs_skills_md() {
        let home = temp_dir("skills");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);
        let desktop_marker = home.join("AppData").join("Local").join("Programs").join("DemoIDE");
        fs::create_dir_all(&desktop_marker).unwrap();

        let expanded = expand_path_vars("%USERPROFILE%/sub", &home);
        assert_eq!(expanded, home.join("sub"));

        let override_path = home.join("registry/agent-adapters.json");
        fs::create_dir_all(override_path.parent().unwrap()).unwrap();
        let cfg = serde_json::json!({
            "adapters": [{
                "id": "demo-desktop",
                "name": "Demo Desktop",
                "region": "cn",
                "cli_names": [],
                "config_dirs": [],
                "desktop_paths": ["%USERPROFILE%/AppData/Local/Programs/DemoIDE"],
                "skills_dir": ".agents/skills/wpmmcc-dev",
                "mcp": {
                    "global_path": "~/.demo-desktop/mcp.json",
                    "format": "json",
                    "root_key": "mcpServers",
                    "install_mode": "auto_global"
                }
            }]
        });
        fs::write(&override_path, cfg.to_string()).unwrap();

        let scanned = scan_agents_with_override(&home, &mcp_bin, Some(&override_path));
        assert_eq!(scanned[0].status, "installed_not_connected");
        assert!(!scanned[0].skills_synced);

        let installed =
            install_adapter_with_override(&home, &backups, &mcp_bin, "demo-desktop", Some(&override_path))
                .unwrap();
        assert_eq!(installed.status, "connected_healthy");
        assert!(installed.skills_synced);
        let skill_path = home.join(".agents/skills/wpmmcc-dev/SKILL.md");
        assert!(skill_path.is_file());
        assert!(fs::read_to_string(&skill_path).unwrap().contains("get_project_brief"));

        let uninstalled =
            uninstall_adapter_with_override(&home, &backups, "demo-desktop", Some(&override_path))
                .unwrap();
        assert!(!uninstalled.skills_synced);
        assert!(!skill_path.exists());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn structured_json_and_toml_parsing_matches_windows_escaped_paths_and_detects_drift() {
        let home = temp_dir("win-paths");
        let backups = home.join("backups");
        let win_bin = Path::new(r"C:\Users\Alice\AppData\Local\wpmmcc-dev\bin\wpmmcc-dev-mcp.exe");
        let alt_case_bin = Path::new("c:/users/alice/appdata/local/wpmmcc-dev/bin/wpmmcc-dev-mcp.exe");
        let different_bin = Path::new(r"C:\Users\Alice\AppData\Local\wpmmcc-dev\bin\v2\wpmmcc-dev-mcp.exe");

        // 1. JSON config with escaped backslashes (`\\`) serialized by serde_json matches win_bin & alt_case_bin
        let claude_installed = install_adapter(&home, &backups, win_bin, "claude-code").unwrap();
        // N-39: Since the synthetic Windows path does not exist on disk here, status reports connected_needs_update.
        assert_eq!(claude_installed.status, "connected_needs_update");
        assert!(!claude_installed.mcp_binary_exists);

        // Confirm raw JSON really contains double-escaped backslashes so substring check would have failed!
        let claude_raw = fs::read_to_string(home.join(".claude.json")).unwrap();
        assert!(claude_raw.contains(r"C:\\Users\\Alice\\AppData\\Local\\wpmmcc-dev\\bin\\wpmmcc-dev-mcp.exe"));
        assert!(matches_expected_mcp_command(&claude_raw, "json", "mcpServers", "wpmmcc-dev", win_bin));
        assert!(matches_expected_mcp_command(&claude_raw, "json", "mcpServers", "wpmmcc-dev", alt_case_bin));
        assert!(!matches_expected_mcp_command(&claude_raw, "json", "mcpServers", "wpmmcc-dev", different_bin));

        // 2. Real existing binary on disk reports connected_healthy and detects path drift cleanly
        let real_bin = home.join("bin/wpmmcc-dev-mcp");
        let real_bin_v2 = home.join("bin/v2/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&real_bin);
        create_dummy_mcp_bin(&real_bin_v2);
        let healthy = install_adapter(&home, &backups, &real_bin, "claude-code").unwrap();
        assert_eq!(healthy.status, "connected_healthy");
        assert!(healthy.mcp_binary_exists);
        let scanned_drift = scan_agents(&home, &real_bin_v2);
        let claude_drift = scanned_drift.iter().find(|a| a.id == "claude-code").unwrap();
        assert_eq!(claude_drift.status, "connected_needs_update");

        // 3. TOML config (Codex) with Windows backslashes matches case-insensitively and detects drift
        let _ = install_adapter(&home, &backups, win_bin, "codex").unwrap();
        let codex_raw = fs::read_to_string(home.join(".codex/config.toml")).unwrap();
        assert!(codex_raw.contains("wpmmcc-dev"));
        assert!(matches_expected_mcp_command(&codex_raw, "toml", "mcp_servers", "wpmmcc-dev", win_bin));
        assert!(matches_expected_mcp_command(&codex_raw, "toml", "mcp_servers", "wpmmcc-dev", alt_case_bin));
        assert!(!matches_expected_mcp_command(&codex_raw, "toml", "mcp_servers", "wpmmcc-dev", different_bin));

        // 4. OpenCode command-array JSON format with Windows path matches and detects drift
        let _ = install_adapter(&home, &backups, win_bin, "opencode").unwrap();
        let oc_raw = fs::read_to_string(home.join(".config/opencode/opencode.jsonc")).unwrap();
        assert!(matches_expected_mcp_command(&oc_raw, "jsonc", "mcp", "wpmmcc-dev", win_bin));
        assert!(matches_expected_mcp_command(&oc_raw, "jsonc", "mcp", "wpmmcc-dev", alt_case_bin));
        assert!(!matches_expected_mcp_command(&oc_raw, "jsonc", "mcp", "wpmmcc-dev", different_bin));

        // Path normalizer edge cases
        assert_eq!(
            normalize_path_for_compare(r#""C:\Users\\Alice\bin\wpmmcc-dev-mcp.exe""#),
            "c:/users/alice/bin/wpmmcc-dev-mcp.exe"
        );
        assert_eq!(
            normalize_path_for_compare("/usr/local//bin/wpmmcc-dev-mcp/"),
            "/usr/local/bin/wpmmcc-dev-mcp"
        );

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn p0_9_all_16_adapters_load_and_claude_desktop_resolves_os_specific_paths() {
        let home = temp_dir("all-16");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        let adapters = scan_agents(&home, &mcp_bin);
        assert_eq!(adapters.len(), 16);

        for expected_id in [
            "codebuddy",
            "trae",
            "qoder",
            "kimi-code",
            "antigravity",
            "claude-code",
            "codex",
            "factory-droid",
            "opencode",
            "cursor",
            "vscode",
            "windsurf",
            "cline",
            "claude-desktop",
            "gemini-cli",
            "github-copilot",
        ] {
            assert!(
                adapters.iter().any(|a| a.id == expected_id),
                "missing adapter `{expected_id}`"
            );
        }

        let registry = load_registry(None);
        let cd = registry
            .iter()
            .find(|e| e.id == "claude-desktop")
            .expect("claude-desktop entry");

        let mac_path = resolve_global_mcp_path_for_os(cd, &home, "macos").unwrap();
        assert_eq!(
            mac_path,
            home.join("Library/Application Support/Claude/claude_desktop_config.json")
        );

        let linux_path = resolve_global_mcp_path_for_os(cd, &home, "linux").unwrap();
        assert_eq!(
            linux_path,
            home.join(".config/Claude/claude_desktop_config.json")
        );

        let win_path = resolve_global_mcp_path_for_os(cd, &home, "windows").unwrap();
        assert!(
            win_path
                .to_string_lossy()
                .ends_with("Claude\\claude_desktop_config.json"),
            "unexpected Windows claude-desktop path: {}",
            win_path.display()
        );

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn p0_9_native_rule_bridges_preserve_user_content_and_strip_only_markers_on_uninstall() {
        let home = temp_dir("rule-bridges-home");
        let project = temp_dir("rule-bridges-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");

        // 1. claude-code: existing CLAUDE.md with custom lines before and after
        let claude_md = project.join("CLAUDE.md");
        let custom_header = "# My Team Rules\nAlways run `cargo test`.\n";
        fs::write(&claude_md, custom_header).unwrap();

        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();

        let after_install = fs::read_to_string(&claude_md).unwrap();
        assert!(after_install.contains("# My Team Rules"));
        assert!(after_install.contains("Always run `cargo test`."));
        assert!(after_install.contains(RULE_BRIDGE_BEGIN));
        assert!(after_install.contains(RULE_BRIDGE_END));
        assert!(after_install.contains("AGENTS.md"));
        assert!(after_install.contains("standards/constitution.md"));
        assert!(after_install.contains(".agents/skills/wpmmcc-dev/SKILL.md"));

        // Re-running install updates idempotently without duplicating markers
        let custom_with_footer = format!("{after_install}\n# Custom Footer\nKeep this line.\n");
        fs::write(&claude_md, &custom_with_footer).unwrap();
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();
        let after_reinstall = fs::read_to_string(&claude_md).unwrap();
        assert_eq!(after_reinstall.matches(RULE_BRIDGE_BEGIN).count(), 1);
        assert!(after_reinstall.contains("# My Team Rules"));
        assert!(after_reinstall.contains("# Custom Footer"));

        // Uninstall strips ONLY the marker block and preserves both custom header and footer!
        uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "claude-code",
            "project",
            None,
        )
        .unwrap();
        assert!(claude_md.is_file(), "CLAUDE.md with user lines must remain");
        let after_uninstall = fs::read_to_string(&claude_md).unwrap();
        assert!(!after_uninstall.contains(RULE_BRIDGE_BEGIN));
        assert!(!after_uninstall.contains(RULE_BRIDGE_END));
        assert!(after_uninstall.contains("# My Team Rules"));
        assert!(after_uninstall.contains("# Custom Footer"));
        assert!(after_uninstall.contains("Keep this line."));

        // 2. cursor: creates .cursor/rules/wpmmcc-dev.mdc with Cursor YAML frontmatter,
        //    and uninstall deletes the file when no user content exists outside markers.
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "cursor",
            "project",
            None,
        )
        .unwrap();
        let cursor_mdc = project.join(".cursor/rules/wpmmcc-dev.mdc");
        assert!(cursor_mdc.is_file());
        let cursor_text = fs::read_to_string(&cursor_mdc).unwrap();
        assert!(cursor_text.starts_with(CURSOR_MDC_FRONTMATTER));
        assert!(cursor_text.contains(RULE_BRIDGE_BEGIN));
        assert!(cursor_text.contains("AGENTS.md"));
        assert!(cursor_text.contains("standards/constitution.md"));
        assert!(cursor_text.contains(".agents/skills/wpmmcc-dev/SKILL.md"));

        uninstall_adapter_scoped(&home, Some(&project), &backups, "cursor", "project", None)
            .unwrap();
        assert!(
            !cursor_mdc.exists(),
            "cursor .mdc with no extra user content should be deleted on uninstall"
        );

        // 3. github-copilot: creates .github/copilot-instructions.md and cleans up on uninstall
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "github-copilot",
            "project",
            None,
        )
        .unwrap();
        let copilot_md = project.join(".github/copilot-instructions.md");
        assert!(copilot_md.is_file());
        let copilot_text = fs::read_to_string(&copilot_md).unwrap();
        assert!(copilot_text.contains(RULE_BRIDGE_BEGIN));
        assert!(copilot_text.contains("AGENTS.md"));
        assert!(copilot_text.contains("standards/constitution.md"));
        assert!(copilot_text.contains(".agents/skills/wpmmcc-dev/SKILL.md"));

        uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "github-copilot",
            "project",
            None,
        )
        .unwrap();
        assert!(
            !copilot_md.exists(),
            "copilot-instructions.md with only managed block should be deleted on uninstall"
        );

        // 4. windsurf, cline, gemini-cli via sync_agent_rule_bridge / remove_agent_rule_bridge
        for (agent_id, rel) in [
            ("windsurf", ".windsurfrules"),
            ("cline", ".clinerules"),
            ("gemini-cli", "GEMINI.md"),
        ] {
            let p = sync_agent_rule_bridge(&project, agent_id)
                .unwrap()
                .expect("expected bridge file path");
            assert_eq!(p, project.join(rel));
            let text = fs::read_to_string(&p).unwrap();
            assert!(text.contains(RULE_BRIDGE_BEGIN));
            assert!(text.contains("AGENTS.md"));
            assert!(remove_agent_rule_bridge(&project, agent_id).unwrap());
            assert!(!p.exists());
        }

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn p0_9_opencode_jsonc_install_update_and_uninstall_preserve_comments() {
        let home = temp_dir("opencode-jsonc-home");
        let project = temp_dir("opencode-jsonc-proj");
        let backups = home.join("backups");
        let mcp_bin_v1 = home.join("bin/wpmmcc-dev-mcp");
        let mcp_bin_v2 = home.join("bin/v2/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin_v1);
        create_dummy_mcp_bin(&mcp_bin_v2);

        let cfg_path = project.join("opencode.jsonc");
        let original = r#"// user comment: top-level header
{
  /* block comment: model setting */
  "model": "anthropic/claude-sonnet-4",
  "mcp": {
    // user comment: existing local MCP server
    "existing-tool": {
      "type": "local",
      "command": ["npx", "existing-mcp"]
    } // inline trailing comment
  }
}
"#;
        fs::write(&cfg_path, original).unwrap();

        // 1. Install into existing JSONC with comments
        let installed = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin_v1,
            &["--profile".to_string(), "dev".to_string()],
            "opencode",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(installed.status, "connected_healthy");

        let after_install = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_install.contains("// user comment: top-level header"));
        assert!(after_install.contains("/* block comment: model setting */"));
        assert!(after_install.contains("// user comment: existing local MCP server"));
        assert!(after_install.contains("// inline trailing comment"));

        let parsed_after: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&after_install))
                .expect("spliced opencode.jsonc must remain valid JSONC");
        assert_eq!(parsed_after["model"], "anthropic/claude-sonnet-4");
        assert!(parsed_after["mcp"]["existing-tool"].is_object());
        assert_eq!(
            parsed_after["mcp"]["wpmmcc-dev"]["command"],
            serde_json::json!([mcp_bin_v1.to_string_lossy().as_ref(), "--profile", "dev"])
        );

        // 2. Re-install (update existing wpmmcc-dev entry in-place) preserves all comments
        let updated = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin_v2,
            &[],
            "opencode",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(updated.status, "connected_healthy");

        let after_update = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_update.contains("// user comment: top-level header"));
        assert!(after_update.contains("/* block comment: model setting */"));
        assert!(after_update.contains("// user comment: existing local MCP server"));
        assert!(after_update.contains("// inline trailing comment"));
        let parsed_updated: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&after_update)).unwrap();
        assert_eq!(
            parsed_updated["mcp"]["wpmmcc-dev"]["command"],
            serde_json::json!([mcp_bin_v2.to_string_lossy().as_ref()])
        );

        // 3. Uninstall removes only wpmmcc-dev and preserves every user comment + existing-tool!
        let removed = uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "opencode",
            "project",
            None,
        )
        .unwrap();
        assert_ne!(removed.status, "connected_healthy");

        let after_uninstall = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_uninstall.contains("// user comment: top-level header"));
        assert!(after_uninstall.contains("/* block comment: model setting */"));
        assert!(after_uninstall.contains("// user comment: existing local MCP server"));
        assert!(after_uninstall.contains("// inline trailing comment"));
        let parsed_removed: serde_json::Value =
            serde_json::from_str(&strip_json_comments(&after_uninstall))
                .expect("post-uninstall opencode.jsonc must remain valid JSONC");
        assert!(parsed_removed["mcp"]["existing-tool"].is_object());
        assert!(parsed_removed["mcp"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn a1_antigravity_uninstall_deletes_empty_plugin_dir_and_preserves_user_mcp_nodes() {
        let home = temp_dir("a1-agy-home");
        let project = temp_dir("a1-agy-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");

        // 1. Without other user servers: uninstall removes mcp_config.json and empty plugin_root cleanly
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "antigravity",
            "project",
            None,
        )
        .unwrap();
        let plugin_root = project.join(".agents/plugins/wpmmcc-dev");
        assert!(plugin_root.join("mcp_config.json").is_file());
        uninstall_adapter_scoped(&home, Some(&project), &backups, "antigravity", "project", None)
            .unwrap();
        assert!(
            !plugin_root.exists(),
            "empty plugin_root with no user servers should be removed cleanly"
        );

        // 2. With another user server in global plugin mcp_config.json: user server survives uninstall!
        let global_plugin = home.join(".gemini/config/plugins/wpmmcc-dev");
        fs::create_dir_all(&global_plugin).unwrap();
        let global_plugin_mcp = global_plugin.join("mcp_config.json");
        fs::write(
            &global_plugin_mcp,
            r#"{"mcpServers":{"user-db":{"command":"uvx","args":["pg-mcp"]}}}"#,
        )
        .unwrap();
        install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], "antigravity", "global", None)
            .unwrap();
        uninstall_adapter_scoped(&home, None, &backups, "antigravity", "global", None).unwrap();
        assert!(global_plugin_mcp.is_file());
        let val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&global_plugin_mcp).unwrap()).unwrap();
        assert!(val["mcpServers"]["user-db"].is_object());
        assert!(val["mcpServers"].get("wpmmcc-dev").is_none());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn a2_vscode_and_github_copilot_coexist_without_clobbering_shared_config_skill_or_rules() {
        let home = temp_dir("a2-vsc-home");
        let project = temp_dir("a2-vsc-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);

        // Install BOTH vscode and github-copilot in project scope
        let vsc = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "vscode",
            "project",
            None,
        )
        .unwrap();
        let cop = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "github-copilot",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(vsc.status, "connected_healthy");
        assert_eq!(cop.status, "connected_healthy");

        let mcp_path = project.join(".vscode/mcp.json");
        let skill_path = project.join(".agents/skills/wpmmcc-dev/SKILL.md");
        let copilot_rules = project.join(".github/copilot-instructions.md");
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
        assert!(parsed["servers"]["wpmmcc-dev"].is_object());
        assert!(parsed["servers"]["wpmmcc-dev-copilot"].is_object());
        assert!(skill_path.is_file());
        assert!(copilot_rules.is_file());

        // Uninstall github-copilot: vscode entry, shared skill, and shared rule bridge MUST remain!
        let cop_rm = uninstall_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            "github-copilot",
            "project",
            None,
        )
        .unwrap();
        assert_ne!(cop_rm.status, "connected_healthy");
        let after_cop_rm: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
        assert!(after_cop_rm["servers"].get("wpmmcc-dev-copilot").is_none());
        assert!(
            after_cop_rm["servers"]["wpmmcc-dev"].is_object(),
            "vscode node must remain intact after copilot uninstall"
        );
        assert!(skill_path.is_file(), "shared project SKILL.md must remain while vscode is active");
        assert!(
            copilot_rules.is_file(),
            "shared copilot-instructions.md must remain while vscode is active"
        );

        // Scan confirms vscode is still connected_healthy while github-copilot is disconnected
        let scanned = scan_agents_scoped(&home, Some(&project), &mcp_bin, None);
        assert_eq!(
            scanned.iter().find(|a| a.id == "vscode").unwrap().status,
            "connected_healthy"
        );
        assert_ne!(
            scanned.iter().find(|a| a.id == "github-copilot").unwrap().status,
            "connected_healthy"
        );

        // Now uninstall vscode (last active adapter): shared skill & shared rule bridge are cleaned up!
        uninstall_adapter_scoped(&home, Some(&project), &backups, "vscode", "project", None)
            .unwrap();
        assert!(!skill_path.exists());
        assert!(!copilot_rules.exists());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn a3_global_only_scope_rejected_on_project_and_health_fields_populated() {
        let home = temp_dir("a3-scope-home");
        let project = temp_dir("a3-scope-proj");
        let backups = home.join("backups");
        let existing_bin = home.join("bin/wpmmcc-dev-mcp");
        fs::create_dir_all(existing_bin.parent().unwrap()).unwrap();
        fs::write(&existing_bin, b"stub").unwrap();
        let missing_bin = home.join("bin/nonexistent-wpmmcc-dev-mcp");

        // Project scope MUST be rejected for `windsurf` and `claude-desktop` without creating `.mcp.json`
        for id in ["windsurf", "claude-desktop"] {
            let err = install_adapter_scoped(
                &home,
                Some(&project),
                &backups,
                &existing_bin,
                &[],
                id,
                "project",
                None,
            )
            .unwrap_err();
            assert!(err.contains("global_only"), "unexpected error for {id}: {err}");
            assert!(!project.join(".mcp.json").exists());
        }

        // Installing claude-code in `.mcp.json` MUST NOT cause `windsurf` or `claude-desktop` to report connected!
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &existing_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();

        let scanned = scan_agents_scoped(&home, Some(&project), &existing_bin, None);
        let ws = scanned.iter().find(|a| a.id == "windsurf").unwrap();
        assert_ne!(ws.status, "connected_healthy");
        assert_eq!(ws.supported_scopes, "global_only");
        assert!(ws.recommended);
        assert!(ws.mcp_binary_exists);

        let cd = scanned.iter().find(|a| a.id == "claude-desktop").unwrap();
        assert_ne!(cd.status, "connected_healthy");
        assert_eq!(cd.supported_scopes, "global_only");
        assert!(!cd.recommended);

        let cc = scanned.iter().find(|a| a.id == "claude-code").unwrap();
        assert_eq!(cc.status, "connected_healthy");
        assert_eq!(cc.supported_scopes, "global_and_project");
        assert!(cc.recommended);
        assert!(cc.mcp_binary_exists);

        // Missing binary sets mcp_binary_exists = false accurately
        let scanned_missing = scan_agents_scoped(&home, Some(&project), &missing_bin, None);
        assert!(
            !scanned_missing
                .iter()
                .find(|a| a.id == "claude-code")
                .unwrap()
                .mcp_binary_exists
        );

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn a4_backup_prunes_oldest_by_timestamp_across_filenames_and_backs_up_rule_bridges() {
        let home = temp_dir("a4-bk-home");
        let project = temp_dir("a4-bk-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");

        // 1. Rule bridge modification creates a backup of existing CLAUDE.md
        let claude_md = project.join("CLAUDE.md");
        fs::write(&claude_md, "# Existing user CLAUDE.md\n").unwrap();
        install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();
        let bk_files: Vec<String> = fs::read_dir(backups.join("claude-code"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            bk_files.iter().any(|f| f.starts_with("CLAUDE.md.")),
            "expected backup of CLAUDE.md, got: {bk_files:?}"
        );

        // 2. Chronological pruning across mixed filenames keeps the 5 NEWEST timestamps,
        //    even when lexicographical filename order disagrees with timestamps!
        let bk_agent_dir = backups.join("mixed-agent");
        fs::create_dir_all(&bk_agent_dir).unwrap();
        let seed_files = [
            "z_config.json.20260101000001000.bak", // oldest (should be pruned!)
            "a_rules.md.20260101000002000.bak",    // 2nd oldest (should be pruned!)
            "z_config.json.20260101000003000.bak",
            "a_rules.md.20260101000004000.bak",
            "m_mcp.json.20260101000005000.bak",
            "a_rules.md.20260101000006000.bak",
        ];
        for name in seed_files {
            fs::write(bk_agent_dir.join(name), name).unwrap();
        }
        let dummy_target = project.join("b_new.json");
        fs::write(&dummy_target, "{}").unwrap();
        backup_if_exists(&dummy_target, &backups, "mixed-agent").unwrap();

        let remaining: Vec<String> = fs::read_dir(&bk_agent_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(remaining.len(), MAX_BACKUPS_PER_AGENT);
        assert!(
            !remaining.iter().any(|f| f.contains("20260101000001000")),
            "oldest backup z_config must be pruned first: {remaining:?}"
        );
        assert!(
            !remaining.iter().any(|f| f.contains("20260101000002000")),
            "second oldest backup a_rules must be pruned second: {remaining:?}"
        );
        assert!(
            remaining.iter().any(|f| f.contains("20260101000006000")),
            "newer backup must be kept: {remaining:?}"
        );
        assert!(
            remaining.iter().any(|f| f.starts_with("b_new.json.")),
            "newest backup must be kept: {remaining:?}"
        );

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn n34_n35_n37_n38_n39_antigravity_backup_server_keys_shared_global_skills_and_scope_guards() {
        let home = temp_dir("n34-n39-home");
        let project = temp_dir("n34-n39-proj");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
        create_dummy_mcp_bin(&mcp_bin);

        // N-34: Global Antigravity plugin `mcp_config.json` is backed up before modification and removal!
        let agy_plugin = home.join(".gemini/config/plugins/wpmmcc-dev");
        fs::create_dir_all(&agy_plugin).unwrap();
        let agy_plugin_mcp = agy_plugin.join("mcp_config.json");
        fs::write(
            &agy_plugin_mcp,
            r#"{"mcpServers":{"existing":{"command":"node","args":["a.js"]}}}"#,
        )
        .unwrap();
        install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], "antigravity", "global", None)
            .unwrap();
        let agy_bks: Vec<String> = fs::read_dir(backups.join("antigravity"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            agy_bks.iter().any(|f| f.starts_with("mcp_config.json.")),
            "N-34: plugin mcp_config.json must be backed up before global modify: {agy_bks:?}"
        );
        // Sleep 2ms so uninstall backup gets a distinct millisecond timestamp
        std::thread::sleep(std::time::Duration::from_millis(2));
        let bk_count_before_rm = fs::read_dir(backups.join("antigravity")).unwrap().count();
        uninstall_adapter_scoped(&home, None, &backups, "antigravity", "global", None).unwrap();
        let bk_count_after_rm = fs::read_dir(backups.join("antigravity")).unwrap().count();
        assert!(
            bk_count_after_rm > bk_count_before_rm,
            "N-34: plugin mcp_config.json must be backed up before removal"
        );

        // N-35 & N-38: `codebuddy` & `claude-code` coexist in shared project `.mcp.json` via registry `server_key`!
        let cc = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "claude-code",
            "project",
            None,
        )
        .unwrap();
        let cb = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &mcp_bin,
            &[],
            "codebuddy",
            "project",
            None,
        )
        .unwrap();
        assert_eq!(cc.status, "connected_healthy");
        assert_eq!(cb.status, "connected_healthy");
        let proj_mcp: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(project.join(".mcp.json")).unwrap()).unwrap();
        assert!(proj_mcp["mcpServers"]["wpmmcc-dev"].is_object());
        assert!(proj_mcp["mcpServers"]["wpmmcc-dev-codebuddy"].is_object());

        uninstall_adapter_scoped(&home, Some(&project), &backups, "codebuddy", "project", None)
            .unwrap();
        let after_cb_rm: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(project.join(".mcp.json")).unwrap()).unwrap();
        assert!(after_cb_rm["mcpServers"].get("wpmmcc-dev-codebuddy").is_none());
        assert!(
            after_cb_rm["mcpServers"]["wpmmcc-dev"].is_object(),
            "claude-code entry must survive codebuddy uninstall"
        );

        // N-37: Shared global SKILL.md (`~/.claude/skills/wpmmcc-dev/SKILL.md`) survives uninstalling
        // `claude-code` while `claude-desktop` is still globally connected, and is removed when last leaves!
        install_adapter_scoped(&home, None, &backups, &mcp_bin, &[], "claude-code", "global", None)
            .unwrap();
        install_adapter_scoped(
            &home,
            None,
            &backups,
            &mcp_bin,
            &[],
            "claude-desktop",
            "global",
            None,
        )
        .unwrap();
        let shared_claude_skill = home.join(".claude/skills/wpmmcc-dev/SKILL.md");
        assert!(shared_claude_skill.is_file());
        uninstall_adapter_scoped(&home, None, &backups, "claude-code", "global", None).unwrap();
        assert!(
            shared_claude_skill.is_file(),
            "N-37: shared ~/.claude SKILL.md MUST remain while claude-desktop is active"
        );
        uninstall_adapter_scoped(&home, None, &backups, "claude-desktop", "global", None).unwrap();
        assert!(
            !shared_claude_skill.exists(),
            "N-37: shared ~/.claude SKILL.md should be cleaned up once last sharing adapter uninstalls"
        );

        // N-39: Project-only adapters (`vscode`, `github-copilot`) reject global install & uninstall,
        // `resolve_global_mcp_path` returns None (never falls back to CWD-relative project path),
        // and missing `mcp_bin` downgrades `connected_healthy` -> `connected_needs_update`!
        let registry = load_registry(None);
        for proj_only_id in ["vscode", "github-copilot"] {
            let entry = registry.iter().find(|e| e.id == proj_only_id).unwrap();
            assert!(
                resolve_global_mcp_path(entry, &home).is_none(),
                "N-39: `{proj_only_id}` global path must NEVER fall back to project_path"
            );
            let inst_err = install_adapter_scoped(
                &home,
                None,
                &backups,
                &mcp_bin,
                &[],
                proj_only_id,
                "global",
                None,
            )
            .unwrap_err();
            assert!(
                inst_err.contains("仅支持项目级接入 (project)"),
                "unexpected global install error for {proj_only_id}: {inst_err}"
            );
            let uninst_err = uninstall_adapter_scoped(
                &home,
                None,
                &backups,
                proj_only_id,
                "global",
                None,
            )
            .unwrap_err();
            assert!(
                uninst_err.contains("仅支持项目级接入 (project)"),
                "unexpected global uninstall error for {proj_only_id}: {uninst_err}"
            );
        }

        let missing_bin = home.join("bin/missing-wpmmcc-dev-mcp");
        let missing_res = install_adapter_scoped(
            &home,
            Some(&project),
            &backups,
            &missing_bin,
            &[],
            "cursor",
            "project",
            None,
        )
        .unwrap();
        assert!(!missing_res.mcp_binary_exists);
        assert_eq!(
            missing_res.status, "connected_needs_update",
            "N-39: missing binary must report connected_needs_update instead of connected_healthy"
        );

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn generated_rules_and_skills_omit_retired_deployment_triggers() {
        let rules = render_antigravity_rules_md();
        let rules_lower = rules.to_lowercase();
        let skill_lower = render_wpmmcc_skill_md().to_lowercase();
        let bridge_lower = render_rule_bridge_block().to_lowercase();

        let forbidden_phrases = [
            "deployment trigger",
            "panel deployment",
            "deploy trigger",
            "release.trigger",
            "release trigger",
            "1panel",
            "komodo",
            "coolify",
            "dokploy",
            "russh",
            "remote deploy",
        ];
        for (name, text) in [
            ("antigravity rules", &rules_lower),
            ("wpmmcc skill", &skill_lower),
            ("rule bridge", &bridge_lower),
        ] {
            for phrase in forbidden_phrases {
                assert!(
                    !text.contains(phrase),
                    "{name} contains retired remote-deploy phrase `{phrase}`"
                );
            }
        }

        assert!(rules_lower.contains("release.export"));
        assert!(rules_lower.contains("l3 human-only"));
        assert!(rules_lower.contains("retired"));
    }
}
