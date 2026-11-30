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
    mcp: McpSpec,
}

#[derive(Debug, Clone, Deserialize)]
struct McpSpec {
    #[serde(default)]
    global_path: Option<String>,
    #[serde(default)]
    project_path: Option<String>,
    format: String,
    root_key: String,
    install_mode: String,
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
    let entry = load_registry(override_path)
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;

    let is_project = scope.trim().eq_ignore_ascii_case("project");
    if is_project {
        let pdir = project_dir
            .ok_or_else(|| "项目级接入需要先打开或指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target_path = pdir.join(target_rel);

        backup_if_exists(&target_path, backups_dir, agent_id)?;

        let existing = fs::read_to_string(&target_path).unwrap_or_default();
        let updated = match entry.mcp.format.as_str() {
            "toml" => upsert_toml_mcp(&existing, &entry.mcp.root_key, mcp_bin_path, extra_args)?,
            _ => upsert_json_mcp(
                &existing,
                &entry.mcp.root_key,
                mcp_bin_path,
                extra_args,
                entry.id == "opencode",
            )?,
        };
        atomic_write(&target_path, &updated)?;

        let project_skill_path = pdir.join(".agents/skills/wpmmcc-dev/SKILL.md");
        atomic_write(&project_skill_path, render_wpmmcc_skill_md())?;

        if entry.id == "antigravity" {
            let plugin_root = pdir.join(".agents/plugins/wpmmcc-dev");
            let write_mcp = target_path != plugin_root.join("mcp_config.json");
            write_antigravity_plugin_bundle(&plugin_root, mcp_bin_path, extra_args, write_mcp)?;
        }

        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            Some(pdir),
            mcp_bin_path,
        ));
    }

    if entry.mcp.install_mode == "guided_manual_global" {
        let _ = sync_skill_file(&entry, home_dir);
        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            project_dir,
            mcp_bin_path,
        ));
    }

    let target_rel = entry
        .mcp
        .global_path
        .as_deref()
        .or(entry.mcp.project_path.as_deref())
        .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;
    let target_path = expand_path_vars(target_rel, home_dir);

    backup_if_exists(&target_path, backups_dir, agent_id)?;

    let existing = fs::read_to_string(&target_path).unwrap_or_default();
    let updated = match entry.mcp.format.as_str() {
        "toml" => upsert_toml_mcp(&existing, &entry.mcp.root_key, mcp_bin_path, extra_args)?,
        _ => upsert_json_mcp(
            &existing,
            &entry.mcp.root_key,
            mcp_bin_path,
            extra_args,
            entry.id == "opencode",
        )?,
    };

    atomic_write(&target_path, &updated)?;
    sync_skill_file(&entry, home_dir)?;

    if entry.id == "antigravity" {
        let plugin_root = home_dir.join(".gemini/config/plugins/wpmmcc-dev");
        let write_mcp = target_path != plugin_root.join("mcp_config.json");
        write_antigravity_plugin_bundle(&plugin_root, mcp_bin_path, extra_args, write_mcp)?;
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
    let entry = load_registry(override_path)
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;

    let is_project = scope.trim().eq_ignore_ascii_case("project");
    if is_project {
        let pdir = project_dir
            .ok_or_else(|| "项目级卸载需要先打开或指定项目目录".to_string())?;
        let target_rel = entry.mcp.project_path.as_deref().unwrap_or(".mcp.json");
        let target_path = pdir.join(target_rel);

        if target_path.is_file() {
            backup_if_exists(&target_path, backups_dir, agent_id)?;
            if entry.id != "antigravity" {
                let existing = fs::read_to_string(&target_path).map_err(|e| e.to_string())?;
                let updated = match entry.mcp.format.as_str() {
                    "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key)?,
                    _ => remove_json_mcp(&existing, &entry.mcp.root_key)?,
                };
                atomic_write(&target_path, &updated)?;
            }
        }

        let project_skill_path = pdir.join(".agents/skills/wpmmcc-dev/SKILL.md");
        if project_skill_path.is_file() {
            let _ = fs::remove_file(&project_skill_path);
            if let Some(parent) = project_skill_path.parent() {
                let _ = fs::remove_dir(parent);
            }
        }

        if entry.id == "antigravity" {
            let plugin_root = pdir.join(".agents/plugins/wpmmcc-dev");
            remove_antigravity_plugin_bundle(&plugin_root);
        }

        return Ok(inspect_entry_scoped(
            &entry,
            home_dir,
            Some(pdir),
            Path::new("wpmmcc-dev-mcp"),
        ));
    }

    let target_rel = entry
        .mcp
        .global_path
        .as_deref()
        .or(entry.mcp.project_path.as_deref())
        .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;
    let target_path = expand_path_vars(target_rel, home_dir);

    if target_path.is_file() {
        backup_if_exists(&target_path, backups_dir, agent_id)?;
        let existing = fs::read_to_string(&target_path).map_err(|e| e.to_string())?;
        let updated = match entry.mcp.format.as_str() {
            "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key)?,
            _ => remove_json_mcp(&existing, &entry.mcp.root_key)?,
        };
        atomic_write(&target_path, &updated)?;
    }

    remove_skill_file(&entry, home_dir);
    if entry.id == "antigravity" {
        let plugin_root = home_dir.join(".gemini/config/plugins/wpmmcc-dev");
        remove_antigravity_plugin_bundle(&plugin_root);
    }

    Ok(inspect_entry_scoped(
        &entry,
        home_dir,
        project_dir,
        Path::new("wpmmcc-dev-mcp"),
    ))
}

fn inspect_entry_scoped(
    entry: &AdapterEntry,
    home_dir: &Path,
    project_dir: Option<&Path>,
    mcp_bin_path: &Path,
) -> AgentAdapterStatus {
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

    // Check project-scoped MCP config first when a project directory is provided.
    if let Some(pdir) = project_dir {
        let proj_cfg_path = pdir.join(entry.mcp.project_path.as_deref().unwrap_or(".mcp.json"));
        if let Ok(content) = fs::read_to_string(&proj_cfg_path)
            && has_wpmmcc_entry(&content, &entry.mcp.format, &entry.mcp.root_key)
        {
            let status = if matches_expected_mcp_command(
                &content,
                &entry.mcp.format,
                &entry.mcp.root_key,
                mcp_bin_path,
            ) {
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
            };
        }
    }

    let cfg_path = entry
        .mcp
        .global_path
        .as_deref()
        .or(entry.mcp.project_path.as_deref())
        .map(|p| expand_path_vars(p, home_dir));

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
            Some(content) if has_wpmmcc_entry(&content, &entry.mcp.format, &entry.mcp.root_key) => {
                if matches_expected_mcp_command(
                    &content,
                    &entry.mcp.format,
                    &entry.mcp.root_key,
                    mcp_bin_path,
                ) {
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
    }
}

fn has_wpmmcc_entry(content: &str, format: &str, root_key: &str) -> bool {
    if format == "toml" {
        if let Ok(doc) = content.parse::<DocumentMut>() {
            return doc
                .get(root_key)
                .and_then(|v| v.as_table())
                .and_then(|t| t.get("wpmmcc-dev"))
                .is_some();
        }
        return false;
    }
    let stripped = strip_json_comments(content);
    serde_json::from_str::<serde_json::Value>(&stripped)
        .ok()
        .and_then(|v| v.get(root_key)?.get("wpmmcc-dev").cloned())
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

fn extract_configured_command(content: &str, format: &str, root_key: &str) -> Option<String> {
    if format == "toml" {
        let doc = content.parse::<DocumentMut>().ok()?;
        let srv = doc
            .get(root_key)?
            .as_table()?
            .get("wpmmcc-dev")?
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
    let cmd_val = val.get(root_key)?.get("wpmmcc-dev")?.get("command")?;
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
    mcp_bin_path: &Path,
) -> bool {
    let Some(configured) = extract_configured_command(content, format, root_key) else {
        return false;
    };
    normalize_path_for_compare(&configured)
        == normalize_path_for_compare(&mcp_bin_path.to_string_lossy())
}

fn upsert_json_mcp(
    existing: &str,
    root_key: &str,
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

    servers_map.insert("wpmmcc-dev".to_string(), entry_val);
    serde_json::to_string_pretty(&root)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

fn remove_json_mcp(existing: &str, root_key: &str) -> Result<String, String> {
    let clean = strip_json_comments(existing);
    let mut root: serde_json::Value =
        serde_json::from_str(&clean).map_err(|e| format!("解析 JSON 配置失败: {e}"))?;
    if let Some(servers) = root
        .as_object_mut()
        .and_then(|o| o.get_mut(root_key))
        .and_then(|v| v.as_object_mut())
    {
        servers.remove("wpmmcc-dev");
    }
    serde_json::to_string_pretty(&root)
        .map(|s| format!("{s}\n"))
        .map_err(|e| e.to_string())
}

fn upsert_toml_mcp(
    existing: &str,
    root_key: &str,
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
    root_tbl.insert("wpmmcc-dev", Item::Table(srv));

    Ok(doc.to_string())
}

fn remove_toml_mcp(existing: &str, root_key: &str) -> Result<String, String> {
    let mut doc = existing
        .parse::<DocumentMut>()
        .map_err(|e| format!("解析 TOML 配置失败: {e}"))?;
    if let Some(tbl) = doc.get_mut(root_key).and_then(|v| v.as_table_mut()) {
        tbl.remove("wpmmcc-dev");
    }
    Ok(doc.to_string())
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

    // Prune older backups beyond MAX_BACKUPS_PER_AGENT
    if let Ok(entries) = fs::read_dir(&agent_bk_dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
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
- **L3 Human-Only Boundary**: Spec freeze, issue verification, checkpoint restore, release export, and deployment triggers remain L3 human-only actions.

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
10. `prepare_release_artifacts` — Run preflight checks and prepare delivery package manifests (`export` and deployment triggers stay L3 human-only).
"#
}

fn write_antigravity_plugin_bundle(
    plugin_root: &Path,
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
        let existing = fs::read_to_string(&mcp_path).unwrap_or_default();
        let updated = upsert_json_mcp(&existing, "mcpServers", mcp_bin_path, extra_args, false)?;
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

fn remove_antigravity_plugin_bundle(plugin_root: &Path) {
    let files = [
        plugin_root.join("plugin.json"),
        plugin_root.join("mcp_config.json"),
        plugin_root.join("rules/AGENTS.md"),
        plugin_root.join("skills/wpmmcc-dev/SKILL.md"),
    ];
    for file in files {
        if file.is_file() {
            let _ = fs::remove_file(&file);
        }
    }
    let dirs = [
        plugin_root.join("rules"),
        plugin_root.join("skills/wpmmcc-dev"),
        plugin_root.join("skills"),
        plugin_root.to_path_buf(),
    ];
    for dir in dirs {
        let _ = fs::remove_dir(&dir);
    }
    if let Some(parent) = plugin_root.parent() {
        let _ = fs::remove_dir(parent);
    }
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

    #[test]
    fn json_surgical_install_and_uninstall_preserves_existing_servers() {
        let home = temp_dir("json");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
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
        assert_eq!(fallback.len(), 12);
        assert!(fallback.iter().any(|a| a.id == "antigravity"));
        assert!(fallback.iter().any(|a| a.id == "claude-code"));
        assert!(fallback.iter().any(|a| a.id == "codex"));
        assert!(fallback.iter().any(|a| a.id == "trae"));

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn antigravity_project_plugin_bundle_install_extra_args_and_uninstall() {
        let home = temp_dir("agy-proj-home");
        let project = temp_dir("agy-proj-ws");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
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

        // Uninstall cleanly removes all plugin bundle files and empty dirs.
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
        assert!(!plugin_root.exists());
        assert!(!project_skill.exists());

        let _ = fs::remove_dir_all(home);
        let _ = fs::remove_dir_all(project);
    }

    #[test]
    fn antigravity_global_plugin_bundle_and_extra_args_across_formats() {
        let home = temp_dir("agy-global");
        let backups = home.join("backups");
        let mcp_bin = home.join("bin/wpmmcc-dev-mcp");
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

        // 1. JSON config with escaped backslashes (`\\`) serialized by serde_json MUST report connected_healthy
        let claude_installed = install_adapter(&home, &backups, win_bin, "claude-code").unwrap();
        assert_eq!(claude_installed.status, "connected_healthy");

        // Confirm raw JSON really contains double-escaped backslashes so substring check would have failed!
        let claude_raw = fs::read_to_string(home.join(".claude.json")).unwrap();
        assert!(claude_raw.contains(r"C:\\Users\\Alice\\AppData\\Local\\wpmmcc-dev\\bin\\wpmmcc-dev-mcp.exe"));

        // Re-scan with lowercase/forward-slash equivalent path -> still connected_healthy!
        let alt_case_bin = Path::new("c:/users/alice/appdata/local/wpmmcc-dev/bin/wpmmcc-dev-mcp.exe");
        let scanned_same = scan_agents(&home, alt_case_bin);
        let claude_same = scanned_same.iter().find(|a| a.id == "claude-code").unwrap();
        assert_eq!(claude_same.status, "connected_healthy");

        // 2. Different expected path MUST report connected_needs_update
        let different_bin = Path::new(r"C:\Users\Alice\AppData\Local\wpmmcc-dev\bin\v2\wpmmcc-dev-mcp.exe");
        let scanned_drift = scan_agents(&home, different_bin);
        let claude_drift = scanned_drift.iter().find(|a| a.id == "claude-code").unwrap();
        assert_eq!(claude_drift.status, "connected_needs_update");

        // 3. TOML config (Codex) with Windows backslashes also resolves to connected_healthy
        let codex_installed = install_adapter(&home, &backups, win_bin, "codex").unwrap();
        assert_eq!(codex_installed.status, "connected_healthy");
        let codex_raw = fs::read_to_string(home.join(".codex/config.toml")).unwrap();
        assert!(codex_raw.contains("wpmmcc-dev"));

        let scanned_codex_same = scan_agents(&home, alt_case_bin);
        let codex_same = scanned_codex_same.iter().find(|a| a.id == "codex").unwrap();
        assert_eq!(codex_same.status, "connected_healthy");

        let scanned_codex_drift = scan_agents(&home, different_bin);
        let codex_drift = scanned_codex_drift.iter().find(|a| a.id == "codex").unwrap();
        assert_eq!(codex_drift.status, "connected_needs_update");

        // 4. OpenCode command-array JSON format with Windows path also resolves cleanly
        let opencode_installed = install_adapter(&home, &backups, win_bin, "opencode").unwrap();
        assert_eq!(opencode_installed.status, "connected_healthy");
        let scanned_oc_drift = scan_agents(&home, different_bin);
        let oc_drift = scanned_oc_drift.iter().find(|a| a.id == "opencode").unwrap();
        assert_eq!(oc_drift.status, "connected_needs_update");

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
}
