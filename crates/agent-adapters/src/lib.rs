//! External Agent scanner and surgical 5-step MCP config installer/uninstaller (DOC-06).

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
struct AdapterEntry {
    id: String,
    name: String,
    region: String,
    #[serde(default)]
    cli_names: Vec<String>,
    #[serde(default)]
    config_dirs: Vec<String>,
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
    load_registry(override_path)
        .into_iter()
        .map(|entry| inspect_entry(&entry, home_dir, mcp_bin_path))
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
    let entry = load_registry(override_path)
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;

    if entry.mcp.install_mode == "guided_manual_global" {
        return Ok(AgentAdapterStatus {
            id: entry.id,
            name: entry.name,
            region: entry.region,
            status: "guided_manual_ready".to_string(),
            install_mode: entry.mcp.install_mode,
            config_path: entry.mcp.project_path,
            guided_snippet: Some(guided_json_snippet(mcp_bin_path)),
        });
    }

    let target_rel = entry
        .mcp
        .global_path
        .as_deref()
        .or(entry.mcp.project_path.as_deref())
        .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;
    let target_path = expand_home(target_rel, home_dir);

    backup_if_exists(&target_path, backups_dir, agent_id)?;

    let existing = fs::read_to_string(&target_path).unwrap_or_default();
    let updated = match entry.mcp.format.as_str() {
        "toml" => upsert_toml_mcp(&existing, &entry.mcp.root_key, mcp_bin_path)?,
        _ => upsert_json_mcp(&existing, &entry.mcp.root_key, mcp_bin_path, entry.id == "opencode")?,
    };

    atomic_write(&target_path, &updated)?;
    Ok(inspect_entry(&entry, home_dir, mcp_bin_path))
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
    let entry = load_registry(override_path)
        .into_iter()
        .find(|a| a.id == agent_id)
        .ok_or_else(|| format!("未知的 Agent 适配器 `{agent_id}`"))?;

    let target_rel = entry
        .mcp
        .global_path
        .as_deref()
        .or(entry.mcp.project_path.as_deref())
        .ok_or_else(|| format!("`{agent_id}` 未声明配置文件路径"))?;
    let target_path = expand_home(target_rel, home_dir);

    if target_path.is_file() {
        backup_if_exists(&target_path, backups_dir, agent_id)?;
        let existing = fs::read_to_string(&target_path).map_err(|e| e.to_string())?;
        let updated = match entry.mcp.format.as_str() {
            "toml" => remove_toml_mcp(&existing, &entry.mcp.root_key)?,
            _ => remove_json_mcp(&existing, &entry.mcp.root_key)?,
        };
        atomic_write(&target_path, &updated)?;
    }

    Ok(inspect_entry(&entry, home_dir, Path::new("wpmmcc-dev-mcp")))
}

fn inspect_entry(entry: &AdapterEntry, home_dir: &Path, mcp_bin_path: &Path) -> AgentAdapterStatus {
    let installed_dir = entry
        .config_dirs
        .iter()
        .any(|d| expand_home(d, home_dir).exists());
    let installed_cli = entry.cli_names.iter().any(|c| binary_in_path(c));

    let cfg_path = entry
        .mcp
        .global_path
        .as_deref()
        .or(entry.mcp.project_path.as_deref())
        .map(|p| expand_home(p, home_dir));

    let status = match cfg_path.as_ref().and_then(|p| fs::read_to_string(p).ok()) {
        Some(content) if has_wpmmcc_entry(&content, &entry.mcp.format, &entry.mcp.root_key) => {
            let expected = mcp_bin_path.to_string_lossy();
            if content.contains(expected.as_ref()) {
                "connected_healthy"
            } else {
                "connected_needs_update"
            }
        }
        _ if installed_dir || installed_cli => "installed_not_connected",
        _ => "not_detected",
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

fn upsert_json_mcp(
    existing: &str,
    root_key: &str,
    mcp_bin_path: &Path,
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
        serde_json::json!({
            "type": "local",
            "command": [bin_str]
        })
    } else {
        serde_json::json!({
            "command": bin_str,
            "args": []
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

    let mut srv = Table::new();
    srv["command"] = toml_edit::value(mcp_bin_path.to_string_lossy().to_string());
    srv["args"] = Item::Value(TomlValue::Array(Array::new()));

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

fn expand_home(raw: &str, home_dir: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home_dir.join(rest)
    } else {
        PathBuf::from(raw)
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
        assert!(fallback.len() > 1);
        assert!(fallback.iter().any(|a| a.id == "claude-code"));

        let _ = fs::remove_dir_all(home);
    }
}
