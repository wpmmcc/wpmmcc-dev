use std::{
    fs,
    path::{Component, Path},
    process::Stdio,
    time::Duration,
};

use serde_json::{Map, Value};
use tokio::{io::AsyncReadExt, process::Command};

use super::EnvError;

const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

pub(super) async fn check_docker_config(
    command: Command,
    root: &Path,
    project: &str,
) -> Result<Value, EnvError> {
    let unavailable = || {
        EnvError::Recipe("无法确认 Docker Compose 配方的隔离；请检查配方和 Compose 版本。".into())
    };
    let bytes = capture(command, MAX_CONFIG_BYTES, 20)
        .await
        .ok_or_else(unavailable)?;
    let config = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    validate(&config, root, project)?;
    Ok(config)
}

pub(super) async fn capture(mut command: Command, limit: u64, seconds: u64) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(seconds), async {
        let mut child = command
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        // The model can contain interpolated dev secrets. Never return or persist it.
        let mut bytes = Vec::new();
        child
            .stdout
            .take()?
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .await
            .ok()?;
        if bytes.len() as u64 > limit || !child.wait().await.ok()?.success() {
            return None;
        }
        Some(bytes)
    })
    .await
    .ok()?
}

/// Validate an already-rendered Docker Compose model without starting a nested async runtime.
/// The caller remains responsible for bounding the command that produced `config`.
pub fn validate_docker_config(config: &Value, root: &Path, project: &str) -> Result<(), EnvError> {
    validate(config, root, project)
}

fn validate(config: &Value, root: &Path, project: &str) -> Result<(), EnvError> {
    let invalid = |field: &str| {
        EnvError::Recipe(format!(
            "Docker Compose 隔离检查未通过（{field}）；请使用项目自己的资源。"
        ))
    };
    if config["name"].as_str() != Some(project) {
        return Err(invalid("name"));
    }
    let services = config["services"]
        .as_object()
        .ok_or_else(|| invalid("services"))?;
    if services.is_empty() {
        return Err(invalid("services"));
    }
    let root = fs::canonicalize(root).map_err(|_| invalid("项目目录"))?;

    for (field, driver) in [("volumes", "local"), ("networks", "bridge")] {
        if let Some(resources) = config.get(field) {
            for (key, resource) in resources.as_object().ok_or_else(|| invalid(field))? {
                if resource["name"].as_str() != Some(&format!("{project}_{key}"))
                    || uses_external(resource)
                    || resource
                        .get("driver")
                        .is_some_and(|v| v.as_str() != Some(driver))
                    || has_entries(resource.get("driver_opts"))
                {
                    return Err(invalid(field));
                }
            }
        }
    }
    for field in ["configs", "secrets"] {
        if let Some(resources) = config.get(field) {
            for resource in resources
                .as_object()
                .ok_or_else(|| invalid(field))?
                .values()
            {
                if uses_external(resource)
                    || resource
                        .get("file")
                        .is_some_and(|v| !project_path(&root, v))
                {
                    return Err(invalid(field));
                }
            }
        }
    }
    for service in services.values() {
        if !service.is_object() {
            return Err(invalid("services"));
        }
        if service.get("container_name").is_some() {
            return Err(invalid("container_name"));
        }
        if service
            .get("volumes_from")
            .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
        {
            return Err(invalid("volumes_from"));
        }
        for (field, local_modes) in [
            ("network_mode", &["none"][..]),
            ("pid", &["private"][..]),
            ("ipc", &["private", "shareable", "none"][..]),
        ] {
            if service.get(field).is_some_and(|v| {
                !v.as_str().is_some_and(|mode| {
                    local_modes.contains(&mode) || local_service(mode, services)
                })
            }) {
                return Err(invalid(field));
            }
        }
        if let Some(mounts) = service.get("volumes") {
            for mount in mounts
                .as_array()
                .ok_or_else(|| invalid("services.volumes"))?
            {
                let local = match mount["type"].as_str() {
                    Some("bind") => project_path(&root, &mount["source"]),
                    Some("volume") => match mount.get("source") {
                        None => true, // anonymous volume
                        Some(name) => name
                            .as_str()
                            .is_some_and(|s| s.is_empty() || config["volumes"].get(s).is_some()),
                    },
                    Some("tmpfs") => true,
                    _ => false,
                };
                if !local {
                    return Err(invalid("services.volumes"));
                }
            }
        }
    }
    // H03: privilege / publish-surface policy (shared with cloud-api via recipe-parser).
    // H08: optionally enforce no-new-privileges + cap_drop ALL when compose opts in via
    // top-level `x-wpmmcc.enforce_least_privilege: true` (or `x-wpmmcc-security`).
    let enforce_least_privilege = config
        .pointer("/x-wpmmcc/enforce_least_privilege")
        .or_else(|| config.pointer("/x-wpmmcc-security/enforce_least_privilege"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    wpmmcc_recipe_parser::validate_compose_security_with_options(
        config,
        Some(&root.to_string_lossy()),
        wpmmcc_recipe_parser::ComposeSecurityOptions {
            enforce_least_privilege,
            compose_file_dir: None,
        },
    )
    .map_err(|e| EnvError::Recipe(e.0))?;
    Ok(())
}

fn uses_external(resource: &Value) -> bool {
    resource
        .get("external")
        .is_some_and(|v| v.as_bool() != Some(false))
}

fn has_entries(value: Option<&Value>) -> bool {
    value.is_some_and(|v| !v.as_object().is_some_and(Map::is_empty))
}

fn local_service(mode: &str, services: &Map<String, Value>) -> bool {
    mode.strip_prefix("service:")
        .is_some_and(|service| services.contains_key(service))
}

fn project_path(root: &Path, value: &Value) -> bool {
    let Some(path) = value.as_str().map(Path::new) else {
        return false;
    };
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    // Docker can create a missing bind directory. Verify its nearest existing ancestor,
    // and reject dangling symlinks rather than treating them as missing directories.
    for parent in path.ancestors() {
        match fs::symlink_metadata(parent) {
            Ok(_) => return fs::canonicalize(parent).is_ok_and(|p| p.starts_with(root)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    false
}
