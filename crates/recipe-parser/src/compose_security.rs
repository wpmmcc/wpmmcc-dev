//! H03: shared Compose privilege / publish-surface policy (pure, no Docker).
//!
//! Applied to `docker compose config --format json` output by env-providers,
//! and to Compose YAML/JSON found in archives by cloud-api / L-C when wired.
//!
//! ## H08 · least privilege (first slice)
//!
//! Recommended service hardening (document + optional enforce):
//! - `security_opt: ["no-new-privileges:true"]` — blocks privilege escalation via setuid
//! - `cap_drop: ["ALL"]` — drop all Linux capabilities unless explicitly re-added
//!   (note: `cap_add` remains denied by H03)
//!
//! Call [`validate_compose_least_privilege`] when a caller opts in (e.g. official
//! templates / demos). Default [`validate_compose_security`] stays H03-only so
//! existing fixtures are not broken.

use serde_json::Value;

use crate::RecipeError;

/// Options for Compose security validation beyond the H03 deny-list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ComposeSecurityOptions<'a> {
    /// When true, require `no-new-privileges:true` and `cap_drop` containing `ALL`.
    pub enforce_least_privilege: bool,
    /// Directory containing the Compose file. Relative bind sources (including `..`)
    /// resolve here, matching Docker Compose. Required to allow in-project `../…` binds.
    pub compose_file_dir: Option<&'a str>,
}

/// Keys that always fail closed unless a future human-approved exception exists.
const DENY_BOOL_TRUE: &[&str] = &["privileged"];

const DENY_PRESENT: &[&str] = &[
    "cap_add",
    "devices",
    "device_cgroup_rules",
    "sysctls",
    "cgroup_parent",
    "gpus",
];

const DENY_HOST_MODES: &[(&str, &str)] = &[
    ("userns_mode", "host"),
    ("cgroup", "host"),
    ("uts", "host"),
    ("pid", "host"),
    ("ipc", "host"),
    // `network_mode` uses an isolation-aligned allowlist (none | service:…) below.
];

/// Parse Compose YAML or JSON text into a config object.
pub fn parse_compose_config_text(text: &str) -> Result<Value, RecipeError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(RecipeError::new("Compose 文档为空"));
    }
    // JSON is valid YAML 1.2; prefer JSON when the document clearly starts as such.
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).map_err(|e| {
            RecipeError::new(format!("Compose JSON 解析失败: {e}"))
        });
    }
    serde_yaml::from_str(trimmed)
        .map_err(|e| RecipeError::new(format!("Compose YAML 解析失败: {e}")))
}

/// Validate a Compose YAML/JSON document text with the shared H03 rules.
///
/// Documents without a top-level object `services` map are treated as non-Compose
/// and accepted (so callers may pass any `.yml` from an archive).
pub fn validate_compose_file_text(
    text: &str,
    project_root_hint: Option<&str>,
) -> Result<(), RecipeError> {
    validate_compose_file_text_in_dir(text, project_root_hint, None)
}

/// Like [`validate_compose_file_text`], but relative bind sources (incl. `..`) are
/// resolved against `compose_file_dir` (Docker Compose semantics: relative to the
/// Compose file's parent directory) and must stay inside `project_root_hint`.
pub fn validate_compose_file_text_in_dir(
    text: &str,
    project_root_hint: Option<&str>,
    compose_file_dir: Option<&str>,
) -> Result<(), RecipeError> {
    let config = parse_compose_config_text(text)?;
    if !config
        .get("services")
        .and_then(|v| v.as_object())
        .is_some_and(|o| !o.is_empty())
    {
        return Ok(());
    }
    validate_compose_security_with_options(
        &config,
        project_root_hint,
        ComposeSecurityOptions {
            enforce_least_privilege: false,
            compose_file_dir,
        },
    )
}

/// Validate privilege and publish-surface rules on a rendered Compose config object.
///
/// `project_root_hint` is used for `build.context` absolute-path checks: when
/// `docker compose config` expands context to an absolute path under the project
/// root, that is allowed; paths that escape the project (or remote URL contexts)
/// are rejected. When the hint is absent, absolute contexts fail closed.
pub fn validate_compose_security(
    config: &Value,
    project_root_hint: Option<&str>,
) -> Result<(), RecipeError> {
    validate_compose_security_with_options(
        config,
        project_root_hint,
        ComposeSecurityOptions::default(),
    )
}

/// H03 deny-list plus optional H08 least-privilege requirements.
pub fn validate_compose_security_with_options(
    config: &Value,
    project_root_hint: Option<&str>,
    opts: ComposeSecurityOptions<'_>,
) -> Result<(), RecipeError> {
    let services = config
        .get("services")
        .and_then(|v| v.as_object())
        .ok_or_else(|| RecipeError::new("Compose 安全检查失败：缺少 services"))?;

    for (svc_name, service) in services {
        if !service.is_object() {
            return Err(RecipeError::new(format!(
                "Compose 安全检查失败：服务 `{svc_name}` 不是对象"
            )));
        }
        for key in DENY_BOOL_TRUE {
            if service.get(key).and_then(|v| v.as_bool()) == Some(true) {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 使用了 `{key}: true`"
                )));
            }
        }
        for key in DENY_PRESENT {
            if service.get(key).is_some_and(value_nonempty) {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 使用了禁用键 `{key}`"
                )));
            }
        }
        if let Some(opts_val) = service.get("security_opt") {
            reject_security_opt(svc_name, opts_val)?;
        }
        for (field, banned) in DENY_HOST_MODES {
            if service
                .get(*field)
                .and_then(|v| v.as_str())
                .is_some_and(|m| m.eq_ignore_ascii_case(banned))
            {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` 不能为 `{banned}`"
                )));
            }
        }
        // Match compose_isolation allowlist: when present, only `none` or `service:…`.
        if let Some(mode) = service.get("network_mode").and_then(|v| v.as_str()) {
            reject_network_mode(svc_name, mode)?;
        }
        if service.get("volumes_from").is_some_and(value_nonempty) {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 使用了禁用键 `volumes_from`"
            )));
        }
        if let Some(volumes) = service.get("volumes") {
            reject_dangerous_volume_binds(
                svc_name,
                "volumes",
                volumes,
                project_root_hint,
                opts.compose_file_dir,
            )?;
        }
        if let Some(mounts) = service.get("mounts") {
            reject_dangerous_volume_binds(
                svc_name,
                "mounts",
                mounts,
                project_root_hint,
                opts.compose_file_dir,
            )?;
        }
        if let Some(ports) = service.get("ports") {
            reject_non_loopback_ports(svc_name, ports)?;
        }
        if let Some(build) = service.get("build") {
            reject_escape_build(svc_name, build, project_root_hint)?;
        }
        if let Some(deploy) = service.get("deploy") {
            reject_gpu_devices(svc_name, deploy)?;
        }
        if opts.enforce_least_privilege {
            require_least_privilege(svc_name, service)?;
        }
    }
    Ok(())
}

/// Isolation-aligned: absent is OK; when set, only `none` or `service:…` (rejects `host`, `container:…`).
fn reject_network_mode(svc_name: &str, mode: &str) -> Result<(), RecipeError> {
    let trimmed = mode.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "none" || lower.starts_with("service:") {
        return Ok(());
    }
    Err(RecipeError::new(format!(
        "Compose 安全检查拒绝：服务 `{svc_name}` 的 `network_mode` 仅允许 `none` 或 `service:…`（当前 `{trimmed}`）"
    )))
}

/// Reject `volumes_from`-class host escapes expressed as bind mounts (docker.sock, `..`, absolute hosts).
fn reject_dangerous_volume_binds(
    svc_name: &str,
    field: &str,
    volumes: &Value,
    project_root_hint: Option<&str>,
    compose_file_dir: Option<&str>,
) -> Result<(), RecipeError> {
    let Some(arr) = volumes.as_array() else {
        return Err(RecipeError::new(format!(
            "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` 不是数组"
        )));
    };
    for mount in arr {
        if let Some(s) = mount.as_str() {
            if let Some(source) = short_volume_bind_source(s) {
                reject_bind_source(svc_name, field, &source, project_root_hint, compose_file_dir)?;
            }
            continue;
        }
        let Some(obj) = mount.as_object() else {
            continue;
        };
        let type_str = obj
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        // Long-form bind, or path-like source without an explicit non-bind type.
        let source = obj.get("source").and_then(|v| v.as_str()).unwrap_or("");
        let is_bind = type_str == "bind"
            || (type_str.is_empty() && looks_like_bind_host_source(source));
        if !is_bind {
            continue;
        }
        if source.is_empty() {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` bind 缺少 `source`"
            )));
        }
        reject_bind_source(svc_name, field, source, project_root_hint, compose_file_dir)?;
    }
    Ok(())
}

fn reject_bind_source(
    svc_name: &str,
    field: &str,
    source: &str,
    project_root_hint: Option<&str>,
    compose_file_dir: Option<&str>,
) -> Result<(), RecipeError> {
    let t = source.trim();
    if t.is_empty() {
        return Err(RecipeError::new(format!(
            "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` bind `source` 为空"
        )));
    }
    if bind_source_is_docker_socket(t) {
        return Err(RecipeError::new(format!(
            "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` 绑定了 Docker socket（`{t}`）"
        )));
    }
    if t.split(['/', '\\']).any(|seg| seg == "..") {
        // Docker resolves relative binds against the Compose file directory. Allow `..`
        // only when both compose_file_dir + project_root_hint are known and the
        // lexically normalized path stays inside the project root.
        let Some(root) = project_root_hint.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` bind 含 `..` 路径分量：`{t}`"
            )));
        };
        let Some(compose_dir) = compose_file_dir.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` bind 含 `..` 路径分量：`{t}`"
            )));
        };
        if relative_bind_escapes_project(compose_dir, t, root) {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` bind 经 Compose 目录解析后越出项目：`{t}`"
            )));
        }
        return Ok(());
    }
    // Publish scan has no project root: absolute host binds are host escapes.
    // Prepare-time passes a root hint so in-project absolute expands from `compose config` stay OK.
    if path_is_absolute_host(t) {
        let Some(root) = project_root_hint.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` 使用了绝对宿主路径 bind（`{t}`）；模板须用相对项目路径"
            )));
        };
        if !absolute_path_is_within_project(t, root) {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 的 `{field}` bind 越出项目：`{t}`"
            )));
        }
    }
    Ok(())
}

/// Lexically resolve `rel` against `compose_dir` and return true when the result escapes `project_root`.
fn relative_bind_escapes_project(compose_dir: &str, rel: &str, project_root: &str) -> bool {
    let mut stack: Vec<String> = normalize_path_segments(compose_dir);
    for seg in rel.replace('\\', "/").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.is_empty() {
                return true;
            }
            stack.pop();
            continue;
        }
        stack.push(seg.to_string());
    }
    let resolved = stack.join("/");
    let root_segs = normalize_path_segments(project_root);
    if root_segs.is_empty() {
        // Project root `.` / empty: any non-escaping relative resolve is in-project.
        return false;
    }
    if resolved.is_empty() {
        return false;
    }
    let root_n = root_segs.join("/");
    resolved != root_n && !resolved.starts_with(&(root_n.clone() + "/"))
}

fn normalize_path_segments(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for seg in raw.replace('\\', "/").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if out.is_empty() {
                // Keep leading `..` so escape detection above can fire when used as compose_dir.
                out.push("..".to_string());
            } else if out.last().map(String::as_str) == Some("..") {
                out.push("..".to_string());
            } else {
                out.pop();
            }
            continue;
        }
        out.push(seg.to_string());
    }
    out
}

fn bind_source_is_docker_socket(source: &str) -> bool {
    let lower = source.trim().replace('\\', "/").to_ascii_lowercase();
    if lower.contains("docker.sock") {
        return true;
    }
    // Windows Docker named pipe (normalize already folded backslashes).
    let pipe = lower.replace('/', "\\");
    pipe == r"\\.\pipe\docker_engine" || pipe.ends_with(r"\pipe\docker_engine")
}

fn path_is_absolute_host(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    if t.starts_with('/') || t.starts_with('\\') {
        return true;
    }
    // Windows drive: `X:\…` or `X:/…`
    let b = t.as_bytes();
    b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
}

/// Short syntax `[SOURCE:]TARGET[:MODE]` — return SOURCE when it looks like a host bind path.
fn short_volume_bind_source(spec: &str) -> Option<String> {
    let t = spec.trim();
    if t.is_empty() {
        return None;
    }
    // Windows absolute source: `X:\host\path:/container[:mode]`
    if path_is_absolute_host(t) && t.as_bytes().get(1) == Some(&b':') {
        // Skip drive letter `X:` then find the next `:` that separates target.
        let rest = &t[2..];
        if let Some(idx) = rest.find(':') {
            let source = t[..2 + idx].to_string();
            if looks_like_bind_host_source(&source) {
                return Some(source);
            }
        }
        return None;
    }
    let mut parts = t.split(':');
    let first = parts.next()?.trim();
    // Anonymous volume / target-only — not a host bind.
    let _second = parts.next()?;
    if looks_like_bind_host_source(first) {
        return Some(first.to_string());
    }
    None
}

fn looks_like_bind_host_source(source: &str) -> bool {
    let t = source.trim();
    if t.is_empty() {
        return false;
    }
    if path_is_absolute_host(t) {
        return true;
    }
    // Relative bind: `./data`, `../x`, `data/sub`, `~\…`
    if t.starts_with('.') || t.starts_with('~') {
        return true;
    }
    t.contains('/') || t.contains('\\')
}

/// H08: require `no-new-privileges:true` and `cap_drop` containing `ALL` on every service.
pub fn validate_compose_least_privilege(config: &Value) -> Result<(), RecipeError> {
    validate_compose_security_with_options(
        config,
        None,
        ComposeSecurityOptions {
            enforce_least_privilege: true,
            compose_file_dir: None,
        },
    )
}

fn require_least_privilege(svc_name: &str, service: &Value) -> Result<(), RecipeError> {
    let has_nnp = service
        .get("security_opt")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter().any(|opt| {
                opt.as_str().is_some_and(|raw| {
                    let lower = raw.to_ascii_lowercase();
                    lower == "no-new-privileges:true" || lower == "no-new-privileges=true"
                })
            })
        });
    if !has_nnp {
        return Err(RecipeError::new(format!(
            "Compose 最小权限拒绝：服务 `{svc_name}` 缺少 `security_opt: [no-new-privileges:true]`（H08）"
        )));
    }
    let drops_all = service
        .get("cap_drop")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter().any(|c| {
                c.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("ALL"))
            })
        });
    if !drops_all {
        return Err(RecipeError::new(format!(
            "Compose 最小权限拒绝：服务 `{svc_name}` 缺少 `cap_drop: [ALL]`（H08）"
        )));
    }
    Ok(())
}

fn value_nonempty(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn reject_security_opt(svc_name: &str, opts: &Value) -> Result<(), RecipeError> {
    let Some(arr) = opts.as_array() else {
        return Err(RecipeError::new(format!(
            "Compose 安全检查拒绝：服务 `{svc_name}` 的 `security_opt` 格式无效"
        )));
    };
    for opt in arr {
        let Some(raw) = opt.as_str() else {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 的 `security_opt` 含非字符串项"
            )));
        };
        let lower = raw.to_ascii_lowercase();
        // RUN-SEC: reject custom seccomp profile files and dangerous SELinux/AppArmor labels.
        // Optional `[security] allow` exceptions stay unimplemented (see disagreements doc).
        if lower.contains("unconfined")
            || lower.contains("label:disable")
            || lower.contains("label=disable")
            || lower.contains("label:permissive")
            || lower.contains("label=permissive")
            || lower == "no-new-privileges:false"
            || lower == "no-new-privileges=false"
            || is_custom_seccomp_profile(&lower)
        {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 的 `security_opt` 含不安全项 `{raw}`"
            )));
        }
    }
    Ok(())
}

/// RUN-SEC: `seccomp=<path>` / `seccomp:<path>` that is not the builtin profile name `default`
/// or the explicit deny token `unconfined` (already covered) is treated as a custom profile file.
fn is_custom_seccomp_profile(lower: &str) -> bool {
    let Some(rest) = lower
        .strip_prefix("seccomp=")
        .or_else(|| lower.strip_prefix("seccomp:"))
    else {
        return false;
    };
    let rest = rest.trim();
    if rest.is_empty() || rest == "default" || rest == "unconfined" {
        // empty/default handled separately; unconfined already rejected via contains().
        return false;
    }
    // Any other value is treated as a custom seccomp profile path/name → reject.
    true
}

fn reject_non_loopback_ports(svc_name: &str, ports: &Value) -> Result<(), RecipeError> {
    let Some(arr) = ports.as_array() else {
        return Err(RecipeError::new(format!(
            "Compose 安全检查拒绝：服务 `{svc_name}` 的 `ports` 不是数组"
        )));
    };
    for port in arr {
        // Short syntax leftovers are rare after `compose config`; still reject bare strings
        // that look like host publishes without an explicit loopback IP.
        if let Some(s) = port.as_str() {
            if looks_like_non_loopback_publish(s) {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 端口 `{s}` 必须绑定 127.0.0.1"
                )));
            }
            continue;
        }
        let host_ip = port
            .get("host_ip")
            .or_else(|| port.get("published_ip"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !is_loopback_host_ip(host_ip) {
            return Err(RecipeError::new(format!(
                "Compose 安全检查拒绝：服务 `{svc_name}` 端口未绑定回环（host_ip=`{host_ip}` 为空/全网卡/主机名）；请改用 127.0.0.1:"
            )));
        }
    }
    Ok(())
}

/// Explicit loopback IP only — aligned with L-C (`IpAddr::is_loopback`).
/// `localhost` / other hostnames are rejected (loopback-only publish policy).
fn is_loopback_host_ip(host_ip: &str) -> bool {
    let t = host_ip.trim();
    t == "127.0.0.1" || t == "::1"
}

fn looks_like_non_loopback_publish(s: &str) -> bool {
    let t = s.trim();
    if t.starts_with("127.0.0.1:") || t.starts_with("[::1]:") {
        return false;
    }
    // "8080:80", "0.0.0.0:8080:80", or "localhost:8080:80" (hostname ≠ loopback IP)
    t.contains(':')
}

fn reject_escape_build(
    svc_name: &str,
    build: &Value,
    project_root_hint: Option<&str>,
) -> Result<(), RecipeError> {
    match build {
        Value::String(s) => {
            if path_escapes_project(s, project_root_hint) {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 的 build 路径越出项目：`{s}`"
                )));
            }
            Ok(())
        }
        Value::Object(map) => {
            if map.get("privileged").and_then(|v| v.as_bool()) == Some(true) {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 使用了 `build.privileged: true`"
                )));
            }
            if map
                .get("network")
                .and_then(|v| v.as_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("host"))
            {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 的 `build.network` 不能为 `host`"
                )));
            }
            if map.get("entitlements").is_some_and(value_nonempty) {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 使用了禁用键 `build.entitlements`"
                )));
            }
            if map.get("ssh").is_some_and(value_nonempty) {
                return Err(RecipeError::new(format!(
                    "Compose 安全检查拒绝：服务 `{svc_name}` 使用了禁用键 `build.ssh`"
                )));
            }

            let mut contexts: Vec<&str> = Vec::new();
            if let Some(ctx) = map.get("context").and_then(|v| v.as_str()) {
                contexts.push(ctx);
            }
            if let Some(addl) = map.get("additional_contexts") {
                match addl {
                    Value::Object(o) => {
                        for v in o.values() {
                            if let Some(s) = v.as_str() {
                                contexts.push(s);
                            }
                        }
                    }
                    Value::Array(a) => {
                        for v in a {
                            if let Some(s) = v.as_str() {
                                contexts.push(s);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(df) = map.get("dockerfile").and_then(|v| v.as_str()) {
                contexts.push(df);
            }
            for ctx in contexts {
                if path_escapes_project(ctx, project_root_hint) {
                    return Err(RecipeError::new(format!(
                        "Compose 安全检查拒绝：服务 `{svc_name}` 的 build 路径越出项目：`{ctx}`"
                    )));
                }
            }
            Ok(())
        }
        _ => Err(RecipeError::new(format!(
            "Compose 安全检查拒绝：服务 `{svc_name}` 的 `build` 格式无效"
        ))),
    }
}

fn looks_like_remote_url(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("git://")
        || lower.starts_with("ssh://")
        || lower.starts_with("git@")
}

fn absolute_path_is_within_project(abs: &str, root: &str) -> bool {
    let abs_n = abs.trim_end_matches(['/', '\\']);
    let root_n = root.trim_end_matches(['/', '\\']);
    if abs_n.is_empty() || root_n.is_empty() {
        return false;
    }
    if abs_n == root_n {
        return true;
    }
    let unix_prefix = format!("{root_n}/");
    let win_prefix = format!("{root_n}\\");
    abs_n.starts_with(&unix_prefix) || abs_n.starts_with(&win_prefix)
}

fn path_escapes_project(raw: &str, project_root_hint: Option<&str>) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return true;
    }
    if looks_like_remote_url(t) {
        return true;
    }
    if t.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    let is_abs = t.starts_with('/')
        || t.starts_with('\\')
        || (t.len() >= 2 && t.as_bytes()[0].is_ascii_alphabetic() && t.as_bytes()[1] == b':');
    if is_abs {
        let Some(root) = project_root_hint.map(str::trim).filter(|s| !s.is_empty()) else {
            // No project root → fail closed on absolute contexts (cloud archive scan).
            return true;
        };
        return !absolute_path_is_within_project(t, root);
    }
    false
}

fn reject_gpu_devices(svc_name: &str, deploy: &Value) -> Result<(), RecipeError> {
    let devices = deploy
        .pointer("/resources/reservations/devices")
        .and_then(|v| v.as_array());
    let Some(devices) = devices else {
        return Ok(());
    };
    if !devices.is_empty() {
        return Err(RecipeError::new(format!(
            "Compose 安全检查拒绝：服务 `{svc_name}` 使用了 deploy.resources.reservations.devices（含 GPU）；请改用声明式能力开关"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn svc(extra: Value) -> Value {
        let mut base = json!({
            "services": {
                "web": {
                    "image": "nginx:alpine",
                    "ports": [{ "target": 80, "published": "8080", "host_ip": "127.0.0.1" }]
                }
            }
        });
        if let Some(obj) = extra.as_object() {
            for (k, v) in obj {
                base["services"]["web"][k] = v.clone();
            }
        }
        base
    }

    #[test]
    fn accepts_loopback_named_volume_shape() {
        let cfg = svc(json!({}));
        assert!(validate_compose_security(&cfg, Some(".")).is_ok());
    }

    #[test]
    fn rejects_privileged() {
        let cfg = svc(json!({ "privileged": true }));
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(err.contains("privileged"), "{err}");
    }

    #[test]
    fn rejects_cap_add_and_devices() {
        for (k, v) in [
            ("cap_add", json!(["SYS_ADMIN"])),
            ("devices", json!(["/dev/sda"])),
            ("sysctls", json!({ "net.ipv4.ip_forward": "1" })),
            ("gpus", json!("all")),
        ] {
            let cfg = svc(json!({ k: v }));
            let err = validate_compose_security(&cfg, None).unwrap_err().0;
            assert!(err.contains(k), "{err}");
        }
    }

    #[test]
    fn rejects_open_host_ip() {
        let mut cfg = svc(json!({}));
        cfg["services"]["web"]["ports"] = json!([{ "target": 80, "published": "8080" }]);
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(err.contains("回环") || err.contains("host_ip"), "{err}");
    }

    #[test]
    fn rejects_host_ip_localhost_like_lc() {
        // Align with L-C: hostname `localhost` is not an explicit loopback IP.
        let mut cfg = svc(json!({}));
        cfg["services"]["web"]["ports"] =
            json!([{ "target": 80, "published": "8080", "host_ip": "localhost" }]);
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(err.contains("回环") || err.contains("host_ip"), "{err}");
    }

    #[test]
    fn rejects_security_opt_unconfined() {
        let cfg = svc(json!({ "security_opt": ["seccomp:unconfined"] }));
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(err.contains("security_opt"), "{err}");
    }

    #[test]
    fn run_sec_rejects_custom_seccomp_file_and_dangerous_labels() {
        for opt in [
            "seccomp=/etc/seccomp/custom.json",
            "seccomp:./profiles/loose.json",
            "label:disable",
            "label:permissive",
        ] {
            let cfg = svc(json!({ "security_opt": [opt] }));
            let err = validate_compose_security(&cfg, None).unwrap_err().0;
            assert!(
                err.contains("security_opt") || err.contains("不安全"),
                "opt={opt} err={err}"
            );
        }
        // Builtin default profile remains allowed (with other opts still subject to checks).
        let ok = svc(json!({ "security_opt": ["seccomp=default", "no-new-privileges:true"] }));
        assert!(validate_compose_security(&ok, None).is_ok());
    }

    #[test]
    fn rejects_build_parent_context() {
        let cfg = svc(json!({ "build": { "context": "../outside" } }));
        let err = validate_compose_security(&cfg, Some("/proj")).unwrap_err().0;
        assert!(err.contains("build"), "{err}");
    }

    #[test]
    fn accepts_project_rooted_absolute_build_context() {
        // §4.5: `docker compose config` expands `context: .` to an absolute path.
        let cfg = svc(json!({ "build": { "context": "/proj/app" } }));
        assert!(validate_compose_security(&cfg, Some("/proj")).is_ok());
        assert!(validate_compose_security(&cfg, Some("/proj/")).is_ok());
        let err = validate_compose_security(&cfg, Some("/other")).unwrap_err().0;
        assert!(err.contains("build"), "{err}");
    }

    #[test]
    fn rejects_remote_url_build_context() {
        let cfg = svc(json!({ "build": { "context": "https://github.com/evil/repo.git" } }));
        let err = validate_compose_security(&cfg, Some("/proj")).unwrap_err().0;
        assert!(err.contains("build") || err.contains("https"), "{err}");
    }

    #[test]
    fn rejects_build_privilege_keys() {
        for (extra, needle) in [
            (json!({ "privileged": true }), "privileged"),
            (json!({ "network": "host" }), "network"),
            (json!({ "entitlements": ["security.insecure"] }), "entitlements"),
            (json!({ "ssh": ["default"] }), "ssh"),
        ] {
            let mut build = json!({ "context": "." });
            if let Some(obj) = extra.as_object() {
                for (k, v) in obj {
                    build[k] = v.clone();
                }
            }
            let cfg = svc(json!({ "build": build }));
            let err = validate_compose_security(&cfg, Some("/proj")).unwrap_err().0;
            assert!(err.contains(needle), "needle={needle} err={err}");
        }
    }

    #[test]
    fn rejects_network_mode_host() {
        let cfg = svc(json!({ "network_mode": "host" }));
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(err.contains("network_mode"), "{err}");
    }

    #[test]
    fn rejects_network_mode_container() {
        let cfg = svc(json!({ "network_mode": "container:other" }));
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(
            err.contains("network_mode") && err.to_ascii_lowercase().contains("container"),
            "{err}"
        );
    }

    #[test]
    fn accepts_network_mode_none_and_service() {
        let none = svc(json!({ "network_mode": "none" }));
        assert!(validate_compose_security(&none, None).is_ok());
        let svc_mode = svc(json!({ "network_mode": "service:web" }));
        assert!(validate_compose_security(&svc_mode, None).is_ok());
    }

    #[test]
    fn rejects_volumes_from() {
        let cfg = svc(json!({ "volumes_from": ["other:rw"] }));
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(err.contains("volumes_from"), "{err}");
    }

    #[test]
    fn rejects_docker_sock_bind_short_and_long_form() {
        let short = svc(json!({
            "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]
        }));
        let err = validate_compose_security(&short, None).unwrap_err().0;
        assert!(err.contains("Docker socket") || err.contains("docker.sock"), "{err}");

        let long = svc(json!({
            "volumes": [{
                "type": "bind",
                "source": "/var/run/docker.sock",
                "target": "/var/run/docker.sock"
            }]
        }));
        let err = validate_compose_security(&long, None).unwrap_err().0;
        assert!(err.contains("Docker socket") || err.contains("docker.sock"), "{err}");

        let pipe = svc(json!({
            "volumes": [{
                "type": "bind",
                "source": r"\\.\pipe\docker_engine",
                "target": r"\\.\pipe\docker_engine"
            }]
        }));
        let err = validate_compose_security(&pipe, None).unwrap_err().0;
        assert!(err.contains("Docker socket") || err.contains("docker"), "{err}");
    }

    #[test]
    fn rejects_absolute_bind_without_project_root() {
        let cfg = svc(json!({
            "volumes": ["/etc:/etc:ro"]
        }));
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(
            err.contains("绝对") || err.contains("/etc"),
            "{err}"
        );

        let long = svc(json!({
            "volumes": [{
                "type": "bind",
                "source": "/etc",
                "target": "/host-etc"
            }]
        }));
        let err = validate_compose_security(&long, None).unwrap_err().0;
        assert!(err.contains("绝对") || err.contains("/etc"), "{err}");
    }

    #[test]
    fn accepts_relative_bind_and_named_volume() {
        let relative = svc(json!({
            "volumes": ["./app-data:/data", "named_vol:/var/lib/app"]
        }));
        assert!(validate_compose_security(&relative, None).is_ok());

        let long_rel = svc(json!({
            "volumes": [{
                "type": "bind",
                "source": "./app-data",
                "target": "/data"
            }]
        }));
        assert!(validate_compose_security(&long_rel, None).is_ok());
    }

    #[test]
    fn rejects_bind_with_parent_segments() {
        let cfg = svc(json!({
            "volumes": ["../outside:/data"]
        }));
        let err = validate_compose_security(&cfg, None).unwrap_err().0;
        assert!(err.contains("..") || err.contains("volumes"), "{err}");
    }

    #[test]
    fn accepts_in_project_parent_bind_with_compose_dir() {
        // Official WordPress: deploy/docker-compose.yml binds ../wp-content/...
        let yaml = r#"
services:
  wordpress:
    image: docker.io/library/wordpress:php8.3-apache
    volumes:
      - ../wp-content/themes/wpmmcc-starter:/var/www/html/wp-content/themes/wpmmcc-starter
"#;
        assert!(
            validate_compose_file_text_in_dir(yaml, Some("scaffold"), Some("scaffold/deploy")).is_ok()
        );
        let err = validate_compose_file_text_in_dir(
            yaml,
            Some("scaffold"),
            Some("scaffold/deploy"),
        );
        assert!(err.is_ok(), "{err:?}");

        let escape = r#"
services:
  wordpress:
    image: docker.io/library/wordpress:php8.3-apache
    volumes:
      - ../../etc/passwd:/evil
"#;
        let err = validate_compose_file_text_in_dir(
            escape,
            Some("scaffold"),
            Some("scaffold/deploy"),
        )
        .unwrap_err()
        .0;
        assert!(err.contains("越出") || err.contains(".."), "{err}");
    }

    #[test]
    fn accepts_in_project_absolute_bind_with_root_hint() {
        // prepare-time: `compose config` expands `./data` under the project root.
        let cfg = svc(json!({
            "volumes": [{
                "type": "bind",
                "source": "/proj/app-data",
                "target": "/data"
            }]
        }));
        assert!(validate_compose_security(&cfg, Some("/proj")).is_ok());
        let err = validate_compose_security(&cfg, Some("/other")).unwrap_err().0;
        assert!(err.contains("volumes") || err.contains("越出"), "{err}");
    }

    #[test]
    fn validate_compose_file_text_rejects_privileged_yaml() {
        let yaml = r#"
services:
  web:
    image: nginx:alpine
    privileged: true
    ports:
      - target: 80
        published: "8080"
        host_ip: 127.0.0.1
"#;
        let err = validate_compose_file_text(yaml, None).unwrap_err().0;
        assert!(err.contains("privileged"), "{err}");
    }

    #[test]
    fn h08_least_privilege_requires_nnp_and_cap_drop_all() {
        let bare = svc(json!({}));
        let err = validate_compose_least_privilege(&bare).unwrap_err().0;
        assert!(err.contains("no-new-privileges") || err.contains("H08"), "{err}");

        let partial = svc(json!({
            "security_opt": ["no-new-privileges:true"],
            "cap_drop": ["NET_ADMIN"]
        }));
        let err = validate_compose_least_privilege(&partial).unwrap_err().0;
        assert!(err.contains("cap_drop"), "{err}");

        let ok = svc(json!({
            "security_opt": ["no-new-privileges:true"],
            "cap_drop": ["ALL"]
        }));
        assert!(validate_compose_least_privilege(&ok).is_ok());
        // Default H03 path still accepts services without least-privilege keys.
        assert!(validate_compose_security(&bare, None).is_ok());
    }
}
