//! Managed child service process lifecycle, PID registry, and secret-redacted log reader.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessStatus, ProcessesToUpdate, System};
use tokio::process::Child;
use tokio::sync::Mutex;

use crate::{
    CompressedLog, EnvContext, EnvError, ServiceSpec, compress_build_log,
    interpolate_service_placeholders, service_port_env_vars,
};

const PIDS_REL_DIR: &str = ".wpmmcc-dev/pids";
const LOGS_REL_DIR: &str = ".wpmmcc-dev/logs";

/// Persistent record of a started background service process under `.wpmmcc-dev/pids/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedProcessRecord {
    pub service_id: String,
    pub pid: u32,
    #[serde(default)]
    pub pgid: Option<u32>,
    pub port: Option<u32>,
    pub started_at: String,
    pub log_path: String,
    #[serde(default)]
    pub command_fingerprint: Option<String>,
    #[serde(default)]
    pub os_start_marker: Option<String>,
}

/// Alias for `ManagedProcessRecord`.
pub type ServicePidRecord = ManagedProcessRecord;

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn atomic_write_bytes(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("target path missing parent: {}", path.display()),
        )
    })?;
    fs::create_dir_all(parent)?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(".{fname}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let mut guard = TempFileGuard {
        path: tmp.clone(),
        armed: true,
    };

    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }

    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..4 {
            match fs::rename(&tmp, path) {
                Ok(()) => {
                    guard.armed = false;
                    return Ok(());
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 3 {
                        std::thread::sleep(std::time::Duration::from_millis(15 * (attempt + 1)));
                    }
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| {
            std::io::Error::other("failed to atomically replace target file")
        }));
    }

    #[cfg(not(windows))]
    {
        fs::rename(&tmp, path)?;
        guard.armed = false;
        Ok(())
    }
}

/// Return true if `key` is permitted to be passed into a managed child process environment (`A3`).
/// Non-platform variables (project vault secrets, recipe vars, `PATH`, `PORT`, etc.) are allowed;
/// platform-prefixed `WPMMCC_*` / `__WPMMCC_*` keys are restricted strictly to the approved contract.
pub fn is_allowed_child_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if !upper.starts_with("WPMMCC_") && !upper.starts_with("__WPMMCC_") {
        return true;
    }
    upper == "WPMMCC_SERVICE_ID"
        || upper == "WPMMCC_PORT"
        || upper.starts_with("WPMMCC_PORT_")
        || upper == "WPMMCC_RUNTIMES_DIR"
        || upper == "WPMMCC_BIN_DIR"
        || upper == "WPMMCC_NUGET_CONFIG_FILE"
        || upper == "WPMMCC_APT_MIRROR"
        || upper == "WPMMCC_ALPINE_MIRROR"
        || upper.starts_with("WPMMCC_RUN_INPUT_")
}

/// Filter `scoped_env` so only approved child-contract `WPMMCC_*` variables and project/runtime
/// variables are projected into child processes (`A3`).
pub fn project_process_env(scoped_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    scoped_env
        .iter()
        .filter(|(k, _)| is_allowed_child_env_key(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

pub(crate) fn inherited_internal_env_keys_to_strip() -> Vec<std::ffi::OsString> {
    let mut keys: Vec<std::ffi::OsString> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let upper = k.to_string_lossy().to_ascii_uppercase();
            if upper.starts_with("WPMMCC_") || upper.starts_with("__WPMMCC_") {
                Some(k)
            } else {
                None
            }
        })
        .collect();
    for explicit in [
        "WPMMCC_OWNER_TOKEN",
        "WPMMCC_UI_BRIDGE_TOKEN",
        "WPMMCC_INTERNAL_HMAC_SECRET",
        "WPMMCC_SECRET_BACKEND",
        "__WPMMCC_UI_BRIDGE__",
    ] {
        keys.push(std::ffi::OsString::from(explicit));
    }
    keys
}

/// Sanitize a `tokio::process::Command` environment (`A3`): strip all inherited `WPMMCC_*`
/// internal variables from the host process first, then apply only approved `scoped_env` variables.
pub fn sanitize_child_env(
    cmd: &mut tokio::process::Command,
    scoped_env: &BTreeMap<String, String>,
) {
    for k in inherited_internal_env_keys_to_strip() {
        cmd.env_remove(k);
    }
    for (k, v) in project_process_env(scoped_env) {
        cmd.env(k, v);
    }
}

/// Sanitize a `std::process::Command` environment (`A3`): strip all inherited `WPMMCC_*`
/// internal variables from the host process first, then apply only approved `scoped_env` variables.
pub fn sanitize_std_child_env(
    cmd: &mut std::process::Command,
    scoped_env: &BTreeMap<String, String>,
) {
    for k in inherited_internal_env_keys_to_strip() {
        cmd.env_remove(k);
    }
    for (k, v) in project_process_env(scoped_env) {
        cmd.env(k, v);
    }
}

/// Manages local background service processes spawned by `EnvironmentProvider::up`.
#[derive(Clone, Default)]
pub struct ProcessManager {
    children: Arc<Mutex<BTreeMap<String, Child>>>,
}

impl ProcessManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawn a background service command, persisting its PID and redirecting logs cleanly.
    pub async fn spawn_service(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        start_cmd: &str,
        allocated_port: Option<u32>,
    ) -> Result<ManagedProcessRecord, EnvError> {
        validate_service_id(&spec.id)?;
        let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;

        // Ensure stale tracked child/PID for the same service is cleaned up before respawning.
        let _ = self.stop_service(&ctx.project_root, &spec.id).await;

        let pids_dir = ctx.project_root.join(PIDS_REL_DIR);
        let logs_dir = ctx.project_root.join(LOGS_REL_DIR);
        fs::create_dir_all(&pids_dir)?;
        fs::create_dir_all(&logs_dir)?;

        let log_path = logs_dir.join(format!("{}.log", spec.id));

        let mut effective_env = ctx.scoped_env.clone();
        if !effective_env.contains_key("UV_PYTHON_INSTALL_DIR")
            && let Some(rt_dir) = effective_env.get("WPMMCC_RUNTIMES_DIR").cloned()
        {
            effective_env.insert(
                "UV_PYTHON_INSTALL_DIR".to_string(),
                Path::new(&rt_dir)
                    .join("uv-python")
                    .to_string_lossy()
                    .to_string(),
            );
        }
        let port_envs = service_port_env_vars(ctx, spec, allocated_port);
        for (k, v) in port_envs {
            if ctx.explicit_env_keys.contains(&k) && effective_env.contains_key(&k) {
                continue;
            }
            effective_env.insert(k, v);
        }

        let mut interpolated = interpolate_service_placeholders(start_cmd, ctx, spec);
        if let Some(port) = allocated_port
            && interpolated.contains("{{port}}")
        {
            interpolated = interpolated.replace("{{port}}", &port.to_string());
        }
        validate_declared_runtimes_satisfiable(&interpolated, &effective_env, &spec.runtimes)?;
        let effective_cmd =
            rewrite_command_for_managed_runtimes(&interpolated, &effective_env, &spec.runtimes);

        #[cfg(windows)]
        {
            // K10: Truncate/create log AFTER pre-spawn runtime validation succeeds so failed
            // pre-spawn validation never wipes previous logs.
            let _ = File::create(&log_path)?;
        }

        #[cfg(windows)]
        let mut cmd = {
            use std::os::windows::process::CommandExt;

            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

            let normalized = normalize_cross_os_command(&effective_cmd);
            let env_keys: BTreeSet<String> = effective_env.keys().cloned().collect();
            let launcher_path =
                build_windows_service_launcher_with_env(&logs_dir, &spec.id, &normalized, &env_keys)?;
            let launcher_p = launcher_path.to_string_lossy();
            let log_p = log_path.to_string_lossy();
            // Do NOT customize stdin/stdout/stderr on Windows so Rust sets `bInheritHandles=FALSE`
            // in `CreateProcessW`: background daemons will never inherit parent CLI stdout/stderr
            // pipes and stall `subprocess.communicate()` callers.
            let mut std_cmd = std::process::Command::new("cmd");
            std_cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
            std_cmd.arg("/C");
            std_cmd.raw_arg(format!("\"\"{launcher_p}\" > \"{log_p}\" 2>&1 < NUL\""));
            let mut tc = tokio::process::Command::from(std_cmd);
            tc.current_dir(&workdir).kill_on_drop(false);
            tc
        };

        #[cfg(not(windows))]
        let mut cmd = {
            let log_out = File::create(&log_path)?;
            let log_err = log_out.try_clone()?;
            let mut tc = shell_command(&effective_cmd);
            tc.current_dir(&workdir)
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_out))
                .stderr(Stdio::from(log_err))
                .kill_on_drop(false);
            #[cfg(unix)]
            tc.process_group(0);
            tc
        };

        sanitize_child_env(&mut cmd, &effective_env);

        let mut child = cmd
            .spawn()
            .map_err(|e| EnvError::Exec(format!("启动服务 `{}` 失败: {e}", spec.id)))?;
        let pid = child.id().unwrap_or(0);
        #[cfg(unix)]
        let pgid = (pid > 0).then_some(pid);
        #[cfg(not(unix))]
        let pgid = None;

        let rec = ManagedProcessRecord {
            service_id: spec.id.clone(),
            pid,
            pgid,
            port: allocated_port,
            started_at: Utc::now().to_rfc3339(),
            log_path: log_path.to_string_lossy().to_string(),
            command_fingerprint: Some(build_command_fingerprint(
                &spec.id,
                &effective_cmd,
                allocated_port,
            )),
            os_start_marker: capture_pid_start_marker(pid),
        };

        let pid_file = pids_dir.join(format!("{}.json", spec.id));
        let persist_res: Result<(), EnvError> = (|| {
            let json = serde_json::to_string_pretty(&rec)
                .map_err(|e| EnvError::Exec(format!("序列化 PID 记录失败: {e}")))?;
            atomic_write_bytes(&pid_file, (json + "\n").as_bytes())?;
            Ok(())
        })();

        if let Err(err) = persist_res {
            // K10: Roll back immediately so a PID write failure NEVER leaves an unmanaged orphan running!
            if pid > 0 {
                let _ = terminate_pid(pid).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(err);
        }

        let key = process_key(&ctx.project_root, &spec.id);
        self.children.lock().await.insert(key, child);

        Ok(rec)
    }

    /// Stop a managed service cleanly (via live handle or persisted PID) and remove its PID file.
    pub async fn stop_service(&self, project_root: &Path, service_id: &str) -> Result<bool, EnvError> {
        validate_service_id(service_id)?;

        let mut stopped = false;
        let target_key = process_key(project_root, service_id);
        if let Some(mut child) = self.children.lock().await.remove(&target_key) {
            if let Some(pid) = child.id()
                && pid > 0
            {
                let _ = terminate_pid(pid).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            stopped = true;
        }

        let pid_file = project_root.join(PIDS_REL_DIR).join(format!("{service_id}.json"));
        if pid_file.is_file() {
            if let Some(rec) = read_pid_record(project_root, service_id)
                && !stopped
                && rec.pid > 0
                && verify_pid_matches_record(&rec)
            {
                stopped = terminate_pid(rec.pid).await;
            }
            let _ = fs::remove_file(&pid_file);
        }

        Ok(stopped)
    }

    pub(super) async fn has_live_children(&self) -> bool {
        self.children
            .lock()
            .await
            .values_mut()
            .any(|child| !matches!(child.try_wait(), Ok(Some(_))))
    }

    /// Terminate all background processes tracked by this in-memory manager (used on app exit).
    pub async fn stop_all(&self) {
        let mut drained = Vec::new();
        {
            let mut guard = self.children.lock().await;
            let keys: Vec<String> = guard.keys().cloned().collect();
            for k in keys {
                if let Some(child) = guard.remove(&k) {
                    drained.push(child);
                }
            }
        }
        for mut child in drained {
            if let Some(pid) = child.id()
                && pid > 0
            {
                let _ = terminate_pid(pid).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

/// Inspect whether a service has an active PID record on disk.
pub fn read_pid_record(project_root: &Path, service_id: &str) -> Option<ManagedProcessRecord> {
    validate_service_id(service_id).ok()?;
    let path = project_root.join(PIDS_REL_DIR).join(format!("{service_id}.json"));
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn inspect_pid_sysinfo(pid: u32) -> Option<(u64, String, String, bool)> {
    if pid == 0 {
        return None;
    }
    let mut sys = System::new().ok()?;
    let target = Pid::from_u32(pid);
    sys.refresh_processes(ProcessesToUpdate::Some(&[target]), true);
    let proc_info = sys.process(target)?;
    let alive = !matches!(proc_info.status(), ProcessStatus::Zombie | ProcessStatus::Dead);
    let start_time = proc_info.start_time();
    let name_lower = proc_info.name().to_string_lossy().to_ascii_lowercase();
    let cmd_joined = proc_info
        .cmd()
        .iter()
        .map(|a| a.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    Some((start_time, name_lower, cmd_joined, alive))
}

/// Pure-safe check whether an OS process ID is currently alive (excluding Unix zombies).
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if let Some((_, _, _, alive)) = inspect_pid_sysinfo(pid) {
        return alive;
    }
    false
}

/// Default Windows `PATHEXT` extensions used when `PATHEXT` is unset.
pub const DEFAULT_WINDOWS_PATHEXT: &[&str] = &[".COM", ".EXE", ".BAT", ".CMD"];

/// Parse `PATHEXT` from `scoped_env` or process environment, falling back to `DEFAULT_WINDOWS_PATHEXT`.
pub fn parse_pathext(scoped_env: &BTreeMap<String, String>) -> Vec<String> {
    let raw = scoped_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATHEXT"))
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var("PATHEXT").ok());
    let mut exts = Vec::new();
    if let Some(val) = raw {
        for part in val.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = if trimmed.starts_with('.') {
                trimmed.to_ascii_uppercase()
            } else {
                format!(".{}", trimmed.to_ascii_uppercase())
            };
            if !exts.contains(&normalized) {
                exts.push(normalized);
            }
        }
    }
    if exts.is_empty() {
        DEFAULT_WINDOWS_PATHEXT
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        exts
    }
}

/// Cross-platform binary resolver across ordered search directories, honoring Windows `PATHEXT`
/// (`.exe`, `.cmd`, `.bat`, `.com`) case-insensitively and skipping Microsoft Store `WindowsApps`
/// Python aliases on Windows.
pub fn resolve_binary_in_dirs(
    name: &str,
    dirs: &[PathBuf],
    pathext: &[&str],
    is_windows: bool,
) -> Option<PathBuf> {
    let clean = name.trim();
    if clean.is_empty() {
        return None;
    }

    let is_python_alias = clean.eq_ignore_ascii_case("python")
        || clean.eq_ignore_ascii_case("python3")
        || clean.eq_ignore_ascii_case("python.exe")
        || clean.eq_ignore_ascii_case("python3.exe");

    let effective_exts: Vec<String> = if pathext.is_empty() {
        DEFAULT_WINDOWS_PATHEXT
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        pathext
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.starts_with('.') {
                    s.to_string()
                } else {
                    format!(".{s}")
                }
            })
            .collect()
    };

    for dir in dirs {
        if dir.as_os_str().is_empty() || !dir.is_dir() {
            continue;
        }
        if is_windows {
            let lower_dir = dir.to_string_lossy().to_ascii_lowercase();
            if is_python_alias && lower_dir.contains("windowsapps") {
                continue;
            }

            let has_explicit_ext = Path::new(clean).extension().is_some();
            if has_explicit_ext
                && let Some(found) = find_file_in_dir_ci(dir, clean)
            {
                return Some(found);
            }
            for ext in &effective_exts {
                let target_name = format!("{clean}{ext}");
                if let Some(found) = find_file_in_dir_ci(dir, &target_name) {
                    return Some(found);
                }
            }
            if !has_explicit_ext
                && let Some(found) = find_file_in_dir_ci(dir, clean)
            {
                return Some(found);
            }
        } else {
            let candidate = dir.join(clean);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_file_in_dir_ci(dir: &Path, filename: &str) -> Option<PathBuf> {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(filename)
            {
                return Some(p);
            }
        }
    }
    let direct = dir.join(filename);
    if direct.is_file() {
        return Some(direct);
    }
    None
}

/// Detect a binary in `WPMMCC_BIN_DIR` + effective `PATH` from `scoped_env` (falling back to
/// process `PATH` only when `scoped_env` does not override `PATH`).
pub fn detect_binary_in_path(bin: &str, scoped_env: &BTreeMap<String, String>) -> Option<PathBuf> {
    detect_binary_in_path_os(bin, scoped_env, cfg!(target_os = "windows"))
}

pub(crate) fn detect_binary_in_path_os(
    bin: &str,
    scoped_env: &BTreeMap<String, String>,
    is_windows: bool,
) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(bin_dir) = scoped_env
        .get("WPMMCC_BIN_DIR")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        dirs.push(PathBuf::from(bin_dir));
    }
    let path_override = scoped_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.clone());
    match path_override {
        Some(p) => dirs.extend(std::env::split_paths(&p)),
        None => {
            if let Some(sys_path) = std::env::var_os("PATH") {
                dirs.extend(std::env::split_paths(&sys_path));
            }
        }
    }

    let pathext_owned = parse_pathext(scoped_env);
    let pathext_refs: Vec<&str> = pathext_owned.iter().map(String::as_str).collect();
    resolve_binary_in_dirs(bin, &dirs, &pathext_refs, is_windows)
}

/// Quote a shell argument or executable path safely across Unix (`sh -c`) and Windows (`cmd /C`).
pub fn quote_shell_arg(arg: &str, is_windows: bool) -> String {
    if is_windows {
        if arg.is_empty() {
            return "\"\"".to_string();
        }
        let needs_quote = arg.chars().any(|c| {
            c.is_whitespace() || matches!(c, '"' | '&' | '|' | '<' | '>' | '^' | '(' | ')' | '%')
        });
        if !needs_quote {
            arg.to_string()
        } else {
            format!("\"{}\"", arg.replace('"', "\\\""))
        }
    } else {
        if arg.is_empty() {
            return "''".to_string();
        }
        let safe = arg.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.' | ':' | '@' | '+' | '=')
        });
        if safe {
            arg.to_string()
        } else {
            format!("'{}'", arg.replace('\'', "'\\''"))
        }
    }
}

/// Quote an executable path for inclusion in a shell command line.
pub fn quote_executable_for_shell(path: &Path, is_windows: bool) -> String {
    quote_shell_arg(&path.to_string_lossy(), is_windows)
}

/// Rewrite bare `python3` / `python` (and `node`/`npm`/`npx` when declared in `runtimes`)
/// invocations to route through managed `uv` or `mise` binaries when missing from effective `PATH`.
pub fn rewrite_command_for_managed_runtimes(
    command: &str,
    scoped_env: &BTreeMap<String, String>,
    runtimes: &BTreeMap<String, String>,
) -> String {
    rewrite_command_for_managed_runtimes_os(
        command,
        scoped_env,
        runtimes,
        cfg!(target_os = "windows"),
    )
}

fn visit_command_position_tokens(command: &str, mut on_token: impl FnMut(&str, usize, usize)) {
    let bytes = command.as_bytes();
    let mut i = 0usize;
    let mut at_cmd_start = true;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        if !in_single && !in_double && at_cmd_start {
            // Consume leading whitespace
            while i < bytes.len() && command[i..].chars().next().is_some_and(char::is_whitespace) {
                i += command[i..].chars().next().unwrap().len_utf8();
            }
            if i >= bytes.len() {
                break;
            }

            // If starts with quote or separator, let normal scanning handle it
            let first_ch = command[i..].chars().next().unwrap();
            if matches!(first_ch, '\'' | '"' | ';' | '&' | '|' | '(' | ')') {
                at_cmd_start = false;
                continue;
            }

            // Read bare command token up to whitespace or shell separator
            let tok_start = i;
            while i < bytes.len() {
                let ch = command[i..].chars().next().unwrap();
                if ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '\'' | '"') {
                    break;
                }
                i += ch.len_utf8();
            }
            let token = &command[tok_start..i];

            // Keep `at_cmd_start = true` after assignments and the shell `exec` builtin.
            if is_env_assignment_token(token) || token == "exec" {
                continue;
            }

            on_token(token, tok_start, i);
            at_cmd_start = false;
            continue;
        }

        let ch = command[i..].chars().next().unwrap();
        if in_single {
            i += ch.len_utf8();
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            i += ch.len_utf8();
            if ch == '\\' && i < bytes.len() {
                let next = command[i..].chars().next().unwrap();
                i += next.len_utf8();
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }

        if ch == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        if command[i..].starts_with("&&") {
            i += 2;
            at_cmd_start = true;
            continue;
        }
        if command[i..].starts_with("||") {
            i += 2;
            at_cmd_start = true;
            continue;
        }
        if matches!(ch, ';' | '|' | '&') {
            i += 1;
            at_cmd_start = true;
            continue;
        }

        i += ch.len_utf8();
    }
}

/// Fail explicitly when a service declares a specific Python version in `runtimes`,
/// the command invokes bare `python`/`python3`, neither `uv` nor `mise` is available,
/// and no host Python binary matches the declared version.
pub fn validate_declared_runtimes_satisfiable(
    command: &str,
    scoped_env: &BTreeMap<String, String>,
    runtimes: &BTreeMap<String, String>,
) -> Result<(), EnvError> {
    validate_declared_runtimes_satisfiable_os(
        command,
        scoped_env,
        runtimes,
        cfg!(target_os = "windows"),
    )
}

pub(crate) fn validate_declared_runtimes_satisfiable_os(
    command: &str,
    scoped_env: &BTreeMap<String, String>,
    runtimes: &BTreeMap<String, String>,
    is_windows: bool,
) -> Result<(), EnvError> {
    let Some(ver) = runtimes
        .get("python")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };

    let mut invokes_bare_python = false;
    visit_command_position_tokens(command, |token, _, _| {
        if token == "python" || token == "python3" {
            invokes_bare_python = true;
        }
    });
    if !invokes_bare_python {
        return Ok(());
    }

    if detect_binary_in_path_os("uv", scoped_env, is_windows).is_some()
        || detect_binary_in_path_os("mise", scoped_env, is_windows).is_some()
    {
        return Ok(());
    }

    let host_matches = detect_binary_in_path_os("python3", scoped_env, is_windows)
        .is_some_and(|p| host_python_matches_version(&p, ver))
        || detect_binary_in_path_os("python", scoped_env, is_windows)
            .is_some_and(|p| host_python_matches_version(&p, ver));
    if host_matches {
        return Ok(());
    }

    Err(EnvError::RuntimeMissing(format!(
        "项目声明需要 Python {ver}，但本机未安装托管工具 uv/mise，且宿主 Python 版本与 {ver} 不匹配；请安装 uv 或 mise 后重试"
    )))
}

pub(crate) fn rewrite_command_for_managed_runtimes_os(
    command: &str,
    scoped_env: &BTreeMap<String, String>,
    runtimes: &BTreeMap<String, String>,
    is_windows: bool,
) -> String {
    let mut out = String::with_capacity(command.len() + 32);
    let mut last = 0usize;
    visit_command_position_tokens(command, |token, tok_start, tok_end| {
        out.push_str(&command[last..tok_start]);
        let rewritten = rewrite_single_command_token(token, scoped_env, runtimes, is_windows);
        out.push_str(&rewritten);
        last = tok_end;
    });
    out.push_str(&command[last..]);
    out
}

fn is_env_assignment_token(token: &str) -> bool {
    let Some((lhs, _)) = token.split_once('=') else {
        return false;
    };
    !lhs.is_empty()
        && lhs
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

const PYTHON_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const PYTHON_PROBE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);

fn probe_host_python_version(bin_path: &Path) -> Option<String> {
    use std::io::Read;

    let mut child = std::process::Command::new(bin_path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let deadline = std::time::Instant::now() + PYTHON_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(PYTHON_PROBE_POLL_INTERVAL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };

    if !status.success() {
        return None;
    }

    let mut stdout_buf = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_end(&mut stdout_buf);
    }
    let mut stderr_buf = Vec::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_end(&mut stderr_buf);
    }

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&stdout_buf),
        String::from_utf8_lossy(&stderr_buf)
    );
    for line in combined.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Python ") {
            let ver_tok = rest.split_whitespace().next().unwrap_or("").trim();
            if !ver_tok.is_empty()
                && ver_tok.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                return Some(ver_tok.to_string());
            }
        }
    }
    None
}

fn host_python_is_usable(bin_path: &Path) -> bool {
    probe_host_python_version(bin_path).is_some()
}

fn host_python_matches_version(bin_path: &Path, expected_ver: &str) -> bool {
    let clean_expected = expected_ver.trim().trim_start_matches('v');
    if clean_expected.is_empty() {
        return host_python_is_usable(bin_path);
    }
    let Some(actual) = probe_host_python_version(bin_path) else {
        return false;
    };
    actual == clean_expected
        || actual.starts_with(&format!("{clean_expected}."))
        || actual
            .strip_prefix(clean_expected)
            .is_some_and(|rest| rest.starts_with(['+', '-']))
}

fn rewrite_single_command_token(
    token: &str,
    scoped_env: &BTreeMap<String, String>,
    runtimes: &BTreeMap<String, String>,
    is_windows: bool,
) -> String {
    if token.contains('/') || token.contains('\\') {
        return token.to_string();
    }

    if token == "python3" || token == "python" {
        let py_ver = runtimes
            .get("python")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(ver) = py_ver {
            // Project explicitly declared a Python version: always route through managed `uv`
            // or `mise` first so we never silently run a mismatched host Python or macOS stub.
            if let Some(uv_path) = detect_binary_in_path_os("uv", scoped_env, is_windows) {
                let uv_q = quote_executable_for_shell(&uv_path, is_windows);
                return format!(
                    "{uv_q} run --python {} python",
                    quote_shell_arg(ver, is_windows)
                );
            }
            if let Some(mise_path) = detect_binary_in_path_os("mise", scoped_env, is_windows) {
                let mise_q = quote_executable_for_shell(&mise_path, is_windows);
                return format!(
                    "{mise_q} exec python@{} -- {token}",
                    quote_shell_arg(ver, is_windows)
                );
            }

            // No managed `uv`/`mise`: accept host binary only if `--version` matches declared version.
            if token == "python3" {
                if detect_binary_in_path_os("python3", scoped_env, is_windows)
                    .is_some_and(|p| host_python_matches_version(&p, ver))
                {
                    return "python3".to_string();
                }
                if detect_binary_in_path_os("python", scoped_env, is_windows)
                    .is_some_and(|p| host_python_matches_version(&p, ver))
                {
                    return "python".to_string();
                }
            } else {
                if detect_binary_in_path_os("python", scoped_env, is_windows)
                    .is_some_and(|p| host_python_matches_version(&p, ver))
                {
                    return "python".to_string();
                }
                if detect_binary_in_path_os("python3", scoped_env, is_windows)
                    .is_some_and(|p| host_python_matches_version(&p, ver))
                {
                    return "python3".to_string();
                }
            }
            return token.to_string();
        }

        // No explicit Python version declared: use usable host python3/python if present
        // (rejecting broken stubs), otherwise fall back to managed `uv` / `mise`.
        if token == "python3" {
            if detect_binary_in_path_os("python3", scoped_env, is_windows)
                .is_some_and(|p| host_python_is_usable(&p))
            {
                return token.to_string();
            }
            if is_windows
                && detect_binary_in_path_os("python", scoped_env, is_windows)
                    .is_some_and(|p| host_python_is_usable(&p))
            {
                return "python".to_string();
            }
        } else if detect_binary_in_path_os("python", scoped_env, is_windows)
            .is_some_and(|p| host_python_is_usable(&p))
        {
            return token.to_string();
        }

        if let Some(uv_path) = detect_binary_in_path_os("uv", scoped_env, is_windows) {
            let uv_q = quote_executable_for_shell(&uv_path, is_windows);
            return format!("{uv_q} run python");
        }

        if let Some(mise_path) = detect_binary_in_path_os("mise", scoped_env, is_windows) {
            let mise_q = quote_executable_for_shell(&mise_path, is_windows);
            return format!("{mise_q} exec -- {token}");
        }

        return token.to_string();
    }

    if matches!(token, "node" | "npm" | "npx")
        && let Some(node_ver) = runtimes
            .get("node")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Some(mise_path) = detect_binary_in_path_os("mise", scoped_env, is_windows)
    {
        let mise_q = quote_executable_for_shell(&mise_path, is_windows);
        return format!(
            "{mise_q} exec node@{} -- {token}",
            quote_shell_arg(node_ver, is_windows)
        );
    }

    token.to_string()
}

/// Read and compress the service's log file while redacting any sensitive tokens.
pub fn read_service_logs(project_root: &Path, service_id: &str) -> CompressedLog {
    if validate_service_id(service_id).is_err() {
        return CompressedLog {
            excerpt: "无效的服务标识".to_string(),
            truncated: false,
            full_log_path: None,
        };
    }
    let primary = project_root.join(LOGS_REL_DIR).join(format!("{service_id}.log"));
    let fallback = project_root
        .join(LOGS_REL_DIR)
        .join(format!("exec-{service_id}.log"));

    let target = if primary.is_file() {
        Some(primary)
    } else if fallback.is_file() {
        Some(fallback)
    } else {
        None
    };

    let Some(path) = target else {
        return CompressedLog {
            excerpt: "暂无服务运行日志（尚未启动或未执行命令）".to_string(),
            truncated: false,
            full_log_path: None,
        };
    };

    let raw = fs::read_to_string(&path).unwrap_or_default();
    let mut compressed = compress_build_log(&raw, None);
    compressed.full_log_path = Some(path.to_string_lossy().to_string());
    compressed
}

/// Rewrite leading or chained `python3` invocations to `python` on Windows when `python3.exe`
/// is absent outside the Microsoft Store `WindowsApps` stub directory.
pub fn normalize_cross_os_command(command: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        if !has_real_binary_on_path("python3.exe") && has_real_binary_on_path("python.exe") {
            return rewrite_python3_token(command);
        }
    }
    command.to_string()
}

#[cfg(any(target_os = "windows", test))]
fn rewrite_python3_token(command: &str) -> String {
    let mut out = String::with_capacity(command.len());
    let mut rest = command;
    let mut at_cmd_start = true;
    while !rest.is_empty() {
        if at_cmd_start {
            let trimmed = rest.trim_start();
            let ws_len = rest.len() - trimmed.len();
            out.push_str(&rest[..ws_len]);
            rest = trimmed;
            if let Some(after) = rest.strip_prefix("python3")
                && (after.is_empty() || after.starts_with(char::is_whitespace))
            {
                out.push_str("python");
                rest = after;
                at_cmd_start = false;
                continue;
            }
            at_cmd_start = false;
        }
        if let Some(after) = rest.strip_prefix("&&") {
            out.push_str("&&");
            rest = after;
            at_cmd_start = true;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
            if ch == ';' || ch == '&' {
                at_cmd_start = true;
            }
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn has_real_binary_on_path(exe_name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let lower_dir = dir.to_string_lossy().to_ascii_lowercase();
        if lower_dir.contains("windowsapps") {
            continue;
        }
        if dir.join(exe_name).is_file() {
            return true;
        }
    }
    false
}

/// Escape literal `%` signs for Windows `.cmd` batch files (`%` -> `%%`), preserving
/// valid `%VAR%` environment expansions when `VAR` is in `env_keys` or set in the process environment.
pub fn escape_cmd_batch_percent(cmd: &str, env_keys: &BTreeSet<String>) -> String {
    let bytes = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len() + 8);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let name_start = i + 1;
            if name_start < bytes.len()
                && (bytes[name_start].is_ascii_alphabetic() || bytes[name_start] == b'_')
            {
                let mut name_end = name_start + 1;
                while name_end < bytes.len()
                    && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'_')
                {
                    name_end += 1;
                }
                if name_end < bytes.len() && bytes[name_end] == b'%' {
                    let var_name = &cmd[name_start..name_end];
                    let is_known_env = env_keys.iter().any(|k| k.eq_ignore_ascii_case(var_name))
                        || std::env::var_os(var_name).is_some();
                    if is_known_env {
                        out.push_str(&cmd[i..=name_end]);
                        i = name_end + 1;
                        continue;
                    }
                }
            }
            out.push_str("%%");
            i += 1;
        } else {
            let ch = cmd[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(any(windows, test))]
fn build_windows_service_launcher_with_env(
    logs_dir: &Path,
    service_id: &str,
    normalized_cmd: &str,
    env_keys: &BTreeSet<String>,
) -> Result<PathBuf, std::io::Error> {
    fs::create_dir_all(logs_dir)?;
    let safe_id: String = service_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe_id = if safe_id.is_empty() {
        "service".to_string()
    } else {
        safe_id
    };
    let launcher_path = logs_dir.join(format!("svc-{safe_id}-launch.cmd"));
    let escaped = escape_cmd_batch_percent(normalized_cmd, env_keys);
    let content = format!("@echo off\r\n{escaped}\r\n");
    fs::write(&launcher_path, content)?;
    Ok(launcher_path)
}

#[cfg(any(windows, test))]
fn build_windows_service_launcher(
    logs_dir: &Path,
    service_id: &str,
    normalized_cmd: &str,
) -> Result<PathBuf, std::io::Error> {
    build_windows_service_launcher_with_env(logs_dir, service_id, normalized_cmd, &BTreeSet::new())
}

/// Build a cross-OS shell `Command` without Windows CRT backslash-escaping inner quotes.
pub fn shell_command(command: &str) -> tokio::process::Command {
    let normalized = normalize_cross_os_command(command);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let mut std_cmd = std::process::Command::new("cmd");
        std_cmd.arg("/C");
        std_cmd.raw_arg(format!("\"{normalized}\""));
        tokio::process::Command::from(std_cmd)
    }
    #[cfg(not(windows))]
    {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", &normalized]);
        c
    }
}

pub fn resolve_workdir_in_project(
    project_root: &Path,
    rel_workdir: &str,
) -> Result<PathBuf, EnvError> {
    let trimmed = rel_workdir.trim();
    let rel_path = Path::new(if trimmed.is_empty() { "." } else { trimmed });
    if rel_path.is_absolute()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
        || rel_path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(EnvError::Exec(format!(
            "服务工作目录越出项目沙箱范围: {rel_workdir}"
        )));
    }
    let canonical_root = fs::canonicalize(project_root)
        .map_err(|e| EnvError::Exec(format!("无法解析项目根目录: {e}")))?;
    let candidate = canonical_root.join(rel_path);
    if !candidate.is_dir() {
        return Err(EnvError::Exec(format!(
            "服务工作目录不存在: {}",
            candidate.display()
        )));
    }
    let canonical_work = fs::canonicalize(&candidate)
        .map_err(|e| EnvError::Exec(format!("无法解析服务工作目录: {e}")))?;
    if !canonical_work.starts_with(&canonical_root) {
        return Err(EnvError::Exec("服务工作目录越出项目沙箱范围".to_string()));
    }
    Ok(canonical_work)
}

fn validate_service_id(service_id: &str) -> Result<(), EnvError> {
    if service_id.is_empty()
        || !service_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(EnvError::Recipe(format!("非法服务 ID `{service_id}`")));
    }
    Ok(())
}

fn process_key(project_root: &Path, service_id: &str) -> String {
    let norm = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    format!("{}:{service_id}", norm.to_string_lossy())
}

fn extract_exec_token(command: &str) -> String {
    let mut first = String::new();
    visit_command_position_tokens(command, |tok, _, _| {
        if first.is_empty() {
            first = tok.to_string();
        }
    });
    if first.is_empty() {
        first = command
            .split_whitespace()
            .next()
            .unwrap_or("sh")
            .to_string();
    }
    let unquoted = first.trim_matches(|c| c == '"' || c == '\'');
    Path::new(unquoted)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(unquoted)
        .to_ascii_lowercase()
}

fn build_command_fingerprint(
    service_id: &str,
    effective_cmd: &str,
    allocated_port: Option<u32>,
) -> String {
    let exec_tok = extract_exec_token(effective_cmd);
    let port_part = allocated_port
        .map(|p| p.to_string())
        .unwrap_or_default();
    format!("exec={exec_tok}|svc={service_id}|port={port_part}")
}

fn parse_fingerprint_field<'a>(fp: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    fp.split('|')
        .find_map(|part| part.strip_prefix(&prefix))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[cfg(unix)]
fn capture_unix_ps_lstart(pid: u32) -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "lstart="])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let marker = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!marker.is_empty()).then_some(marker)
}

#[cfg(unix)]
fn capture_unix_ps_cmdline(pid: u32) -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let cmdline = String::from_utf8_lossy(&out.stdout)
        .trim()
        .to_ascii_lowercase();
    (!cmdline.is_empty()).then_some(cmdline)
}

/// Capture an OS-native process start marker via fast targeted `sysinfo` single-PID refresh
/// (falling back to Unix `ps -o lstart=` only if `start_time` is unavailable) so PID reuse can
/// be detected reliably without spawning PowerShell on Windows.
pub fn capture_pid_start_marker(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    if let Some((start_time, _, _, alive)) = inspect_pid_sysinfo(pid)
        && alive
        && start_time > 0
    {
        return Some(start_time.to_string());
    }
    #[cfg(unix)]
    {
        capture_unix_ps_lstart(pid)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(any(windows, test))]
fn windows_image_matches_record(image_lower: &str, rec: &ManagedProcessRecord) -> bool {
    let clean = image_lower.trim().trim_matches('"');
    if clean.is_empty() {
        return false;
    }
    // Managed Windows services are launched via `cmd /C svc-<id>-launch.cmd`.
    if clean == "cmd.exe" {
        return true;
    }
    if let Some(fp) = rec
        .command_fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let exec_tok = parse_fingerprint_field(fp, "exec")
            .unwrap_or(fp)
            .to_ascii_lowercase();
        if !exec_tok.is_empty()
            && (clean == exec_tok || clean == format!("{exec_tok}.exe"))
        {
            return true;
        }
    }
    false
}

/// Verify that the live OS process at `rec.pid` is alive (non-zombie), not our own process,
/// matches `rec.os_start_marker` (when present), and matches the recorded command/image identity.
/// Strictly read-only (never terminates processes or deletes PID files).
pub fn verify_pid_matches_record(rec: &ManagedProcessRecord) -> bool {
    if rec.pid <= 1 || rec.pid == std::process::id() {
        return false;
    }

    let Some((start_time, name_lower, cmd_lower, alive)) = inspect_pid_sysinfo(rec.pid) else {
        return false;
    };
    if !alive {
        return false;
    }

    if let Some(expected_marker) = rec
        .os_start_marker
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let marker_matches = if expected_marker.chars().all(|c| c.is_ascii_digit()) {
            start_time > 0 && start_time.to_string() == expected_marker
        } else {
            #[cfg(unix)]
            {
                capture_unix_ps_lstart(rec.pid).as_deref() == Some(expected_marker)
            }
            #[cfg(not(unix))]
            {
                false
            }
        };
        if !marker_matches {
            return false;
        }
    }

    #[cfg(unix)]
    {
        let cmdline = if !cmd_lower.is_empty() {
            cmd_lower
        } else if let Some(ps_cmd) = capture_unix_ps_cmdline(rec.pid) {
            ps_cmd
        } else if !name_lower.is_empty() {
            name_lower
        } else {
            return false;
        };
        cmdline_matches_managed_record(&cmdline, rec)
    }
    #[cfg(windows)]
    {
        let _ = cmd_lower;
        windows_image_matches_record(&name_lower, rec)
    }
}

#[cfg(unix)]
fn terminate_pid_and_pgid_sync(pid: u32, pgid: Option<u32>) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    let our_pgid = unix_pgid_of(std::process::id());
    let target_pgid = pgid
        .filter(|&g| g > 1 && our_pgid != Some(g))
        .filter(|&g| unix_pgid_of(pid) == Some(g) || g == pid && is_unix_process_group_leader(pid));
    let pid_str = pid.to_string();

    let mut signaled = false;
    if let Some(pg) = target_pgid {
        let pg_arg = format!("-{pg}");
        if std::process::Command::new("kill")
            .args(["-TERM", "--", &pg_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            signaled = true;
        }
    }
    if std::process::Command::new("kill")
        .args(["-TERM", &pid_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        signaled = true;
    }

    for _ in 0..6 {
        if !is_pid_alive(pid) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(40));
    }

    if let Some(pg) = target_pgid {
        let pg_arg = format!("-{pg}");
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &pg_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = std::process::Command::new("kill")
        .args(["-KILL", &pid_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    signaled || !is_pid_alive(pid)
}

#[cfg(windows)]
fn terminate_pid_and_pgid_sync(pid: u32, _pgid: Option<u32>) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Clean up orphaned managed service processes left behind by a crashed owner (`A4`).
/// Always verifies `verify_pid_matches_record` before terminating any PID/PGID so unrelated
/// processes that reused a PID are never harmed. Returns the list of cleaned `service_id`s.
pub fn cleanup_orphan_services_for_project(project_root: &Path) -> Vec<String> {
    let pids_dir = project_root.join(PIDS_REL_DIR);
    let Ok(entries) = fs::read_dir(&pids_dir) else {
        return Vec::new();
    };
    let mut cleaned = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") || !path.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(rec) = serde_json::from_str::<ManagedProcessRecord>(&raw) else {
            continue;
        };
        if verify_pid_matches_record(&rec) {
            if terminate_pid_and_pgid_sync(rec.pid, rec.pgid) {
                cleaned.push(rec.service_id.clone());
            }
            let _ = fs::remove_file(&path);
        } else {
            // Stale or PID-reused record: NEVER signal the unrelated PID; just drop the stale file.
            let _ = fs::remove_file(&path);
        }
    }
    cleaned.sort();
    cleaned
}

/// Capture all managed PID records before project removal, including services no longer in the recipe.
pub fn project_pid_records(project_root: &Path) -> Result<Vec<ServicePidRecord>, EnvError> {
    let dir = project_root.join(PIDS_REL_DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    if !fs::canonicalize(&dir)?.starts_with(fs::canonicalize(project_root)?) {
        return Err(EnvError::Exec("PID 记录目录不在项目内".into()));
    }
    let mut records = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let id = path.file_stem().and_then(|stem| stem.to_str())
            .ok_or_else(|| EnvError::Exec("无法确认 PID 记录的服务标识".into()))?;
        validate_service_id(id)?;
        let record = entry.file_type()?.is_file()
            .then(|| read_pid_record(project_root, id))
            .flatten()
            .filter(|rec| rec.service_id == id)
            .ok_or_else(|| EnvError::Exec(format!("无法确认服务 `{id}` 的 PID 记录")))?;
        records.push(record);
    }
    Ok(records)
}

pub async fn stop_verified_project_processes(
    root: &Path,
    records: Vec<ServicePidRecord>,
) -> Result<(), EnvError> {
    for rec in records {
        if verify_pid_matches_record(&rec) {
            let snapshot = rec.clone();
            tokio::task::spawn_blocking(move || {
                if verify_pid_matches_record(&snapshot) {
                    terminate_pid_and_pgid_sync(snapshot.pid, snapshot.pgid);
                }
            }).await.map_err(|_| EnvError::Exec("无法等待本机进程停止".into()))?;
            for _ in 0..10 {
                if !verify_pid_matches_record(&rec) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            if verify_pid_matches_record(&rec) {
                return Err(EnvError::Exec(format!("服务 `{}` 仍在运行", rec.service_id)));
            }
        }
        fs::remove_file(root.join(PIDS_REL_DIR).join(format!("{}.json", rec.service_id)))?;
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn exec_family_matches_cmdline(exec_tok: &str, cmdline_lower: &str) -> bool {
    if exec_tok.is_empty() {
        return false;
    }
    if cmdline_lower.contains(exec_tok) {
        return true;
    }
    // macOS Python.framework / Homebrew execs `python3` / `python3.12` as `.../Python`
    if exec_tok.starts_with("python") && cmdline_lower.contains("python") {
        return true;
    }
    // `uv` / `mise` wrappers may exec into `python` or `node`
    if matches!(exec_tok, "uv" | "mise")
        && (cmdline_lower.contains("python") || cmdline_lower.contains("node"))
    {
        return true;
    }
    // Node package managers / aliases may exec into `node`
    if matches!(exec_tok, "node" | "nodejs" | "npm" | "pnpm" | "yarn")
        && cmdline_lower.contains("node")
    {
        return true;
    }
    if exec_tok.starts_with("php") && cmdline_lower.contains("php") {
        return true;
    }
    false
}

#[cfg(any(unix, test))]
fn cmdline_matches_managed_record(cmdline_lower: &str, rec: &ManagedProcessRecord) -> bool {
    let is_shell_wrapper = cmdline_lower.contains("sh -c ")
        || cmdline_lower.starts_with("sh -c")
        || cmdline_lower.contains("dash -c ")
        || cmdline_lower.contains("bash -c ");
    let has_start_marker = rec
        .os_start_marker
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let svc_lower = rec.service_id.to_ascii_lowercase();
    let matches_port_or_service = |port_opt: Option<&str>| -> bool {
        let port_hit = port_opt.is_some_and(|p| !p.is_empty() && cmdline_lower.contains(p));
        let svc_hit = !svc_lower.is_empty() && cmdline_lower.contains(&svc_lower);
        port_hit || svc_hit
    };

    if let Some(fp) = rec.command_fingerprint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let exec_tok = parse_fingerprint_field(fp, "exec")
            .unwrap_or(fp)
            .to_ascii_lowercase();
        let port_tok = parse_fingerprint_field(fp, "port")
            .map(ToString::to_string)
            .or_else(|| rec.port.map(|p| p.to_string()));

        if exec_family_matches_cmdline(&exec_tok, cmdline_lower) {
            if !has_start_marker && rec.port.is_some() {
                return matches_port_or_service(port_tok.as_deref());
            }
            return true;
        }
        if is_shell_wrapper && matches_port_or_service(port_tok.as_deref()) {
            return true;
        }
        return false;
    }

    // Legacy PID records without `command_fingerprint`: match only known managed shell/runtime tokens,
    // and when `os_start_marker` is absent with a known port, require `port` or `service_id` in cmdline.
    const MANAGED_TOKENS: &[&str] = &[
        "sh -c",
        "bash -c",
        "dash -c",
        "python",
        "uvicorn",
        "node",
        "npm",
        "pnpm",
        "uv ",
        "mise",
        "caddy",
        "ollama",
        "flutter",
        "gradle",
        "platformio",
        "arduino-cli",
        "sleep ",
    ];
    let port_str = rec.port.map(|p| p.to_string());
    if !has_start_marker && rec.port.is_some() {
        return matches_port_or_service(port_str.as_deref())
            && (MANAGED_TOKENS.iter().any(|t| cmdline_lower.contains(t))
                || port_str.as_deref().is_some_and(|p| cmdline_lower.contains(p)));
    }
    if MANAGED_TOKENS.iter().any(|t| cmdline_lower.contains(t)) {
        return true;
    }
    if let Some(port) = rec.port
        && cmdline_lower.contains(&port.to_string())
    {
        return true;
    }
    false
}

#[cfg(unix)]
fn unix_pgid_of(pid: u32) -> Option<u32> {
    let out = std::process::Command::new("ps")
        .args(["-o", "pgid=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().ok()
}

#[cfg(unix)]
fn is_unix_process_group_leader(pid: u32) -> bool {
    unix_pgid_of(pid).is_some_and(|pgid| pgid == pid)
}

/// Outcome of waiting for a child process with timeout and optional cancellation signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildWaitOutcome {
    Exited(std::process::ExitStatus),
    TimedOut,
    Cancelled,
}

/// Wait for a spawned child process with a hard timeout and optional `watch::Receiver<bool>` cancellation.
/// On timeout or cancellation, terminates the child's entire process group immediately.
pub async fn wait_child_with_cancel(
    child: &mut Child,
    timeout_dur: std::time::Duration,
    mut cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<ChildWaitOutcome, std::io::Error> {
    let child_pid = child.id();
    if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        if let Some(pid) = child_pid {
            kill_process_group_force(pid).await;
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Ok(ChildWaitOutcome::Cancelled);
    }

    let sleep = tokio::time::sleep(timeout_dur);
    tokio::pin!(sleep);

    tokio::select! {
        res = child.wait() => {
            res.map(ChildWaitOutcome::Exited)
        }
        _ = &mut sleep => {
            if let Some(pid) = child_pid {
                kill_process_group_force(pid).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            Ok(ChildWaitOutcome::TimedOut)
        }
        _ = async {
            match cancel_rx.as_mut() {
                Some(rx) => {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                }
                None => std::future::pending::<()>().await,
            }
        } => {
            if let Some(pid) = child_pid {
                kill_process_group_force(pid).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            Ok(ChildWaitOutcome::Cancelled)
        }
    }
}

/// Forcefully kill a spawned process group (Unix) or process tree (Windows).
/// On Unix, signals `-pid` when `pid` is its own process group leader OR when `pid` has already
/// exited (e.g. shell exited leaving background grandchildren in group `pid`) while never
/// signaling our own process group.
pub async fn kill_process_group_force(pid: u32) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    #[cfg(unix)]
    {
        let our_pgid = unix_pgid_of(std::process::id());
        let pg_leader = is_unix_process_group_leader(pid);
        let orphaned_group = !is_pid_alive(pid) && our_pgid != Some(pid);
        let pgid_target = format!("-{pid}");
        let pid_str = pid.to_string();
        let pg_ok = if (pg_leader || orphaned_group) && our_pgid != Some(pid) {
            let term = tokio::process::Command::new("kill")
                .args(["-TERM", "--", &pgid_target])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let kill = tokio::process::Command::new("kill")
                .args(["-KILL", "--", &pgid_target])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());
            term || kill
        } else {
            false
        };
        let p_ok = tokio::process::Command::new("kill")
            .args(["-KILL", &pid_str])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        pg_ok || p_ok
    }
    #[cfg(windows)]
    {
        tokio::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success())
    }
}

async fn terminate_pid(pid: u32) -> bool {
    if pid <= 1 || pid == std::process::id() {
        return false;
    }
    #[cfg(unix)]
    {
        let signal_pg = is_unix_process_group_leader(pid);
        let pgid_target = format!("-{pid}");
        let pid_str = pid.to_string();
        let pg_ok = if signal_pg {
            tokio::process::Command::new("kill")
                .args(["-TERM", "--", &pgid_target])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success())
        } else {
            false
        };
        let p_ok = tokio::process::Command::new("kill")
            .args(["-TERM", &pid_str])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());

        for _ in 0..6 {
            if !is_pid_alive(pid) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // Only signal process group `-pid` when `ps -p <pid> -o pgid=` equals `pid`.
        if signal_pg {
            let _ = tokio::process::Command::new("kill")
                .args(["-KILL", "--", &pgid_target])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
        let _ = tokio::process::Command::new("kill")
            .args(["-KILL", &pid_str])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;

        pg_ok || p_ok
    }
    #[cfg(windows)]
    {
        tokio::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_leading_and_chained_python3_tokens() {
        assert_eq!(
            rewrite_python3_token("python3 -m http.server 18310"),
            "python -m http.server 18310"
        );
        assert_eq!(
            rewrite_python3_token("cd api && python3 server.py --check"),
            "cd api && python server.py --check"
        );
        // Should not clobber identifiers that only happen to contain `python3`
        assert_eq!(
            rewrite_python3_token("echo mypython3_helper && uv run app.py"),
            "echo mypython3_helper && uv run app.py"
        );
    }

    #[tokio::test]
    async fn spawn_service_substitutes_port_placeholder_and_sets_port_env() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-pm-port-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        let pm = ProcessManager::new();
        let ctx = EnvContext {
            project_id: "proj_pm_port".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "svc".into(),
            label: "Port Placeholder Svc".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: Some(18999),
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let cmd = if cfg!(target_os = "windows") {
            "echo arg={{port}} env=%PORT%"
        } else {
            "echo \"arg={{port}} env=$PORT\""
        };
        let rec = pm.spawn_service(&ctx, &spec, cmd, Some(18999)).await.unwrap();
        assert_eq!(rec.port, Some(18999));

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let log = read_service_logs(&dir, "svc");
        assert!(
            log.excerpt.contains("arg=18999") && log.excerpt.contains("env=18999"),
            "unexpected log excerpt: {}",
            log.excerpt
        );

        let _ = pm.stop_service(&dir, "svc").await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn r17_unmatched_declared_python_returns_runtime_missing_in_validate_spawn_and_exec() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-r17-py-mismatch-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let host_bin = dir.join("host-bin");
        fs::create_dir_all(&host_bin).unwrap();

        let fake_py3 = host_bin.join("python3");
        fs::write(&fake_py3, "#!/bin/sh\necho \"Python 3.9.6\"\n").unwrap();
        fs::set_permissions(&fake_py3, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), host_bin.to_string_lossy().to_string());

        let mut runtimes = BTreeMap::new();
        runtimes.insert("python".to_string(), "3.12".to_string());

        // Direct validation check
        let err = validate_declared_runtimes_satisfiable_os(
            "python3 app.py",
            &scoped_env,
            &runtimes,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, EnvError::RuntimeMissing(ref msg) if msg.contains("3.12") && msg.contains("uv/mise")),
            "expected RuntimeMissing for mismatched host Python, got: {err:?}"
        );

        // Chained env assignment + python invocation is also caught
        assert!(matches!(
            validate_declared_runtimes_satisfiable_os(
                "FOO=1 python -m pytest",
                &scoped_env,
                &runtimes,
                false,
            ),
            Err(EnvError::RuntimeMissing(_))
        ));

        // Non-python commands still succeed even when python 3.12 is declared
        validate_declared_runtimes_satisfiable_os("echo ok", &scoped_env, &runtimes, false)
            .unwrap();

        // Both ProcessManager::spawn_service and run_shell_in_service fail explicitly
        let ctx = EnvContext {
            project_id: "proj_py_mismatch".into(),
            project_root: dir.clone(),
            scoped_env: scoped_env.clone(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "api".into(),
            label: "API".into(),
            provider: "uv".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: Some("python3 app.py".into()),
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: runtimes.clone(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let pm = ProcessManager::new();
        let spawn_err = pm
            .spawn_service(&ctx, &spec, "python3 app.py", None)
            .await
            .unwrap_err();
        assert!(
            matches!(spawn_err, EnvError::RuntimeMissing(_)),
            "expected RuntimeMissing from spawn_service, got: {spawn_err:?}"
        );

        let exec_err = crate::run_shell_in_service(&ctx, &spec, "python3 --version")
            .await
            .unwrap_err();
        assert!(
            matches!(exec_err, EnvError::RuntimeMissing(_)),
            "expected RuntimeMissing from run_shell_in_service, got: {exec_err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn r17_hanging_host_python_probe_times_out_within_two_and_half_seconds() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-r17-py-hang-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let host_bin = dir.join("host-bin");
        fs::create_dir_all(&host_bin).unwrap();

        let hanging_py3 = host_bin.join("python3");
        fs::write(&hanging_py3, "#!/bin/sh\nexec sleep 10\n").unwrap();
        fs::set_permissions(&hanging_py3, fs::Permissions::from_mode(0o755)).unwrap();

        let started = std::time::Instant::now();
        let ver = probe_host_python_version(&hanging_py3);
        let elapsed = started.elapsed();

        assert!(ver.is_none(), "hanging python3 must return None, got: {ver:?}");
        assert!(
            elapsed < std::time::Duration::from_millis(3000),
            "timed probe should finish near 2s (under 3s), took {:?}",
            elapsed
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(1900),
            "timed probe should wait up to ~2s before killing, took {:?}",
            elapsed
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_windows_service_launcher_handles_unbalanced_parentheses_verbatim() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-win-launcher-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let logs_dir = dir.join(".wpmmcc-dev/logs");

        let cmd1 = "echo ready)";
        let p1 = build_windows_service_launcher(&logs_dir, "api-1", cmd1).unwrap();
        assert_eq!(p1, logs_dir.join("svc-api-1-launch.cmd"));
        assert_eq!(
            fs::read_to_string(&p1).unwrap(),
            "@echo off\r\necho ready)\r\n"
        );

        let cmd2 = "python -c \"print('ready)')\"";
        let p2 = build_windows_service_launcher(&logs_dir, "py_svc", cmd2).unwrap();
        assert_eq!(p2, logs_dir.join("svc-py_svc-launch.cmd"));
        assert_eq!(
            fs::read_to_string(&p2).unwrap(),
            "@echo off\r\npython -c \"print('ready)')\"\r\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn escape_cmd_batch_percent_preserves_known_env_vars_and_doubles_literal_percents() {
        let mut env_keys = BTreeSet::new();
        env_keys.insert("PORT".to_string());
        env_keys.insert("WPMMCC_PORT_API".to_string());

        assert_eq!(
            escape_cmd_batch_percent("python -c \"print('%d' % 5)\"", &env_keys),
            "python -c \"print('%%d' %% 5)\""
        );
        assert_eq!(
            escape_cmd_batch_percent("curl http://127.0.0.1:%PORT%/a%20b", &env_keys),
            "curl http://127.0.0.1:%PORT%/a%%20b"
        );
        assert_eq!(
            escape_cmd_batch_percent("echo %PORT% %UNKNOWN_NONEXISTENT_VAR_999%", &env_keys),
            "echo %PORT% %%UNKNOWN_NONEXISTENT_VAR_999%%"
        );

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-win-esc-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let launcher = build_windows_service_launcher_with_env(
            &dir,
            "api",
            "python -c \"print('%d' % 5)\" --port %PORT%",
            &env_keys,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(launcher).unwrap(),
            "@echo off\r\npython -c \"print('%%d' %% 5)\" --port %PORT%\r\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn shell_exec_prefix_fingerprints_the_replacement_executable() {
        let command = "exec ./ParcelCounter.app/Contents/MacOS/ParcelCounter";
        assert_eq!(extract_exec_token(command), "parcelcounter");
        let rec = ManagedProcessRecord {
            service_id: "counter".to_string(),
            pid: 4242,
            pgid: Some(4242),
            port: Some(18102),
            started_at: Utc::now().to_rfc3339(),
            log_path: String::new(),
            command_fingerprint: Some(build_command_fingerprint("counter", command, Some(18102))),
            os_start_marker: Some("12345".to_string()),
        };
        assert!(cmdline_matches_managed_record(
            "./parcelcounter.app/contents/macos/parcelcounter",
            &rec,
        ));
        assert!(!cmdline_matches_managed_record(
            "/usr/bin/another-app",
            &rec
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn e1_stale_pid_file_does_not_kill_unrelated_reused_process() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-e1-stale-pid-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let pids_dir = dir.join(PIDS_REL_DIR);
        fs::create_dir_all(&pids_dir).unwrap();

        // Spawn an unrelated dummy process (`tail -f /dev/null`) that does NOT match a `python3` service.
        let mut unrelated = tokio::process::Command::new("tail")
            .args(["-f", "/dev/null"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let unrelated_pid = unrelated.id().unwrap();
        assert!(is_pid_alive(unrelated_pid));

        let stale_rec = ManagedProcessRecord {
            service_id: "api".to_string(),
            pid: unrelated_pid,
            pgid: None,
            port: Some(18912),
            started_at: Utc::now().to_rfc3339(),
            log_path: String::new(),
            command_fingerprint: Some("exec=python3|svc=api|port=18912".to_string()),
            os_start_marker: None,
        };
        let pid_file = pids_dir.join("api.json");
        fs::write(&pid_file, serde_json::to_string_pretty(&stale_rec).unwrap()).unwrap();

        // A fresh ProcessManager (simulating app restart) must NOT kill the unrelated process!
        let fresh_pm = ProcessManager::new();
        let stopped = fresh_pm.stop_service(&dir, "api").await.unwrap();
        assert!(!stopped, "must not claim unrelated process was killed");
        assert!(!pid_file.exists(), "stale PID file must be removed");
        assert!(
            is_pid_alive(unrelated_pid),
            "unrelated process MUST remain alive after stale PID cleanup"
        );

        // Verify macOS Python.framework argv[0] (`.../Python -m http.server 18912`) matches `exec=python3`
        assert!(cmdline_matches_managed_record(
            "/usr/local/cellar/python@3.15/3.15.2/frameworks/python.framework/versions/3.15/resources/python.app/contents/macos/python -m http.server 18912",
            &stale_rec,
        ));
        // N-16: Legacy record without `os_start_marker` MUST NOT match an unrelated Python process on a different port!
        assert!(!cmdline_matches_managed_record(
            "/usr/local/cellar/python@3.15/3.15.2/frameworks/python.framework/versions/3.15/resources/python.app/contents/macos/python -m http.server 18100",
            &stale_rec,
        ));
        assert!(!cmdline_matches_managed_record(
            "/applications/visual studio code.app/contents/macos/electron",
            &stale_rec,
        ));

        let _ = unrelated.kill().await;
        let _ = unrelated.wait().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn n16_os_start_marker_rejects_mismatched_start_time_and_matches_live_service() {
        let mut child = tokio::process::Command::new("sleep")
            .arg("15")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let real_marker = capture_pid_start_marker(pid).expect("must capture Unix lstart marker");

        let matching_rec = ManagedProcessRecord {
            service_id: "worker".to_string(),
            pid,
            pgid: Some(pid),
            port: Some(18950),
            started_at: Utc::now().to_rfc3339(),
            log_path: String::new(),
            command_fingerprint: Some("exec=sleep|svc=worker|port=18950".to_string()),
            os_start_marker: Some(real_marker.clone()),
        };
        assert!(verify_pid_matches_record(&matching_rec));

        // Mismatched OS start marker MUST reject even when PID & cmdline match (PID reuse defense).
        let reused_rec = ManagedProcessRecord {
            os_start_marker: Some("Mon Jan  1 00:00:01 2001".to_string()),
            ..matching_rec.clone()
        };
        assert!(!verify_pid_matches_record(&reused_rec));

        // Legacy record (no os_start_marker) with port must require port or service_id in cmdline.
        let legacy_no_port_match = ManagedProcessRecord {
            os_start_marker: None,
            ..matching_rec
        };
        assert!(!cmdline_matches_managed_record("sleep 15", &legacy_no_port_match));
        assert!(cmdline_matches_managed_record(
            "python3 worker.py --port 18950",
            &ManagedProcessRecord {
                command_fingerprint: Some("exec=python3|svc=worker|port=18950".to_string()),
                ..legacy_no_port_match.clone()
            }
        ));
        assert!(!cmdline_matches_managed_record(
            "python3 unrelated_script.py",
            &ManagedProcessRecord {
                command_fingerprint: Some("exec=python3|svc=worker|port=18950".to_string()),
                ..legacy_no_port_match
            }
        ));

        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    #[test]
    fn n16_windows_image_verification_rejects_unrelated_allowlist_images() {
        let rec = ManagedProcessRecord {
            service_id: "api".to_string(),
            pid: 4242,
            pgid: None,
            port: Some(8080),
            started_at: Utc::now().to_rfc3339(),
            log_path: String::new(),
            command_fingerprint: Some("exec=python3|svc=api|port=8080".to_string()),
            os_start_marker: Some("638000000000000000".to_string()),
        };
        assert!(windows_image_matches_record("cmd.exe", &rec));
        assert!(windows_image_matches_record("python3.exe", &rec));
        assert!(
            !windows_image_matches_record("node.exe", &rec),
            "unrelated node.exe must NOT match a python3 service record"
        );
        assert!(
            !windows_image_matches_record("powershell.exe", &rec),
            "unrelated powershell.exe must NOT match a python3 service record"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a01_wait_child_with_cancel_terminates_process_group_immediately() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-pm-cancel-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("grandchild.pid");

        let mut cmd = shell_command(&format!(
            "sleep 30 & echo $! > '{}' ; wait",
            pid_file.display()
        ));
        cmd.process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = cmd.spawn().unwrap();
        for _ in 0..40 {
            if pid_file.is_file() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        let (tx, rx) = tokio::sync::watch::channel(false);
        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            let _ = tx.send(true);
        });

        let outcome = wait_child_with_cancel(&mut child, std::time::Duration::from_secs(30), Some(rx))
            .await
            .unwrap();
        assert_eq!(outcome, ChildWaitOutcome::Cancelled);
        cancel_task.await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        if let Ok(pid_str) = fs::read_to_string(&pid_file)
            && let Ok(gpid) = pid_str.trim().parse::<u32>()
        {
            assert!(
                !is_pid_alive(gpid),
                "grandchild PID {gpid} must be terminated on cancellation"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a3_project_process_env_filters_internal_wpmmcc_vars_and_keeps_contract_vars() {
        let mut scoped = BTreeMap::new();
        scoped.insert("WPMMCC_SERVICE_ID".into(), "api".into());
        scoped.insert("WPMMCC_PORT".into(), "18080".into());
        scoped.insert("WPMMCC_PORT_API".into(), "18080".into());
        scoped.insert("WPMMCC_RUNTIMES_DIR".into(), "/tmp/rt".into());
        scoped.insert("WPMMCC_BIN_DIR".into(), "/tmp/bin".into());
        scoped.insert("WPMMCC_RUN_INPUT_0".into(), "hello".into());
        scoped.insert("DATABASE_URL".into(), "postgres://localhost/app".into());
        // Forbidden internal platform secrets must be stripped!
        scoped.insert("WPMMCC_OWNER_TOKEN".into(), "owner-secret".into());
        scoped.insert("WPMMCC_UI_BRIDGE_TOKEN".into(), "ui-secret".into());
        scoped.insert("WPMMCC_INTERNAL_HMAC_SECRET".into(), "hmac-secret".into());
        scoped.insert("WPMMCC_SECRET_BACKEND".into(), "file".into());
        scoped.insert("__WPMMCC_UI_BRIDGE__".into(), "secret".into());

        let projected = project_process_env(&scoped);
        assert_eq!(projected.get("WPMMCC_SERVICE_ID").map(String::as_str), Some("api"));
        assert_eq!(projected.get("WPMMCC_PORT").map(String::as_str), Some("18080"));
        assert_eq!(projected.get("WPMMCC_PORT_API").map(String::as_str), Some("18080"));
        assert_eq!(projected.get("WPMMCC_RUNTIMES_DIR").map(String::as_str), Some("/tmp/rt"));
        assert_eq!(projected.get("WPMMCC_BIN_DIR").map(String::as_str), Some("/tmp/bin"));
        assert_eq!(projected.get("WPMMCC_RUN_INPUT_0").map(String::as_str), Some("hello"));
        assert_eq!(projected.get("DATABASE_URL").map(String::as_str), Some("postgres://localhost/app"));

        assert!(!projected.contains_key("WPMMCC_OWNER_TOKEN"));
        assert!(!projected.contains_key("WPMMCC_UI_BRIDGE_TOKEN"));
        assert!(!projected.contains_key("WPMMCC_INTERNAL_HMAC_SECRET"));
        assert!(!projected.contains_key("WPMMCC_SECRET_BACKEND"));
        assert!(!projected.contains_key("__WPMMCC_UI_BRIDGE__"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn k10_pid_write_failure_rolls_back_and_kills_spawned_child() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-k10-rollback-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let pids_dir = dir.join(PIDS_REL_DIR);
        // Place a DIRECTORY at `pids/svc.json` so atomic rename fails with EISDIR AFTER spawn!
        fs::create_dir_all(pids_dir.join("svc.json")).unwrap();
        let marker_pid = dir.join("spawned.pid");

        let pm = ProcessManager::new();
        let ctx = EnvContext {
            project_id: "proj_k10".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "svc".into(),
            label: "Rollback Svc".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let cmd = format!("echo $$ > '{}'; exec sleep 30", marker_pid.display());
        let err = pm.spawn_service(&ctx, &spec, &cmd, None).await.unwrap_err();
        assert!(matches!(err, EnvError::Io(_)), "expected IO error on PID write failure, got {err:?}");

        // Wait briefly and verify zero `.tmp` leftovers and that the spawned child is DEAD (not leaked)!
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        if let Ok(raw_pid) = fs::read_to_string(&marker_pid)
            && let Ok(pid) = raw_pid.trim().parse::<u32>()
        {
            assert!(
                !is_pid_alive(pid),
                "K10 rollback MUST kill spawned child PID {pid} when PID file write fails"
            );
        }
        let leftovers: Vec<String> = fs::read_dir(&pids_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a4_cleanup_orphan_services_kills_verified_pgid_and_spares_unrelated_reused_pid() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-a4-orphan-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. Spawn a real managed service (populates `pgid` + `os_start_marker` + `command_fingerprint`),
        //    then drop `ProcessManager` without calling `stop_service` to simulate owner crash!
        let orphan_pid;
        {
            let pm = ProcessManager::new();
            let ctx = EnvContext {
                project_id: "proj_a4".into(),
                project_root: dir.clone(),
                scoped_env: BTreeMap::new(),
                allocated_ports: BTreeMap::new(),
                explicit_env_keys: BTreeSet::new(),
            };
            let spec = ServiceSpec {
                id: "orphan-api".into(),
                label: "Orphan API".into(),
                provider: "mise".into(),
                workdir: ".".into(),
                prepare_cmd: None,
                start_cmd: None,
                health_url: None,
                compose_file: None,
                models: vec![],
                optional: false,
                port: Some(18977),
                runtimes: BTreeMap::new(),
                exec_allowlist: Vec::new(),
                compose_service: None,
                extensions: BTreeMap::new(),
                extra_unknown_fields: BTreeMap::new(),
            };
            let rec = pm
                .spawn_service(&ctx, &spec, "sleep 30", Some(18977))
                .await
                .unwrap();
            assert_eq!(rec.pgid, Some(rec.pid));
            orphan_pid = rec.pid;
        }
        assert!(is_pid_alive(orphan_pid));

        // 2. Also plant a stale PID record pointing to an UNRELATED process (`tail -f /dev/null`)!
        let mut unrelated = tokio::process::Command::new("tail")
            .args(["-f", "/dev/null"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let unrelated_pid = unrelated.id().unwrap();
        let stale_rec = ManagedProcessRecord {
            service_id: "stale-reused".into(),
            pid: unrelated_pid,
            pgid: Some(unrelated_pid),
            port: Some(18978),
            started_at: Utc::now().to_rfc3339(),
            log_path: String::new(),
            command_fingerprint: Some("exec=python3|svc=stale-reused|port=18978".into()),
            os_start_marker: Some("1".into()),
        };
        fs::write(
            dir.join(PIDS_REL_DIR).join("stale-reused.json"),
            serde_json::to_string_pretty(&stale_rec).unwrap(),
        )
        .unwrap();

        let cleaned = cleanup_orphan_services_for_project(&dir);
        assert_eq!(cleaned, vec!["orphan-api".to_string()]);
        assert!(!is_pid_alive(orphan_pid), "verified orphan must be terminated");
        assert!(
            is_pid_alive(unrelated_pid),
            "unrelated reused PID MUST remain alive after orphan cleanup"
        );
        assert!(!dir.join(PIDS_REL_DIR).join("orphan-api.json").exists());
        assert!(!dir.join(PIDS_REL_DIR).join("stale-reused.json").exists());

        let _ = unrelated.kill().await;
        let _ = unrelated.wait().await;
        let _ = fs::remove_dir_all(&dir);
    }
}
