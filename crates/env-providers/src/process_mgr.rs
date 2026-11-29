//! Managed child service process lifecycle, PID registry, and secret-redacted log reader.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::process::Child;
use tokio::sync::Mutex;

use crate::{CompressedLog, EnvContext, EnvError, ServiceSpec, compress_build_log};

const PIDS_REL_DIR: &str = ".wpmmcc-dev/pids";
const LOGS_REL_DIR: &str = ".wpmmcc-dev/logs";

/// Persistent record of a started background service process under `.wpmmcc-dev/pids/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedProcessRecord {
    pub service_id: String,
    pub pid: u32,
    pub port: Option<u32>,
    pub started_at: String,
    pub log_path: String,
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
        let log_out = File::create(&log_path)?;
        let log_err = log_out.try_clone()?;

        let mut cmd = shell_command(start_cmd);
        cmd.current_dir(&workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .kill_on_drop(false);

        for (k, v) in &ctx.scoped_env {
            cmd.env(k, v);
        }
        if let Some(port) = allocated_port {
            cmd.env("PORT", port.to_string());
        }

        let child = cmd
            .spawn()
            .map_err(|e| EnvError::Exec(format!("启动服务 `{}` 失败: {e}", spec.id)))?;
        let pid = child.id().unwrap_or(0);

        let rec = ManagedProcessRecord {
            service_id: spec.id.clone(),
            pid,
            port: allocated_port,
            started_at: Utc::now().to_rfc3339(),
            log_path: log_path.to_string_lossy().to_string(),
        };

        let pid_file = pids_dir.join(format!("{}.json", spec.id));
        let json = serde_json::to_string_pretty(&rec)
            .map_err(|e| EnvError::Exec(format!("序列化 PID 记录失败: {e}")))?;
        fs::write(&pid_file, json + "\n")?;

        let key = process_key(&ctx.project_id, &spec.id);
        self.children.lock().await.insert(key, child);

        Ok(rec)
    }

    /// Stop a managed service cleanly (via live handle or persisted PID) and remove its PID file.
    pub async fn stop_service(&self, project_root: &Path, service_id: &str) -> Result<bool, EnvError> {
        validate_service_id(service_id)?;

        let mut stopped = false;
        let matching_keys: Vec<String> = {
            let guard = self.children.lock().await;
            guard
                .keys()
                .filter(|k| k.ends_with(&format!(":{service_id}")))
                .cloned()
                .collect()
        };

        for k in matching_keys {
            if let Some(mut child) = self.children.lock().await.remove(&k) {
                let _ = child.kill().await;
                let _ = child.wait().await;
                stopped = true;
            }
        }

        let pid_file = project_root.join(PIDS_REL_DIR).join(format!("{service_id}.json"));
        if pid_file.is_file() {
            if let Some(rec) = read_pid_record(project_root, service_id)
                && !stopped
                && rec.pid > 0
            {
                stopped = terminate_pid(rec.pid).await;
            }
            let _ = fs::remove_file(&pid_file);
        }

        Ok(stopped)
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

pub(crate) fn shell_command(command: &str) -> tokio::process::Command {
    if cfg!(target_os = "windows") {
        let mut c = tokio::process::Command::new("cmd");
        c.args(["/C", command]);
        c
    } else {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", command]);
        c
    }
}

pub(crate) fn resolve_workdir_in_project(
    project_root: &Path,
    rel_workdir: &str,
) -> Result<PathBuf, EnvError> {
    let canonical_root = fs::canonicalize(project_root)
        .map_err(|e| EnvError::Exec(format!("无法解析项目根目录: {e}")))?;
    let candidate = canonical_root.join(rel_workdir);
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

fn process_key(project_id: &str, service_id: &str) -> String {
    format!("{project_id}:{service_id}")
}

async fn terminate_pid(pid: u32) -> bool {
    #[cfg(unix)]
    {
        tokio::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success())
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
