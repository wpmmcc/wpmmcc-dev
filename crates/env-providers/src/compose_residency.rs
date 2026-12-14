use std::{
    collections::BTreeMap,
    env,
    fs::{self, File, OpenOptions, TryLockError},
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{io::AsyncWriteExt, process::Command};

use super::{EnvError, compose_isolation::capture};

const MIB: u64 = 1 << 20;
const CORE: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Capacity {
    memory: u64,
    cpu: u64,
}

impl Capacity {
    fn add(self, rhs: Self) -> Option<Self> {
        Some(Self {
            memory: self.memory.checked_add(rhs.memory)?,
            cpu: self.cpu.checked_add(rhs.cpu)?,
        })
    }

    fn times(self, replicas: u64) -> Option<Self> {
        Some(Self {
            memory: self.memory.checked_mul(replicas)?,
            cpu: self.cpu.checked_mul(replicas)?,
        })
    }

    fn max(self, rhs: Self) -> Self {
        Self {
            memory: self.memory.max(rhs.memory),
            cpu: self.cpu.max(rhs.cpu),
        }
    }

    fn fits(self, cap: Self) -> bool {
        self.memory <= cap.memory && self.cpu <= cap.cpu
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    schema_version: String,
    memory_mib: u32,
    cpu_millis: u32,
}

pub(super) struct Policy {
    directory: PathBuf,
    cap: Capacity,
}

fn bad_policy() -> EnvError {
    EnvError::Recipe("无效的 ~/.wpmmcc-host/docker-residency.json 或预算状态路径".into())
}

fn inventory_unavailable() -> EnvError {
    EnvError::Unavailable("无法确认本机 Docker 和已登记容器的常驻用量，未启动新服务".into())
}

impl Policy {
    pub(super) fn load() -> Result<Option<Self>, EnvError> {
        let Some(home) = dirs::home_dir() else {
            return Ok(None);
        };
        let directory = home.join(".wpmmcc-host");
        match fs::symlink_metadata(&directory) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => return Err(bad_policy()),
        }
        let path = directory.join("docker-residency.json");
        match fs::symlink_metadata(&path) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.file_type().is_file() && meta.len() <= 4096 => {}
            _ => return Err(bad_policy()),
        }
        let mut data = Vec::new();
        File::open(path)
            .and_then(|file| file.take(4097).read_to_end(&mut data))
            .map_err(|_| bad_policy())?;
        if data.len() > 4096 {
            return Err(bad_policy());
        }
        let settings: Settings = serde_json::from_slice(&data).map_err(|_| bad_policy())?;
        if settings.schema_version != "1.0" || settings.memory_mib == 0 || settings.cpu_millis == 0
        {
            return Err(bad_policy());
        }
        Ok(Some(Self {
            directory,
            cap: Capacity {
                memory: u64::from(settings.memory_mib) * MIB,
                cpu: u64::from(settings.cpu_millis) * (CORE / 1000),
            },
        }))
    }

    pub(super) async fn enter(self, bin: &Path) -> Result<Admission, EnvError> {
        let daemon = Docker::local(bin).await?;
        // Engine ID, not socket spelling or context name, coalesces aliases to one pool.
        let info: EngineInfo =
            serde_json::from_str(&daemon.query(&["info", "--format", "{{json .}}"]).await?)
                .map_err(|_| inventory_unavailable())?;
        if info.id.is_empty() || info.id.len() > 128 || info.os_type != "linux" {
            return Err(inventory_unavailable());
        }
        let engine_cap = Capacity {
            memory: info.mem_total,
            cpu: info
                .cpus
                .checked_mul(CORE)
                .ok_or_else(inventory_unavailable)?,
        };
        if !self.cap.fits(engine_cap) {
            return Err(bad_policy());
        }
        let stem = format!("docker-residency-{:x}", Sha256::digest(info.id.as_bytes()));
        let lock = lock(&self.directory.join(format!("{stem}.lock")))?;
        let pending = self.directory.join(format!("{stem}.pending"));
        match fs::symlink_metadata(&pending) {
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Ok(_) => return Err(EnvError::ResourceBusy(
                "上一次 Docker 启动未能确认结束；请核对容器和启动进程后再清除该引擎的 .pending 标记".into()
            )),
            Err(_) => return Err(bad_policy()),
        }
        Ok(Admission {
            daemon,
            _lock: lock,
            pending,
            cap: self.cap,
        })
    }
}

#[derive(Deserialize)]
struct EngineInfo {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "OSType")]
    os_type: String,
    #[serde(rename = "MemTotal")]
    mem_total: u64,
    #[serde(rename = "NCPU")]
    cpus: u64,
}

fn private_file(path: &Path, create_new: bool) -> Result<File, EnvError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    if create_new {
        options.create_new(true);
    } else {
        options.create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|_| bad_policy())
}

fn lock(path: &Path) -> Result<File, EnvError> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Ok(meta) if meta.file_type().is_file() => {}
        _ => return Err(bad_policy()),
    }
    let file = private_file(path, false)?;
    let meta = file.metadata().map_err(|_| bad_policy())?;
    let name = fs::symlink_metadata(path).map_err(|_| bad_policy())?;
    if !meta.is_file() || !name.file_type().is_file() {
        return Err(bad_policy());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 || meta.dev() != name.dev() || meta.ino() != name.ino() {
            return Err(bad_policy());
        }
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(EnvError::ResourceBusy(
            "此 Docker 引擎正在启动另一个项目".into(),
        )),
        Err(TryLockError::Error(_)) => Err(bad_policy()),
    }
}

struct Docker {
    bin: PathBuf,
    host: String,
}

impl Docker {
    async fn local(bin: &Path) -> Result<Self, EnvError> {
        let context = env::var("DOCKER_CONTEXT").ok().filter(|s| !s.is_empty());
        let override_host = env::var("DOCKER_HOST").ok().filter(|s| !s.is_empty());
        let host = match (context, override_host) {
            (None, Some(host)) => host,
            (context, _) => {
                let mut command = Command::new(bin);
                command.args([
                    "context",
                    "inspect",
                    "--format",
                    "{{.Endpoints.docker.Host}}",
                ]);
                if let Some(name) = context {
                    command.arg("--").arg(name);
                }
                let bytes = capture(command, 4096, 8)
                    .await
                    .ok_or_else(inventory_unavailable)?;
                String::from_utf8(bytes)
                    .map_err(|_| inventory_unavailable())?
                    .trim()
                    .into()
            }
        };
        if !(host.starts_with("unix:///") || host.starts_with("npipe:////./pipe/"))
            || host.chars().any(char::is_control)
        {
            return Err(inventory_unavailable());
        }
        Ok(Self {
            bin: bin.into(),
            host,
        })
    }

    fn pin(&self, command: &mut Command) {
        for key in [
            "DOCKER_CONTEXT",
            "DOCKER_TLS",
            "DOCKER_TLS_VERIFY",
            "DOCKER_CERT_PATH",
            "DOCKER_CONFIG",
        ] {
            command.env_remove(key);
        }
        command.env("DOCKER_HOST", &self.host);
    }

    async fn query(&self, args: &[&str]) -> Result<String, EnvError> {
        let mut command = Command::new(&self.bin);
        self.pin(&mut command);
        command.args(args);
        let raw = capture(command, 1024 * 1024, 10)
            .await
            .ok_or_else(inventory_unavailable)?;
        String::from_utf8(raw).map_err(|_| inventory_unavailable())
    }
}

pub(super) struct Admission {
    daemon: Docker,
    _lock: File,
    pending: PathBuf,
    cap: Capacity,
}

impl Admission {
    pub(super) fn pin(&self, command: &mut Command) {
        self.daemon.pin(command);
    }

    pub(super) async fn check(&self, model: &Value, project: &str) -> Result<(), EnvError> {
        // Include inactive profiles and dependencies as a conservative per-file reservation.
        let mut wanted = demand(model).ok_or_else(|| EnvError::Recipe(
            "Docker 常驻预算要求 Compose 服务使用镜像及明确的正数 mem_limit / cpus（或等价 deploy 限额）".into()
        ))?;
        let listed = self.daemon.query(&[
            "container", "ls", "--all", "--no-trunc", "--filter", "label=com.docker.compose.project",
            "--format", r#"{{.ID}} {{.Label "com.docker.compose.project"}} {{.Label "com.docker.compose.service"}}"#,
        ]).await?;
        let mut own: BTreeMap<&str, Capacity> = BTreeMap::new();
        let mut total = Capacity::default();
        for line in listed.lines() {
            let mut fields = line.split_ascii_whitespace();
            let id = fields.next().ok_or_else(inventory_unavailable)?;
            let name = fields.next().ok_or_else(inventory_unavailable)?;
            if !name.starts_with("wpmmcc-") {
                continue;
            }
            let service = fields.next().ok_or_else(inventory_unavailable)?;
            if fields.next().is_some()
                || id.len() != 64
                || !id.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(inventory_unavailable());
            }
            let raw = self
                .daemon
                .query(&[
                    "container",
                    "inspect",
                    "--format",
                    "{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}",
                    id,
                ])
                .await?;
            let mut fields = raw.split_ascii_whitespace().map(str::parse::<u64>);
            let (Some(Ok(memory)), Some(Ok(cpu)), None) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(inventory_unavailable());
            };
            if memory == 0 || cpu == 0 {
                return Err(EnvError::ResourceBusy(
                    "此 Docker 引擎上存在无明确内存和 CPU 硬限额的 wpmmcc 容器；请先停止旧项目"
                        .into(),
                ));
            }
            let live = Capacity { memory, cpu };
            if name == project && wanted.contains_key(service) {
                let entry = own.entry(service).or_default();
                *entry = entry.add(live).ok_or_else(inventory_unavailable)?;
            } else {
                total = total.add(live).ok_or_else(inventory_unavailable)?;
            }
        }
        for (service, actual) in own {
            let requested = wanted.get_mut(service).ok_or_else(inventory_unavailable)?;
            *requested = requested.max(actual);
        }
        for requested in wanted.into_values() {
            total = total.add(requested).ok_or_else(inventory_unavailable)?;
        }
        if total.fits(self.cap) {
            Ok(())
        } else {
            Err(EnvError::ResourceBusy(format!(
                "Docker 常驻预算不足：需要 {} MiB / {} mCPU，配置上限 {} MiB / {} mCPU",
                total.memory.div_ceil(MIB),
                total.cpu.div_ceil(CORE / 1000),
                self.cap.memory / MIB,
                self.cap.cpu / (CORE / 1000)
            )))
        }
    }

    pub(super) async fn launch(
        &self,
        mut command: Command,
        model: Value,
    ) -> Result<Output, EnvError> {
        // `compose config` already emits interpolation-safe dollar escapes.
        let input = serde_json::to_vec(&model).map_err(|_| inventory_unavailable())?;
        private_file(&self.pending, true)?
            .sync_all()
            .map_err(|_| bad_policy())?;
        command
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                fs::remove_file(&self.pending).map_err(|_| bad_policy())?;
                return Err(err.into());
            }
        };
        let mut stdin = child.stdin.take().ok_or_else(inventory_unavailable)?;
        let output = tokio::time::timeout(Duration::from_secs(240), async {
            let (sent, output) = tokio::join!(
                async move { stdin.write_all(&input).await },
                child.wait_with_output()
            );
            sent?;
            output
        })
        .await
        .map_err(|_| inventory_unavailable())??;
        // If the Owner dies or the transaction times out, keep the marker fail-closed.
        fs::remove_file(&self.pending).map_err(|_| bad_policy())?;
        Ok(output)
    }
}

/// RUN-02: non-budget compose `up` feeds the already-validated model on stdin (`-f -`).
pub(super) async fn launch_validated_model_stdin(
    mut command: Command,
    model: Value,
    timeout_secs: u64,
) -> Result<Output, EnvError> {
    let input = serde_json::to_vec(&model).map_err(|_| {
        EnvError::Exec("无法序列化已校验的 Compose 模型（RUN-02 stdin）".into())
    })?;
    command
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| EnvError::Exec(format!("启动 Compose（stdin 模型）失败: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| EnvError::Exec("Compose stdin 不可用（RUN-02）".into()))?;
    tokio::time::timeout(Duration::from_secs(timeout_secs), async {
        let (sent, output) = tokio::join!(
            async move { stdin.write_all(&input).await },
            child.wait_with_output()
        );
        sent.map_err(|e| EnvError::Exec(format!("写入已校验 Compose 模型失败: {e}")))?;
        output.map_err(|e| EnvError::Exec(format!("等待 Compose 退出失败: {e}")))
    })
    .await
    .map_err(|_| EnvError::Exec(format!("Compose 命令超时 ({timeout_secs}s)")))?
}

fn decimal_cores(raw: &Value) -> Option<u64> {
    let repr = raw.to_string();
    let text = raw.as_str().unwrap_or(&repr);
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 9
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole = whole.parse::<u64>().ok()?.checked_mul(CORE)?;
    let fraction = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u64>().ok()? * 10_u64.pow(9 - fraction.len() as u32)
    };
    whole.checked_add(fraction)
}

fn normalized_limit(
    service: &Value,
    main: &str,
    deploy: &str,
    parse: impl Fn(&Value) -> Option<u64>,
) -> Option<u64> {
    let limit = service
        .pointer("/deploy/resources/limits")
        .and_then(|v| v.get(deploy));
    match (service.get(main), limit) {
        (Some(a), Some(b)) if parse(a)? == parse(b)? => parse(a),
        (Some(a), None) | (None, Some(a)) => parse(a),
        _ => None,
    }
    .filter(|value| *value > 0)
}

fn demand(model: &Value) -> Option<BTreeMap<&str, Capacity>> {
    model["services"]
        .as_object()?
        .iter()
        .map(|(name, service)| {
            if service.get("build").is_some()
                || !service["image"].as_str().is_some_and(|s| !s.is_empty())
                || service.get("cpu_quota").is_some()
                || service.get("cpu_period").is_some()
                || service
                    .pointer("/deploy/mode")
                    .is_some_and(|v| v.as_str() != Some("replicated"))
            {
                return None;
            }
            let size = Capacity {
                memory: normalized_limit(service, "mem_limit", "memory", |v| {
                    v.as_u64().or_else(|| v.as_str()?.parse().ok())
                })?,
                cpu: normalized_limit(service, "cpus", "cpus", decimal_cores)?,
            };
            let scale = service.get("scale");
            let replicas = service.pointer("/deploy/replicas");
            let count = match (scale, replicas) {
                (None, None) => 1,
                (Some(a), Some(b)) if a.as_u64()? == b.as_u64()? => a.as_u64()?,
                (Some(a), None) | (None, Some(a)) => a.as_u64()?,
                _ => return None,
            };
            Some((name.as_str(), size.times(count)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn computes_explicit_cap_times_replicas() {
        let model = json!({"services": {
            "web": {"image": "fixture", "mem_limit": "67108864", "cpus": 0.375, "scale": 2},
            "db": {"image": "fixture", "deploy":{"replicas": 1, "resources": {
                "limits":{"memory":"134217728","cpus":"0.5"}
            }}}
        }});
        let result = demand(&model).unwrap();
        assert_eq!(
            result["web"],
            Capacity {
                memory: 128 * MIB,
                cpu: 750_000_000
            }
        );
        assert_eq!(
            result["db"],
            Capacity {
                memory: 128 * MIB,
                cpu: 500_000_000
            }
        );
    }

    #[test]
    fn rejects_unlimited_conflicting_and_overflowing_shapes() {
        for service in [
            json!({"image":"fixture", "cpus":1}),
            json!({"image":"fixture", "cpus":0, "mem_limit":64}),
            json!({"image":"fixture", "cpus":0.5, "mem_limit":64, "scale":2, "deploy":{"replicas":1}}),
            json!({"image":"fixture", "cpus":0.5, "mem_limit":64, "deploy":{"resources":{"limits":{"memory":"32"}}}}),
            json!({"image":"fixture", "cpus":1, "mem_limit":u64::MAX, "scale":2}),
            json!({"image":"fixture", "cpus":1, "mem_limit":64, "build":"."}),
        ] {
            assert!(demand(&json!({"services":{"svc":service}})).is_none());
        }
    }
}
