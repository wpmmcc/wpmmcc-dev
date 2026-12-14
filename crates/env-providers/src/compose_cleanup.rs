use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use serde::Deserialize;
use wpmmcc_protocol::{DockerImageInfo, DockerImagesListReport, DockerImagesPruneReport};

use super::{
    EnvContext, EnvError, compress_build_log, detect_binary, detect_binary_in_path,
    project_process_env,
};

const PROJECT_LABEL: &str = "com.docker.compose.project";

/// Operate on resources reported by the engine, not a potentially edited/removed Compose file.
pub struct ComposeCleanup {
    engine: &'static str,
    bin: PathBuf,
    env: std::collections::BTreeMap<String, String>,
    project_filter: String,
    containers: Vec<String>,
    volumes: Vec<String>,
}

impl ComposeCleanup {
    pub async fn plan(ctx: &EnvContext, delete_volumes: bool) -> Result<Vec<Self>, EnvError> {
        if ctx.project_id.is_empty()
            || !ctx
                .project_id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
        {
            return Err(EnvError::Exec("无法确认 Compose 环境命名空间".into()));
        }
        let project = format!("wpmmcc-{}", ctx.project_id);
        let mut plans = Vec::new();
        let docker_status = detect_binary("docker", ctx);
        let docker_available = docker_status.available;
        if docker_available {
            let mut plan = Self {
                engine: "docker",
                bin: PathBuf::from(docker_status.detail),
                env: project_process_env(&ctx.scoped_env),
                project_filter: format!("label={PROJECT_LABEL}={project}"),
                containers: Vec::new(),
                volumes: Vec::new(),
            };
            plan.require_local_endpoint().await?;
            plan.containers = plan.container_ids().await?;
            if delete_volumes {
                plan.collect_validated_volumes(&project).await?;
            }
            plans.push(plan);
        }

        // Legacy best-effort sweep for leftover Podman stacks only when locally initialized:
        // an uninitialized dormant `podman` CLI in PATH must NEVER block Docker cleanup.
        let podman_status = detect_binary("podman", ctx);
        if podman_status.available {
            let mut plan = Self {
                engine: "podman",
                bin: PathBuf::from(podman_status.detail),
                env: project_process_env(&ctx.scoped_env),
                project_filter: format!("label={PROJECT_LABEL}={project}"),
                containers: Vec::new(),
                volumes: Vec::new(),
            };
            match plan.require_local_endpoint().await {
                Ok(()) => {
                    if let Ok(ids) = plan.container_ids().await {
                        plan.containers = ids;
                        if delete_volumes {
                            plan.collect_validated_volumes(&project).await?;
                        }
                        if !plan.containers.is_empty()
                            || !plan.volumes.is_empty()
                            || !docker_available
                        {
                            plans.push(plan);
                        }
                    } else if !docker_available {
                        plan.containers = plan.container_ids().await?;
                        if delete_volumes {
                            plan.collect_validated_volumes(&project).await?;
                        }
                        plans.push(plan);
                    }
                }
                Err(err) => {
                    let has_explicit_remote_podman = plan
                        .env
                        .get("CONTAINER_HOST")
                        .cloned()
                        .or_else(|| std::env::var("CONTAINER_HOST").ok())
                        .is_some_and(|v| !v.trim().is_empty());
                    if !docker_available || has_explicit_remote_podman {
                        return Err(err);
                    }
                }
            }
        }

        if plans.is_empty() {
            return Err(EnvError::RuntimeMissing(
                "需要可用 Docker Engine CLI（或已初始化的兼容本地容器引擎）来确认项目容器已停止".into(),
            ));
        }
        Ok(plans)
    }

    async fn collect_validated_volumes(&mut self, project: &str) -> Result<(), EnvError> {
        self.volumes = self
            .lines(
                &["volume", "ls", "--quiet", "--filter", &self.project_filter],
                10,
            )
            .await?;
        let prefix = format!("{project}_");
        if self.volumes.iter().any(|v| {
            !v.starts_with(&prefix)
                || !v
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
        }) {
            return Err(EnvError::Exec(format!(
                "{}: 存在自定义命名的卷，无法确认是此环境的独占卷",
                self.engine
            )));
        }
        Ok(())
    }

    pub async fn stop_and_remove_containers(&self) -> Result<(), EnvError> {
        let live = self.container_ids().await?;
        if live.iter().any(|id| !self.containers.contains(id)) {
            return Err(EnvError::Exec(format!(
                "{}: 清理期间环境容器发生变化",
                self.engine
            )));
        }
        if !live.is_empty() {
            let mut stop = vec!["container", "stop"];
            stop.extend(live.iter().map(String::as_str));
            self.lines(&stop, 60).await?;
            let mut remove = vec!["container", "rm"];
            remove.extend(live.iter().map(String::as_str));
            // No --force or --volumes: a live container refuses removal and all volumes survive.
            self.lines(&remove, 30).await?;
        }
        if !self.container_ids().await?.is_empty() {
            return Err(EnvError::Exec(format!(
                "{}: 仍存在此项目的容器",
                self.engine
            )));
        }
        Ok(())
    }

    pub async fn remove_volumes(&self) -> Result<(), EnvError> {
        let available = self
            .lines(
                &["volume", "ls", "--quiet", "--filter", &self.project_filter],
                10,
            )
            .await?;
        if available.iter().any(|name| !self.volumes.contains(name)) {
            return Err(EnvError::Exec(format!(
                "{}: 清理期间环境卷发生变化",
                self.engine
            )));
        }
        if !available.is_empty() {
            let mut remove = vec!["volume", "rm"];
            remove.extend(available.iter().map(String::as_str));
            // Do not force removal: an attached volume must stay intact.
            self.lines(&remove, 30).await?;
        }
        Ok(())
    }

    async fn require_local_endpoint(&self) -> Result<(), EnvError> {
        if self.engine == "docker" {
            return verify_local_docker_endpoint(&self.bin, &self.env).await;
        }
        let setting = |key: &str| env_setting(&self.env, key);
        let local_podman = |uri: &str| {
            is_local_socket_uri(uri)
                || uri.strip_prefix("ssh://").is_some_and(|rest| {
                    let authority = rest.split('/').next().unwrap_or("");
                    let host_port = authority.rsplit('@').next().unwrap_or("");
                    host_port
                        .parse::<std::net::SocketAddr>()
                        .is_ok_and(|addr| addr.ip().is_loopback())
                })
        };
        let local = if let Some(host) = setting("CONTAINER_HOST") {
            // An explicit name can alter which endpoint is selected. Do not guess precedence.
            setting("CONTAINER_CONNECTION").is_none() && local_podman(&host)
        } else {
            #[derive(Deserialize)]
            #[serde(rename_all = "PascalCase")]
            struct Connection {
                name: String,
                #[serde(rename = "URI")]
                uri: String,
                default: bool,
            }
            let lines = self
                .lines(&["system", "connection", "list", "--format", "json"], 10)
                .await?;
            let connections: Option<Vec<Connection>> = serde_json::from_str(&lines.join("\n"))
                .map_err(|_| EnvError::Exec("无法解析 Podman 本地连接配置".into()))?;
            let requested = setting("CONTAINER_CONNECTION");
            let matches: Vec<_> = connections
                .unwrap_or_default()
                .into_iter()
                .filter(|entry| {
                    requested
                        .as_ref()
                        .map_or(entry.default, |name| name == &entry.name)
                })
                .collect();
            match matches.as_slice() {
                [entry] => local_podman(&entry.uri),
                [] => requested.is_none() && cfg!(target_os = "linux"),
                _ => false,
            }
        };
        if !local {
            return Err(EnvError::Exec(format!(
                "{}: 无法确认是本机引擎，拒绝清理",
                self.engine
            )));
        }
        Ok(())
    }

    async fn container_ids(&self) -> Result<Vec<String>, EnvError> {
        let ids = self
            .lines(
                &[
                    "container",
                    "ls",
                    "--all",
                    "--quiet",
                    "--no-trunc",
                    "--filter",
                    &self.project_filter,
                ],
                10,
            )
            .await?;
        if ids
            .iter()
            .any(|id| id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(EnvError::Exec(format!(
                "{}: 无法解析完整容器 ID",
                self.engine
            )));
        }
        Ok(ids)
    }

    async fn lines(&self, args: &[&str], seconds: u64) -> Result<Vec<String>, EnvError> {
        run_engine_lines(self.engine, &self.bin, &self.env, args, seconds).await
    }
}

fn env_setting(env: &BTreeMap<String, String>, key: &str) -> Option<String> {
    env.get(key)
        .cloned()
        .or_else(|| std::env::var(key).ok())
        .filter(|v| !v.is_empty())
}

fn is_local_socket_uri(uri: &str) -> bool {
    uri.starts_with("unix:///") || uri.starts_with("npipe:////./pipe/")
}

async fn run_engine_lines(
    engine: &str,
    bin: &Path,
    env: &BTreeMap<String, String>,
    args: &[&str],
    seconds: u64,
) -> Result<Vec<String>, EnvError> {
    let mut cmd = tokio::process::Command::new(bin);
    for key in super::process_mgr::inherited_internal_env_keys_to_strip() {
        cmd.env_remove(key);
    }
    let op = args.first().copied().unwrap_or("");
    let sub = args.get(1).copied().unwrap_or("");
    let out = tokio::time::timeout(
        Duration::from_secs(seconds),
        cmd.args(args)
            .envs(env)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| EnvError::Exec(format!("{engine} {op} {sub} 超时")))??;
    if !out.status.success() {
        let log = compress_build_log(&String::from_utf8_lossy(&out.stderr), None);
        return Err(EnvError::Exec(format!(
            "{engine} {op} {sub} 失败: {}",
            log.excerpt.trim()
        )));
    }
    let stdout = std::str::from_utf8(&out.stdout)
        .map_err(|_| EnvError::Exec(format!("{engine}: 无法解析引擎返回值")))?;
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect())
}

pub(crate) async fn verify_local_docker_endpoint(
    bin: &Path,
    env: &BTreeMap<String, String>,
) -> Result<(), EnvError> {
    let local = if let (None, Some(host)) = (
        env_setting(env, "DOCKER_CONTEXT"),
        env_setting(env, "DOCKER_HOST"),
    ) {
        is_local_socket_uri(&host)
    } else {
        let context = env_setting(env, "DOCKER_CONTEXT");
        let mut args = vec![
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ];
        if let Some(name) = context.as_deref() {
            args.extend(["--", name]);
        }
        let endpoints = run_engine_lines("docker", bin, env, &args, 10).await?;
        matches!(endpoints.as_slice(), [uri] if is_local_socket_uri(uri))
    };
    if !local {
        return Err(EnvError::Exec(
            "docker: 无法确认是本机引擎，拒绝清理".to_string(),
        ));
    }
    Ok(())
}

fn build_docker_scoped_env(
    extra_bin_dirs: &[PathBuf],
    base_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut scoped = base_env.clone();
    if !extra_bin_dirs.is_empty() {
        let mut paths: Vec<PathBuf> = extra_bin_dirs.to_vec();
        let existing_path = scoped
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| std::ffi::OsString::from(v))
            .or_else(|| std::env::var_os("PATH"));
        if let Some(p) = existing_path {
            paths.extend(std::env::split_paths(&p));
        }
        if let Ok(joined) = std::env::join_paths(paths) {
            scoped.insert("PATH".to_string(), joined.to_string_lossy().to_string());
        }
    }
    scoped
}

fn parse_docker_human_size_bytes(raw: &str) -> u64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let num_str = trimmed[..split_idx].trim();
    let unit = trimmed[split_idx..].trim().to_ascii_lowercase();
    let Ok(val) = num_str.parse::<f64>() else {
        return 0;
    };
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1024.0,
        "mb" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "gb" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "tb" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        _ => 1.0,
    };
    if val.is_finite() && val >= 0.0 {
        (val * mult).round() as u64
    } else {
        0
    }
}

fn format_bytes_human(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.2} GiB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MiB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawDockerImageJson {
    #[serde(default)]
    repository: String,
    #[serde(default)]
    tag: String,
    #[serde(alias = "ID", alias = "Id", default)]
    id: String,
    #[serde(default)]
    size: String,
    #[serde(default)]
    created_since: String,
}

pub async fn list_docker_images(extra_bin_dirs: &[PathBuf]) -> DockerImagesListReport {
    list_docker_images_with_env(extra_bin_dirs, &BTreeMap::new()).await
}

pub async fn list_docker_images_with_env(
    extra_bin_dirs: &[PathBuf],
    base_env: &BTreeMap<String, String>,
) -> DockerImagesListReport {
    let scoped = build_docker_scoped_env(extra_bin_dirs, base_env);
    let Some(bin) = detect_binary_in_path("docker", &scoped) else {
        return DockerImagesListReport {
            engine_reachable: false,
            total_size_bytes: 0,
            dangling_count: 0,
            dangling_size_bytes: 0,
            images: Vec::new(),
            summary: "未检测到 Docker CLI，无法列出本地镜像缓存".to_string(),
        };
    };
    let exec_env = project_process_env(&scoped);
    let lines = match run_engine_lines(
        "docker",
        &bin,
        &exec_env,
        &["image", "ls", "--no-trunc", "--format", "{{json .}}"],
        10,
    )
    .await
    {
        Ok(lines) => lines,
        Err(err) => {
            return DockerImagesListReport {
                engine_reachable: false,
                total_size_bytes: 0,
                dangling_count: 0,
                dangling_size_bytes: 0,
                images: Vec::new(),
                summary: format!("无法连接本地 Docker 守护进程：{err}"),
            };
        }
    };

    let mut images = Vec::new();
    let mut total_size_bytes = 0u64;
    let mut dangling_count = 0u32;
    let mut dangling_size_bytes = 0u64;
    for line in lines {
        let Ok(raw) = serde_json::from_str::<RawDockerImageJson>(&line) else {
            continue;
        };
        let dangling = raw.repository == "<none>" || raw.tag == "<none>";
        let size_bytes = parse_docker_human_size_bytes(&raw.size);
        total_size_bytes = total_size_bytes.saturating_add(size_bytes);
        if dangling {
            dangling_count = dangling_count.saturating_add(1);
            dangling_size_bytes = dangling_size_bytes.saturating_add(size_bytes);
        }
        images.push(DockerImageInfo {
            repository: raw.repository,
            tag: raw.tag,
            image_id: raw.id,
            size_bytes,
            size_human: raw.size,
            dangling,
            created_since: raw.created_since,
        });
    }

    let summary = if images.is_empty() {
        "本地 Docker 镜像缓存为空（0 个镜像）".to_string()
    } else {
        format!(
            "共 {} 个本地镜像（总计 {}），其中 {} 个悬空镜像层（可安全回收 {}）",
            images.len(),
            format_bytes_human(total_size_bytes),
            dangling_count,
            format_bytes_human(dangling_size_bytes),
        )
    };
    DockerImagesListReport {
        engine_reachable: true,
        total_size_bytes,
        dangling_count,
        dangling_size_bytes,
        images,
        summary,
    }
}

pub async fn prune_dangling_docker_images(
    extra_bin_dirs: &[PathBuf],
    execute: bool,
) -> Result<DockerImagesPruneReport, EnvError> {
    prune_dangling_docker_images_with_env(extra_bin_dirs, &BTreeMap::new(), execute).await
}

pub async fn prune_dangling_docker_images_with_env(
    extra_bin_dirs: &[PathBuf],
    base_env: &BTreeMap<String, String>,
    execute: bool,
) -> Result<DockerImagesPruneReport, EnvError> {
    let scoped = build_docker_scoped_env(extra_bin_dirs, base_env);
    let bin = detect_binary_in_path("docker", &scoped)
        .ok_or_else(|| EnvError::RuntimeMissing("未检测到 Docker CLI，无法清理悬空镜像".into()))?;
    let exec_env = project_process_env(&scoped);
    // Fail closed if DOCKER_HOST / context points outside local Unix socket / named pipe.
    verify_local_docker_endpoint(&bin, &exec_env).await?;

    if !execute {
        let listed = list_docker_images_with_env(extra_bin_dirs, base_env).await;
        if !listed.engine_reachable {
            return Err(EnvError::Exec(listed.summary));
        }
        return Ok(DockerImagesPruneReport {
            executed: false,
            ok: true,
            reclaimed_bytes: listed.dangling_size_bytes,
            deleted_count: listed.dangling_count,
            summary: format!(
                "演练预览：将仅清理 {} 个悬空 (<none>) 镜像层，预计释放 {}（保留全部已命名基座镜像与卷）",
                listed.dangling_count,
                format_bytes_human(listed.dangling_size_bytes)
            ),
        });
    }

    // Strictly dangling-only (`docker image prune -f`): NEVER pass `--all` / `-a`.
    let lines = run_engine_lines("docker", &bin, &exec_env, &["image", "prune", "-f"], 30).await?;
    let mut deleted_count = 0u32;
    let mut reclaimed_bytes = 0u64;
    for line in &lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("deleted:") {
            deleted_count = deleted_count.saturating_add(1);
        } else if let Some(rest) = lower.strip_prefix("total reclaimed space:") {
            reclaimed_bytes = parse_docker_human_size_bytes(rest);
        }
    }

    Ok(DockerImagesPruneReport {
        executed: true,
        ok: true,
        reclaimed_bytes,
        deleted_count,
        summary: if deleted_count == 0 && reclaimed_bytes == 0 {
            "本地没有可回收的悬空镜像层（已保留全部基座镜像与运行中容器）".to_string()
        } else {
            format!(
                "已清理 {} 个悬空镜像层，释放 {} 磁盘空间",
                deleted_count,
                format_bytes_human(reclaimed_bytes)
            )
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn uninitialized_podman_in_path_does_not_block_docker_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-cleanup-iso-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();

        let docker_bin = bin.join("docker");
        fs::write(
            &docker_bin,
            r#"#!/bin/sh
if [ "$1" = "context" ]; then
  echo "unix:///Users/test/.colima/default/docker.sock"
  exit 0
fi
if [ "$1" = "container" ] || [ "$1" = "volume" ]; then
  exit 0
fi
exit 0
"#,
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let podman_bin = bin.join("podman");
        fs::write(
            &podman_bin,
            r#"#!/bin/sh
echo "[]"; exit 0
"#,
        )
        .unwrap();
        fs::set_permissions(&podman_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), bin.to_string_lossy().to_string());
        let ctx = EnvContext {
            project_id: "proj_clean".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        let plans = ComposeCleanup::plan(&ctx, false).await.unwrap();
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].engine, "docker");

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn remote_docker_host_is_rejected_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-cleanup-remote-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();

        let docker_bin = bin.join("docker");
        fs::write(&docker_bin, "#!/bin/sh\necho tcp://10.0.0.5:2376\n").unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), bin.to_string_lossy().to_string());
        scoped_env.insert("DOCKER_HOST".to_string(), "tcp://10.0.0.5:2376".to_string());
        let ctx = EnvContext {
            project_id: "proj_remote".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        let err = ComposeCleanup::plan(&ctx, false).await.err().expect("remote docker host must fail closed");
        assert!(err.to_string().contains("本机引擎"), "err={err}");

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn docker_image_list_and_dangling_only_prune_enforce_local_endpoint() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-image-prune-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let log_file = dir.join("docker.log");

        let docker_bin = bin.join("docker");
        fs::write(
            &docker_bin,
            format!(
                r#"#!/bin/sh
echo "$*" >> "{}"
if [ "$1" = "context" ]; then
  echo "unix:///Users/test/.colima/default/docker.sock"
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "ls" ]; then
  echo '{{"Repository":"python","Tag":"3.12-slim","ID":"sha256:1111","Size":"150MB","CreatedSince":"2 days ago"}}'
  echo '{{"Repository":"<none>","Tag":"<none>","ID":"sha256:2222","Size":"50MB","CreatedSince":"1 hour ago"}}'
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "prune" ]; then
  echo "Deleted Images:"
  echo "deleted: sha256:2222"
  echo ""
  echo "Total reclaimed space: 50MB"
  exit 0
fi
exit 0
"#,
                log_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = BTreeMap::new();
        env.insert("PATH".to_string(), bin.to_string_lossy().to_string());

        let listed = list_docker_images_with_env(&[], &env).await;
        assert!(listed.engine_reachable);
        assert_eq!(listed.images.len(), 2);
        assert_eq!(listed.dangling_count, 1);
        assert_eq!(listed.total_size_bytes, 200_000_000);
        assert_eq!(listed.dangling_size_bytes, 50_000_000);

        let dry = prune_dangling_docker_images_with_env(&[], &env, false)
            .await
            .unwrap();
        assert!(!dry.executed);
        assert_eq!(dry.deleted_count, 1);
        assert_eq!(dry.reclaimed_bytes, 50_000_000);

        let pruned = prune_dangling_docker_images_with_env(&[], &env, true)
            .await
            .unwrap();
        assert!(pruned.executed);
        assert_eq!(pruned.deleted_count, 1);
        assert_eq!(pruned.reclaimed_bytes, 50_000_000);

        let cmd_log = fs::read_to_string(&log_file).unwrap();
        assert!(cmd_log.contains("image prune -f"));
        assert!(!cmd_log.contains("prune -a") && !cmd_log.contains("--all"));

        let mut remote_env = env.clone();
        remote_env.insert("DOCKER_HOST".to_string(), "tcp://10.0.0.5:2376".to_string());
        let remote_err = prune_dangling_docker_images_with_env(&[], &remote_env, true)
            .await
            .expect_err("remote DOCKER_HOST prune must fail closed");
        assert!(remote_err.to_string().contains("本机引擎"), "err={remote_err}");

        let _ = fs::remove_dir_all(dir);
    }
}
