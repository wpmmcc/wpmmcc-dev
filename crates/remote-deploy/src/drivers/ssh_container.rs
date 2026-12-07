//! Agentless Direct SSH Docker Compose deployment driver (`ARCH-18` · W11-03).

use std::fs;
use std::path::Path;

use async_trait::async_trait;
use wpmmcc_protocol::RemoteNodeProbeDto;
use wpmmcc_runtime_mgr::build_scoped_env_with_override;

use crate::drivers::{
    DeployApplyResult, DriverContext, HealthVerification, NodeDeploySlice, RemoteTargetDriver,
};
use crate::error::RemoteDeployError;
use crate::ssh::{SshClientSession, probe_node_via_ssh, shell_single_quote};

pub struct DirectSshContainerDriver;

fn remote_stack_root(slug: &str) -> String {
    format!("/opt/wpmmcc/stacks/{slug}")
}

/// Collect bounded clean deliverable files inside `bundle_dir` (`deploy/` & `app/` & `release-manifest.json`).
fn collect_bundle_files(root: &Path, sub: &str, out: &mut Vec<(String, Vec<u8>)>) -> std::io::Result<()> {
    let dir = if sub.is_empty() {
        root.to_path_buf()
    } else {
        root.join(sub)
    };
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".env" || name == ".DS_Store" || name == "secrets" {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = if sub.is_empty() {
            name.clone()
        } else {
            format!("{sub}/{name}")
        };
        if meta.is_dir() {
            collect_bundle_files(root, &rel, out)?;
        } else if meta.is_file() && meta.len() <= 32 * 1024 * 1024 {
            out.push((rel, fs::read(entry.path())?));
        }
    }
    Ok(())
}

/// Format sorted KEY=VALUE lines while refusing newlines to keep remote `.env` syntactically intact.
pub fn format_env_lines(vars: &std::collections::BTreeMap<String, String>) -> String {
    let mut s = String::new();
    for (k, v) in vars {
        let ck = k.trim().replace(['\r', '\n', '='], "");
        let cv = v.replace(['\r', '\n'], "");
        if !ck.is_empty() {
            s.push_str(&format!("{ck}={cv}\n"));
        }
    }
    s
}

#[async_trait]
impl RemoteTargetDriver for DirectSshContainerDriver {
    fn driver_id(&self) -> &'static str {
        "direct_ssh_container"
    }

    async fn probe_readonly(
        &self,
        ctx: &DriverContext<'_>,
    ) -> Result<RemoteNodeProbeDto, RemoteDeployError> {
        probe_node_via_ssh(ctx.target, ctx.auth).await
    }

    async fn apply_deploy(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
    ) -> Result<DeployApplyResult, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = remote_stack_root(&slice.deploy_slug);
        let release_dir = format!("{base_dir}/releases/{}", slice.release_id);
        let active_env_path = format!("{base_dir}/shared/.env");
        let override_env_path = format!("{base_dir}/shared/.wpmmcc.override.env");

        sess.ensure_remote_dir(&release_dir, Some(ctx.auth)).await?;
        sess.ensure_remote_dir(&format!("{base_dir}/shared"), Some(ctx.auth))
            .await?;

        // Check Docker presence cleanly before transferring large artifacts
        let chk = sess
            .exec_redacted("command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1", Some(ctx.auth))
            .await?;
        if chk.exit_code != 0 {
            sess.close().await;
            return Err(RemoteDeployError::DockerMissing(format!(
                "目标节点 `{}` 未就绪 Docker Engine / Compose v2",
                ctx.target.target_id
            )));
        }

        // Record currently active image digests for rollback pointer before updating
        let prev_release_file = format!("{base_dir}/.current_release");
        if let Ok(cur_bytes) = sess.sftp_read_limited(&prev_release_file, 128).await {
            let cur = String::from_utf8_lossy(&cur_bytes).trim().to_string();
            if !cur.is_empty() && cur != slice.release_id {
                let _ = sess
                    .sftp_write_file(&format!("{base_dir}/.previous_release"), cur.as_bytes())
                    .await;
            }
        }

        // Upload clean release bundle tree
        let mut files = Vec::new();
        collect_bundle_files(&slice.bundle_dir, "", &mut files)?;
        for (rel, bytes) in files {
            if let Some((parent_rel, _)) = rel.rsplit_once('/') {
                sess.ensure_remote_dir(&format!("{release_dir}/{parent_rel}"), Some(ctx.auth))
                    .await?;
            }
            sess.sftp_write_file(&format!("{release_dir}/{rel}"), &bytes)
                .await?;
        }

        // Preserve existing production .env unless missing or explicitly overwritten
        let env_exists = sess.sftp_exists(&active_env_path).await?;
        if !env_exists || !slice.preserve_remote_env {
            let init_cmd = format!(
                "cd {} && if [ -x deploy/init-env.sh ]; then sh deploy/init-env.sh && mv -f .env {}; elif [ -f .env.prod.example ]; then cp .env.prod.example {}; fi",
                shell_single_quote(&release_dir),
                shell_single_quote(&active_env_path),
                shell_single_quote(&active_env_path)
            );
            let _ = sess.exec_redacted(&init_cmd, Some(ctx.auth)).await?;
        }

        // Inject least-privilege sharded cross-node env overrides alongside shared .env
        if !slice.sharded_env.is_empty() {
            let ov_content = format_env_lines(&slice.sharded_env);
            sess.sftp_write_file(&override_env_path, ov_content.as_bytes())
                .await?;
        }

        // Derive mirror build args matching the target mirror preset (global vs CN mirrors)
        let scoped = build_scoped_env_with_override(
            ctx.project_root.join(".wpmmcc-dev/tmp-rt").as_path(),
            ctx.project_root.join(".wpmmcc-dev/tmp-bin").as_path(),
            ctx.mirror_preset,
            ctx.mirrors_override_path,
        );
        let mut build_args = String::new();
        for key in [
            "APT_MIRROR",
            "ALPINE_MIRROR",
            "NPM_CONFIG_REGISTRY",
            "PIP_INDEX_URL",
            "GOPROXY",
            "TORCH_CUDA_INDEX_URL",
        ] {
            if let Some(v) = scoped.get(key) {
                build_args.push_str(&format!(" --build-arg {}={}", key, shell_single_quote(v)));
            }
        }

        let compose_rel = "deploy/docker-compose.prod.yml";
        let proj_ns = format!("wpmmcc-{}", slice.deploy_slug);
        let ov_env_flag = if !slice.sharded_env.is_empty() {
            format!(" --env-file {}", shell_single_quote(&override_env_path))
        } else {
            String::new()
        };
        let up_cmd = format!(
            "cd {} && chmod +x deploy/*.sh 2>/dev/null || true; \
             docker compose -p {} -f {} --env-file {}{} build{} && \
             docker compose -p {} -f {} --env-file {}{} up -d --remove-orphans",
            shell_single_quote(&release_dir),
            shell_single_quote(&proj_ns),
            shell_single_quote(compose_rel),
            shell_single_quote(&active_env_path),
            ov_env_flag,
            build_args,
            shell_single_quote(&proj_ns),
            shell_single_quote(compose_rel),
            shell_single_quote(&active_env_path),
            ov_env_flag,
        );

        let res = sess.exec_redacted(&up_cmd, Some(ctx.auth)).await?;
        if res.exit_code != 0 {
            let tail_lines: Vec<String> = res
                .stderr
                .lines()
                .rev()
                .take(40)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(ToOwned::to_owned)
                .collect();
            sess.close().await;
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "远端 Compose 部署失败 (exit={}): {}",
                res.exit_code,
                tail_lines.join("\n")
            )));
        }

        // Atomically update current symlink + release pointer
        let link_cmd = format!(
            "ln -sfn {} {}",
            shell_single_quote(&release_dir),
            shell_single_quote(&format!("{base_dir}/current"))
        );
        let _ = sess.exec_redacted(&link_cmd, Some(ctx.auth)).await;
        let _ = sess
            .sftp_write_file(&prev_release_file, slice.release_id.as_bytes())
            .await;

        let mut logs = Vec::new();
        for l in res.stdout.lines().take(25) {
            logs.push(l.to_string());
        }
        sess.close().await;

        let resolved_port = slice.service_spec.as_ref().and_then(|s| s.port).unwrap_or(80);
        let mut urls = Vec::new();
        if let Some(d) = slice.binding.domain.as_deref() {
            let scheme = if slice.tls_mode == "none" { "http" } else { "https" };
            urls.push(format!("{scheme}://{d}"));
        }

        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: slice.release_id.clone(),
            endpoint_resolved: Some(format!("{}:{resolved_port}", ctx.target.host)),
            public_urls: urls,
            message: format!(
                "已通过 Direct SSH Compose 部署 `{}` 版本 `{}` 至 `{}`",
                slice.deploy_slug, slice.release_id, ctx.target.target_id
            ),
            log_excerpt: logs,
        })
    }

    async fn verify_health(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
    ) -> Result<HealthVerification, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = remote_stack_root(&slice.deploy_slug);
        let release_dir = format!("{base_dir}/releases/{}", slice.release_id);
        let proj_ns = format!("wpmmcc-{}", slice.deploy_slug);
        let cmd = format!(
            "cd {} && docker compose -p {} -f deploy/docker-compose.prod.yml ps --format json",
            shell_single_quote(&release_dir),
            shell_single_quote(&proj_ns)
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        let ok = out.exit_code == 0 && !out.stdout.to_ascii_lowercase().contains("\"exited\"");
        let lines = out.stdout.lines().map(ToOwned::to_owned).take(20).collect();
        Ok(HealthVerification {
            healthy: ok,
            message: if ok {
                "容器编排服务健康检查通过".into()
            } else {
                "部分容器未进入 running/healthy 状态".into()
            },
            log_excerpt: lines,
        })
    }

    async fn fetch_logs_redacted(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        tail: u32,
    ) -> Result<Vec<String>, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = remote_stack_root(&slice.deploy_slug);
        let proj_ns = format!("wpmmcc-{}", slice.deploy_slug);
        let n = tail.clamp(10, 500);
        let cmd = format!(
            "cd {}/current && docker compose -p {} -f deploy/docker-compose.prod.yml logs --no-color --tail {} {}",
            shell_single_quote(&base_dir),
            shell_single_quote(&proj_ns),
            n,
            shell_single_quote(&slice.binding.service_id)
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        let mut lines: Vec<String> = out.stdout.lines().map(ToOwned::to_owned).collect();
        if lines.is_empty() && !out.stderr.trim().is_empty() {
            lines = out.stderr.lines().map(ToOwned::to_owned).collect();
        }
        Ok(lines)
    }

    async fn rollback(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        to_release: Option<&str>,
    ) -> Result<DeployApplyResult, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = remote_stack_root(&slice.deploy_slug);
        let target_ver = match to_release.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => v.to_string(),
            None => {
                let bytes = sess
                    .sftp_read_limited(&format!("{base_dir}/.previous_release"), 128)
                    .await
                    .map_err(|_| {
                        RemoteDeployError::NotFound("远端无上一版本回滚记录 (`.previous_release`)".into())
                    })?;
                let v = String::from_utf8_lossy(&bytes).trim().to_string();
                if v.is_empty() {
                    return Err(RemoteDeployError::NotFound(
                        "`.previous_release` 为空，无法自动回滚".into(),
                    ));
                }
                v
            }
        };
        let target_rel_dir = format!("{base_dir}/releases/{target_ver}");
        let active_env = format!("{base_dir}/shared/.env");
        let proj_ns = format!("wpmmcc-{}", slice.deploy_slug);
        let cmd = format!(
            "cd {} && ln -sfn {} {} && docker compose -p {} -f deploy/docker-compose.prod.yml --env-file {} up -d",
            shell_single_quote(&target_rel_dir),
            shell_single_quote(&target_rel_dir),
            shell_single_quote(&format!("{base_dir}/current")),
            shell_single_quote(&proj_ns),
            shell_single_quote(&active_env),
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        if out.exit_code == 0 {
            let _ = sess
                .sftp_write_file(&format!("{base_dir}/.current_release"), target_ver.as_bytes())
                .await;
        }
        sess.close().await;
        if out.exit_code != 0 {
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "回滚至 `{target_ver}` 失败: {}",
                out.stderr
            )));
        }
        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: target_ver.clone(),
            endpoint_resolved: None,
            public_urls: vec![],
            message: format!("已原子回滚容器栈 `{}` 至版本 `{target_ver}`", slice.deploy_slug),
            log_excerpt: out.stdout.lines().map(ToOwned::to_owned).take(20).collect(),
        })
    }
}
