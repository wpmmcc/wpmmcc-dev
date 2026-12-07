//! Lightweight bare-metal native deployment driver (`ARCH-18` · W11-04/05).
//! Deploys isolated Go/Rust/Node/uv-Python services to `releases/` + `shared/` + atomic `current` symlink,
//! resolves verified runtimes via `runtime_mgr::smart_resolver`, and configures `systemd` / `launchd` / `WinSW` + `Caddy`.

use std::collections::BTreeMap;

use async_trait::async_trait;
use wpmmcc_protocol::RemoteNodeProbeDto;
use wpmmcc_runtime_mgr::smart_resolver::{SmartResolveRequest, smart_resolve_mirror_resource};

use crate::drivers::ssh_container::format_env_lines;
use crate::drivers::{
    DeployApplyResult, DriverContext, HealthVerification, NodeDeploySlice, RemoteTargetDriver,
};
use crate::error::RemoteDeployError;
use crate::ssh::{SshClientSession, probe_node_via_ssh, shell_single_quote};
use crate::supervisors::{
    NativeServiceUnitSpec, render_caddyfile, render_launchd_plist, render_systemd_service,
    render_winsw_xml,
};

pub struct DirectSshNativeDriver;

fn native_app_root(slug: &str) -> String {
    format!("/opt/wpmmcc/apps/{slug}")
}

fn provider_runtime_query(provider: &str) -> Option<&'static str> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "mise" | "node" | "nodejs" => Some("node"),
        "uv" | "python" => Some("uv"),
        "go" | "golang" => Some("go"),
        "caddy" => Some("caddy"),
        _ => None,
    }
}

#[async_trait]
impl RemoteTargetDriver for DirectSshNativeDriver {
    fn driver_id(&self) -> &'static str {
        "direct_ssh_native"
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
        let base_dir = native_app_root(&slice.deploy_slug);
        let release_dir = format!("{base_dir}/releases/{}", slice.release_id);
        let shared_env = format!("{base_dir}/shared/.env");
        let shared_logs = format!("{base_dir}/shared/logs");
        let shared_data = format!("{base_dir}/shared/data");
        let runtime_bin_dir = format!("{base_dir}/runtimes/bin");

        for d in [&release_dir, &shared_logs, &shared_data, &runtime_bin_dir] {
            sess.ensure_remote_dir(d, Some(ctx.auth)).await?;
        }

        // Preserve previous release version before updating
        let current_rec = format!("{base_dir}/.current_release");
        if let Ok(cur_b) = sess.sftp_read_limited(&current_rec, 128).await {
            let prev = String::from_utf8_lossy(&cur_b).trim().to_string();
            if !prev.is_empty() && prev != slice.release_id {
                let _ = sess
                    .sftp_write_file(&format!("{base_dir}/.previous_release"), prev.as_bytes())
                    .await;
            }
        }

        // Determine target OS & Arch for isolated mirror runtime resolution
        let target_os = ctx.target.os.as_deref().unwrap_or("linux");
        let target_arch = ctx.target.arch.as_deref().unwrap_or("amd64");
        let provider = slice
            .service_spec
            .as_ref()
            .map(|s| s.provider.as_str())
            .unwrap_or("uv");

        let mut runtime_note = String::new();
        if let Some(rt_query) = provider_runtime_query(provider)
            && let Ok(resolved) = smart_resolve_mirror_resource(&SmartResolveRequest {
                kind: "runtime".into(),
                query: rt_query.into(),
                version: None,
                preset: ctx.mirror_preset.to_string(),
                target_os: Some(target_os.to_string()),
                target_arch: Some(target_arch.to_string()),
                cuda: None,
                override_path: ctx.mirrors_override_path.map(ToOwned::to_owned),
            })
            .await
            && let (Some(url), Some(sha)) = (resolved.resolved_url, resolved.sha256)
        {
            // Verify checksum safely via curl + sha256sum in isolated runtimes dir (never global /usr/bin)
            let dl_cmd = format!(
                "mkdir -p {rt_dir} && TMPF={rt_dir}/pkg.tar.gz && curl -fsSL {url_q} -o \"$TMPF\" && \
                 ACTUAL=$(sha256sum \"$TMPF\" 2>/dev/null | awk '{{print $1}}' || shasum -a 256 \"$TMPF\" | awk '{{print $1}}') && \
                 [ \"$ACTUAL\" = {sha_q} ] && tar -xzf \"$TMPF\" -C {rt_dir} && rm -f \"$TMPF\"",
                rt_dir = shell_single_quote(&format!("{base_dir}/runtimes")),
                url_q = shell_single_quote(&url),
                sha_q = shell_single_quote(&sha),
            );
            let dl_out = sess.exec_redacted(&dl_cmd, Some(ctx.auth)).await?;
            if dl_out.exit_code == 0 {
                runtime_note = format!("已从镜像源校验并安装 {rt_query} SHA256={}", &sha[..12]);
            }
        }

        // Upload clean `app/` tree into `release_dir` over SFTP
        let app_src = slice.bundle_dir.join("app");
        if app_src.is_dir() {
            let deploy_sh = slice.bundle_dir.join("deploy/init-env.sh");
            if deploy_sh.is_file() && (!sess.sftp_exists(&shared_env).await? || !slice.preserve_remote_env) {
                let sh_bytes = std::fs::read(&deploy_sh)?;
                sess.sftp_write_file(&format!("{release_dir}/init-env.sh"), &sh_bytes)
                    .await?;
            }
            // Write .env.prod.example if present
            let env_ex = slice.bundle_dir.join(".env.prod.example");
            if env_ex.is_file() {
                let bytes = std::fs::read(&env_ex)?;
                sess.sftp_write_file(&format!("{release_dir}/.env.prod.example"), &bytes)
                    .await?;
            }
            for entry in walk_regular_files(&app_src)? {
                let rel = entry
                    .strip_prefix(&app_src)
                    .map_err(|e| RemoteDeployError::ExecutionFailed(e.to_string()))?;
                let rel_posix = rel.to_string_lossy().replace('\\', "/");
                if let Some((parent, _)) = rel_posix.rsplit_once('/') {
                    sess.ensure_remote_dir(&format!("{release_dir}/{parent}"), Some(ctx.auth))
                        .await?;
                }
                let bytes = std::fs::read(&entry)?;
                sess.sftp_write_file(&format!("{release_dir}/{rel_posix}"), &bytes)
                    .await?;
            }
        }

        // Preserve shared .env & merge cross-node overrides cleanly
        if !sess.sftp_exists(&shared_env).await? || !slice.preserve_remote_env {
            let init_cmd = format!(
                "cd {} && if [ -f init-env.sh ] && [ -f .env.prod.example ]; then sh init-env.sh && mv -f .env {}; elif [ -f .env.prod.example ]; then cp .env.prod.example {}; else touch {}; fi && chmod 600 {}",
                shell_single_quote(&release_dir),
                shell_single_quote(&shared_env),
                shell_single_quote(&shared_env),
                shell_single_quote(&shared_env),
                shell_single_quote(&shared_env),
            );
            let _ = sess.exec_redacted(&init_cmd, Some(ctx.auth)).await?;
        }
        if !slice.sharded_env.is_empty() {
            let ov_lines = format_env_lines(&slice.sharded_env);
            sess.sftp_write_file(&format!("{base_dir}/shared/.wpmmcc.override.env"), ov_lines.as_bytes())
                .await?;
        }

        // Atomic symlink swap: current -> release_dir
        let swap_cmd = format!(
            "ln -sfn {} {} && ln -sfn {} {}/data",
            shell_single_quote(&release_dir),
            shell_single_quote(&format!("{base_dir}/current")),
            shell_single_quote(&shared_data),
            shell_single_quote(&release_dir),
        );
        let _ = sess.exec_redacted(&swap_cmd, Some(ctx.auth)).await?;
        let _ = sess
            .sftp_write_file(&current_rec, slice.release_id.as_bytes())
            .await?;

        // Render OS-native supervisor unit (systemd / launchd / WinSW) + optional Caddy reverse proxy
        let unit_name = format!("wpmmcc-{}-{}", slice.deploy_slug, slice.binding.service_id);
        let start_cmd = slice
            .service_spec
            .as_ref()
            .and_then(|s| s.start_cmd.as_deref())
            .unwrap_or("./server");
        let mut tokens = start_cmd.split_whitespace();
        let exe = tokens.next().unwrap_or("./server");
        let args_owned: Vec<String> = tokens.map(ToOwned::to_owned).collect();
        let arg_refs: Vec<&str> = args_owned.iter().map(String::as_str).collect();
        let current_wd = format!("{base_dir}/current");
        let mut extra_env: BTreeMap<String, String> = slice.sharded_env.clone();
        if let Some(p) = slice.service_spec.as_ref().and_then(|s| s.port) {
            extra_env.insert("PORT".into(), p.to_string());
        }

        let unit_spec = NativeServiceUnitSpec {
            unit_name: &unit_name,
            display_name: &slice.binding.service_id,
            workdir: &current_wd,
            executable: exe,
            args: &arg_refs,
            env_file_path: &shared_env,
            log_dir: &shared_logs,
            extra_env: &extra_env,
        };

        let unit_mode = match slice.binding.runtime_mode.as_str() {
            "native_launchd" => "launchd",
            "native_winsw" => "winsw",
            _ if target_os == "macos" => "launchd",
            _ if target_os == "windows" => "winsw",
            _ => "systemd",
        };

        let mut logs = Vec::new();
        if !runtime_note.is_empty() {
            logs.push(runtime_note);
        }

        match unit_mode {
            "launchd" => {
                let plist = render_launchd_plist(&unit_spec);
                let plist_path = format!("{base_dir}/shared/{unit_name}.plist");
                sess.sftp_write_file(&plist_path, plist.as_bytes()).await?;
                let out = sess
                    .exec_redacted(
                        &format!(
                            "launchctl unload {} 2>/dev/null || true; launchctl load {}",
                            shell_single_quote(&plist_path),
                            shell_single_quote(&plist_path)
                        ),
                        Some(ctx.auth),
                    )
                    .await?;
                logs.push(format!("launchd loaded (exit={})", out.exit_code));
            }
            "winsw" => {
                let xml = render_winsw_xml(&unit_spec);
                sess.sftp_write_file(&format!("{base_dir}/shared/{unit_name}.xml"), xml.as_bytes())
                    .await?;
                logs.push(format!("已生成 WinSW (MIT) Windows 服务清单: {unit_name}.xml"));
            }
            _ => {
                let service_txt = render_systemd_service(&unit_spec);
                let unit_local = format!("{base_dir}/shared/{unit_name}.service");
                sess.sftp_write_file(&unit_local, service_txt.as_bytes())
                    .await?;
                let reload_cmd = format!(
                    "if [ -w /etc/systemd/system ]; then cp {src} /etc/systemd/system/{u}.service && systemctl daemon-reload && systemctl enable --now {u}; else mkdir -p ~/.config/systemd/user && cp {src} ~/.config/systemd/user/{u}.service && systemctl --user daemon-reload && systemctl --user restart {u} || true; fi",
                    src = shell_single_quote(&unit_local),
                    u = unit_name
                );
                let out = sess.exec_redacted(&reload_cmd, Some(ctx.auth)).await?;
                logs.push(format!("systemd reloaded (exit={})", out.exit_code));
            }
        }

        // Write Caddyfile if domain bound & reload Caddy cleanly if available
        let mut urls = Vec::new();
        if let Some(domain) = slice.binding.domain.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let port = slice.service_spec.as_ref().and_then(|s| s.port).unwrap_or(8080);
            let cf = render_caddyfile(
                domain,
                &slice.tls_mode,
                &[format!("127.0.0.1:{port}")],
                "/health",
            );
            let cf_path = format!("{base_dir}/shared/Caddyfile");
            sess.sftp_write_file(&cf_path, cf.as_bytes()).await?;
            let _ = sess
                .exec_redacted(
                    &format!("if command -v caddy >/dev/null 2>&1; then caddy reload --config {} 2>/dev/null || true; fi", shell_single_quote(&cf_path)),
                    Some(ctx.auth),
                )
                .await;
            let scheme = if slice.tls_mode == "none" { "http" } else { "https" };
            urls.push(format!("{scheme}://{domain}"));
        }

        sess.close().await;
        let port = slice.service_spec.as_ref().and_then(|s| s.port).unwrap_or(8080);
        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: slice.release_id.clone(),
            endpoint_resolved: Some(format!("{}:{port}", ctx.target.host)),
            public_urls: urls,
            message: format!(
                "已通过原生隔离部署（{unit_mode}）发布 `{}` 版本 `{}` 到 `{}`",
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
        let unit_name = format!("wpmmcc-{}-{}", slice.deploy_slug, slice.binding.service_id);
        let cmd = format!(
            "systemctl is-active {u} 2>/dev/null || systemctl --user is-active {u} 2>/dev/null || launchctl list | grep -q {u}",
            u = shell_single_quote(&unit_name)
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        let healthy = out.exit_code == 0;
        Ok(HealthVerification {
            healthy,
            message: if healthy {
                format!("原生守护服务 `{unit_name}` 运行正常")
            } else {
                format!("原生服务 `{unit_name}` 未处于 active 状态")
            },
            log_excerpt: out.stdout.lines().map(ToOwned::to_owned).take(20).collect(),
        })
    }

    async fn fetch_logs_redacted(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        tail: u32,
    ) -> Result<Vec<String>, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = native_app_root(&slice.deploy_slug);
        let unit_name = format!("wpmmcc-{}-{}", slice.deploy_slug, slice.binding.service_id);
        let n = tail.clamp(10, 500);
        let cmd = format!(
            "journalctl -u {u} -n {n} --no-pager 2>/dev/null || journalctl --user -u {u} -n {n} --no-pager 2>/dev/null || tail -n {n} {logdir}/{u}*.log 2>/dev/null || true",
            u = shell_single_quote(&unit_name),
            logdir = shell_single_quote(&format!("{base_dir}/shared/logs")),
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        Ok(out.stdout.lines().map(ToOwned::to_owned).collect())
    }

    async fn rollback(
        &self,
        ctx: &DriverContext<'_>,
        slice: &NodeDeploySlice,
        to_release: Option<&str>,
    ) -> Result<DeployApplyResult, RemoteDeployError> {
        let mut sess = SshClientSession::connect(ctx.target, ctx.auth).await?;
        let base_dir = native_app_root(&slice.deploy_slug);
        let target_ver = match to_release.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => v.to_string(),
            None => {
                let b = sess
                    .sftp_read_limited(&format!("{base_dir}/.previous_release"), 128)
                    .await
                    .map_err(|_| RemoteDeployError::NotFound("无上一原生版本记录".into()))?;
                let s = String::from_utf8_lossy(&b).trim().to_string();
                if s.is_empty() {
                    return Err(RemoteDeployError::NotFound("`.previous_release` 为空".into()));
                }
                s
            }
        };
        let unit_name = format!("wpmmcc-{}-{}", slice.deploy_slug, slice.binding.service_id);
        let rel_dir = format!("{base_dir}/releases/{target_ver}");
        let cmd = format!(
            "test -d {rd} && ln -sfn {rd} {cur} && (systemctl restart {u} 2>/dev/null || systemctl --user restart {u} 2>/dev/null || true)",
            rd = shell_single_quote(&rel_dir),
            cur = shell_single_quote(&format!("{base_dir}/current")),
            u = shell_single_quote(&unit_name),
        );
        let out = sess.exec_redacted(&cmd, Some(ctx.auth)).await?;
        sess.close().await;
        if out.exit_code != 0 {
            return Err(RemoteDeployError::ExecutionFailed(format!(
                "原生服务回滚至 `{target_ver}` 失败: {}",
                out.stderr
            )));
        }
        Ok(DeployApplyResult {
            driver_used: self.driver_id().to_string(),
            release_id: target_ver.clone(),
            endpoint_resolved: None,
            public_urls: vec![],
            message: format!("已原子切回原生版本 `{target_ver}` 并重启服务 `{unit_name}`"),
            log_excerpt: vec![],
        })
    }
}

fn walk_regular_files(dir: &std::path::Path) -> Result<Vec<std::path::PathBuf>, RemoteDeployError> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".env" || name == ".DS_Store" || name == "node_modules" || name == ".venv" {
            continue;
        }
        let meta = std::fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            out.extend(walk_regular_files(&entry.path())?);
        } else if meta.is_file() && meta.len() <= 32 * 1024 * 1024 {
            out.push(entry.path());
        }
    }
    Ok(out)
}
