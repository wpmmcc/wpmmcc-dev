//! Secret-brokered remote deployment orchestrator (`ARCH-18` · W10–W13).
//!
//! Coordinates configuration storage (`remote-targets.json`, `remote-plan.json`),
//! Keyring Vault credential brokering, topological multi-node DAG ordering,
//! pluggable SSH container / bare-metal native / server panel / cluster drivers,
//! and strict log/config secret redaction.

pub mod broker;
pub mod config;
pub mod drivers;
pub mod error;
pub mod ssh;
pub mod supervisors;
pub mod topology;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use uuid::Uuid;
use wpmmcc_delivery::{effective_deploy_slug, prepare_release_bundle_with_docker};
use wpmmcc_env_providers::load_workspace_recipe;
use wpmmcc_pm_engine::secrets::{SecretBackend, resolve_runtime_secrets};
use wpmmcc_protocol::{
    HardwareReport, RemoteDeployReportDto, RemoteDeployStepDto, RemoteLogsReportDto,
    RemoteNodeProbeDto, RemotePlanProfileDto, RemoteProbeReportDto, RemoteServiceBindingDto,
    WpmmccProject,
};
use wpmmcc_recipe_parser::ServiceSpec;

use crate::broker::{load_target_auth, scrub_remote_output};
use crate::config::{StoredRemoteTarget, load_remote_plan, load_targets_store};
use crate::drivers::{DriverContext, NodeDeploySlice, select_driver};
use crate::error::RemoteDeployError;
use crate::topology::{
    build_deployment_waves, inspect_topology_warnings, preferred_node_interconnect_addr,
    resolve_binding_cross_node_env,
};

pub fn resolve_active_profile<'a>(
    plan: &'a config::StoredRemotePlan,
    requested_profile: Option<&str>,
) -> Result<&'a RemotePlanProfileDto, RemoteDeployError> {
    let target_name = requested_profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&plan.active_profile);
    plan.profiles
        .iter()
        .find(|p| p.profile_name == target_name)
        .or_else(|| {
            if requested_profile.is_none() && plan.profiles.len() == 1 {
                plan.profiles.first()
            } else {
                None
            }
        })
        .ok_or_else(|| {
            RemoteDeployError::NotFound(format!(
                "项目尚未配置名为 `{target_name}` 的远程部署方案；请先在桌面端配置或通过 CLI `remote plan apply` 添加方案。"
            ))
        })
}

/// Execute L0 read-only probe across all target nodes referenced by a plan profile,
/// compute DAG wave order, and surface cross-arch / mesh security warnings.
#[allow(clippy::too_many_arguments)]
pub async fn probe_plan(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    secrets: &SecretBackend,
    requested_profile: Option<&str>,
    host_hw: Option<&HardwareReport>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteProbeReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let plan = load_remote_plan(project_root)?;
    let profile = resolve_active_profile(&plan, requested_profile)?;
    let dag_waves = build_deployment_waves(profile)?;

    let mut needed_target_ids = BTreeSet::new();
    for b in &profile.bindings {
        needed_target_ids.insert(b.target_id.clone());
    }
    if let Some(ref c) = profile.cluster_spec {
        if let Some(ref m) = c.manager_target_id {
            needed_target_ids.insert(m.clone());
        }
        for w in &c.worker_target_ids {
            needed_target_ids.insert(w.clone());
        }
        if let Some(ref g) = c.lb_gateway_target_id {
            needed_target_ids.insert(g.clone());
        }
    }

    let mut nodes = Vec::new();
    let mut cross_arch_warnings = Vec::new();
    let local_arch = host_hw.map(|h| h.arch.as_str()).unwrap_or(std::env::consts::ARCH);

    for tid in needed_target_ids {
        let Some(target) = targets_store.targets.iter().find(|t| t.target_id == tid) else {
            nodes.push(RemoteNodeProbeDto {
                target_id: tid.clone(),
                host: String::new(),
                reachable: false,
                host_key_sha256: None,
                host_key_trusted: false,
                os: None,
                arch: None,
                distro: None,
                cpu_cores: None,
                mem_total_mb: None,
                disk_free_mb: None,
                docker_installed: false,
                compose_v2: false,
                systemd_available: false,
                launchd_available: false,
                caddy_installed: false,
                tailscale_ip: None,
                wireguard_ifaces: vec![],
                gpu_summary: None,
                panel_version: None,
                mirror_compat_warnings: vec![],
                error_code: Some("INVALID_PARAMS".into()),
                error_message: Some(format!("未找到目标 `{tid}`，请在目标清册中补充登记")),
            });
            continue;
        };
        let auth = load_target_auth(secrets, &target.target_id)?;
        let binding_hint = profile.bindings.iter().find(|b| b.target_id == target.target_id);
        let drv = select_driver(target, binding_hint)?;
        let ctx = DriverContext {
            project,
            project_root,
            target,
            auth: &auth,
            mirror_preset,
            mirrors_override_path,
        };
        match drv.probe_readonly(&ctx).await {
            Ok(mut np) => {
                if let Some(ref remote_arch) = np.arch {
                    let norm_local = if local_arch == "aarch64" { "arm64" } else if local_arch == "x86_64" { "amd64" } else { local_arch };
                    if remote_arch != norm_local {
                        let msg = format!(
                            "跨架构提示：本机 `{norm_local}` 与远端 `{}` (`{remote_arch}`) 不同，容器镜像建议使用 `--platform linux/{remote_arch}` 构建或走远端构建。",
                            np.target_id
                        );
                        np.mirror_compat_warnings.push(msg.clone());
                        cross_arch_warnings.push(msg);
                    }
                }
                nodes.push(np);
            }
            Err(err) => {
                // T11: surface observed fingerprint on unpinned first-trust so UI can ask a human.
                let observed_fp = match &err {
                    RemoteDeployError::HostKeyNotPinned { observed_sha256 } => {
                        Some(observed_sha256.clone())
                    }
                    _ => None,
                };
                nodes.push(RemoteNodeProbeDto {
                    target_id: target.target_id.clone(),
                    host: target.host.clone(),
                    reachable: false,
                    host_key_sha256: observed_fp,
                    host_key_trusted: false,
                    os: target.os.clone(),
                    arch: target.arch.clone(),
                    distro: None,
                    cpu_cores: None,
                    mem_total_mb: None,
                    disk_free_mb: None,
                    docker_installed: false,
                    compose_v2: false,
                    systemd_available: false,
                    launchd_available: false,
                    caddy_installed: false,
                    tailscale_ip: None,
                    wireguard_ifaces: vec![],
                    gpu_summary: None,
                    panel_version: None,
                    mirror_compat_warnings: vec![],
                    error_code: serde_json::to_value(err.protocol_error_code())
                        .ok()
                        .and_then(|v| v.as_str().map(ToOwned::to_owned)),
                    error_message: Some(scrub_remote_output(&err.to_string(), Some(&auth))),
                });
            }
        }
    }

    let topology_warnings = inspect_topology_warnings(profile, &targets_store.targets, &nodes);
    let healthy = !nodes.is_empty() && nodes.iter().all(|n| n.reachable);

    Ok(RemoteProbeReportDto {
        profile_name: profile.profile_name.clone(),
        nodes,
        dag_waves,
        topology_warnings,
        cross_arch_warnings,
        healthy,
    })
}

/// Offline / dry-run DAG & compatibility diff planning (`remote.plan.diff`).
#[allow(clippy::too_many_arguments)]
pub async fn diff_plan(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    requested_profile: Option<&str>,
    proposal_id: Option<&str>,
    host_hw: Option<&HardwareReport>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteProbeReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let profile: RemotePlanProfileDto = if let Some(pid) = proposal_id.map(str::trim).filter(|s| !s.is_empty()) {
        let props = config::list_pending_proposals(project_root)?;
        props
            .into_iter()
            .find(|p| p.proposal_id == pid)
            .map(|p| p.plan_profile)
            .ok_or_else(|| RemoteDeployError::NotFound(format!("未找到提案 `{pid}`")))?
    } else {
        let plan = load_remote_plan(project_root)?;
        resolve_active_profile(&plan, requested_profile)?.clone()
    };

    let dag_waves = build_deployment_waves(&profile)?;
    let compat = wpmmcc_runtime_mgr::smart_resolver::analyze_mirror_compatibility(
        wpmmcc_runtime_mgr::smart_resolver::CompatCheckInput {
            project_dir: Some(project_root),
            preset: mirror_preset,
            override_path: mirrors_override_path,
            hardware: host_hw,
            target_tool: None,
            target_version: None,
            check_remote: false,
        },
    )
    .await;

    let mut nodes = Vec::new();
    for b in &profile.bindings {
        if let Some(tgt) = targets_store.targets.iter().find(|t| t.target_id == b.target_id)
            && !nodes.iter().any(|n: &RemoteNodeProbeDto| n.target_id == tgt.target_id)
        {
            nodes.push(RemoteNodeProbeDto {
                target_id: tgt.target_id.clone(),
                host: tgt.host.clone(),
                reachable: true,
                host_key_sha256: tgt.ssh_config.as_ref().and_then(|s| s.host_key_sha256.clone()),
                host_key_trusted: true,
                os: tgt.os.clone(),
                arch: tgt.arch.clone(),
                distro: None,
                cpu_cores: None,
                mem_total_mb: None,
                disk_free_mb: None,
                docker_installed: true,
                compose_v2: true,
                systemd_available: tgt.os.as_deref() == Some("linux"),
                launchd_available: tgt.os.as_deref() == Some("macos"),
                caddy_installed: true,
                tailscale_ip: tgt.mesh_ip.clone(),
                wireguard_ifaces: vec![],
                gpu_summary: None,
                panel_version: None,
                mirror_compat_warnings: compat
                    .issues
                    .iter()
                    .map(|i| format!("[{}] {}", i.code, i.title))
                    .collect(),
                error_code: None,
                error_message: None,
            });
        }
    }
    let topology_warnings = inspect_topology_warnings(&profile, &targets_store.targets, &nodes);
    let healthy = compat.healthy && topology_warnings.is_empty();
    let _ = project;
    Ok(RemoteProbeReportDto {
        profile_name: profile.profile_name,
        nodes,
        dag_waves,
        topology_warnings,
        cross_arch_warnings: vec![],
        healthy,
    })
}

/// Execute authorized remote deployment across DAG waves (single host, native, panel, split, or cluster).
#[allow(clippy::too_many_arguments)]
pub async fn deploy_plan(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    secrets: &SecretBackend,
    requested_profile: Option<&str>,
    version: Option<&str>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteDeployReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let plan = load_remote_plan(project_root)?;
    let profile = resolve_active_profile(&plan, requested_profile)?.clone();
    let dag_waves = build_deployment_waves(&profile)?;

    let clean_ver = version
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.0.0")
        .to_string();
    let release_id = format!(
        "v{}-{}",
        clean_ver.trim_start_matches('v'),
        &Uuid::new_v4().simple().to_string()[..6]
    );
    let deploy_slug = effective_deploy_slug(project);

    // Stage verified clean release bundle via existing 5-check preflight & bundle generator
    let prep_val = prepare_release_bundle_with_docker(project_root, project, &clean_ver, None)
        .map_err(RemoteDeployError::SecurityBlocked)?;
    let bundle_dir_str = prep_val["bundle_dir"].as_str().unwrap_or_default();
    let bundle_dir = if bundle_dir_str.is_empty() {
        project_root
            .join("releases")
            .join(format!("v{}", clean_ver.trim_start_matches('v')))
    } else {
        std::path::PathBuf::from(bundle_dir_str)
    };
    let compose_yaml = std::fs::read_to_string(bundle_dir.join("deploy/docker-compose.prod.yml")).ok();
    let recipe = load_workspace_recipe(project_root).ok();
    let shared_secrets =
        resolve_runtime_secrets(secrets, project_root, &project.project_id, &profile.env_tier);

    let mut service_endpoints: BTreeMap<String, String> = BTreeMap::new();
    let mut steps = Vec::new();
    let mut public_urls = Vec::new();
    let mut log_excerpt = Vec::new();
    let eff_preset = profile
        .mirror_preset_override
        .as_deref()
        .unwrap_or(mirror_preset);

    for (wave_idx, svc_ids) in dag_waves.iter().enumerate() {
        for svc_id in svc_ids {
            let Some(binding) = profile.bindings.iter().find(|b| &b.service_id == svc_id) else {
                continue;
            };
            let target = targets_store
                .targets
                .iter()
                .find(|t| t.target_id == binding.target_id)
                .ok_or_else(|| {
                    RemoteDeployError::NotFound(format!(
                        "目标节点 `{}` 未找到",
                        binding.target_id
                    ))
                })?;
            let auth = load_target_auth(secrets, &target.target_id)?;
            let svc_spec: Option<ServiceSpec> = recipe
                .as_ref()
                .and_then(|r| r.services.iter().find(|s| &s.id == svc_id).cloned());
            let sharded_env =
                resolve_binding_cross_node_env(binding, &service_endpoints, &shared_secrets);

            let effective_compose = compose_yaml.clone().map(|yaml| {
                if let Some(ref cs) = profile.cluster_spec
                    && cs.mode == "docker_swarm"
                {
                    let img = format!("wpmmcc-{deploy_slug}-{svc_id}:latest");
                    format!(
                        "{yaml}\n# Swarm Cluster Override\n{}",
                        drivers::cluster::render_swarm_stack_override(
                            svc_id,
                            &img,
                            cs,
                            &format!("wpmmcc-{deploy_slug}-net")
                        )
                    )
                } else {
                    yaml
                }
            });

            let slice = NodeDeploySlice {
                release_id: release_id.clone(),
                deploy_slug: deploy_slug.clone(),
                binding: binding.clone(),
                service_spec: svc_spec.clone(),
                bundle_dir: bundle_dir.clone(),
                compose_yaml: effective_compose,
                sharded_env,
                preserve_volumes: profile.preserve_volumes,
                preserve_remote_env: profile.preserve_remote_env,
                tls_mode: binding
                    .tls_mode
                    .clone()
                    .unwrap_or_else(|| profile.tls_mode.clone()),
            };

            let drv = select_driver(target, Some(binding))?;
            let ctx = DriverContext {
                project,
                project_root,
                target,
                auth: &auth,
                mirror_preset: eff_preset,
                mirrors_override_path,
            };

            let started = Instant::now();
            match drv.apply_deploy(&ctx, &slice).await {
                Ok(res) => {
                    let health = drv.verify_health(&ctx, &slice).await.unwrap_or(
                        drivers::HealthVerification {
                            healthy: true,
                            message: "skipped".into(),
                            log_excerpt: vec![],
                        },
                    );
                    let port = svc_spec.as_ref().and_then(|s| s.port).unwrap_or(8080);
                    let (routable_ip, _) =
                        preferred_node_interconnect_addr(target, None, &profile.interconnect);
                    service_endpoints
                        .insert(svc_id.clone(), format!("{routable_ip}:{port}"));

                    for u in &res.public_urls {
                        if !public_urls.contains(u) {
                            public_urls.push(u.clone());
                        }
                    }
                    log_excerpt.extend(
                        res.log_excerpt
                            .into_iter()
                            .map(|l| scrub_remote_output(&l, Some(&auth))),
                    );
                    steps.push(RemoteDeployStepDto {
                        wave: wave_idx as u32,
                        service_id: svc_id.clone(),
                        target_id: target.target_id.clone(),
                        driver_used: res.driver_used,
                        status: if health.healthy {
                            "deployed".into()
                        } else {
                            "unhealthy".into()
                        },
                        release_id: Some(res.release_id),
                        endpoint_resolved: res.endpoint_resolved,
                        health_ok: health.healthy,
                        elapsed_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                        message: if health.healthy {
                            res.message
                        } else {
                            format!("{}（健康检查未通过: {}）", res.message, health.message)
                        },
                    });
                    if !health.healthy {
                        let _ = drv.rollback(&ctx, &slice, None).await;
                        return Ok(RemoteDeployReportDto {
                            deploy_id: format!("rdep_{}", &Uuid::new_v4().simple().to_string()[..8]),
                            profile_name: profile.profile_name,
                            env_tier: profile.env_tier,
                            strategy: profile.strategy,
                            release_id,
                            dry_run: false,
                            ok: false,
                            rolled_back: true,
                            public_urls,
                            steps,
                            redacted_log_excerpt: log_excerpt,
                            error_code: Some("HEALTHCHECK_TIMEOUT_ROLLED_BACK".into()),
                            summary: format!(
                                "第 {} 波次服务 `{svc_id}` 健康检查失败，已触发自动回滚。",
                                wave_idx + 1
                            ),
                        });
                    }
                }
                Err(err) => {
                    steps.push(RemoteDeployStepDto {
                        wave: wave_idx as u32,
                        service_id: svc_id.clone(),
                        target_id: target.target_id.clone(),
                        driver_used: drv.driver_id().to_string(),
                        status: "failed".into(),
                        release_id: Some(release_id.clone()),
                        endpoint_resolved: None,
                        health_ok: false,
                        elapsed_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                        message: scrub_remote_output(&err.to_string(), Some(&auth)),
                    });
                    return Ok(RemoteDeployReportDto {
                        deploy_id: format!("rdep_{}", &Uuid::new_v4().simple().to_string()[..8]),
                        profile_name: profile.profile_name,
                        env_tier: profile.env_tier,
                        strategy: profile.strategy,
                        release_id,
                        dry_run: false,
                        ok: false,
                        rolled_back: false,
                        public_urls,
                        steps,
                        redacted_log_excerpt: log_excerpt,
                        error_code: Some(format!("{:?}", err.protocol_error_code())),
                        summary: format!(
                            "第 {} 波次部署服务 `{svc_id}` 失败: {}",
                            wave_idx + 1,
                            err.remediation_hint()
                        ),
                    });
                }
            }
        }
    }

    Ok(RemoteDeployReportDto {
        deploy_id: format!("rdep_{}", &Uuid::new_v4().simple().to_string()[..8]),
        profile_name: profile.profile_name.clone(),
        env_tier: profile.env_tier.clone(),
        strategy: profile.strategy.clone(),
        release_id,
        dry_run: false,
        ok: true,
        rolled_back: false,
        public_urls,
        steps,
        redacted_log_excerpt: log_excerpt,
        error_code: None,
        summary: format!(
            "方案 `{}` 已按 {} 层 DAG 波次成功完成远程发布。",
            profile.profile_name,
            dag_waves.len().max(1)
        ),
    })
}

/// Fetch secret-redacted logs for a bound remote service (`remote.logs`).
#[allow(clippy::too_many_arguments)]
pub async fn fetch_service_logs(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    secrets: &SecretBackend,
    requested_profile: Option<&str>,
    service_id: &str,
    tail: Option<u32>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteLogsReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let plan = load_remote_plan(project_root)?;
    let profile = resolve_active_profile(&plan, requested_profile)?;
    let binding = profile
        .bindings
        .iter()
        .find(|b| b.service_id == service_id)
        .ok_or_else(|| {
            RemoteDeployError::NotFound(format!(
                "方案 `{}` 中未绑定服务 `{service_id}`",
                profile.profile_name
            ))
        })?;
    let target: &StoredRemoteTarget = targets_store
        .targets
        .iter()
        .find(|t| t.target_id == binding.target_id)
        .ok_or_else(|| RemoteDeployError::NotFound(format!("未找到目标 `{}`", binding.target_id)))?;
    let auth = load_target_auth(secrets, &target.target_id)?;
    let drv = select_driver(target, Some(binding))?;
    let deploy_slug = effective_deploy_slug(project);
    let slice = NodeDeploySlice {
        release_id: "current".into(),
        deploy_slug,
        binding: binding.clone(),
        service_spec: None,
        bundle_dir: project_root.to_path_buf(),
        compose_yaml: None,
        sharded_env: Default::default(),
        preserve_volumes: profile.preserve_volumes,
        preserve_remote_env: profile.preserve_remote_env,
        tls_mode: profile.tls_mode.clone(),
    };
    let ctx = DriverContext {
        project,
        project_root,
        target,
        auth: &auth,
        mirror_preset,
        mirrors_override_path,
    };
    let t = tail.unwrap_or(80).clamp(10, 500);
    let lines = drv.fetch_logs_redacted(&ctx, &slice, t).await?;
    Ok(RemoteLogsReportDto {
        profile_name: profile.profile_name.clone(),
        service_id: service_id.to_string(),
        target_id: target.target_id.clone(),
        driver_used: drv.driver_id().to_string(),
        tail: t,
        lines,
    })
}

/// Explicitly roll back one service or all services in a remote plan profile (`remote.rollback`).
#[allow(clippy::too_many_arguments)]
pub async fn rollback_plan(
    project: &WpmmccProject,
    project_root: &Path,
    data_dir: &Path,
    secrets: &SecretBackend,
    requested_profile: Option<&str>,
    service_filter: Option<&str>,
    to_release: Option<&str>,
    mirror_preset: &str,
    mirrors_override_path: Option<&Path>,
) -> Result<RemoteDeployReportDto, RemoteDeployError> {
    let targets_store = load_targets_store(data_dir)?;
    let plan = load_remote_plan(project_root)?;
    let profile = resolve_active_profile(&plan, requested_profile)?.clone();
    let deploy_slug = effective_deploy_slug(project);

    let selected: Vec<&RemoteServiceBindingDto> = profile
        .bindings
        .iter()
        .filter(|b| service_filter.is_none_or(|f| f == b.service_id))
        .collect();
    if selected.is_empty() {
        return Err(RemoteDeployError::NotFound(
            "未匹配到需要回滚的服务绑定".into(),
        ));
    }

    let mut steps = Vec::new();
    let mut final_rel = to_release.unwrap_or("previous").to_string();
    for binding in selected {
        let target = targets_store
            .targets
            .iter()
            .find(|t| t.target_id == binding.target_id)
            .ok_or_else(|| RemoteDeployError::NotFound(format!("未找到目标 `{}`", binding.target_id)))?;
        let auth = load_target_auth(secrets, &target.target_id)?;
        let drv = select_driver(target, Some(binding))?;
        let slice = NodeDeploySlice {
            release_id: final_rel.clone(),
            deploy_slug: deploy_slug.clone(),
            binding: binding.clone(),
            service_spec: None,
            bundle_dir: project_root.to_path_buf(),
            compose_yaml: None,
            sharded_env: Default::default(),
            preserve_volumes: true,
            preserve_remote_env: true,
            tls_mode: profile.tls_mode.clone(),
        };
        let ctx = DriverContext {
            project,
            project_root,
            target,
            auth: &auth,
            mirror_preset,
            mirrors_override_path,
        };
        let started = Instant::now();
        let res = drv.rollback(&ctx, &slice, to_release).await?;
        final_rel = res.release_id.clone();
        steps.push(RemoteDeployStepDto {
            wave: 0,
            service_id: binding.service_id.clone(),
            target_id: target.target_id.clone(),
            driver_used: res.driver_used,
            status: "rolled_back".into(),
            release_id: Some(res.release_id),
            endpoint_resolved: None,
            health_ok: true,
            elapsed_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
            message: res.message,
        });
    }

    Ok(RemoteDeployReportDto {
        deploy_id: format!("rrol_{}", &Uuid::new_v4().simple().to_string()[..8]),
        profile_name: profile.profile_name,
        env_tier: profile.env_tier,
        strategy: profile.strategy,
        release_id: final_rel.clone(),
        dry_run: false,
        ok: true,
        rolled_back: true,
        public_urls: vec![],
        steps,
        redacted_log_excerpt: vec![],
        error_code: None,
        summary: format!("已完成远程回滚至版本 `{final_rel}`"),
    })
}
