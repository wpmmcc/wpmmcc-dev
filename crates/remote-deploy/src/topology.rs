//! Multi-node dependency DAG sorting, cross-node private mesh endpoint resolution,
//! and least-privilege per-node `.env` sharding (`ARCH-18` · W13-01 / W13-02).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use wpmmcc_protocol::{RemoteNodeProbeDto, RemotePlanProfileDto, RemoteServiceBindingDto};

use crate::config::StoredRemoteTarget;
use crate::error::RemoteDeployError;

/// Verify acyclic service dependencies (`depends_on`) and compute layered wave execution order.
pub fn build_deployment_waves(
    profile: &RemotePlanProfileDto,
) -> Result<Vec<Vec<String>>, RemoteDeployError> {
    if profile.bindings.is_empty() {
        return Ok(Vec::new());
    }
    let mut service_ids: BTreeSet<&str> = BTreeSet::new();
    for b in &profile.bindings {
        service_ids.insert(b.service_id.as_str());
    }

    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for b in &profile.bindings {
        in_degree.entry(b.service_id.as_str()).or_insert(0);
        for dep in &b.depends_on {
            let dep_s = dep.as_str();
            if dep_s == b.service_id {
                return Err(RemoteDeployError::TopologyCycle(format!(
                    "服务 `{}` 不能依赖自身",
                    b.service_id
                )));
            }
            if !service_ids.contains(dep_s) {
                return Err(RemoteDeployError::InvalidParam(format!(
                    "服务 `{}` 声明的依赖 `{dep_s}` 未绑定在方案 `{}` 中",
                    b.service_id, profile.profile_name
                )));
            }
            *in_degree.entry(b.service_id.as_str()).or_insert(0) += 1;
            dependents.entry(dep_s).or_default().push(b.service_id.as_str());
        }
    }

    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter(|&(_, deg)| *deg == 0)
        .map(|(&id, _)| id)
        .collect();
    let mut waves: Vec<Vec<String>> = Vec::new();
    let mut visited = 0usize;

    while !queue.is_empty() {
        let wave_len = queue.len();
        let mut wave: Vec<String> = Vec::with_capacity(wave_len);
        let mut next_ready: Vec<&str> = Vec::new();
        for _ in 0..wave_len {
            let node = queue.pop_front().unwrap();
            wave.push(node.to_string());
            visited += 1;
            if let Some(children) = dependents.get(node) {
                for &child in children {
                    let deg = in_degree.get_mut(child).unwrap();
                    *deg -= 1;
                    if *deg == 0 {
                        next_ready.push(child);
                    }
                }
            }
        }
        wave.sort();
        waves.push(wave);
        next_ready.sort_unstable();
        for id in next_ready {
            queue.push_back(id);
        }
    }

    if visited != service_ids.len() {
        return Err(RemoteDeployError::TopologyCycle(format!(
            "方案 `{}` 的服务依赖图中存在环形依赖，无法确定分层上线顺序",
            profile.profile_name
        )));
    }
    Ok(waves)
}

/// Select the safest routable endpoint address for a target node prioritizing Mesh / Private LAN.
pub fn preferred_node_interconnect_addr(
    target: &StoredRemoteTarget,
    probe: Option<&RemoteNodeProbeDto>,
    interconnect: &str,
) -> (String, &'static str) {
    if interconnect != "public_direct_only" {
        if let Some(mesh) = target
            .mesh_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return (mesh.to_string(), "configured_mesh");
        }
        if let Some(ts_ip) = probe
            .and_then(|p| p.tailscale_ip.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return (ts_ip.to_string(), "tailscale_detected");
        }
    }
    if is_rfc1918_or_cgnat(&target.host) {
        return (target.host.clone(), "private_lan");
    }
    (target.host.clone(), "public_host")
}

/// True for private RFC1918 LAN (`10/8`, `172.16/12`, `192.168/16`), loopback, or Tailscale CGNAT (`100.64/10`).
pub fn is_rfc1918_or_cgnat(host: &str) -> bool {
    let Ok(ip) = host.trim().parse::<std::net::Ipv4Addr>() else {
        return host.ends_with(".internal") || host.ends_with(".ts.net");
    };
    let oct = ip.octets();
    oct[0] == 10
        || (oct[0] == 172 && (16..=31).contains(&oct[1]))
        || (oct[0] == 192 && oct[1] == 168)
        || (oct[0] == 100 && (64..=127).contains(&oct[1]))
        || ip.is_loopback()
}

/// Check cross-node connectivity rules & flag unencrypted public exposure of `private_mesh_only` services.
pub fn inspect_topology_warnings(
    profile: &RemotePlanProfileDto,
    targets: &[StoredRemoteTarget],
    probes: &[RemoteNodeProbeDto],
) -> Vec<String> {
    let mut warnings = Vec::new();
    for b in &profile.bindings {
        let Some(src_target) = targets.iter().find(|t| t.target_id == b.target_id) else {
            continue;
        };
        for dep_id in &b.depends_on {
            let Some(dep_binding) = profile.bindings.iter().find(|x| x.service_id == *dep_id) else {
                continue;
            };
            if dep_binding.target_id == b.target_id {
                continue;
            }
            if let Some(dep_target) = targets.iter().find(|t| t.target_id == dep_binding.target_id) {
                let dep_probe = probes.iter().find(|p| p.target_id == dep_target.target_id);
                let (addr, kind) =
                    preferred_node_interconnect_addr(dep_target, dep_probe, &profile.interconnect);
                if dep_binding.expose_policy == "private_mesh_only" && kind == "public_host" {
                    warnings.push(format!(
                        "跨机安全告警: `{}`({}) 依赖 `{}`({} @ {})，后者标记为 `private_mesh_only` 但未配置 Mesh/Tailscale/私网地址；建议打通 WireGuard/Tailscale 或使用 SSH 加密隧道。",
                        b.service_id,
                        src_target.target_id,
                        dep_binding.service_id,
                        dep_target.target_id,
                        addr
                    ));
                }
            }
        }
    }
    warnings
}

/// Render per-node sharded environment overrides resolving `{{endpoint:<service_id>}}` placeholders cleanly.
pub fn resolve_binding_cross_node_env(
    binding: &RemoteServiceBindingDto,
    service_endpoints: &BTreeMap<String, String>,
    shared_secrets: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (env_k, tmpl) in &binding.cross_node_env_map {
        let mut rendered = tmpl.clone();
        for (svc_id, ep) in service_endpoints {
            let needle = format!("{{{{endpoint:{svc_id}}}}}");
            if rendered.contains(&needle) {
                rendered = rendered.replace(&needle, ep);
            }
        }
        // Only inject Vault variables explicitly referenced via `${KEY}` in this node's mapping (least privilege!)
        for (sec_k, sec_v) in shared_secrets {
            let needle = format!("${{{sec_k}}}");
            if rendered.contains(&needle) {
                rendered = rendered.replace(&needle, sec_v);
            }
        }
        out.insert(env_k.clone(), rendered);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StoredRemoteTarget;

    fn dummy_binding(svc: &str, tgt: &str, deps: &[&str], policy: &str) -> RemoteServiceBindingDto {
        RemoteServiceBindingDto {
            service_id: svc.into(),
            target_id: tgt.into(),
            runtime_mode: "container_compose".into(),
            panel_driver: None,
            domain: None,
            public_route: None,
            tls_mode: None,
            expose_policy: policy.into(),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            cross_node_env_map: Default::default(),
        }
    }

    #[test]
    fn kahn_dag_builds_waves_and_rejects_cycles() {
        let mut prof = RemotePlanProfileDto {
            profile_name: "split".into(),
            env_tier: "production".into(),
            strategy: "multi_split".into(),
            domain: None,
            tls_mode: "caddy_auto".into(),
            preserve_volumes: true,
            preserve_remote_env: true,
            interconnect: "tailscale_mesh_preferred".into(),
            mirror_preset_override: None,
            bindings: vec![
                dummy_binding("web", "node-a", &["api"], "public_tls"),
                dummy_binding("api", "node-a", &["pg", "ollama"], "private_mesh_only"),
                dummy_binding("pg", "node-c", &[], "private_mesh_only"),
                dummy_binding("ollama", "node-b", &[], "private_mesh_only"),
            ],
            cluster_spec: None,
        };
        let waves = build_deployment_waves(&prof).unwrap();
        assert_eq!(waves.len(), 3);
        assert_eq!(waves[0], vec!["ollama".to_string(), "pg".to_string()]);
        assert_eq!(waves[1], vec!["api".to_string()]);
        assert_eq!(waves[2], vec!["web".to_string()]);

        // Inject cycle: pg -> web -> api -> pg
        prof.bindings[2].depends_on.push("web".into());
        let err = build_deployment_waves(&prof).unwrap_err();
        assert!(matches!(err, RemoteDeployError::TopologyCycle(_)));
    }

    #[test]
    fn cross_node_env_replaces_endpoints_and_flags_exposed_public_db() {
        let t_web = StoredRemoteTarget {
            target_id: "node-a".into(),
            display_name: "Web".into(),
            env_tier: "production".into(),
            connection_kind: "ssh".into(),
            host: "203.0.113.1".into(),
            mesh_ip: Some("100.64.0.1".into()),
            port: 22,
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            capabilities: vec![],
            labels: vec![],
            ssh_config: None,
            panel_config: None,
        };
        let t_pg_public = StoredRemoteTarget {
            target_id: "node-pg".into(),
            mesh_ip: None,
            host: "198.51.100.5".into(),
            ..t_web.clone()
        };
        let mut b_api = dummy_binding("api", "node-a", &["pg"], "private_mesh_only");
        b_api.cross_node_env_map.insert(
            "DATABASE_URL".into(),
            "postgres://app:${PG_PASS}@{{endpoint:pg}}/mydb".into(),
        );
        let prof = RemotePlanProfileDto {
            profile_name: "split".into(),
            env_tier: "production".into(),
            strategy: "multi_split".into(),
            domain: None,
            tls_mode: "caddy_auto".into(),
            preserve_volumes: true,
            preserve_remote_env: true,
            interconnect: "tailscale_mesh_preferred".into(),
            mirror_preset_override: None,
            bindings: vec![b_api.clone(), dummy_binding("pg", "node-pg", &[], "private_mesh_only")],
            cluster_spec: None,
        };

        let warns = inspect_topology_warnings(&prof, &[t_web, t_pg_public], &[]);
        assert_eq!(warns.len(), 1);
        assert!(warns[0].contains("private_mesh_only"));

        let mut eps = BTreeMap::new();
        eps.insert("pg".into(), "100.64.0.9:5432".into());
        let mut secs = BTreeMap::new();
        secs.insert("PG_PASS".into(), "secret-xyz".into());
        secs.insert("STRIPE_KEY".into(), "sk_test_ignored".into());
        let resolved = resolve_binding_cross_node_env(&b_api, &eps, &secs);
        assert_eq!(
            resolved.get("DATABASE_URL").map(String::as_str),
            Some("postgres://app:secret-xyz@100.64.0.9:5432/mydb")
        );
        assert!(!resolved.values().any(|v| v.contains("sk_test_ignored")));
    }
}
