//! Consolidated multi-server cluster orchestration (`ARCH-18` · W13-03):
//! Supports `fanout_lb_pool`, `docker_swarm`, `panel_cluster`, and `k3s_gitops` (Apache-2.0).

use wpmmcc_protocol::RemoteClusterSpecDto;

use crate::error::RemoteDeployError;
use crate::supervisors::render_caddyfile;

/// Synthesize Docker Swarm overlay stack deployment snippet (`deploy.replicas` + `update_config`).
pub fn render_swarm_stack_override(
    service_id: &str,
    image_ref: &str,
    spec: &RemoteClusterSpecDto,
    overlay_network: &str,
) -> String {
    let replicas = spec.replicas.max(1);
    format!(
        "services:\n\
         \x20 {service_id}:\n\
         \x20   image: {image_ref}\n\
         \x20   networks:\n\
         \x20     - {overlay_network}\n\
         \x20   deploy:\n\
         \x20     replicas: {replicas}\n\
         \x20     update_config:\n\
         \x20       parallelism: 1\n\
         \x20       delay: 5s\n\
         \x20       order: start-first\n\
         \x20       failure_action: rollback\n\
         networks:\n\
         \x20 {overlay_network}:\n\
         \x20   driver: overlay\n\
         \x20   attachable: true\n"
    )
}

/// Render standard K3s (Apache-2.0) Deployment + Service YAML when using `k3s_gitops` strategy.
pub fn render_k3s_manifest(
    slug: &str,
    service_id: &str,
    image_ref: &str,
    port: u16,
    spec: &RemoteClusterSpecDto,
) -> String {
    let replicas = spec.replicas.max(1);
    format!(
        "apiVersion: apps/v1\n\
         kind: Deployment\n\
         metadata:\n\
         \x20 name: {slug}-{service_id}\n\
         spec:\n\
         \x20 replicas: {replicas}\n\
         \x20 selector:\n\
         \x20   matchLabels:\n\
         \x20     app: {slug}-{service_id}\n\
         \x20 template:\n\
         \x20   metadata:\n\
         \x20     labels:\n\
         \x20       app: {slug}-{service_id}\n\
         \x20   spec:\n\
         \x20     containers:\n\
         \x20       - name: {service_id}\n\
         \x20         image: {image_ref}\n\
         \x20         ports:\n\
         \x20           - containerPort: {port}\n\
         ---\n\
         apiVersion: v1\n\
         kind: Service\n\
         metadata:\n\
         \x20 name: {slug}-{service_id}\n\
         spec:\n\
         \x20 selector:\n\
         \x20   app: {slug}-{service_id}\n\
         \x20 ports:\n\
         \x20   - port: {port}\n\
         \x20     targetPort: {port}\n"
    )
}

/// Render unified Caddy LB front-door configuration balancing across all `fanout_lb_pool` upstream nodes.
pub fn render_fanout_lb_caddyfile(
    domain: &str,
    tls_mode: &str,
    upstream_addrs: &[String],
    health_path: &str,
) -> Result<String, RemoteDeployError> {
    if upstream_addrs.is_empty() {
        return Err(RemoteDeployError::InvalidParam(
            "fanout_lb_pool 集群至少需要 1 个上游服务节点地址".into(),
        ));
    }
    Ok(render_caddyfile(domain, tls_mode, upstream_addrs, health_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_swarm_k3s_and_fanout_lb_manifests_cleanly() {
        let spec = RemoteClusterSpecDto {
            mode: "docker_swarm".into(),
            manager_target_id: Some("mgr-1".into()),
            worker_target_ids: vec!["wrk-1".into(), "wrk-2".into()],
            replicas: 3,
            lb_gateway_target_id: None,
            overlay_cidr: None,
        };
        let sw = render_swarm_stack_override("api", "ghcr.io/acme/api:1.0.0", &spec, "app_overlay");
        assert!(sw.contains("replicas: 3") && sw.contains("order: start-first"));

        let k3s = render_k3s_manifest("demo", "api", "ghcr.io/acme/api:1.0.0", 8080, &spec);
        assert!(k3s.contains("kind: Deployment") && k3s.contains("containerPort: 8080"));

        let lb = render_fanout_lb_caddyfile(
            "api.example.com",
            "caddy_auto",
            &["10.0.0.1:8080".into(), "10.0.0.2:8080".into()],
            "/health",
        )
        .unwrap();
        assert!(lb.contains("lb_policy least_conn"));
    }
}
