//! T04 · associated-resources read projection (CLI `project.resources.list` / `associated list`).
//!
//! Mirrors the desktop projector (`apps/desktop/src/utils/associatedResources.ts`):
//! compose existing Owner read surfaces into one ID-stable view. Never invents IDs;
//! missing / unauthorized / unknown stay explicit. No schema migration, auto-start,
//! or permission expansion. MCP stays 11/0 — this command is CLI-only.

use wpmmcc_protocol::{
    AgentAdapterStatus, AgentRunRecord, AgentRunStatus, PortLease, RemoteDeployBriefSummary,
    RemotePlanReportDto, RemoteTargetSummaryDto, RunningServiceSummary, ServiceRuntimeState,
    TemplateLockSummary,
};

/// Presence of one projected associated resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourcePresence {
    Present,
    Missing,
    Unknown,
    Unauthorized,
}

impl ResourcePresence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Missing => "missing",
            Self::Unknown => "unknown",
            Self::Unauthorized => "unauthorized",
        }
    }
}

/// Kind bucket for associated-resource rows (containers / servers / agents / …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociatedResourceKind {
    Project,
    Template,
    RuntimeService,
    PortLease,
    RemoteTarget,
    Agent,
}

impl AssociatedResourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Template => "template",
            Self::RuntimeService => "runtime_service",
            Self::PortLease => "port_lease",
            Self::RemoteTarget => "remote_target",
            Self::Agent => "agent",
        }
    }
}

/// One projected row; `id` is always a real Owner identity or an explicit sentinel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssociatedResourceRow {
    pub kind: AssociatedResourceKind,
    pub id: String,
    pub presence: ResourcePresence,
    pub label: Option<String>,
    pub detail: Option<String>,
}

/// Read-only associated-resources projection for one project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssociatedResourcesProjection {
    pub project_id: String,
    pub rows: Vec<AssociatedResourceRow>,
}

/// Fault classifying a remote read failure (not "no plan file").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadFault {
    Missing,
    Unauthorized,
    Unknown,
}

/// Inputs for the pure projector — only data already returned by Owner reads.
#[derive(Debug, Clone, Default)]
pub struct ProjectAssociatedResourcesInput<'a> {
    pub project_id: &'a str,
    pub template_lock: Option<&'a TemplateLockSummary>,
    pub remote_deploy_summary: Option<&'a RemoteDeployBriefSummary>,
    pub port_leases: &'a [PortLease],
    pub running_services: &'a [RunningServiceSummary],
    pub remote_plan: Option<&'a RemotePlanReportDto>,
    pub remote_targets: &'a [RemoteTargetSummaryDto],
    pub remote_plan_fault: Option<LoadFault>,
    pub remote_targets_fault: Option<LoadFault>,
    /// Recommended / observed agents with real adapter IDs (never invented).
    pub agents: &'a [AgentAdapterStatus],
    /// Recent agent runs for this project (IDs only; status becomes detail).
    pub agent_runs: &'a [AgentRunRecord],
}

fn collect_plan_target_ids(plan: &RemotePlanReportDto) -> Vec<String> {
    let mut ids = std::collections::BTreeSet::new();
    let active = plan.active_profile.trim();
    let chosen = plan
        .profiles
        .iter()
        .find(|p| p.profile_name == active)
        .or_else(|| plan.profiles.first());
    let Some(chosen) = chosen else {
        return Vec::new();
    };
    for binding in &chosen.bindings {
        let tid = binding.target_id.trim();
        if !tid.is_empty() {
            ids.insert(tid.to_string());
        }
    }
    if let Some(cluster) = &chosen.cluster_spec {
        for tid in cluster
            .manager_target_id
            .iter()
            .chain(cluster.lb_gateway_target_id.iter())
            .chain(cluster.worker_target_ids.iter())
        {
            let cleaned = tid.trim();
            if !cleaned.is_empty() {
                ids.insert(cleaned.to_string());
            }
        }
    }
    ids.into_iter().collect()
}

fn runtime_state_label(state: &ServiceRuntimeState) -> &'static str {
    match state {
        ServiceRuntimeState::Ready => "ready",
        ServiceRuntimeState::Running => "running",
        ServiceRuntimeState::Starting => "starting",
        ServiceRuntimeState::Restarting => "restarting",
        ServiceRuntimeState::Paused => "paused",
        ServiceRuntimeState::Unhealthy => "unhealthy",
        ServiceRuntimeState::Degraded => "degraded",
    }
}

fn agent_run_status_label(status: &AgentRunStatus) -> &'static str {
    match status {
        AgentRunStatus::Active => "active",
        AgentRunStatus::Completed => "completed",
        AgentRunStatus::Abandoned => "abandoned",
        AgentRunStatus::Unknown => "unknown",
    }
}

/// Build a read-only associated-resources projection for one project.
///
/// Returns `None` when `project_id` is empty (caller should surface a clear error).
pub fn project_associated_resources(
    input: ProjectAssociatedResourcesInput<'_>,
) -> Option<AssociatedResourcesProjection> {
    let project_id = input.project_id.trim();
    if project_id.is_empty() {
        return None;
    }

    let mut rows = vec![AssociatedResourceRow {
        kind: AssociatedResourceKind::Project,
        id: project_id.to_string(),
        presence: ResourcePresence::Present,
        label: None,
        detail: None,
    }];

    if let Some(lock) = input.template_lock {
        let tid = lock.template_id.trim();
        if !tid.is_empty() {
            let version = lock.template_version.trim();
            let version = if version.is_empty() { "?" } else { version };
            rows.push(AssociatedResourceRow {
                kind: AssociatedResourceKind::Template,
                id: tid.to_string(),
                presence: ResourcePresence::Present,
                label: Some(format!("{tid}@{version}")),
                detail: lock
                    .origin_kind
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| {
                        lock.logical_source
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    }),
            });
        } else {
            rows.push(AssociatedResourceRow {
                kind: AssociatedResourceKind::Template,
                id: "(unbound)".into(),
                presence: ResourcePresence::Missing,
                label: None,
                detail: Some("no .template-lock.json".into()),
            });
        }
    } else {
        rows.push(AssociatedResourceRow {
            kind: AssociatedResourceKind::Template,
            id: "(unbound)".into(),
            presence: ResourcePresence::Missing,
            label: None,
            detail: Some("no .template-lock.json".into()),
        });
    }

    let mut services: Vec<&RunningServiceSummary> = input
        .running_services
        .iter()
        .filter(|s| s.project_id == project_id && s.worktree_id.is_none())
        .collect();
    services.sort_by(|a, b| a.service_id.cmp(&b.service_id));
    if services.is_empty() {
        rows.push(AssociatedResourceRow {
            kind: AssociatedResourceKind::RuntimeService,
            id: "(none)".into(),
            presence: ResourcePresence::Missing,
            label: None,
            detail: Some("running_services_list".into()),
        });
    } else {
        for svc in services {
            let state = svc.compose.as_ref().map(|c| runtime_state_label(&c.state));
            let port = if let Some(p) = svc.port {
                Some(format!("port {p}"))
            } else {
                svc.compose
                    .as_ref()
                    .and_then(|c| c.published_ports.first())
                    .map(|pp| format!("host {}", pp.host_port))
            };
            let detail = [state, port.as_deref()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
            rows.push(AssociatedResourceRow {
                kind: AssociatedResourceKind::RuntimeService,
                id: svc.service_id.clone(),
                presence: ResourcePresence::Present,
                label: {
                    let name = svc.project_name.trim();
                    if name.is_empty() {
                        None
                    } else {
                        Some(name.to_string())
                    }
                },
                detail: if detail.is_empty() {
                    None
                } else {
                    Some(detail)
                },
            });
        }
    }

    let mut leases: Vec<&PortLease> = input
        .port_leases
        .iter()
        .filter(|l| l.project_id == project_id)
        .collect();
    leases.sort_by(|a, b| {
        format!("{}:{}", a.service_id, a.port).cmp(&format!("{}:{}", b.service_id, b.port))
    });
    for lease in leases {
        rows.push(AssociatedResourceRow {
            kind: AssociatedResourceKind::PortLease,
            id: format!("{}:{}", lease.service_id, lease.port),
            presence: ResourcePresence::Present,
            label: None,
            detail: {
                let u = lease.updated_at.trim();
                if u.is_empty() {
                    None
                } else {
                    Some(u.to_string())
                }
            },
        });
    }

    let plan_fault = input.remote_plan_fault;
    let targets_fault = input.remote_targets_fault;
    let plan_target_ids = input
        .remote_plan
        .map(collect_plan_target_ids)
        .unwrap_or_default();
    let target_by_id: std::collections::BTreeMap<&str, &RemoteTargetSummaryDto> = input
        .remote_targets
        .iter()
        .map(|t| (t.target_id.as_str(), t))
        .collect();

    if plan_fault == Some(LoadFault::Unauthorized)
        || targets_fault == Some(LoadFault::Unauthorized)
    {
        rows.push(AssociatedResourceRow {
            kind: AssociatedResourceKind::RemoteTarget,
            id: "(unauthorized)".into(),
            presence: ResourcePresence::Unauthorized,
            label: None,
            detail: Some("remote_plan_get / remote_target_list".into()),
        });
    } else if plan_fault == Some(LoadFault::Unknown) || targets_fault == Some(LoadFault::Unknown)
    {
        rows.push(AssociatedResourceRow {
            kind: AssociatedResourceKind::RemoteTarget,
            id: "(unknown)".into(),
            presence: ResourcePresence::Unknown,
            label: None,
            detail: Some("remote read failed".into()),
        });
    } else if plan_target_ids.is_empty() {
        let summary_count = input
            .remote_deploy_summary
            .map(|s| s.target_count)
            .unwrap_or(0);
        if summary_count > 0 {
            rows.push(AssociatedResourceRow {
                kind: AssociatedResourceKind::RemoteTarget,
                id: format!("(summary:{summary_count})"),
                presence: ResourcePresence::Unknown,
                label: None,
                detail: Some("brief remote_deploy_summary without plan target ids".into()),
            });
        } else {
            rows.push(AssociatedResourceRow {
                kind: AssociatedResourceKind::RemoteTarget,
                id: "(none)".into(),
                presence: ResourcePresence::Missing,
                label: None,
                detail: Some("no plan bindings".into()),
            });
        }
    } else {
        for tid in plan_target_ids {
            if let Some(hit) = target_by_id.get(tid.as_str()) {
                rows.push(AssociatedResourceRow {
                    kind: AssociatedResourceKind::RemoteTarget,
                    id: tid,
                    presence: ResourcePresence::Present,
                    label: {
                        let name = hit.display_name.trim();
                        if name.is_empty() {
                            None
                        } else {
                            Some(name.to_string())
                        }
                    },
                    detail: Some(format!("{} · {}", hit.connection_kind, hit.env_tier)),
                });
            } else {
                rows.push(AssociatedResourceRow {
                    kind: AssociatedResourceKind::RemoteTarget,
                    id: tid,
                    presence: ResourcePresence::Missing,
                    label: None,
                    detail: Some("referenced in plan, not in remote_target_list".into()),
                });
            }
        }
    }

    // Agents: real IDs from runs + recommended adapters only.
    let mut agent_ids = std::collections::BTreeMap::<String, (Option<String>, Option<String>)>::new();
    for run in input.agent_runs.iter().filter(|r| r.project_id == project_id) {
        let aid = run.agent_id.trim();
        if aid.is_empty() {
            continue;
        }
        let detail = Some(agent_run_status_label(&run.status).to_string());
        agent_ids
            .entry(aid.to_string())
            .and_modify(|e| {
                if e.1.is_none() {
                    e.1 = detail.clone();
                }
            })
            .or_insert((None, detail));
    }
    for agent in input.agents {
        let aid = agent.id.trim();
        if aid.is_empty() {
            continue;
        }
        let label = {
            let n = agent.name.trim();
            if n.is_empty() {
                None
            } else {
                Some(n.to_string())
            }
        };
        let detail = {
            let s = agent.status.trim();
            if s.is_empty() {
                None
            } else {
                Some(s.to_string())
            }
        };
        agent_ids
            .entry(aid.to_string())
            .and_modify(|e| {
                if e.0.is_none() {
                    e.0 = label.clone();
                }
                if e.1.is_none() {
                    e.1 = detail.clone();
                }
            })
            .or_insert((label, detail));
    }
    if agent_ids.is_empty() {
        rows.push(AssociatedResourceRow {
            kind: AssociatedResourceKind::Agent,
            id: "(none)".into(),
            presence: ResourcePresence::Missing,
            label: None,
            detail: Some("recommended_agents / agent_runs".into()),
        });
    } else {
        for (id, (label, detail)) in agent_ids {
            rows.push(AssociatedResourceRow {
                kind: AssociatedResourceKind::Agent,
                id,
                presence: ResourcePresence::Present,
                label,
                detail,
            });
        }
    }

    Some(AssociatedResourcesProjection {
        project_id: project_id.to_string(),
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wpmmcc_protocol::{
        ComposeServiceObservation, RemoteServiceBindingDto, RemotePlanProfileDto,
    };

    fn lock(id: &str, ver: &str) -> TemplateLockSummary {
        TemplateLockSummary {
            template_id: id.into(),
            template_version: ver.into(),
            primary_category: None,
            category: None,
            origin_kind: Some("official_builtin".into()),
            logical_source: None,
            source_path: "/templates/x".into(),
            managed_files_count: 1,
            signer_public_key_b64: None,
            pending_target_version: None,
        }
    }

    #[test]
    fn projects_stable_ids_without_inventing_or_crossing_projects() {
        let lock = lock("official/web-lite", "1.2.0");
        let leases = vec![
            PortLease {
                project_id: "proj_demo".into(),
                service_id: "web".into(),
                port: 18080,
                updated_at: "2026-05-01T00:00:00Z".into(),
            },
            PortLease {
                project_id: "other".into(),
                service_id: "noise".into(),
                port: 1,
                updated_at: "2026-05-01T00:00:00Z".into(),
            },
        ];
        let services = vec![
            RunningServiceSummary {
                project_id: "proj_demo".into(),
                project_name: "Demo".into(),
                worktree_id: None,
                service_id: "web".into(),
                pid: Some(42),
                port: Some(18080),
                preview_proxy_url: None,
                compose: Some(ComposeServiceObservation {
                    engine: "docker".into(),
                    state: ServiceRuntimeState::Ready,
                    published_ports: vec![],
                }),
                ownership_kind: "project".into(),
                environment_label: Some("default".into()),
            },
            RunningServiceSummary {
                project_id: "proj_other".into(),
                project_name: "Other".into(),
                worktree_id: None,
                service_id: "db".into(),
                pid: Some(1),
                port: Some(5432),
                preview_proxy_url: None,
                compose: None,
                ownership_kind: "project".into(),
                environment_label: Some("default".into()),
            },
        ];
        let plan = RemotePlanReportDto {
            project_id: "proj_demo".into(),
            revision: 1,
            active_profile: "staging".into(),
            profiles: vec![RemotePlanProfileDto {
                profile_name: "staging".into(),
                env_tier: "staging".into(),
                strategy: "compose_ssh".into(),
                domain: None,
                tls_mode: "off".into(),
                preserve_volumes: true,
                preserve_remote_env: true,
                interconnect: "none".into(),
                mirror_preset_override: None,
                bindings: vec![
                    RemoteServiceBindingDto {
                        service_id: "web".into(),
                        target_id: "tgt_ok".into(),
                        runtime_mode: "compose".into(),
                        panel_driver: None,
                        domain: None,
                        public_route: None,
                        tls_mode: None,
                        expose_policy: "loopback".into(),
                        depends_on: vec![],
                        cross_node_env_map: Default::default(),
                    },
                    RemoteServiceBindingDto {
                        service_id: "worker".into(),
                        target_id: "tgt_missing".into(),
                        runtime_mode: "compose".into(),
                        panel_driver: None,
                        domain: None,
                        public_route: None,
                        tls_mode: None,
                        expose_policy: "loopback".into(),
                        depends_on: vec![],
                        cross_node_env_map: Default::default(),
                    },
                ],
                cluster_spec: None,
            }],
            pending_proposals: vec![],
            active_staging_lease: None,
        };
        let targets = vec![RemoteTargetSummaryDto {
            target_id: "tgt_ok".into(),
            display_name: "Lab A".into(),
            env_tier: "staging".into(),
            connection_kind: "ssh".into(),
            host: "lab-a.internal".into(),
            mesh_ip: None,
            port: 22,
            os: None,
            arch: None,
            capabilities: vec![],
            labels: vec![],
            ssh: None,
            panel: None,
        }];
        let agents = vec![AgentAdapterStatus {
            id: "claude-code".into(),
            name: "Claude Code".into(),
            region: "global".into(),
            status: "recommended".into(),
            install_mode: "manual".into(),
            config_path: None,
            guided_snippet: None,
            skills_synced: false,
            skills_path: None,
            mcp_binary_exists: false,
            mcp_handshake_ok: true,
            supported_scopes: "project".into(),
            recommended: true,
        }];

        let projection = project_associated_resources(ProjectAssociatedResourcesInput {
            project_id: "proj_demo",
            template_lock: Some(&lock),
            remote_deploy_summary: None,
            port_leases: &leases,
            running_services: &services,
            remote_plan: Some(&plan),
            remote_targets: &targets,
            remote_plan_fault: None,
            remote_targets_fault: None,
            agents: &agents,
            agent_runs: &[],
        })
        .expect("projection");

        let by_key: std::collections::BTreeMap<String, ResourcePresence> = projection
            .rows
            .iter()
            .map(|r| (format!("{}:{}", r.kind.as_str(), r.id), r.presence))
            .collect();
        assert_eq!(by_key.get("project:proj_demo"), Some(&ResourcePresence::Present));
        assert_eq!(
            by_key.get("template:official/web-lite"),
            Some(&ResourcePresence::Present)
        );
        assert_eq!(
            by_key.get("runtime_service:web"),
            Some(&ResourcePresence::Present)
        );
        assert_eq!(
            by_key.get("port_lease:web:18080"),
            Some(&ResourcePresence::Present)
        );
        assert_eq!(
            by_key.get("remote_target:tgt_ok"),
            Some(&ResourcePresence::Present)
        );
        assert_eq!(
            by_key.get("remote_target:tgt_missing"),
            Some(&ResourcePresence::Missing)
        );
        assert_eq!(
            by_key.get("agent:claude-code"),
            Some(&ResourcePresence::Present)
        );
        assert!(!by_key.keys().any(|k| k.contains("noise")));
        assert!(!by_key.keys().any(|k| k.ends_with(":db")));
    }

    #[test]
    fn empty_project_id_returns_none_for_clear_cli_error() {
        assert!(project_associated_resources(ProjectAssociatedResourcesInput {
            project_id: "   ",
            ..Default::default()
        })
        .is_none());
    }

    #[test]
    fn unauthorized_remote_fault_is_explicit_sentinel() {
        let denied = project_associated_resources(ProjectAssociatedResourcesInput {
            project_id: "p1",
            remote_plan_fault: Some(LoadFault::Unauthorized),
            ..Default::default()
        })
        .expect("projection");
        let remote = denied
            .rows
            .iter()
            .find(|r| r.kind == AssociatedResourceKind::RemoteTarget)
            .expect("remote row");
        assert_eq!(remote.id, "(unauthorized)");
        assert_eq!(remote.presence, ResourcePresence::Unauthorized);

        let unbound = project_associated_resources(ProjectAssociatedResourcesInput {
            project_id: "p1",
            ..Default::default()
        })
        .expect("projection");
        assert_eq!(
            unbound
                .rows
                .iter()
                .find(|r| r.kind == AssociatedResourceKind::Template)
                .map(|r| r.presence),
            Some(ResourcePresence::Missing)
        );
        assert_eq!(
            unbound
                .rows
                .iter()
                .find(|r| r.kind == AssociatedResourceKind::RuntimeService)
                .map(|r| r.id.as_str()),
            Some("(none)")
        );
        assert_eq!(
            unbound
                .rows
                .iter()
                .find(|r| r.kind == AssociatedResourceKind::Agent)
                .map(|r| r.id.as_str()),
            Some("(none)")
        );
    }
}
