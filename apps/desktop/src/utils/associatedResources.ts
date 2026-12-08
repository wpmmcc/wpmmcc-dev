/**
 * T04 / M1 associated-resources read projection.
 *
 * Composes existing Owner read surfaces (brief template_lock + port_leases,
 * running_services_list, remote_plan_get, remote_target_list) into one
 * ID-stable view. No schema migration, no auto-start, no permission expansion.
 */

import type { GlobalViewId, ProjectViewId } from "../shell/navigation";
import type {
  PortLeaseDto,
  RemoteDeployBriefSummary,
  RemotePlanReportDto,
  RemoteTargetSummaryDto,
  RunningServiceSummaryDto,
  TemplateLockSummaryDto,
} from "../services/bridge";

export type ResourcePresence = "present" | "missing" | "unknown" | "unauthorized";

export type AssociatedResourceKind =
  | "project"
  | "template"
  | "runtime_service"
  | "port_lease"
  | "remote_target"
  | "agent";

export type AssociatedResourceJump =
  | { kind: "project_view"; view: ProjectViewId }
  | { kind: "global"; view: GlobalViewId };

export interface AssociatedResourceRow {
  kind: AssociatedResourceKind;
  /** Stable identity shown in both overview and owner workbenches. */
  id: string;
  presence: ResourcePresence;
  /** Optional secondary label (never used as identity). */
  label?: string;
  detail?: string;
  jump?: AssociatedResourceJump;
}

export interface AssociatedResourcesProjection {
  projectId: string;
  rows: AssociatedResourceRow[];
}

/** First-class workbench rails (T04) — jumps used by overview projection notes. */
export const WORKBENCH_ENTRIES = [
  {
    id: "projects",
    route: { kind: "global" as const, view: "home" as GlobalViewId },
    note: "Indexed projects + project overview",
  },
  {
    id: "containers",
    route: { kind: "global" as const, view: "containers" as GlobalViewId },
    note: "Global Containers rail (running_services_list / compose)",
  },
  {
    id: "servers",
    route: { kind: "global" as const, view: "servers" as GlobalViewId },
    note: "Global Servers rail (RemoteDeployPanel + Staging)",
  },
  {
    id: "agents",
    route: { kind: "global" as const, view: "agents" as GlobalViewId },
    note: "Global Agents rail (IssuesAgentsTab agents section)",
  },
  {
    id: "settings",
    route: { kind: "global" as const, view: "settings" as GlobalViewId },
    note: "SettingsView profile defaults & diagnostics",
  },
] as const;

/** @deprecated Use WORKBENCH_ENTRIES — kept for older test imports. */
export const WORKBENCH_ENTRY_STUBS = WORKBENCH_ENTRIES;

export type LoadFault = "missing" | "unauthorized" | "unknown" | null;

export interface ProjectAssociatedResourcesInput {
  projectId: string | null | undefined;
  templateLock?: TemplateLockSummaryDto | null;
  remoteDeploySummary?: RemoteDeployBriefSummary | null;
  portLeases?: readonly PortLeaseDto[] | null;
  runningServices?: readonly RunningServiceSummaryDto[] | null;
  remotePlan?: RemotePlanReportDto | null;
  remoteTargets?: readonly RemoteTargetSummaryDto[] | null;
  /** Fault classifying plan fetch failure (not "no plan file"). */
  remotePlanFault?: LoadFault;
  /** Fault classifying profile target-list fetch failure. */
  remoteTargetsFault?: LoadFault;
  /** Recommended adapters with real IDs (never invented). */
  agents?: readonly { id: string; name?: string; status?: string }[] | null;
  /** Recent agent runs for this project (IDs only). */
  agentRuns?: readonly { project_id: string; agent_id: string; status?: string }[] | null;
}

function collectPlanTargetIds(plan: RemotePlanReportDto | null | undefined): string[] {
  if (!plan) return [];
  const ids = new Set<string>();
  const active = (plan.active_profile ?? "").trim();
  const profiles = Array.isArray(plan.profiles) ? plan.profiles : [];
  const chosen =
    profiles.find((p) => p.profile_name === active) ??
    profiles[0] ??
    null;
  if (!chosen) return [];
  for (const binding of chosen.bindings ?? []) {
    const tid = (binding.target_id ?? "").trim();
    if (tid) ids.add(tid);
  }
  const cluster = chosen.cluster_spec;
  if (cluster) {
    for (const tid of [
      cluster.manager_target_id,
      cluster.lb_gateway_target_id,
      ...(cluster.worker_target_ids ?? []),
    ]) {
      const cleaned = (tid ?? "").trim();
      if (cleaned) ids.add(cleaned);
    }
  }
  return [...ids].sort();
}

/**
 * Build a read-only associated-resources projection for one project.
 * Presence is derived only from supplied Owner read results.
 */
export function projectAssociatedResources(
  input: ProjectAssociatedResourcesInput
): AssociatedResourcesProjection | null {
  const projectId = (input.projectId ?? "").trim();
  if (!projectId) return null;

  const rows: AssociatedResourceRow[] = [
    {
      kind: "project",
      id: projectId,
      presence: "present",
      jump: { kind: "project_view", view: "overview" },
    },
  ];

  const lock = input.templateLock ?? null;
  if (lock && (lock.template_id ?? "").trim()) {
    const version = (lock.template_version ?? "").trim() || "?";
    rows.push({
      kind: "template",
      id: lock.template_id.trim(),
      presence: "present",
      label: `${lock.template_id.trim()}@${version}`,
      detail: lock.origin_kind?.trim() || lock.logical_source?.trim() || undefined,
      jump: { kind: "project_view", view: "safety" },
    });
  } else {
    rows.push({
      kind: "template",
      id: "(unbound)",
      presence: "missing",
      detail: "no .template-lock.json",
      jump: { kind: "project_view", view: "safety" },
    });
  }

  const services = (input.runningServices ?? []).filter(
    (s) => s.project_id === projectId && !s.worktree_id
  );
  if (services.length === 0) {
    rows.push({
      kind: "runtime_service",
      id: "(none)",
      presence: "missing",
      detail: "running_services_list",
      jump: { kind: "global", view: "containers" },
    });
  } else {
    const sorted = [...services].sort((a, b) =>
      a.service_id.localeCompare(b.service_id)
    );
    for (const svc of sorted) {
      const state = svc.compose?.state;
      const port =
        svc.port != null
          ? `port ${svc.port}`
          : svc.compose?.published_ports?.[0]
            ? `host ${svc.compose.published_ports[0].host_port}`
            : undefined;
      rows.push({
        kind: "runtime_service",
        id: svc.service_id,
        presence: "present",
        label: svc.project_name || undefined,
        detail: [state, port].filter(Boolean).join(" · ") || undefined,
        jump: { kind: "global", view: "containers" },
      });
    }
  }

  const leases = (input.portLeases ?? []).filter((l) => l.project_id === projectId);
  if (leases.length > 0) {
    const sortedLeases = [...leases].sort((a, b) =>
      `${a.service_id}:${a.port}`.localeCompare(`${b.service_id}:${b.port}`)
    );
    for (const lease of sortedLeases) {
      rows.push({
        kind: "port_lease",
        id: `${lease.service_id}:${lease.port}`,
        presence: "present",
        detail: lease.updated_at || undefined,
        jump: { kind: "project_view", view: "environment" },
      });
    }
  }

  const planFault = input.remotePlanFault ?? null;
  const targetsFault = input.remoteTargetsFault ?? null;
  const planTargetIds = collectPlanTargetIds(input.remotePlan);
  const targetById = new Map(
    (input.remoteTargets ?? []).map((t) => [t.target_id, t] as const)
  );

  if (planFault === "unauthorized" || targetsFault === "unauthorized") {
    rows.push({
      kind: "remote_target",
      id: "(unauthorized)",
      presence: "unauthorized",
      detail: "remote_plan_get / remote_target_list",
      jump: { kind: "project_view", view: "resources" },
    });
  } else if (planFault === "unknown" || targetsFault === "unknown") {
    rows.push({
      kind: "remote_target",
      id: "(unknown)",
      presence: "unknown",
      detail: "remote read failed",
      jump: { kind: "project_view", view: "resources" },
    });
  } else if (planTargetIds.length === 0) {
    const summaryCount = input.remoteDeploySummary?.target_count ?? 0;
    if (summaryCount > 0) {
      rows.push({
        kind: "remote_target",
        id: `(summary:${summaryCount})`,
        presence: "unknown",
        detail: "brief remote_deploy_summary without plan target ids",
        jump: { kind: "project_view", view: "resources" },
      });
    } else {
      rows.push({
        kind: "remote_target",
        id: "(none)",
        presence: "missing",
        detail: "no plan bindings",
        jump: { kind: "project_view", view: "resources" },
      });
    }
  } else {
    for (const tid of planTargetIds) {
      const hit = targetById.get(tid);
      if (hit) {
        rows.push({
          kind: "remote_target",
          id: tid,
          presence: "present",
          label: hit.display_name || undefined,
          detail: `${hit.connection_kind} · ${hit.env_tier}`,
          jump: { kind: "project_view", view: "resources" },
        });
      } else {
        rows.push({
          kind: "remote_target",
          id: tid,
          presence: "missing",
          detail: "referenced in plan, not in remote_target_list",
          jump: { kind: "project_view", view: "resources" },
        });
      }
    }
  }

  const agentIds = new Map<string, { label?: string; detail?: string }>();
  for (const run of input.agentRuns ?? []) {
    if (run.project_id !== projectId) continue;
    const aid = (run.agent_id ?? "").trim();
    if (!aid) continue;
    const prev = agentIds.get(aid) ?? {};
    if (!prev.detail && run.status) prev.detail = String(run.status);
    agentIds.set(aid, prev);
  }
  for (const agent of input.agents ?? []) {
    const aid = (agent.id ?? "").trim();
    if (!aid) continue;
    const prev = agentIds.get(aid) ?? {};
    if (!prev.label && agent.name?.trim()) prev.label = agent.name.trim();
    if (!prev.detail && agent.status?.trim()) prev.detail = agent.status.trim();
    agentIds.set(aid, prev);
  }
  if (agentIds.size === 0) {
    rows.push({
      kind: "agent",
      id: "(none)",
      presence: "missing",
      detail: "recommended_agents / agent_runs",
      jump: { kind: "global", view: "agents" },
    });
  } else {
    const sorted = [...agentIds.entries()].sort(([a], [b]) => a.localeCompare(b));
    for (const [id, meta] of sorted) {
      rows.push({
        kind: "agent",
        id,
        presence: "present",
        label: meta.label,
        detail: meta.detail,
        jump: { kind: "global", view: "agents" },
      });
    }
  }

  return { projectId, rows };
}
