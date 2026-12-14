/** Human/CLI isomorphic project one-pager from brief_get payload. */

export interface ProjectOnePagerInput {
  project?: {
    name?: string;
    profile?: string;
    project_id?: string;
    mode?: string;
    governance_level?: string;
    spec_frozen?: boolean;
  } | null;
  spec?: {
    title?: string;
    summary_plain?: string;
    status?: string;
    acceptance_criteria?: string[];
  } | null;
  open_issues_count?: number;
  pending_decisions_count?: number;
  board_cards_count?: number;
  docker_readiness?: string | null;
  advisory_notes?: string[];
  associated_resources?: {
    rows?: Array<{
      kind?: string;
      id?: string;
      presence?: string;
      label?: string | null;
      detail?: string | null;
    }>;
  } | null;
  remote_deploy_summary?: { active_profile?: string | null } | null;
}

export function formatProjectOnePager(data: ProjectOnePagerInput): string {
  const name = data.project?.name ?? "(unnamed)";
  const profile = data.project?.profile ?? "—";
  const mode = data.project?.mode ?? "—";
  const frozen = data.project?.spec_frozen ? "frozen" : "draft";
  const specTitle = data.spec?.title?.trim() || "(no spec)";
  const specStatus = data.spec?.status ?? frozen;
  const criteria = (data.spec?.acceptance_criteria ?? []).length;
  const openIssues = data.open_issues_count ?? 0;
  const decisions = data.pending_decisions_count ?? 0;
  const boardCards = data.board_cards_count ?? 0;
  const rows = data.associated_resources?.rows ?? [];
  const envs = rows.filter((r) => (r.kind ?? "").includes("env") || (r.kind ?? "") === "environment");
  const servers = rows.filter((r) => (r.kind ?? "").includes("server") || (r.kind ?? "") === "remote");
  const envLine =
    envs.length === 0
      ? rows.length > 0
        ? `resources: ${rows
            .slice(0, 5)
            .map((r) => `${r.label ?? r.id ?? "?"}[${r.presence ?? "?"}]`)
            .join(", ")}`
        : "resources: (none)"
      : `envs: ${envs
          .slice(0, 5)
          .map((e) => `${e.label ?? e.id ?? "?"}[${e.presence ?? "?"}]`)
          .join(", ")}`;
  const serverLine =
    servers.length === 0
      ? `remote: ${data.remote_deploy_summary?.active_profile ?? "(none)"}`
      : `servers: ${servers
          .slice(0, 5)
          .map((s) => `${s.id ?? "?"}[${s.presence ?? "?"}]`)
          .join(", ")}`;
  const docker = data.docker_readiness?.trim() || "docker: unknown";
  const fitNotes = (data.advisory_notes ?? [])
    .filter((n) => /fit|capacity|docker|mirror|容量|镜像/i.test(n))
    .slice(0, 2);
  const fit = fitNotes.length > 0 ? `fit/alerts: ${fitNotes.join(" · ")}` : `fit/alerts: ${docker}`;
  const lines = [
    `project: ${name} · profile=${profile} · mode=${mode}`,
    `goal/spec: ${specTitle} · status=${specStatus} · criteria=${criteria}`,
    `pending: open_issues=${openIssues} · decisions=${decisions} · board_cards=${boardCards}`,
    envLine,
    serverLine,
    fit,
  ];
  if (data.spec?.summary_plain?.trim()) {
    lines.splice(2, 0, `summary: ${data.spec.summary_plain.trim().slice(0, 160)}`);
  }
  return lines.join("\n");
}
