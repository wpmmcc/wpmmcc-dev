import { useEffect, useState } from "react";
import { ArrowRight, Link2, RefreshCw } from "lucide-react";
import { useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  getRemotePlan,
  listRemoteTargets,
  type ProjectBriefDto,
  type RemotePlanReportDto,
  type RemoteTargetSummaryDto,
  type RunningServiceSummaryDto,
} from "../services/bridge";
import {
  projectAssociatedResources,
  type AssociatedResourceJump,
  type AssociatedResourceKind,
  type AssociatedResourceRow,
  type AssociatedResourcesProjection,
  type LoadFault,
  type ResourcePresence,
} from "../utils/associatedResources";
import type { GlobalViewId, ProjectViewId } from "../shell/navigation";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  projectDir: string;
  projectId: string | null | undefined;
  refreshToken: number;
  runningServices: readonly RunningServiceSummaryDto[];
  onNavigateView: (view: ProjectViewId) => void;
  /** Prefer onGoGlobal; onGoMachine kept for older call sites. */
  onGoGlobal?: (view: GlobalViewId) => void;
  onGoMachine?: () => void;
  /** SSR / unit tests: skip Owner fetches and render this projection. */
  projectionOverride?: AssociatedResourcesProjection | null;
}

const KIND_LABEL: Record<AssociatedResourceKind, MessageKey> = {
  project: "assocResKindProject",
  template: "assocResKindTemplate",
  runtime_service: "assocResKindService",
  port_lease: "assocResKindPortLease",
  remote_target: "assocResKindRemoteTarget",
  agent: "assocResKindAgent",
};

const PRESENCE_LABEL: Record<ResourcePresence, MessageKey> = {
  present: "assocResPresencePresent",
  missing: "assocResPresenceMissing",
  unknown: "assocResPresenceUnknown",
  unauthorized: "assocResPresenceUnauthorized",
};

const PRESENCE_TONE: Record<
  ResourcePresence,
  "good" | "warn" | "danger" | "neutral"
> = {
  present: "good",
  missing: "warn",
  unknown: "neutral",
  unauthorized: "danger",
};

function classifyFault(message: string | null | undefined): LoadFault {
  const msg = (message ?? "").toLowerCase();
  if (!msg) return null;
  // Match ErrorCode / English transport markers only (CJK strings live in i18n).
  if (
    msg.includes("permission") ||
    msg.includes("unauthorized") ||
    msg.includes("forbidden") ||
    msg.includes("denied") ||
    msg.includes("permissiondenied") ||
    msg.includes("notauthorized")
  ) {
    return "unauthorized";
  }
  return "unknown";
}

function jumpLabelKey(jump: AssociatedResourceJump): MessageKey {
  if (jump.kind === "global") {
    switch (jump.view) {
      case "containers":
        return "assocResJumpContainers";
      case "servers":
        return "assocResJumpServers";
      case "agents":
        return "assocResJumpAgents";
      case "settings":
        return "assocResJumpSettings";
      case "machine":
      default:
        return "assocResJumpMachine";
    }
  }
  switch (jump.view) {
    case "environment":
      return "assocResJumpEnvironment";
    case "resources":
      return "assocResJumpResources";
    case "delivery":
      return "assocResJumpDelivery";
    case "safety":
      return "assocResJumpSafety";
    case "issues":
      return "assocResJumpAgents";
    case "overview":
      return "assocResJumpOverview";
    default:
      return "assocResJumpEnvironment";
  }
}

function shouldShowJump(jump: AssociatedResourceJump | undefined): jump is AssociatedResourceJump {
  if (!jump) return false;
  return !(jump.kind === "project_view" && jump.view === "overview");
}

export default function AssociatedResourcesPanel({
  projectDir,
  projectId,
  refreshToken,
  runningServices,
  onNavigateView,
  onGoGlobal,
  onGoMachine,
  projectionOverride,
}: Props) {
  const { t } = useI18n();
  const [projection, setProjection] = useState<AssociatedResourcesProjection | null>(
    projectionOverride ?? null
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    if (projectionOverride) {
      setProjection(projectionOverride);
      return;
    }
    const dir = projectDir.trim();
    const pid = (projectId ?? "").trim();
    if (!dir || !pid) {
      setProjection(null);
      setError(null);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const [briefRes, plan, targets] = await Promise.all([
        dispatch(dir, {
          command: "brief_get",
          params: { include_standards: false, include_open_issues: false },
        }),
        getRemotePlan(dir),
        listRemoteTargets(),
      ]);

      let brief: ProjectBriefDto | null = null;

      if (briefRes.ok && briefRes.data && typeof briefRes.data === "object") {
        brief = briefRes.data as ProjectBriefDto;
      } else if (!briefRes.ok) {
        setError(briefRes.error?.message ?? t("assocResLoadError"));
      }

      // getRemotePlan / listRemoteTargets already swallow transport errors as null/[].
      // Empty plan → projector reports missing bindings (no auto-start / no permission expand).
      const planDto = plan as RemotePlanReportDto | null;
      const targetList = targets as RemoteTargetSummaryDto[];

      setProjection(
        projectAssociatedResources({
          projectId: brief?.project?.project_id ?? pid,
          templateLock: brief?.template_lock ?? null,
          remoteDeploySummary: brief?.remote_deploy_summary ?? null,
          portLeases: brief?.port_leases ?? [],
          runningServices,
          remotePlan: planDto,
          remoteTargets: targetList,
          agents: brief?.recommended_agents ?? [],
          agentRuns: brief?.agent_runs ?? [],
        })
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setProjection(
        projectAssociatedResources({
          projectId: pid,
          runningServices,
          remotePlanFault: classifyFault(e instanceof Error ? e.message : String(e)),
        })
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectDir, projectId, refreshToken, runningServices, projectionOverride]);

  const handleJump = (jump: AssociatedResourceJump) => {
    if (jump.kind === "global") {
      if (onGoGlobal) {
        onGoGlobal(jump.view);
        return;
      }
      if (jump.view === "machine" || jump.view === "containers") {
        onGoMachine?.();
      }
      return;
    }
    onNavigateView(jump.view);
  };

  if (!projectDir.trim() || !(projectId ?? "").trim()) {
    return null;
  }

  return (
    <div data-testid="associated-resources-panel">
      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Link2 className="h-3.5 w-3.5" />
              {t("assocResTitle")}
            </span>
          }
          desc={t("assocResDesc")}
          action={
            <Button
              size="sm"
              variant="secondary"
              data-testid="associated-resources-refresh"
              disabled={loading || Boolean(projectionOverride)}
              onClick={() => void load()}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              <span>{t("assocResRefresh")}</span>
            </Button>
          }
        />

        <div className="space-y-2 px-4 py-3.5">
          {error && (
            <p className="text-xs text-rose-600" data-testid="associated-resources-error">
              {error}
            </p>
          )}

          {!projection || projection.rows.length === 0 ? (
            <p className="text-xs text-ink-500" data-testid="associated-resources-empty">
              {loading ? t("assocResRefresh") : t("assocResEmpty")}
            </p>
          ) : (
            <ul className="space-y-1.5" data-testid="associated-resources-list">
              {projection.rows.map((row) => (
                <ResourceRow
                  key={`${row.kind}:${row.id}`}
                  row={row}
                  onJump={handleJump}
                  t={t}
                />
              ))}
            </ul>
          )}

          <p className="pt-1 text-[11px] leading-relaxed text-ink-400">
            {t("assocResWorkbenchNote")}
          </p>

          <OrgEnvAttachBlock projectDir={projectDir} />
        </div>
      </Panel>
    </div>
  );
}

/** Phase 2: attach org env key names → remind Keyring + run p2p.env_check. */
function OrgEnvAttachBlock({ projectDir }: { projectDir: string }) {
  const { t } = useI18n();
  const [orgId, setOrgId] = useState("");
  const [keyNames, setKeyNames] = useState("DATABASE_URL,PGPASSWORD");
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    try {
      setOrgId(window.localStorage.getItem("wpmmcc.current_org_id")?.trim() ?? "");
    } catch {
      setOrgId("");
    }
  }, []);

  const attachAndCheck = async () => {
    const dir = projectDir.trim();
    const keys = keyNames
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!dir) {
      setNotice(t("orgEnvNeedProject"));
      return;
    }
    if (!orgId.trim()) {
      setNotice(t("orgEnvSuggestOrgId"));
    }
    setNotice(
      t("orgEnvRecorded", {
        org: orgId || "n/a",
        keys: keys.join(", ") || "—",
      }),
    );
    try {
      const env = await dispatch(dir, { command: "p2p_env_check" });
      if (!env.ok) {
        setNotice((prev) => `${prev ?? ""} env_check: ${env.error?.message ?? "failed"}`);
        return;
      }
      const data = env.data as { missing_keys?: string[]; ok?: boolean } | null;
      const missing = data?.missing_keys ?? [];
      setNotice(
        (prev) =>
          `${prev ?? ""} | p2p.env_check: ${
            missing.length
              ? t("orgEnvMissing", { keys: missing.join(", ") })
              : t("orgEnvKeysOk")
          }`,
      );
    } catch (e) {
      setNotice((prev) => `${prev ?? ""} | ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  return (
    <div
      className="mt-3 space-y-2 rounded-lg border border-dashed border-ink-200 p-2.5"
      data-testid="org-env-attach"
    >
      <p className="text-[11px] font-semibold text-ink-700">{t("orgEnvTitle")}</p>
      <p className="text-[11px] text-ink-500">{t("orgEnvDesc")}</p>
      <div className="flex flex-wrap gap-2">
        <input
          value={orgId}
          onChange={(e) => setOrgId(e.target.value)}
          placeholder="org_id"
          className="w-36 rounded border border-ink-200 px-2 py-1 font-mono text-[11px]"
        />
        <input
          value={keyNames}
          onChange={(e) => setKeyNames(e.target.value)}
          placeholder={t("orgEnvKeysPlaceholder")}
          className="min-w-[12rem] flex-1 rounded border border-ink-200 px-2 py-1 text-[11px]"
        />
        <Button size="sm" variant="ghost" onClick={() => void attachAndCheck()}>
          {t("orgEnvAttachBtn")}
        </Button>
      </div>
      {notice && <p className="text-[11px] text-ink-600">{notice}</p>}
    </div>
  );
}

function ResourceRow({
  row,
  onJump,
  t,
}: {
  row: AssociatedResourceRow;
  onJump: (jump: AssociatedResourceJump) => void;
  t: (key: MessageKey, vars?: Record<string, string | number>) => string;
}) {
  return (
    <li
      className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-100 bg-ink-50/50 px-2.5 py-2 text-xs"
      data-testid={`assoc-row-${row.kind}`}
      data-presence={row.presence}
      data-resource-id={row.id}
    >
      <Badge tone="neutral">{t(KIND_LABEL[row.kind])}</Badge>
      <Badge tone={PRESENCE_TONE[row.presence]}>{t(PRESENCE_LABEL[row.presence])}</Badge>
      <code className="max-w-[18rem] truncate font-mono text-[11px] text-ink-800" title={row.id}>
        {row.id}
      </code>
      {row.label && row.label !== row.id && (
        <span className="truncate text-ink-500" title={row.label}>
          {row.label}
        </span>
      )}
      {row.detail && (
        <span className="truncate text-[11px] text-ink-400" title={row.detail}>
          {row.detail}
        </span>
      )}
      {shouldShowJump(row.jump) && (
        <Button
          size="sm"
          variant="ghost"
          className="ml-auto"
          data-testid={`assoc-jump-${row.kind}`}
          onClick={() => {
            if (shouldShowJump(row.jump)) onJump(row.jump);
          }}
        >
          <span>{t(jumpLabelKey(row.jump))}</span>
          <ArrowRight className="h-3 w-3" />
        </Button>
      )}
    </li>
  );
}
