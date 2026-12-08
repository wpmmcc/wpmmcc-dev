import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Play,
  PlugZap,
  Plus,
  RefreshCw,
  Sparkles,
} from "lucide-react";
import type { RunTargetDef_Serialize } from "../bindings";
import { useI18n } from "../i18n";
import {
  dispatch,
  listAgentRuns,
  listRunTargets,
  type AgentAdapterDto,
  type AgentRunListResult,
  type AgentRunRecordDto,
  type AgentRunStatus,
  type IssueRecordDto,
  type RunExecutionDto,
} from "../services/bridge";

export type IssuesAgentsSection = "issues" | "agents" | "runs";

interface Props {
  projectDir: string;
  refreshToken?: number;
  sections?: readonly IssuesAgentsSection[];
  initialIssues?: IssueRecordDto[];
  initialAdapters?: AgentAdapterDto[];
  initialAgentRuns?: AgentRunRecordDto[];
}

interface InlineRetestResult {
  targetId: string;
  issueUpdatedAt: string;
  issueStatus: IssueRecordDto["status"];
  replayedInputs?: Record<string, string>;
  ok: boolean;
  exitCode?: number;
  durationMs?: number;
  stdout?: string;
  stderr?: string;
  fullLogPath?: string | null;
  stderrLogPath?: string | null;
  error?: string;
}

function adapterSortRank(adp: AgentAdapterDto): number {
  if (adp.status === "connected_healthy") return 0;
  if (
    adp.status === "connected_needs_update" ||
    adp.status === "installed_not_connected" ||
    adp.status === "guided_manual_ready"
  ) {
    return 1;
  }
  if (adp.recommended) return 2;
  return 3;
}

function formatEpochMs(ms: number | null | undefined): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms <= 0) {
    return "-";
  }
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? String(ms) : d.toLocaleString();
}

export default function IssuesAgentsTab({
  projectDir,
  refreshToken,
  sections,
  initialIssues,
  initialAdapters,
  initialAgentRuns,
}: Props) {
  const { t } = useI18n();
  const show = (sec: IssuesAgentsSection) => !sections || sections.includes(sec);
  const showIssues = show("issues");
  const showAgents = show("agents");
  const showRuns = show("runs");
  const singleCol = [showIssues, showAgents].filter(Boolean).length === 1 && !showRuns;
  const reqSeqRef = useRef(0);
  const runsSeqRef = useRef(0);
  const activeProjectRef = useRef(projectDir);

  const [issues, setIssues] = useState<IssueRecordDto[]>(initialIssues ?? []);
  const [runTargets, setRunTargets] = useState<RunTargetDef_Serialize[]>([]);
  const [adapters, setAdapters] = useState<AgentAdapterDto[]>(initialAdapters ?? []);
  const [scanningAdapters, setScanningAdapters] = useState(false);
  const [showMoreAdapters, setShowMoreAdapters] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // External-Agent Run Observability (`agent_runs`, read-only L0)
  const [agentRuns, setAgentRuns] = useState<AgentRunRecordDto[]>(initialAgentRuns ?? []);
  const [agentRunsLoading, setAgentRunsLoading] = useState(false);
  const [agentRunsError, setAgentRunsError] = useState<string | null>(null);
  const [runStatusFilter, setRunStatusFilter] = useState<AgentRunStatus | "all">("all");

  // Direct Issue creation form (F4)
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newIssueTitle, setNewIssueTitle] = useState("");
  const [newIssueDesc, setNewIssueDesc] = useState("");
  const [newIssueExpected, setNewIssueExpected] = useState("");
  const [newIssueRepro, setNewIssueRepro] = useState("");
  const [newIssueTargetId, setNewIssueTargetId] = useState("");
  const [creatingIssue, setCreatingIssue] = useState(false);
  const [issueActionMsg, setIssueActionMsg] = useState<string | null>(null);
  const [issueActionIsError, setIssueActionIsError] = useState(false);
  const [resolveDrafts, setResolveDrafts] = useState<
    Record<string, { summary: string; note: string }>
  >({});
  const [claimingIssueId, setClaimingIssueId] = useState<string | null>(null);
  const [resolvingIssueId, setResolvingIssueId] = useState<string | null>(null);

  // Inline retest verification state (F7 / N-10)
  const [retestingIssueId, setRetestingIssueId] = useState<string | null>(null);
  const [retestResults, setRetestResults] = useState<Record<string, InlineRetestResult>>({});
  const [selectedRetestTargets, setSelectedRetestTargets] = useState<Record<string, string>>({});

  const trimmedProjectDir = projectDir.trim();
  const hasProjectDir = trimmedProjectDir.length > 0;
  const normalizedProjectPrefix = trimmedProjectDir.replace(/[\\/]+$/, "");

  const formatIssueStatus = (
    status: IssueRecordDto["status"]
  ): { label: string; className: string } => {
    switch (status) {
      case "open":
        return { label: t("issueStatusOpen"), className: "bg-amber-100 text-amber-800" };
      case "in_progress":
        return { label: t("issueStatusInProgress"), className: "bg-sky-100 text-sky-800" };
      case "ready_for_retest":
        return { label: t("issueStatusReadyRetest"), className: "bg-indigo-100 text-indigo-800" };
      case "closed":
        return { label: t("issueStatusClosed"), className: "bg-emerald-100 text-emerald-800" };
      case "reopened":
        return { label: t("issueStatusReopened"), className: "bg-rose-100 text-rose-800" };
      default:
        return { label: status, className: "bg-white text-slate-700" };
    }
  };

  const formatAdapterStatus = (status: string): string => {
    switch (status) {
      case "connected_healthy":
        return t("agentsStatusHealthy");
      case "connected_needs_update":
        return t("agentsStatusNeedsUpdate");
      case "installed_not_connected":
        return t("agentsStatusInstalled");
      case "guided_manual_ready":
        return t("agentsStatusGuided");
      case "not_detected":
        return t("agentsStatusNotDetected");
      default:
        return status;
    }
  };

  const formatAgentRunStatus = (
    status: AgentRunStatus
  ): { label: string; className: string } => {
    switch (status) {
      case "active":
        return {
          label: t("agentRunsStatusActive"),
          className: "border-emerald-200 bg-emerald-100 text-emerald-800",
        };
      case "completed":
        return {
          label: t("agentRunsStatusCompleted"),
          className: "border-sky-200 bg-sky-100 text-sky-800",
        };
      case "abandoned":
        return {
          label: t("agentRunsStatusAbandoned"),
          className: "border-amber-200 bg-amber-100 text-amber-900",
        };
      default:
        return {
          label: t("agentRunsStatusUnknown"),
          className: "border-slate-300 bg-slate-200 text-slate-800",
        };
    }
  };

  const loadAgentRuns = async (
    explicitDir?: string,
    statusOverride?: AgentRunStatus | "all"
  ) => {
    const targetDir = explicitDir ?? activeProjectRef.current;
    const dirOrNull = targetDir.trim() || null;
    const statusFilter = statusOverride ?? runStatusFilter;
    const seq = ++runsSeqRef.current;
    setAgentRunsLoading(true);
    setAgentRunsError(null);
    try {
      const res = await listAgentRuns(dirOrNull, {
        status: statusFilter === "all" ? null : statusFilter,
        limit: 50,
      });
      if (seq !== runsSeqRef.current || activeProjectRef.current !== targetDir) {
        return;
      }
      if (res.ok) {
        setAgentRuns(res.runs);
      } else {
        setAgentRunsError(
          t("agentRunsLoadFailed", {
            message: res.errorMessage ?? t("issuesUnknownError"),
          })
        );
      }
    } finally {
      if (seq === runsSeqRef.current && activeProjectRef.current === targetDir) {
        setAgentRunsLoading(false);
      }
    }
  };

  const loadData = async (explicitDir?: string) => {
    const targetDir = explicitDir ?? activeProjectRef.current;
    const dirOrNull = targetDir.trim() || null;
    const seq = ++reqSeqRef.current;
    const runsSeq = ++runsSeqRef.current;
    setScanningAdapters(true);
    setAgentRunsLoading(true);
    setAgentRunsError(null);
    try {
      const [issRes, adpRes, targetsList, runsRes] = await Promise.all([
        dirOrNull && showIssues
          ? dispatch(dirOrNull, { command: "issue_list", params: { status: null } })
          : Promise.resolve(null),
        showAgents
          ? dispatch(dirOrNull, { command: "agent_scan" })
          : Promise.resolve({ ok: false, data: null }),
        dirOrNull && showIssues ? listRunTargets(dirOrNull) : Promise.resolve([]),
        showRuns
          ? listAgentRuns(dirOrNull, {
              status: runStatusFilter === "all" ? null : runStatusFilter,
              limit: 50,
            })
          : Promise.resolve({ ok: true, runs: [] } as AgentRunListResult),
      ]);
      if (seq !== reqSeqRef.current || activeProjectRef.current !== targetDir) {
        return;
      }

      if (issRes?.ok && issRes.data && typeof issRes.data === "object" && "issues" in issRes.data) {
        setIssues((issRes.data as { issues: IssueRecordDto[] }).issues);
      } else if (!dirOrNull) {
        setIssues([]);
      }
      if (adpRes.ok && Array.isArray(adpRes.data)) {
        setAdapters(adpRes.data as AgentAdapterDto[]);
      }
      setRunTargets(targetsList);
      if (runsSeq === runsSeqRef.current) {
        if (runsRes.ok) {
          setAgentRuns(runsRes.runs);
        } else {
          setAgentRunsError(
            t("agentRunsLoadFailed", {
              message: runsRes.errorMessage ?? t("issuesUnknownError"),
            })
          );
        }
      }
    } finally {
      if (seq === reqSeqRef.current && activeProjectRef.current === targetDir) {
        setScanningAdapters(false);
        if (runsSeq === runsSeqRef.current) {
          setAgentRunsLoading(false);
        }
      }
    }
  };

  useEffect(() => {
    activeProjectRef.current = projectDir;
    reqSeqRef.current += 1;
    runsSeqRef.current += 1;
    setIssues([]);
    setRunTargets([]);
    setAgentRuns([]);
    setAgentRunsError(null);
    setRetestResults({});
    setSelectedRetestTargets({});
    setIssueActionMsg(null);
    setIssueActionIsError(false);
    setNewIssueTargetId("");
  }, [projectDir]);

  useEffect(() => {
    void loadData(projectDir);
  }, [projectDir, refreshToken]);

  const { primaryAdapters, collapsedAdapters } = useMemo(() => {
    const sorted = [...adapters].sort((a, b) => {
      const diff = adapterSortRank(a) - adapterSortRank(b);
      if (diff !== 0) return diff;
      if (Boolean(a.recommended) !== Boolean(b.recommended)) {
        return a.recommended ? -1 : 1;
      }
      return a.name.localeCompare(b.name);
    });
    const primary: AgentAdapterDto[] = [];
    const collapsed: AgentAdapterDto[] = [];
    for (const adp of sorted) {
      if (adapterSortRank(adp) <= 2) {
        primary.push(adp);
      } else {
        collapsed.push(adp);
      }
    }
    return { primaryAdapters: primary, collapsedAdapters: collapsed };
  }, [adapters]);

  const handleCreateDirectIssue = async () => {
    if (!hasProjectDir) {
      setIssueActionIsError(true);
      setIssueActionMsg(t("issuesNeedProjectDir"));
      return;
    }
    const title = newIssueTitle.trim();
    if (!title) {
      setIssueActionIsError(true);
      setIssueActionMsg(t("issuesNeedTitle"));
      return;
    }
    setCreatingIssue(true);
    setIssueActionMsg(null);
    setIssueActionIsError(false);
    const targetDir = projectDir;
    try {
      const res = await dispatch(targetDir, {
        command: "issue_create",
        params: {
          title,
          description: newIssueDesc.trim() || title,
          target_id: newIssueTargetId.trim() || null,
          target_inputs: {},
          page_url: null,
          expected_behavior: newIssueExpected.trim() || null,
          repro_steps: newIssueRepro.trim() || null,
          // Prefer Board checklist "提缺陷" for R06 binding; free-form create stays unbound.
          source_card_id: null,
          source_step: null,
          fix_baseline_commit: null,
        },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok) {
        setNewIssueTitle("");
        setNewIssueDesc("");
        setNewIssueExpected("");
        setNewIssueRepro("");
        setNewIssueTargetId("");
        setShowCreateForm(false);
        setIssueActionIsError(false);
        setIssueActionMsg(t("issuesCreateSuccess"));
        await loadData(targetDir);
      } else {
        setIssueActionIsError(true);
        setIssueActionMsg(
          t("issuesCreateFailed", {
            message: res.error?.message ?? t("issuesUnknownError"),
          })
        );
      }
    } finally {
      setCreatingIssue(false);
    }
  };

  const handleRetestIssue = async (iss: IssueRecordDto, targetId: string) => {
    if (!hasProjectDir || !targetId) return;
    const targetDir = projectDir;
    const issueId = iss.issue_id;
    setRetestingIssueId(issueId);
    try {
      const targetDef = runTargets.find((tg) => tg.id === targetId);
      const defaults: Record<string, string> = {};
      if (targetDef?.inputs) {
        for (const inp of targetDef.inputs) {
          if (inp.default != null) {
            defaults[inp.name] = inp.default;
          }
        }
      }
      const savedInputs = iss.target_inputs ?? {};
      const inputs: Record<string, string> = {
        ...defaults,
        ...savedInputs,
      };
      const replayedInputs =
        Object.keys(savedInputs).length > 0 ? { ...savedInputs } : undefined;
      const res = await dispatch(targetDir, {
        command: "test_run",
        params: { target_id: targetId, inputs },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (!res.ok) {
        setRetestResults((prev) => ({
          ...prev,
          [issueId]: {
            targetId,
            issueUpdatedAt: iss.updated_at,
            issueStatus: iss.status,
            replayedInputs,
            ok: false,
            error: res.error?.message ?? t("issueRetestExecutionFailed"),
          },
        }));
      } else if (res.data) {
        const exec = res.data as RunExecutionDto;
        setRetestResults((prev) => ({
          ...prev,
          [issueId]: {
            targetId,
            issueUpdatedAt: iss.updated_at,
            issueStatus: iss.status,
            replayedInputs,
            ok: exec.exit_code === 0,
            exitCode: exec.exit_code,
            durationMs: exec.duration_ms,
            stdout: exec.stdout_excerpt,
            stderr: exec.stderr_excerpt,
            fullLogPath: exec.full_log_path,
            stderrLogPath: exec.stderr_log_path,
          },
        }));
      }
    } finally {
      setRetestingIssueId(null);
    }
  };

  const handleClaimIssue = async (id: string) => {
    const targetDir = projectDir;
    setClaimingIssueId(id);
    try {
      const res = await dispatch(targetDir, {
        command: "issue_claim",
        params: { issue_id: id, agent_id: null },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok) {
        setIssueActionIsError(false);
        setIssueActionMsg(t("issuesClaimOk", { id }));
      } else {
        setIssueActionIsError(true);
        setIssueActionMsg(
          t("issuesClaimFail", { message: res.error?.message ?? t("issuesUnknownError") })
        );
      }
      await loadData(targetDir);
    } finally {
      setClaimingIssueId(null);
    }
  };

  const handleResolveIssue = async (id: string) => {
    const targetDir = projectDir;
    const draft = resolveDrafts[id] ?? { summary: "", note: "" };
    const summary = draft.summary.trim();
    if (!summary) {
      setIssueActionIsError(true);
      setIssueActionMsg(t("issuesResolveFail", { message: t("issuesResolveSummaryPlaceholder") }));
      return;
    }
    setResolvingIssueId(id);
    try {
      const res = await dispatch(targetDir, {
        command: "issue_resolve",
        params: {
          issue_id: id,
          fix_summary_plain: summary,
          knowledge_note: draft.note.trim() || null,
          agent_id: null,
        },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok) {
        setIssueActionIsError(false);
        setIssueActionMsg(t("issuesResolveOk", { id }));
        setResolveDrafts((prev) => {
          const next = { ...prev };
          delete next[id];
          return next;
        });
      } else {
        setIssueActionIsError(true);
        setIssueActionMsg(
          t("issuesResolveFail", { message: res.error?.message ?? t("issuesUnknownError") })
        );
      }
      await loadData(targetDir);
    } finally {
      setResolvingIssueId(null);
    }
  };

  const handleVerifyIssue = async (id: string, approved: boolean) => {
    const targetDir = projectDir;
    setRetestResults((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
    const res = await dispatch(targetDir, {
      command: "issue_verify",
      params: { issue_id: id, approved },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok) {
      setIssueActionIsError(false);
      setIssueActionMsg(
        approved ? t("issuesVerifyApproved", { id }) : t("issuesVerifyRejected", { id })
      );
    } else {
      setIssueActionIsError(true);
      setIssueActionMsg(
        t("issuesVerifyFailed", {
          message: res.error?.message ?? t("issuesUnknownError"),
        })
      );
    }
    await loadData(targetDir);
  };

  const handleInstallAgent = async (
    agentId: string,
    scope: "global" | "project" = "global"
  ) => {
    const dirOrNull = projectDir.trim() || null;
    if (scope === "project" && !dirOrNull) {
      setFeedbackMsg(t("agentsNeedProjectForScope"));
      return;
    }
    const res = await dispatch(dirOrNull, {
      command: "agent_install",
      params: { agent_id: agentId, scope },
    });
    if (res.ok) {
      if (scope === "project") {
        const dataObj =
          res.data && typeof res.data === "object"
            ? (res.data as { config_path?: string | null; skills_path?: string | null })
            : null;
        const writtenTarget = [dataObj?.config_path, dataObj?.skills_path]
          .filter((v): v is string => typeof v === "string" && v.length > 0)
          .join(" / ");
        setFeedbackMsg(
          t("agentsInstalledProjectMsg", {
            id: agentId,
            target: writtenTarget ? ` (${writtenTarget})` : "",
          })
        );
      } else {
        setFeedbackMsg(
          t("agentsInstalledGlobalMsg", {
            id: agentId,
            bridge: dirOrNull ? t("agentsInstalledGlobalBridge") : "",
          })
        );
      }
      await loadData(projectDir);
    } else {
      setFeedbackMsg(
        t("agentsInstallFailedMsg", {
          message: res.error?.message ?? t("issuesUnknownError"),
        })
      );
    }
  };

  const handleUninstallAgent = async (
    agentId: string,
    scope: "global" | "project" = "global"
  ) => {
    const dirOrNull = projectDir.trim() || null;
    const res = await dispatch(scope === "project" ? dirOrNull : null, {
      command: "agent_uninstall",
      params: { agent_id: agentId, scope },
    });
    if (res.ok) {
      setFeedbackMsg(
        scope === "project"
          ? t("agentsUninstalledProjectMsg", { id: agentId })
          : t("agentsUninstalledGlobalMsg", { id: agentId })
      );
      await loadData(projectDir);
    } else {
      setFeedbackMsg(
        t("agentsUninstallFailedMsg", {
          message: res.error?.message ?? t("issuesUnknownError"),
        })
      );
    }
  };

  const handleCopySnippet = async (agentId: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(agentId);
      setTimeout(() => setCopiedId((prev) => (prev === agentId ? null : prev)), 2000);
    } catch {
      setFeedbackMsg(t("agentsCopySnippetFailed"));
    }
  };

  const renderAdapterCard = (adp: AgentAdapterDto) => {
    const isProjectScoped =
      hasProjectDir &&
      ((adp.config_path?.startsWith(normalizedProjectPrefix) ?? false) ||
        (adp.skills_path?.startsWith(normalizedProjectPrefix) ?? false) ||
        (adp.config_path?.includes(".agents/plugins/wpmmcc-dev") ?? false) ||
        (adp.skills_path?.includes(".agents/plugins/wpmmcc-dev") ?? false));
    const isProjectOnly = adp.supported_scopes === "project";
    const isGlobalOnly = adp.supported_scopes === "global_only";
    const needsUpdate = adp.status === "connected_needs_update";
    const missingBinary = adp.mcp_binary_exists === false;
    const handshakeFailed =
      adp.mcp_binary_exists === true && adp.mcp_handshake_ok === false;
    const projectBtnDisabled = !hasProjectDir || isGlobalOnly;
    const projectBtnTooltip = isGlobalOnly
      ? t("agentsTooltipGlobalOnly")
      : hasProjectDir
        ? t("agentsTooltipProjectScoped")
        : t("agentsTooltipNeedProject");
    const projectOnlyPrimaryTooltip = hasProjectDir
      ? t("agentsTooltipProjectOnlyPrimary")
      : t("agentsTooltipProjectOnlyNeedDir");

    return (
      <div
        key={adp.id}
        data-testid={`adapter-card-${adp.id}`}
        className={`rounded-xl border px-3 py-2.5 text-xs ${
          needsUpdate || missingBinary || handshakeFailed
            ? "border-amber-200 bg-amber-50/40"
            : "border-slate-100 bg-slate-50"
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5 font-semibold text-slate-800">
              <span>{adp.name}</span>
              {adp.recommended && (
                <span className="inline-flex items-center gap-0.5 rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-800">
                  <Sparkles className="h-2.5 w-2.5" /> {t("agentsBadgeRecommended")}
                </span>
              )}
              {isProjectOnly && (
                <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                  {t("agentsBadgeProjectOnly")}
                </span>
              )}
              <span className="rounded bg-white px-1.5 py-0.5 text-[10px] text-slate-500">
                {adp.region.toUpperCase()}
              </span>
              <span
                className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                  adp.skills_synced
                    ? "bg-emerald-100 text-emerald-800"
                    : "bg-slate-200 text-slate-600"
                }`}
              >
                {adp.skills_synced ? t("agentsBadgeSkillSynced") : t("agentsBadgeSkillPending")}
              </span>
              {needsUpdate && (
                <span className="inline-flex items-center gap-0.5 rounded border border-amber-300 bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-900">
                  <AlertTriangle className="h-2.5 w-2.5" /> {t("agentsBadgeConfigNeedsUpdate")}
                </span>
              )}
              {typeof adp.mcp_binary_exists === "boolean" && (
                <span
                  data-testid={`adapter-mcp-badge-${adp.id}`}
                  className={`inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 text-[10px] font-medium ${
                    missingBinary
                      ? "border border-rose-200 bg-rose-100 text-rose-800"
                      : handshakeFailed
                        ? "border border-amber-300 bg-amber-100 text-amber-900"
                        : "bg-emerald-50 text-emerald-700"
                  }`}
                >
                  {(missingBinary || handshakeFailed) && <AlertTriangle className="h-2.5 w-2.5" />}
                  {missingBinary
                    ? t("agentsBadgeMcpMissing")
                    : handshakeFailed
                      ? t("agentsBadgeMcpHandshakeFailed")
                      : t("agentsBadgeMcpReady")}
                </span>
              )}
            </div>
            <div className="mt-0.5 truncate text-[11px] text-slate-500">
              {t("agentsStatusPrefix")}
              {formatAdapterStatus(adp.status)}
              {adp.config_path ? ` · ${t("agentsConfigPrefix")}${adp.config_path}` : ""}
            </div>
            {(needsUpdate || missingBinary || handshakeFailed) && (
              <div className="mt-1 text-[11px] text-amber-900">
                {missingBinary
                  ? t("agentsWarnMissingBinary")
                  : handshakeFailed
                    ? t("agentsWarnHandshakeFailed")
                    : t("agentsWarnNeedsUpdate")}
              </div>
            )}
          </div>
          <div className="flex shrink-0 flex-wrap gap-1.5">
            {isProjectOnly ? (
              adp.status === "connected_healthy" ? (
                <button
                  onClick={() => void handleUninstallAgent(adp.id, "project")}
                  disabled={!hasProjectDir}
                  title={projectOnlyPrimaryTooltip}
                  className="rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-rose-700 hover:bg-rose-50 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {t("agentsBtnUninstallProject")}
                </button>
              ) : (
                <button
                  onClick={() => void handleInstallAgent(adp.id, "project")}
                  disabled={!hasProjectDir}
                  title={projectOnlyPrimaryTooltip}
                  className="rounded-lg bg-slate-900 px-2.5 py-1 text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {needsUpdate
                    ? t("agentsBtnRepairProject")
                    : t("agentsBtnInstallProjectConfirm")}
                </button>
              )
            ) : (
              <>
                <button
                  onClick={() => void handleInstallAgent(adp.id, "project")}
                  disabled={projectBtnDisabled}
                  title={projectBtnTooltip}
                  className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-emerald-800 hover:bg-emerald-100 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {t("agentsBtnInstallProject")}
                </button>
                {adp.status === "connected_healthy" ? (
                  <button
                    onClick={() =>
                      void handleUninstallAgent(adp.id, isProjectScoped ? "project" : "global")
                    }
                    className="rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-rose-700 hover:bg-rose-50"
                  >
                    {t("agentsBtnUninstall")}
                  </button>
                ) : (
                  <button
                    onClick={() =>
                      void handleInstallAgent(
                        adp.id,
                        needsUpdate && isProjectScoped ? "project" : "global"
                      )
                    }
                    className="rounded-lg bg-slate-900 px-2.5 py-1 text-white hover:bg-slate-800"
                  >
                    {adp.install_mode === "guided_manual_global"
                      ? t("agentsBtnSyncSnippet")
                      : needsUpdate
                        ? t("agentsBtnRepairGlobal")
                        : t("agentsBtnInstallGlobal")}
                  </button>
                )}
              </>
            )}
          </div>
        </div>
        {adp.guided_snippet && (
          <div className="mt-2 rounded-lg border border-slate-200 bg-white p-2">
            <div className="mb-1 flex items-center justify-between text-[11px] text-slate-600">
              <span>
                {t("agentsSnippetLabelPrefix")}
                {adp.config_path ?? t("agentsSnippetDefaultTarget")}
                {t("agentsSnippetLabelSuffix")}
              </span>
              <button
                onClick={() => void handleCopySnippet(adp.id, adp.guided_snippet!)}
                className="flex items-center gap-1 rounded border border-slate-200 px-2 py-0.5 text-[10px] hover:bg-slate-50"
              >
                {copiedId === adp.id ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-600" /> {t("l3QueueCopied")}
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" /> {t("agentsCopyJsonBtn")}
                  </>
                )}
              </button>
            </div>
            <pre className="overflow-auto rounded bg-slate-900 p-2 font-mono text-[10px] text-slate-100">
              {adp.guided_snippet}
            </pre>
          </div>
        )}
      </div>
    );
  };

  return (
    <div className={singleCol ? "space-y-6" : "grid grid-cols-1 gap-6 lg:grid-cols-2"}>
      {/* Issues Center */}
      {showIssues && (
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">{t("issuesCenterTitle")}</h2>
            <p className="mt-0.5 text-xs text-slate-500">{t("issuesCenterSubtitle")}</p>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setShowCreateForm((v) => !v)}
              className="flex items-center gap-1 rounded-lg bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800"
            >
              <Plus className="h-3.5 w-3.5" /> {t("issuesNewBtn")}
            </button>
            <button
              type="button"
              onClick={() => void loadData(projectDir)}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" /> {t("refreshBtn")}
            </button>
          </div>
        </div>

        {/* Direct Plain-Language Issue Creation Form (F4) */}
        {showCreateForm && (
          <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
            <div className="font-semibold text-slate-800">{t("issuesFormHeading")}</div>
            <input
              value={newIssueTitle}
              onChange={(e) => setNewIssueTitle(e.target.value)}
              placeholder={t("issuesFormTitlePlaceholder")}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            />
            <textarea
              rows={2}
              value={newIssueDesc}
              onChange={(e) => setNewIssueDesc(e.target.value)}
              placeholder={t("issuesFormDescPlaceholder")}
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            />
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                value={newIssueExpected}
                onChange={(e) => setNewIssueExpected(e.target.value)}
                placeholder={t("issuesFormExpectedPlaceholder")}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              />
              <input
                value={newIssueRepro}
                onChange={(e) => setNewIssueRepro(e.target.value)}
                placeholder={t("issuesFormReproPlaceholder")}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={newIssueTargetId}
                onChange={(e) => setNewIssueTargetId(e.target.value)}
                className="flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                <option value="">{t("issuesFormTargetNone")}</option>
                {runTargets.map((tg) => (
                  <option key={tg.id} value={tg.id}>
                    {tg.label} ({tg.id})
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={creatingIssue}
                onClick={() => void handleCreateDirectIssue()}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                {creatingIssue ? t("issuesFormSubmittingBtn") : t("issuesFormSubmitBtn")}
              </button>
              <button
                type="button"
                onClick={() => setShowCreateForm(false)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-600 hover:bg-slate-100"
              >
                {t("cancelBtn")}
              </button>
            </div>
          </div>
        )}

        {issueActionMsg && (
          <div
            className={`rounded-lg px-3 py-2 text-xs ${
              issueActionIsError
                ? "border border-rose-200 bg-rose-50 text-rose-800"
                : "border border-emerald-200 bg-emerald-50 text-emerald-900"
            }`}
          >
            {issueActionMsg}
          </div>
        )}

        {issues.length === 0 ? (
          <p className="text-xs text-slate-500">{t("issuesEmpty")}</p>
        ) : (
          <div className="space-y-2.5">
            {issues.map((iss) => {
              const statusMeta = formatIssueStatus(iss.status);
              const retestTargetId = iss.target_id || null;
              const manualTargetId = selectedRetestTargets[iss.issue_id] ?? "";
              const rawRetestRes = retestResults[iss.issue_id];
              const retestRes =
                rawRetestRes &&
                rawRetestRes.issueUpdatedAt === iss.updated_at &&
                rawRetestRes.issueStatus === iss.status
                  ? rawRetestRes
                  : undefined;
              const targetInputEntries = Object.entries(iss.target_inputs ?? {});
              const isRetestableStatus =
                iss.status === "ready_for_retest" ||
                iss.status === "open" ||
                iss.status === "reopened";
              const canShowRetest =
                isRetestableStatus && (Boolean(retestTargetId) || runTargets.length > 0);
              return (
                <div
                  key={iss.issue_id}
                  className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-slate-500">{iss.issue_id}</span>
                      {iss.claimed_by && (
                        <span className="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-medium text-sky-800">
                          {t("issueLabelClaimed")}
                          {iss.claimed_by}
                        </span>
                      )}
                      {iss.target_id && (
                        <span className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                          {t("issueLabelTarget")}
                          {iss.target_id}
                        </span>
                      )}
                      {iss.source_card_id && (
                        <span className="rounded bg-amber-50 px-1.5 py-0.5 font-mono text-[10px] text-amber-900">
                          {iss.source_card_id}
                          {typeof iss.source_step === "number" ? `#${iss.source_step}` : ""}
                          {iss.fix_baseline_commit
                            ? ` @${iss.fix_baseline_commit.slice(0, 8)}`
                            : ""}
                        </span>
                      )}
                    </div>
                    <span className={`rounded px-2 py-0.5 font-medium ${statusMeta.className}`}>
                      {statusMeta.label}
                    </span>
                  </div>
                  <div className="mt-1 font-semibold text-slate-800">{iss.title}</div>
                  <p className="mt-1 whitespace-pre-wrap text-slate-600">{iss.description}</p>

                  {targetInputEntries.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[10px]">
                      <span className="font-medium text-slate-600">
                        {t("issueLabelReproInputs")}
                      </span>
                      {targetInputEntries.map(([k, v]) => (
                        <span
                          key={k}
                          className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-indigo-800"
                        >
                          {k}={v}
                        </span>
                      ))}
                    </div>
                  )}

                  {(iss.page_url || iss.expected_behavior || iss.repro_steps) && (
                    <div className="mt-2 space-y-1 rounded-lg border border-slate-200/70 bg-white px-2.5 py-2 text-[11px] text-slate-600">
                      {iss.page_url && (
                        <div className="truncate">
                          <span className="font-medium text-slate-700">
                            {t("issueLabelPageUrl")}
                          </span>
                          <code className="font-mono text-[10px]">{iss.page_url}</code>
                        </div>
                      )}
                      {iss.expected_behavior && (
                        <div>
                          <span className="font-medium text-slate-700">
                            {t("issueLabelExpected")}
                          </span>
                          {iss.expected_behavior}
                        </div>
                      )}
                      {iss.repro_steps && (
                        <div>
                          <span className="font-medium text-slate-700">
                            {t("issueLabelReproSteps")}
                          </span>
                          {iss.repro_steps}
                        </div>
                      )}
                    </div>
                  )}

                  {iss.fix_summary_plain && (
                    <p className="mt-1.5 rounded bg-emerald-50 p-2 text-emerald-900">
                      {t("issueLabelFixSummary")}
                      {iss.fix_summary_plain}
                    </p>
                  )}

                  {/* Inline Retest Output (F7 / N-10) */}
                  {retestRes && (
                    <div
                      className={`mt-2 space-y-1 rounded-lg border p-2 font-mono text-[10px] ${
                        retestRes.ok
                          ? "border-emerald-200 bg-emerald-50/80 text-emerald-950"
                          : "border-rose-200 bg-rose-50/90 text-rose-950"
                      }`}
                    >
                      <div className="flex items-center justify-between font-sans text-[11px] font-semibold">
                        <span className="flex items-center gap-1">
                          {retestRes.ok ? (
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
                          ) : (
                            <AlertTriangle className="h-3.5 w-3.5 text-rose-600" />
                          )}
                          {retestRes.ok
                            ? `${t("issueRetestPassed")} (${retestRes.targetId})`
                            : `${t("issueRetestFailed")} (${retestRes.targetId})`}
                        </span>
                        {typeof retestRes.exitCode === "number" && (
                          <span>
                            {t("issueRetestExitCode")} {retestRes.exitCode}
                            {retestRes.durationMs != null ? ` · ${retestRes.durationMs}ms` : ""}
                          </span>
                        )}
                      </div>
                      {retestRes.replayedInputs &&
                        Object.keys(retestRes.replayedInputs).length > 0 && (
                          <div className="flex flex-wrap items-center gap-1 font-sans text-[10px] text-slate-700">
                            <span>{t("issueRetestReplayedInputs")}</span>
                            {Object.entries(retestRes.replayedInputs).map(([k, v]) => (
                              <span
                                key={k}
                                className="rounded bg-white/80 px-1 py-0.5 font-mono text-[10px]"
                              >
                                {k}={v}
                              </span>
                            ))}
                          </div>
                        )}
                      {retestRes.error && <div className="font-sans">{retestRes.error}</div>}
                      {retestRes.stdout && (
                        <pre className="max-h-24 overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-1.5 text-slate-100">
                          {retestRes.stdout}
                        </pre>
                      )}
                      {retestRes.stderr && (
                        <pre className="max-h-24 overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-1.5 text-rose-300">
                          {retestRes.stderr}
                        </pre>
                      )}
                      {(retestRes.fullLogPath || retestRes.stderrLogPath) && (
                        <div className="space-y-0.5 pt-1 font-sans text-[10px] text-slate-700">
                          {retestRes.fullLogPath && (
                            <div className="break-all">
                              {t("testFullLogLabel")}
                              <code className="font-mono">{retestRes.fullLogPath}</code>
                            </div>
                          )}
                          {retestRes.stderrLogPath && (
                            <div className="break-all">
                              {t("testStderrLogLabel")}
                              <code className="font-mono">{retestRes.stderrLogPath}</code>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {(iss.status === "open" ||
                    iss.status === "reopened" ||
                    iss.status === "in_progress") && (
                    <div className="mt-2 space-y-1.5 rounded-lg border border-slate-200 bg-white p-2">
                      {(iss.status === "open" || iss.status === "reopened") && (
                        <button
                          type="button"
                          data-testid={`issue-claim-btn-${iss.issue_id}`}
                          disabled={claimingIssueId === iss.issue_id}
                          onClick={() => void handleClaimIssue(iss.issue_id)}
                          className="rounded bg-sky-600 px-2.5 py-1 font-medium text-white hover:bg-sky-700 disabled:opacity-50"
                        >
                          {t("issuesClaimBtn")}
                        </button>
                      )}
                      {(iss.status === "in_progress" || iss.claimed_by) &&
                        iss.status !== "ready_for_retest" &&
                        iss.status !== "closed" && (
                          <div className="space-y-1">
                            <input
                              value={resolveDrafts[iss.issue_id]?.summary ?? ""}
                              onChange={(e) =>
                                setResolveDrafts((prev) => ({
                                  ...prev,
                                  [iss.issue_id]: {
                                    summary: e.target.value,
                                    note: prev[iss.issue_id]?.note ?? "",
                                  },
                                }))
                              }
                              placeholder={t("issuesResolveSummaryPlaceholder")}
                              className="w-full rounded border border-slate-200 px-2 py-1 text-[11px]"
                            />
                            <input
                              value={resolveDrafts[iss.issue_id]?.note ?? ""}
                              onChange={(e) =>
                                setResolveDrafts((prev) => ({
                                  ...prev,
                                  [iss.issue_id]: {
                                    summary: prev[iss.issue_id]?.summary ?? "",
                                    note: e.target.value,
                                  },
                                }))
                              }
                              placeholder={t("issuesResolveNotePlaceholder")}
                              className="w-full rounded border border-slate-200 px-2 py-1 text-[11px]"
                            />
                            <button
                              type="button"
                              data-testid={`issue-resolve-btn-${iss.issue_id}`}
                              disabled={resolvingIssueId === iss.issue_id}
                              onClick={() => void handleResolveIssue(iss.issue_id)}
                              className="rounded bg-indigo-600 px-2.5 py-1 font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
                            >
                              {t("issuesResolveBtn")}
                            </button>
                          </div>
                        )}
                    </div>
                  )}

                  {(canShowRetest || iss.status === "ready_for_retest") && (
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      {canShowRetest && retestTargetId && (
                        <button
                          type="button"
                          disabled={retestingIssueId === iss.issue_id}
                          onClick={() => void handleRetestIssue(iss, retestTargetId)}
                          className="inline-flex items-center gap-1 rounded border border-indigo-200 bg-indigo-50 px-2.5 py-1 font-medium text-indigo-800 hover:bg-indigo-100 disabled:opacity-50"
                        >
                          <Play className="h-3 w-3" />
                          {retestingIssueId === iss.issue_id
                            ? t("issueRetestRunning")
                            : `${t("issueRetestBtn")} (${retestTargetId})`}
                        </button>
                      )}
                      {canShowRetest && !retestTargetId && runTargets.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <select
                            value={manualTargetId}
                            onChange={(e) =>
                              setSelectedRetestTargets((prev) => ({
                                ...prev,
                                [iss.issue_id]: e.target.value,
                              }))
                            }
                            aria-label={`${t("issueRetestSelectPlaceholder")} (${iss.issue_id})`}
                            className="rounded border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-700"
                          >
                            <option value="">{t("issueRetestSelectPlaceholder")}</option>
                            {runTargets.map((tg) => (
                              <option key={tg.id} value={tg.id}>
                                {tg.label} ({tg.id})
                              </option>
                            ))}
                          </select>
                          <button
                            type="button"
                            disabled={!manualTargetId || retestingIssueId === iss.issue_id}
                            onClick={() => {
                              if (manualTargetId) {
                                void handleRetestIssue(iss, manualTargetId);
                              }
                            }}
                            className="inline-flex items-center gap-1 rounded border border-indigo-200 bg-indigo-50 px-2.5 py-1 font-medium text-indigo-800 hover:bg-indigo-100 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <Play className="h-3 w-3" />
                            {retestingIssueId === iss.issue_id
                              ? t("issueRetestRunning")
                              : manualTargetId
                                ? `${t("issueRetestBtn")} (${manualTargetId})`
                                : t("issueRetestRunSelected")}
                          </button>
                        </div>
                      )}
                      {iss.status === "ready_for_retest" && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleVerifyIssue(iss.issue_id, true)}
                            className="rounded bg-emerald-600 px-2.5 py-1 font-medium text-white hover:bg-emerald-700"
                          >
                            {t("issueVerifyApproveBtn")}
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleVerifyIssue(iss.issue_id, false)}
                            className="rounded bg-rose-600 px-2.5 py-1 font-medium text-white hover:bg-rose-700"
                          >
                            {t("issueVerifyRejectBtn")}
                          </button>
                        </>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
      )}

      {/* External Agent Scanner & Surgical MCP Config (Static Installation Detection) */}
      {showAgents && (
      <section
        data-testid="agent-adapters-section"
        className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <PlugZap className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">{t("agentsScannerTitle")}</h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">{t("agentsScannerSubtitle")}</p>
          </div>
          <button
            type="button"
            disabled={scanningAdapters}
            onClick={() => void loadData(projectDir)}
            className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanningAdapters ? "animate-spin" : ""}`} />
            {t("agentsRefreshScanBtn")}
          </button>
        </div>

        {!hasProjectDir && (
          <div className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-900">
            {t("agentsGlobalTabHint")}
          </div>
        )}

        {feedbackMsg && (
          <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">
            {feedbackMsg}
          </div>
        )}

        <div className="max-h-[30rem] space-y-2 overflow-y-auto pr-1">
          {primaryAdapters.map(renderAdapterCard)}

          {collapsedAdapters.length > 0 && (
            <div className="pt-1">
              <button
                type="button"
                onClick={() => setShowMoreAdapters((v) => !v)}
                className="flex w-full items-center justify-center gap-1.5 rounded-xl border border-dashed border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100"
              >
                {showMoreAdapters ? (
                  <>
                    <ChevronUp className="h-3.5 w-3.5" /> {t("agentsCollapseMore")} (
                    {collapsedAdapters.length})
                  </>
                ) : (
                  <>
                    <ChevronDown className="h-3.5 w-3.5" /> {t("agentsExpandMore")} (
                    {collapsedAdapters.length})
                  </>
                )}
              </button>
              {showMoreAdapters && (
                <div className="mt-2 space-y-2">{collapsedAdapters.map(renderAdapterCard)}</div>
              )}
            </div>
          )}
        </div>
      </section>
      )}

      {/* External-Agent Run Observability Panel (Separate from static adapter installation cards) */}
      {showRuns && (
      <section
        data-testid="agent-runs-section"
        className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-2"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Activity className="h-5 w-5 text-indigo-600" />
              <h2 className="text-base font-semibold">{t("agentRunsSectionTitle")}</h2>
              <span className="rounded-full bg-indigo-50 px-2 py-0.5 text-[10px] font-semibold text-indigo-800">
                {t("agentRunsReadOnlyBadge")}
              </span>
              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-mono text-slate-600">
                {agentRuns.length}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">{t("agentRunsSectionSubtitle")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              data-testid="agent-runs-status-filter"
              value={runStatusFilter}
              onChange={(e) => {
                const next = e.target.value as AgentRunStatus | "all";
                setRunStatusFilter(next);
                void loadAgentRuns(projectDir, next);
              }}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs"
            >
              <option value="all">{t("agentRunsFilterAll")}</option>
              <option value="active">{t("agentRunsStatusActive")}</option>
              <option value="completed">{t("agentRunsStatusCompleted")}</option>
              <option value="abandoned">{t("agentRunsStatusAbandoned")}</option>
              <option value="unknown">{t("agentRunsStatusUnknown")}</option>
            </select>
            <button
              type="button"
              data-testid="agent-runs-refresh-btn"
              disabled={agentRunsLoading}
              onClick={() => void loadAgentRuns(projectDir, runStatusFilter)}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${agentRunsLoading ? "animate-spin" : ""}`} />
              {t("agentRunsRefreshBtn")}
            </button>
          </div>
        </div>

        {agentRunsError && (
          <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
            {agentRunsError}
          </div>
        )}

        {agentRuns.length === 0 ? (
          <p className="rounded-xl border border-dashed border-slate-200 bg-slate-50 px-3.5 py-3 text-xs text-slate-500">
            {agentRunsLoading ? t("agentRunsLoading") : t("agentRunsEmpty")}
          </p>
        ) : (
          <div
            data-testid="agent-runs-list"
            className="max-h-80 overflow-auto rounded-xl border border-slate-100"
          >
            <table className="w-full border-collapse text-left text-[11px]">
              <thead className="sticky top-0 bg-slate-50 text-[10px] text-slate-500">
                <tr className="border-b border-slate-200">
                  <th className="px-2.5 py-1.5 font-medium">{t("agentRunsColRunId")}</th>
                  <th className="px-2.5 py-1.5 font-medium">{t("agentRunsColAgent")}</th>
                  <th className="px-2.5 py-1.5 font-medium">{t("agentRunsColStatus")}</th>
                  <th className="px-2.5 py-1.5 font-medium">{t("agentRunsColLinks")}</th>
                  <th className="px-2.5 py-1.5 font-medium">{t("agentRunsColCommands")}</th>
                  <th className="px-2.5 py-1.5 font-medium">{t("agentRunsColWorktree")}</th>
                  <th className="px-2.5 py-1.5 font-medium">{t("agentRunsColTime")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {agentRuns.map((run) => {
                  const statusMeta = formatAgentRunStatus(run.status);
                  return (
                    <tr
                      key={run.run_id}
                      data-testid={`agent-run-row-${run.run_id}`}
                      className="align-top hover:bg-slate-50/70"
                    >
                      <td className="px-2.5 py-2 font-mono text-[10px]">
                        <div className="font-semibold text-slate-800">{run.run_id}</div>
                        {run.session_id && (
                          <div className="text-slate-500">
                            {t("agentRunsSessionPrefix")}
                            {run.session_id}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-2 font-medium text-slate-800">
                        {run.agent_id}
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-2">
                        <span
                          className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${statusMeta.className}`}
                        >
                          {statusMeta.label}
                        </span>
                      </td>
                      <td className="px-2.5 py-2 font-mono text-[10px] text-slate-700">
                        {run.card_id && (
                          <div>
                            {t("agentRunsCardPrefix")}
                            {run.card_id}
                          </div>
                        )}
                        {run.issue_id && (
                          <div>
                            {t("agentRunsIssuePrefix")}
                            {run.issue_id}
                          </div>
                        )}
                        {!run.card_id && !run.issue_id && <span className="text-slate-400">-</span>}
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-2 font-mono text-[11px] font-semibold text-slate-800">
                        {run.command_count}
                      </td>
                      <td className="max-w-xs break-all px-2.5 py-2 font-mono text-[10px] text-slate-600">
                        {run.worktree_path || "-"}
                      </td>
                      <td
                        className="whitespace-nowrap px-2.5 py-2 font-mono text-[10px] text-slate-500"
                        title={`${t("agentRunsUpdatedLabel")}${formatEpochMs(run.updated_at_ms)}`}
                      >
                        <div>
                          {t("agentRunsStartedLabel")}
                          {formatEpochMs(run.started_at_ms)}
                        </div>
                        {run.ended_at_ms !== null && run.ended_at_ms !== undefined && (
                          <div>
                            {t("agentRunsEndedLabel")}
                            {formatEpochMs(run.ended_at_ms)}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
      )}
    </div>
  );
}
