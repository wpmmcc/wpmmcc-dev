import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Bug,
  ClipboardCopy,
  CloudCog,
  GitBranch,
  History,
  Plus,
  RefreshCw,
  Trash2,
  Unlock,
} from "lucide-react";
import { useI18n, type MessageKey, type TranslateFn } from "../i18n";
import {
  formatBoardErrorMessage,
  isStaleRevisionError,
} from "../controllers/boardController";
import { buildCollabAgentPrompt } from "../utils/capabilityCompat";
import {
  dispatch,
  listAgentRuns,
  type AgentRunRecordDto,
  type AgentRunStatus,
  type AuditLogEntryDto,
  type BoardCardDto,
  type IssueSyncReportDto,
  type WorktreeInfoDto,
} from "../services/bridge";
import ConfirmL3Modal from "./ConfirmL3Modal";

interface Props {
  projectDir: string;
  projectId?: string | null;
  refreshToken?: number;
  initialCards?: BoardCardDto[];
  initialAgentRuns?: AgentRunRecordDto[];
}

const COLUMN_DEFS: Array<{ key: BoardCardDto["column"]; labelKey: MessageKey }> = [
  { key: "todo", labelKey: "boardColTodo" },
  { key: "doing", labelKey: "boardColDoing" },
  { key: "testing", labelKey: "boardColTesting" },
  { key: "done", labelKey: "boardColDone" },
];

const AUDIT_COMMAND_LABEL_KEYS: Record<string, MessageKey> = {
  "test.submit": "boardAuditCmdTestSubmit",
  "board.checklist.toggle": "boardAuditCmdBoardChecklistToggle",
  "board.complete": "boardAuditCmdBoardComplete",
  "board.upsert": "boardAuditCmdBoardUpsert",
  "board.list": "boardAuditCmdBoardList",
  "board.release_lease": "boardAuditCmdBoardReleaseLease",
  "board.sync.external": "boardAuditCmdBoardSyncExternal",
  "issue.create": "boardAuditCmdIssueCreate",
  "issue.claim": "boardAuditCmdIssueClaim",
  "issue.resolve": "boardAuditCmdIssueResolve",
  "issue.verify": "boardAuditCmdIssueVerify",
  "issue.list": "boardAuditCmdIssueList",
  "spec.propose": "boardAuditCmdSpecPropose",
  "spec.freeze": "boardAuditCmdSpecFreeze",
  "spec.get": "boardAuditCmdSpecGet",
  "decision.create": "boardAuditCmdDecisionCreate",
  "decision.resolve": "boardAuditCmdDecisionResolve",
  "asset.upsert": "boardAuditCmdAssetUpsert",
  "env.control": "boardAuditCmdEnvControl",
  "test.run": "boardAuditCmdTestRun",
  "secret.set": "boardAuditCmdSecretSet",
  "vcs.checkpoint.create": "boardAuditCmdVcsCheckpointCreate",
  "vcs.checkpoint.restore": "boardAuditCmdVcsCheckpointRestore",
  "release.preflight": "boardAuditCmdReleasePreflight",
  "release.prepare": "boardAuditCmdReleasePrepare",
  "release.export": "boardAuditCmdReleaseExport",
  "project.init": "boardAuditCmdProjectInit",
  "project.delete": "boardAuditCmdProjectDelete",
  "project.reindex": "boardAuditCmdProjectReindex",
  "template.pack": "boardAuditCmdTemplatePack",
  "template.preview": "boardAuditCmdTemplatePreview",
  "template.import": "boardAuditCmdTemplateImport",
  "template.upgrade": "boardAuditCmdTemplateUpgrade",
  "template.trust.reset": "boardAuditCmdTemplateTrustReset",
  "template.instantiate.official": "boardAuditCmdTemplateInstantiateOfficial",
  "cloud.template.install": "boardAuditCmdCloudTemplateInstall",
  "adapter.install": "boardAuditCmdAdapterInstall",
  "adapter.uninstall": "boardAuditCmdAdapterUninstall",
  "worktree.create": "boardAuditCmdWorktreeCreate",
  "worktree.remove": "boardAuditCmdWorktreeRemove",
  "change.delta.create": "boardAuditCmdChangeDeltaCreate",
  "brief.get": "boardAuditCmdBriefGet",
  "operation.manage": "boardAuditCmdOperationManage",
  "cloud.auth.exchange": "boardAuditCmdCloudAuthExchange",
  "cloud.login": "boardAuditCmdCloudLogin",
  "cloud.logout": "boardAuditCmdCloudLogout",
  "cloud.invitation.list": "boardAuditCmdCloudInvitationList",
  "cloud.invitation.respond": "boardAuditCmdCloudInvitationRespond",
  "cloud.shared_project.invite": "boardAuditCmdCloudSharedProjectInvite",
  "project.trust.set": "boardAuditCmdProjectTrustSet",
  "vcs.checkpoint.restore_preview": "boardAuditCmdCheckpointRestorePreview",
  "env.services.running": "boardAuditCmdRunningServicesList",
  "env.services.stop_all": "boardAuditCmdRunningServicesStopAll",
  "agent.adapter.preview": "boardAuditCmdAdapterPreview",
  "release.export.manifest": "boardAuditCmdReleaseExportManifest",
  "schemas.export": "boardAuditCmdSchemasExport",
  "p2p.sync.pack": "boardAuditCmdP2pSyncPack",
  "p2p.sync.apply": "boardAuditCmdP2pSyncApply",
  "p2p.net.push": "boardAuditCmdP2pNetPush",
  "p2p.net.pull": "boardAuditCmdP2pNetPull",
  "hw.storage.migrate": "boardAuditCmdHwStorageMigrate",
  "container.images.prune": "boardAuditCmdContainerImagesPrune",
  "hw.wsl.assist": "boardAuditCmdHwWslAssist",
  "runtime.install": "boardAuditCmdRuntimeInstall",
  "registry.refresh": "boardAuditCmdRegistryRefresh",
};

function formatAuditCommand(commandId: string, t: TranslateFn): string {
  const key = AUDIT_COMMAND_LABEL_KEYS[commandId];
  return key ? t(key) : commandId;
}

function formatAuditHumanSummary(entry: AuditLogEntryDto, t: TranslateFn): string {
  const action = formatAuditCommand(entry.command_id, t);
  const raw = (entry.detail_summary || "").trim();
  if (!raw) {
    return entry.ok
      ? t("boardAuditCompletedSuffix", { action })
      : t("boardAuditFailedSuffix", {
          action,
          reason: entry.error_code ?? t("boardAuditUnknownReason"),
        });
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      const highlights: string[] = [];
      if (typeof obj.card_id === "string" && obj.card_id) {
        highlights.push(t("boardAuditCardItem", { id: obj.card_id }));
      }
      if (typeof obj.issue_id === "string" && obj.issue_id) {
        highlights.push(t("boardAuditIssueItem", { id: obj.issue_id }));
      }
      if (typeof obj.title === "string" && obj.title) {
        highlights.push(t("boardAuditTitleItem", { title: obj.title }));
      }
      if (typeof obj.column === "string" && obj.column) {
        highlights.push(t("boardAuditColumnItem", { col: obj.column }));
      }
      if (typeof obj.step === "number") {
        const stateText =
          typeof obj.passed === "boolean"
            ? obj.passed
              ? t("boardAuditStepPassed")
              : t("boardAuditStepUnchecked")
            : "";
        highlights.push(t("boardAuditStepItem", { step: obj.step, state: stateText }));
      }
      if (obj.force === true) {
        highlights.push(t("boardAuditForceApproved"));
      }
      if (typeof obj.approved === "boolean") {
        highlights.push(obj.approved ? t("boardAuditVerifiedFixed") : t("boardAuditReopened"));
      }
      if (typeof obj.agent_id === "string" && obj.agent_id) {
        highlights.push(t("boardAuditAgentItem", { id: obj.agent_id }));
      }
      if (typeof obj.version === "string" && obj.version) {
        highlights.push(t("boardAuditVersionItem", { ver: obj.version }));
      }
      if (typeof obj.target_id === "string" && obj.target_id) {
        highlights.push(t("boardAuditTargetItem", { id: obj.target_id }));
      }
      if (typeof obj.note === "string" && obj.note) {
        highlights.push(obj.note);
      }
      if (highlights.length > 0) {
        return t("boardAuditSummaryJoin", {
          action,
          details: highlights.join(" · "),
        });
      }
    }
  } catch {
    // Plain-text summary from backend
  }
  const compact = raw.length > 90 ? `${raw.slice(0, 90)}…` : raw;
  return `${action} · ${compact}`;
}

function permissionBadgeClass(level: string): string {
  const norm = level.trim().toLowerCase();
  if (norm === "l3_human_only" || norm.startsWith("l3")) {
    return "bg-rose-100 text-rose-800 border-rose-200";
  }
  if (norm === "l2_controlled_env" || norm.startsWith("l2")) {
    return "bg-amber-100 text-amber-800 border-amber-200";
  }
  if (norm === "l1_local_soft_write" || norm.startsWith("l1")) {
    return "bg-sky-100 text-sky-800 border-sky-200";
  }
  return "bg-slate-100 text-slate-700 border-slate-200";
}

function agentRunStatusBadgeClass(status: AgentRunStatus): string {
  switch (status) {
    case "active":
      return "border-emerald-200 bg-emerald-100 text-emerald-800";
    case "completed":
      return "border-sky-200 bg-sky-100 text-sky-800";
    case "abandoned":
      return "border-amber-200 bg-amber-100 text-amber-900";
    default:
      return "border-slate-300 bg-slate-200 text-slate-700";
  }
}

function formatElapsedDuration(
  t: TranslateFn,
  createdAt?: string | null,
  updatedAt?: string | null
): string | null {
  if (!createdAt || !updatedAt) return null;
  const startMs = Date.parse(createdAt);
  const endMs = Date.parse(updatedAt);
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs < startMs) {
    return null;
  }
  const diffSec = Math.round((endMs - startMs) / 1000);
  if (diffSec < 60) return t("boardDurationSec", { s: diffSec });
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  if (mins < 60) {
    return secs > 0
      ? t("boardDurationMinSec", { m: mins, s: secs })
      : t("boardDurationMin", { m: mins });
  }
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0
    ? t("boardDurationHourMin", { h: hours, m: remMins })
    : t("boardDurationHour", { h: hours });
}

export default function BoardTab({
  projectDir,
  projectId,
  refreshToken = 0,
  initialCards,
  initialAgentRuns,
}: Props) {
  const { t, lang } = useI18n();
  const reqSeqRef = useRef(0);
  const auditSeqRef = useRef(0);
  const activeProjectRef = useRef(projectDir);

  const [cards, setCards] = useState<BoardCardDto[]>(initialCards ?? []);
  const [agentRuns, setAgentRuns] = useState<AgentRunRecordDto[]>(initialAgentRuns ?? []);
  const [newTitle, setNewTitle] = useState("");
  const [advisory, setAdvisory] = useState<string | null>(null);
  const [boardError, setBoardError] = useState<string | null>(null);
  const [togglingKey, setTogglingKey] = useState<string | null>(null);
  const [filingIssueKey, setFilingIssueKey] = useState<string | null>(null);
  const [releasingLeaseId, setReleasingLeaseId] = useState<string | null>(null);
  const [pendingCompleteCard, setPendingCompleteCard] = useState<BoardCardDto | null>(null);
  const [copiedCardId, setCopiedCardId] = useState<string | null>(null);
  const [pendingCompleteForce, setPendingCompleteForce] = useState(false);
  const [forceCompleteChecked, setForceCompleteChecked] = useState(false);
  const [completeBusy, setCompleteBusy] = useState(false);

  // Local persistent SQLite audit feed
  const [auditLogs, setAuditLogs] = useState<AuditLogEntryDto[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditOpen, setAuditOpen] = useState(true);

  const [syncProvider, setSyncProvider] = useState("github");
  const [syncApiBase, setSyncApiBase] = useState("https://api.github.com");
  const [syncRepo, setSyncRepo] = useState("");
  const [syncToken, setSyncToken] = useState("");
  const [syncDirection, setSyncDirection] = useState("both");
  const [syncReport, setSyncReport] = useState<IssueSyncReportDto | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [worktrees, setWorktrees] = useState<WorktreeInfoDto[]>([]);
  const [wtCardId, setWtCardId] = useState("");
  const [wtBranch, setWtBranch] = useState("");
  const [wtNotice, setWtNotice] = useState<string | null>(null);
  const [pendingWtRemove, setPendingWtRemove] = useState<{
    cardId: string;
    force: boolean;
    path: string;
  } | null>(null);
  const [wtBusy, setWtBusy] = useState(false);

  const columns = COLUMN_DEFS.map((c) => ({ key: c.key, label: t(c.labelKey) }));

  const formatCallerKind = (callerKind: string): string => {
    switch (callerKind) {
      case "human_ui":
        return t("boardCallerHumanUi");
      case "agent_mcp":
        return t("boardCallerAgentMcp");
      case "local_cli":
        return t("boardCallerLocalCli");
      default:
        return callerKind;
    }
  };

  const formatPermissionLevel = (level: string): string => {
    const norm = level.trim().toLowerCase();
    if (norm === "l0_read" || norm.startsWith("l0")) return t("boardPermL0Read");
    if (norm === "l1_local_soft_write" || norm.startsWith("l1")) return t("boardPermL1LocalWrite");
    if (norm === "l2_controlled_env" || norm.startsWith("l2")) return t("boardPermL2Env");
    if (norm === "l3_human_only" || norm.startsWith("l3")) return t("boardPermL3Human");
    return level;
  };

  const loadAuditLogs = async (explicitDir?: string) => {
    const targetDir = explicitDir ?? activeProjectRef.current;
    const seq = ++auditSeqRef.current;
    setAuditLoading(true);
    try {
      const res = await dispatch(targetDir.trim() || null, {
        command: "audit_log_list",
        params: { limit: 20 },
      });
      if (seq !== auditSeqRef.current || activeProjectRef.current !== targetDir) {
        return;
      }
      if (res.ok && res.data && typeof res.data === "object" && "logs" in res.data) {
        const logs = (res.data as { logs?: AuditLogEntryDto[] }).logs;
        setAuditLogs(Array.isArray(logs) ? logs : []);
      }
    } finally {
      if (seq === auditSeqRef.current && activeProjectRef.current === targetDir) {
        setAuditLoading(false);
      }
    }
  };

  const loadCards = async (explicitDir?: string) => {
    const targetDir = explicitDir ?? activeProjectRef.current;
    const seq = ++reqSeqRef.current;
    const auditPromise = loadAuditLogs(targetDir);
    if (!targetDir.trim()) {
      await auditPromise;
      return;
    }
    const [cardsRes, wtRes, runsRes] = await Promise.all([
      dispatch(targetDir, { command: "board_list" }),
      dispatch(targetDir, { command: "worktree_list" }),
      listAgentRuns(targetDir, { limit: 50 }),
      auditPromise,
    ]);
    if (seq !== reqSeqRef.current || activeProjectRef.current !== targetDir) {
      return;
    }
    if (cardsRes.ok && cardsRes.data && typeof cardsRes.data === "object" && "cards" in cardsRes.data) {
      setCards((cardsRes.data as { cards: BoardCardDto[] }).cards);
    }
    if (wtRes.ok && wtRes.data && typeof wtRes.data === "object" && "worktrees" in wtRes.data) {
      setWorktrees((wtRes.data as { worktrees: WorktreeInfoDto[] }).worktrees);
    }
    if (runsRes.ok) {
      setAgentRuns(runsRes.runs);
    }
  };

  // P8: Immediately invalidate in-flight responses and clear stale state on projectDir switch
  useEffect(() => {
    activeProjectRef.current = projectDir;
    reqSeqRef.current += 1;
    auditSeqRef.current += 1;
    setCards([]);
    setAgentRuns([]);
    setWorktrees([]);
    setPendingCompleteCard(null);
    setPendingCompleteForce(false);
    setForceCompleteChecked(false);
    setBoardError(null);
    setAdvisory(null);
    setPendingWtRemove(null);
    setWtNotice(null);
    setSyncReport(null);
    setSyncError(null);
  }, [projectDir]);

  useEffect(() => {
    void loadCards(projectDir);
  }, [projectDir, refreshToken]);

  const handleAddCard = async () => {
    if (!newTitle.trim()) return;
    const targetDir = projectDir;
    setBoardError(null);
    const res = await dispatch(targetDir, {
      command: "board_upsert",
      params: { card_id: null, title: newTitle.trim(), column: "todo", note: null },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (!res.ok) {
      const formatted = formatBoardErrorMessage(res.error, t("boardCreateCardFail"), t);
      setBoardError(formatted.message);
    } else if (res.advisory_warnings.length > 0) {
      setAdvisory(res.advisory_warnings.map((w) => w.message).join(lang === "en" ? "; " : "; "));
    }
    setNewTitle("");
    await loadCards(targetDir);
  };

  const handleReleaseLease = async (card: BoardCardDto) => {
    const targetDir = projectDir;
    setReleasingLeaseId(card.card_id);
    setBoardError(null);
    try {
      const res = await dispatch(targetDir, {
        command: "board_release_lease",
        params: { card_id: card.card_id },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (!res.ok) {
        const formatted = formatBoardErrorMessage(
          res.error,
          t("boardReleaseLeaseFail", { cardId: card.card_id }),
          t
        );
        setBoardError(formatted.message);
      } else {
        setAdvisory(t("boardReleaseLeaseOk", { cardId: card.card_id }));
      }
      await loadCards(targetDir);
    } finally {
      setReleasingLeaseId(null);
    }
  };

  const handleToggleChecklistStep = async (
    card: BoardCardDto,
    step: number,
    nextPassed: boolean
  ) => {
    const targetDir = projectDir;
    const key = `${card.card_id}:${step}`;
    setTogglingKey(key);
    setBoardError(null);
    try {
      const res = await dispatch(targetDir, {
        command: "board_checklist_toggle",
        params: {
          card_id: card.card_id,
          step,
          passed: nextPassed,
          expected_revision: typeof card.revision === "number" ? card.revision : null,
        },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (!res.ok) {
        const formatted = formatBoardErrorMessage(
          res.error,
          t("boardToggleStepFail", { step }),
          t
        );
        setBoardError(formatted.message);
      }
      await loadCards(targetDir);
    } finally {
      setTogglingKey(null);
    }
  };

  /** R06: file Issue with stable card+step+baseline so retest clears the right ticks. */
  const handleReportChecklistIssue = async (
    card: BoardCardDto,
    item: { step: number; action: string; expected: string }
  ) => {
    const targetDir = projectDir;
    if (!targetDir.trim()) return;
    const key = `${card.card_id}:${item.step}`;
    setFilingIssueKey(key);
    setBoardError(null);
    setAdvisory(null);
    try {
      const title = t("boardReportStepIssueTitle", {
        card: card.card_id,
        step: item.step,
        action: item.action.slice(0, 60),
      });
      const description = t("boardReportStepIssueDesc", {
        card: card.card_id,
        step: item.step,
        action: item.action,
        expected: item.expected || "—",
        baseline: card.baseline_commit || "—",
      });
      const res = await dispatch(targetDir, {
        command: "issue_create",
        params: {
          title,
          description,
          target_id: card.card_id,
          target_inputs: {},
          page_url: null,
          expected_behavior: item.expected || null,
          repro_steps: item.action || null,
          source_card_id: card.card_id,
          source_step: item.step,
          fix_baseline_commit: card.baseline_commit ?? null,
        },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (!res.ok) {
        const formatted = formatBoardErrorMessage(
          res.error,
          t("boardReportStepIssueFail"),
          t
        );
        setBoardError(formatted.message);
      } else {
        const issueId =
          res.data && typeof res.data === "object" && "issue_id" in res.data
            ? String((res.data as { issue_id?: string }).issue_id ?? "")
            : "";
        setAdvisory(
          t("boardReportStepIssueOk", {
            issueId: issueId || "ISS",
            card: card.card_id,
            step: item.step,
          })
        );
      }
    } finally {
      setFilingIssueKey(null);
    }
  };

  const handleSubmitForTesting = async (card: BoardCardDto) => {
    const targetDir = projectDir;
    setBoardError(null);
    const existing = Array.isArray(card.checklist) ? card.checklist : [];
    const checklist =
      existing.length > 0
        ? existing.map((item) => ({
            step: item.step,
            action: item.action,
            expected: item.expected,
            passed: false,
          }))
        : [
            {
              step: 1,
              action: card.title,
              expected: t("boardSubmitSummaryPlaceholder"),
              passed: false,
            },
          ];
    const res = await dispatch(targetDir, {
      command: "test_submit",
      params: {
        card_id: card.card_id,
        summary_plain: t("boardSubmitSummaryPlaceholder"),
        checklist,
        expected_revision: typeof card.revision === "number" ? card.revision : null,
      },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (!res.ok) {
      const formatted = formatBoardErrorMessage(
        res.error,
        t("boardSubmitTestingFail", { message: res.error?.message ?? "" }),
        t
      );
      setBoardError(formatted.message);
    } else {
      setAdvisory(t("boardSubmitTestingOk"));
    }
    await loadCards(targetDir);
  };

  const handleRequestComplete = (card: BoardCardDto, forceOverride = false) => {
    const checklist = Array.isArray(card.checklist) ? card.checklist : [];
    const remaining = checklist.filter((i) => !i.passed).length;
    const needsForce = forceOverride || remaining > 0 || card.column !== "testing";
    setBoardError(null);
    setPendingCompleteForce(needsForce);
    setForceCompleteChecked(false);
    setPendingCompleteCard(card);
  };

  const confirmCompleteCard = async () => {
    if (!pendingCompleteCard) return;
    if (pendingCompleteForce && !forceCompleteChecked) return;
    const targetDir = projectDir;
    const card = pendingCompleteCard;
    const force = pendingCompleteForce;
    setCompleteBusy(true);
    setBoardError(null);
    try {
      const res = await dispatch(targetDir, {
        command: "board_complete",
        params: {
          card_id: card.card_id,
          force,
          expected_revision: typeof card.revision === "number" ? card.revision : null,
        },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (!res.ok) {
        const formatted = formatBoardErrorMessage(res.error, t("boardApproveCardFail"), t);
        if (formatted.closeCompleteModal || isStaleRevisionError(res.error)) {
          setPendingCompleteCard(null);
          setPendingCompleteForce(false);
          setForceCompleteChecked(false);
        }
        setBoardError(formatted.message);
      } else if (res.advisory_warnings.length > 0) {
        setAdvisory(res.advisory_warnings.map((w) => w.message).join("; "));
      }
      await loadCards(targetDir);
    } finally {
      setCompleteBusy(false);
      if (activeProjectRef.current === targetDir) {
        setPendingCompleteCard(null);
        setPendingCompleteForce(false);
        setForceCompleteChecked(false);
      }
    }
  };

  const handleSyncExternal = async () => {
    const targetDir = projectDir;
    setSyncError(null);
    const res = await dispatch(targetDir, {
      command: "board_sync_external",
      params: {
        provider: syncProvider,
        api_base: syncApiBase.trim(),
        repo_or_workspace: syncRepo.trim(),
        token: syncToken.trim(),
        direction: syncDirection,
      },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok && res.data) {
      setSyncReport(res.data as IssueSyncReportDto);
      await loadCards(targetDir);
    } else {
      setSyncReport(null);
      setSyncError(res.error?.message ?? t("boardSyncFailed"));
    }
  };

  const handleCreateWorktree = async (cid?: string) => {
    const targetCard = (cid ?? wtCardId).trim();
    if (!targetCard) return;
    const targetDir = projectDir;
    setWtNotice(null);
    const res = await dispatch(targetDir, {
      command: "worktree_create",
      params: { card_id: targetCard, branch_name: wtBranch.trim() || null },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok) {
      setWtNotice(t("boardWorktreeCreatedMsg", { cardId: targetCard }));
      await loadCards(targetDir);
    } else {
      setWtNotice(res.error?.message ?? t("boardWorktreeCreateFailMsg"));
    }
  };

  const handleRemoveWorktree = (wt: WorktreeInfoDto) => {
    setPendingWtRemove({ cardId: wt.card_id, force: wt.dirty, path: wt.path });
  };

  const confirmRemoveWorktree = async () => {
    if (!pendingWtRemove) return;
    const targetDir = projectDir;
    const target = pendingWtRemove;
    setWtBusy(true);
    setWtNotice(null);
    try {
      const res = await dispatch(targetDir, {
        command: "worktree_remove",
        params: { card_id: target.cardId, force: target.force },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok) {
        setWtNotice(t("boardWorktreeRemovedMsg", { cardId: target.cardId }));
        await loadCards(targetDir);
      } else {
        setWtNotice(res.error?.message ?? t("boardWorktreeRemoveFailMsg"));
      }
    } finally {
      setWtBusy(false);
      if (activeProjectRef.current === targetDir) {
        setPendingWtRemove(null);
      }
    }
  };

  const pendingChecklist =
    pendingCompleteCard && Array.isArray(pendingCompleteCard.checklist)
      ? pendingCompleteCard.checklist
      : [];
  const pendingPassed = pendingChecklist.filter((i) => i.passed).length;
  const pendingUnpassed = pendingChecklist.length - pendingPassed;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-4">
        <div className="flex flex-1 items-center gap-2">
          <input
            value={newTitle}
            onChange={(e) => setNewTitle(e.target.value)}
            placeholder={t("boardNewCardPlaceholder")}
            className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5 text-sm"
          />
          <button
            onClick={() => void handleAddCard()}
            className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
          >
            <Plus className="h-3.5 w-3.5" /> {t("boardAddCardBtn")}
          </button>
        </div>
        <button
          onClick={() => void loadCards(projectDir)}
          className="flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" /> {t("refreshBtn")}
        </button>
      </div>

      {advisory && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-2 text-xs text-amber-900">
          {t("boardAdvisoryPrefix")}
          {advisory}
        </div>
      )}

      {boardError && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2 text-xs text-rose-800">
          {boardError}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
        {columns.map((col) => {
          const items = cards.filter((c) => c.column === col.key);
          return (
            <div key={col.key} className="rounded-2xl border border-slate-200 bg-white p-3.5">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-700">{col.label}</span>
                <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] text-slate-600">
                  {items.length}
                </span>
              </div>
              <div className="space-y-2.5">
                {items.map((card) => {
                  const checklist = Array.isArray(card.checklist) ? card.checklist : [];
                  const passedCount = checklist.filter((i) => i.passed).length;
                  const unpassedCount = checklist.length - passedCount;
                  const hasUnpassed = unpassedCount > 0;
                  const revisionNum =
                    typeof card.revision === "number" && card.revision > 0 ? card.revision : 1;
                  const elapsedLabel = formatElapsedDuration(t, card.created_at, card.updated_at);

                  const attributedFiles = Array.isArray(card.attributed_files)
                    ? card.attributed_files
                    : [];
                  const rawHeuristicFiles = Array.isArray(card.heuristic_mtime_files)
                    ? card.heuristic_mtime_files
                    : [];
                  const legacyChangedFallback =
                    attributedFiles.length === 0 &&
                    rawHeuristicFiles.length === 0 &&
                    Array.isArray(card.changed_files)
                      ? card.changed_files
                      : [];
                  const heuristicFiles =
                    rawHeuristicFiles.length > 0 ? rawHeuristicFiles : legacyChangedFallback;
                  const unattributedFiles = Array.isArray(card.unattributed_dirty_files)
                    ? card.unattributed_dirty_files
                    : [];
                  const unattributedDirtyCount = Math.max(
                    typeof card.unattributed_dirty_count === "number"
                      ? card.unattributed_dirty_count
                      : 0,
                    unattributedFiles.length
                  );
                  const linkedRuns = agentRuns.filter((r) => r.card_id === card.card_id);
                  const hasActiveLease =
                    Boolean(card.owner_session_id && card.owner_session_id.trim()) &&
                    card.column !== "done";

                  return (
                    <div
                      key={card.card_id}
                      className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-1">
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-[10px] text-slate-400">
                            {card.card_id}
                          </span>
                          <span
                            title={t("boardRevisionTooltip")}
                            className="rounded bg-slate-200/80 px-1 py-0.5 font-mono text-[9px] text-slate-600"
                          >
                            rev #{revisionNum}
                          </span>
                        </div>
                        {checklist.length > 0 && (
                          <span
                            className={`rounded-full px-1.5 py-0.5 text-[10px] font-medium ${
                              hasUnpassed
                                ? "bg-amber-100 text-amber-800"
                                : "bg-emerald-100 text-emerald-800"
                            }`}
                          >
                            {t("boardChecklistBadge")} {passedCount}/{checklist.length}
                          </span>
                        )}
                      </div>
                      <div className="mt-1 font-medium text-slate-800">{card.title}</div>
                      {(card.claimed_by || card.updated_by || elapsedLabel || hasActiveLease) && (
                        <div className="mt-1 flex flex-wrap items-center gap-1 text-[10px]">
                          {card.claimed_by && (
                            <span className="rounded bg-sky-100 px-1.5 py-0.5 font-medium text-sky-800">
                              {t("boardClaimedBy")}: {card.claimed_by}
                            </span>
                          )}
                          {hasActiveLease && (
                            <span
                              title={
                                card.lease_expires_at
                                  ? `${card.owner_session_id} (${card.lease_expires_at})`
                                  : card.owner_session_id ?? undefined
                              }
                              className="rounded bg-violet-100 px-1.5 py-0.5 font-medium text-violet-800"
                            >
                              {t("boardLeaseOwnerBadge")}
                            </span>
                          )}
                          {card.updated_by && (
                            <span className="rounded bg-white px-1.5 py-0.5 text-slate-500">
                              {t("boardUpdatedBy")}: {card.updated_by}
                            </span>
                          )}
                          {elapsedLabel && (
                            <span
                              title={`${card.created_at ?? ""} -> ${card.updated_at ?? ""}`}
                              className="rounded bg-white px-1.5 py-0.5 font-mono text-slate-500"
                            >
                              {t("boardElapsed")} {elapsedLabel}
                            </span>
                          )}
                        </div>
                      )}
                      {card.note && <p className="mt-1 text-[11px] text-slate-500">{card.note}</p>}

                      {hasActiveLease && (
                        <div className="mt-2">
                          <button
                            type="button"
                            data-testid={`release-lease-btn-${card.card_id}`}
                            disabled={releasingLeaseId === card.card_id}
                            onClick={() => void handleReleaseLease(card)}
                            className="inline-flex w-full items-center justify-center gap-1 rounded-md border border-violet-200 bg-white px-2 py-1 text-[11px] font-medium text-violet-800 hover:bg-violet-50 disabled:opacity-50"
                          >
                            <Unlock className="h-3 w-3" />
                            {releasingLeaseId === card.card_id
                              ? t("boardReleasingLeaseBtn")
                              : t("boardReleaseLeaseBtn")}
                          </button>
                        </div>
                      )}

                      {/* Tier 1: Worktree / Run Verified Attribution */}
                      {attributedFiles.length > 0 && (
                        <div
                          data-testid={`card-attributed-files-${card.card_id}`}
                          className="mt-1.5 flex flex-wrap items-center gap-1 text-[10px]"
                        >
                          <span
                            title={t("boardAttrWorktreeVerifiedHint")}
                            className="rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 font-medium text-emerald-800"
                          >
                            {t("boardAttrWorktreeVerified")} ({attributedFiles.length})
                          </span>
                          {attributedFiles.slice(0, 3).map((fp) => {
                            const shortName = fp.split(/[\\/]/).pop() || fp;
                            return (
                              <span
                                key={`attr-${fp}`}
                                title={fp}
                                className="max-w-[140px] truncate rounded border border-emerald-200 bg-white px-1.5 py-0.5 font-mono text-[9px] text-emerald-900"
                              >
                                {shortName}
                              </span>
                            );
                          })}
                          {attributedFiles.length > 3 && (
                            <span
                              title={attributedFiles.join("\n")}
                              className="rounded bg-emerald-100 px-1.5 py-0.5 font-mono text-[9px] text-emerald-800"
                            >
                              +{attributedFiles.length - 3}
                            </span>
                          )}
                        </div>
                      )}

                      {/* Tier 2: Mtime Heuristic (never labeled verified) */}
                      {heuristicFiles.length > 0 && (
                        <div
                          data-testid={`card-heuristic-files-${card.card_id}`}
                          className="mt-1.5 flex flex-wrap items-center gap-1 text-[10px]"
                        >
                          <span
                            title={t("boardAttrMtimeHeuristicHint")}
                            className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-medium text-amber-900"
                          >
                            {t("boardAttrMtimeHeuristic")} ({heuristicFiles.length})
                          </span>
                          {heuristicFiles.slice(0, 3).map((fp) => {
                            const shortName = fp.split(/[\\/]/).pop() || fp;
                            return (
                              <span
                                key={`heur-${fp}`}
                                title={fp}
                                className="max-w-[140px] truncate rounded border border-amber-200 bg-white px-1.5 py-0.5 font-mono text-[9px] text-amber-950"
                              >
                                {shortName}
                              </span>
                            );
                          })}
                          {heuristicFiles.length > 3 && (
                            <span
                              title={heuristicFiles.join("\n")}
                              className="rounded bg-amber-100 px-1.5 py-0.5 font-mono text-[9px] text-amber-900"
                            >
                              +{heuristicFiles.length - 3}
                            </span>
                          )}
                        </div>
                      )}

                      {/* Tier 3: Unattributed Pre-existing Dirty Files */}
                      {unattributedDirtyCount > 0 && (
                        <div
                          data-testid={`card-unattributed-dirty-${card.card_id}`}
                          className="mt-1.5 space-y-1 text-[10px] leading-snug text-slate-600"
                        >
                          <div className="flex flex-wrap items-center gap-1">
                            <span
                              title={t("boardAttrUnattributedPreexistingHint")}
                              className="rounded border border-slate-300 bg-slate-200/70 px-1.5 py-0.5 font-medium text-slate-700"
                            >
                              {t("boardAttrUnattributedPreexisting")} ({unattributedDirtyCount})
                            </span>
                            {unattributedFiles.slice(0, 3).map((fp) => {
                              const shortName = fp.split(/[\\/]/).pop() || fp;
                              return (
                                <span
                                  key={`unattr-${fp}`}
                                  title={fp}
                                  className="max-w-[140px] truncate rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[9px] text-slate-600"
                                >
                                  {shortName}
                                </span>
                              );
                            })}
                            {unattributedFiles.length > 3 && (
                              <span
                                title={unattributedFiles.join("\n")}
                                className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[9px] text-slate-600"
                              >
                                +{unattributedFiles.length - 3}
                              </span>
                            )}
                          </div>
                          <div className="text-[10px] text-slate-500">
                            {t("boardUnattributedDirtySummary", { count: unattributedDirtyCount })}
                          </div>
                        </div>
                      )}

                      {/* Linked External-Agent Runs (Read-only observability) */}
                      {linkedRuns.length > 0 && (
                        <div
                          data-testid={`card-agent-runs-${card.card_id}`}
                          className="mt-1.5 space-y-1 rounded-lg border border-slate-200 bg-white p-1.5 text-[10px]"
                        >
                          <div className="flex items-center gap-1 font-medium text-slate-600">
                            <Bot className="h-3 w-3 text-indigo-600" />
                            <span>
                              {t("boardLinkedAgentRuns")} ({linkedRuns.length})
                            </span>
                          </div>
                          {linkedRuns.slice(0, 3).map((run) => (
                            <div
                              key={run.run_id}
                              className="flex flex-wrap items-center justify-between gap-1 rounded bg-slate-50 px-1.5 py-0.5 font-mono text-[9px]"
                            >
                              <span className="truncate text-slate-700" title={run.run_id}>
                                {run.agent_id} · {run.run_id}
                              </span>
                              <div className="flex items-center gap-1">
                                <span
                                  className={`rounded border px-1 py-0.2 font-sans font-semibold ${agentRunStatusBadgeClass(
                                    run.status
                                  )}`}
                                >
                                  {run.status}
                                </span>
                                <span className="text-slate-500">
                                  {t("boardLinkedRunCommands", { count: run.command_count })}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}

                      {checklist.length > 0 && (
                        <div className="mt-2 space-y-1.5 rounded-lg border border-slate-200/80 bg-white p-2">
                          <div className="text-[10px] font-semibold text-slate-500">
                            {t("boardChecklistTitle")}
                          </div>
                          {checklist.map((item, idx) => {
                            const key = `${card.card_id}:${item.step}`;
                            const busy = togglingKey === key;
                            const filing = filingIssueKey === key;
                            return (
                              <div
                                key={`${item.step}-${idx}`}
                                className="flex items-start gap-1.5 text-[11px] leading-snug text-slate-700"
                              >
                                <label className="flex flex-1 cursor-pointer items-start gap-1.5">
                                  <input
                                    type="checkbox"
                                    checked={Boolean(item.passed)}
                                    disabled={busy}
                                    onChange={() =>
                                      void handleToggleChecklistStep(
                                        card,
                                        item.step,
                                        !item.passed
                                      )
                                    }
                                    className="mt-0.5 rounded border-slate-300 text-emerald-600 focus:ring-emerald-500"
                                  />
                                  <span className={item.passed ? "text-slate-400 line-through" : ""}>
                                    <span className="font-mono text-[10px] text-slate-400">
                                      #{item.step}
                                    </span>{" "}
                                    {item.action}
                                    {item.expected && (
                                      <span className="block text-[10px] text-slate-500">
                                        {t("boardExpectedPrefix")}
                                        {item.expected}
                                      </span>
                                    )}
                                  </span>
                                </label>
                                {!item.passed && (
                                  <button
                                    type="button"
                                    title={t("boardReportStepIssueBtn")}
                                    disabled={filing}
                                    onClick={() => void handleReportChecklistIssue(card, item)}
                                    className="mt-0.5 inline-flex shrink-0 items-center gap-0.5 rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[10px] font-medium text-amber-800 hover:bg-amber-100 disabled:opacity-50"
                                  >
                                    <Bug className="h-3 w-3" />
                                    {filing ? "…" : t("boardReportStepIssueShort")}
                                  </button>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}

                      <div className="mt-2 flex justify-end">
                        <button
                          type="button"
                          data-testid={`copy-collab-prompt-btn-${card.card_id}`}
                          onClick={() => {
                            const matchedWt = worktrees.find((w) => w.card_id === card.card_id);
                            const prompt = buildCollabAgentPrompt({
                              projectId: projectId || projectDir.split(/[\\/]/).filter(Boolean).pop(),
                              card,
                              worktreeId: matchedWt ? matchedWt.card_id : null,
                              instructionText: t("boardCopyCollabPromptInstruction"),
                            });
                            if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
                              void navigator.clipboard.writeText(prompt);
                            }
                            setCopiedCardId(card.card_id);
                            window.setTimeout(() => {
                              setCopiedCardId((cur) => (cur === card.card_id ? null : cur));
                            }, 2000);
                          }}
                          className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-600 hover:bg-slate-100"
                        >
                          {copiedCardId === card.card_id ? (
                            <>
                              <Check className="h-3 w-3 text-emerald-600" />
                              <span>{t("boardCopyCollabPromptDone", { card: card.card_id })}</span>
                            </>
                          ) : (
                            <>
                              <ClipboardCopy className="h-3 w-3" />
                              <span>{t("boardCopyCollabPromptBtn")}</span>
                            </>
                          )}
                        </button>
                      </div>

                      {col.key === "testing" && (
                        <div className="mt-2 space-y-1.5">
                          {hasUnpassed ? (
                            <>
                              <div className="rounded-md border border-amber-200 bg-amber-50 px-2 py-1 text-[11px] font-medium text-amber-800">
                                {t("boardUncheckedSummary", { count: unpassedCount })}
                              </div>
                              <button
                                type="button"
                                onClick={() => handleRequestComplete(card, true)}
                                className="flex w-full items-center justify-center gap-1 rounded-md border border-amber-300 bg-amber-500 px-2 py-1 text-[11px] font-medium text-white hover:bg-amber-600"
                              >
                                <AlertTriangle className="h-3 w-3" /> {t("boardForceCompleteBtn")}
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleRequestComplete(card, false)}
                              className="flex w-full items-center justify-center gap-1 rounded-md bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                            >
                              <CheckCircle2 className="h-3 w-3" /> {t("boardCompleteBtn")}
                            </button>
                          )}
                        </div>
                      )}

                      {col.key === "doing" && (
                        <div className="mt-2 space-y-1">
                          <button
                            type="button"
                            data-testid={`board-submit-testing-${card.card_id}`}
                            onClick={() => void handleSubmitForTesting(card)}
                            className="flex w-full items-center justify-center gap-1 rounded-md bg-indigo-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-indigo-700"
                          >
                            {t("boardSubmitTestingBtn")}
                          </button>
                          {hasUnpassed && (
                            <div className="rounded-md border border-amber-200 bg-amber-50 px-2 py-1 text-[10px] text-amber-800">
                              {t("boardUncheckedSummary", { count: unpassedCount })}
                            </div>
                          )}
                          <button
                            type="button"
                            onClick={() => handleRequestComplete(card, true)}
                            className="flex w-full items-center justify-center gap-1 rounded-md border border-amber-300 bg-white px-2 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-50"
                          >
                            <AlertTriangle className="h-3 w-3" /> {t("boardForceCompleteBtn")}
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      {/* External Board / Issue Bi-Directional Sync */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 text-xs">
        <div className="flex items-center gap-2 font-semibold text-slate-800">
          <CloudCog className="h-4 w-4 text-indigo-600" />
          {t("boardExternalSyncTitle")}
        </div>
        <div className="grid grid-cols-1 gap-2 md:grid-cols-5">
          <select
            value={syncProvider}
            onChange={(e) => {
              const p = e.target.value;
              setSyncProvider(p);
              if (p === "github") setSyncApiBase("https://api.github.com");
              else if (p === "gitee") setSyncApiBase("https://gitee.com");
              else if (p === "forgejo") setSyncApiBase("https://codeberg.org");
              else setSyncApiBase("https://api.plane.so");
            }}
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium"
          >
            <option value="github">GitHub Issues</option>
            <option value="gitee">Gitee Issues</option>
            <option value="forgejo">Forgejo / Gitea</option>
            <option value="plane">Plane Workspace</option>
          </select>
          <input
            value={syncApiBase}
            onChange={(e) => setSyncApiBase(e.target.value)}
            placeholder="API Base URL"
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <input
            value={syncRepo}
            onChange={(e) => setSyncRepo(e.target.value)}
            placeholder={syncProvider === "plane" ? "workspace-slug" : "owner/repo"}
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <input
            type="password"
            value={syncToken}
            onChange={(e) => setSyncToken(e.target.value)}
            placeholder="Personal Access Token / API Key"
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <div className="flex gap-1.5">
            <select
              value={syncDirection}
              onChange={(e) => setSyncDirection(e.target.value)}
              className="rounded-lg border border-slate-200 bg-white px-2 py-1.5"
            >
              <option value="both">{t("boardSyncDirBoth")}</option>
              <option value="pull">{t("boardSyncDirPull")}</option>
              <option value="push">{t("boardSyncDirPush")}</option>
            </select>
            <button
              onClick={() => void handleSyncExternal()}
              className="flex-1 rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700"
            >
              {t("boardSyncBtn")}
            </button>
          </div>
        </div>
        {syncError && <div className="text-rose-600">{syncError}</div>}
        {syncReport && (
          <div className="rounded-lg bg-emerald-50 p-2 text-emerald-900">
            {t("boardSyncSummary", {
              provider: syncReport.provider,
              pulled: syncReport.pulled_count,
              updated: syncReport.updated_count,
              pushed: syncReport.pushed_count,
              skipped: syncReport.skipped_count,
            })}
          </div>
        )}
      </section>

      {/* Multi-Agent Parallel Git Worktrees */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-slate-800">
            <GitBranch className="h-4 w-4 text-emerald-600" />
            {t("boardWorktreeTitle")}
          </div>
          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] text-slate-600">
            {t("boardWorktreeActiveCount")}
            {worktrees.length}
          </span>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={wtCardId}
            onChange={(e) => setWtCardId(e.target.value)}
            placeholder={t("boardWorktreeCardPlaceholder")}
            className="w-44 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <input
            value={wtBranch}
            onChange={(e) => setWtBranch(e.target.value)}
            placeholder={t("boardWorktreeBranchPlaceholder")}
            className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <button
            onClick={() => void handleCreateWorktree()}
            className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700"
          >
            {t("boardWorktreeCreateBtn")}
          </button>
        </div>
        {wtNotice && <div className="text-slate-700">{wtNotice}</div>}
        {worktrees.length > 0 && (
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {worktrees.map((w) => (
              <div
                key={w.card_id}
                className="flex items-center justify-between rounded-xl border border-slate-100 bg-slate-50 px-3 py-2"
              >
                <div>
                  <div className="flex items-center gap-1.5 font-mono font-medium text-slate-800">
                    <span>
                      {w.card_id} · {w.branch}
                    </span>
                    {w.allocated_port_base && (
                      <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] text-emerald-800">
                        PORT :{w.allocated_port_base}
                      </span>
                    )}
                  </div>
                  <div className="text-[10px] text-slate-500">
                    {w.path} · {w.dirty ? t("boardWorktreeDirty") : t("boardWorktreeClean")}
                  </div>
                </div>
                <button
                  onClick={() => handleRemoveWorktree(w)}
                  className="flex items-center gap-1 rounded border border-rose-200 bg-white px-2 py-1 text-[11px] text-rose-700 hover:bg-rose-50"
                >
                  <Trash2 className="h-3 w-3" />{" "}
                  {w.dirty ? t("boardWorktreeForceRemove") : t("boardWorktreeRemove")}
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Local Persistent SQLite Audit Feed */}
      <section
        data-testid="board-audit-feed"
        className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 text-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setAuditOpen((prev) => !prev)}
            className="flex items-center gap-2 font-semibold text-slate-800 hover:text-slate-950"
          >
            <History className="h-4 w-4 text-slate-600" />
            <span>{t("boardAuditTitle")}</span>
            <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-normal text-slate-600">
              {auditLogs.length} {t("boardAuditCountUnit")}
            </span>
            {auditOpen ? (
              <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
            )}
          </button>
          <button
            type="button"
            data-testid="board-audit-refresh-btn"
            disabled={auditLoading}
            onClick={() => void loadAuditLogs(projectDir)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3 w-3 ${auditLoading ? "animate-spin" : ""}`} />
            {t("boardAuditRefreshBtn")}
          </button>
        </div>

        {auditOpen && (
          <>
            {auditLogs.length === 0 ? (
              <p className="text-[11px] text-slate-500">
                {auditLoading ? t("boardAuditLoading") : t("boardAuditEmpty")}
              </p>
            ) : (
              <div className="max-h-72 overflow-auto rounded-xl border border-slate-100">
                <table className="w-full border-collapse text-left text-[11px]">
                  <thead className="sticky top-0 bg-slate-50 text-[10px] text-slate-500">
                    <tr className="border-b border-slate-200">
                      <th className="px-2.5 py-1.5 font-medium">{t("boardAuditColTime")}</th>
                      <th className="px-2.5 py-1.5 font-medium">{t("boardAuditColSource")}</th>
                      <th className="px-2.5 py-1.5 font-medium">{t("boardAuditColAction")}</th>
                      <th className="px-2.5 py-1.5 font-medium">{t("boardAuditColLevel")}</th>
                      <th className="px-2.5 py-1.5 font-medium">{t("boardAuditColResult")}</th>
                      <th className="px-2.5 py-1.5 font-medium">{t("boardAuditColDuration")}</th>
                      <th className="px-2.5 py-1.5 font-medium">{t("boardAuditColSummary")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {auditLogs.map((entry) => (
                      <tr key={entry.id} className="align-top hover:bg-slate-50/70">
                        <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[10px] text-slate-500">
                          {new Date(entry.timestamp_ms).toLocaleTimeString()}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5 text-slate-700">
                          <span className="font-medium">{formatCallerKind(entry.caller_kind)}</span>
                          {entry.caller_id && (
                            <span className="ml-1 font-mono text-[10px] text-slate-400">
                              ({entry.caller_id})
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5 text-slate-800">
                          <div className="font-medium">
                            {formatAuditCommand(entry.command_id, t)}
                          </div>
                          <div className="font-mono text-[9px] text-slate-400">
                            {entry.command_id}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5">
                          <span
                            title={entry.permission_level}
                            className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${permissionBadgeClass(
                              entry.permission_level
                            )}`}
                          >
                            {formatPermissionLevel(entry.permission_level)}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5">
                          {entry.ok ? (
                            <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700">
                              {t("boardAuditOk")}
                            </span>
                          ) : (
                            <span className="rounded bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-700">
                              {entry.error_code ?? t("boardAuditFailed")}
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[10px] text-slate-500">
                          {typeof entry.duration_ms === "number" ? `${entry.duration_ms}ms` : "-"}
                        </td>
                        <td className="max-w-sm px-2.5 py-1.5 text-slate-700">
                          <div className="leading-snug">{formatAuditHumanSummary(entry, t)}</div>
                          {entry.detail_summary && (
                            <details className="mt-1">
                              <summary className="cursor-pointer select-none text-[10px] text-slate-400 hover:text-slate-600">
                                {t("boardAuditRawParams")}
                              </summary>
                              <pre className="mt-1 max-h-24 overflow-auto rounded bg-slate-900 p-1.5 font-mono text-[10px] whitespace-pre-wrap break-all text-slate-100">
                                {entry.detail_summary}
                              </pre>
                            </details>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </section>

      <ConfirmL3Modal
        open={pendingCompleteCard !== null}
        title={
          pendingCompleteForce
            ? t("boardModalForceCompleteTitle")
            : t("boardModalCompleteTitle")
        }
        description={
          pendingCompleteCard
            ? (() => {
                const colLabel =
                  columns.find((c) => c.key === pendingCompleteCard.column)?.label ??
                  pendingCompleteCard.column;
                const notePart = pendingCompleteCard.note
                  ? t("boardModalCompleteSummaryNote", { note: pendingCompleteCard.note })
                  : "";
                if (pendingCompleteForce) {
                  return t("boardModalForceCompleteDesc", {
                    title: pendingCompleteCard.title,
                    column: colLabel,
                    passed: pendingPassed,
                    total: pendingChecklist.length,
                    unchecked: pendingUnpassed,
                    notePart,
                  });
                }
                return t("boardModalCompleteDesc", {
                  title: pendingCompleteCard.title,
                  notePart,
                  passed: pendingPassed,
                  total: pendingChecklist.length,
                });
              })()
            : ""
        }
        targetSummary={
          pendingCompleteCard
            ? `${pendingCompleteCard.card_id} (rev #${pendingCompleteCard.revision ?? 1}) · ${pendingCompleteCard.title} | ${t("boardChecklistBadge")} ${pendingPassed}/${pendingChecklist.length}${
                pendingCompleteCard.note ? ` | ${pendingCompleteCard.note}` : ""
              }`
            : undefined
        }
        confirmLabel={
          pendingCompleteForce
            ? t("boardModalForceConfirmBtn")
            : t("boardModalCompleteConfirmBtn")
        }
        danger={pendingCompleteForce}
        busy={completeBusy}
        confirmDisabled={pendingCompleteForce && !forceCompleteChecked}
        onCancel={() => {
          setPendingCompleteCard(null);
          setPendingCompleteForce(false);
          setForceCompleteChecked(false);
        }}
        onConfirm={() => void confirmCompleteCard()}
      >
        {pendingCompleteForce && (
          <label className="flex cursor-pointer items-start gap-2 rounded-xl border border-amber-200 bg-amber-50 px-3 py-2.5 text-xs text-amber-950">
            <input
              type="checkbox"
              checked={forceCompleteChecked}
              onChange={(e) => setForceCompleteChecked(e.target.checked)}
              disabled={completeBusy}
              className="mt-0.5 rounded border-amber-400 text-amber-600 focus:ring-amber-500"
            />
            <span className="font-medium leading-relaxed">{t("boardModalForceCheckbox")}</span>
          </label>
        )}
      </ConfirmL3Modal>

      <ConfirmL3Modal
        open={pendingWtRemove !== null}
        title={
          pendingWtRemove?.force
            ? t("boardModalWtForceRemoveTitle")
            : t("boardModalWtRemoveTitle")
        }
        description={
          pendingWtRemove?.force
            ? t("boardModalWtForceRemoveDesc")
            : t("boardModalWtRemoveDesc")
        }
        targetSummary={
          pendingWtRemove ? `${pendingWtRemove.cardId}: ${pendingWtRemove.path}` : undefined
        }
        danger={Boolean(pendingWtRemove?.force)}
        busy={wtBusy}
        onCancel={() => setPendingWtRemove(null)}
        onConfirm={() => void confirmRemoveWorktree()}
      />
    </div>
  );
}
