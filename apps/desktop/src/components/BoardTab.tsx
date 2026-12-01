import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  CloudCog,
  GitBranch,
  History,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";
import {
  dispatch,
  type AuditLogEntryDto,
  type BoardCardDto,
  type IssueSyncReportDto,
  type WorktreeInfoDto,
} from "../services/bridge";
import ConfirmL3Modal from "./ConfirmL3Modal";

interface Props {
  projectDir: string;
  refreshToken?: number;
}

const COLUMNS: Array<{ key: BoardCardDto["column"]; label: string }> = [
  { key: "todo", label: "待开发" },
  { key: "doing", label: "开发中" },
  { key: "testing", label: "待我测试" },
  { key: "done", label: "已完成" },
];

const AUDIT_COMMAND_LABELS: Record<string, string> = {
  "test.submit": "提交测试验收",
  "board.checklist.toggle": "勾选验收步骤",
  "board.complete": "验收通过卡片",
  "board.upsert": "更新任务卡片",
  "board.list": "查看任务看板",
  "board.sync.external": "同步外部看板",
  "issue.create": "新建问题反馈",
  "issue.claim": "认领问题",
  "issue.resolve": "提交问题修复",
  "issue.verify": "复测验收问题",
  "issue.list": "查看问题列表",
  "spec.propose": "起草需求规格",
  "spec.freeze": "拍板冻结需求规格",
  "spec.get": "查看需求规格",
  "decision.create": "发起澄清提问",
  "decision.resolve": "拍板决策方案",
  "asset.upsert": "更新项目文档资产",
  "env.control": "控制开发环境服务",
  "test.run": "运行隔离测试",
  "secret.set": "保存加密密钥",
  "vcs.checkpoint.create": "创建时光机快照",
  "vcs.checkpoint.restore": "还原时光机快照",
  "release.preflight": "运行发版安全体检",
  "release.prepare": "生成标准交付包",
  "release.export": "导出交付归档",
  "release.trigger": "触发外部部署",
  "project.init": "初始化项目",
  "project.delete": "移除项目",
  "project.reindex": "重建本地项目索引",
  "template.import": "导入本地模板",
  "template.upgrade": "平滑升级模板",
  "template.instantiate.official": "基于官方模板建项目",
  "cloud.template.install": "安装云端模板",
  "adapter.install": "接入 AI 编程工具",
  "adapter.uninstall": "卸载 AI 编程工具",
  "worktree.create": "创建并行工作树",
  "worktree.remove": "回收并行工作树",
  "change.delta.create": "提交需求变更提案",
  "brief.get": "读取项目概览",
};

function formatAuditCommand(commandId: string): string {
  return AUDIT_COMMAND_LABELS[commandId] ?? commandId;
}

function formatCallerKind(callerKind: string): string {
  switch (callerKind) {
    case "human_ui":
      return "桌面人工操作";
    case "agent_mcp":
      return "AI 编程工具";
    case "local_cli":
      return "终端命令";
    default:
      return callerKind;
  }
}

function formatAuditHumanSummary(entry: AuditLogEntryDto): string {
  const action = formatAuditCommand(entry.command_id);
  const raw = (entry.detail_summary || "").trim();
  if (!raw) {
    return entry.ok ? `${action}完成` : `${action}失败（${entry.error_code ?? "未知原因"}）`;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      const highlights: string[] = [];
      if (typeof obj.card_id === "string" && obj.card_id) highlights.push(`卡片 ${obj.card_id}`);
      if (typeof obj.issue_id === "string" && obj.issue_id) highlights.push(`问题 ${obj.issue_id}`);
      if (typeof obj.title === "string" && obj.title) highlights.push(`「${obj.title}」`);
      if (typeof obj.column === "string" && obj.column) highlights.push(`列: ${obj.column}`);
      if (typeof obj.step === "number") {
        highlights.push(`步骤 #${obj.step}${typeof obj.passed === "boolean" ? (obj.passed ? " 已通过" : " 取消勾选") : ""}`);
      }
      if (obj.force === true) highlights.push("人工强制通过");
      if (typeof obj.approved === "boolean") highlights.push(obj.approved ? "确认已修好" : "打回重修");
      if (typeof obj.agent_id === "string" && obj.agent_id) highlights.push(`工具 ${obj.agent_id}`);
      if (typeof obj.version === "string" && obj.version) highlights.push(`版本 v${obj.version}`);
      if (typeof obj.target_id === "string" && obj.target_id) highlights.push(`目标 ${obj.target_id}`);
      if (typeof obj.note === "string" && obj.note) highlights.push(obj.note);
      if (highlights.length > 0) {
        return `${action}：${highlights.join(" · ")}`;
      }
    }
  } catch {
    // Plain-text summary from backend
  }
  const compact = raw.length > 90 ? `${raw.slice(0, 90)}…` : raw;
  return `${action} · ${compact}`;
}

function permissionBadgeClass(level: string): string {
  const upper = level.toUpperCase();
  if (upper.startsWith("L3")) return "bg-rose-100 text-rose-800 border-rose-200";
  if (upper.startsWith("L2")) return "bg-amber-100 text-amber-800 border-amber-200";
  if (upper.startsWith("L1")) return "bg-sky-100 text-sky-800 border-sky-200";
  return "bg-slate-100 text-slate-700 border-slate-200";
}

function isStaleRevisionError(err?: { code?: string; message?: string } | null): boolean {
  if (!err) return false;
  const msg = err.message ?? "";
  return (
    err.code === "INVALID_PARAMS" &&
    (msg.includes("已在后台更新") ||
      msg.includes("expected_revision") ||
      msg.includes("当前版本"))
  );
}

function formatElapsedDuration(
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
  if (diffSec < 60) return `${diffSec}秒`;
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  if (mins < 60) return secs > 0 ? `${mins}分${secs}秒` : `${mins}分钟`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hours}小时${remMins}分` : `${hours}小时`;
}

export default function BoardTab({ projectDir, refreshToken }: Props) {
  const reqSeqRef = useRef(0);
  const auditSeqRef = useRef(0);
  const activeProjectRef = useRef(projectDir);

  const [cards, setCards] = useState<BoardCardDto[]>([]);
  const [newTitle, setNewTitle] = useState("");
  const [advisory, setAdvisory] = useState<string | null>(null);
  const [boardError, setBoardError] = useState<string | null>(null);
  const [togglingKey, setTogglingKey] = useState<string | null>(null);
  const [pendingCompleteCard, setPendingCompleteCard] = useState<BoardCardDto | null>(null);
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
    const [cardsRes, wtRes] = await Promise.all([
      dispatch(targetDir, { command: "board_list" }),
      dispatch(targetDir, { command: "worktree_list" }),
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
  };

  // P8: Immediately invalidate in-flight responses and clear stale state on projectDir switch
  useEffect(() => {
    activeProjectRef.current = projectDir;
    reqSeqRef.current += 1;
    auditSeqRef.current += 1;
    setCards([]);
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
      setBoardError(res.error?.message ?? "新建卡片失败");
    } else if (res.advisory_warnings.length > 0) {
      setAdvisory(res.advisory_warnings.map((w) => w.message).join("；"));
    }
    setNewTitle("");
    await loadCards(targetDir);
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
        if (isStaleRevisionError(res.error)) {
          setBoardError(
            `任务卡片「${card.title}」已在后台更新，已为您刷新最新内容，请核对后再重新勾选。（${res.error?.message ?? ""}）`
          );
        } else {
          setBoardError(res.error?.message ?? `更新验收步骤 #${step} 失败`);
        }
      }
      await loadCards(targetDir);
    } finally {
      setTogglingKey(null);
    }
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
        if (isStaleRevisionError(res.error)) {
          setPendingCompleteCard(null);
          setPendingCompleteForce(false);
          setForceCompleteChecked(false);
          setBoardError(
            `任务卡片「${card.title}」在您确认期间已在后台更新，已关闭确认框并自动刷新最新卡片内容，请核对无误后再重新确认。（${res.error?.message ?? ""}）`
          );
        } else {
          setBoardError(res.error?.message ?? "验收通过操作失败");
        }
      } else if (res.advisory_warnings.length > 0) {
        setAdvisory(res.advisory_warnings.map((w) => w.message).join("；"));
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
      setSyncError(res.error?.message ?? "同步失败");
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
      setWtNotice(`已为 ${targetCard} 创建隔离 Worktree`);
      await loadCards(targetDir);
    } else {
      setWtNotice(res.error?.message ?? "创建 Worktree 失败");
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
        setWtNotice(`已安全回收 ${target.cardId} Worktree`);
        await loadCards(targetDir);
      } else {
        setWtNotice(res.error?.message ?? "回收 Worktree 失败");
      }
    } finally {
      setWtBusy(false);
      if (activeProjectRef.current === targetDir) {
        setPendingWtRemove(null);
      }
    }
  };

  const pendingChecklist = pendingCompleteCard && Array.isArray(pendingCompleteCard.checklist)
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
            placeholder="输入新任务标题（如：增加导出 Excel 按钮）..."
            className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5 text-sm"
          />
          <button
            onClick={() => void handleAddCard()}
            className="flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800"
          >
            <Plus className="h-3.5 w-3.5" /> 新建卡片
          </button>
        </div>
        <button
          onClick={() => void loadCards(projectDir)}
          className="flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" /> 刷新
        </button>
      </div>

      {advisory && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-2 text-xs text-amber-900">
          软规范提醒：{advisory}
        </div>
      )}

      {boardError && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2 text-xs text-rose-800">
          {boardError}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
        {COLUMNS.map((col) => {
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
                  const revisionNum = typeof card.revision === "number" && card.revision > 0 ? card.revision : 1;
                  const elapsedLabel = formatElapsedDuration(card.created_at, card.updated_at);
                  const changedFiles = Array.isArray(card.changed_files) ? card.changed_files : [];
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
                            title="卡片修订版本（防止多人/多 Agent 并发覆盖）"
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
                            验收 {passedCount}/{checklist.length}
                          </span>
                        )}
                      </div>
                      <div className="mt-1 font-medium text-slate-800">{card.title}</div>
                      {(card.claimed_by || card.updated_by || elapsedLabel) && (
                        <div className="mt-1 flex flex-wrap items-center gap-1 text-[10px]">
                          {card.claimed_by && (
                            <span className="rounded bg-sky-100 px-1.5 py-0.5 font-medium text-sky-800">
                              认领: {card.claimed_by}
                            </span>
                          )}
                          {card.updated_by && (
                            <span className="rounded bg-white px-1.5 py-0.5 text-slate-500">
                              更新: {card.updated_by}
                            </span>
                          )}
                          {elapsedLabel && (
                            <span
                              title={`创建于 ${card.created_at} · 最近更新 ${card.updated_at}`}
                              className="rounded bg-white px-1.5 py-0.5 font-mono text-slate-500"
                            >
                              耗时 {elapsedLabel}
                            </span>
                          )}
                        </div>
                      )}
                      {card.note && <p className="mt-1 text-[11px] text-slate-500">{card.note}</p>}

                      {changedFiles.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[10px]">
                          <span className="rounded bg-indigo-50 px-1.5 py-0.5 font-medium text-indigo-800">
                            改动 {changedFiles.length} 个文件
                          </span>
                          {changedFiles.slice(0, 3).map((fp) => {
                            const shortName = fp.split(/[\\/]/).pop() || fp;
                            return (
                              <span
                                key={fp}
                                title={fp}
                                className="max-w-[140px] truncate rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[9px] text-slate-600"
                              >
                                {shortName}
                              </span>
                            );
                          })}
                          {changedFiles.length > 3 && (
                            <span
                              title={changedFiles.join("\n")}
                              className="rounded bg-slate-200/70 px-1.5 py-0.5 font-mono text-[9px] text-slate-600"
                            >
                              +{changedFiles.length - 3}
                            </span>
                          )}
                        </div>
                      )}

                      {checklist.length > 0 && (
                        <div className="mt-2 space-y-1.5 rounded-lg border border-slate-200/80 bg-white p-2">
                          <div className="text-[10px] font-semibold text-slate-500">
                            验收步骤清单
                          </div>
                          {checklist.map((item, idx) => {
                            const key = `${card.card_id}:${item.step}`;
                            const busy = togglingKey === key;
                            return (
                              <label
                                key={`${item.step}-${idx}`}
                                className="flex cursor-pointer items-start gap-1.5 text-[11px] leading-snug text-slate-700"
                              >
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
                                      预期：{item.expected}
                                    </span>
                                  )}
                                </span>
                              </label>
                            );
                          })}
                        </div>
                      )}

                      {col.key === "testing" && (
                        <div className="mt-2 space-y-1.5">
                          {hasUnpassed ? (
                            <>
                              <div className="rounded-md border border-amber-200 bg-amber-50 px-2 py-1 text-[11px] font-medium text-amber-800">
                                尚有 {unpassedCount} 条验收步骤未勾选
                              </div>
                              <button
                                type="button"
                                onClick={() => handleRequestComplete(card, true)}
                                className="flex w-full items-center justify-center gap-1 rounded-md border border-amber-300 bg-amber-500 px-2 py-1 text-[11px] font-medium text-white hover:bg-amber-600"
                              >
                                <AlertTriangle className="h-3 w-3" /> 强制验收通过（需人工确认）
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleRequestComplete(card, false)}
                              className="flex w-full items-center justify-center gap-1 rounded-md bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                            >
                              <CheckCircle2 className="h-3 w-3" /> 验收通过（需人工确认）
                            </button>
                          )}
                        </div>
                      )}

                      {col.key === "doing" && (
                        <div className="mt-2 space-y-1">
                          {hasUnpassed && (
                            <div className="rounded-md border border-amber-200 bg-amber-50 px-2 py-1 text-[10px] text-amber-800">
                              尚有 {unpassedCount} 条验收步骤未勾选
                            </div>
                          )}
                          <button
                            type="button"
                            onClick={() => handleRequestComplete(card, true)}
                            className="flex w-full items-center justify-center gap-1 rounded-md border border-amber-300 bg-white px-2 py-1 text-[11px] font-medium text-amber-800 hover:bg-amber-50"
                          >
                            <AlertTriangle className="h-3 w-3" /> 强制验收通过（需人工确认）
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
          外部任务与 Issue 双向同步（GitHub / Gitee / Forgejo / Plane · 需人工确认）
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
              <option value="both">双向</option>
              <option value="pull">仅拉取</option>
              <option value="push">仅推送</option>
            </select>
            <button
              onClick={() => void handleSyncExternal()}
              className="flex-1 rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700"
            >
              同步
            </button>
          </div>
        </div>
        {syncError && <div className="text-rose-600">{syncError}</div>}
        {syncReport && (
          <div className="rounded-lg bg-emerald-50 p-2 text-emerald-900">
            [{syncReport.provider}] 新增拉取 {syncReport.pulled_count} · 更新 {syncReport.updated_count} ·
            推送 {syncReport.pushed_count} · 跳过未变更 {syncReport.skipped_count}
          </div>
        )}
      </section>

      {/* Multi-Agent Parallel Git Worktrees */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-slate-800">
            <GitBranch className="h-4 w-4 text-emerald-600" />
            多 Agent 并行隔离 Git Worktree（.wpmmcc-dev/worktrees/ · 需人工确认）
          </div>
          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] text-slate-600">
            活动工作树：{worktrees.length}
          </span>
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={wtCardId}
            onChange={(e) => setWtCardId(e.target.value)}
            placeholder="任务卡 ID（如 TASK-101）"
            className="w-44 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <input
            value={wtBranch}
            onChange={(e) => setWtBranch(e.target.value)}
            placeholder="可选分支名（默认 agent/<card_id>）"
            className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
          />
          <button
            onClick={() => void handleCreateWorktree()}
            className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700"
          >
            创建隔离工作树（需人工确认）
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
                    {w.path} · {w.dirty ? "有未提交修改" : "工作树干净"}
                  </div>
                </div>
                <button
                  onClick={() => handleRemoveWorktree(w)}
                  className="flex items-center gap-1 rounded border border-rose-200 bg-white px-2 py-1 text-[11px] text-rose-700 hover:bg-rose-50"
                >
                  <Trash2 className="h-3 w-3" /> {w.dirty ? "强制回收" : "回收"}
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
            <span>本地 Agent 与控制面操作审计流 (SQLite 持久化)</span>
            <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-normal text-slate-600">
              {auditLogs.length} 条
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
            刷新审计流
          </button>
        </div>

        {auditOpen && (
          <>
            {auditLogs.length === 0 ? (
              <p className="text-[11px] text-slate-500">
                {auditLoading
                  ? "正在加载本地操作审计记录..."
                  : "暂无本地操作审计记录；执行看板操作、AI 工具调用或控制面命令后将自动记录在此。"}
              </p>
            ) : (
              <div className="max-h-72 overflow-auto rounded-xl border border-slate-100">
                <table className="w-full border-collapse text-left text-[11px]">
                  <thead className="sticky top-0 bg-slate-50 text-[10px] text-slate-500">
                    <tr className="border-b border-slate-200">
                      <th className="px-2.5 py-1.5 font-medium">时间</th>
                      <th className="px-2.5 py-1.5 font-medium">操作来源</th>
                      <th className="px-2.5 py-1.5 font-medium">操作行为</th>
                      <th className="px-2.5 py-1.5 font-medium">安全等级</th>
                      <th className="px-2.5 py-1.5 font-medium">结果</th>
                      <th className="px-2.5 py-1.5 font-medium">耗时</th>
                      <th className="px-2.5 py-1.5 font-medium">白话摘要</th>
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
                          <div className="font-medium">{formatAuditCommand(entry.command_id)}</div>
                          <div className="font-mono text-[9px] text-slate-400">{entry.command_id}</div>
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5">
                          <span
                            className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${permissionBadgeClass(
                              entry.permission_level
                            )}`}
                          >
                            {entry.permission_level}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5">
                          {entry.ok ? (
                            <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700">
                              成功
                            </span>
                          ) : (
                            <span className="rounded bg-rose-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-700">
                              {entry.error_code ?? "失败"}
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[10px] text-slate-500">
                          {typeof entry.duration_ms === "number" ? `${entry.duration_ms}ms` : "-"}
                        </td>
                        <td className="max-w-sm px-2.5 py-1.5 text-slate-700">
                          <div className="leading-snug">{formatAuditHumanSummary(entry)}</div>
                          {entry.detail_summary && (
                            <details className="mt-1">
                              <summary className="cursor-pointer select-none text-[10px] text-slate-400 hover:text-slate-600">
                                查看原始参数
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
            ? "强制验收通过并完成任务卡片"
            : "确认验收通过并完成任务卡片"
        }
        description={
          pendingCompleteCard
            ? (() => {
                const notePart = pendingCompleteCard.note
                  ? `提测摘要：${pendingCompleteCard.note}。`
                  : "";
                if (pendingCompleteForce) {
                  return `任务「${pendingCompleteCard.title}」当前处于「${
                    COLUMNS.find((c) => c.key === pendingCompleteCard.column)?.label ?? pendingCompleteCard.column
                  }」列，验收步骤已通过 ${pendingPassed}/${pendingChecklist.length} 项（仍有 ${pendingUnpassed} 项未勾选）。${notePart}如您已通过其他方式确认功能满足要求，可在下方勾选确认后以项目负责人身份强制验收通过。`;
                }
                return `确认将任务「${pendingCompleteCard.title}」移入「已完成」列？${notePart}验收步骤已通过 ${pendingPassed}/${pendingChecklist.length} 项（需由你最终确认）。`;
              })()
            : ""
        }
        targetSummary={
          pendingCompleteCard
            ? `${pendingCompleteCard.card_id} (rev #${pendingCompleteCard.revision ?? 1}) · ${pendingCompleteCard.title} | 验收通过 ${pendingPassed}/${pendingChecklist.length}${
                pendingCompleteCard.note ? ` | ${pendingCompleteCard.note}` : ""
              }`
            : undefined
        }
        confirmLabel={pendingCompleteForce ? "确认执行强制验收通过" : "确认执行验收通过"}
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
            <span className="font-medium leading-relaxed">
              我已知悉尚有未勾选的验收步骤，仍以项目负责人身份强制验收通过
            </span>
          </label>
        )}
      </ConfirmL3Modal>

      <ConfirmL3Modal
        open={pendingWtRemove !== null}
        title={`确认${pendingWtRemove?.force ? "强制" : ""}回收隔离 Worktree`}
        description={
          pendingWtRemove?.force
            ? "该 Worktree 内仍有未提交修改，强制回收将清理该工作树目录（主仓库源码不受影响）。"
            : "确认移除该任务对应的 Git Worktree 工作树目录？"
        }
        targetSummary={pendingWtRemove ? `${pendingWtRemove.cardId}: ${pendingWtRemove.path}` : undefined}
        danger={Boolean(pendingWtRemove?.force)}
        busy={wtBusy}
        onCancel={() => setPendingWtRemove(null)}
        onConfirm={() => void confirmRemoveWorktree()}
      />
    </div>
  );
}
