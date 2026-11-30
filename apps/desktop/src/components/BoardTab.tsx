import { useEffect, useState } from "react";
import { CheckCircle2, CloudCog, GitBranch, Plus, RefreshCw, Trash2 } from "lucide-react";
import {
  dispatch,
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

export default function BoardTab({ projectDir, refreshToken }: Props) {
  const [cards, setCards] = useState<BoardCardDto[]>([]);
  const [newTitle, setNewTitle] = useState("");
  const [advisory, setAdvisory] = useState<string | null>(null);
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

  const loadCards = async () => {
    if (!projectDir.trim()) return;
    const [cardsRes, wtRes] = await Promise.all([
      dispatch(projectDir, { command: "board_list" }),
      dispatch(projectDir, { command: "worktree_list" }),
    ]);
    if (cardsRes.ok && cardsRes.data && typeof cardsRes.data === "object" && "cards" in cardsRes.data) {
      setCards((cardsRes.data as { cards: BoardCardDto[] }).cards);
    }
    if (wtRes.ok && wtRes.data && typeof wtRes.data === "object" && "worktrees" in wtRes.data) {
      setWorktrees((wtRes.data as { worktrees: WorktreeInfoDto[] }).worktrees);
    }
  };

  useEffect(() => {
    void loadCards();
  }, [projectDir, refreshToken]);

  const handleAddCard = async () => {
    if (!newTitle.trim()) return;
    const res = await dispatch(projectDir, {
      command: "board_upsert",
      params: { card_id: null, title: newTitle.trim(), column: "todo", note: null },
    });
    if (res.advisory_warnings.length > 0) {
      setAdvisory(res.advisory_warnings.map((w) => w.message).join("；"));
    }
    setNewTitle("");
    await loadCards();
  };

  const handleComplete = async (cardId: string) => {
    await dispatch(projectDir, { command: "board_complete", params: { card_id: cardId } });
    await loadCards();
  };

  const handleSyncExternal = async () => {
    setSyncError(null);
    const res = await dispatch(projectDir, {
      command: "board_sync_external",
      params: {
        provider: syncProvider,
        api_base: syncApiBase.trim(),
        repo_or_workspace: syncRepo.trim(),
        token: syncToken.trim(),
        direction: syncDirection,
      },
    });
    if (res.ok && res.data) {
      setSyncReport(res.data as IssueSyncReportDto);
      await loadCards();
    } else {
      setSyncReport(null);
      setSyncError(res.error?.message ?? "同步失败");
    }
  };

  const handleCreateWorktree = async (cid?: string) => {
    const targetCard = (cid ?? wtCardId).trim();
    if (!targetCard) return;
    setWtNotice(null);
    const res = await dispatch(projectDir, {
      command: "worktree_create",
      params: { card_id: targetCard, branch_name: wtBranch.trim() || null },
    });
    if (res.ok) {
      setWtNotice(`已为 ${targetCard} 创建隔离 Worktree`);
      await loadCards();
    } else {
      setWtNotice(res.error?.message ?? "创建 Worktree 失败");
    }
  };

  const handleRemoveWorktree = (wt: WorktreeInfoDto) => {
    setPendingWtRemove({ cardId: wt.card_id, force: wt.dirty, path: wt.path });
  };

  const confirmRemoveWorktree = async () => {
    if (!pendingWtRemove) return;
    setWtBusy(true);
    setWtNotice(null);
    try {
      const res = await dispatch(projectDir, {
        command: "worktree_remove",
        params: { card_id: pendingWtRemove.cardId, force: pendingWtRemove.force },
      });
      if (res.ok) {
        setWtNotice(`已安全回收 ${pendingWtRemove.cardId} Worktree`);
        await loadCards();
      } else {
        setWtNotice(res.error?.message ?? "回收 Worktree 失败");
      }
    } finally {
      setWtBusy(false);
      setPendingWtRemove(null);
    }
  };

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
          onClick={() => void loadCards()}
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
                {items.map((card) => (
                  <div
                    key={card.card_id}
                    className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-xs"
                  >
                    <div className="font-mono text-[10px] text-slate-400">{card.card_id}</div>
                    <div className="mt-1 font-medium text-slate-800">{card.title}</div>
                    {card.note && <p className="mt-1 text-[11px] text-slate-500">{card.note}</p>}
                    {col.key === "testing" && (
                      <button
                        onClick={() => void handleComplete(card.card_id)}
                        className="mt-2 flex w-full items-center justify-center gap-1 rounded-md bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                      >
                        <CheckCircle2 className="h-3 w-3" /> 验收通过 (L3)
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          );
        })}
      </div>

      {/* External Board / Issue Bi-Directional Sync */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 text-xs">
        <div className="flex items-center gap-2 font-semibold text-slate-800">
          <CloudCog className="h-4 w-4 text-indigo-600" />
          外部任务与 Issue 双向同步（GitHub / Gitee / Forgejo / Plane · L3 人类确认）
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
            多 Agent 并行隔离 Git Worktree（`.wpmmcc-dev/worktrees/` · L3 人类确认）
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
            创建隔离工作树 (L3)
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
