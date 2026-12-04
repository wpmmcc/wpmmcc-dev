import { useMemo, useState } from "react";
import { COLUMN_LABEL } from "../../data/seed";
import { useShellStore } from "../../store/ShellStore";
import type { BoardCard, BoardColumn, ProjectItem } from "../../types";
import TipBanner from "../TipBanner";
import { Badge, Button, EmptyHint, Modal, Panel, TextInput } from "../ui/primitives";

const COLUMNS: BoardColumn[] = ["todo", "doing", "testing", "done"];

export default function BoardView({ project }: { project: ProjectItem }) {
  const {
    board,
    moveCard,
    addCard,
    toggleChecklist,
    setProjectView,
    worktrees,
    audit,
    toast,
  } = useShellStore();
  const [active, setActive] = useState<BoardCard | null>(null);
  const [title, setTitle] = useState("");
  const [syncOpen, setSyncOpen] = useState(false);

  const cards = useMemo(
    () => board.filter((c) => c.projectId === project.id),
    [board, project.id]
  );
  const trees = worktrees.filter((w) => w.projectId === project.id);
  const logs = audit.filter((a) => a.projectId === project.id).slice(0, 6);

  return (
    <div className="animate-fade-up space-y-4">
      <TipBanner id="board-tip">
        对应现有「任务看板」：建卡、列间流转、清单、外部同步与 worktree / 审计。演示里用按钮移动代替拖拽。
      </TipBanner>

      <div className="flex flex-wrap items-center gap-2">
        <TextInput
          className="max-w-xs"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="新建待开发卡片…"
          onKeyDown={(e) => {
            if (e.key === "Enter" && title.trim()) {
              addCard(project.id, title);
              setTitle("");
            }
          }}
        />
        <Button
          size="sm"
          disabled={!title.trim()}
          onClick={() => {
            addCard(project.id, title);
            setTitle("");
          }}
        >
          添加卡片
        </Button>
        <Button size="sm" variant="secondary" onClick={() => setSyncOpen(true)}>
          外部看板同步
        </Button>
        <Button size="sm" variant="secondary" onClick={() => setProjectView("preview")}>
          打开测试台
        </Button>
      </div>

      <div className="grid gap-3 xl:grid-cols-4 lg:grid-cols-2">
        {COLUMNS.map((col) => {
          const list = cards.filter((c) => c.column === col);
          return (
            <Panel key={col} className="min-h-[280px]">
              <div className="flex items-center justify-between border-b border-ink-100 px-3 py-2.5">
                <h3 className="text-sm font-semibold text-ink-900">{COLUMN_LABEL[col]}</h3>
                <Badge>{list.length}</Badge>
              </div>
              <div className="space-y-2 p-2.5">
                {list.length === 0 && <EmptyHint>空列</EmptyHint>}
                {list.map((card) => (
                  <button
                    key={card.id}
                    type="button"
                    onClick={() => setActive(card)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-2.5 text-left transition hover:border-accent/40 hover:bg-accent-soft/30"
                  >
                    <div className="text-sm font-semibold text-ink-900">{card.title}</div>
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      <Badge>{card.assignee}</Badge>
                      {card.tags.map((t) => (
                        <Badge key={t} tone="accent">
                          {t}
                        </Badge>
                      ))}
                      {(card.checklist?.length ?? 0) > 0 && (
                        <Badge>
                          {card.checklist!.filter((x) => x.done).length}/{card.checklist!.length}
                        </Badge>
                      )}
                    </div>
                  </button>
                ))}
              </div>
            </Panel>
          );
        })}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel>
          <div className="border-b border-ink-100 px-4 py-3 font-display text-[15px] font-semibold">
            Git Worktrees
          </div>
          <div className="divide-y divide-ink-100">
            {trees.length === 0 && (
              <div className="p-4">
                <EmptyHint>本项目暂无 worktree</EmptyHint>
              </div>
            )}
            {trees.map((wt) => (
              <div key={wt.id} className="px-4 py-3 text-sm">
                <div className="font-semibold text-ink-900">{wt.cardTitle}</div>
                <div className="mt-1 font-mono text-[11px] text-ink-400">{wt.path}</div>
                <div className="mt-1 flex gap-2">
                  <Badge>port {wt.port}</Badge>
                  <Badge tone={wt.dirty ? "warn" : "good"}>
                    {wt.dirty ? "有未提交改动" : "干净"}
                  </Badge>
                </div>
              </div>
            ))}
          </div>
        </Panel>
        <Panel>
          <div className="border-b border-ink-100 px-4 py-3 font-display text-[15px] font-semibold">
            审计流
          </div>
          <div className="divide-y divide-ink-100">
            {logs.length === 0 && (
              <div className="p-4">
                <EmptyHint>暂无审计</EmptyHint>
              </div>
            )}
            {logs.map((a) => (
              <div key={a.id} className="px-4 py-2.5 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-[11px] text-ink-400">{a.at}</span>
                  <Badge tone={a.result === "ok" ? "good" : "warn"}>{a.result}</Badge>
                  <span className="text-ink-500">{a.source}</span>
                </div>
                <div className="mt-0.5 text-ink-800">
                  <span className="font-mono text-xs">{a.action}</span> · {a.summary}
                </div>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      <Modal
        open={!!active}
        onClose={() => setActive(null)}
        title={active?.title ?? "卡片"}
        footer={
          active && (
            <>
              <Button variant="secondary" onClick={() => setActive(null)}>
                关闭
              </Button>
              {active.column === "testing" && (
                <Button
                  onClick={() => {
                    setActive(null);
                    setProjectView("preview");
                  }}
                >
                  去复测
                </Button>
              )}
              {active.column !== "done" && (
                <Button
                  onClick={() => {
                    moveCard(active.id, "done");
                    setActive({ ...active, column: "done" });
                    toast("已完成卡片（演示）");
                  }}
                >
                  标记完成
                </Button>
              )}
            </>
          )
        }
      >
        {active && (
          <div className="space-y-4">
            <div className="text-sm text-ink-600">
              负责人 {active.assignee} · 当前列 {COLUMN_LABEL[active.column]}
            </div>
            {(active.checklist?.length ?? 0) > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-semibold text-ink-500">验收清单</div>
                {active.checklist!.map((item) => (
                  <label key={item.id} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={item.done}
                      onChange={() => {
                        toggleChecklist(active.id, item.id);
                        setActive({
                          ...active,
                          checklist: active.checklist!.map((x) =>
                            x.id === item.id ? { ...x, done: !x.done } : x
                          ),
                        });
                      }}
                    />
                    <span className={item.done ? "text-ink-400 line-through" : ""}>
                      {item.text}
                    </span>
                  </label>
                ))}
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              {COLUMNS.filter((c) => c !== active.column).map((col) => (
                <Button
                  key={col}
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    moveCard(active.id, col);
                    setActive({ ...active, column: col });
                  }}
                >
                  移到{COLUMN_LABEL[col]}
                </Button>
              ))}
            </div>
          </div>
        )}
      </Modal>

      <Modal
        open={syncOpen}
        onClose={() => setSyncOpen(false)}
        title="外部看板同步"
        footer={
          <>
            <Button variant="secondary" onClick={() => setSyncOpen(false)}>
              取消
            </Button>
            <Button
              onClick={() => {
                setSyncOpen(false);
                toast("已模拟与 GitHub Issues 双向同步（需 L3，演示跳过）");
              }}
            >
              开始同步
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-sm text-ink-700">
          <p>对应现有 `board.sync.external`：GitHub / Gitee / Forgejo / Plane。</p>
          <label className="block space-y-1">
            <span className="text-xs font-semibold text-ink-500">平台</span>
            <select className="w-full rounded-lg border border-ink-200 px-3 py-2">
              <option>GitHub</option>
              <option>Gitee</option>
              <option>Forgejo</option>
              <option>Plane</option>
            </select>
          </label>
          <label className="block space-y-1">
            <span className="text-xs font-semibold text-ink-500">方向</span>
            <select className="w-full rounded-lg border border-ink-200 px-3 py-2">
              <option>双向</option>
              <option>仅拉取</option>
              <option>仅推送</option>
            </select>
          </label>
        </div>
      </Modal>
    </div>
  );
}
