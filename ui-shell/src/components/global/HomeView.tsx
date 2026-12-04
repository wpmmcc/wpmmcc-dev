import { ArrowRight, FolderPlus, RefreshCw, Sparkles } from "lucide-react";
import { KIND_LABEL } from "../../data/seed";
import { useShellStore } from "../../store/ShellStore";
import TipBanner from "../TipBanner";
import { Badge, Button, Panel, PanelHeader } from "../ui/primitives";

export default function HomeView() {
  const {
    projects,
    openProject,
    openWizard,
    searchQuery,
    searchHits,
    reindexProjects,
    goGlobal,
    services,
    l3Queue,
  } = useShellStore();

  const recent = [...projects].slice(0, 4);
  const running = services.filter((s) => s.state === "running").length;

  return (
    <div className="mx-auto flex max-w-4xl flex-col gap-4 animate-fade-up">
      <TipBanner id="industry-home">
        布局已对齐 Cursor / TRAE / MarsCode 习惯：最左图标栏、侧栏项目列表、顶栏主操作、底栏状态。
        从左侧点项目即可进入该项目自己的菜单。
      </TipBanner>

      <section className="rounded-lg border border-ink-200/80 bg-white px-5 py-5">
        <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-400">
          工作台
        </p>
        <h1 className="pane-title mt-1">选择一个项目开始</h1>
        <p className="pane-lead">
          公共能力在左侧图标栏；每个项目进入后有独立菜单。这与国内外 Agent 桌面工具「先选会话/项目，再进工作区」一致。
        </p>
        <div className="mt-4 flex flex-wrap gap-2">
          <Button onClick={() => openWizard(null)}>
            <FolderPlus className="h-4 w-4" />
            新建项目
          </Button>
          <Button variant="secondary" onClick={() => goGlobal("templates")}>
            从模板创建
          </Button>
          <Button variant="secondary" onClick={reindexProjects}>
            <RefreshCw className="h-3.5 w-3.5" />
            重建索引
          </Button>
        </div>
        <div className="mt-4 flex flex-wrap gap-2 text-[12px] text-ink-500">
          <Badge>{projects.length} 个项目</Badge>
          <Badge tone={running ? "good" : "neutral"}>{running} 服务运行中</Badge>
          <Badge tone={l3Queue.length ? "warn" : "neutral"}>
            L3 待批 {l3Queue.length}
          </Badge>
        </div>
      </section>

      {searchQuery.trim() && (
        <Panel>
          <PanelHeader title="搜索结果" desc={`关键词「${searchQuery}」`} />
          <div className="divide-y divide-ink-100">
            {searchHits.length === 0 && (
              <div className="px-4 py-6 text-center text-sm text-ink-500">无匹配</div>
            )}
            {searchHits.map((hit, idx) => (
              <button
                key={`${hit.projectId}-${idx}`}
                type="button"
                className="flex w-full items-center justify-between px-4 py-2.5 text-left hover:bg-ink-50"
                onClick={() => openProject(hit.projectId)}
              >
                <span className="truncate text-sm font-medium">{hit.title}</span>
                <Badge>{hit.kind}</Badge>
              </button>
            ))}
          </div>
        </Panel>
      )}

      <Panel>
        <PanelHeader
          title="最近项目"
          desc="也可直接点左侧项目列表进入（行业标准入口）。"
          action={
            <Button size="sm" variant="ghost" onClick={() => openWizard(null)}>
              新建
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          }
        />
        <div className="divide-y divide-ink-100">
          {recent.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => openProject(p.id)}
              className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-ink-50"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-ink-900">{p.name}</span>
                  <Badge>{KIND_LABEL[p.kind]}</Badge>
                  {p.shared && <Badge tone="accent">共享</Badge>}
                </div>
                <div className="mt-0.5 truncate font-mono text-[11px] text-ink-400">
                  {p.path}
                </div>
              </div>
              <div className="text-[11px] text-ink-400">{p.updatedAt}</div>
            </button>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="推荐下一步" desc="降低小白第一次空白页成本。" />
        <div className="grid gap-2 px-4 py-4 sm:grid-cols-3">
          <NextCard
            title="体检本机"
            desc="硬件与运行时"
            onClick={() => goGlobal("machine")}
          />
          <NextCard
            title="选模板"
            desc="官方 / 云端 / 本地包"
            onClick={() => goGlobal("templates")}
          />
          <NextCard
            title="打开示例项目"
            desc={recent[0]?.name ?? "暂无项目"}
            onClick={() => recent[0] && openProject(recent[0].id)}
          />
        </div>
      </Panel>
    </div>
  );
}

function NextCard({
  title,
  desc,
  onClick,
}: {
  title: string;
  desc: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="rounded-lg border border-ink-200 bg-ink-50/50 px-3 py-3 text-left transition hover:border-accent/40 hover:bg-accent-soft/40"
    >
      <div className="flex items-center gap-1.5 text-[13px] font-semibold text-ink-900">
        <Sparkles className="h-3.5 w-3.5 text-accent" />
        {title}
      </div>
      <div className="mt-1 text-[12px] text-ink-500">{desc}</div>
    </button>
  );
}
