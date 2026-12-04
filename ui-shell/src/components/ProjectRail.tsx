import { FolderPlus, Search } from "lucide-react";
import { KIND_LABEL } from "../data/seed";
import { useShellStore } from "../store/ShellStore";
import StatusDot from "./StatusDot";
import { Badge } from "./ui/primitives";

export default function ProjectRail() {
  const {
    projects,
    openProject,
    openWizard,
    searchQuery,
    setSearchQuery,
    activeProject,
    shell,
  } = useShellStore();

  const q = searchQuery.trim().toLowerCase();
  const filtered = q
    ? projects.filter(
        (p) =>
          p.name.toLowerCase().includes(q) ||
          p.path.toLowerCase().includes(q) ||
          p.kind.includes(q)
      )
    : projects;

  const local = filtered.filter((p) => !p.shared);
  const shared = filtered.filter((p) => p.shared);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="border-b border-ink-100 px-3 py-2.5">
        <div className="mb-2 flex items-center justify-between">
          <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-ink-400">
            项目
          </div>
          <button
            type="button"
            className="grid h-6 w-6 place-items-center rounded text-ink-500 hover:bg-ink-50 hover:text-ink-900"
            title="新建项目"
            onClick={() => openWizard(null)}
          >
            <FolderPlus className="h-3.5 w-3.5" />
          </button>
        </div>
        <div className="relative">
          <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-300" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="筛选项目"
            className="h-8 w-full rounded-md border border-ink-200 bg-ink-50/50 pl-7 pr-2 text-[12px] outline-none ring-accent/20 focus:bg-white focus:ring-2"
          />
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-auto px-2 py-2">
        <Group title="本地">
          {local.map((p) => (
            <button
              key={p.id}
              type="button"
              className="side-item"
              data-active={
                shell.kind === "project" && activeProject?.id === p.id
              }
              onClick={() => openProject(p.id)}
            >
              <StatusDot state={p.runState} />
              <span className="min-w-0 flex-1 truncate">{p.name}</span>
              <span className="text-[10px] text-ink-400">{KIND_LABEL[p.kind]}</span>
            </button>
          ))}
        </Group>
        <Group title="共享">
          {shared.length === 0 && (
            <div className="px-2 py-2 text-[11px] text-ink-400">暂无共享项目</div>
          )}
          {shared.map((p) => (
            <button
              key={p.id}
              type="button"
              className="side-item"
              data-active={
                shell.kind === "project" && activeProject?.id === p.id
              }
              onClick={() => openProject(p.id)}
            >
              <StatusDot state={p.runState} />
              <span className="min-w-0 flex-1 truncate">{p.name}</span>
              <Badge tone="accent">{p.members ?? 0}</Badge>
            </button>
          ))}
        </Group>
      </div>
    </div>
  );
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="mb-3">
      <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wide text-ink-400">
        {title}
      </div>
      <div className="space-y-0.5">{children}</div>
    </div>
  );
}
