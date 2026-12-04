import { useShellStore } from "../../store/ShellStore";
import type { ProjectItem } from "../../types";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../ui/primitives";

export default function CollabView({ project }: { project: ProjectItem }) {
  const { members, syncCollab, account, goGlobal, toast } = useShellStore();
  const list = members[project.id] ?? [];

  return (
    <div className="mx-auto grid max-w-3xl gap-4 animate-fade-up">
      <Panel>
        <PanelHeader
          title="共享状态"
          desc="账号登录在全局；这里只管理当前项目的协同。"
          action={
            project.shared ? (
              <Button size="sm" onClick={() => syncCollab(project.id)}>
                同步变更
              </Button>
            ) : null
          }
        />
        <div className="space-y-3 px-4 py-4 text-sm text-ink-700">
          {project.shared ? (
            <>
              <div className="flex flex-wrap gap-2">
                <Badge tone="accent">共享项目</Badge>
                <Badge>{project.members ?? list.length} 名成员</Badge>
                <Badge tone={account.loggedIn ? "good" : "warn"}>
                  {account.loggedIn ? "账号已登录" : "未登录（演示仍可点）"}
                </Badge>
              </div>
              <p>优先 P2P 直连；失败时走计量中转。演示中同步只更新提示，不改真实文件。</p>
            </>
          ) : (
            <>
              <EmptyHint>这是本地私有项目，尚未开启共享。</EmptyHint>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  if (!account.loggedIn) {
                    goGlobal("account");
                    return;
                  }
                  toast("已模拟发起共享邀请（演示）");
                }}
              >
                {account.loggedIn ? "开启共享（演示）" : "先去登录会员"}
              </Button>
            </>
          )}
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="成员" desc="在线状态与角色。" />
        <div className="divide-y divide-ink-100">
          {list.length === 0 && (
            <div className="p-4">
              <EmptyHint>暂无共享成员</EmptyHint>
            </div>
          )}
          {list.map((m) => (
            <div key={m.id} className="flex items-center justify-between px-4 py-3">
              <div>
                <div className="font-semibold text-ink-900">{m.name}</div>
                <div className="text-xs text-ink-500">{m.role}</div>
              </div>
              <Badge tone={m.online ? "good" : "neutral"}>
                {m.online ? "在线" : "离线"}
              </Badge>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="协助门禁" desc="远程协助需本项目显式放开。" />
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-4">
          <div className="text-sm text-ink-600">当前：拒绝外部远程写入</div>
          <Button size="sm" variant="secondary" onClick={() => toast("已保持关闭远程协助（演示）")}>
            保持关闭
          </Button>
        </div>
      </Panel>
    </div>
  );
}
