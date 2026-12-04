import { useShellStore } from "../../store/ShellStore";
import { Badge, Button, Panel, PanelHeader, ProgressBar } from "../ui/primitives";

export default function AccountView() {
  const { account, login, logout } = useShellStore();
  const usedPct = account.relayQuotaGb
    ? Math.round((account.relayUsedGb / account.relayQuotaGb) * 100)
    : 0;

  return (
    <div className="mx-auto grid max-w-3xl gap-4 animate-fade-up">
      <Panel>
        <PanelHeader
          title="账号状态"
          desc="本地免费能力免登录；会员解锁云端模板与共享项目。"
          action={
            account.loggedIn ? (
              <Button size="sm" variant="secondary" onClick={logout}>
                退出登录
              </Button>
            ) : (
              <Button size="sm" onClick={login}>
                官网登录（演示）
              </Button>
            )
          }
        />
        <div className="space-y-4 px-4 py-4">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={account.loggedIn ? "good" : "neutral"}>
              {account.loggedIn ? "已登录" : "未登录 · 本地免费版"}
            </Badge>
            <Badge tone={account.plan === "member" ? "accent" : "neutral"}>
              {account.plan === "member" ? "会员 $15/年" : "免费"}
            </Badge>
          </div>
          {account.loggedIn ? (
            <>
              <div className="text-sm text-ink-700">
                邮箱：<span className="font-medium">{account.email}</span>
              </div>
              <div>
                <div className="mb-1.5 flex justify-between text-xs text-ink-500">
                  <span>中转流量</span>
                  <span>
                    {account.relayUsedGb} / {account.relayQuotaGb} GB
                  </span>
                </div>
                <ProgressBar value={usedPct} />
              </div>
            </>
          ) : (
            <p className="text-sm leading-relaxed text-ink-500">
              未登录也可完成硬件体检、本地项目管理与离线交付。登录后可使用授权模板、共享协同与计量中转。
            </p>
          )}
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="权益对照" desc="演示文案，数值来自产品说明。" />
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-ink-100 text-xs uppercase tracking-wide text-ink-400">
              <tr>
                <th className="px-4 py-2 font-semibold">能力</th>
                <th className="px-4 py-2 font-semibold">免费</th>
                <th className="px-4 py-2 font-semibold">会员</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-ink-100 text-ink-700">
              <Row a="本地项目 / CLI / MCP / 交付" b="全部" c="全部" />
              <Row a="官方免费模板" b="无限" c="无限" />
              <Row a="云端授权模板" b="—" c="按授权使用" />
              <Row a="共享项目" b="—" c="最多 100 个 · 5 人/项" />
              <Row a="中转流量" b="—" c="年赠 1 TB" />
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

function Row({ a, b, c }: { a: string; b: string; c: string }) {
  return (
    <tr>
      <td className="px-4 py-2.5">{a}</td>
      <td className="px-4 py-2.5 text-ink-500">{b}</td>
      <td className="px-4 py-2.5">{c}</td>
    </tr>
  );
}
