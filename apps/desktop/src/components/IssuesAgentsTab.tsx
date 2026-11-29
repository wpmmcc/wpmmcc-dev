import { useEffect, useState } from "react";
import { PlugZap, RefreshCw } from "lucide-react";
import { dispatch, type AgentAdapterDto, type IssueRecordDto } from "../services/bridge";

interface Props {
  projectDir: string;
  refreshToken?: number;
}

export default function IssuesAgentsTab({ projectDir, refreshToken }: Props) {
  const [issues, setIssues] = useState<IssueRecordDto[]>([]);
  const [adapters, setAdapters] = useState<AgentAdapterDto[]>([]);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);

  const loadData = async () => {
    const [issRes, adpRes] = await Promise.all([
      projectDir.trim()
        ? dispatch(projectDir, { command: "issue_list", params: { status: null } })
        : Promise.resolve(null),
      dispatch(null, { command: "agent_scan" }),
    ]);

    if (issRes?.ok && issRes.data && typeof issRes.data === "object" && "issues" in issRes.data) {
      setIssues((issRes.data as { issues: IssueRecordDto[] }).issues);
    }
    if (adpRes.ok && Array.isArray(adpRes.data)) {
      setAdapters(adpRes.data as AgentAdapterDto[]);
    }
  };

  useEffect(() => {
    void loadData();
  }, [projectDir, refreshToken]);

  const handleVerifyIssue = async (id: string, approved: boolean) => {
    await dispatch(projectDir, { command: "issue_verify", params: { issue_id: id, approved } });
    await loadData();
  };

  const handleInstallAgent = async (agentId: string) => {
    const res = await dispatch(null, {
      command: "agent_install",
      params: { agent_id: agentId, scope: "global" },
    });
    if (res.ok) {
      setFeedbackMsg(`已安全更新 ${agentId} 配置（保留全部原配置并已备份）。`);
      await loadData();
    } else {
      setFeedbackMsg(`配置失败：${res.error?.message}`);
    }
  };

  const handleUninstallAgent = async (agentId: string) => {
    const res = await dispatch(null, {
      command: "agent_uninstall",
      params: { agent_id: agentId, scope: "global" },
    });
    if (res.ok) {
      setFeedbackMsg(`已干净移除 ${agentId} 中的 wpmmcc-dev 节点。`);
      await loadData();
    }
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Issues Center */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold">Issue 问题与复测中心</h2>
          <button
            onClick={() => void loadData()}
            className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
          >
            <RefreshCw className="h-3.5 w-3.5" /> 刷新
          </button>
        </div>
        {issues.length === 0 ? (
          <p className="text-xs text-slate-500">暂无待处理 Issue。</p>
        ) : (
          <div className="space-y-2.5">
            {issues.map((iss) => (
              <div key={iss.issue_id} className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-slate-500">{iss.issue_id}</span>
                  <span className="rounded bg-white px-2 py-0.5 font-medium text-slate-700">
                    {iss.status}
                  </span>
                </div>
                <div className="mt-1 font-semibold text-slate-800">{iss.title}</div>
                <p className="mt-1 text-slate-600">{iss.description}</p>
                {iss.fix_summary_plain && (
                  <p className="mt-1.5 rounded bg-emerald-50 p-2 text-emerald-900">
                    Agent 修复说明：{iss.fix_summary_plain}
                  </p>
                )}
                {iss.status === "ready_for_retest" && (
                  <div className="mt-2 flex gap-2">
                    <button
                      onClick={() => void handleVerifyIssue(iss.issue_id, true)}
                      className="rounded bg-emerald-600 px-2.5 py-1 text-white"
                    >
                      确认已修好 (L3)
                    </button>
                    <button
                      onClick={() => void handleVerifyIssue(iss.issue_id, false)}
                      className="rounded bg-rose-600 px-2.5 py-1 text-white"
                    >
                      还是不行
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* External Agent Scanner & Surgical MCP Config */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <PlugZap className="h-5 w-5 text-emerald-600" />
          <h2 className="text-base font-semibold">外部 AI Agent 无损接入扫描 (`agent-adapters`)</h2>
        </div>
        {feedbackMsg && (
          <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">{feedbackMsg}</div>
        )}
        <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
          {adapters.map((adp) => (
            <div
              key={adp.id}
              className="flex items-center justify-between rounded-xl border border-slate-100 bg-slate-50 px-3 py-2.5 text-xs"
            >
              <div>
                <div className="font-semibold text-slate-800">
                  {adp.name}{" "}
                  <span className="ml-1 rounded bg-white px-1.5 py-0.5 text-[10px] text-slate-500">
                    {adp.region.toUpperCase()}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500">状态：{adp.status}</div>
              </div>
              <div className="flex gap-1.5">
                {adp.status === "connected_healthy" ? (
                  <button
                    onClick={() => void handleUninstallAgent(adp.id)}
                    className="rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-rose-700 hover:bg-rose-50"
                  >
                    卸载插件
                  </button>
                ) : (
                  <button
                    onClick={() => void handleInstallAgent(adp.id)}
                    className="rounded-lg bg-slate-900 px-2.5 py-1 text-white hover:bg-slate-800"
                  >
                    一键配置 (L3)
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
