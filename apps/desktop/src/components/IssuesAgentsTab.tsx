import { useEffect, useState } from "react";
import { Check, Copy, PlugZap, RefreshCw } from "lucide-react";
import { dispatch, type AgentAdapterDto, type IssueRecordDto } from "../services/bridge";

interface Props {
  projectDir: string;
  refreshToken?: number;
}

export default function IssuesAgentsTab({ projectDir, refreshToken }: Props) {
  const [issues, setIssues] = useState<IssueRecordDto[]>([]);
  const [adapters, setAdapters] = useState<AgentAdapterDto[]>([]);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const trimmedProjectDir = projectDir.trim();
  const hasProjectDir = trimmedProjectDir.length > 0;
  const normalizedProjectPrefix = trimmedProjectDir.replace(/[\\/]+$/, "");

  const loadData = async () => {
    const dirOrNull = trimmedProjectDir || null;
    const [issRes, adpRes] = await Promise.all([
      dirOrNull
        ? dispatch(dirOrNull, { command: "issue_list", params: { status: null } })
        : Promise.resolve(null),
      dispatch(dirOrNull, { command: "agent_scan" }),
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

  const handleInstallAgent = async (
    agentId: string,
    scope: "global" | "project" = "global"
  ) => {
    const dirOrNull = projectDir.trim() || null;
    if (scope === "project" && !dirOrNull) {
      setFeedbackMsg("请先选择或填写当前项目目录，再执行项目插件接入。");
      return;
    }
    const res = await dispatch(scope === "project" ? dirOrNull : null, {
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
          `已完成 ${agentId} 项目插件接入：仅写入当前项目 .agents/plugins/wpmmcc-dev/ 或项目 MCP 配置${writtenTarget ? `（${writtenTarget}）` : ""}，未触碰任何全局用户配置。`
        );
      } else {
        setFeedbackMsg(`已安全更新 ${agentId} MCP 配置并同步 SKILL.md（保留全部原配置并已备份）。`);
      }
      await loadData();
    } else {
      setFeedbackMsg(`配置失败：${res.error?.message ?? "未知错误"}`);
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
          ? `已干净移除当前项目中 ${agentId} 的项目插件与 MCP 配置（未触碰全局用户配置）。`
          : `已干净移除 ${agentId} 中的 wpmmcc-dev MCP 与工作流技能节点。`
      );
      await loadData();
    } else {
      setFeedbackMsg(`卸载失败：${res.error?.message ?? "未知错误"}`);
    }
  };

  const handleCopySnippet = async (agentId: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(agentId);
      setTimeout(() => setCopiedId((prev) => (prev === agentId ? null : prev)), 2000);
    } catch {
      setFeedbackMsg("复制失败，请手动选中下方 JSON 片段复制。");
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
          {adapters.map((adp) => {
            const isProjectScoped =
              hasProjectDir &&
              ((adp.config_path?.startsWith(normalizedProjectPrefix) ?? false) ||
                (adp.skills_path?.startsWith(normalizedProjectPrefix) ?? false) ||
                (adp.config_path?.includes(".agents/plugins/wpmmcc-dev") ?? false) ||
                (adp.skills_path?.includes(".agents/plugins/wpmmcc-dev") ?? false));
            return (
              <div
                key={adp.id}
                className="rounded-xl border border-slate-100 bg-slate-50 px-3 py-2.5 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5 font-semibold text-slate-800">
                      <span>{adp.name}</span>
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
                        {adp.skills_synced ? "SKILL.md 已同步" : "SKILL.md 待同步"}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-[11px] text-slate-500">
                      状态：{adp.status}
                      {adp.config_path ? ` · 配置: ${adp.config_path}` : ""}
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-wrap gap-1.5">
                    <button
                      onClick={() => void handleInstallAgent(adp.id, "project")}
                      disabled={!hasProjectDir}
                      title={
                        hasProjectDir
                          ? "仅写入当前项目 .agents/plugins/wpmmcc-dev/ 或项目 MCP 配置，不触碰全局用户配置"
                          : "请先在顶部选择或填写当前项目目录"
                      }
                      className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-emerald-800 hover:bg-emerald-100 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      项目插件接入
                    </button>
                    {adp.status === "connected_healthy" ? (
                      <button
                        onClick={() =>
                          void handleUninstallAgent(adp.id, isProjectScoped ? "project" : "global")
                        }
                        className="rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-rose-700 hover:bg-rose-50"
                      >
                        卸载插件
                      </button>
                    ) : (
                      <button
                        onClick={() => void handleInstallAgent(adp.id, "global")}
                        className="rounded-lg bg-slate-900 px-2.5 py-1 text-white hover:bg-slate-800"
                      >
                        {adp.install_mode === "guided_manual_global"
                          ? "同步 Skill 并生成片段"
                          : "一键配置 (L3)"}
                      </button>
                    )}
                  </div>
                </div>
                {adp.guided_snippet && (
                  <div className="mt-2 rounded-lg border border-slate-200 bg-white p-2">
                    <div className="mb-1 flex items-center justify-between text-[11px] text-slate-600">
                      <span>项目级/引导配置片段（复制到 {adp.config_path ?? "Agent MCP 配置"}）：</span>
                      <button
                        onClick={() => void handleCopySnippet(adp.id, adp.guided_snippet!)}
                        className="flex items-center gap-1 rounded border border-slate-200 px-2 py-0.5 text-[10px] hover:bg-slate-50"
                      >
                        {copiedId === adp.id ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-600" /> 已复制
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> 复制 JSON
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
          })}
        </div>
      </section>
    </div>
  );
}
