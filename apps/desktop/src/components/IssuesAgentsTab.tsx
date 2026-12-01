import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Play,
  PlugZap,
  Plus,
  RefreshCw,
  Sparkles,
} from "lucide-react";
import type { RunTargetDef_Serialize } from "../bindings";
import {
  dispatch,
  listRunTargets,
  type AgentAdapterDto,
  type IssueRecordDto,
  type RunExecutionDto,
} from "../services/bridge";

interface Props {
  projectDir: string;
  refreshToken?: number;
}

interface InlineRetestResult {
  targetId: string;
  issueUpdatedAt: string;
  issueStatus: IssueRecordDto["status"];
  replayedInputs?: Record<string, string>;
  ok: boolean;
  exitCode?: number;
  durationMs?: number;
  stdout?: string;
  stderr?: string;
  error?: string;
}

function formatIssueStatus(status: IssueRecordDto["status"]): { label: string; className: string } {
  switch (status) {
    case "open":
      return { label: "待处理 (open)", className: "bg-amber-100 text-amber-800" };
    case "in_progress":
      return { label: "AI 修复中", className: "bg-sky-100 text-sky-800" };
    case "ready_for_retest":
      return { label: "待你复测", className: "bg-indigo-100 text-indigo-800" };
    case "closed":
      return { label: "已解决", className: "bg-emerald-100 text-emerald-800" };
    case "reopened":
      return { label: "已打回重修", className: "bg-rose-100 text-rose-800" };
    default:
      return { label: status, className: "bg-white text-slate-700" };
  }
}

function adapterSortRank(adp: AgentAdapterDto): number {
  if (adp.status === "connected_healthy") return 0;
  if (
    adp.status === "connected_needs_update" ||
    adp.status === "installed_not_connected" ||
    adp.status === "guided_manual_ready"
  ) {
    return 1;
  }
  if (adp.recommended) return 2;
  return 3;
}

function formatAdapterStatus(status: string): string {
  switch (status) {
    case "connected_healthy":
      return "已连接就绪";
    case "connected_needs_update":
      return "配置需更新或修复";
    case "installed_not_connected":
      return "已检测到本机安装 · 待接入";
    case "guided_manual_ready":
      return "已同步 Skill · 待粘贴配置片段";
    case "not_detected":
      return "本机暂未检测到";
    default:
      return status;
  }
}

export default function IssuesAgentsTab({ projectDir, refreshToken }: Props) {
  const reqSeqRef = useRef(0);
  const activeProjectRef = useRef(projectDir);

  const [issues, setIssues] = useState<IssueRecordDto[]>([]);
  const [runTargets, setRunTargets] = useState<RunTargetDef_Serialize[]>([]);
  const [adapters, setAdapters] = useState<AgentAdapterDto[]>([]);
  const [scanningAdapters, setScanningAdapters] = useState(false);
  const [showMoreAdapters, setShowMoreAdapters] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Direct Issue creation form (F4)
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newIssueTitle, setNewIssueTitle] = useState("");
  const [newIssueDesc, setNewIssueDesc] = useState("");
  const [newIssueExpected, setNewIssueExpected] = useState("");
  const [newIssueRepro, setNewIssueRepro] = useState("");
  const [newIssueTargetId, setNewIssueTargetId] = useState("");
  const [creatingIssue, setCreatingIssue] = useState(false);
  const [issueActionMsg, setIssueActionMsg] = useState<string | null>(null);

  // Inline retest verification state (F7 / N-10)
  const [retestingIssueId, setRetestingIssueId] = useState<string | null>(null);
  const [retestResults, setRetestResults] = useState<Record<string, InlineRetestResult>>({});
  const [selectedRetestTargets, setSelectedRetestTargets] = useState<Record<string, string>>({});

  const trimmedProjectDir = projectDir.trim();
  const hasProjectDir = trimmedProjectDir.length > 0;
  const normalizedProjectPrefix = trimmedProjectDir.replace(/[\\/]+$/, "");

  const loadData = async (explicitDir?: string) => {
    const targetDir = explicitDir ?? activeProjectRef.current;
    const dirOrNull = targetDir.trim() || null;
    const seq = ++reqSeqRef.current;
    setScanningAdapters(true);
    try {
      const [issRes, adpRes, targetsList] = await Promise.all([
        dirOrNull
          ? dispatch(dirOrNull, { command: "issue_list", params: { status: null } })
          : Promise.resolve(null),
        dispatch(dirOrNull, { command: "agent_scan" }),
        dirOrNull ? listRunTargets(dirOrNull) : Promise.resolve([]),
      ]);
      if (seq !== reqSeqRef.current || activeProjectRef.current !== targetDir) {
        return;
      }

      if (issRes?.ok && issRes.data && typeof issRes.data === "object" && "issues" in issRes.data) {
        setIssues((issRes.data as { issues: IssueRecordDto[] }).issues);
      } else if (!dirOrNull) {
        setIssues([]);
      }
      if (adpRes.ok && Array.isArray(adpRes.data)) {
        setAdapters(adpRes.data as AgentAdapterDto[]);
      }
      setRunTargets(targetsList);
    } finally {
      if (seq === reqSeqRef.current && activeProjectRef.current === targetDir) {
        setScanningAdapters(false);
      }
    }
  };

  useEffect(() => {
    activeProjectRef.current = projectDir;
    reqSeqRef.current += 1;
    setIssues([]);
    setRunTargets([]);
    setRetestResults({});
    setSelectedRetestTargets({});
    setIssueActionMsg(null);
    setNewIssueTargetId("");
  }, [projectDir]);

  useEffect(() => {
    void loadData(projectDir);
  }, [projectDir, refreshToken]);

  const { primaryAdapters, collapsedAdapters } = useMemo(() => {
    const sorted = [...adapters].sort((a, b) => {
      const diff = adapterSortRank(a) - adapterSortRank(b);
      if (diff !== 0) return diff;
      if (Boolean(a.recommended) !== Boolean(b.recommended)) {
        return a.recommended ? -1 : 1;
      }
      return a.name.localeCompare(b.name);
    });
    const primary: AgentAdapterDto[] = [];
    const collapsed: AgentAdapterDto[] = [];
    for (const adp of sorted) {
      if (adapterSortRank(adp) <= 2) {
        primary.push(adp);
      } else {
        collapsed.push(adp);
      }
    }
    return { primaryAdapters: primary, collapsedAdapters: collapsed };
  }, [adapters]);

  const handleCreateDirectIssue = async () => {
    if (!hasProjectDir) {
      setIssueActionMsg("请先在顶部选择或创建一个项目目录，再提交问题反馈。");
      return;
    }
    const title = newIssueTitle.trim();
    if (!title) {
      setIssueActionMsg("请先填写简短的问题标题。");
      return;
    }
    setCreatingIssue(true);
    setIssueActionMsg(null);
    const targetDir = projectDir;
    try {
      const res = await dispatch(targetDir, {
        command: "issue_create",
        params: {
          title,
          description: newIssueDesc.trim() || title,
          target_id: newIssueTargetId.trim() || null,
          page_url: null,
          expected_behavior: newIssueExpected.trim() || null,
          repro_steps: newIssueRepro.trim() || null,
        },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (res.ok) {
        setNewIssueTitle("");
        setNewIssueDesc("");
        setNewIssueExpected("");
        setNewIssueRepro("");
        setNewIssueTargetId("");
        setShowCreateForm(false);
        setIssueActionMsg("已新建问题反馈，AI 编程工具可自动认领并修复。");
        await loadData(targetDir);
      } else {
        setIssueActionMsg(`新建问题失败：${res.error?.message ?? "未知错误"}`);
      }
    } finally {
      setCreatingIssue(false);
    }
  };

  const handleRetestIssue = async (iss: IssueRecordDto, targetId: string) => {
    if (!hasProjectDir || !targetId) return;
    const targetDir = projectDir;
    const issueId = iss.issue_id;
    setRetestingIssueId(issueId);
    try {
      const targetDef = runTargets.find((tg) => tg.id === targetId);
      const defaults: Record<string, string> = {};
      if (targetDef?.inputs) {
        for (const inp of targetDef.inputs) {
          if (inp.default != null) {
            defaults[inp.name] = inp.default;
          }
        }
      }
      const savedInputs = iss.target_inputs ?? {};
      const inputs: Record<string, string> = {
        ...defaults,
        ...savedInputs,
      };
      const replayedInputs =
        Object.keys(savedInputs).length > 0 ? { ...savedInputs } : undefined;
      const res = await dispatch(targetDir, {
        command: "test_run",
        params: { target_id: targetId, inputs },
      });
      if (activeProjectRef.current !== targetDir) return;
      if (!res.ok) {
        setRetestResults((prev) => ({
          ...prev,
          [issueId]: {
            targetId,
            issueUpdatedAt: iss.updated_at,
            issueStatus: iss.status,
            replayedInputs,
            ok: false,
            error: res.error?.message ?? "重跑验证失败",
          },
        }));
      } else if (res.data) {
        const exec = res.data as RunExecutionDto;
        setRetestResults((prev) => ({
          ...prev,
          [issueId]: {
            targetId,
            issueUpdatedAt: iss.updated_at,
            issueStatus: iss.status,
            replayedInputs,
            ok: exec.exit_code === 0,
            exitCode: exec.exit_code,
            durationMs: exec.duration_ms,
            stdout: exec.stdout_excerpt,
            stderr: exec.stderr_excerpt,
          },
        }));
      }
    } finally {
      setRetestingIssueId(null);
    }
  };

  const handleVerifyIssue = async (id: string, approved: boolean) => {
    const targetDir = projectDir;
    setRetestResults((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
    const res = await dispatch(targetDir, {
      command: "issue_verify",
      params: { issue_id: id, approved },
    });
    if (activeProjectRef.current !== targetDir) return;
    if (res.ok) {
      setIssueActionMsg(
        approved
          ? `已确认 ${id} 修复通过并关闭问题。`
          : `已将 ${id} 打回重修，AI 工具将重新处理。`
      );
    } else {
      setIssueActionMsg(`验收操作失败：${res.error?.message ?? "未知错误"}`);
    }
    await loadData(targetDir);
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
    // Always pass active project dir so global install also writes project rule bridges (CLAUDE.md / .cursor/rules/ etc.)
    const res = await dispatch(dirOrNull, {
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
        setFeedbackMsg(
          `已安全更新 ${agentId} MCP 配置并同步 SKILL.md${dirOrNull ? "及项目规则桥接文件" : ""}（保留全部原配置并已备份）。`
        );
      }
      await loadData(projectDir);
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
      await loadData(projectDir);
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

  const renderAdapterCard = (adp: AgentAdapterDto) => {
    const isProjectScoped =
      hasProjectDir &&
      ((adp.config_path?.startsWith(normalizedProjectPrefix) ?? false) ||
        (adp.skills_path?.startsWith(normalizedProjectPrefix) ?? false) ||
        (adp.config_path?.includes(".agents/plugins/wpmmcc-dev") ?? false) ||
        (adp.skills_path?.includes(".agents/plugins/wpmmcc-dev") ?? false));
    const isProjectOnly = adp.supported_scopes === "project";
    const isGlobalOnly = adp.supported_scopes === "global_only";
    const needsUpdate = adp.status === "connected_needs_update";
    const missingBinary = adp.mcp_binary_exists === false;
    const projectBtnDisabled = !hasProjectDir || isGlobalOnly;
    const projectBtnTooltip = isGlobalOnly
      ? "该工具仅支持全局配置，请使用右侧一键配置"
      : hasProjectDir
        ? "仅写入当前项目 .agents/plugins/wpmmcc-dev/ 或项目 MCP 配置，不触碰全局用户配置"
        : "请先在顶部选择或填写当前项目目录";
    const projectOnlyPrimaryTooltip = hasProjectDir
      ? "该工具仅支持项目级配置，将写入当前项目工作区配置目录"
      : "请先在顶部选择或填写当前项目目录后再接入该工具";

    return (
      <div
        key={adp.id}
        className={`rounded-xl border px-3 py-2.5 text-xs ${
          needsUpdate || missingBinary
            ? "border-amber-200 bg-amber-50/40"
            : "border-slate-100 bg-slate-50"
        }`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5 font-semibold text-slate-800">
              <span>{adp.name}</span>
              {adp.recommended && (
                <span className="inline-flex items-center gap-0.5 rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-800">
                  <Sparkles className="h-2.5 w-2.5" /> 新手推荐
                </span>
              )}
              {isProjectOnly && (
                <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                  仅项目级接入
                </span>
              )}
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
              {needsUpdate && (
                <span className="inline-flex items-center gap-0.5 rounded border border-amber-300 bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-900">
                  <AlertTriangle className="h-2.5 w-2.5" /> 配置需更新
                </span>
              )}
              {typeof adp.mcp_binary_exists === "boolean" && (
                <span
                  className={`inline-flex items-center gap-0.5 rounded px-1.5 py-0.5 text-[10px] font-medium ${
                    adp.mcp_binary_exists
                      ? "bg-emerald-50 text-emerald-700"
                      : "border border-rose-200 bg-rose-100 text-rose-800"
                  }`}
                >
                  {!adp.mcp_binary_exists && <AlertTriangle className="h-2.5 w-2.5" />}
                  {adp.mcp_binary_exists ? "MCP 程序就绪" : "MCP 程序缺失/需修复"}
                </span>
              )}
            </div>
            <div className="mt-0.5 truncate text-[11px] text-slate-500">
              状态：{formatAdapterStatus(adp.status)}
              {adp.config_path ? ` · 配置: ${adp.config_path}` : ""}
            </div>
            {(needsUpdate || missingBinary) && (
              <div className="mt-1 text-[11px] text-amber-900">
                {missingBinary
                  ? "未检测到有效的本地 MCP 可执行文件，建议重新一键接入以刷新指向路径。"
                  : "当前配置已过期或与最新规则不一致，建议重新接入更新配置。"}
              </div>
            )}
          </div>
          <div className="flex shrink-0 flex-wrap gap-1.5">
            {isProjectOnly ? (
              adp.status === "connected_healthy" ? (
                <button
                  onClick={() => void handleUninstallAgent(adp.id, "project")}
                  disabled={!hasProjectDir}
                  title={projectOnlyPrimaryTooltip}
                  className="rounded-lg border border-rose-200 bg-white px-2.5 py-1 text-rose-700 hover:bg-rose-50 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  卸载项目插件
                </button>
              ) : (
                <button
                  onClick={() => void handleInstallAgent(adp.id, "project")}
                  disabled={!hasProjectDir}
                  title={projectOnlyPrimaryTooltip}
                  className="rounded-lg bg-slate-900 px-2.5 py-1 text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {needsUpdate
                    ? "修复项目接入（需人工确认）"
                    : "项目一键接入（需人工确认）"}
                </button>
              )
            ) : (
              <>
                <button
                  onClick={() => void handleInstallAgent(adp.id, "project")}
                  disabled={projectBtnDisabled}
                  title={projectBtnTooltip}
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
                    onClick={() =>
                      void handleInstallAgent(
                        adp.id,
                        needsUpdate && isProjectScoped ? "project" : "global"
                      )
                    }
                    className="rounded-lg bg-slate-900 px-2.5 py-1 text-white hover:bg-slate-800"
                  >
                    {adp.install_mode === "guided_manual_global"
                      ? "同步 Skill 并生成片段"
                      : needsUpdate
                        ? "重新配置修复（需人工确认）"
                        : "一键配置（需人工确认）"}
                  </button>
                )}
              </>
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
  };

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Issues Center */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold">Issue 问题与复测中心</h2>
            <p className="mt-0.5 text-xs text-slate-500">
              用大白话直接登记问题，AI 修好后可一键重跑测试验证，再拍板确认或打回。
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setShowCreateForm((v) => !v)}
              className="flex items-center gap-1 rounded-lg bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800"
            >
              <Plus className="h-3.5 w-3.5" /> 新建问题反馈
            </button>
            <button
              type="button"
              onClick={() => void loadData(projectDir)}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" /> 刷新
            </button>
          </div>
        </div>

        {/* Direct Plain-Chinese Issue Creation Form (F4) */}
        {showCreateForm && (
          <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs">
            <div className="font-semibold text-slate-800">＋ 新建问题反馈</div>
            <input
              value={newIssueTitle}
              onChange={(e) => setNewIssueTitle(e.target.value)}
              placeholder="问题标题（必填，例如：导出按钮点击后无反应）"
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            />
            <textarea
              rows={2}
              value={newIssueDesc}
              onChange={(e) => setNewIssueDesc(e.target.value)}
              placeholder="哪里不对 / 现象描述（例如：点击导出后界面卡住，没有下载文件）"
              className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
            />
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                value={newIssueExpected}
                onChange={(e) => setNewIssueExpected(e.target.value)}
                placeholder="期望结果（选填）"
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              />
              <input
                value={newIssueRepro}
                onChange={(e) => setNewIssueRepro(e.target.value)}
                placeholder="复现步骤（选填）"
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={newIssueTargetId}
                onChange={(e) => setNewIssueTargetId(e.target.value)}
                className="flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
              >
                <option value="">关联测试目标（选填，便于修好后一键重跑验证）</option>
                {runTargets.map((tg) => (
                  <option key={tg.id} value={tg.id}>
                    {tg.label} ({tg.id})
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={creatingIssue}
                onClick={() => void handleCreateDirectIssue()}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                {creatingIssue ? "提交中..." : "提交问题给 AI"}
              </button>
              <button
                type="button"
                onClick={() => setShowCreateForm(false)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-slate-600 hover:bg-slate-100"
              >
                取消
              </button>
            </div>
          </div>
        )}

        {issueActionMsg && (
          <div
            className={`rounded-lg px-3 py-2 text-xs ${
              issueActionMsg.includes("失败") || issueActionMsg.includes("请先")
                ? "border border-rose-200 bg-rose-50 text-rose-800"
                : "border border-emerald-200 bg-emerald-50 text-emerald-900"
            }`}
          >
            {issueActionMsg}
          </div>
        )}

        {issues.length === 0 ? (
          <p className="text-xs text-slate-500">
            暂无待处理 Issue；遇到任何问题可点击上方「＋ 新建问题反馈」或从测试页一键提交。
          </p>
        ) : (
          <div className="space-y-2.5">
            {issues.map((iss) => {
              const statusMeta = formatIssueStatus(iss.status);
              const retestTargetId = iss.target_id || null;
              const manualTargetId = selectedRetestTargets[iss.issue_id] ?? "";
              const rawRetestRes = retestResults[iss.issue_id];
              const retestRes =
                rawRetestRes &&
                rawRetestRes.issueUpdatedAt === iss.updated_at &&
                rawRetestRes.issueStatus === iss.status
                  ? rawRetestRes
                  : undefined;
              const targetInputEntries = Object.entries(iss.target_inputs ?? {});
              const isRetestableStatus =
                iss.status === "ready_for_retest" ||
                iss.status === "open" ||
                iss.status === "reopened";
              const canShowRetest =
                isRetestableStatus && (Boolean(retestTargetId) || runTargets.length > 0);
              return (
                <div
                  key={iss.issue_id}
                  className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-slate-500">{iss.issue_id}</span>
                      {iss.claimed_by && (
                        <span className="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-medium text-sky-800">
                          认领：{iss.claimed_by}
                        </span>
                      )}
                      {iss.target_id && (
                        <span className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                          目标：{iss.target_id}
                        </span>
                      )}
                    </div>
                    <span className={`rounded px-2 py-0.5 font-medium ${statusMeta.className}`}>
                      {statusMeta.label}
                    </span>
                  </div>
                  <div className="mt-1 font-semibold text-slate-800">{iss.title}</div>
                  <p className="mt-1 whitespace-pre-wrap text-slate-600">{iss.description}</p>

                  {targetInputEntries.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[10px]">
                      <span className="font-medium text-slate-600">复现参数：</span>
                      {targetInputEntries.map(([k, v]) => (
                        <span
                          key={k}
                          className="rounded border border-indigo-200 bg-indigo-50 px-1.5 py-0.5 font-mono text-indigo-800"
                        >
                          {k}={v}
                        </span>
                      ))}
                    </div>
                  )}

                  {(iss.page_url || iss.expected_behavior || iss.repro_steps) && (
                    <div className="mt-2 space-y-1 rounded-lg border border-slate-200/70 bg-white px-2.5 py-2 text-[11px] text-slate-600">
                      {iss.page_url && (
                        <div className="truncate">
                          <span className="font-medium text-slate-700">页面地址：</span>
                          <code className="font-mono text-[10px]">{iss.page_url}</code>
                        </div>
                      )}
                      {iss.expected_behavior && (
                        <div>
                          <span className="font-medium text-slate-700">期望效果：</span>
                          {iss.expected_behavior}
                        </div>
                      )}
                      {iss.repro_steps && (
                        <div>
                          <span className="font-medium text-slate-700">复现步骤：</span>
                          {iss.repro_steps}
                        </div>
                      )}
                    </div>
                  )}

                  {iss.fix_summary_plain && (
                    <p className="mt-1.5 rounded bg-emerald-50 p-2 text-emerald-900">
                      Agent 修复说明：{iss.fix_summary_plain}
                    </p>
                  )}

                  {/* Inline Retest Output (F7 / N-10) */}
                  {retestRes && (
                    <div
                      className={`mt-2 space-y-1 rounded-lg border p-2 font-mono text-[10px] ${
                        retestRes.ok
                          ? "border-emerald-200 bg-emerald-50/80 text-emerald-950"
                          : "border-rose-200 bg-rose-50/90 text-rose-950"
                      }`}
                    >
                      <div className="flex items-center justify-between font-sans text-[11px] font-semibold">
                        <span className="flex items-center gap-1">
                          {retestRes.ok ? (
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
                          ) : (
                            <AlertTriangle className="h-3.5 w-3.5 text-rose-600" />
                          )}
                          {retestRes.ok
                            ? `重跑通过 (${retestRes.targetId})`
                            : `重跑未通过 (${retestRes.targetId})`}
                        </span>
                        {typeof retestRes.exitCode === "number" && (
                          <span>
                            退出码 {retestRes.exitCode}
                            {retestRes.durationMs != null ? ` · ${retestRes.durationMs}ms` : ""}
                          </span>
                        )}
                      </div>
                      {retestRes.replayedInputs &&
                        Object.keys(retestRes.replayedInputs).length > 0 && (
                          <div className="flex flex-wrap items-center gap-1 font-sans text-[10px] text-slate-700">
                            <span>已回放参数：</span>
                            {Object.entries(retestRes.replayedInputs).map(([k, v]) => (
                              <span
                                key={k}
                                className="rounded bg-white/80 px-1 py-0.5 font-mono text-[10px]"
                              >
                                {k}={v}
                              </span>
                            ))}
                          </div>
                        )}
                      {retestRes.error && <div className="font-sans">{retestRes.error}</div>}
                      {retestRes.stdout && (
                        <pre className="max-h-24 overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-1.5 text-slate-100">
                          {retestRes.stdout}
                        </pre>
                      )}
                      {retestRes.stderr && (
                        <pre className="max-h-24 overflow-auto whitespace-pre-wrap rounded bg-slate-900 p-1.5 text-rose-300">
                          {retestRes.stderr}
                        </pre>
                      )}
                    </div>
                  )}

                  {(canShowRetest || iss.status === "ready_for_retest") && (
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      {canShowRetest && retestTargetId && (
                        <button
                          type="button"
                          disabled={retestingIssueId === iss.issue_id}
                          onClick={() => void handleRetestIssue(iss, retestTargetId)}
                          className="inline-flex items-center gap-1 rounded border border-indigo-200 bg-indigo-50 px-2.5 py-1 font-medium text-indigo-800 hover:bg-indigo-100 disabled:opacity-50"
                        >
                          <Play className="h-3 w-3" />
                          {retestingIssueId === iss.issue_id
                            ? "重跑验证中..."
                            : `一键重跑验证 (${retestTargetId})`}
                        </button>
                      )}
                      {canShowRetest && !retestTargetId && runTargets.length > 0 && (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <select
                            value={manualTargetId}
                            onChange={(e) =>
                              setSelectedRetestTargets((prev) => ({
                                ...prev,
                                [iss.issue_id]: e.target.value,
                              }))
                            }
                            aria-label={`选择问题 ${iss.issue_id} 要重跑的测试目标`}
                            className="rounded border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-700"
                          >
                            <option value="">选择要重跑的测试目标...</option>
                            {runTargets.map((tg) => (
                              <option key={tg.id} value={tg.id}>
                                {tg.label} ({tg.id})
                              </option>
                            ))}
                          </select>
                          <button
                            type="button"
                            disabled={!manualTargetId || retestingIssueId === iss.issue_id}
                            onClick={() => {
                              if (manualTargetId) {
                                void handleRetestIssue(iss, manualTargetId);
                              }
                            }}
                            className="inline-flex items-center gap-1 rounded border border-indigo-200 bg-indigo-50 px-2.5 py-1 font-medium text-indigo-800 hover:bg-indigo-100 disabled:cursor-not-allowed disabled:opacity-50"
                          >
                            <Play className="h-3 w-3" />
                            {retestingIssueId === iss.issue_id
                              ? "重跑验证中..."
                              : manualTargetId
                                ? `一键重跑验证 (${manualTargetId})`
                                : "运行所选目标"}
                          </button>
                        </div>
                      )}
                      {iss.status === "ready_for_retest" && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleVerifyIssue(iss.issue_id, true)}
                            className="rounded bg-emerald-600 px-2.5 py-1 font-medium text-white hover:bg-emerald-700"
                          >
                            确认已修好（需人工确认）
                          </button>
                          <button
                            type="button"
                            onClick={() => void handleVerifyIssue(iss.issue_id, false)}
                            className="rounded bg-rose-600 px-2.5 py-1 font-medium text-white hover:bg-rose-700"
                          >
                            仍未修好（打回）
                          </button>
                        </>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* External Agent Scanner & Surgical MCP Config */}
      <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <PlugZap className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">AI 编程工具一键无损接入</h2>
            </div>
            <p className="mt-0.5 text-xs text-slate-500">
              已按「已连接 → 本机已装 → 新手推荐」排序，接入时自动备份原有配置并写入项目规则。
            </p>
          </div>
          <button
            type="button"
            disabled={scanningAdapters}
            onClick={() => void loadData(projectDir)}
            className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanningAdapters ? "animate-spin" : ""}`} />
            刷新检测
          </button>
        </div>

        {feedbackMsg && (
          <div className="rounded-lg bg-emerald-50 p-2.5 text-xs text-emerald-900">
            {feedbackMsg}
          </div>
        )}

        <div className="max-h-[30rem] space-y-2 overflow-y-auto pr-1">
          {primaryAdapters.map(renderAdapterCard)}

          {collapsedAdapters.length > 0 && (
            <div className="pt-1">
              <button
                type="button"
                onClick={() => setShowMoreAdapters((v) => !v)}
                className="flex w-full items-center justify-center gap-1.5 rounded-xl border border-dashed border-slate-300 bg-slate-50 px-3 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100"
              >
                {showMoreAdapters ? (
                  <>
                    <ChevronUp className="h-3.5 w-3.5" /> 收起更多工具 ({collapsedAdapters.length})
                  </>
                ) : (
                  <>
                    <ChevronDown className="h-3.5 w-3.5" /> 展开更多工具 ({collapsedAdapters.length})
                  </>
                )}
              </button>
              {showMoreAdapters && (
                <div className="mt-2 space-y-2">{collapsedAdapters.map(renderAdapterCard)}</div>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
