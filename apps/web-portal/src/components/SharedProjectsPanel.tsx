import { useCallback, useEffect, useRef, useState } from "react";
import {
  Check,
  Copy,
  Mail,
  PlusCircle,
  RefreshCw,
  Share2,
  UserMinus,
  Users,
  X,
} from "lucide-react";
import {
  acceptSharedProjectInvitation,
  apiRequest,
  declineSharedProjectInvitation,
  fetchMyInvitations,
  fetchProjectInvitations,
  fetchSharedProjectMembers,
  inviteSharedProjectMember,
  removeSharedProjectMember,
  revokeSharedProjectInvitation,
  type PortalMe,
  type PortalSharedProject,
  type SharedProjectInvitationItem,
  type SharedProjectMemberItem,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  getSessionSignal: (token: string, apiBase: string) => AbortSignal;
  me: PortalMe | null;
  sharedProjects: PortalSharedProject[];
  onRefreshProjects: () => Promise<void>;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

export default function SharedProjectsPanel({
  apiBase,
  token,
  getSessionSignal,
  me,
  sharedProjects,
  onRefreshProjects,
  onNotify,
}: Props) {
  const [sharedName, setSharedName] = useState("电商项目协同组");
  const [createOrgId, setCreateOrgId] = useState("");
  const [selectedSharedId, setSelectedSharedId] = useState("");
  const [inviteMemberEmail, setInviteMemberEmail] = useState("");
  const [busyCreate, setBusyCreate] = useState(false);
  const [busyInvite, setBusyInvite] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Member list, project invitations & removal state
  const [managingProjectId, setManagingProjectId] = useState<string | null>(null);
  const [membersByProject, setMembersByProject] = useState<
    Record<string, SharedProjectMemberItem[]>
  >({});
  const [projectInvitationsByProject, setProjectInvitationsByProject] = useState<
    Record<string, SharedProjectInvitationItem[]>
  >({});
  const [loadingMembers, setLoadingMembers] = useState(false);
  const [removingUserId, setRemovingUserId] = useState<string | null>(null);
  const [revokingInvitationId, setRevokingInvitationId] = useState<string | null>(null);

  // K29: Incoming invitations inbox ("我的协作邀请")
  const [myInvitations, setMyInvitations] = useState<SharedProjectInvitationItem[]>([]);
  const [loadingMyInvitations, setLoadingMyInvitations] = useState(false);
  const [respondingInvitationId, setRespondingInvitationId] = useState<string | null>(null);
  const inboxRequest = useRef<AbortController | null>(null);

  const effectiveProjectId =
    selectedSharedId.trim() || sharedProjects[0]?.shared_project_id || "";

  const managedProject =
    sharedProjects.find((p) => p.shared_project_id === managingProjectId) ?? null;

  const loadMyInvitations = useCallback(async () => {
    if (!token) {
      return;
    }
    const sessionSignal = getSessionSignal(token, apiBase);
    if (sessionSignal.aborted) return;
    inboxRequest.current?.abort();
    const request = new AbortController();
    inboxRequest.current = request;
    const abort = () => request.abort();
    sessionSignal.addEventListener("abort", abort, { once: true });
    setLoadingMyInvitations(true);
    try {
      const items = await fetchMyInvitations(apiBase, token, request.signal);
      if (!request.signal.aborted) setMyInvitations(items);
    } catch (err) {
      if (request.signal.aborted) return;
      onNotify(
        err instanceof Error ? `加载我的协作邀请失败：${err.message}` : "加载我的协作邀请失败",
        "error"
      );
    } finally {
      sessionSignal.removeEventListener("abort", abort);
      if (inboxRequest.current === request) {
        inboxRequest.current = null;
        setLoadingMyInvitations(false);
      }
    }
  }, [apiBase, getSessionSignal, onNotify, token]);

  useEffect(() => {
    setMyInvitations([]);
    void loadMyInvitations();
    return () => {
      inboxRequest.current?.abort();
      inboxRequest.current = null;
    };
  }, [loadMyInvitations]);

  const loadProjectMembers = async (projectId: string) => {
    if (!token) {
      onNotify("请先登录账号后再查看共享项目成员。", "error");
      return;
    }
    setLoadingMembers(true);
    try {
      const resp = await fetchSharedProjectMembers(apiBase, token, projectId);
      setMembersByProject((prev) => ({
        ...prev,
        [projectId]: resp.members,
      }));
      const proj = sharedProjects.find((p) => p.shared_project_id === projectId);
      const isOwner =
        proj?.my_role === "owner" ||
        (!!me?.user_id && proj?.owner_user_id === me.user_id);
      if (isOwner) {
        try {
          const sentInvites = await fetchProjectInvitations(apiBase, token, projectId);
          setProjectInvitationsByProject((prev) => ({
            ...prev,
            [projectId]: sentInvites,
          }));
        } catch {
          // Non-owner or transient error: ignore sent invitations fetch
        }
      }
    } catch (err) {
      onNotify(
        err instanceof Error ? "加载共享项目成员列表失败：" + err.message : "加载共享项目成员列表失败",
        "error"
      );
    } finally {
      setLoadingMembers(false);
    }
  };

  const handleAcceptInvitation = async (inv: SharedProjectInvitationItem) => {
    if (!token) return;
    setRespondingInvitationId(inv.invitation_id);
    try {
      const resp = await acceptSharedProjectInvitation(
        apiBase,
        token,
        inv.invitation_id
      );
      onNotify(
        `已接受协作邀请并加入共享项目 ${inv.project_name} (${resp.shared_project_id})。`,
        "success"
      );
      await Promise.all([loadMyInvitations(), onRefreshProjects()]);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "接受协作邀请失败", "error");
    } finally {
      setRespondingInvitationId(null);
    }
  };

  const handleDeclineInvitation = async (inv: SharedProjectInvitationItem) => {
    if (!token) return;
    setRespondingInvitationId(inv.invitation_id);
    try {
      await declineSharedProjectInvitation(apiBase, token, inv.invitation_id);
      onNotify(
        `已拒绝共享项目 ${inv.project_name} (${inv.shared_project_id}) 的协作邀请。`,
        "info"
      );
      await loadMyInvitations();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "拒绝协作邀请失败", "error");
    } finally {
      setRespondingInvitationId(null);
    }
  };

  const handleRevokeSentInvitation = async (
    projectId: string,
    inv: SharedProjectInvitationItem
  ) => {
    if (!token) return;
    setRevokingInvitationId(inv.invitation_id);
    try {
      await revokeSharedProjectInvitation(
        apiBase,
        token,
        projectId,
        inv.invitation_id
      );
      onNotify(`已撤回发往 ${inv.invitee_email} 的协作邀请。`, "info");
      await loadProjectMembers(projectId);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "撤回协作邀请失败", "error");
    } finally {
      setRevokingInvitationId(null);
    }
  };

  const handleToggleManageMembers = async (sp: PortalSharedProject) => {
    const projectId = sp.shared_project_id;
    if (managingProjectId === projectId) {
      setManagingProjectId(null);
      return;
    }
    setSelectedSharedId(projectId);
    setManagingProjectId(projectId);
    await loadProjectMembers(projectId);
  };

  const handleRemoveMember = async (
    projectId: string,
    member: SharedProjectMemberItem
  ) => {
    if (!token) {
      onNotify("请先登录账号后再管理共享项目成员。", "error");
      return;
    }
    setRemovingUserId(member.user_id);
    try {
      await removeSharedProjectMember(apiBase, token, projectId, member.user_id);
      onNotify(
        `已将成员 ${member.email || member.user_id} 移出共享项目 ${projectId}。`,
        "success"
      );
      await Promise.all([loadProjectMembers(projectId), onRefreshProjects()]);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "移除项目成员失败", "error");
    } finally {
      setRemovingUserId(null);
    }
  };

  const handleCreateShared = async () => {
    if (!token) {
      onNotify("请先登录有效付费席位后再创建共享协同项目。", "error");
      return;
    }
    if (!sharedName.trim()) {
      onNotify("共享项目名称不能为空。", "error");
      return;
    }
    setBusyCreate(true);
    try {
      const resp = await apiRequest<{
        ok: boolean;
        shared_project_id: string;
        name: string;
        max_members: number;
        org_id?: string | null;
      }>(apiBase, "/v1/shared-projects", token, {
        method: "POST",
        body: JSON.stringify({
          name: sharedName.trim(),
          org_id: createOrgId.trim() || undefined,
        }),
      });
      setSelectedSharedId(resp.shared_project_id);
      onNotify(
        `已创建共享协同项目 ${resp.shared_project_id}${
          resp.org_id ? `（组织 ${resp.org_id}）` : ""
        }`,
        "success"
      );
      await onRefreshProjects();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "创建共享项目失败", "error");
    } finally {
      setBusyCreate(false);
    }
  };

  const handleSendInvitation = async () => {
    if (!token) {
      onNotify("请先登录账号后再发送共享项目协作邀请。", "error");
      return;
    }
    if (!effectiveProjectId || !inviteMemberEmail.trim()) {
      onNotify("请选择共享项目并输入受邀付费成员邮箱或 usr_ ID。", "error");
      return;
    }
    setBusyInvite(true);
    try {
      const resp = await inviteSharedProjectMember(
        apiBase,
        token,
        effectiveProjectId,
        inviteMemberEmail.trim()
      );
      setInviteMemberEmail("");
      onNotify(
        resp.message ||
          "如果该邮箱满足协作条件，邀请已发送至对方收件箱。",
        "success"
      );
      if (managingProjectId === effectiveProjectId) {
        await loadProjectMembers(effectiveProjectId);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : "发送协作邀请失败", "error");
    } finally {
      setBusyInvite(false);
    }
  };

  const copyProjectId = async (projectId: string) => {
    try {
      await navigator.clipboard.writeText(projectId);
      setCopiedId(projectId);
      setTimeout(() => setCopiedId((prev) => (prev === projectId ? null : prev)), 1800);
      onNotify(`已复制共享项目 ID：${projectId}，可直接在桌面端配对使用。`, "info");
    } catch {
      onNotify("剪贴板写入受限，请手动复制共享项目 ID。", "info");
    }
  };

  return (
    <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <Share2 className="h-4 w-4 text-emerald-600" />
            <span>组织共享项目管理（席位 · 组织容器）</span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-500">
            推荐填写 org_id 归属组织；项目成员 ⊆ 组织成员。云端仅存授权与信令，源码永不上云。
          </p>
        </div>
        {me && (
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 font-medium text-slate-700">
            席位配额：{me.shared_projects_count} / {me.shared_projects_limit} 项目
          </div>
        )}
      </div>

      {/* Create & Invite Controls */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-100 bg-slate-50 p-3">
          <input
            value={sharedName}
            onChange={(e) => setSharedName(e.target.value)}
            placeholder="新建共享项目名称"
            className="min-w-44 flex-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5"
          />
          <input
            value={createOrgId}
            onChange={(e) => setCreateOrgId(e.target.value)}
            placeholder="org_id（推荐）"
            className="w-40 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
          />
          <button
            type="button"
            disabled={busyCreate}
            onClick={() => void handleCreateShared()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <PlusCircle className="h-3.5 w-3.5" />
            {busyCreate ? "创建中..." : "创建共享项目"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-100 bg-slate-50 p-3">
          <input
            value={effectiveProjectId}
            onChange={(e) => setSelectedSharedId(e.target.value)}
            placeholder="共享项目 ID (shr_...)"
            className="w-36 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
          />
          <input
            value={inviteMemberEmail}
            onChange={(e) => setInviteMemberEmail(e.target.value)}
            placeholder="受邀付费成员邮箱或 usr_ ID"
            className="min-w-40 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
          />
          <button
            type="button"
            disabled={busyInvite}
            onClick={() => void handleSendInvitation()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 font-semibold text-slate-900 hover:bg-slate-100 disabled:opacity-50"
          >
            <Mail className="h-3.5 w-3.5" />
            {busyInvite ? "发送邀请中..." : "发送协作邀请"}
          </button>
        </div>
      </div>

      {/* K29: Incoming Invitations Inbox ("我的协作邀请") */}
      {token && (
        <div
          data-testid="my-invitations-inbox"
          className="space-y-2.5 rounded-xl border border-indigo-200/80 bg-indigo-50/40 p-3.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-slate-900">
              <Mail className="h-4 w-4 text-indigo-600" />
              <span>我的协作邀请</span>
              {myInvitations.filter((i) => i.status === "pending").length > 0 && (
                <span className="rounded-full bg-indigo-600 px-2 py-0.5 text-[10px] font-semibold text-white">
                  {myInvitations.filter((i) => i.status === "pending").length} 待处理
                </span>
              )}
            </div>
            <button
              type="button"
              disabled={loadingMyInvitations}
              onClick={() => void loadMyInvitations()}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
            >
              <RefreshCw
                className={`h-3 w-3 ${loadingMyInvitations ? "animate-spin" : ""}`}
              />
              刷新邀请
            </button>
          </div>
          {myInvitations.length === 0 ? (
            <p className="text-[11px] text-slate-500">
              {loadingMyInvitations
                ? "正在加载协作邀请收件箱..."
                : "暂无收到的共享项目协作邀请；所有协作加入均需经您在此显式同意。"}
            </p>
          ) : (
            <div className="space-y-2">
              {myInvitations.map((inv) => {
                const isPending = inv.status === "pending";
                const isBusy = respondingInvitationId === inv.invitation_id;
                return (
                  <div
                    key={inv.invitation_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2"
                  >
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-900">
                          {inv.project_name}
                        </span>
                        <span className="font-mono text-[10px] text-slate-500">
                          {inv.shared_project_id}
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            inv.status === "pending"
                              ? "bg-amber-100 text-amber-800"
                              : inv.status === "accepted"
                              ? "bg-emerald-100 text-emerald-800"
                              : "bg-slate-100 text-slate-600"
                          }`}
                        >
                          {inv.status}
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-500">
                        邀请人：{inv.inviter_email || inv.inviter_user_id} · 有效期至{" "}
                        {new Date(inv.expires_at).toLocaleString()}
                      </div>
                    </div>
                    {isPending && (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleAcceptInvitation(inv)}
                          className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                        >
                          <Check className="h-3 w-3" />
                          {isBusy ? "处理中..." : "接受邀请"}
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleDeclineInvitation(inv)}
                          className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                        >
                          <X className="h-3 w-3" />
                          拒绝
                        </button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Shared Projects Grid */}
      {!token ? (
        <p className="text-slate-500">
          登录后可查看已创建或加入的共享协同项目，并一键复制 shared_project_id 至桌面端使用。
        </p>
      ) : sharedProjects.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-4 text-center text-slate-500">
          暂无共享项目，可通过上方“创建共享项目”新建最多 100 个协同空间。
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {sharedProjects.map((sp) => {
            const isSelected = sp.shared_project_id === effectiveProjectId;
            const isCopied = copiedId === sp.shared_project_id;
            return (
              <div
                key={sp.shared_project_id}
                onClick={() => setSelectedSharedId(sp.shared_project_id)}
                className={`cursor-pointer rounded-xl border p-3.5 transition ${
                  isSelected
                    ? "border-emerald-500 bg-emerald-50/40"
                    : "border-slate-200 bg-slate-50/70 hover:border-slate-300"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="font-semibold text-slate-900">{sp.name}</div>
                  <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-700 shadow-sm">
                    {sp.my_role}
                  </span>
                </div>
                <div className="mt-2 flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-[11px] text-slate-600">
                    {sp.shared_project_id}
                  </span>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        void copyProjectId(sp.shared_project_id);
                      }}
                      className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                    >
                      {isCopied ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-600" /> 已复制
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" /> 复制 ID
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleToggleManageMembers(sp);
                      }}
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                        managingProjectId === sp.shared_project_id
                          ? "border-emerald-300 bg-emerald-600 text-white"
                          : "border-slate-200 bg-white text-slate-700 hover:bg-slate-100"
                      }`}
                    >
                      <Users className="h-3 w-3" /> 成员管理
                    </button>
                  </div>
                </div>
                <div className="mt-1.5 text-[10px] text-slate-500">
                  创建于 {new Date(sp.created_at).toLocaleString()}
                  {sp.member_count !== undefined && ` · ${sp.member_count}/5 成员`}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Member List & Removal Panel */}
      {token && managedProject && (
        <div className="space-y-3 rounded-xl border border-emerald-200 bg-emerald-50/30 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                <Users className="h-4 w-4 text-emerald-600" />
                <span>
                  成员管理 · {managedProject.name} (
                  <span className="font-mono">{managedProject.shared_project_id}</span>)
                </span>
                <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-semibold text-slate-700 shadow-sm">
                  我的角色：{managedProject.my_role}
                </span>
              </div>
              <p className="mt-0.5 text-[11px] text-slate-500">
                查看已加入的协作成员与在线 P2P Node ID；项目所有者 (owner) 可移除非所有者成员。
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={loadingMembers}
                onClick={() => void loadProjectMembers(managedProject.shared_project_id)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3 w-3 ${loadingMembers ? "animate-spin" : ""}`}
                />
                刷新成员
              </button>
              <button
                type="button"
                onClick={() => setManagingProjectId(null)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-100"
                aria-label="关闭成员管理面板"
              >
                <X className="h-3 w-3" /> 关闭
              </button>
            </div>
          </div>

          {(() => {
            const members =
              membersByProject[managedProject.shared_project_id] ?? [];
            const isOwner =
              managedProject.my_role === "owner" ||
              (!!me?.user_id && managedProject.owner_user_id === me.user_id);

            if (loadingMembers && members.length === 0) {
              return (
                <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-slate-500">
                  正在加载共享项目成员列表...
                </div>
              );
            }
            if (members.length === 0) {
              return (
                <div className="rounded-lg border border-dashed border-slate-200 bg-white p-4 text-center text-slate-500">
                  暂无已加入成员记录。
                </div>
              );
            }
            return (
              <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-[11px] text-slate-500">
                      <th className="px-3 py-2 font-medium">成员邮箱 / Email</th>
                      <th className="px-3 py-2 font-medium">用户 ID</th>
                      <th className="px-3 py-2 font-medium">角色</th>
                      <th className="px-3 py-2 font-medium">P2P Node ID</th>
                      <th className="px-3 py-2 text-right font-medium">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {members.map((member) => {
                      const canRemove =
                        isOwner &&
                        member.role !== "owner" &&
                        member.user_id !== managedProject.owner_user_id;
                      const isRemoving = removingUserId === member.user_id;
                      return (
                        <tr key={member.user_id} className="hover:bg-slate-50">
                          <td className="px-3 py-2 font-medium text-slate-900">
                            {member.email || "-"}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                            {member.user_id}
                          </td>
                          <td className="px-3 py-2">
                            <span
                              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                                member.role === "owner"
                                  ? "bg-amber-100 text-amber-800"
                                  : "bg-slate-100 text-slate-700"
                              }`}
                            >
                              {member.role}
                            </span>
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                            <div>{member.node_id || "未上报节点"}</div>
                            {member.last_seen_at && (
                              <div className="text-[10px] text-slate-400">
                                最近活跃：
                                {new Date(member.last_seen_at).toLocaleString()}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2 text-right">
                            {canRemove ? (
                              <button
                                type="button"
                                disabled={isRemoving}
                                onClick={() =>
                                  void handleRemoveMember(
                                    managedProject.shared_project_id,
                                    member
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                              >
                                <UserMinus className="h-3 w-3" />
                                {isRemoving ? "移除中..." : "移除成员"}
                              </button>
                            ) : (
                              <span className="text-[11px] text-slate-400">
                                {member.role === "owner"
                                  ? "项目所有者"
                                  : "仅所有者可管理"}
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            );
          })()}

          {/* Owner view of sent invitations for this project */}
          {(() => {
            const isOwner =
              managedProject.my_role === "owner" ||
              (!!me?.user_id && managedProject.owner_user_id === me.user_id);
            const sentInvites =
              projectInvitationsByProject[managedProject.shared_project_id] ?? [];
            if (!isOwner || sentInvites.length === 0) {
              return null;
            }
            return (
              <div className="space-y-2 border-t border-emerald-200/80 pt-3">
                <div className="text-[11px] font-semibold text-slate-700">
                  已发出的协作邀请（仅项目所有者可见）
                </div>
                <div className="space-y-1.5">
                  {sentInvites.map((inv) => (
                    <div
                      key={inv.invitation_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-[11px]"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-slate-900">
                          {inv.invitee_email}
                        </span>
                        <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600">
                          {inv.status}
                        </span>
                        <span className="text-[10px] text-slate-400">
                          截止 {new Date(inv.expires_at).toLocaleString()}
                        </span>
                      </div>
                      {inv.status === "pending" && (
                        <button
                          type="button"
                          disabled={revokingInvitationId === inv.invitation_id}
                          onClick={() =>
                            void handleRevokeSentInvitation(
                              managedProject.shared_project_id,
                              inv
                            )
                          }
                          className="rounded-md border border-rose-200 bg-rose-50 px-2 py-0.5 text-[10px] font-medium text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                        >
                          {revokingInvitationId === inv.invitation_id
                            ? "撤回中..."
                            : "撤回邀请"}
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            );
          })()}
        </div>
      )}
    </section>
  );
}
