import { useCallback, useEffect, useState } from "react";
import { Building2, Plus, RefreshCw, Users } from "lucide-react";
import {
  apiRequest,
  type PortalOrgEnvBinding,
  type PortalOrgInvitation,
  type PortalOrgItem,
  type PortalOrgMember,
  type PortalOrgRemoteTarget,
  type PortalOrgSkill,
} from "../api";

interface Props {
  apiBase: string;
  token: string | null;
  onNotify: (message: string, tone?: "success" | "error" | "info") => void;
}

export default function OrganizationsPanel({ apiBase, token, onNotify }: Props) {
  const [orgs, setOrgs] = useState<PortalOrgItem[]>([]);
  const [invites, setInvites] = useState<PortalOrgInvitation[]>([]);
  const [selectedOrgId, setSelectedOrgId] = useState<string>("");
  const [members, setMembers] = useState<PortalOrgMember[]>([]);
  const [skills, setSkills] = useState<PortalOrgSkill[]>([]);
  const [envBindings, setEnvBindings] = useState<PortalOrgEnvBinding[]>([]);
  const [remoteTargets, setRemoteTargets] = useState<PortalOrgRemoteTarget[]>([]);
  const [busy, setBusy] = useState(false);

  const [newOrgName, setNewOrgName] = useState("");
  const [inviteTarget, setInviteTarget] = useState("");
  const [inviteRole, setInviteRole] = useState<"admin" | "member" | "guest">("member");
  const [skillSlug, setSkillSlug] = useState("team-helper");
  const [skillName, setSkillName] = useState("Team Helper");
  const [skillVersion, setSkillVersion] = useState("1.0.0");
  const [skillBody, setSkillBody] = useState("# SKILL.md\n\nOrg-distributed skill package.\n");
  const [envName, setEnvName] = useState("shared-postgres");
  const [envType, setEnvType] = useState<"postgres" | "redis" | "http" | "other">("postgres");
  const [envKeys, setEnvKeys] = useState("DATABASE_URL,PGPASSWORD");
  const [targetName, setTargetName] = useState("staging-lab");
  const [targetBroker, setTargetBroker] = useState("");
  const [exposeProjectId, setExposeProjectId] = useState("");
  const [exposeService, setExposeService] = useState("web");

  const requireToken = (): string | null => {
    if (!token) {
      onNotify("请先登录有效席位账号后再管理组织。", "error");
      return null;
    }
    return token;
  };

  const refreshOrgs = useCallback(async () => {
    const tok = token;
    if (!tok) {
      setOrgs([]);
      setInvites([]);
      return;
    }
    setBusy(true);
    try {
      const [orgResp, invResp] = await Promise.all([
        apiRequest<{ ok?: boolean; organizations: PortalOrgItem[] }>(
          apiBase,
          "/v1/organizations",
          tok,
        ),
        apiRequest<{ ok?: boolean; invitations: PortalOrgInvitation[] }>(
          apiBase,
          "/v1/organizations/invitations",
          tok,
        ),
      ]);
      setOrgs(orgResp.organizations ?? []);
      setInvites(invResp.invitations ?? []);
      if (!selectedOrgId && orgResp.organizations?.[0]) {
        setSelectedOrgId(orgResp.organizations[0].org_id);
      }
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    } finally {
      setBusy(false);
    }
  }, [apiBase, token, onNotify, selectedOrgId]);

  const refreshOrgDetails = useCallback(async () => {
    const tok = token;
    if (!tok || !selectedOrgId) {
      setMembers([]);
      setSkills([]);
      setEnvBindings([]);
      setRemoteTargets([]);
      return;
    }
    try {
      const oid = encodeURIComponent(selectedOrgId);
      const [m, s, e, r] = await Promise.all([
        apiRequest<{ members: PortalOrgMember[] }>(
          apiBase,
          `/v1/organizations/${oid}/members`,
          tok,
        ),
        apiRequest<{ skills: PortalOrgSkill[] }>(
          apiBase,
          `/v1/organizations/${oid}/skills`,
          tok,
        ),
        apiRequest<{ env_bindings: PortalOrgEnvBinding[] }>(
          apiBase,
          `/v1/organizations/${oid}/env-bindings`,
          tok,
        ),
        apiRequest<{ remote_targets: PortalOrgRemoteTarget[] }>(
          apiBase,
          `/v1/organizations/${oid}/remote-targets`,
          tok,
        ),
      ]);
      setMembers(m.members ?? []);
      setSkills(s.skills ?? []);
      setEnvBindings(e.env_bindings ?? []);
      setRemoteTargets(r.remote_targets ?? []);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err), "error");
    }
  }, [apiBase, token, selectedOrgId, onNotify]);

  useEffect(() => {
    void refreshOrgs();
  }, [refreshOrgs]);

  useEffect(() => {
    void refreshOrgDetails();
  }, [refreshOrgDetails]);

  const createOrg = async () => {
    const tok = requireToken();
    if (!tok) return;
    const name = newOrgName.trim();
    if (!name) {
      onNotify("组织名称不能为空", "error");
      return;
    }
    try {
      const resp = await apiRequest<{ org_id: string }>(apiBase, "/v1/organizations", tok, {
        method: "POST",
        body: JSON.stringify({ name }),
      });
      setNewOrgName("");
      setSelectedOrgId(resp.org_id);
      onNotify("组织已创建（组织本身 $0；成员须持有效席位）", "success");
      await refreshOrgs();
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const sendInvite = async () => {
    const tok = requireToken();
    if (!tok || !selectedOrgId) return;
    try {
      await apiRequest(apiBase, `/v1/organizations/${encodeURIComponent(selectedOrgId)}/invitations`, tok, {
        method: "POST",
        body: JSON.stringify({ email_or_id: inviteTarget.trim(), role: inviteRole }),
      });
      setInviteTarget("");
      onNotify("已发起组织邀请（对方须有有效席位）", "success");
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const acceptInvite = async (invitationId: string) => {
    const tok = requireToken();
    if (!tok) return;
    try {
      const resp = await apiRequest<{ org_id: string }>(
        apiBase,
        "/v1/organizations/invitations/accept",
        tok,
        { method: "POST", body: JSON.stringify({ invitation_id: invitationId }) },
      );
      setSelectedOrgId(resp.org_id);
      onNotify("已加入组织", "success");
      await refreshOrgs();
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const declineInvite = async (invitationId: string) => {
    const tok = requireToken();
    if (!tok) return;
    try {
      await apiRequest(
        apiBase,
        `/v1/organizations/invitations/${encodeURIComponent(invitationId)}/decline`,
        tok,
        { method: "POST", body: "{}" },
      );
      onNotify("已拒绝邀请", "info");
      await refreshOrgs();
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const publishSkill = async () => {
    const tok = requireToken();
    if (!tok || !selectedOrgId) return;
    try {
      await apiRequest(
        apiBase,
        `/v1/organizations/${encodeURIComponent(selectedOrgId)}/skills`,
        tok,
        {
          method: "POST",
          body: JSON.stringify({
            slug: skillSlug.trim(),
            name: skillName.trim(),
            version: skillVersion.trim(),
            package_b64: btoa(unescape(encodeURIComponent(skillBody))),
            description: "组织 Skill 分发包（仅本机 import，不云端执行）",
          }),
        },
      );
      onNotify("组织 Skill 已发布到组织库", "success");
      await refreshOrgDetails();
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const createEnvBinding = async () => {
    const tok = requireToken();
    if (!tok || !selectedOrgId) return;
    try {
      await apiRequest(
        apiBase,
        `/v1/organizations/${encodeURIComponent(selectedOrgId)}/env-bindings`,
        tok,
        {
          method: "POST",
          body: JSON.stringify({
            name: envName.trim(),
            env_type: envType,
            connection_hint: "成员各自在本机 Keyring 录入；不跨机注入明文密钥",
            keyring_key_names: envKeys
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean),
          }),
        },
      );
      onNotify("组织环境绑定已登记", "success");
      await refreshOrgDetails();
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const createRemoteTarget = async () => {
    const tok = requireToken();
    if (!tok || !selectedOrgId) return;
    try {
      await apiRequest(
        apiBase,
        `/v1/organizations/${encodeURIComponent(selectedOrgId)}/remote-targets`,
        tok,
        {
          method: "POST",
          body: JSON.stringify({
            name: targetName.trim(),
            broker_endpoint: targetBroker.trim(),
            notes: "组织 Staging 目标（Secret-Broker）；生产仍走离线包",
          }),
        },
      );
      onNotify("Staging 目标已登记", "success");
      await refreshOrgDetails();
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  const createP2pExpose = async () => {
    const tok = requireToken();
    if (!tok || !selectedOrgId) return;
    try {
      await apiRequest(
        apiBase,
        `/v1/organizations/${encodeURIComponent(selectedOrgId)}/p2p-expose`,
        tok,
        {
          method: "POST",
          body: JSON.stringify({
            shared_project_id: exposeProjectId.trim(),
            service_name: exposeService.trim(),
            expires_in_hours: 2,
          }),
        },
      );
      onNotify("已签发临时 P2P 服务暴露票据（默认 2h，禁止通用代理）", "success");
    } catch (e) {
      onNotify(e instanceof Error ? e.message : String(e), "error");
    }
  };

  return (
    <section className="space-y-6" data-testid="organizations-panel">
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Building2 className="h-4 w-4" />
              组织（$0 共享容器）
            </h2>
            <p className="mt-1 max-w-2xl text-xs leading-relaxed text-slate-600">
              计费原子是<strong>席位</strong>（约 $15/年/人）。组织只提供成员、共享项目、模板库、Skill
              库与后续环境/Staging 边界；邀请入组织的成员须自备有效席位。本地能力永久免费。
            </p>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void refreshOrgs()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
            刷新
          </button>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          <input
            value={newOrgName}
            onChange={(e) => setNewOrgName(e.target.value)}
            placeholder="新组织名称"
            className="min-w-[12rem] flex-1 rounded-lg border border-slate-200 px-3 py-2 text-xs"
          />
          <button
            type="button"
            onClick={() => void createOrg()}
            className="inline-flex items-center gap-1 rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white"
          >
            <Plus className="h-3.5 w-3.5" />
            创建组织
          </button>
        </div>

        <div className="mt-4 grid gap-2 sm:grid-cols-2">
          {orgs.length === 0 ? (
            <p className="text-xs text-slate-500">暂无组织。持有效席位后可创建或接受邀请。</p>
          ) : (
            orgs.map((o) => (
              <button
                key={o.org_id}
                type="button"
                onClick={() => setSelectedOrgId(o.org_id)}
                className={`rounded-xl border px-3 py-2 text-left text-xs transition ${
                  selectedOrgId === o.org_id
                    ? "border-slate-900 bg-slate-900 text-white"
                    : "border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300"
                }`}
              >
                <div className="font-semibold">{o.name}</div>
                <div className="mt-0.5 opacity-80">
                  {o.slug} · {o.my_role} · {o.member_count} 人
                </div>
              </button>
            ))
          )}
        </div>
      </div>

      {invites.length > 0 && (
        <div className="rounded-2xl border border-amber-200 bg-amber-50/60 p-4">
          <h3 className="text-xs font-semibold text-amber-900">待处理组织邀请</h3>
          <ul className="mt-2 space-y-2">
            {invites.map((inv) => (
              <li
                key={inv.invitation_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white px-3 py-2 text-xs"
              >
                <span>
                  {inv.org_name} ← {inv.inviter_email || inv.inviter_user_id}（{inv.role}）
                </span>
                <span className="flex gap-2">
                  <button
                    type="button"
                    className="rounded bg-emerald-600 px-2 py-1 font-semibold text-white"
                    onClick={() => void acceptInvite(inv.invitation_id)}
                  >
                    接受
                  </button>
                  <button
                    type="button"
                    className="rounded border border-slate-200 px-2 py-1"
                    onClick={() => void declineInvite(inv.invitation_id)}
                  >
                    拒绝
                  </button>
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {selectedOrgId && (
        <>
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <Users className="h-4 w-4" />
              成员与邀请
            </h3>
            <ul className="mt-3 space-y-1 text-xs text-slate-700">
              {members.map((m) => (
                <li key={m.user_id} className="flex justify-between gap-2 border-b border-slate-100 py-1.5">
                  <span>{m.email || m.user_id}</span>
                  <span className="text-slate-500">{m.role}</span>
                </li>
              ))}
            </ul>
            <div className="mt-3 flex flex-wrap gap-2">
              <input
                value={inviteTarget}
                onChange={(e) => setInviteTarget(e.target.value)}
                placeholder="对方邮箱或 user_id"
                className="min-w-[12rem] flex-1 rounded-lg border border-slate-200 px-3 py-2 text-xs"
              />
              <select
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value as typeof inviteRole)}
                className="rounded-lg border border-slate-200 px-2 py-2 text-xs"
              >
                <option value="member">member</option>
                <option value="admin">admin</option>
                <option value="guest">guest（亦占席）</option>
              </select>
              <button
                type="button"
                onClick={() => void sendInvite()}
                className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white"
              >
                发送邀请
              </button>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-semibold">组织 Skill 库（仅分发）</h3>
            <p className="mt-1 text-[11px] text-slate-500">
              签名包进组织库 → 成员在桌面一键 import 到本机/项目；不在云端执行 Skill/Agent。
            </p>
            <ul className="mt-3 space-y-1 text-xs">
              {skills.length === 0 ? (
                <li className="text-slate-500">暂无组织 Skill</li>
              ) : (
                skills.map((s) => (
                  <li key={s.skill_id} className="flex justify-between border-b border-slate-100 py-1.5">
                    <span>
                      {s.name} <span className="text-slate-400">({s.slug}@{s.version})</span>
                    </span>
                    <span className="font-mono text-[10px] text-slate-400">
                      {s.package_sha256.slice(0, 12)}…
                    </span>
                  </li>
                ))
              )}
            </ul>
            <div className="mt-3 grid gap-2 sm:grid-cols-3">
              <input
                value={skillSlug}
                onChange={(e) => setSkillSlug(e.target.value)}
                className="rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="slug"
              />
              <input
                value={skillName}
                onChange={(e) => setSkillName(e.target.value)}
                className="rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="name"
              />
              <input
                value={skillVersion}
                onChange={(e) => setSkillVersion(e.target.value)}
                className="rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="version"
              />
            </div>
            <textarea
              value={skillBody}
              onChange={(e) => setSkillBody(e.target.value)}
              rows={4}
              className="mt-2 w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-[11px]"
            />
            <button
              type="button"
              onClick={() => void publishSkill()}
              className="mt-2 rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white"
            >
              发布到当前组织
            </button>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-semibold">组织环境绑定（阶段 2）</h3>
            <p className="mt-1 text-[11px] text-slate-500">
              只登记类型与 Keyring 键名约定；密钥仍在各成员本机，不做跨机明文注入。
            </p>
            <ul className="mt-3 space-y-1 text-xs">
              {envBindings.map((b) => (
                <li key={b.binding_id} className="border-b border-slate-100 py-1.5">
                  <span className="font-semibold">{b.name}</span> · {b.env_type}
                  <div className="text-[10px] text-slate-500">
                    keys: {(b.keyring_key_names || []).join(", ") || "—"}
                  </div>
                </li>
              ))}
            </ul>
            <div className="mt-3 flex flex-wrap gap-2">
              <input
                value={envName}
                onChange={(e) => setEnvName(e.target.value)}
                className="rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="绑定名称"
              />
              <select
                value={envType}
                onChange={(e) => setEnvType(e.target.value as typeof envType)}
                className="rounded-lg border border-slate-200 px-2 py-2 text-xs"
              >
                <option value="postgres">postgres</option>
                <option value="redis">redis</option>
                <option value="http">http</option>
                <option value="other">other</option>
              </select>
              <input
                value={envKeys}
                onChange={(e) => setEnvKeys(e.target.value)}
                className="min-w-[12rem] flex-1 rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="Keyring 键名，逗号分隔"
              />
              <button
                type="button"
                onClick={() => void createEnvBinding()}
                className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white"
              >
                登记绑定
              </button>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-semibold">Staging 目标 + P2P 临时暴露（阶段 3）</h3>
            <ul className="mt-3 space-y-1 text-xs">
              {remoteTargets.map((t) => (
                <li key={t.target_id} className="border-b border-slate-100 py-1.5">
                  <span className="font-semibold">{t.name}</span>
                  {t.broker_endpoint ? (
                    <span className="text-slate-500"> · {t.broker_endpoint}</span>
                  ) : null}
                </li>
              ))}
            </ul>
            <div className="mt-3 flex flex-wrap gap-2">
              <input
                value={targetName}
                onChange={(e) => setTargetName(e.target.value)}
                className="rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="目标名称"
              />
              <input
                value={targetBroker}
                onChange={(e) => setTargetBroker(e.target.value)}
                className="min-w-[12rem] flex-1 rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="broker endpoint（可选）"
              />
              <button
                type="button"
                onClick={() => void createRemoteTarget()}
                className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white"
              >
                登记 Staging 目标
              </button>
            </div>
            <div className="mt-3 flex flex-wrap gap-2 border-t border-slate-100 pt-3">
              <input
                value={exposeProjectId}
                onChange={(e) => setExposeProjectId(e.target.value)}
                className="min-w-[10rem] flex-1 rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="shared_project_id"
              />
              <input
                value={exposeService}
                onChange={(e) => setExposeService(e.target.value)}
                className="rounded-lg border border-slate-200 px-3 py-2 text-xs"
                placeholder="compose 服务名"
              />
              <button
                type="button"
                onClick={() => void createP2pExpose()}
                className="rounded-lg border border-slate-900 px-3 py-2 text-xs font-semibold"
              >
                签发临时暴露票据
              </button>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
