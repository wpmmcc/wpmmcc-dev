import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  KeyRound,
  Plus,
  RefreshCw,
  Rocket,
  RotateCcw,
  Server,
  Terminal,
  Trash2,
} from "lucide-react";
import { useI18n } from "../i18n";
import {
  diffRemotePlan,
  dispatch,
  fetchRemoteLogs,
  getRemotePlan,
  hasUiBridge,
  isTauriRuntime,
  listRemoteTargets,
  probeRemotePlan,
  type RemoteDeployReportDto,
  type RemoteLogsReportDto,
  type RemotePlanProfileDto,
  type RemotePlanReportDto,
  type RemoteProbeReportDto,
  type RemoteServiceBindingDto,
  type RemoteTargetSummaryDto,
} from "../services/bridge";
import {
  appendTargetAssociationBinding,
  collectAssociatedTargetIds,
  gateSshRegistration,
  isTargetAssociatedToProject,
  removeTargetAssociationBindings,
  sshStoresCredentialMaterial,
} from "../utils/remoteTargetRegistration";
import {
  STAGING_LEASE_DEFAULT_TTL_MINUTES,
  resolveStagingLeaseUi,
} from "../utils/stagingLeaseUi";
import ConfirmL3Modal from "./ConfirmL3Modal";
import StagingLeaseBar from "./StagingLeaseBar";

interface Props {
  projectDir: string;
  refreshToken?: number;
}

type PendingRemoteL3 =
  | {
      kind: "target_upsert";
      title: string;
      description: string;
      targetSummary: string;
      danger?: boolean;
      diffLines?: string[];
      payload: Record<string, unknown>;
    }
  | {
      kind: "target_remove";
      title: string;
      description: string;
      targetSummary: string;
      danger?: boolean;
      targetId: string;
    }
  | {
      kind: "plan_apply";
      title: string;
      description: string;
      targetSummary: string;
      diffLines?: string[];
      proposalId?: string;
      profile?: RemotePlanProfileDto;
    }
  | {
      kind: "lease_grant";
      title: string;
      description: string;
      targetSummary: string;
      profileName: string;
    }
  | {
      kind: "lease_revoke";
      title: string;
      description: string;
      targetSummary: string;
      danger?: boolean;
      leaseId: string | null;
    }
  | {
      kind: "deploy";
      title: string;
      description: string;
      targetSummary: string;
      danger?: boolean;
      profileName: string;
      version: string;
    }
  | {
      kind: "rollback";
      title: string;
      description: string;
      targetSummary: string;
      danger?: boolean;
      profileName: string;
    };

const CONNECTION_KINDS = [
  { id: "ssh", label: "Direct SSH (russh + SFTP)" },
  { id: "panel_1panel_v2", label: "1Panel v2 OpenAPI" },
  { id: "panel_bt_aapanel", label: "BT / aaPanel OpenAPI" },
  { id: "panel_coolify_v4", label: "Coolify v4 API" },
  { id: "panel_dokploy", label: "Dokploy API" },
  { id: "panel_komodo", label: "Komodo (x-api-key + secret)" },
  { id: "panel_portainer", label: "Portainer API" },
  { id: "panel_caddy_admin", label: "Caddy Admin API" },
  { id: "panel_casaos", label: "CasaOS App API" },
];

const STRATEGY_OPTIONS = [
  "direct_ssh_container",
  "direct_ssh_native",
  "panel_connector",
  "multi_split",
  "multi_cluster",
];

const RUNTIME_MODE_OPTIONS = [
  "docker_compose",
  "native_systemd",
  "native_launchd",
  "native_winsw",
  "panel_managed",
  "cluster_swarm",
  "cluster_k3s",
  "fanout_lb",
];

function emptyProfileDraft(): RemotePlanProfileDto {
  return {
    profile_name: "staging",
    env_tier: "staging",
    strategy: "direct_ssh_container",
    domain: null,
    tls_mode: "caddy_auto",
    preserve_volumes: true,
    preserve_remote_env: true,
    interconnect: "tailscale_mesh_preferred",
    mirror_preset_override: null,
    bindings: [],
    cluster_spec: null,
  };
}

function emptyTargetForm() {
  return {
    target_id: "",
    display_name: "",
    env_tier: "staging",
    connection_kind: "ssh",
    host: "",
    mesh_ip: "",
    port: "22",
    os: "linux",
    arch: "amd64",
    ssh_username: "deploy",
    host_key_sha256: "",
    ssh_privkey: "",
    ssh_passphrase: "",
    ssh_password: "",
    panel_api_base: "",
    panel_endpoint_id: "",
    panel_tls_insecure: false,
    panel_api_token: "",
  };
}

export default function RemoteDeployPanel({ projectDir, refreshToken = 0 }: Props) {
  const { t } = useI18n();
  const [targets, setTargets] = useState<RemoteTargetSummaryDto[]>([]);
  const [planReport, setPlanReport] = useState<RemotePlanReportDto | null>(null);
  const [selectedProfileName, setSelectedProfileName] = useState<string>("staging");
  const [draftProfile, setDraftProfile] = useState<RemotePlanProfileDto>(emptyProfileDraft);
  const [targetFormOpen, setTargetFormOpen] = useState(false);
  const [targetForm, setTargetForm] = useState(emptyTargetForm);
  const [envMapDrafts, setEnvMapDrafts] = useState<Record<number, string>>({});

  const [probeBusy, setProbeBusy] = useState(false);
  const [probeReport, setProbeReport] = useState<RemoteProbeReportDto | null>(null);
  const [deployVersion, setDeployVersion] = useState("1.0.0");
  const [deployBusy, setDeployBusy] = useState(false);
  const [deployReport, setDeployReport] = useState<RemoteDeployReportDto | null>(null);
  const [logServiceId, setLogServiceId] = useState("");
  const [logTail, setLogTail] = useState("80");
  const [logsBusy, setLogsBusy] = useState(false);
  const [logsReport, setLogsReport] = useState<RemoteLogsReportDto | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);

  const [pendingL3, setPendingL3] = useState<PendingRemoteL3 | null>(null);
  const [l3Busy, setL3Busy] = useState(false);

  const syncProfileDraftFromReport = (rep: RemotePlanReportDto | null, preferred?: string) => {
    if (!rep) return;
    const wanted = preferred ?? rep.active_profile;
    const found = rep.profiles.find((p) => p.profile_name === wanted) ?? rep.profiles[0];
    if (found) {
      setSelectedProfileName(found.profile_name);
      setDraftProfile(structuredClone(found));
      const nextMaps: Record<number, string> = {};
      found.bindings.forEach((b, i) => {
        nextMaps[i] = Object.entries(b.cross_node_env_map ?? {})
          .map(([k, v]) => `${k}=${v}`)
          .join("\n");
      });
      setEnvMapDrafts(nextMaps);
      if (found.bindings.length > 0 && !logServiceId) {
        setLogServiceId(found.bindings[0].service_id);
      }
    }
  };

  const refreshAll = async (preferredProfile?: string) => {
    if (!isTauriRuntime() && !hasUiBridge()) return;
    setStatusError(null);
    const [tgtList, rep] = await Promise.all([
      listRemoteTargets(),
      projectDir.trim() ? getRemotePlan(projectDir) : Promise.resolve(null),
    ]);
    setTargets(tgtList);
    if (rep) {
      setPlanReport(rep);
      syncProfileDraftFromReport(rep, preferredProfile);
    }
  };

  useEffect(() => {
    void refreshAll();
  }, [projectDir, refreshToken]);

  const handleSelectProfile = (name: string) => {
    setSelectedProfileName(name);
    if (!planReport) return;
    const found = planReport.profiles.find((p) => p.profile_name === name);
    if (found) {
      syncProfileDraftFromReport(planReport, name);
    } else {
      setDraftProfile({
        ...emptyProfileDraft(),
        profile_name: name,
        env_tier: name.toLowerCase().includes("prod") ? "production" : "staging",
      });
      setEnvMapDrafts({});
    }
  };

  const addBindingRow = () => {
    const defaultTgt = targets[0]?.target_id ?? "";
    const nextIdx = draftProfile.bindings.length;
    const newBinding: RemoteServiceBindingDto = {
      service_id: nextIdx === 0 ? "web" : `svc-${nextIdx + 1}`,
      target_id: defaultTgt,
      runtime_mode:
        draftProfile.strategy === "direct_ssh_native"
          ? "native_systemd"
          : draftProfile.strategy === "panel_connector"
            ? "panel_managed"
            : "docker_compose",
      panel_driver: null,
      domain: draftProfile.domain ?? null,
      public_route: "/",
      tls_mode: draftProfile.tls_mode,
      expose_policy: nextIdx === 0 ? "public_tls" : "private_mesh_only",
      depends_on: [],
      cross_node_env_map: {},
    };
    setDraftProfile((prev) => ({ ...prev, bindings: [...prev.bindings, newBinding] }));
  };

  const updateBindingField = (idx: number, patch: Partial<RemoteServiceBindingDto>) => {
    setDraftProfile((prev) => ({
      ...prev,
      bindings: prev.bindings.map((b, i) => (i === idx ? { ...b, ...patch } : b)),
    }));
  };

  const buildFinalProfileForSave = (): RemotePlanProfileDto => {
    const bindings = draftProfile.bindings.map((b, i) => {
      const lines = (envMapDrafts[i] ?? "").split(/\r?\n/);
      const map: Record<string, string> = {};
      for (const raw of lines) {
        const idxEq = raw.indexOf("=");
        if (idxEq > 0) {
          const k = raw.slice(0, idxEq).trim();
          const v = raw.slice(idxEq + 1).trim();
          if (k && v) map[k] = v;
        }
      }
      return { ...b, cross_node_env_map: map };
    });
    return { ...draftProfile, bindings };
  };

  const handleRunProbe = async () => {
    if (!projectDir.trim() || probeBusy) return;
    setProbeBusy(true);
    setStatusError(null);
    try {
      const res = await probeRemotePlan(projectDir, selectedProfileName);
      if (res.ok && res.data && typeof res.data === "object") {
        setProbeReport(res.data as RemoteProbeReportDto);
      } else {
        const msg = res.error?.message ?? "remote.probe failed";
        setStatusError(
          res.error?.code === "PANEL_IP_WHITELIST_BLOCKED"
            ? `${msg} · ${t("remoteErrWhitelistHint")}`
            : res.error?.code === "REMOTE_HOST_KEY_MISMATCH"
              ? `${msg} · ${t("remoteErrHostKeyHint")}`
              : msg
        );
      }
    } finally {
      setProbeBusy(false);
    }
  };

  const handlePreviewProposalDiff = async (proposalId: string) => {
    if (!projectDir.trim() || probeBusy) return;
    setProbeBusy(true);
    setStatusError(null);
    try {
      const res = await diffRemotePlan(projectDir, { proposalId });
      if (res.ok && res.data && typeof res.data === "object") {
        setProbeReport(res.data as RemoteProbeReportDto);
      } else {
        setStatusError(res.error?.message ?? "remote.plan.diff failed");
      }
    } finally {
      setProbeBusy(false);
    }
  };

  const handleFetchLogs = async () => {
    if (!projectDir.trim() || !logServiceId.trim() || logsBusy) return;
    setLogsBusy(true);
    setStatusError(null);
    try {
      const parsedTail = Number.parseInt(logTail, 10);
      const res = await fetchRemoteLogs(projectDir, {
        profileName: selectedProfileName,
        serviceId: logServiceId.trim(),
        tail: Number.isFinite(parsedTail) ? parsedTail : 80,
      });
      if (res.ok && res.data && typeof res.data === "object") {
        setLogsReport(res.data as RemoteLogsReportDto);
      } else {
        setStatusError(res.error?.message ?? "remote.logs failed");
      }
    } finally {
      setLogsBusy(false);
    }
  };

  const existingTargetPin =
    targets.find((tgt) => tgt.target_id === targetForm.target_id.trim())?.ssh?.host_key_sha256 ??
    null;

  const sshRegGate = gateSshRegistration({
    connection_kind: targetForm.connection_kind,
    host_key_sha256: targetForm.host_key_sha256,
    existing_host_key_sha256: existingTargetPin,
    ssh_password: targetForm.ssh_password,
    ssh_privkey: targetForm.ssh_privkey,
    ssh_passphrase: targetForm.ssh_passphrase,
  });

  const canSaveTarget =
    Boolean(targetForm.target_id.trim() && targetForm.host.trim()) && sshRegGate.ok;

  const associatedTargetIds = collectAssociatedTargetIds(planReport, draftProfile.bindings);

  const associateTargetToProject = (targetId: string) => {
    const tid = targetId.trim();
    if (!tid || isTargetAssociatedToProject(tid, associatedTargetIds)) return;
    setDraftProfile((prev) => ({
      ...prev,
      bindings: appendTargetAssociationBinding(prev.bindings, tid, {
        strategy: prev.strategy,
        domain: prev.domain,
        tls_mode: prev.tls_mode,
      }),
    }));
    setStatusNote(t("remoteTargetAssociateAddedNote", { id: tid }));
  };

  const unassociateTargetFromProject = (targetId: string) => {
    const tid = targetId.trim();
    if (!tid) return;
    setDraftProfile((prev) => ({
      ...prev,
      bindings: removeTargetAssociationBindings(prev.bindings, tid),
    }));
    setStatusNote(t("assocMapUnassociateNote", { id: tid }));
  };

  const openSaveTargetConfirm = () => {
    const cleanId = targetForm.target_id.trim();
    const cleanHost = targetForm.host.trim();
    if (!cleanId || !cleanHost) return;
    if (!sshRegGate.ok) {
      setStatusError(
        sshRegGate.reason === "host_key_invalid"
          ? t("remoteTargetHostKeyInvalid")
          : t("remoteTargetHostKeyRequired")
      );
      return;
    }
    const isSsh = targetForm.connection_kind === "ssh";
    // Secrets stay in the L3 Owner upsert params → OS Keyring; never written into project JSON here.
    setPendingL3({
      kind: "target_upsert",
      title: t("remoteTargetSaveConfirmTitle"),
      description: t("remoteTargetSaveConfirmDesc"),
      targetSummary: `${cleanId} · ${targetForm.env_tier} · ${targetForm.connection_kind} · ${cleanHost}:${targetForm.port}`,
      danger: targetForm.env_tier === "production",
      payload: {
        target_id: cleanId,
        display_name: targetForm.display_name.trim() || cleanId,
        env_tier: targetForm.env_tier,
        connection_kind: targetForm.connection_kind,
        host: cleanHost,
        mesh_ip: targetForm.mesh_ip.trim() || null,
        port: Number.parseInt(targetForm.port, 10) || (isSsh ? 22 : 443),
        os: targetForm.os.trim() || null,
        arch: targetForm.arch.trim() || null,
        ssh_username: isSsh ? targetForm.ssh_username.trim() || "root" : null,
        host_key_sha256: isSsh ? sshRegGate.hostKeySha256 : null,
        ssh_privkey: targetForm.ssh_privkey.trim() || null,
        ssh_passphrase: targetForm.ssh_passphrase.trim() || null,
        ssh_password: targetForm.ssh_password.trim() || null,
        panel_api_base: !isSsh && targetForm.panel_api_base.trim() ? targetForm.panel_api_base.trim() : null,
        panel_tls_insecure: targetForm.panel_tls_insecure,
        panel_endpoint_id: targetForm.panel_endpoint_id.trim() || null,
        panel_api_token: targetForm.panel_api_token.trim() || null,
        capabilities: [],
        labels: [],
      },
    });
  };

  const executePendingL3 = async () => {
    if (!pendingL3 || l3Busy) return;
    setL3Busy(true);
    setStatusError(null);
    setStatusNote(null);
    const current = pendingL3;
    setPendingL3(null);
    try {
      if (current.kind === "target_upsert") {
        const res = await dispatch(null, {
          command: "remote_target_upsert",
          params: current.payload,
        } as never);
        if (!res.ok) {
          setStatusError(res.error?.message ?? "remote.target.upsert failed");
          return;
        }
        setTargetForm(emptyTargetForm());
        setTargetFormOpen(false);
        await refreshAll();
        return;
      }
      if (current.kind === "target_remove") {
        const res = await dispatch(null, {
          command: "remote_target_remove",
          params: { target_id: current.targetId, purge_credentials: true },
        });
        if (!res.ok) {
          setStatusError(res.error?.message ?? "remote.target.remove failed");
          return;
        }
        await refreshAll();
        return;
      }
      if (current.kind === "plan_apply") {
        const res = await dispatch(projectDir, {
          command: "remote_plan_apply",
          params: {
            proposal_id: current.proposalId ?? null,
            expected_revision: planReport?.revision ?? null,
            plan_profile: current.profile ?? null,
            activate_profile: current.profile?.profile_name ?? selectedProfileName,
          },
        } as never);
        if (!res.ok) {
          setStatusError(res.error?.message ?? "remote.plan.apply failed");
          return;
        }
        if (res.data && typeof res.data === "object") {
          const rep = res.data as RemotePlanReportDto;
          setPlanReport(rep);
          syncProfileDraftFromReport(rep);
        } else {
          await refreshAll();
        }
        return;
      }
      if (current.kind === "lease_grant") {
        const res = await dispatch(projectDir, {
          command: "remote_staging_lease_grant",
          params: {
            profile_name: current.profileName,
            ttl_minutes: STAGING_LEASE_DEFAULT_TTL_MINUTES,
          },
        });
        if (!res.ok) {
          setStatusError(res.error?.message ?? "remote.lease.grant failed");
          return;
        }
        await refreshAll(current.profileName);
        return;
      }
      if (current.kind === "lease_revoke") {
        const res = await dispatch(projectDir, {
          command: "remote_staging_lease_revoke",
          params: { lease_id: current.leaseId },
        });
        if (!res.ok) {
          setStatusError(res.error?.message ?? "remote.lease.revoke failed");
          return;
        }
        await refreshAll(selectedProfileName);
        return;
      }
      if (current.kind === "deploy") {
        setDeployBusy(true);
        const res = await dispatch(projectDir, {
          command: "remote_deploy",
          params: { profile_name: current.profileName, version: current.version },
        });
        setDeployBusy(false);
        if (res.ok && res.data && typeof res.data === "object") {
          const rep = res.data as RemoteDeployReportDto;
          setDeployReport(rep);
          setStatusNote(rep.summary);
        } else {
          setStatusError(res.error?.message ?? "remote.deploy failed");
        }
        return;
      }
      if (current.kind === "rollback") {
        setDeployBusy(true);
        const res = await dispatch(projectDir, {
          command: "remote_rollback",
          params: {
            profile_name: current.profileName,
            service_id: logServiceId.trim() || null,
            to_release: null,
          },
        });
        setDeployBusy(false);
        if (res.ok && res.data && typeof res.data === "object") {
          const rep = res.data as RemoteDeployReportDto;
          setDeployReport(rep);
          setStatusNote(rep.summary);
        } else {
          setStatusError(res.error?.message ?? "remote.rollback failed");
        }
      }
    } finally {
      setL3Busy(false);
      setDeployBusy(false);
    }
  };

  const activeLease = planReport?.active_staging_lease ?? null;
  const isProdProfile = draftProfile.env_tier === "production";
  const leaseUi = resolveStagingLeaseUi({
    envTier: draftProfile.env_tier,
    selectedProfileName,
    activeLease: activeLease
      ? {
          lease_id: activeLease.lease_id,
          target_profile: activeLease.target_profile,
          remaining_secs: activeLease.remaining_secs,
        }
      : null,
  });
  const canGrantLease =
    Boolean(selectedProfileName.trim()) &&
    Boolean(planReport?.profiles.some((p) => p.profile_name === selectedProfileName));

  return (
    <section
      data-testid="remote-deploy-panel"
      className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Server className="h-5 w-5 text-indigo-600" />
          <div>
            <h2 className="text-base font-semibold text-slate-900">{t("remotePanelTitle")}</h2>
            <p className="text-xs text-slate-500">{t("remotePanelDesc")}</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => void refreshAll(selectedProfileName)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t("remoteRefreshBtn")}
          </button>
          <button
            type="button"
            onClick={() => void handleRunProbe()}
            disabled={probeBusy || !projectDir.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
          >
            <Activity className="h-3.5 w-3.5" />
            {probeBusy ? t("remoteProbingBtn") : t("remoteProbeBtn")}
          </button>
        </div>
      </div>

      {statusError && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-800">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div className="break-all">{statusError}</div>
        </div>
      )}
      {statusNote && (
        <div className="flex items-start gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-800">
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          <div>{statusNote}</div>
        </div>
      )}

      <OrgStagingP2pBlock
        onNote={(msg) => setStatusNote(msg)}
        onError={(msg) => setStatusError(msg)}
      />

      {/* Row 1: Remote Targets Inventory & Keyring Vault */}
      <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 font-semibold text-slate-800">
            <KeyRound className="h-4 w-4 text-emerald-600" />
            {t("remoteTargetsTitle")} ({targets.length})
          </div>
          <button
            type="button"
            data-testid="remote-target-add-btn"
            onClick={() => setTargetFormOpen((v) => !v)}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
          >
            <Plus className="h-3 w-3" />
            {targetFormOpen ? t("remoteTargetCancelBtn") : t("remoteTargetAddBtn")}
          </button>
        </div>

        {targetFormOpen && (
          <div className="grid gap-2 rounded-xl border border-indigo-200 bg-white p-3 md:grid-cols-3">
            <label className="space-y-1">
              <span className="text-[11px] text-slate-600">{t("remoteTargetIdLabel")}</span>
              <input
                value={targetForm.target_id}
                onChange={(e) => setTargetForm((p) => ({ ...p, target_id: e.target.value }))}
                placeholder="stg-node-1"
                data-testid="remote-target-id-input"
                className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-600">{t("remoteTargetNameLabel")}</span>
              <input
                value={targetForm.display_name}
                onChange={(e) => setTargetForm((p) => ({ ...p, display_name: e.target.value }))}
                placeholder="Tokyo 1Panel Node"
                data-testid="remote-target-name-input"
                className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-600">{t("remoteTargetTierLabel")}</span>
              <select
                value={targetForm.env_tier}
                onChange={(e) => setTargetForm((p) => ({ ...p, env_tier: e.target.value }))}
                className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
              >
                <option value="staging">{t("remoteTierStaging")}</option>
                <option value="production">{t("remoteTierProduction")}</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-600">{t("remoteTargetKindLabel")}</span>
              <select
                value={targetForm.connection_kind}
                onChange={(e) =>
                  setTargetForm((p) => ({
                    ...p,
                    connection_kind: e.target.value,
                    port: e.target.value === "ssh" ? "22" : "443",
                  }))
                }
                className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
              >
                {CONNECTION_KINDS.map((k) => (
                  <option key={k.id} value={k.id}>
                    {k.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-600">{t("remoteTargetHostLabel")}</span>
              <input
                value={targetForm.host}
                onChange={(e) => setTargetForm((p) => ({ ...p, host: e.target.value }))}
                placeholder="198.51.100.10"
                data-testid="remote-target-host-input"
                className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
              />
            </label>
            <label className="space-y-1">
              <span className="text-[11px] text-slate-600">{t("remoteTargetMeshIpLabel")}</span>
              <input
                value={targetForm.mesh_ip}
                onChange={(e) => setTargetForm((p) => ({ ...p, mesh_ip: e.target.value }))}
                placeholder="100.64.0.10"
                className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
              />
            </label>

            {targetForm.connection_kind === "ssh" ? (
              <>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-600">{t("remoteTargetSshUserLabel")}</span>
                  <input
                    value={targetForm.ssh_username}
                    onChange={(e) => setTargetForm((p) => ({ ...p, ssh_username: e.target.value }))}
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1 md:col-span-2">
                  <span className="text-[11px] text-slate-600">
                    {t("remoteTargetHostKeyLabel")}
                    {sshStoresCredentialMaterial(targetForm) ? (
                      <span className="ml-1 text-rose-600">*</span>
                    ) : null}
                  </span>
                  <input
                    value={targetForm.host_key_sha256}
                    onChange={(e) => setTargetForm((p) => ({ ...p, host_key_sha256: e.target.value }))}
                    placeholder="SHA256:..."
                    data-testid="remote-target-host-key"
                    className={`w-full rounded-lg border px-2.5 py-1.5 font-mono text-[11px] ${
                      !sshRegGate.ok
                        ? "border-rose-300 bg-rose-50/40"
                        : "border-slate-200"
                    }`}
                  />
                  {!sshRegGate.ok ? (
                    <span className="block text-[10px] text-rose-600" data-testid="remote-target-host-key-error">
                      {sshRegGate.reason === "host_key_invalid"
                        ? t("remoteTargetHostKeyInvalid")
                        : t("remoteTargetHostKeyRequired")}
                    </span>
                  ) : (
                    <span className="block text-[10px] text-slate-500">{t("remoteHostKeyTrustHint")}</span>
                  )}
                  {(() => {
                    const observed = probeReport?.nodes?.find(
                      (n) =>
                        n.target_id === targetForm.target_id.trim() &&
                        !n.host_key_trusted &&
                        Boolean(n.host_key_sha256),
                    );
                    if (!observed?.host_key_sha256) return null;
                    return (
                      <div
                        className="mt-2 space-y-1 rounded-lg border border-amber-200 bg-amber-50 p-2"
                        data-testid="remote-host-key-first-trust"
                      >
                        <div className="text-[10px] font-semibold text-amber-950">
                          {t("remoteHostKeyObserved")}
                        </div>
                        <code className="block break-all text-[10px] text-amber-900">
                          {observed.host_key_sha256}
                        </code>
                        <button
                          type="button"
                          data-testid="remote-host-key-trust-btn"
                          className="rounded-lg bg-amber-800 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-900"
                          onClick={() =>
                            setTargetForm((p) => ({
                              ...p,
                              host_key_sha256: observed.host_key_sha256 ?? "",
                            }))
                          }
                        >
                          {t("remoteHostKeyTrustConfirm")}
                        </button>
                      </div>
                    );
                  })()}
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-600">{t("remoteTargetPasswordLabel")}</span>
                  <input
                    type="password"
                    value={targetForm.ssh_password}
                    onChange={(e) => setTargetForm((p) => ({ ...p, ssh_password: e.target.value }))}
                    autoComplete="new-password"
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1 md:col-span-2">
                  <span className="text-[11px] text-slate-600">{t("remoteTargetPrivkeyLabel")}</span>
                  <textarea
                    rows={2}
                    value={targetForm.ssh_privkey}
                    onChange={(e) => setTargetForm((p) => ({ ...p, ssh_privkey: e.target.value }))}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px]"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-600">{t("remoteTargetPassphraseLabel")}</span>
                  <input
                    type="password"
                    value={targetForm.ssh_passphrase}
                    onChange={(e) => setTargetForm((p) => ({ ...p, ssh_passphrase: e.target.value }))}
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
                  />
                </label>
              </>
            ) : (
              <>
                <label className="space-y-1 md:col-span-2">
                  <span className="text-[11px] text-slate-600">{t("remoteTargetPanelBaseLabel")}</span>
                  <input
                    value={targetForm.panel_api_base}
                    onChange={(e) => setTargetForm((p) => ({ ...p, panel_api_base: e.target.value }))}
                    placeholder="https://panel.example.com:8443"
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-600">{t("remoteTargetPanelTokenLabel")}</span>
                  <input
                    type="password"
                    value={targetForm.panel_api_token}
                    onChange={(e) => setTargetForm((p) => ({ ...p, panel_api_token: e.target.value }))}
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-[11px] text-slate-600">{t("remoteTargetPanelEpLabel")}</span>
                  <input
                    value={targetForm.panel_endpoint_id}
                    onChange={(e) => setTargetForm((p) => ({ ...p, panel_endpoint_id: e.target.value }))}
                    placeholder="1"
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
                  />
                </label>
                <label className="flex items-center gap-2 self-end pb-1.5 text-[11px] text-slate-700 md:col-span-2">
                  <input
                    type="checkbox"
                    checked={targetForm.panel_tls_insecure}
                    onChange={(e) =>
                      setTargetForm((p) => ({ ...p, panel_tls_insecure: e.target.checked }))
                    }
                  />
                  {t("remoteTargetPanelTlsInsecureLabel")}
                </label>
              </>
            )}

            <div className="flex flex-col items-end gap-1 md:col-span-3">
              <p className="w-full text-[10px] text-slate-500">{t("remoteTargetVaultOnlyNote")}</p>
              <button
                type="button"
                disabled={!canSaveTarget}
                onClick={openSaveTargetConfirm}
                data-testid="remote-target-save"
                className="rounded-lg bg-indigo-600 px-3.5 py-1.5 font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
              >
                {t("remoteTargetSaveBtn")}
              </button>
            </div>
          </div>
        )}

        {targets.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-200 bg-white px-3 py-2.5 text-slate-500">
            {t("remoteTargetsEmpty")}
          </p>
        ) : (
          <div className="grid gap-2 md:grid-cols-2" data-testid="remote-targets-list">
            {targets.map((tgt) => {
              const hasCred = Boolean(
                tgt.ssh?.has_privkey || tgt.ssh?.has_password || tgt.panel?.has_api_token
              );
              const pinned = Boolean(tgt.ssh?.host_key_sha256);
              const associated = isTargetAssociatedToProject(tgt.target_id, associatedTargetIds);
              return (
                <div
                  key={tgt.target_id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3 py-2"
                  data-testid={`remote-target-card-${tgt.target_id}`}
                  data-associated={associated ? "yes" : "no"}
                  data-host-key-pinned={pinned ? "yes" : "no"}
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-slate-900">{tgt.target_id}</span>
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                          tgt.env_tier === "production"
                            ? "bg-rose-100 text-rose-800"
                            : "bg-sky-100 text-sky-800"
                        }`}
                      >
                        {tgt.env_tier}
                      </span>
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                        {tgt.connection_kind}
                      </span>
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-medium ${
                          hasCred
                            ? "bg-emerald-100 text-emerald-800"
                            : "bg-amber-100 text-amber-800"
                        }`}
                      >
                        {hasCred ? t("remoteVaultReadyBadge") : t("remoteVaultMissingBadge")}
                      </span>
                      {tgt.connection_kind === "ssh" ? (
                        <span
                          className={`rounded-full px-1.5 py-0.5 text-[10px] font-medium ${
                            pinned
                              ? "bg-emerald-100 text-emerald-800"
                              : "bg-amber-100 text-amber-800"
                          }`}
                        >
                          {pinned ? t("remoteHostKeyPinnedBadge") : t("remoteHostKeyMissingBadge")}
                        </span>
                      ) : null}
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-medium ${
                          associated
                            ? "bg-indigo-100 text-indigo-800"
                            : "bg-slate-100 text-slate-600"
                        }`}
                      >
                        {associated
                          ? t("remoteTargetAssociatedBadge")
                          : t("remoteTargetUnassociatedBadge")}
                      </span>
                    </div>
                    <div className="truncate font-mono text-[11px] text-slate-500">
                      {tgt.host}:{tgt.port}
                      {tgt.mesh_ip ? ` · mesh ${tgt.mesh_ip}` : ""}
                      {tgt.ssh?.host_key_sha256 ? ` · ${tgt.ssh.host_key_sha256.slice(0, 18)}...` : ""}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    {!associated && projectDir.trim() ? (
                      <button
                        type="button"
                        onClick={() => associateTargetToProject(tgt.target_id)}
                        data-testid={`remote-target-associate-${tgt.target_id}`}
                        className="rounded-lg border border-indigo-200 bg-indigo-50 px-2 py-1 text-[10px] font-semibold text-indigo-800 hover:bg-indigo-100"
                        title={t("remoteTargetAssociateBtn")}
                      >
                        {t("remoteTargetAssociateBtn")}
                      </button>
                    ) : null}
                    {associated && projectDir.trim() ? (
                      <button
                        type="button"
                        onClick={() => unassociateTargetFromProject(tgt.target_id)}
                        data-testid={`remote-target-unassociate-${tgt.target_id}`}
                        className="rounded-lg border border-slate-200 bg-white px-2 py-1 text-[10px] font-semibold text-slate-700 hover:bg-slate-50"
                        title={t("assocMapUnassociateBtn")}
                      >
                        {t("assocMapUnassociateBtn")}
                      </button>
                    ) : null}
                    <button
                      type="button"
                      onClick={() =>
                        setPendingL3({
                          kind: "target_remove",
                          title: t("remoteTargetRemoveConfirmTitle"),
                          description: t("remoteTargetRemoveConfirmDesc"),
                          targetSummary: `${tgt.target_id} (${tgt.host})`,
                          danger: true,
                          targetId: tgt.target_id,
                        })
                      }
                      className="rounded-lg border border-slate-200 p-1.5 text-slate-500 hover:border-rose-200 hover:bg-rose-50 hover:text-rose-700"
                      title={t("remoteTargetRemoveBtn")}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Row 2: Deployment Profile, Staging Lease Guard & Bindings */}
      <div className="space-y-3 rounded-xl border border-slate-200 p-3.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 font-semibold text-slate-900">
            <GitBranch className="h-4 w-4 text-indigo-600" />
            {t("remotePlanTitle", { rev: planReport?.revision ?? 1 })}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {["staging", "production"].map((presetName) => (
              <button
                key={presetName}
                type="button"
                onClick={() => handleSelectProfile(presetName)}
                className={`rounded-lg px-2.5 py-1 text-[11px] font-medium ${
                  selectedProfileName === presetName
                    ? "bg-slate-900 text-white"
                    : "border border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                }`}
              >
                {presetName}
              </button>
            ))}
          </div>
        </div>

        <div className="grid gap-2 md:grid-cols-4">
          <label className="space-y-1">
            <span className="text-[11px] text-slate-600">{t("remotePlanProfileLabel")}</span>
            <input
              value={draftProfile.profile_name}
              onChange={(e) => {
                setSelectedProfileName(e.target.value);
                setDraftProfile((p) => ({ ...p, profile_name: e.target.value }));
              }}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[11px] text-slate-600">{t("remoteTargetTierLabel")}</span>
            <select
              value={draftProfile.env_tier}
              onChange={(e) => setDraftProfile((p) => ({ ...p, env_tier: e.target.value }))}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
            >
              <option value="staging">{t("remoteTierStaging")}</option>
              <option value="production">{t("remoteTierProduction")}</option>
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[11px] text-slate-600">{t("remotePlanStrategyLabel")}</span>
            <select
              value={draftProfile.strategy}
              onChange={(e) => setDraftProfile((p) => ({ ...p, strategy: e.target.value }))}
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
            >
              {STRATEGY_OPTIONS.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="text-[11px] text-slate-600">{t("remotePlanDomainLabel")}</span>
            <input
              value={draftProfile.domain ?? ""}
              onChange={(e) =>
                setDraftProfile((p) => ({ ...p, domain: e.target.value.trim() || null }))
              }
              placeholder="app.example.com"
              className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
            />
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-700">
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={draftProfile.preserve_volumes}
              onChange={(e) =>
                setDraftProfile((p) => ({ ...p, preserve_volumes: e.target.checked }))
              }
            />
            {t("remotePreserveVolumesLabel")}
          </label>
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={draftProfile.preserve_remote_env}
              onChange={(e) =>
                setDraftProfile((p) => ({ ...p, preserve_remote_env: e.target.checked }))
              }
            />
            {t("remotePreserveEnvLabel")}
          </label>
          <label className="flex items-center gap-1.5">
            <span>{t("remotePlanTlsLabel")}:</span>
            <select
              value={draftProfile.tls_mode}
              onChange={(e) => setDraftProfile((p) => ({ ...p, tls_mode: e.target.value }))}
              className="rounded border border-slate-200 px-2 py-0.5 text-[11px]"
            >
              <option value="caddy_auto">caddy_auto</option>
              <option value="caddy_internal">caddy_internal</option>
              <option value="panel_managed">panel_managed</option>
              <option value="disabled">disabled</option>
            </select>
          </label>
        </div>

        {/* Service-Node Topology Bindings */}
        <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50/70 p-2.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-700">{t("remoteBindingsTitle")}</span>
            <button
              type="button"
              onClick={addBindingRow}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] font-medium hover:bg-slate-100"
            >
              <Plus className="h-3 w-3" /> {t("remoteBindingAddBtn")}
            </button>
          </div>
          {draftProfile.bindings.length === 0 ? (
            <p className="text-[11px] text-slate-500">{t("remoteBindingEmpty")}</p>
          ) : (
            <div className="space-y-2">
              {draftProfile.bindings.map((b, idx) => (
                <div
                  key={idx}
                  className="grid gap-2 rounded-lg border border-slate-200 bg-white p-2.5 md:grid-cols-6"
                >
                  <label className="space-y-0.5">
                    <span className="text-[10px] text-slate-500">{t("remoteBindingServiceLabel")}</span>
                    <input
                      value={b.service_id}
                      onChange={(e) => updateBindingField(idx, { service_id: e.target.value })}
                      className="w-full rounded border border-slate-200 px-2 py-1 text-[11px]"
                    />
                  </label>
                  <label className="space-y-0.5">
                    <span className="text-[10px] text-slate-500">{t("remoteBindingTargetLabel")}</span>
                    <select
                      value={b.target_id}
                      onChange={(e) => updateBindingField(idx, { target_id: e.target.value })}
                      className="w-full rounded border border-slate-200 px-2 py-1 text-[11px]"
                    >
                      <option value="">--</option>
                      {targets.map((tg) => (
                        <option key={tg.target_id} value={tg.target_id}>
                          {tg.target_id} ({tg.env_tier})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-0.5">
                    <span className="text-[10px] text-slate-500">{t("remoteBindingModeLabel")}</span>
                    <select
                      value={b.runtime_mode}
                      onChange={(e) => updateBindingField(idx, { runtime_mode: e.target.value })}
                      className="w-full rounded border border-slate-200 px-2 py-1 text-[11px]"
                    >
                      {RUNTIME_MODE_OPTIONS.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="space-y-0.5">
                    <span className="text-[10px] text-slate-500">{t("remoteBindingExposeLabel")}</span>
                    <select
                      value={b.expose_policy}
                      onChange={(e) => updateBindingField(idx, { expose_policy: e.target.value })}
                      className="w-full rounded border border-slate-200 px-2 py-1 text-[11px]"
                    >
                      <option value="private_mesh_only">private_mesh_only</option>
                      <option value="public_tls">public_tls</option>
                    </select>
                  </label>
                  <label className="space-y-0.5">
                    <span className="text-[10px] text-slate-500">{t("remoteBindingDependsLabel")}</span>
                    <input
                      value={(b.depends_on ?? []).join(",")}
                      onChange={(e) =>
                        updateBindingField(idx, {
                          depends_on: e.target.value
                            .split(",")
                            .map((s) => s.trim())
                            .filter(Boolean),
                        })
                      }
                      placeholder="db,redis"
                      className="w-full rounded border border-slate-200 px-2 py-1 text-[11px]"
                    />
                  </label>
                  <div className="flex items-end justify-end">
                    <button
                      type="button"
                      onClick={() =>
                        setDraftProfile((prev) => ({
                          ...prev,
                          bindings: prev.bindings.filter((_, i) => i !== idx),
                        }))
                      }
                      className="rounded border border-slate-200 px-2 py-1 text-[11px] text-rose-700 hover:bg-rose-50"
                    >
                      {t("remoteBindingRemoveBtn")}
                    </button>
                  </div>
                  <label className="space-y-0.5 md:col-span-6">
                    <span className="text-[10px] text-slate-500">{t("remoteBindingEnvMapLabel")}</span>
                    <input
                      value={(envMapDrafts[idx] ?? "").replace(/\n/g, " ; ")}
                      onChange={(e) =>
                        setEnvMapDrafts((prev) => ({
                          ...prev,
                          [idx]: e.target.value.replace(/\s*;\s*/g, "\n"),
                        }))
                      }
                      placeholder="DATABASE_URL=postgres://app:pw@{{endpoint:db}}:5432/app"
                      className="w-full rounded border border-slate-200 px-2 py-1 font-mono text-[10px]"
                    />
                  </label>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!projectDir.trim() || !draftProfile.profile_name.trim()}
              onClick={() => {
                const built = buildFinalProfileForSave();
                setPendingL3({
                  kind: "plan_apply",
                  title: t("remotePlanSaveBtn"),
                  description: t("remoteProposalConfirmDesc"),
                  targetSummary: `${built.profile_name} · ${built.env_tier} · ${built.strategy} (${built.bindings.length} bindings)`,
                  profile: built,
                });
              }}
              className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {t("remotePlanSaveBtn")}
            </button>
            <button
              type="button"
              data-testid="remote-plan-propose-btn"
              disabled={!projectDir.trim() || !draftProfile.profile_name.trim()}
              onClick={() => {
                void (async () => {
                  const built = buildFinalProfileForSave();
                  const summary =
                    window.prompt(t("remotePlanProposeSummaryPlaceholder"))?.trim() ||
                    `UI propose ${built.profile_name}`;
                  const res = await dispatch(projectDir, {
                    command: "remote_plan_propose",
                    params: {
                      expected_revision: planReport?.revision ?? null,
                      summary_plain: summary,
                      plan_profile: built,
                    },
                  });
                  if (res.ok) {
                    setStatusError(null);
                    setStatusNote(t("remotePlanProposeOk"));
                    await refreshAll();
                  } else {
                    setStatusError(
                      t("remotePlanProposeFail", {
                        message: res.error?.message ?? "",
                      })
                    );
                  }
                })();
              }}
              className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs font-semibold text-amber-900 hover:bg-amber-100 disabled:opacity-50"
            >
              {t("remotePlanProposeBtn")}
            </button>
          </div>

          {/* Staging Lease & Production Strict Lock Bar (T12/A04 Owner UI) */}
          <StagingLeaseBar
            mode={leaseUi.mode}
            selectedProfileName={selectedProfileName}
            lease={leaseUi.lease}
            canGrant={canGrantLease}
            onGrant={() =>
              setPendingL3({
                kind: "lease_grant",
                title: t("remoteLeaseGrantConfirmTitle"),
                description: t("remoteLeaseGrantConfirmDesc"),
                targetSummary: `${selectedProfileName} (staging · ${STAGING_LEASE_DEFAULT_TTL_MINUTES}m)`,
                profileName: selectedProfileName,
              })
            }
            onRevoke={() =>
              setPendingL3({
                kind: "lease_revoke",
                title: t("remoteLeaseRevokeConfirmTitle"),
                description: t("remoteLeaseRevokeConfirmDesc"),
                targetSummary: leaseUi.lease?.lease_id ?? activeLease?.lease_id ?? "",
                danger: true,
                leaseId: leaseUi.lease?.lease_id ?? activeLease?.lease_id ?? null,
              })
            }
          />
        </div>
      </div>

      {/* Row 3: AI Agent Pending Proposals */}
      {(planReport?.pending_proposals?.length ?? 0) > 0 && (
        <div className="space-y-2 rounded-xl border border-amber-200 bg-amber-50/50 p-3.5 text-xs">
          <div className="font-semibold text-amber-900">
            {t("remoteProposalsTitle")} ({planReport?.pending_proposals.length})
          </div>
          {planReport?.pending_proposals.map((prop) => (
            <div
              key={prop.proposal_id}
              className="space-y-2 rounded-lg border border-amber-200 bg-white p-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono font-semibold text-slate-900">{prop.proposal_id}</span>{" "}
                  <span className="text-slate-500">· rev.{prop.base_revision} · {prop.profile_name}</span>
                  <div className="mt-0.5 text-slate-700">{prop.summary_plain}</div>
                </div>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => void handlePreviewProposalDiff(prop.proposal_id)}
                    className="rounded border border-slate-200 px-2.5 py-1 text-[11px] font-medium hover:bg-slate-50"
                  >
                    {t("remoteProposalPreviewDiffBtn")}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setPendingL3({
                        kind: "plan_apply",
                        title: t("remoteProposalConfirmTitle"),
                        description: t("remoteProposalConfirmDesc"),
                        targetSummary: `${prop.proposal_id} · ${prop.profile_name} (${prop.summary_plain})`,
                        diffLines: prop.diff_lines,
                        proposalId: prop.proposal_id,
                      })
                    }
                    className="rounded bg-amber-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-amber-700"
                  >
                    {t("remoteProposalApproveBtn")}
                  </button>
                </div>
              </div>
              <pre className="rounded bg-slate-900 p-2 font-mono text-[10px] text-slate-100">
                {prop.diff_lines.join("\n")}
              </pre>
            </div>
          ))}
        </div>
      )}

      {/* Row 4: Probe Report & DAG Waves */}
      {probeReport && (
        <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-800">{t("remoteProbeReportTitle")}</span>
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                probeReport.healthy
                  ? "bg-emerald-100 text-emerald-800"
                  : "bg-rose-100 text-rose-800"
              }`}
            >
              {probeReport.healthy ? t("remoteProbeHealthyBadge") : t("remoteProbeUnhealthyBadge")}
            </span>
          </div>
          {probeReport.dag_waves.length > 0 && (
            <div className="font-mono text-[11px] text-slate-700">
              {t("remoteDagWavesLabel")}:{" "}
              {probeReport.dag_waves.map((w, i) => `W${i + 1}[${w.join(",")}]`).join(" -> ")}
            </div>
          )}
          {probeReport.topology_warnings.map((w, i) => (
            <div key={i} className="rounded bg-amber-100 px-2.5 py-1 text-[11px] text-amber-900">
              {w}
            </div>
          ))}
          <div className="grid gap-2 md:grid-cols-2">
            {probeReport.nodes.map((n) => (
              <div key={n.target_id} className="rounded-lg border border-slate-200 bg-white p-2.5">
                <div className="flex items-center justify-between font-semibold">
                  <span>{n.target_id}</span>
                  <span className={n.reachable ? "text-emerald-700" : "text-rose-700"}>
                    {n.reachable ? "OK" : n.error_code ?? "ERR"}
                  </span>
                </div>
                <div className="mt-1 font-mono text-[10px] text-slate-600">
                  {n.os ?? "?"}/{n.arch ?? "?"} · Docker:{n.docker_installed ? "1" : "0"} · Caddy:
                  {n.caddy_installed ? "1" : "0"}
                  {n.tailscale_ip ? ` · ts:${n.tailscale_ip}` : ""}
                  {n.panel_version ? ` · ${n.panel_version}` : ""}
                </div>
                {n.error_message && (
                  <div className="mt-1 text-[10px] text-rose-700">{n.error_message}</div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Row 5: Execute Deploy / Rollback + Redacted Logs */}
      <div className="grid gap-3 md:grid-cols-2">
        <div className="space-y-2 rounded-xl border border-slate-200 p-3.5 text-xs">
          <div className="font-semibold text-slate-900">{t("remoteDeployTitle")}</div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={deployVersion}
              onChange={(e) => setDeployVersion(e.target.value)}
              placeholder={t("remoteDeployVersionLabel")}
              className="w-28 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
            />
            <button
              type="button"
              disabled={deployBusy || !projectDir.trim()}
              onClick={() =>
                setPendingL3({
                  kind: "deploy",
                  title: t("remoteDeployConfirmTitle"),
                  description: t("remoteDeployConfirmDesc"),
                  targetSummary: `${selectedProfileName} (${draftProfile.env_tier}) · v${deployVersion}`,
                  danger: isProdProfile,
                  profileName: selectedProfileName,
                  version: deployVersion.trim() || "1.0.0",
                })
              }
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-semibold text-white disabled:opacity-50 ${
                isProdProfile
                  ? "bg-rose-600 hover:bg-rose-700"
                  : "bg-indigo-600 hover:bg-indigo-700"
              }`}
            >
              <Rocket className="h-3.5 w-3.5" />
              {deployBusy ? t("remoteDeployingBtn") : t("remoteDeployBtn")}
            </button>
            <button
              type="button"
              disabled={deployBusy || !projectDir.trim()}
              onClick={() =>
                setPendingL3({
                  kind: "rollback",
                  title: t("remoteRollbackConfirmTitle"),
                  description: t("remoteRollbackConfirmDesc"),
                  targetSummary: `${selectedProfileName} · ${logServiceId || "all"}`,
                  danger: true,
                  profileName: selectedProfileName,
                })
              }
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {t("remoteRollbackBtn")}
            </button>
          </div>
          {deployReport && (
            <div className="space-y-1 rounded-lg bg-slate-900 p-2.5 font-mono text-[10px] text-slate-100">
              <div>{deployReport.summary}</div>
              {deployReport.steps.map((s, i) => (
                <div key={i}>
                  [W{s.wave + 1}] {s.service_id}@{s.target_id} ({s.driver_used}) {"->"} {s.status}{" "}
                  {s.endpoint_resolved ?? ""}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-2 rounded-xl border border-slate-200 p-3.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1 font-semibold text-slate-900">
              <Terminal className="h-3.5 w-3.5" />
              {t("remoteLogsTitle")}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={logServiceId}
              onChange={(e) => setLogServiceId(e.target.value)}
              placeholder={t("remoteBindingServiceLabel")}
              className="w-28 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
            />
            <input
              value={logTail}
              onChange={(e) => setLogTail(e.target.value)}
              placeholder={t("remoteLogsTailLabel")}
              className="w-16 rounded-lg border border-slate-200 px-2 py-1.5 text-xs"
            />
            <button
              type="button"
              disabled={logsBusy || !logServiceId.trim() || !projectDir.trim()}
              onClick={() => void handleFetchLogs()}
              className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              {t("remoteLogsFetchBtn")}
            </button>
          </div>
          <pre className="max-h-36 overflow-auto rounded-lg bg-slate-900 p-2.5 font-mono text-[10px] text-slate-200">
            {logsReport && logsReport.lines.length > 0
              ? logsReport.lines.join("\n")
              : t("remoteLogsEmpty")}
          </pre>
        </div>
      </div>

      <ConfirmL3Modal
        open={pendingL3 !== null}
        title={pendingL3?.title ?? ""}
        description={pendingL3?.description ?? ""}
        targetSummary={pendingL3?.targetSummary}
        danger={pendingL3 && "danger" in pendingL3 ? pendingL3.danger : false}
        busy={l3Busy}
        onCancel={() => setPendingL3(null)}
        onConfirm={() => void executePendingL3()}
      >
        {pendingL3 && "diffLines" in pendingL3 && pendingL3.diffLines?.length ? (
          <pre className="max-h-40 overflow-auto rounded-lg bg-slate-900 p-2.5 font-mono text-[10px] text-slate-100">
            {pendingL3.diffLines.join("\n")}
          </pre>
        ) : null}
      </ConfirmL3Modal>
    </section>
  );
}

/** Phase 3 MVP: org Staging targets catalog + temporary P2P service expose ticket helper. */
function OrgStagingP2pBlock({
  onNote,
  onError,
}: {
  onNote: (msg: string) => void;
  onError: (msg: string) => void;
}) {
  const [orgId, setOrgId] = useState(() => {
    try {
      return window.localStorage.getItem("wpmmcc.current_org_id")?.trim() ?? "";
    } catch {
      return "";
    }
  });
  const [sharedProjectId, setSharedProjectId] = useState("");
  const [serviceName, setServiceName] = useState("web");

  const { t } = useI18n();

  const mintExpose = async () => {
    if (!orgId.trim() || !sharedProjectId.trim() || !serviceName.trim()) {
      onError(t("orgP2pNeedFields"));
      return;
    }
    try {
      const res = await dispatch(null, {
        command: "cloud_org_p2p_expose",
        params: {
          org_id: orgId.trim(),
          shared_project_id: sharedProjectId.trim(),
          service_name: serviceName.trim(),
          expires_in_hours: 2,
        },
      } as never);
      if (!res.ok) {
        onError(res.error?.message ?? t("orgP2pExposeFailed"));
        return;
      }
      const data = res.data as { expose_ticket_id?: string; expires_at?: string } | null;
      onNote(
        t("orgP2pTicketMinted", {
          id: data?.expose_ticket_id ?? "",
          expires: data?.expires_at ?? t("orgP2pAbout2h"),
        }),
      );
    } catch (e) {
      onError(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div
      className="space-y-2 rounded-xl border border-dashed border-slate-200 bg-slate-50/80 p-3 text-xs"
      data-testid="org-staging-p2p-block"
    >
      <p className="font-semibold text-slate-800">{t("orgP2pTitle")}</p>
      <p className="text-[11px] text-slate-500">{t("orgP2pDesc")}</p>
      <div className="flex flex-wrap gap-2">
        <input
          value={orgId}
          onChange={(e) => setOrgId(e.target.value)}
          placeholder="org_id"
          className="w-36 rounded-lg border border-slate-200 bg-white px-2 py-1.5 font-mono"
        />
        <input
          value={sharedProjectId}
          onChange={(e) => setSharedProjectId(e.target.value)}
          placeholder="shared_project_id"
          className="min-w-[10rem] flex-1 rounded-lg border border-slate-200 bg-white px-2 py-1.5 font-mono"
        />
        <input
          value={serviceName}
          onChange={(e) => setServiceName(e.target.value)}
          placeholder="service"
          className="w-24 rounded-lg border border-slate-200 bg-white px-2 py-1.5"
        />
        <button
          type="button"
          onClick={() => void mintExpose()}
          className="rounded-lg border border-slate-900 px-3 py-1.5 font-semibold text-slate-900 hover:bg-white"
        >
          {t("orgP2pMintBtn")}
        </button>
      </div>
    </div>
  );
}
