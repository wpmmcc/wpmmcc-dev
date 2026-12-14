import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  Cloud,
  ExternalLink,
  Inbox,
  KeyRound,
  Layers,
  Lock,
  LogOut,
  Mail,
  Network,
  Package,
  RefreshCw,
  Send,
  Settings2,
  ShieldCheck,
  UserCheck,
  UserPlus,
  X,
} from "lucide-react";
import type { DynamicCommandResponse_Serialize } from "../bindings";
import {
  OFFICIAL_CLOUD_API_BASE_URL,
  OFFICIAL_WEB_PORTAL_URL,
  dispatch,
  dispatchP2pNetPush,
  isOfficialCloudApiUrl,
  openExternalUrl,
  parseDeeplinkAuth,
  startDesktopCloudAuth,
  type AdvisoryWarning,
  type AssistApprovalDto,
  type CloudInvitationItemDto,
  type CloudP2pSyncReportDto,
  type CloudSessionInfoDto,
  type CloudSharedProjectItemDto,
  type P2pEnvCheckReportDto,
  type P2pIdentityDto,
  type P2pInboxItemDto,
  type P2pSyncInboxResponseDto,
  type ProfileRuntimeInfo,
  type SyncApplyReportDto,
  type SyncDiffReportDto,
  type SyncPackReportDto,
} from "../services/bridge";
import type { ProjectViewId } from "../shell/navigation";
import { groupP2pDiffEntries } from "../utils/capabilityCompat";
import { useI18n, type TranslateFn } from "../i18n";
import { joinOsPath } from "../utils/paths";
import ConfirmL3Modal from "./ConfirmL3Modal";

export type CollabSection =
  | "account"
  | "identity"
  | "localBundle"
  | "assist"
  | "netSync";

interface Props {
  projectDir: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onProjectsChanged: () => void;
  sections?: readonly CollabSection[];
  onNavigateProjectView?: (view: ProjectViewId) => void;
}

interface PendingL3Action {
  title: string;
  description: string;
  targetSummary?: string;
  danger?: boolean;
  onConfirm: () => Promise<void>;
}

function parseWarningList(raw: unknown): AdvisoryWarning[] {
  if (!Array.isArray(raw)) return [];
  const out: AdvisoryWarning[] = [];
  for (const item of raw) {
    if (typeof item === "string" && item.trim()) {
      out.push({
        code: item.includes("P2P_E2EE_KEY_ROTATION_REQUIRED")
          ? "P2P_E2EE_KEY_ROTATION_REQUIRED"
          : "P2P_ADVISORY",
        message: item.trim(),
      });
    } else if (item && typeof item === "object") {
      const rec = item as { code?: unknown; message?: unknown };
      const code =
        typeof rec.code === "string" && rec.code.trim()
          ? rec.code.trim()
          : "P2P_ADVISORY";
      const message =
        typeof rec.message === "string" && rec.message.trim()
          ? rec.message.trim()
          : "";
      if (message) {
        out.push({ code, message });
      }
    }
  }
  return out;
}

function extractP2pAdvisories(
  res: DynamicCommandResponse_Serialize,
  t: TranslateFn
): AdvisoryWarning[] {
  const combined: AdvisoryWarning[] = [];
  combined.push(...parseWarningList(res.advisory_warnings));
  const rawRes = res as unknown as { warnings?: unknown };
  combined.push(...parseWarningList(rawRes.warnings));

  if (res.data && typeof res.data === "object") {
    const dataRec = res.data as Record<string, unknown>;
    combined.push(...parseWarningList(dataRec.advisory_warnings));
    combined.push(...parseWarningList(dataRec.warnings));
    if (
      dataRec.key_rotation_required === true &&
      !combined.some((w) => w.code === "P2P_E2EE_KEY_ROTATION_REQUIRED")
    ) {
      const epochSuffix =
        typeof dataRec.key_epoch === "number"
          ? ` (key_epoch=${dataRec.key_epoch})`
          : "";
      combined.push({
        code: "P2P_E2EE_KEY_ROTATION_REQUIRED",
        message: t("p2pKeyRotationAutoMsg", { suffix: epochSuffix }),
      });
    }
  }

  const seen = new Set<string>();
  return combined.filter((w) => {
    const k = `${w.code}::${w.message}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function DiffGroupedBuckets({
  diff,
  t,
}: {
  diff: SyncDiffReportDto;
  t: TranslateFn;
}) {
  const entries = Array.isArray(diff.entries) ? diff.entries : [];
  if (entries.length === 0) return null;
  const grouped = groupP2pDiffEntries(entries);
  const buckets = [
    { key: "code", label: t("p2pDiffBucketCode", { count: grouped.code.length }), items: grouped.code },
    { key: "env", label: t("p2pDiffBucketEnv", { count: grouped.env.length }), items: grouped.env },
    { key: "specs", label: t("p2pDiffBucketSpecs", { count: grouped.specs.length }), items: grouped.specs },
  ].filter((b) => b.items.length > 0);

  return (
    <div data-testid="p2p-diff-grouped-buckets" className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-3">
      {buckets.map((bucket) => (
        <div
          key={bucket.key}
          className="rounded-lg border border-amber-200/80 bg-white/80 p-2 text-[10px] text-slate-800"
        >
          <div className="mb-1 flex items-center gap-1 font-semibold text-amber-950">
            <Layers className="h-3 w-3 shrink-0 text-amber-700" />
            <span>{bucket.label}</span>
          </div>
          <ul className="space-y-0.5 font-mono">
            {bucket.items.slice(0, 6).map((item) => {
              const actionBadge = item.conflict
                ? t("p2pDiffActionConflict")
                : item.action === "added" || item.action === "add"
                  ? t("p2pDiffActionAdd")
                  : item.action === "deleted" || item.action === "delete"
                    ? t("p2pDiffActionDelete")
                    : t("p2pDiffActionModify");
              return (
                <li key={`${item.action}:${item.path}`} className="flex items-center justify-between gap-1 truncate">
                  <span className="truncate" title={item.path}>
                    {item.path}
                  </span>
                  <span
                    className={`shrink-0 rounded px-1 py-0.2 text-[9px] font-sans font-semibold ${
                      item.conflict ? "bg-rose-100 text-rose-800" : "bg-slate-100 text-slate-700"
                    }`}
                  >
                    {actionBadge}
                  </span>
                </li>
              );
            })}
            {bucket.items.length > 6 && (
              <li className="text-slate-500">+{bucket.items.length - 6}</li>
            )}
          </ul>
        </div>
      ))}
    </div>
  );
}

export default function CloudCollabTab({
  projectDir,
  refreshToken,
  profileInfo,
  onProjectsChanged,
  sections,
  onNavigateProjectView,
}: Props) {
  const { t } = useI18n();
  const activeProjectRef = useRef(projectDir);
  const envCheckSeqRef = useRef(0);
  const show = (sec: CollabSection) => !sections || sections.includes(sec);
  const showAccount = show("account");
  const showIdentity = show("identity");
  const showLocalBundle = show("localBundle");
  const showAssist = show("assist");
  const showNetSync = show("netSync");
  const [session, setSession] = useState<CloudSessionInfoDto | null>(null);
  const [identity, setIdentity] = useState<P2pIdentityDto | null>(null);
  const [envCheck, setEnvCheck] = useState<P2pEnvCheckReportDto | null>(null);
  const [envCheckBusy, setEnvCheckBusy] = useState(false);
  const [envPrepareBusy, setEnvPrepareBusy] = useState(false);
  const [envPrepareNotice, setEnvPrepareNotice] = useState<string | null>(null);

  useEffect(() => {
    activeProjectRef.current = projectDir;
    setEnvCheck(null);
    setEnvPrepareNotice(null);
  }, [projectDir]);

  // Cloud login form + PKCE Loopback + Manual Exchange Code / DeepLink
  const [allowCustomApiUrl, setAllowCustomApiUrl] = useState(false);
  const [apiUrl, setApiUrl] = useState(OFFICIAL_CLOUD_API_BASE_URL);
  const [webPortalUrl, setWebPortalUrl] = useState(OFFICIAL_WEB_PORTAL_URL);
  const [pkceBusy, setPkceBusy] = useState(false);
  const [deeplinkInput, setDeeplinkInput] = useState("");
  const [cloudFeedback, setCloudFeedback] = useState<string | null>(null);

  // K29: Shared project invitations (invite + inbox)
  const [invitations, setInvitations] = useState<CloudInvitationItemDto[]>([]);
  const [invitationsBusy, setInvitationsBusy] = useState(false);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"collaborator" | "viewer">("collaborator");
  const [inviteFeedback, setInviteFeedback] = useState<string | null>(null);

  // P2P local pack mode (F03 extended: incremental vs full) & L3 safe apply
  const [bundlePath, setBundlePath] = useState(() =>
    joinOsPath(profileInfo?.data_dir ?? "~/.wpmmcc-dev", "wpmmcc-sync-bundle.tar.zst")
  );
  const [useBaselinePack, setUseBaselinePack] = useState(true);
  const [packReport, setPackReport] = useState<SyncPackReportDto | null>(null);
  const [diffReport, setDiffReport] = useState<SyncDiffReportDto | null>(null);
  const [applyReport, setApplyReport] = useState<SyncApplyReportDto | null>(null);
  const [p2pFeedback, setP2pFeedback] = useState<string | null>(null);
  const [pendingL3, setPendingL3] = useState<PendingL3Action | null>(null);
  const [l3Busy, setL3Busy] = useState(false);

  useEffect(() => {
    if (!profileInfo) return;
    setBundlePath((prev) =>
      prev.startsWith("~/.wpmmcc-dev")
        ? joinOsPath(profileInfo.data_dir, "wpmmcc-sync-bundle.tar.zst")
        : prev
    );
  }, [profileInfo]);

  // Live Assist L3 approval queue
  const [peerNode, setPeerNode] = useState("nd_helper_01");
  const [assistSummary, setAssistSummary] = useState(() => t("p2pAssistDefaultSummary"));
  const [assistCmd, setAssistCmd] = useState("pnpm dev");
  const [latestAssist, setLatestAssist] = useState<AssistApprovalDto | null>(null);

  // Cloud shared projects, Sync Inbox & Real Network P2P / Relay Sync
  const [sharedProjects, setSharedProjects] = useState<CloudSharedProjectItemDto[]>([]);
  const [selectedSharedId, setSelectedSharedId] = useState("");
  const [inboxItems, setInboxItems] = useState<P2pInboxItemDto[]>([]);
  const [inboxDirectAddrs, setInboxDirectAddrs] = useState<string[]>([]);
  const [inboxWarning, setInboxWarning] = useState<string | null>(null);
  const [inboxBusy, setInboxBusy] = useState(false);

  // Expert Mode inputs (isolated from 1-click push so transfer_id is never reused accidentally)
  const [relayUrl, setRelayUrl] = useState("https://relay.wpmmcc.dev");
  const [netE2eeKey, setNetE2eeKey] = useState("");
  const [netDirectAddr, setNetDirectAddr] = useState("");
  const [resumeTransferId, setResumeTransferId] = useState("");
  const [manualTransferId, setManualTransferId] = useState("");
  const [manualTotalChunks, setManualTotalChunks] = useState("1");
  const [manualExpectedBlake3, setManualExpectedBlake3] = useState("");
  const [forceFullPush, setForceFullPush] = useState(false);
  const [netAdvisories, setNetAdvisories] = useState<AdvisoryWarning[]>([]);
  const [netReport, setNetReport] = useState<CloudP2pSyncReportDto | null>(null);
  const [netFeedback, setNetFeedback] = useState<string | null>(null);
  const [netBusy, setNetBusy] = useState(false);

  const loadInvitations = async () => {
    setInvitationsBusy(true);
    try {
      const invRes = await dispatch(null, { command: "cloud_invitation_list" });
      if (
        invRes.ok &&
        invRes.data &&
        typeof invRes.data === "object" &&
        "invitations" in invRes.data
      ) {
        const list = (invRes.data as { invitations: CloudInvitationItemDto[] }).invitations;
        setInvitations(Array.isArray(list) ? list : []);
      }
    } finally {
      setInvitationsBusy(false);
    }
  };

  const loadCloudAndIdentity = async () => {
    const [sesRes, idRes] = await Promise.all([
      dispatch(null, { command: "cloud_session_status" }),
      dispatch(null, { command: "p2p_identity" }),
    ]);
    if (sesRes.ok && sesRes.data) {
      const ses = sesRes.data as CloudSessionInfoDto;
      setSession(ses);
      if (ses.logged_in) {
        const [spRes] = await Promise.all([
          dispatch(null, { command: "cloud_shared_projects_list" }),
          loadInvitations(),
        ]);
        if (spRes.ok && spRes.data && typeof spRes.data === "object" && "shared_projects" in spRes.data) {
          const list = (spRes.data as { shared_projects: CloudSharedProjectItemDto[] }).shared_projects;
          setSharedProjects(list);
          if (list.length > 0 && !selectedSharedId) {
            setSelectedSharedId(list[0].shared_project_id);
          }
        }
      } else {
        setSharedProjects([]);
        setInvitations([]);
      }
    }
    if (idRes.ok && idRes.data) {
      setIdentity(idRes.data as P2pIdentityDto);
    }
  };

  const loadEnvCheck = async (explicitDir?: string) => {
    const targetDir = explicitDir ?? activeProjectRef.current;
    if (!targetDir.trim()) return;
    const seq = ++envCheckSeqRef.current;
    setEnvCheckBusy(true);
    try {
      const res = await dispatch(targetDir, { command: "p2p_env_check" });
      if (seq !== envCheckSeqRef.current || activeProjectRef.current !== targetDir) {
        return;
      }
      if (res.ok && res.data && typeof res.data === "object") {
        setEnvCheck(res.data as P2pEnvCheckReportDto);
      }
    } finally {
      if (seq === envCheckSeqRef.current && activeProjectRef.current === targetDir) {
        setEnvCheckBusy(false);
      }
    }
  };

  const handlePrepareCollabEnv = async () => {
    const targetDir = activeProjectRef.current;
    if (!targetDir.trim()) return;
    setEnvPrepareBusy(true);
    setEnvPrepareNotice(null);
    try {
      const res = await dispatch(targetDir, {
        command: "env_control",
        params: { target_service: "all", action: "prepare", command: null },
      });
      if (res.ok) {
        setEnvPrepareNotice(t("p2pEnvCheckPrepared"));
      } else {
        setEnvPrepareNotice(res.error?.message ?? null);
      }
      await loadEnvCheck(targetDir);
    } finally {
      setEnvPrepareBusy(false);
    }
  };

  useEffect(() => {
    void loadCloudAndIdentity();
    if (showLocalBundle || showNetSync) {
      void loadEnvCheck(projectDir);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshToken, projectDir]);

  const loadSyncInbox = async (sharedIdOverride?: string) => {
    const targetSharedId = (sharedIdOverride ?? selectedSharedId).trim();
    if (!targetSharedId) {
      setInboxItems([]);
      setInboxDirectAddrs([]);
      setInboxWarning(null);
      return;
    }
    setInboxBusy(true);
    try {
      const res = await dispatch(null, {
        command: "p2p_sync_inbox",
        params: {
          shared_project_id: targetSharedId,
          relay_url: relayUrl.trim(),
        },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const payload = res.data as P2pSyncInboxResponseDto;
        setInboxItems(Array.isArray(payload.items) ? payload.items : []);
        setInboxDirectAddrs(Array.isArray(payload.direct_addrs) ? payload.direct_addrs : []);
        setInboxWarning(payload.relay_warning ?? null);
        const advisories = extractP2pAdvisories(res, t);
        if (advisories.length > 0) {
          setNetAdvisories(advisories);
        }
      } else {
        setInboxWarning(res.error?.message ?? t("p2pInboxCheckFailed"));
      }
    } finally {
      setInboxBusy(false);
    }
  };

  useEffect(() => {
    if (!showNetSync) return;
    const targetSharedId = selectedSharedId.trim();
    if (!targetSharedId) {
      setInboxItems([]);
      setInboxDirectAddrs([]);
      setInboxWarning(null);
      return;
    }
    let cancelled = false;
    const isKnownProject = sharedProjects.some(
      (sp) => sp.shared_project_id === targetSharedId
    );
    const run = () => {
      setInboxBusy(true);
      void dispatch(null, {
        command: "p2p_sync_inbox",
        params: {
          shared_project_id: targetSharedId,
          relay_url: relayUrl.trim(),
        },
      }).then((res) => {
        if (cancelled) return;
        if (res.ok && res.data && typeof res.data === "object") {
          const payload = res.data as P2pSyncInboxResponseDto;
          setInboxItems(Array.isArray(payload.items) ? payload.items : []);
          setInboxDirectAddrs(Array.isArray(payload.direct_addrs) ? payload.direct_addrs : []);
          setInboxWarning(payload.relay_warning ?? null);
          const advisories = extractP2pAdvisories(res, t);
          if (advisories.length > 0) {
            setNetAdvisories(advisories);
          }
        } else {
          setInboxWarning(res.error?.message ?? t("p2pInboxCheckFailed"));
        }
        setInboxBusy(false);
      });
    };
    if (isKnownProject) {
      run();
      return () => {
        cancelled = true;
      };
    }
    const timer = window.setTimeout(run, 350);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [selectedSharedId, sharedProjects, showNetSync]);

  const effectiveApiUrl = allowCustomApiUrl
    ? apiUrl.trim() || OFFICIAL_CLOUD_API_BASE_URL
    : OFFICIAL_CLOUD_API_BASE_URL;

  const handleStartBrowserPkceLogin = async () => {
    setPkceBusy(true);
    setCloudFeedback(null);
    try {
      const portalOverride = allowCustomApiUrl && webPortalUrl.trim() ? webPortalUrl.trim() : null;
      const started = await startDesktopCloudAuth(
        effectiveApiUrl,
        allowCustomApiUrl,
        portalOverride
      );
      await openExternalUrl(started.authorize_url);
      setCloudFeedback(t("cloudPkceWaitingHint", { url: started.authorize_url }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? "");
      setCloudFeedback(t("p2pLoginFailed", { message: msg }));
    } finally {
      setPkceBusy(false);
    }
  };

  // Manual exchange-code or pasted deeplink always opens ConfirmL3Modal first.
  // Legacy plaintext token callbacks are rejected — use browser PKCE or one-time codes only.
  const handleDeeplinkLogin = async () => {
    const raw = deeplinkInput.trim();
    if (!raw) {
      setCloudFeedback(t("cloudManualInputInvalid"));
      return;
    }

    const looksLikeDeeplink =
      raw.startsWith("wpmmcc://") || raw.startsWith("wpmmcc-dev://");
    if (looksLikeDeeplink) {
      const parsed = await parseDeeplinkAuth(raw);
      if (!parsed) {
        setCloudFeedback(t("p2pDeeplinkInvalid"));
        return;
      }
      const targetApi = parsed.api_url;
      const isNonOfficial = !isOfficialCloudApiUrl(targetApi);
      const hasCode = Boolean(parsed.code && parsed.code.trim());
      if (!hasCode) {
        setCloudFeedback(t("cloudAuthLegacyTokenWarn"));
        return;
      }
      setPendingL3({
        title: t("cloudAuthConfirmTitle"),
        description: isNonOfficial
          ? t("cloudAuthNonOfficialWarn")
          : t("cloudAuthConfirmDesc"),
        targetSummary: `${t("cloudAuthTargetApiLabel")}: ${targetApi}${
          parsed.email ? ` · ${parsed.email}` : ""
        }`,
        danger: isNonOfficial,
        onConfirm: async () => {
          const res = await dispatch(null, {
            command: "cloud_auth_exchange_code",
            params: {
              api_base_url: targetApi,
              code: (parsed.code ?? "").trim(),
              code_verifier: null,
              device_name: "wpmmcc-desktop",
              allow_custom_api_url: isNonOfficial && allowCustomApiUrl,
            },
          });
          if (res.ok && res.data) {
            const nextSession = res.data as CloudSessionInfoDto;
            setSession(nextSession);
            setDeeplinkInput("");
            setCloudFeedback(
              t("p2pDeeplinkOk", { email: nextSession.email ?? parsed.email ?? targetApi })
            );
            await loadCloudAndIdentity();
          } else {
            setCloudFeedback(t("p2pDeeplinkFailed", { message: res.error?.message ?? "" }));
          }
        },
      });
      return;
    }

    // Plain 60s one-time exchange code entered directly -> confirm target API via ConfirmL3Modal!
    const targetApi = effectiveApiUrl;
    const isNonOfficial = !isOfficialCloudApiUrl(targetApi);
    setPendingL3({
      title: t("cloudAuthConfirmTitle"),
      description: isNonOfficial ? t("cloudAuthNonOfficialWarn") : t("cloudAuthConfirmDesc"),
      targetSummary: `${t("cloudAuthTargetApiLabel")}: ${targetApi} · code=${raw.slice(0, 8)}...`,
      danger: isNonOfficial,
      onConfirm: async () => {
        const res = await dispatch(null, {
          command: "cloud_auth_exchange_code",
          params: {
            api_base_url: targetApi,
            code: raw,
            code_verifier: null,
            device_name: "wpmmcc-desktop",
            allow_custom_api_url: allowCustomApiUrl && isNonOfficial,
          },
        });
        if (res.ok && res.data) {
          const nextSession = res.data as CloudSessionInfoDto;
          setSession(nextSession);
          setDeeplinkInput("");
          setCloudFeedback(
            t("cloudAuthExchangedOk", { email: nextSession.email ?? targetApi })
          );
          await loadCloudAndIdentity();
        } else {
          setCloudFeedback(t("cloudAuthExchangedFailed", { message: res.error?.message ?? "" }));
        }
      },
    });
  };

  const handleLogout = async () => {
    const res = await dispatch(null, { command: "cloud_logout" });
    if (res.ok && res.data) {
      setSession(res.data as CloudSessionInfoDto);
      setSharedProjects([]);
      setInvitations([]);
      const warn = res.advisory_warnings.find(
        (w) => w.code === "CLOUD_LOGOUT_SERVER_UNREACHABLE"
      );
      setCloudFeedback(
        warn
          ? t("cloudLogoutOfflineWarn", { message: warn.message })
          : t("p2pLogoutOk")
      );
    } else {
      setCloudFeedback(res.error?.message ?? t("p2pLoginFailed", { message: "" }));
    }
  };

  // K29: Send consent-based invitation (anti-enumeration)
  const handleSendSharedProjectInvite = () => {
    const projId = selectedSharedId.trim();
    const target = inviteEmail.trim();
    if (!projId || !target) return;
    setPendingL3({
      title: t("cloudInviteConfirmTitle"),
      description: t("cloudInviteConfirmDesc"),
      targetSummary: `${projId} <- ${target} (${inviteRole})`,
      onConfirm: async () => {
        const res = await dispatch(null, {
          command: "cloud_shared_project_invite",
          params: {
            shared_project_id: projId,
            email: target,
            role: inviteRole,
          },
        });
        if (res.ok) {
          setInviteEmail("");
          setInviteFeedback(t("cloudInviteSentOk"));
        } else {
          setInviteFeedback(t("cloudInviteSentFailed", { message: res.error?.message ?? "" }));
        }
      },
    });
  };

  // K29: Accept or decline incoming collaboration invitation
  const handleRespondInvitation = (inv: CloudInvitationItemDto, accept: boolean) => {
    const actionLabel = accept
      ? t("cloudInvitationActionAccept")
      : t("cloudInvitationActionDecline");
    setPendingL3({
      title: accept ? t("cloudInvitationAcceptTitle") : t("cloudInvitationDeclineTitle"),
      description: t("cloudInvitationRespondDesc", {
        action: actionLabel,
        project: inv.project_name || inv.shared_project_id,
      }),
      targetSummary: `${inv.project_name || inv.shared_project_id} · ${inv.inviter_email || inv.inviter_user_id} (${inv.role})`,
      danger: !accept,
      onConfirm: async () => {
        const res = await dispatch(null, {
          command: "cloud_invitation_respond",
          params: {
            invitation_id: inv.invitation_id,
            accept,
          },
        });
        if (res.ok) {
          setInviteFeedback(t("cloudInvitationRespondedOk", { action: actionLabel }));
          await loadCloudAndIdentity();
        } else {
          setInviteFeedback(
            t("cloudInvitationRespondedFailed", { message: res.error?.message ?? "" })
          );
        }
      },
    });
  };

  const handlePackSyncBundle = async () => {
    if (!projectDir.trim()) return;
    const res = await dispatch(projectDir, {
      command: "p2p_sync_pack",
      params: {
        output_path: bundlePath,
        base_manifest_path: null,
        use_baseline: useBaselinePack,
      },
    });
    if (res.ok && res.data) {
      setPackReport(res.data as SyncPackReportDto);
      setP2pFeedback(null);
    } else {
      setP2pFeedback(t("p2pPackFailed", { message: res.error?.message ?? "" }));
    }
  };

  const handleDiffSyncBundle = async () => {
    if (!projectDir.trim()) return;
    const res = await dispatch(projectDir, {
      command: "p2p_sync_diff",
      params: { bundle_path: bundlePath },
    });
    if (res.ok && res.data) {
      setDiffReport(res.data as SyncDiffReportDto);
      setP2pFeedback(null);
    } else {
      setP2pFeedback(t("p2pDiffFailed", { message: res.error?.message ?? "" }));
    }
  };

  const runL3Confirmed = async () => {
    if (!pendingL3) return;
    setL3Busy(true);
    try {
      await pendingL3.onConfirm();
    } finally {
      setL3Busy(false);
      setPendingL3(null);
    }
  };

  const handleApplySyncBundle = () => {
    if (!projectDir.trim()) return;
    setPendingL3({
      title: t("p2pApplyConfirmTitle"),
      description: t("p2pApplyConfirmDesc"),
      targetSummary: `${projectDir} <= ${bundlePath}`,
      onConfirm: async () => {
        const res = await dispatch(projectDir, {
          command: "p2p_sync_apply",
          params: { bundle_path: bundlePath },
        });
        if (res.ok && res.data) {
          setApplyReport(res.data as SyncApplyReportDto);
          setP2pFeedback(t("p2pApplyOk"));
          onProjectsChanged();
        } else {
          setP2pFeedback(t("p2pApplyFailed", { message: res.error?.message ?? "" }));
        }
      },
    });
  };

  const handleProposeAssist = async () => {
    if (!projectDir.trim()) return;
    const res = await dispatch(projectDir, {
      command: "p2p_assist_propose",
      params: {
        peer_node_id: peerNode,
        tier: "controlled_assist",
        summary_plain: assistSummary,
        proposed_command: assistCmd,
      },
    });
    if (res.ok && res.data) {
      setLatestAssist(res.data as AssistApprovalDto);
    } else {
      setP2pFeedback(t("p2pAssistProposeBlocked", { message: res.error?.message ?? "" }));
    }
  };

  const formatPushSuccessFeedback = (rep: CloudP2pSyncReportDto): string => {
    const transportLabel =
      rep.transport === "direct_p2p" ? t("p2pTransportDirect") : t("p2pTransportRelay");
    const modeLabel = rep.incremental ? t("p2pModeIncremental") : t("p2pModeFullBaseline");
    const filesPart =
      typeof rep.files_packed === "number"
        ? t("p2pNetPushFilesPart", { files: rep.files_packed })
        : "";
    return t("p2pNetPushOk", {
      transport: transportLabel,
      mode: modeLabel,
      filesPart,
      chunks: rep.chunk_count,
      hash: rep.bundle_blake3.slice(0, 12),
      peers: rep.peer_count,
      transferId: rep.transfer_id,
    });
  };

  // Normal 1-click push ALWAYS passes transfer_id: null so every push gets a fresh xfer_<uuid>.
  const handleNetPush = async () => {
    if (!projectDir.trim() || !selectedSharedId.trim() || !relayUrl.trim()) {
      setNetFeedback(t("p2pNetPushMissingParams"));
      return;
    }
    setNetBusy(true);
    setNetFeedback(null);
    try {
      const res = await dispatchP2pNetPush(projectDir, {
        shared_project_id: selectedSharedId.trim(),
        relay_url: relayUrl.trim(),
        transfer_id: null,
        e2ee_key: netE2eeKey.trim() || null,
        force_full: forceFullPush,
      });
      setNetAdvisories(extractP2pAdvisories(res, t));
      if (res.ok && res.data) {
        const rep = res.data as CloudP2pSyncReportDto;
        setNetReport(rep);
        setNetFeedback(formatPushSuccessFeedback(rep));
      } else {
        setNetFeedback(t("p2pNetPushFailed", { message: res.error?.message ?? "" }));
      }
    } finally {
      setNetBusy(false);
    }
  };

  // Explicit Expert Mode resume push: only uses resumeTransferId when explicitly triggered.
  const handleResumeNetPush = async () => {
    if (!projectDir.trim() || !selectedSharedId.trim() || !relayUrl.trim()) {
      setNetFeedback(t("p2pResumeMissingBase"));
      return;
    }
    const explicitTid = resumeTransferId.trim();
    if (!explicitTid) {
      setNetFeedback(t("p2pResumeMissingTid"));
      return;
    }
    setNetBusy(true);
    setNetFeedback(null);
    try {
      const res = await dispatchP2pNetPush(projectDir, {
        shared_project_id: selectedSharedId.trim(),
        relay_url: relayUrl.trim(),
        transfer_id: explicitTid,
        e2ee_key: netE2eeKey.trim() || null,
        force_full: forceFullPush,
      });
      setNetAdvisories(extractP2pAdvisories(res, t));
      if (res.ok && res.data) {
        const rep = res.data as CloudP2pSyncReportDto;
        setNetReport(rep);
        setNetFeedback(formatPushSuccessFeedback(rep));
      } else {
        setNetFeedback(t("p2pResumeFailed", { message: res.error?.message ?? "" }));
      }
    } finally {
      setNetBusy(false);
    }
  };

  const openNetPullConfirm = (params: {
    transferId: string;
    totalChunks: number;
    expectedBlake3: string;
    targetRelayUrl: string;
    directAddr: string | null;
    senderNodeId?: string | null;
    sourceLabel?: string;
    applyNow: boolean;
  }) => {
    if (!projectDir.trim()) {
      setNetFeedback(t("p2pNetPullMissingProject"));
      return;
    }
    if (!selectedSharedId.trim() || !params.transferId.trim() || !params.expectedBlake3.trim()) {
      setNetFeedback(t("p2pNetPullMissingParams"));
      return;
    }
    const chunks = Math.max(1, params.totalChunks || 1);
    const senderSuffix = params.senderNodeId
      ? t("p2pNetPullFromSender", { sender: params.senderNodeId })
      : "";
    const sourceSuffix = params.sourceLabel ? ` · ${params.sourceLabel}` : "";
    setPendingL3({
      title: params.applyNow ? t("p2pNetPullApplyTitle") : t("p2pNetPullDiffTitle"),
      description: params.applyNow ? t("p2pNetPullApplyDesc") : t("p2pNetPullDiffDesc"),
      targetSummary: `${selectedSharedId.trim()}${sourceSuffix}${senderSuffix} · ${params.transferId.trim()} (${chunks} chunks)`,
      onConfirm: async () => {
        setNetBusy(true);
        try {
          const res = await dispatch(projectDir, {
            command: "p2p_net_pull",
            params: {
              shared_project_id: selectedSharedId.trim(),
              relay_url: params.targetRelayUrl.trim() || relayUrl.trim(),
              transfer_id: params.transferId.trim(),
              total_chunks: chunks,
              expected_blake3: params.expectedBlake3.trim(),
              apply_now: params.applyNow,
              e2ee_key: netE2eeKey.trim() || null,
              direct_addr: params.directAddr,
            },
          });
          setNetAdvisories(extractP2pAdvisories(res, t));
          if (res.ok && res.data) {
            const rep = res.data as CloudP2pSyncReportDto;
            setNetReport(rep);
            const transportLabel =
              rep.transport === "direct_p2p" ? t("p2pTransportDirect") : t("p2pTransportRelay");
            const cryptoLabel = t("p2pNetPullCryptoLabel");
            setNetFeedback(
              rep.applied
                ? t("p2pNetPullApplyDone", {
                    transport: transportLabel,
                    crypto: cryptoLabel,
                    applied: rep.apply_report?.applied_files.length ?? 0,
                    skipped: rep.apply_report?.skipped_protected_files.length ?? 0,
                  })
                : t("p2pNetPullDiffDone", {
                    transport: transportLabel,
                    crypto: cryptoLabel,
                    added: rep.diff?.added_count ?? 0,
                    modified: rep.diff?.modified_count ?? 0,
                    deleted: rep.diff?.deleted_count ?? 0,
                    conflict: rep.diff?.conflict_count ?? 0,
                  })
            );
            if (rep.applied) {
              onProjectsChanged();
              await loadSyncInbox();
            }
          } else {
            setNetFeedback(t("p2pNetPullFailed", { message: res.error?.message ?? "" }));
          }
        } finally {
          setNetBusy(false);
        }
      },
    });
  };

  const handleInboxItemPull = (item: P2pInboxItemDto, applyNow: boolean) => {
    openNetPullConfirm({
      transferId: item.transfer_id,
      totalChunks: Math.max(1, item.chunk_count || 1),
      expectedBlake3: item.bundle_blake3,
      targetRelayUrl: item.relay_url?.trim() || relayUrl.trim(),
      directAddr: item.direct_addr ?? (netDirectAddr.trim() || null),
      senderNodeId: item.sender_node_id,
      sourceLabel: item.source === "direct_p2p" ? t("p2pTransportDirect") : t("p2pTransportRelay"),
      applyNow,
    });
  };

  const handleManualNetPull = (applyNow: boolean) => {
    const totalChunks = Math.max(1, Number.parseInt(manualTotalChunks, 10) || 1);
    openNetPullConfirm({
      transferId: manualTransferId,
      totalChunks,
      expectedBlake3: manualExpectedBlake3,
      targetRelayUrl: relayUrl,
      directAddr: netDirectAddr.trim() || null,
      applyNow,
    });
  };

  const handleResolveAssist = (approved: boolean) => {
    if (!projectDir.trim() || !latestAssist) return;
    const reqId = latestAssist.request_id;
    const cmdText = latestAssist.proposed_command ?? t("p2pAssistNoHostCmd");
    if (!approved) {
      void dispatch(projectDir, {
        command: "p2p_assist_approve",
        params: { request_id: reqId, approved: false },
      }).then((res) => {
        if (res.ok && res.data) {
          setLatestAssist(res.data as AssistApprovalDto);
        }
      });
      return;
    }
    setPendingL3({
      title: t("p2pAssistConfirmTitle", { id: reqId }),
      description: t("p2pAssistConfirmDesc", {
        peer: latestAssist.peer_node_id,
        summary: latestAssist.summary_plain,
      }),
      targetSummary: cmdText,
      danger: true,
      onConfirm: async () => {
        const res = await dispatch(projectDir, {
          command: "p2p_assist_approve",
          params: { request_id: reqId, approved: true },
        });
        if (res.ok && res.data) {
          setLatestAssist(res.data as AssistApprovalDto);
        }
      },
    });
  };

  return (
    <div className="space-y-6">
      {/* Cloud Account & Quotas */}
      {(showAccount || showIdentity) && (
      <div className={showAccount && showIdentity ? "grid grid-cols-1 gap-6 lg:grid-cols-2" : ""}>
        {showAccount && (
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Cloud className="h-5 w-5 text-emerald-600" />
              <h2 className="text-base font-semibold">{t("p2pAccountTitle")}</h2>
            </div>
            <button
              onClick={() => void loadCloudAndIdentity()}
              className="flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" /> {t("p2pSyncStatusBtn")}
            </button>
          </div>

          {session?.logged_in ? (
            <div className="space-y-2.5 rounded-xl bg-emerald-50 p-3.5 text-xs text-emerald-950">
              <div className="flex items-center justify-between font-semibold">
                <span>
                  {session.email ?? t("p2pLoggedInFallback")} ·{" "}
                  {session.is_paid_member ? t("p2pProActive") : t("p2pFreeAccount")}
                </span>
                <button
                  onClick={() => void handleLogout()}
                  className="flex items-center gap-1 rounded bg-white px-2 py-0.5 text-rose-700"
                >
                  <LogOut className="h-3 w-3" /> {t("p2pLogoutConfirmBtn")}
                </button>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded bg-white/80 p-2">
                  {t("p2pTemplateQuota", {
                    used: session.published_templates_count,
                    limit: session.published_templates_limit,
                  })}
                </div>
                <div className="rounded bg-white/80 p-2">
                  {t("p2pSharedProjectsQuota", {
                    used: session.shared_projects_count,
                    limit: session.shared_projects_limit,
                    maxMembers: session.max_members_per_project,
                  })}
                </div>
                <div className="col-span-2 rounded bg-white/80 p-2">
                  {t("p2pRelayRemainingSummary", {
                    remaining: session.relay_remaining_gb.toFixed(2),
                    included: session.relay_included_gb.toFixed(1),
                    topup: session.relay_topup_gb.toFixed(1),
                    mbps: session.relay_max_mbps,
                  })}
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-2.5 text-xs">
              <p className="rounded-lg bg-slate-50 p-2.5 text-slate-600">
                {t("p2pFreeModeBanner")}
              </p>

              {/* K30 / B5: Primary Browser Loopback PKCE Sign-In */}
              <button
                type="button"
                data-testid="cloud-pkce-login-btn"
                disabled={pkceBusy}
                onClick={() => void handleStartBrowserPkceLogin()}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                {pkceBusy ? t("cloudPkceLaunching") : t("cloudPkceBrowserLoginBtn")}
              </button>

              {/* K30 / B5: Explicit Custom HTTPS Cloud Server Opt-In */}
              <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50/70 p-2.5">
                <label className="flex cursor-pointer items-center gap-2 font-medium text-slate-700">
                  <input
                    type="checkbox"
                    data-testid="cloud-allow-custom-api-checkbox"
                    checked={allowCustomApiUrl}
                    onChange={(e) => {
                      const next = e.target.checked;
                      setAllowCustomApiUrl(next);
                      if (!next) {
                        setApiUrl(OFFICIAL_CLOUD_API_BASE_URL);
                        setWebPortalUrl(OFFICIAL_WEB_PORTAL_URL);
                      }
                    }}
                    className="rounded border-slate-300 text-emerald-600"
                  />
                  <span>{t("cloudAllowCustomApiLabel")}</span>
                </label>
                {allowCustomApiUrl ? (
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <input
                      data-testid="cloud-custom-api-input"
                      value={apiUrl}
                      onChange={(e) => setApiUrl(e.target.value)}
                      placeholder={t("p2pCloudApiPlaceholder")}
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                    />
                    <input
                      value={webPortalUrl}
                      onChange={(e) => setWebPortalUrl(e.target.value)}
                      placeholder={t("cloudPortalUrlPlaceholder")}
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                    />
                  </div>
                ) : (
                  <p className="text-[11px] text-slate-500">
                    {t("cloudOfficialApiLockedHint")}
                  </p>
                )}
              </div>

              {/* Manual 60s One-Time Exchange Code / DeepLink Paste (Confirm Modal Gated) */}
              <div className="flex gap-2 border-t border-slate-100 pt-2">
                <input
                  data-testid="cloud-manual-code-input"
                  value={deeplinkInput}
                  onChange={(e) => setDeeplinkInput(e.target.value)}
                  placeholder={t("cloudManualCodePlaceholder")}
                  className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
                />
                <button
                  type="button"
                  data-testid="cloud-manual-code-btn"
                  onClick={() => void handleDeeplinkLogin()}
                  className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800"
                >
                  {t("cloudManualCodeBtn")}
                </button>
              </div>

            </div>
          )}
          {cloudFeedback && <p className="text-xs text-emerald-800">{cloudFeedback}</p>}
        </section>
        )}

        {/* P2P Identity & Policy */}
        {showIdentity && (
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
          <div className="flex items-center gap-2">
            <Network className="h-5 w-5 text-slate-800" />
            <h2 className="text-base font-semibold">{t("p2pIdentityTitle")}</h2>
          </div>
          {identity ? (
            <div className="space-y-2 rounded-xl bg-slate-50 p-3.5">
              <div>
                {t("p2pNodeIdLabel")}
                <code className="font-semibold text-emerald-700">{identity.node_id}</code>
              </div>
              <div className="truncate">
                {t("p2pPubkeyLabel")}
                <code>{identity.public_key_b64}</code>
              </div>
              <div className="text-slate-600">{t("p2pIdentityPolicyDesc")}</div>
            </div>
          ) : (
            <p className="text-slate-500">{t("p2pIdentityLoading")}</p>
          )}
        </section>
        )}
      </div>
      )}

      {/* Zero-plaintext Collaborator Environment Check */}
      {(showLocalBundle || showNetSync) && projectDir.trim() && (
        <section
          data-testid="p2p-env-check-panel"
          className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 text-xs shadow-sm"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-emerald-600" />
                <h2 className="text-sm font-semibold text-slate-900">{t("p2pEnvCheckTitle")}</h2>
                {envCheck && (
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                      envCheck.ready_for_collab
                        ? "bg-emerald-100 text-emerald-800"
                        : "bg-amber-100 text-amber-900"
                    }`}
                  >
                    {envCheck.ready_for_collab
                      ? t("p2pEnvCheckAllReady")
                      : t("p2pEnvCheckNeedsAction", {
                          secrets: envCheck.missing_secret_keys.length,
                          images: envCheck.missing_compose_images.length,
                        })}
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-[11px] text-slate-500">{t("p2pEnvCheckDesc")}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                data-testid="p2p-env-check-btn"
                disabled={envCheckBusy}
                onClick={() => void loadEnvCheck(projectDir)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${envCheckBusy ? "animate-spin" : ""}`} />
                <span>{t("p2pEnvCheckBtn")}</span>
              </button>
              {envCheck && envCheck.missing_compose_images.length > 0 && (
                <button
                  type="button"
                  data-testid="p2p-env-prepare-btn"
                  disabled={envPrepareBusy}
                  onClick={() => void handlePrepareCollabEnv()}
                  className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  <span>{t("p2pEnvCheckPrepareBtn")}</span>
                </button>
              )}
            </div>
          </div>

          {envCheck && (
            <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3">
              {envCheck.missing_secret_keys.length > 0 && (
                <div className="space-y-1">
                  <div className="font-medium text-amber-900">{t("p2pEnvMissingSecretsLabel")}</div>
                  <div className="flex flex-wrap gap-1.5">
                    {envCheck.missing_secret_keys.map((keyName) => (
                      <span
                        key={keyName}
                        className="rounded border border-amber-300 bg-amber-100 px-2 py-0.5 font-mono text-[11px] text-amber-950"
                      >
                        {keyName}
                      </span>
                    ))}
                  </div>
                  {onNavigateProjectView && (
                    <button
                      type="button"
                      onClick={() => onNavigateProjectView("safety")}
                      className="text-[11px] font-medium text-emerald-700 underline hover:text-emerald-900"
                    >
                      {t("p2pEnvSecretJumpHint")}
                    </button>
                  )}
                </div>
              )}

              {envCheck.present_secret_keys.length > 0 && (
                <div className="space-y-1">
                  <div className="text-[11px] text-slate-600">{t("p2pEnvPresentSecretsLabel")}</div>
                  <div className="flex flex-wrap gap-1.5">
                    {envCheck.present_secret_keys.map((keyName) => (
                      <span
                        key={keyName}
                        className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[11px] text-emerald-800"
                      >
                        {keyName}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {envCheck.missing_compose_images.length > 0 && (
                <div className="space-y-1">
                  <div className="font-medium text-rose-900">{t("p2pEnvMissingImagesLabel")}</div>
                  <div className="flex flex-wrap gap-1.5">
                    {envCheck.missing_compose_images.map((imgRef) => (
                      <code
                        key={imgRef}
                        className="rounded border border-rose-200 bg-rose-50 px-2 py-0.5 text-[11px] text-rose-900"
                      >
                        {imgRef}
                      </code>
                    ))}
                  </div>
                </div>
              )}

              <p className="text-[11px] text-slate-500">{t("p2pEnvZeroPlaintextNote")}</p>
            </div>
          )}

          {envPrepareNotice && (
            <p className="text-[11px] text-emerald-800">{envPrepareNotice}</p>
          )}
        </section>
      )}

      {/* Sync Pack/Apply & Live Assist L3 */}
      {(showLocalBundle || showAssist) && (
      <div className={showLocalBundle && showAssist ? "grid grid-cols-1 gap-6 lg:grid-cols-2" : ""}>
        {showLocalBundle && (
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
          <div className="flex items-center gap-2">
            <Package className="h-5 w-5 text-emerald-600" />
            <h2 className="text-base font-semibold">{t("p2pLocalBundleTitle")}</h2>
          </div>
          {/* F03 extended: Explicit Incremental vs Full Pack Mode Toggle */}
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-2 text-[11px]">
            <span className="font-medium text-slate-600">{t("p2pLocalPackModeLabel")}</span>
            <button
              type="button"
              data-testid="p2p-pack-mode-incremental"
              onClick={() => setUseBaselinePack(true)}
              className={`rounded-md px-2 py-1 font-medium transition ${
                useBaselinePack
                  ? "bg-slate-900 text-white"
                  : "border border-slate-200 bg-white text-slate-600 hover:bg-slate-100"
              }`}
            >
              {t("p2pLocalPackIncremental")}
            </button>
            <button
              type="button"
              data-testid="p2p-pack-mode-full"
              onClick={() => setUseBaselinePack(false)}
              className={`rounded-md px-2 py-1 font-medium transition ${
                !useBaselinePack
                  ? "bg-amber-600 text-white"
                  : "border border-slate-200 bg-white text-slate-600 hover:bg-slate-100"
              }`}
            >
              {t("p2pLocalPackFull")}
            </button>
          </div>

          <div className="flex gap-2">
            <input
              value={bundlePath}
              onChange={(e) => setBundlePath(e.target.value)}
              className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              onClick={() => void handlePackSyncBundle()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white"
            >
              {t("p2pPackBtn")}
            </button>
            <button
              onClick={() => void handleDiffSyncBundle()}
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50"
            >
              {t("p2pDiffBtn")}
            </button>
            <button
              onClick={() => void handleApplySyncBundle()}
              className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white"
            >
              {t("p2pInboxApplyBtn")}
            </button>
          </div>

          {packReport && (
            <div className="rounded-xl bg-slate-50 p-3">
              {t("p2pPackSummary", {
                files: packReport.files_packed,
                ignored: packReport.ignored_count,
                lf: packReport.lf_normalized_files,
                bytes: packReport.bundle_bytes,
                hash: packReport.bundle_blake3.slice(0, 16),
              })}
            </div>
          )}

          {diffReport && (
            <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-amber-950">
              <div>
                {t("p2pDiffSummary", {
                  added: diffReport.added_count,
                  modified: diffReport.modified_count,
                  deleted: diffReport.deleted_count,
                  conflict: diffReport.conflict_count,
                  skipped: diffReport.skipped_protected_files.join(", ") || t("p2pNoneText"),
                })}
              </div>
              <DiffGroupedBuckets diff={diffReport} t={t} />
            </div>
          )}

          {applyReport && (
            <div className="rounded-xl bg-emerald-50 p-3 text-emerald-950">
              {t("p2pApplySummary", { count: applyReport.applied_files.length })}
              <code>{applyReport.safety_checkpoint_id}</code>
              {t("p2pSkippedProtectedCount", {
                count: applyReport.skipped_protected_files.length,
              })}
            </div>
          )}
          {p2pFeedback && <p className="text-slate-700">{p2pFeedback}</p>}
        </section>
        )}

        {showAssist && (
        <section className="space-y-3 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-amber-600" />
            <h2 className="text-base font-semibold">{t("p2pAssistTitle")}</h2>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <input
              value={peerNode}
              onChange={(e) => setPeerNode(e.target.value)}
              placeholder={t("p2pAssistPeerPlaceholder")}
              className="rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <input
              value={assistSummary}
              onChange={(e) => setAssistSummary(e.target.value)}
              placeholder={t("p2pAssistSummaryPlaceholder")}
              className="col-span-2 rounded-lg border border-slate-200 px-2.5 py-1.5"
            />
          </div>
          <div className="flex gap-2">
            <input
              value={assistCmd}
              onChange={(e) => setAssistCmd(e.target.value)}
              placeholder={t("p2pAssistCmdPlaceholder")}
              className="flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              onClick={() => void handleProposeAssist()}
              className="rounded-lg bg-slate-900 px-3 py-1.5 font-medium text-white"
            >
              {t("p2pAssistSimulateBtn")}
            </button>
          </div>
          {latestAssist && (
            <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 space-y-2">
              <div className="font-semibold text-amber-950">
                {t("p2pAssistRequestStatus", {
                  id: latestAssist.request_id,
                  status: latestAssist.status,
                })}
              </div>
              <div>
                {t("p2pAssistFromPeer", {
                  peer: latestAssist.peer_node_id,
                  summary: latestAssist.summary_plain,
                })}
              </div>
              {latestAssist.proposed_command && (
                <div className="font-mono text-slate-700">
                  {t("p2pAssistCmdLabel", { cmd: latestAssist.proposed_command })}
                </div>
              )}
              {latestAssist.status === "pending_human_l3" && (
                <div className="flex gap-2 pt-1">
                  <button
                    onClick={() => void handleResolveAssist(true)}
                    className="flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-white"
                  >
                    <UserCheck className="h-3 w-3" /> {t("p2pAssistApproveBtn")}
                  </button>
                  <button
                    onClick={() => void handleResolveAssist(false)}
                    className="rounded bg-rose-600 px-2.5 py-1 text-white"
                  >
                    {t("p2pAssistRejectBtn")}
                  </button>
                </div>
              )}
            </div>
          )}
        </section>
        )}
      </div>
      )}

      {/* Real Cross-Network P2P / Relay Sync */}
      {showNetSync && (
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network className="h-5 w-5 text-indigo-600" />
            <h2 className="text-base font-semibold">{t("p2pNetSyncTitle")}</h2>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {inboxDirectAddrs.length > 0 && (
              <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 font-mono text-[11px] text-emerald-800">
                {t("p2pDirectListenBadge", { addr: inboxDirectAddrs[0] })}
              </span>
            )}
            <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 text-[11px] text-indigo-800">
              {t("p2pJoinedProjectsCount", { count: sharedProjects.length })}
            </span>
          </div>
        </div>

        {/* Shared Project Selector + 1-Click Push & Check Inbox */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <input
              value={selectedSharedId}
              onChange={(e) => setSelectedSharedId(e.target.value)}
              placeholder={t("p2pSharedIdPlaceholder")}
              className="min-w-48 flex-1 rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono"
            />
            <button
              type="button"
              onClick={() => void handleNetPush()}
              disabled={netBusy}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
              <span>{t("p2pOneClickPushBtn")}</span>
              {forceFullPush && (
                <span className="rounded bg-amber-400 px-1.5 py-0.5 font-mono text-[10px] font-bold text-slate-950">
                  --full
                </span>
              )}
            </button>
            <button
              type="button"
              onClick={() => void loadSyncInbox()}
              disabled={inboxBusy || !selectedSharedId.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${inboxBusy ? "animate-spin" : ""}`} />
              <span>{t("p2pCheckInboxBtn")}</span>
            </button>
          </div>

          {sharedProjects.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {sharedProjects.map((sp) => (
                <button
                  key={sp.shared_project_id}
                  type="button"
                  onClick={() => setSelectedSharedId(sp.shared_project_id)}
                  className={`rounded-full border px-2.5 py-1 text-[11px] transition ${
                    selectedSharedId === sp.shared_project_id
                      ? "border-indigo-600 bg-indigo-50 font-semibold text-indigo-900"
                      : "border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100"
                  }`}
                >
                  {sp.name} ({sp.my_role}) · {sp.shared_project_id}
                </button>
              ))}
            </div>
          )}

          {/* K29: Consent-Based Collaborator Invitation & My Invitations Inbox */}
          {session?.logged_in && (
            <div className="grid grid-cols-1 gap-3 pt-1 lg:grid-cols-2">
              <div
                data-testid="cloud-invite-collaborator-card"
                className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3"
              >
                <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                  <UserPlus className="h-4 w-4 text-indigo-600" />
                  <span>{t("cloudInviteSectionTitle")}</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <input
                    data-testid="cloud-invite-email-input"
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    placeholder={t("cloudInviteEmailPlaceholder")}
                    className="min-w-36 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
                  />
                  <select
                    value={inviteRole}
                    onChange={(e) =>
                      setInviteRole(e.target.value === "viewer" ? "viewer" : "collaborator")
                    }
                    className="rounded-lg border border-slate-200 bg-white px-2 py-1.5"
                  >
                    <option value="collaborator">{t("cloudInviteRoleCollaborator")}</option>
                    <option value="viewer">{t("cloudInviteRoleViewer")}</option>
                  </select>
                  <button
                    type="button"
                    data-testid="cloud-invite-send-btn"
                    disabled={!selectedSharedId.trim() || !inviteEmail.trim()}
                    onClick={() => handleSendSharedProjectInvite()}
                    className="rounded-lg bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
                  >
                    {t("cloudInviteSendBtn")}
                  </button>
                </div>
                <p className="text-[11px] leading-relaxed text-slate-500">
                  {t("cloudInvitePrivacyNote")}
                </p>
                {inviteFeedback && (
                  <p className="text-[11px] font-medium text-emerald-800">{inviteFeedback}</p>
                )}
              </div>

              <div
                data-testid="cloud-invitations-inbox"
                className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                    <Mail className="h-4 w-4 text-emerald-600" />
                    <span>{t("cloudMyInvitationsTitle")}</span>
                    <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-medium text-slate-600">
                      {invitations.length}
                    </span>
                  </div>
                  <button
                    type="button"
                    disabled={invitationsBusy}
                    onClick={() => void loadInvitations()}
                    className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3 w-3 ${invitationsBusy ? "animate-spin" : ""}`} />
                    {t("cloudMyInvitationsRefreshBtn")}
                  </button>
                </div>
                {invitations.length === 0 ? (
                  <p className="text-[11px] text-slate-500">{t("cloudMyInvitationsEmpty")}</p>
                ) : (
                  <div className="max-h-40 space-y-1.5 overflow-y-auto">
                    {invitations.map((inv) => (
                      <div
                        key={inv.invitation_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-2.5 py-2"
                      >
                        <div className="min-w-0">
                          <div className="truncate font-semibold text-slate-900">
                            {inv.project_name || inv.shared_project_id}{" "}
                            <span className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[10px] font-normal text-slate-600">
                              {inv.status}
                            </span>
                          </div>
                          <div className="truncate text-[10px] text-slate-500">
                            {t("cloudInvitationFrom", {
                              inviter: inv.inviter_email || inv.inviter_user_id,
                              role: inv.role,
                            })}
                          </div>
                        </div>
                        {inv.status === "pending" && (
                          <div className="flex shrink-0 items-center gap-1.5">
                            <button
                              type="button"
                              data-testid={`cloud-inv-accept-${inv.invitation_id}`}
                              onClick={() => handleRespondInvitation(inv, true)}
                              className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-700"
                            >
                              <Check className="h-3 w-3" /> {t("cloudInvitationAcceptBtn")}
                            </button>
                            <button
                              type="button"
                              data-testid={`cloud-inv-decline-${inv.invitation_id}`}
                              onClick={() => handleRespondInvitation(inv, false)}
                              className="rounded-md border border-rose-200 bg-white px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50"
                            >
                              {t("cloudInvitationDeclineBtn")}
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Zero-Copy-Paste Sync Inbox */}
        <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-slate-800">
              <Inbox className="h-4 w-4 text-indigo-600" />
              <span>{t("p2pInboxTitle")}</span>
              <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-medium text-slate-600">
                {inboxItems.length}
              </span>
            </div>
            <span className="text-[11px] text-slate-500">{t("p2pInboxZeroCopyHint")}</span>
          </div>

          {inboxWarning && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900">
              {t("p2pInboxWarningPrefix", { message: inboxWarning })}
            </div>
          )}

          {inboxItems.length === 0 ? (
            <p className="text-[11px] text-slate-500">{t("p2pInboxEmpty")}</p>
          ) : (
            <div className="space-y-2">
              {inboxItems.map((item) => {
                const isDirect = item.source === "direct_p2p";
                const formattedTime = (() => {
                  const d = new Date(item.created_at);
                  return Number.isNaN(d.getTime()) ? item.created_at : d.toLocaleString();
                })();
                return (
                  <div
                    key={`${item.source}-${item.transfer_id}`}
                    className="flex flex-col justify-between gap-2.5 rounded-xl border border-slate-200 bg-white p-3 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                            isDirect
                              ? "bg-emerald-100 text-emerald-800"
                              : "bg-indigo-100 text-indigo-800"
                          }`}
                        >
                          {isDirect ? t("p2pTagDirect") : t("p2pTagRelay")}
                        </span>
                        <span className="font-semibold text-slate-900">
                          {t("p2pInboxFromNode")}{" "}
                          <code className="text-indigo-700">{item.sender_node_id}</code>
                        </span>
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-700">
                          {t("p2pInboxFilesChunks", {
                            files: item.files_packed,
                            chunks: item.chunk_count,
                          })}
                        </span>
                        {item.e2ee_key_fingerprint && (
                          <span
                            title={t("p2pInboxKeyFpTooltip", {
                              fp: item.e2ee_key_fingerprint,
                            })}
                            className="inline-flex items-center gap-0.5 rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] text-emerald-800"
                          >
                            <Lock className="h-2.5 w-2.5" />
                            key:{item.e2ee_key_fingerprint.slice(0, 12)}
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500">
                        <span>{t("p2pInboxTimeLabel", { time: formattedTime })}</span>
                        <span>ID: {item.transfer_id}</span>
                        <span>BLAKE3: {item.bundle_blake3.slice(0, 12)}...</span>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        disabled={netBusy}
                        onClick={() => handleInboxItemPull(item, false)}
                        className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                      >
                        {t("p2pInboxDiffBtn")}
                      </button>
                      <button
                        type="button"
                        disabled={netBusy}
                        onClick={() => handleInboxItemPull(item, true)}
                        className="rounded-lg bg-emerald-600 px-2.5 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                      >
                        {t("p2pInboxApplyBtn")}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Advisory Warnings (e.g. P2P_E2EE_KEY_ROTATION_REQUIRED) */}
        {netAdvisories.length > 0 && (
          <div
            data-testid="p2p-advisory-warnings"
            className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-3.5 text-amber-950"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-amber-900">
                <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600" />
                <span>
                  {netAdvisories.some((w) => w.code === "P2P_E2EE_KEY_ROTATION_REQUIRED")
                    ? t("p2pKeyRotationTitle")
                    : t("p2pAdvisoryBannerTitle")}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setNetAdvisories([])}
                className="rounded p-0.5 text-amber-700 hover:bg-amber-100"
                aria-label={t("close")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <ul className="space-y-1.5 text-[11px]">
              {netAdvisories.map((w, idx) => (
                <li
                  key={`${w.code}-${idx}`}
                  className="rounded-lg border border-amber-200 bg-white/80 px-2.5 py-1.5"
                >
                  <span className="mr-1.5 inline-block rounded bg-amber-200 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-950">
                    {w.code}
                  </span>
                  <span>{w.message}</span>
                </li>
              ))}
            </ul>
            {netAdvisories.some((w) => w.code === "P2P_E2EE_KEY_ROTATION_REQUIRED") && (
              <p className="text-[11px] text-amber-900">
                {t("p2pKeyRotationActionHint")}
              </p>
            )}
          </div>
        )}

        {/* Result Summary & Honest Crypto Status */}
        {netFeedback && (
          <div className="rounded-lg bg-slate-100 p-2.5 text-slate-800">{netFeedback}</div>
        )}
        {netReport && (
          <div className="space-y-2 rounded-xl border border-indigo-200 bg-indigo-50/70 p-3.5 text-indigo-950">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="rounded bg-indigo-600 px-2 py-0.5 text-[10px] font-semibold uppercase text-white">
                {netReport.direction === "push"
                  ? t("p2pDirectionPush")
                  : t("p2pDirectionPull")}
              </span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                  netReport.transport === "direct_p2p"
                    ? "bg-emerald-100 text-emerald-800"
                    : "bg-amber-100 text-amber-800"
                }`}
              >
                {netReport.transport === "direct_p2p"
                  ? t("p2pTransportDirect")
                  : t("p2pTransportRelay")}
              </span>
              {(netReport.direction === "push" || netReport.incremental !== undefined) && (
                <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700">
                  {netReport.incremental ? t("p2pModeIncremental") : t("p2pModeFullBaseline")}
                </span>
              )}
              {netReport.e2ee_encrypted !== false && (
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-900">
                  <Lock className="h-2.5 w-2.5" /> {t("p2pTagE2ee")}
                </span>
              )}
              {netReport.signature_verified !== false && (
                <span className="inline-flex items-center gap-1 rounded-full bg-sky-100 px-2 py-0.5 text-[10px] font-semibold text-sky-900">
                  <ShieldCheck className="h-2.5 w-2.5" />{" "}
                  {netReport.direction === "pull"
                    ? t("p2pTagSigVerified")
                    : t("p2pTagSigSigned")}
                </span>
              )}
            </div>

            <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] text-indigo-900">
              <span>transfer_id={netReport.transfer_id}</span>
              <span>chunks={netReport.chunk_count}</span>
              {typeof netReport.files_packed === "number" && netReport.files_packed > 0 && (
                <span>files={netReport.files_packed}</span>
              )}
              <span>
                {t("p2pBlake3SummaryPrefix")}
                {netReport.bundle_blake3.slice(0, 16)}...
              </span>
              {netReport.sender_node_id && <span>sender={netReport.sender_node_id}</span>}
              {netReport.e2ee_key_fingerprint && (
                <span>key_fp={netReport.e2ee_key_fingerprint.slice(0, 12)}</span>
              )}
              {netReport.direct_addr && <span>direct={netReport.direct_addr}</span>}
              <span>applied={String(netReport.applied)}</span>
            </div>

            {netReport.diff && (
              <div className="rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-950">
                <div>
                  {t("p2pDiffReportLine", {
                    added: netReport.diff.added_count,
                    modified: netReport.diff.modified_count,
                    deleted: netReport.diff.deleted_count,
                    conflict: netReport.diff.conflict_count,
                    skipped: netReport.diff.skipped_protected_files.join(", ") || t("p2pNoneText"),
                  })}
                </div>
                <DiffGroupedBuckets diff={netReport.diff} t={t} />
              </div>
            )}

            {netReport.apply_report && (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 text-[11px] text-emerald-950">
                {t("p2pApplyReportLine", {
                  count: netReport.apply_report.applied_files.length,
                })}
                <code>{netReport.apply_report.safety_checkpoint_id}</code>
                {t("p2pSkippedProtectedCount", {
                  count: netReport.apply_report.skipped_protected_files.length,
                })}
              </div>
            )}
          </div>
        )}

        {/* Collapsible Expert Mode */}
        <details className="rounded-xl border border-slate-200 bg-slate-50 p-3">
          <summary className="flex cursor-pointer items-center gap-1.5 font-medium text-slate-700 select-none">
            <Settings2 className="h-3.5 w-3.5 text-slate-500" />
            <span>{t("p2pExpertSummary")}</span>
          </summary>

          <div className="mt-3 space-y-3 border-t border-slate-200 pt-3">
            {/* Relay URL & Direct Addr */}
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-slate-600">
                  {t("p2pExpertRelayLabel")}
                </label>
                <input
                  value={relayUrl}
                  onChange={(e) => setRelayUrl(e.target.value)}
                  placeholder="https://relay.wpmmcc.dev"
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-slate-600">
                  {t("p2pExpertDirectLabel")}
                </label>
                <input
                  value={netDirectAddr}
                  onChange={(e) => setNetDirectAddr(e.target.value)}
                  placeholder={t("p2pExpertDirectPlaceholder")}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>

            {/* Optional Local-Only E2EE Shared Key */}
            <div className="space-y-1">
              <label className="block text-[11px] font-medium text-slate-600">
                {t("p2pExpertE2eeLabel")}
              </label>
              <input
                type="password"
                value={netE2eeKey}
                onChange={(e) => setNetE2eeKey(e.target.value)}
                placeholder={t("p2pExpertE2eePlaceholder")}
                className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
              />
              <p className="text-[11px] text-slate-500">{t("p2pE2eeKeyHint")}</p>
            </div>

            {/* Optional Force Full Baseline Push */}
            <div className="rounded-lg border border-slate-200 bg-white p-2.5">
              <label className="flex cursor-pointer items-start gap-2">
                <input
                  type="checkbox"
                  data-testid="p2p-force-full-checkbox"
                  checked={forceFullPush}
                  onChange={(e) => setForceFullPush(e.target.checked)}
                  className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                />
                <span className="space-y-0.5">
                  <span className="block text-[11px] font-semibold text-slate-800">
                    {t("p2pForceFullLabel")}
                  </span>
                  <span className="block text-[11px] text-slate-500">
                    {t("p2pForceFullHint")}
                  </span>
                </span>
              </label>
            </div>

            {/* Explicit Resume Old Transfer ID (ISS-05 isolation) */}
            <div className="space-y-1 border-t border-slate-200 pt-2.5">
              <label className="block text-[11px] font-medium text-slate-600">
                {t("p2pExpertResumeLabel")}
              </label>
              <div className="flex flex-wrap gap-2">
                <input
                  value={resumeTransferId}
                  onChange={(e) => setResumeTransferId(e.target.value)}
                  placeholder={t("p2pExpertResumePlaceholder")}
                  className="min-w-48 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
                <button
                  type="button"
                  onClick={() => void handleResumeNetPush()}
                  disabled={netBusy || !resumeTransferId.trim()}
                  className="rounded-lg border border-indigo-300 bg-indigo-50 px-3 py-1.5 font-medium text-indigo-800 hover:bg-indigo-100 disabled:opacity-50"
                >
                  {t("p2pResumePushBtn")}
                </button>
              </div>
            </div>

            {/* Manual Pull Parameters */}
            <div className="space-y-1 border-t border-slate-200 pt-2.5">
              <label className="block text-[11px] font-medium text-slate-600">
                {t("p2pExpertManualLabel")}
              </label>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-5">
                <input
                  value={manualTransferId}
                  onChange={(e) => setManualTransferId(e.target.value)}
                  placeholder="transfer_id (e.g. xfer_...)"
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
                <input
                  value={manualTotalChunks}
                  onChange={(e) => setManualTotalChunks(e.target.value)}
                  placeholder={t("p2pExpertChunksPlaceholder")}
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
                <input
                  value={manualExpectedBlake3}
                  onChange={(e) => setManualExpectedBlake3(e.target.value)}
                  placeholder={t("p2pExpertBlake3Placeholder")}
                  className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
                />
                <button
                  type="button"
                  onClick={() => handleManualNetPull(false)}
                  disabled={netBusy}
                  className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                >
                  {t("p2pManualPullDiffBtn")}
                </button>
                <button
                  type="button"
                  onClick={() => handleManualNetPull(true)}
                  disabled={netBusy}
                  className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  {t("p2pManualPullApplyBtn")}
                </button>
              </div>
            </div>
          </div>
        </details>
      </section>
      )}

      <ConfirmL3Modal
        open={pendingL3 !== null}
        title={pendingL3?.title ?? ""}
        description={pendingL3?.description ?? ""}
        targetSummary={pendingL3?.targetSummary}
        danger={pendingL3?.danger}
        busy={l3Busy}
        onCancel={() => setPendingL3(null)}
        onConfirm={() => void runL3Confirmed()}
      />
    </div>
  );
}
