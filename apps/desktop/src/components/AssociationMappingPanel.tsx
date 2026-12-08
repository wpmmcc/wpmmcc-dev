import { useEffect, useMemo, useState } from "react";
import { KeyRound, Link2, RefreshCw, Unlink } from "lucide-react";
import { useI18n } from "../i18n";
import {
  getRemotePlan,
  listRemoteTargets,
  type RemotePlanProfileDto,
  type RemotePlanReportDto,
  type RemoteServiceBindingDto,
  type RemoteTargetSummaryDto,
} from "../services/bridge";
import {
  appendTargetAssociationBinding,
  collectAssociatedTargetIds,
  isTargetAssociatedToProject,
  removeTargetAssociationBindings,
  targetNeedsHostKeyPin,
  validateHostKeySha256,
} from "../utils/remoteTargetRegistration";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  projectDir: string;
  refreshToken?: number;
  onGoServers?: () => void;
  /** SSR / unit tests: seed targets + plan without Owner fetches. */
  seedTargets?: readonly RemoteTargetSummaryDto[] | null;
  seedPlan?: RemotePlanReportDto | null;
}

const emptyProfile = (): RemotePlanProfileDto => ({
  profile_name: "staging",
  env_tier: "staging",
  strategy: "compose_ssh",
  domain: null,
  tls_mode: "off",
  preserve_volumes: true,
  preserve_remote_env: true,
  interconnect: "none",
  mirror_preset_override: null,
  bindings: [],
  cluster_spec: null,
});

/**
 * T11 project association mapping — remote_target ↔ project draft bindings
 * with host-key registration reminder (mirrors RemoteDeployPanel helpers).
 */
export default function AssociationMappingPanel({
  projectDir,
  refreshToken = 0,
  onGoServers,
  seedTargets = null,
  seedPlan = null,
}: Props) {
  const { t } = useI18n();
  const [targets, setTargets] = useState<RemoteTargetSummaryDto[]>(
    seedTargets ? [...seedTargets] : []
  );
  const [planReport, setPlanReport] = useState<RemotePlanReportDto | null>(seedPlan);
  const [draftBindings, setDraftBindings] = useState<RemoteServiceBindingDto[]>([]);
  const [draftMeta, setDraftMeta] = useState({
    strategy: "compose_ssh",
    domain: null as string | null,
    tls_mode: "off",
  });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const load = async () => {
    if (seedTargets || seedPlan) {
      const plan = seedPlan;
      setTargets(seedTargets ? [...seedTargets] : []);
      setPlanReport(plan);
      const profile =
        plan?.profiles?.find((p) => p.profile_name === plan.active_profile) ??
        plan?.profiles?.[0] ??
        emptyProfile();
      setDraftBindings([...(profile.bindings ?? [])]);
      setDraftMeta({
        strategy: profile.strategy ?? "compose_ssh",
        domain: profile.domain ?? null,
        tls_mode: profile.tls_mode ?? "off",
      });
      return;
    }

    const dir = projectDir.trim();
    if (!dir) {
      setTargets([]);
      setPlanReport(null);
      setDraftBindings([]);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const [plan, list] = await Promise.all([getRemotePlan(dir), listRemoteTargets()]);
      setPlanReport(plan);
      setTargets(list);
      const profile =
        plan?.profiles?.find((p) => p.profile_name === plan.active_profile) ??
        plan?.profiles?.[0] ??
        emptyProfile();
      setDraftBindings([...(profile.bindings ?? [])]);
      setDraftMeta({
        strategy: profile.strategy ?? "compose_ssh",
        domain: profile.domain ?? null,
        tls_mode: profile.tls_mode ?? "off",
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectDir, refreshToken, seedTargets, seedPlan]);

  const associatedIds = useMemo(
    () => collectAssociatedTargetIds(planReport, draftBindings),
    [planReport, draftBindings]
  );

  const unpinnedSsh = targets.filter((tgt) => targetNeedsHostKeyPin(tgt));

  const associate = (targetId: string) => {
    const tid = targetId.trim();
    if (!tid || isTargetAssociatedToProject(tid, associatedIds)) return;
    setDraftBindings((prev) =>
      appendTargetAssociationBinding(prev, tid, {
        strategy: draftMeta.strategy,
        domain: draftMeta.domain,
        tls_mode: draftMeta.tls_mode,
      })
    );
    setNote(t("remoteTargetAssociateAddedNote", { id: tid }));
  };

  const unassociate = (targetId: string) => {
    const tid = targetId.trim();
    if (!tid) return;
    setDraftBindings((prev) => removeTargetAssociationBindings(prev, tid));
    setNote(t("assocMapUnassociateNote", { id: tid }));
  };

  if (!projectDir.trim() && !seedTargets && !seedPlan) {
    return null;
  }

  return (
    <div data-testid="association-mapping-panel" className="space-y-3">
      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Link2 className="h-3.5 w-3.5" />
              {t("assocMapTitle")}
            </span>
          }
          desc={t("assocMapDesc")}
          action={
            <div className="flex flex-wrap gap-1.5">
              {onGoServers && (
                <Button size="sm" variant="secondary" onClick={onGoServers}>
                  {t("assocMapOpenServers")}
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                data-testid="assoc-map-refresh"
                disabled={loading || Boolean(seedTargets || seedPlan)}
                onClick={() => void load()}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                <span>{t("assocResRefresh")}</span>
              </Button>
            </div>
          }
        />

        <div className="space-y-3 px-4 py-3.5">
          <div
            className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-950"
            data-testid="assoc-map-host-key-reminder"
          >
            <div className="mb-1 inline-flex items-center gap-1.5 font-medium">
              <KeyRound className="h-3.5 w-3.5" />
              {t("assocMapHostKeyReminderTitle")}
            </div>
            <p className="leading-relaxed text-amber-900/90">{t("assocMapHostKeyReminderBody")}</p>
            {unpinnedSsh.length > 0 && (
              <p className="mt-1.5 font-mono text-[11px] text-rose-700">
                {t("assocMapHostKeyMissingList", {
                  ids: unpinnedSsh.map((t) => t.target_id).join(", "),
                })}
              </p>
            )}
          </div>

          {error && (
            <p className="text-xs text-rose-600" data-testid="assoc-map-error">
              {error}
            </p>
          )}
          {note && (
            <p className="text-xs text-emerald-700" data-testid="assoc-map-note">
              {note}
            </p>
          )}

          {targets.length === 0 ? (
            <p className="text-xs text-ink-500" data-testid="assoc-map-empty">
              {loading ? t("assocResRefresh") : t("assocMapEmpty")}
            </p>
          ) : (
            <div className="overflow-x-auto" data-testid="assoc-map-table">
              <table className="w-full min-w-[36rem] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-ink-100 text-[11px] uppercase tracking-wide text-ink-400">
                    <th className="px-2 py-1.5 font-medium">{t("assocMapColTarget")}</th>
                    <th className="px-2 py-1.5 font-medium">{t("assocMapColHostKey")}</th>
                    <th className="px-2 py-1.5 font-medium">{t("assocMapColAssociation")}</th>
                    <th className="px-2 py-1.5 font-medium">{t("assocMapColActions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {targets.map((tgt) => {
                    const associated = isTargetAssociatedToProject(tgt.target_id, associatedIds);
                    const pinned =
                      tgt.connection_kind !== "ssh" ||
                      Boolean(validateHostKeySha256(tgt.ssh?.host_key_sha256));
                    return (
                      <tr
                        key={tgt.target_id}
                        className="border-b border-ink-50"
                        data-testid={`assoc-map-row-${tgt.target_id}`}
                        data-associated={associated ? "yes" : "no"}
                        data-host-key={pinned ? "pinned" : "missing"}
                      >
                        <td className="px-2 py-2">
                          <div className="font-mono text-[11px] text-ink-900">{tgt.target_id}</div>
                          <div className="text-[11px] text-ink-500">
                            {tgt.display_name || tgt.host} · {tgt.env_tier} · {tgt.connection_kind}
                          </div>
                        </td>
                        <td className="px-2 py-2">
                          <Badge tone={pinned ? "good" : "warn"}>
                            {pinned
                              ? t("remoteHostKeyPinnedBadge")
                              : t("remoteHostKeyMissingBadge")}
                          </Badge>
                        </td>
                        <td className="px-2 py-2">
                          <Badge tone={associated ? "good" : "neutral"}>
                            {associated
                              ? t("remoteTargetAssociatedBadge")
                              : t("remoteTargetUnassociatedBadge")}
                          </Badge>
                        </td>
                        <td className="px-2 py-2">
                          {associated ? (
                            <Button
                              size="sm"
                              variant="ghost"
                              data-testid={`assoc-map-unassociate-${tgt.target_id}`}
                              onClick={() => unassociate(tgt.target_id)}
                            >
                              <Unlink className="h-3 w-3" />
                              <span>{t("assocMapUnassociateBtn")}</span>
                            </Button>
                          ) : (
                            <Button
                              size="sm"
                              variant="secondary"
                              data-testid={`assoc-map-associate-${tgt.target_id}`}
                              onClick={() => associate(tgt.target_id)}
                            >
                              <Link2 className="h-3 w-3" />
                              <span>{t("remoteTargetAssociateBtn")}</span>
                            </Button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          <p className="text-[11px] leading-relaxed text-ink-400">{t("assocMapSaveNote")}</p>
        </div>
      </Panel>
    </div>
  );
}
