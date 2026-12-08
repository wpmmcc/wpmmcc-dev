import { Lock, ShieldAlert, ShieldCheck } from "lucide-react";
import { useI18n } from "../i18n";
import {
  STAGING_LEASE_DEFAULT_TTL_MINUTES,
  type StagingLeaseSnapshot,
  type StagingLeaseUiMode,
} from "../utils/stagingLeaseUi";

export type StagingLeaseBarProps = {
  mode: StagingLeaseUiMode;
  selectedProfileName: string;
  lease: StagingLeaseSnapshot | null;
  /** Profile exists on current plan (required to grant). */
  canGrant: boolean;
  onGrant: () => void;
  onRevoke: () => void;
};

/**
 * Presentational Staging lease status + grant/revoke affordances.
 * Parent owns ConfirmL3Modal + Owner dispatch (`remote_staging_lease_*`).
 */
export default function StagingLeaseBar({
  mode,
  selectedProfileName,
  lease,
  canGrant,
  onGrant,
  onRevoke,
}: StagingLeaseBarProps) {
  const { t } = useI18n();

  return (
    <div
      data-testid="staging-lease-bar"
      data-lease-mode={mode}
      className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-[11px]"
    >
      <span className="font-semibold text-slate-700" data-testid="staging-lease-title">
        {t("remoteLeaseTitle")}
      </span>
      {mode === "production_locked" ? (
        <>
          <Lock className="h-3.5 w-3.5 text-rose-600" aria-hidden />
          <span
            className="font-medium text-rose-800"
            data-testid="staging-lease-status"
          >
            {t("remoteLeaseProductionLockedText")}
          </span>
        </>
      ) : null}
      {mode === "active" && lease ? (
        <>
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" aria-hidden />
          <span
            className="font-medium text-emerald-800"
            data-testid="staging-lease-status"
          >
            {t("remoteLeaseActiveText", {
              profile: lease.target_profile,
              secs: lease.remaining_secs,
            })}
          </span>
          <button
            type="button"
            data-testid="staging-lease-revoke-btn"
            onClick={onRevoke}
            className="rounded bg-rose-600 px-2 py-0.5 font-semibold text-white hover:bg-rose-700"
          >
            {t("remoteLeaseRevokeBtn")}
          </button>
        </>
      ) : null}
      {mode === "active_other_profile" && lease ? (
        <>
          <ShieldAlert className="h-3.5 w-3.5 text-amber-600" aria-hidden />
          <span
            className="font-medium text-amber-900"
            data-testid="staging-lease-status"
          >
            {t("remoteLeaseActiveOtherText", {
              profile: lease.target_profile,
              secs: lease.remaining_secs,
              selected: selectedProfileName,
            })}
          </span>
          <button
            type="button"
            data-testid="staging-lease-revoke-btn"
            onClick={onRevoke}
            className="rounded bg-rose-600 px-2 py-0.5 font-semibold text-white hover:bg-rose-700"
          >
            {t("remoteLeaseRevokeBtn")}
          </button>
        </>
      ) : null}
      {mode === "none" ? (
        <>
          <ShieldAlert className="h-3.5 w-3.5 text-amber-600" aria-hidden />
          <span className="text-slate-600" data-testid="staging-lease-status">
            {t("remoteLeaseNoneStagingText")}
          </span>
          <button
            type="button"
            data-testid="staging-lease-grant-btn"
            disabled={!canGrant}
            onClick={onGrant}
            className="rounded bg-amber-600 px-2.5 py-1 font-semibold text-white hover:bg-amber-700 disabled:opacity-50"
          >
            {t("remoteLeaseGrantBtn")}
          </button>
          <span className="text-slate-400" data-testid="staging-lease-ttl-hint">
            {STAGING_LEASE_DEFAULT_TTL_MINUTES}m
          </span>
        </>
      ) : null}
    </div>
  );
}
