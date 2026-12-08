/**
 * T12/A04 thin Owner UI helpers for Staging timed leases.
 * Wires existing protocol: remote.lease.grant (UI-only) / remote.lease.revoke.
 * No MCP surface expansion.
 */

export const STAGING_LEASE_DEFAULT_TTL_MINUTES = 120 as const;

/** Desktop bridge command ids (snake_case Request variants). */
export const STAGING_LEASE_GRANT_COMMAND = "remote_staging_lease_grant" as const;
export const STAGING_LEASE_REVOKE_COMMAND = "remote_staging_lease_revoke" as const;

/** Protocol allowlist mirrored in Active lease status copy. */
export const STAGING_LEASE_ALLOWED_COMMANDS = [
  "remote.deploy",
  "remote.rollback",
] as const;

export type StagingLeaseSnapshot = {
  lease_id: string;
  target_profile: string;
  remaining_secs: number;
};

export type StagingLeaseUiMode =
  | "production_locked"
  | "active"
  | "active_other_profile"
  | "none";

export type StagingLeaseUiState = {
  mode: StagingLeaseUiMode;
  lease: StagingLeaseSnapshot | null;
};

export function resolveStagingLeaseUi(input: {
  envTier: string;
  selectedProfileName: string;
  activeLease: StagingLeaseSnapshot | null | undefined;
}): StagingLeaseUiState {
  const tier = (input.envTier || "").trim().toLowerCase();
  const selected = (input.selectedProfileName || "").trim();
  const lease = input.activeLease
    ? {
        lease_id: input.activeLease.lease_id,
        target_profile: input.activeLease.target_profile,
        remaining_secs: input.activeLease.remaining_secs,
      }
    : null;

  if (tier === "production") {
    return { mode: "production_locked", lease };
  }
  if (!lease) {
    return { mode: "none", lease: null };
  }
  if (lease.target_profile === selected) {
    return { mode: "active", lease };
  }
  return { mode: "active_other_profile", lease };
}
