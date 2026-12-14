/** T15: defaults for thin Owner managed-env bind/unbind panel (association only). */

export function defaultComposeProjectName(envProjectId: string): string {
  const id = envProjectId.trim();
  if (!id) return "";
  return `wpmmcc-${id}`;
}

export function defaultLeaseNamespace(envProjectId: string): string {
  return envProjectId.trim();
}

/** Unbind always refuses volume delete — UI must never send true. */
export const MANAGED_ENV_UNBIND_DELETE_VOLUMES = false as const;

/** Owner panel keeps association-only semantics: do not gate on stopped runtime. */
export const MANAGED_ENV_UNBIND_REQUIRE_STOPPED = false as const;

/** Explicit retain: allow unbind while Compose/native services stay running. */
export const MANAGED_ENV_UNBIND_RETAIN_RUNNING = true as const;
