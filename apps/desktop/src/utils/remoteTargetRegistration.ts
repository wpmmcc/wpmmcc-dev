/**
 * T11 Owner UI registration helpers (mirror `remote-deploy::config` host-key rules).
 *
 * Credentials travel only via L3 `remote_target_upsert` into OS Keyring / vault refs.
 * Never embed plaintext passwords into project remote JSON from the desktop layer.
 */

/** OpenSSH-style pin as emitted by russh (`SHA256:` + base64 body). */
export function validateHostKeySha256(raw: string | null | undefined): string | null {
  const clean = (raw ?? "").trim();
  if (!clean) return null;
  if (!clean.startsWith("SHA256:")) return null;
  const b64 = clean.slice("SHA256:".length);
  if (
    !b64 ||
    b64.length > 128 ||
    ![...b64].every((c) => /[A-Za-z0-9+/=]/.test(c))
  ) {
    return null;
  }
  return clean;
}

export function sshStoresCredentialMaterial(input: {
  ssh_password?: string | null;
  ssh_privkey?: string | null;
  ssh_passphrase?: string | null;
}): boolean {
  return Boolean(
    (input.ssh_password ?? "").trim() ||
      (input.ssh_privkey ?? "").trim() ||
      (input.ssh_passphrase ?? "").trim()
  );
}

export type SshRegistrationGate =
  | { ok: true; hostKeySha256: string | null }
  | { ok: false; reason: "host_key_required" | "host_key_invalid" };

/**
 * Client gate matching `resolve_ssh_host_key_for_registration`:
 * stub targets (no credential material) may omit the pin; storing password/privkey
 * requires a validated request pin (or a previously stored pin on the Owner side).
 */
export function gateSshRegistration(input: {
  connection_kind: string;
  host_key_sha256?: string | null;
  /** When editing an already-pinned target, Owner may reuse this pin. */
  existing_host_key_sha256?: string | null;
  ssh_password?: string | null;
  ssh_privkey?: string | null;
  ssh_passphrase?: string | null;
}): SshRegistrationGate {
  if (input.connection_kind !== "ssh") {
    return { ok: true, hostKeySha256: null };
  }

  const requestPin = validateHostKeySha256(input.host_key_sha256);
  if ((input.host_key_sha256 ?? "").trim() && !requestPin) {
    return { ok: false, reason: "host_key_invalid" };
  }
  if (requestPin) {
    return { ok: true, hostKeySha256: requestPin };
  }

  const existingPin = validateHostKeySha256(input.existing_host_key_sha256);
  if (existingPin) {
    return { ok: true, hostKeySha256: existingPin };
  }

  if (sshStoresCredentialMaterial(input)) {
    return { ok: false, reason: "host_key_required" };
  }
  return { ok: true, hostKeySha256: null };
}

/** Target IDs already bound in the active remote plan draft / report. */
export function collectAssociatedTargetIds(
  plan: {
    profiles?: readonly { bindings?: readonly { target_id?: string | null }[] }[];
  } | null | undefined,
  draftBindings?: readonly { target_id?: string | null }[] | null
): Set<string> {
  const ids = new Set<string>();
  for (const profile of plan?.profiles ?? []) {
    for (const b of profile.bindings ?? []) {
      const tid = (b.target_id ?? "").trim();
      if (tid) ids.add(tid);
    }
  }
  for (const b of draftBindings ?? []) {
    const tid = (b.target_id ?? "").trim();
    if (tid) ids.add(tid);
  }
  return ids;
}

export function isTargetAssociatedToProject(
  targetId: string,
  associatedIds: ReadonlySet<string>
): boolean {
  return associatedIds.has(targetId.trim());
}

/** Drop draft/plan bindings that point at `targetId` (T11 mapping unassociate). */
export function removeTargetAssociationBindings<T extends { target_id?: string | null }>(
  bindings: readonly T[],
  targetId: string
): T[] {
  const tid = targetId.trim();
  if (!tid) return [...bindings];
  return bindings.filter((b) => (b.target_id ?? "").trim() !== tid);
}

/**
 * Append a draft association binding for `targetId` when missing.
 * Mirrors RemoteDeployPanel associate-to-project defaults (persist still needs plan save).
 */
export function appendTargetAssociationBinding<
  T extends {
    service_id: string;
    target_id: string;
    runtime_mode: string | null;
    panel_driver: string | null;
    domain: string | null;
    public_route: string | null;
    tls_mode: string | null;
    expose_policy: string | null;
    depends_on: string[];
    cross_node_env_map: Record<string, string>;
  },
>(
  bindings: readonly T[],
  targetId: string,
  opts: {
    strategy?: string | null;
    domain?: string | null;
    tls_mode?: string | null;
  } = {}
): T[] {
  const tid = targetId.trim();
  if (!tid) return [...bindings];
  if (bindings.some((b) => (b.target_id ?? "").trim() === tid)) {
    return [...bindings];
  }
  const nextIdx = bindings.length;
  const strategy = (opts.strategy ?? "").trim();
  const runtime_mode =
    strategy === "direct_ssh_native"
      ? "native_systemd"
      : strategy === "panel_connector"
        ? "panel_managed"
        : "docker_compose";
  const next = {
    service_id: nextIdx === 0 ? "web" : `svc-${nextIdx + 1}`,
    target_id: tid,
    runtime_mode,
    panel_driver: null as string | null,
    domain: opts.domain ?? null,
    public_route: "/",
    tls_mode: opts.tls_mode ?? "off",
    expose_policy: nextIdx === 0 ? "public_tls" : "private_mesh_only",
    depends_on: [] as string[],
    cross_node_env_map: {} as Record<string, string>,
  } as T;
  return [...bindings, next];
}

/** True when an SSH target is missing a validated host-key pin. */
export function targetNeedsHostKeyPin(target: {
  connection_kind?: string | null;
  ssh?: { host_key_sha256?: string | null } | null;
}): boolean {
  if ((target.connection_kind ?? "").trim() !== "ssh") return false;
  return !validateHostKeySha256(target.ssh?.host_key_sha256);
}

/** Keys that must never be written into project remote JSON from the UI. */
export const FORBIDDEN_PROJECT_PLAINTEXT_SECRET_KEYS = [
  "password",
  "ssh_password",
  "ssh_privkey",
  "ssh_passphrase",
  "panel_api_token",
  "api_token",
  "private_key",
] as const;

export function projectRemoteJsonHasPlaintextSecrets(
  value: unknown,
  path: string[] = []
): string | null {
  if (value == null) return null;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      const hit = projectRemoteJsonHasPlaintextSecrets(value[i], [...path, String(i)]);
      if (hit) return hit;
    }
    return null;
  }
  if (typeof value !== "object") return null;
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const lower = k.toLowerCase();
    const isForbidden = FORBIDDEN_PROJECT_PLAINTEXT_SECRET_KEYS.some(
      (f) => lower === f || lower.endsWith(`_${f}`)
    );
    if (isForbidden && typeof v === "string" && v.trim() && !lower.endsWith("_ref")) {
      return [...path, k].join(".");
    }
    const nested = projectRemoteJsonHasPlaintextSecrets(v, [...path, k]);
    if (nested) return nested;
  }
  return null;
}
