export type CapabilityHostCompatStatus = "ok" | "low_ram" | "needs_docker" | "no_nvidia";

export interface CapabilityCompatInput {
  capability_id: string;
  image?: string | null;
  default_resources?: { mem_limit_mb?: number | null } | null;
}

export interface HostCompatHardwareInput {
  os?: string | null;
  ram_total_mb?: number | null;
  gpus?: Array<{ name?: string | null }> | null;
  docker_status?: { daemon_reachable?: boolean | null } | null;
}

export function checkCapabilityHostCompat(
  cap: CapabilityCompatInput,
  hw: HostCompatHardwareInput | null | undefined
): { ok: boolean; reason: CapabilityHostCompatStatus } {
  if (!hw) {
    return { ok: true, reason: "ok" };
  }
  const memMb = cap.default_resources?.mem_limit_mb ?? 0;
  const hostRamMb = hw.ram_total_mb ?? 0;
  if (hostRamMb > 0 && memMb > hostRamMb * 0.6) {
    return { ok: false, reason: "low_ram" };
  }
  const idLower = cap.capability_id.toLowerCase();
  if (
    (idLower.includes("cuda") || idLower.includes("vllm") || idLower.includes("gpu")) &&
    hw.os !== "macos" &&
    !(hw.gpus ?? []).some((g) => (g.name ?? "").toLowerCase().includes("nvidia"))
  ) {
    return { ok: false, reason: "no_nvidia" };
  }
  if (cap.image && hw.docker_status && !hw.docker_status.daemon_reachable) {
    return { ok: false, reason: "needs_docker" };
  }
  return { ok: true, reason: "ok" };
}

export interface DiffEntryLike {
  path: string;
  action: string;
  conflict: boolean;
  local_bytes?: number | null;
  incoming_bytes?: number | null;
}

export function classifyP2pDiffPath(rawPath: string): "code" | "env" | "specs" {
  const norm = rawPath.replace(/\\/g, "/").replace(/^\.\//, "");
  const lower = norm.toLowerCase();
  const base = lower.split("/").pop() ?? lower;

  if (
    lower === "workspace.toml" ||
    lower === "run.json" ||
    lower === ".env.prod.example" ||
    lower === ".env.example" ||
    lower === ".wpmmcc-dev/env-schema.json" ||
    lower.startsWith("deploy/") ||
    base.startsWith("docker-compose") ||
    base.startsWith("compose.") ||
    base === "dockerfile" ||
    base.startsWith("dockerfile.") ||
    base === "caddyfile" ||
    base === "mise.toml" ||
    base === "pyproject.toml" ||
    base === "package.json" ||
    base === "cargo.toml" ||
    base === "go.mod"
  ) {
    return "env";
  }

  if (
    lower.startsWith("specs/") ||
    lower.startsWith("standards/") ||
    lower.startsWith("board/") ||
    lower.startsWith("issues/") ||
    lower.startsWith("decisions/") ||
    lower.startsWith("changes/") ||
    lower.startsWith(".agents/") ||
    base === "agents.md" ||
    base === "claude.md" ||
    base === "gemini.md"
  ) {
    return "specs";
  }

  return "code";
}

export function groupP2pDiffEntries<T extends DiffEntryLike>(
  entries: readonly T[]
): { code: T[]; env: T[]; specs: T[] } {
  const grouped: { code: T[]; env: T[]; specs: T[] } = { code: [], env: [], specs: [] };
  for (const entry of entries) {
    const bucket = classifyP2pDiffPath(entry.path);
    grouped[bucket].push(entry);
  }
  return grouped;
}

export interface CollabPromptCardInput {
  card_id: string;
  title: string;
  column: string;
  note?: string | null;
  checklist?: Array<{ passed: boolean }>;
}

export function buildCollabAgentPrompt(opts: {
  projectId?: string | null;
  card: CollabPromptCardInput;
  worktreeId?: string | null;
  instructionText: string;
}): string {
  const projTag = `[proj:${(opts.projectId || "active").trim()}]`;
  const cardTag = `[card:${opts.card.card_id}]`;
  const wtTag = opts.worktreeId ? `[worktree:${opts.worktreeId}]` : "[worktree:none]";
  const unchecked = (opts.card.checklist ?? []).filter((c) => !c.passed).length;
  const parts = [
    `${projTag}${cardTag}${wtTag}`,
    `${opts.card.card_id}: ${opts.card.title} (${opts.card.column}, pending_checks=${unchecked})`,
  ];
  if (opts.card.note && opts.card.note.trim()) {
    parts.push(`Note: ${opts.card.note.trim()}`);
  }
  parts.push(opts.instructionText);
  return parts.join("\n");
}
