/** Shared failure-stage + recovery CTA mapping (mirrors crates/core-bus/src/recovery_cta.rs). */

export type FailureStage =
  | "engine"
  | "image"
  | "port"
  | "health"
  | "fit"
  | "mirror"
  | "unknown";

export type RecoveryAction =
  | "open_docker"
  | "switch_mirror"
  | "free_port"
  | "retry_same_id"
  | "reduce_load"
  | "check_health"
  | "none";

export interface RecoveryCta {
  stage: FailureStage;
  action: RecoveryAction;
  hintKey:
    | "recoveryHintOpenDocker"
    | "recoveryHintSwitchMirror"
    | "recoveryHintFreePort"
    | "recoveryHintRetry"
    | "recoveryHintReduceLoad"
    | "recoveryHintCheckHealth"
    | "recoveryHintNone";
}

const ACTION_HINT: Record<RecoveryAction, RecoveryCta["hintKey"]> = {
  open_docker: "recoveryHintOpenDocker",
  switch_mirror: "recoveryHintSwitchMirror",
  free_port: "recoveryHintFreePort",
  retry_same_id: "recoveryHintRetry",
  reduce_load: "recoveryHintReduceLoad",
  check_health: "recoveryHintCheckHealth",
  none: "recoveryHintNone",
};

export function classifyFailureDetail(detail: string | null | undefined): RecoveryCta {
  const lower = (detail ?? "").toLowerCase();
  let stage: FailureStage = "unknown";
  let action: RecoveryAction = "retry_same_id";

  if (
    lower.includes("docker") ||
    lower.includes("engine") ||
    lower.includes("不可用") ||
    lower.includes("unavailable") ||
    lower.includes("daemon")
  ) {
    stage = "engine";
    action = "open_docker";
  } else if (
    lower.includes("mirror") ||
    lower.includes("镜像源") ||
    lower.includes("registry") ||
    (lower.includes("pull") &&
      (lower.includes("fail") || lower.includes("timeout") || lower.includes("denied")))
  ) {
    stage = "mirror";
    action = "switch_mirror";
  } else if (
    lower.includes("image") ||
    lower.includes("镜像") ||
    lower.includes("manifest") ||
    lower.includes("digest")
  ) {
    stage = "image";
    action = "switch_mirror";
  } else if (
    lower.includes("port") ||
    lower.includes("端口") ||
    lower.includes("address already in use") ||
    lower.includes("bind")
  ) {
    stage = "port";
    action = "free_port";
  } else if (
    lower.includes("fit") ||
    lower.includes("capacity") ||
    lower.includes("容量") ||
    lower.includes("concurrent") ||
    (lower.includes("memory") && lower.includes("deny"))
  ) {
    stage = "fit";
    action = "reduce_load";
  } else if (
    lower.includes("health") ||
    lower.includes("健康") ||
    lower.includes("preview") ||
    lower.includes("timeout")
  ) {
    stage = "health";
    action = "check_health";
  }

  return { stage, action, hintKey: ACTION_HINT[action] };
}

/** Golden-path official demo template ids (T05 whitelist). */
export const GOLDEN_DEMO_TEMPLATE_IDS = [
  "official-web-vite-api",
  "official-web-wordpress-cms",
] as const;

export function isGoldenDemoTemplate(templateId: string): boolean {
  return (GOLDEN_DEMO_TEMPLATE_IDS as readonly string[]).includes(templateId);
}
