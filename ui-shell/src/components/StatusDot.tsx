import type { RunState } from "../types";

const TONE: Record<RunState, string> = {
  running: "bg-emerald-500",
  idle: "bg-ink-300",
  attention: "bg-amber-500",
};

export default function StatusDot({ state }: { state: RunState }) {
  return (
    <span
      className={`inline-block h-2 w-2 shrink-0 rounded-full ${TONE[state]} ${
        state === "running" ? "animate-pulse" : ""
      }`}
      aria-hidden
    />
  );
}
