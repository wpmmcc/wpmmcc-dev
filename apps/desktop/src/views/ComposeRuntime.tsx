import { useI18n, type MessageKey } from "../i18n";
import type { RunningServiceSummaryDto } from "../services/bridge";
import { Badge } from "../shell/primitives";

type Observation = NonNullable<RunningServiceSummaryDto["compose"]>;

const stateLabels: Record<Observation["state"], MessageKey> = {
  ready: "runtimeReady",
  running: "runtimeRunningUnverified",
  starting: "runtimeStarting",
  restarting: "runtimeRestarting",
  paused: "runtimePaused",
  unhealthy: "runtimeUnhealthy",
  degraded: "runtimeDegraded",
};

export function ComposeStatus({ runtime }: { runtime: Observation }) {
  const { t } = useI18n();
  return <Badge tone={runtime.state === "ready" ? "good" : "neutral"}>
    {runtime.engine} · {t(stateLabels[runtime.state] ?? "runtimeUnknown")}
  </Badge>;
}

export function ComposeAddresses({ runtime }: { runtime: Observation }) {
  const { t } = useI18n();
  if (!runtime.published_ports.length) return <span>{t("runtimeNoObservedPorts")}</span>;
  return <>{runtime.published_ports.map(({ host, host_port, container_port, protocol }) => {
    const address = host.includes(":") ? `[${host}]` : host;
    const mapping = `${address}:${host_port} → ${container_port}/${protocol}`;
    return <span key={mapping}>{mapping}</span>;
  })}</>;
}
