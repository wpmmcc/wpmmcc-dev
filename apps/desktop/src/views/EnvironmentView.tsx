import { useEffect, useMemo, useState } from "react";
import { ArrowRight, Container, RefreshCw, Server } from "lucide-react";
import TestingTab from "../components/TestingTab";
import { useI18n } from "../i18n";
import {
  listWorkspaceServices,
  type IndexedProjectDto,
  type RunningServiceSummaryDto,
  type WorkspaceServiceBrief_Serialize,
} from "../services/bridge";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";
import {
  projectModeLabelKey,
  projectProfileLabelKey,
  type ProjectViewId,
} from "../shell/navigation";

interface Props {
  projectDir: string;
  activeProject: IndexedProjectDto | null;
  refreshToken: number;
  runningServices: readonly RunningServiceSummaryDto[];
  onNavigateView: (view: ProjectViewId) => void;
  onGoMachine: () => void;
}

/**
 * Project Environment — uses existing workspace service list + running_services
 * and the TestingTab env controls. No new backend surface.
 */
export default function EnvironmentView({
  projectDir,
  activeProject,
  refreshToken,
  runningServices,
  onNavigateView,
  onGoMachine,
}: Props) {
  const { t } = useI18n();
  const [services, setServices] = useState<WorkspaceServiceBrief_Serialize[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const projectRunning = useMemo(() => {
    if (!activeProject) return [];
    return runningServices.filter((s) => s.project_id === activeProject.project_id && !s.worktree_id);
  }, [runningServices, activeProject]);

  const load = async () => {
    if (!projectDir.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const list = await listWorkspaceServices(projectDir);
      setServices(Array.isArray(list) ? list : []);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setServices([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectDir, refreshToken]);

  const providers = useMemo(() => {
    const set = new Set(services.map((s) => s.provider).filter(Boolean));
    return [...set];
  }, [services]);

  return (
    <div className="space-y-4" data-testid="environment-view">
      <Panel>
        <PanelHeader
          title={t("shellEnvSummaryTitle")}
          desc={t("shellEnvSummaryDesc")}
          action={
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={loading}
                onClick={() => void load()}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                {t("shellRefreshBtn")}
              </Button>
              <Button size="sm" variant="secondary" onClick={() => onNavigateView("preview")}>
                {t("shellCtaOpenPreview")}
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
              <Button size="sm" variant="ghost" onClick={onGoMachine}>
                {t("shellGlobalMachine")}
              </Button>
            </div>
          }
        />
        <div className="grid gap-3 px-4 py-4 sm:grid-cols-2 lg:grid-cols-4">
          <Metric
            label={t("shellEnvMetricProfile")}
            value={t(projectProfileLabelKey(activeProject?.profile))}
          />
          <Metric
            label={t("shellEnvMetricMode")}
            value={t(projectModeLabelKey(activeProject?.mode))}
          />
          <Metric
            label={t("shellEnvMetricProviders")}
            value={
              providers.length > 0
                ? providers.join(" · ")
                : t("shellEnvMetricProvidersEmpty")
            }
          />
          <Metric
            label={t("shellEnvMetricRunning")}
            value={String(projectRunning.length)}
          />
        </div>
        <div className="border-t border-ink-100 px-4 py-3 text-xs text-ink-600">
          <div className="inline-flex items-center gap-1.5 font-medium text-ink-800">
            <Container className="h-3.5 w-3.5" />
            {t("shellEnvRecipeFromProfile", {
              profile: activeProject?.profile ?? "web",
            })}
          </div>
          <p className="mt-1 text-ink-500">{t("shellEnvRecipeHint")}</p>
        </div>
        {error && (
          <div className="border-t border-rose-100 bg-rose-50 px-4 py-2 text-xs text-rose-800">
            {error}
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title={t("shellEnvServicesCatalogTitle")}
          desc={t("shellEnvServicesCatalogDesc")}
        />
        <div className="divide-y divide-ink-100">
          {services.length === 0 && !loading && (
            <div className="p-4">
              <EmptyHint>{t("shellEnvServicesEmpty")}</EmptyHint>
            </div>
          )}
          {services.map((svc) => {
            const running = projectRunning.some((r) => r.service_id === svc.id);
            return (
              <div
                key={svc.id}
                className="flex flex-wrap items-center gap-3 px-4 py-3"
                data-testid={`env-service-row-${svc.id}`}
              >
                <Server className="h-4 w-4 shrink-0 text-ink-400" />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-ink-900">
                      {svc.label || svc.id}
                    </span>
                    <Badge tone={running ? "good" : "neutral"}>
                      {running ? t("shellEnvServiceRunning") : t("shellEnvServiceIdle")}
                    </Badge>
                    <Badge>{svc.provider || "native"}</Badge>
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-ink-400">
                    {svc.id}
                    {svc.port != null ? ` · :${svc.port}` : ""}
                    {svc.health_url ? ` · ${svc.health_url}` : ""}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </Panel>

      <TestingTab
        sections={["env"]}
        projectDir={projectDir}
        refreshToken={refreshToken}
      />
    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div className="text-[11px] font-semibold uppercase tracking-wide text-ink-400">
        {label}
      </div>
      <div className="mt-1 text-sm font-medium text-ink-900">{value}</div>
    </div>
  );
}
