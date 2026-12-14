import { useEffect, useMemo, useState } from "react";
import { ArrowRight, Container, Network, RefreshCw, Server, SlidersHorizontal } from "lucide-react";
import type { HardwareReport_Serialize, ProjectProfile } from "../bindings";
import ConfirmL3Modal from "../components/ConfirmL3Modal";
import EnvContrastPanel from "../components/EnvContrastPanel";
import ManagedEnvPanel from "../components/ManagedEnvPanel";
import TestingTab from "../components/TestingTab";
import { useI18n } from "../i18n";
import {
  dispatch,
  listWorkspaceServices,
  type CapabilityAtomDto,
  type CapabilityCatalogReportDto,
  type ContainerSynthesisPlanDto,
  type IndexedProjectDto,
  type RunningServiceSummaryDto,
  type WorkspaceServiceBrief_Serialize,
} from "../services/bridge";
import { checkCapabilityHostCompat } from "../utils/capabilityCompat";
import { isNonEmptyDirError } from "../utils/templateHelpers";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";
import { ComposeAddresses, ComposeStatus } from "./ComposeRuntime";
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
  servicesError?: string | null;
  hwReport?: HardwareReport_Serialize | null;
  onProjectsChanged?: () => void;
  onNavigateView: (view: ProjectViewId) => void;
  onGoMachine: () => void;
}

function isComposeServiceProvider(provider: string | null | undefined): boolean {
  const norm = (provider ?? "").trim().toLowerCase();
  return norm === "docker-compose" || norm === "compose" || norm === "podman-compose";
}

/**
 * Project Environment — displays workspace service topology, running containers,
 * inline smart container reconfigure (`template_smart_configure`), and TestingTab env controls.
 */
export default function EnvironmentView({
  projectDir,
  activeProject,
  refreshToken,
  runningServices,
  servicesError = null,
  hwReport = null,
  onProjectsChanged,
  onNavigateView,
  onGoMachine,
}: Props) {
  const { t } = useI18n();
  const [services, setServices] = useState<WorkspaceServiceBrief_Serialize[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Smart container reconfigure state
  const [smartOpen, setSmartOpen] = useState(false);
  const [catalog, setCatalog] = useState<CapabilityCatalogReportDto | null>(null);
  const [smartProfile, setSmartProfile] = useState<ProjectProfile>(
    (activeProject?.profile as ProjectProfile | undefined) ?? "web"
  );
  const [smartArchetype, setSmartArchetype] = useState<string | null>(null);
  const [smartCaps, setSmartCaps] = useState<string[]>([]);
  const [smartBusy, setSmartBusy] = useState(false);
  const [smartFeedback, setSmartFeedback] = useState<string | null>(null);
  const [smartOverwriteModal, setSmartOverwriteModal] = useState(false);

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

  useEffect(() => {
    if (activeProject?.profile) {
      setSmartProfile(activeProject.profile as ProjectProfile);
    }
  }, [activeProject?.project_id, activeProject?.profile]);

  useEffect(() => {
    if (!smartOpen || catalog) return;
    let cancelled = false;
    void dispatch(null, { command: "container_capabilities_list" }).then((res) => {
      if (!cancelled && res.ok && res.data && typeof res.data === "object") {
        const rep = res.data as CapabilityCatalogReportDto;
        setCatalog(rep);
        const defaultArch = rep.archetypes.find((a) => a.profile === smartProfile);
        if (defaultArch && !smartArchetype) {
          setSmartArchetype(defaultArch.archetype_id);
          setSmartCaps(defaultArch.default_capabilities ?? []);
        }
      }
    });
    return () => {
      cancelled = true;
    };
  }, [smartOpen, catalog, smartProfile, smartArchetype]);

  const applySmartConfigure = async (overwrite: boolean) => {
    if (!projectDir.trim()) return;
    setSmartBusy(true);
    setSmartFeedback(null);
    try {
      const res = await dispatch(projectDir, {
        command: "template_smart_configure",
        params: {
          input: {
            project_name: activeProject?.name?.trim() || "project",
            profile: smartProfile,
            archetype: smartArchetype,
            capabilities: smartCaps,
            scan_dir: projectDir,
            include_compose: true,
          },
          overwrite,
        },
      });
      if (res.ok && res.data && typeof res.data === "object" && "plan" in res.data) {
        const out = res.data as { plan: ContainerSynthesisPlanDto };
        setSmartOverwriteModal(false);
        setSmartFeedback(
          t("safetyTplSmartApplied", {
            count: out.plan.selected_capabilities.length,
            mem: out.plan.estimated_memory_mb,
          })
        );
        await load();
        onProjectsChanged?.();
      } else if (!overwrite && isNonEmptyDirError(res.error)) {
        setSmartOverwriteModal(true);
      } else {
        setSmartOverwriteModal(false);
        setSmartFeedback(t("safetyTplSmartError", { message: res.error?.message ?? "" }));
      }
    } finally {
      setSmartBusy(false);
    }
  };

  const providers = useMemo(() => {
    const set = new Set(services.map((s) => s.provider).filter(Boolean));
    return [...set];
  }, [services]);

  const composeServices = useMemo(
    () => services.filter((s) => isComposeServiceProvider(s.provider)),
    [services]
  );
  const nativeServices = useMemo(
    () => services.filter((s) => !isComposeServiceProvider(s.provider)),
    [services]
  );
  const filteredArchetypes = useMemo(() => {
    if (!catalog) return [];
    const matching = catalog.archetypes.filter((a) => a.profile === smartProfile);
    return matching.length > 0 ? matching : catalog.archetypes;
  }, [catalog, smartProfile]);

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
                data-testid="env-smart-configure-toggle-btn"
                onClick={() => setSmartOpen((prev) => !prev)}
              >
                <SlidersHorizontal className="h-3.5 w-3.5" />
                {smartOpen ? t("envSmartConfigureCloseBtn") : t("envSmartConfigureBtn")}
              </Button>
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
            value={servicesError ? t("runtimeUnknown") : String(projectRunning.length)}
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

      {smartOpen && (
        <Panel data-testid="env-smart-configure-panel">
          <PanelHeader
            title={t("envSmartConfigureTitle")}
            desc={t("envSmartConfigureDesc")}
          />
          <div className="space-y-3 p-4 text-xs">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] font-medium text-ink-600">
                  {t("shellEnvMetricProfile")}
                </label>
                <select
                  value={smartProfile}
                  onChange={(e) => {
                    const p = e.target.value as ProjectProfile;
                    setSmartProfile(p);
                    const match = catalog?.archetypes.find((a) => a.profile === p);
                    setSmartArchetype(match ? match.archetype_id : null);
                    setSmartCaps(match ? match.default_capabilities : []);
                  }}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5"
                >
                  <option value="web">{t(projectProfileLabelKey("web"))}</option>
                  <option value="game">{t(projectProfileLabelKey("game"))}</option>
                  <option value="app">{t(projectProfileLabelKey("app"))}</option>
                  <option value="script">{t(projectProfileLabelKey("script"))}</option>
                  <option value="ai">{t(projectProfileLabelKey("ai"))}</option>
                  <option value="hardware">{t(projectProfileLabelKey("hardware"))}</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-medium text-ink-600">
                  {t("wizardArchetypeLabel")}
                </label>
                <select
                  value={smartArchetype ?? ""}
                  onChange={(e) => {
                    const id = e.target.value || null;
                    setSmartArchetype(id);
                    const found = catalog?.archetypes.find((a) => a.archetype_id === id);
                    if (found) {
                      setSmartCaps(found.default_capabilities ?? []);
                    }
                  }}
                  className="w-full rounded-lg border border-ink-200 bg-white px-2.5 py-1.5"
                >
                  {filteredArchetypes.map((a) => (
                    <option key={a.archetype_id} value={a.archetype_id}>
                      {a.display_name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {catalog && (
              <div className="flex flex-wrap gap-1.5">
                {catalog.capabilities.map((cap: CapabilityAtomDto) => {
                  const active = smartCaps.includes(cap.capability_id);
                  const compat = checkCapabilityHostCompat(cap, hwReport);
                  const compatBadge =
                    compat.reason === "low_ram"
                      ? t("wizardCapCompatLowRam")
                      : compat.reason === "needs_docker"
                        ? t("wizardCapCompatNoDocker")
                        : compat.reason === "no_nvidia"
                          ? t("wizardCapCompatNoGpu")
                          : null;
                  return (
                    <button
                      key={cap.capability_id}
                      type="button"
                      onClick={() =>
                        setSmartCaps((prev) =>
                          prev.includes(cap.capability_id)
                            ? prev.filter((id) => id !== cap.capability_id)
                            : [...prev, cap.capability_id]
                        )
                      }
                      className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] ${
                        active
                          ? "border-emerald-600 bg-emerald-600 text-white"
                          : "border-ink-200 bg-ink-50 text-ink-700 hover:bg-ink-100"
                      }`}
                    >
                      <span>{cap.display_name}</span>
                      {compatBadge && (
                        <span
                          className={`rounded px-1 text-[9px] ${
                            active ? "bg-white/20 text-white" : "bg-amber-100 text-amber-900"
                          }`}
                        >
                          {compatBadge}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                data-testid="env-smart-configure-apply-btn"
                disabled={smartBusy}
                onClick={() => void applySmartConfigure(false)}
              >
                {t("envSmartConfigureApplyBtn")}
              </Button>
              {smartFeedback && <span className="text-ink-700">{smartFeedback}</span>}
            </div>
          </div>
        </Panel>
      )}

      {services.length > 0 && (
        <Panel data-testid="env-topology-panel">
          <PanelHeader title={t("envTopologyTitle")} desc={t("envTopologyDesc")} />
          <div className="grid grid-cols-1 gap-3 p-4 text-xs md:grid-cols-2">
            <div className="rounded-xl border border-ink-100 bg-ink-50/70 p-3 space-y-2">
              <div className="flex items-center gap-1.5 font-semibold text-ink-800">
                <Network className="h-4 w-4 text-emerald-600" />
                <span>{t("envTopologyContainerBadge")}</span>
                <span className="ml-auto font-mono text-[11px] text-ink-500">
                  {composeServices.length}
                </span>
              </div>
              {composeServices.length === 0 ? (
                <EmptyHint>{t("shellEnvServicesEmpty")}</EmptyHint>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {composeServices.map((s) => (
                    <Badge key={s.id} tone="good">
                      {s.id}
                      {s.port != null ? ` :${s.port}` : ""}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
            <div className="rounded-xl border border-ink-100 bg-ink-50/70 p-3 space-y-2">
              <div className="flex items-center gap-1.5 font-semibold text-ink-800">
                <Server className="h-4 w-4 text-sky-600" />
                <span>{t("envTopologyNativeBadge")}</span>
                <span className="ml-auto font-mono text-[11px] text-ink-500">
                  {nativeServices.length}
                </span>
              </div>
              {nativeServices.length === 0 ? (
                <EmptyHint>{t("shellEnvServicesEmpty")}</EmptyHint>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {nativeServices.map((s) => (
                    <Badge key={s.id}>
                      {s.id}
                      {s.port != null ? ` :${s.port}` : ""}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          </div>
        </Panel>
      )}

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
            const running = projectRunning.find((r) => r.service_id === svc.id);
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
                    {running?.compose ? <ComposeStatus runtime={running.compose} /> : (
                      <Badge>{t(running ? "shellEnvServiceRunning" : servicesError ? "runtimeUnknown" : "shellEnvServiceIdle")}</Badge>
                    )}
                    <Badge>{svc.provider || "native"}</Badge>
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-ink-400">
                    {svc.id}
                    {svc.port != null ? ` · ${t("runtimeDeclaredPort")}: ${svc.port}` : ""}
                    {svc.health_url ? ` · ${svc.health_url}` : ""}
                  </div>
                  {running?.compose && <div className="mt-1 flex flex-wrap gap-3 font-mono text-[11px] text-ink-600">
                    <ComposeAddresses runtime={running.compose} />
                  </div>}
                </div>
              </div>
            );
          })}
        </div>
      </Panel>

      <ManagedEnvPanel
        projectDir={projectDir}
        projectId={activeProject?.project_id}
      />

      <EnvContrastPanel
        projectDir={projectDir}
        projectId={activeProject?.project_id}
      />

      <TestingTab
        sections={["env"]}
        projectDir={projectDir}
        refreshToken={refreshToken}
      />

      <ConfirmL3Modal
        open={smartOverwriteModal}
        title={t("safetyTplSmartOverwriteTitle")}
        description={t("safetyTplSmartOverwriteDesc")}
        targetSummary={projectDir}
        confirmLabel={t("safetyTplSmartOverwriteBtn")}
        busy={smartBusy}
        onCancel={() => setSmartOverwriteModal(false)}
        onConfirm={() => void applySmartConfigure(true)}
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
