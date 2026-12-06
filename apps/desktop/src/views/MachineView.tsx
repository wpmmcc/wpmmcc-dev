import { useEffect, useMemo, useState } from "react";
import {
  Boxes,
  Container,
  Cpu,
  HardDrive,
  RefreshCw,
  Search,
  Square,
  Trash2,
  Wrench,
} from "lucide-react";
import type { HardwareReport_Serialize } from "../bindings";
import ConfirmL3Modal from "../components/ConfirmL3Modal";
import DeliveryTab from "../components/DeliveryTab";
import IssuesAgentsTab from "../components/IssuesAgentsTab";
import OverviewTab from "../components/OverviewTab";
import SetupHealthBanner from "../components/SetupHealthBanner";
import TestingTab from "../components/TestingTab";
import { useI18n } from "../i18n";
import {
  dispatch,
  type CapabilityCatalogReportDto,
  type DockerImagesListReportDto,
  type DockerImagesPruneReportDto,
  type OrphanVolumeTombstoneDto,
  type ProfileRuntimeInfo,
  type RunningServiceSummaryDto,
  type SetupCheckReportDto,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";
import { ComposeAddresses, ComposeStatus } from "./ComposeRuntime";

export type MachineSubTab = "hardware" | "docker" | "catalog" | "runtimes";

interface Props {
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  hwReport: HardwareReport_Serialize | null;
  setupCheck?: SetupCheckReportDto | null;
  setupCheckLoading?: boolean;
  mirrorProbing?: boolean;
  activeTab?: MachineSubTab;
  onTabChange?: (tab: MachineSubTab) => void;
  onRefreshSetupCheck?: () => void;
  onProbeMirrors?: () => void;
  onNavigateSetupAction?: (action: string) => void;
  runningServices: readonly RunningServiceSummaryDto[];
  stoppingServices: boolean;
  servicesNotice: string | null;
  servicesError: string | null;
  onStopAllServices: () => void;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onProfileChanged: () => void;
}

function formatImageBytesHuman(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes >= 1_073_741_824) return `${(bytes / 1_073_741_824).toFixed(2)} GiB`;
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

export default function MachineView({
  refreshToken,
  profileInfo,
  hwReport,
  setupCheck = null,
  setupCheckLoading = false,
  mirrorProbing = false,
  activeTab,
  onTabChange,
  onRefreshSetupCheck,
  onProbeMirrors,
  onNavigateSetupAction,
  runningServices,
  stoppingServices,
  servicesNotice,
  servicesError,
  onStopAllServices,
  onSelectProjectDir,
  onProjectsChanged,
  onProfileChanged,
}: Props) {
  const { t } = useI18n();
  const [internalTab, setInternalTab] = useState<MachineSubTab>("hardware");
  const currentTab = activeTab ?? internalTab;
  const selectTab = (tab: MachineSubTab) => {
    setInternalTab(tab);
    onTabChange?.(tab);
  };

  // Tab 3 (`catalog`): Capability Catalog browser & local Docker image cache
  const [catalog, setCatalog] = useState<CapabilityCatalogReportDto | null>(null);
  const [catalogFilter, setCatalogFilter] = useState("");
  const [imagesReport, setImagesReport] = useState<DockerImagesListReportDto | null>(null);
  const [imagesLoading, setImagesLoading] = useState(false);
  const [pruneModalOpen, setPruneModalOpen] = useState(false);
  const [pruneBusy, setPruneBusy] = useState(false);
  const [pruneResult, setPruneResult] = useState<DockerImagesPruneReportDto | null>(null);
  const [pruneError, setPruneError] = useState<string | null>(null);
  const [orphanVolumes, setOrphanVolumes] = useState<OrphanVolumeTombstoneDto[]>([]);
  const [orphanConfirmTarget, setOrphanConfirmTarget] =
    useState<OrphanVolumeTombstoneDto | null>(null);
  const [orphanBusy, setOrphanBusy] = useState(false);
  const [orphanMsg, setOrphanMsg] = useState<string | null>(null);

  const loadImages = async () => {
    setImagesLoading(true);
    setPruneError(null);
    try {
      const [imgRes, volRes] = await Promise.all([
        dispatch(null, { command: "container_images_list" }),
        dispatch(null, { command: "project_orphan_volumes_list" }),
      ]);
      if (imgRes.ok && imgRes.data && typeof imgRes.data === "object") {
        setImagesReport(imgRes.data as DockerImagesListReportDto);
      }
      if (
        volRes.ok &&
        volRes.data &&
        typeof volRes.data === "object" &&
        Array.isArray((volRes.data as { tombstones?: unknown }).tombstones)
      ) {
        setOrphanVolumes(
          (volRes.data as { tombstones: OrphanVolumeTombstoneDto[] }).tombstones
        );
      }
    } finally {
      setImagesLoading(false);
    }
  };

  useEffect(() => {
    if (currentTab !== "catalog") return;
    let cancelled = false;
    if (!catalog) {
      void dispatch(null, { command: "container_capabilities_list" }).then((res) => {
        if (!cancelled && res.ok && res.data && typeof res.data === "object") {
          setCatalog(res.data as CapabilityCatalogReportDto);
        }
      });
    }
    void loadImages();
    return () => {
      cancelled = true;
    };
  }, [currentTab, refreshToken, catalog]);

  const filteredCapabilities = useMemo(() => {
    const items = catalog?.capabilities ?? [];
    const q = catalogFilter.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (c) =>
        c.capability_id.toLowerCase().includes(q) ||
        c.display_name.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q) ||
        c.image.toLowerCase().includes(q)
    );
  }, [catalog, catalogFilter]);

  const handleConfirmPruneDangling = async () => {
    setPruneBusy(true);
    setPruneError(null);
    try {
      const res = await dispatch(null, {
        command: "container_images_prune",
        params: { execute: true },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        setPruneResult(res.data as DockerImagesPruneReportDto);
        setPruneModalOpen(false);
        await loadImages();
        onRefreshSetupCheck?.();
      } else {
        setPruneModalOpen(false);
        setPruneError(res.error?.message ?? t("machineImagesEngineOffline"));
      }
    } finally {
      setPruneBusy(false);
    }
  };

  const handleConfirmClearOrphanVolume = async () => {
    const target = orphanConfirmTarget;
    if (!target) return;
    setOrphanBusy(true);
    setOrphanMsg(null);
    try {
      const res = await dispatch(null, {
        command: "project_orphan_volume_clear",
        params: { tombstone_id: target.id },
      });
      setOrphanConfirmTarget(null);
      if (res.ok) {
        setOrphanMsg(t("machineOrphanVolumesCleared", { id: target.id }));
        await loadImages();
      } else {
        setPruneError(res.error?.message ?? t("machineImagesEngineOffline"));
      }
    } finally {
      setOrphanBusy(false);
    }
  };

  const tabItems: Array<{ id: MachineSubTab; label: string; icon: typeof Cpu }> = [
    { id: "hardware", label: t("machineTabHardware"), icon: Cpu },
    { id: "docker", label: t("machineTabDocker"), icon: Container },
    { id: "catalog", label: t("machineTabCatalog"), icon: Boxes },
    { id: "runtimes", label: t("machineTabRuntimes"), icon: Wrench },
  ];

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="machine">{t("tipMachine")}</TipBanner>

      <SetupHealthBanner
        compact
        report={setupCheck}
        loading={setupCheckLoading}
        probingMirrors={mirrorProbing}
        onRefresh={onRefreshSetupCheck}
        onProbeMirrors={onProbeMirrors}
        onNavigateAction={onNavigateSetupAction}
      />

      {/* Mutually-exclusive 4-Tab navigation strip */}
      <div
        role="tablist"
        aria-label={t("shellGlobalMachine")}
        className="flex flex-wrap gap-1.5 rounded-2xl border border-slate-200 bg-white p-1.5 shadow-sm"
      >
        {tabItems.map((tab) => {
          const Icon = tab.icon;
          const active = currentTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              data-testid={`machine-tab-${tab.id}`}
              onClick={() => selectTab(tab.id)}
              className={`inline-flex flex-1 min-w-[140px] items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-xs font-medium transition ${
                active
                  ? "bg-slate-900 text-white shadow-sm"
                  : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
              }`}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Tab 1: Host Hardware, Storage & Running Services */}
      {currentTab === "hardware" && (
        <div data-testid="machine-panel-hardware" className="space-y-4">
          <Panel>
            <PanelHeader
              title={t("shellRunningServicesTitle")}
              desc={t("shellRunningServicesDesc")}
              action={
                <Button
                  data-testid="running-services-stop-all-btn"
                  size="sm"
                  variant="danger"
                  disabled={runningServices.length === 0 || stoppingServices}
                  onClick={onStopAllServices}
                >
                  <Square className="h-3.5 w-3.5" />
                  <span>
                    {stoppingServices
                      ? t("runningServicesStopping")
                      : t("runningServicesStopAllBtn")}
                  </span>
                </Button>
              }
            />
            <div data-testid="running-services-panel" className="p-4 space-y-2">
              {servicesError && (
                <div
                  role="alert"
                  className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
                >
                  {servicesError}
                </div>
              )}
              {servicesNotice && (
                <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
                  {servicesNotice}
                </div>
              )}
              {runningServices.length === 0 ? (
                <EmptyHint>
                  {t(servicesError ? "runtimeUnknown" : "shellRunningServicesEmpty")}
                </EmptyHint>
              ) : (
                <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
                  {runningServices.map((svc) => (
                    <div
                      key={`${svc.project_id}:${svc.worktree_id ?? ""}:${svc.service_id}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs"
                    >
                      <div className="flex items-center gap-2 font-medium text-ink-900">
                        <span>{svc.project_name}</span>
                        {svc.worktree_id && <code>{svc.worktree_id}</code>}
                        <span className="text-ink-400">·</span>
                        <code className="text-ink-700">{svc.service_id}</code>
                        {svc.compose && <ComposeStatus runtime={svc.compose} />}
                      </div>
                      <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-ink-500">
                        {svc.compose ? (
                          <ComposeAddresses runtime={svc.compose} />
                        ) : (
                          svc.port !== null && <span>:{svc.port}</span>
                        )}
                        {svc.pid !== null && <span>PID {svc.pid}</span>}
                        {svc.preview_proxy_url && <span>{svc.preview_proxy_url}</span>}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Panel>

          <OverviewTab
            sections={["hardware"]}
            projectDir=""
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            hwReport={hwReport}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
            onProfileChanged={onProfileChanged}
          />
        </div>
      )}

      {/* Tab 2: Container Engine, Mirrors & Signed Registry */}
      {currentTab === "docker" && (
        <div data-testid="machine-panel-docker" className="space-y-4">
          <OverviewTab
            sections={["docker"]}
            projectDir=""
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            hwReport={hwReport}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
            onProfileChanged={onProfileChanged}
          />

          <DeliveryTab
            sections={["mirror", "registry"]}
            projectDir=""
            refreshToken={refreshToken}
          />
        </div>
      )}

      {/* Tab 3: Capability Image Catalog & Local Docker Cache + Dangling-Only Prune */}
      {currentTab === "catalog" && (
        <div data-testid="machine-panel-catalog" className="space-y-4">
          <Panel>
            <PanelHeader
              title={t("machineImagesTitle")}
              desc={t("machineImagesDesc")}
              action={
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={imagesLoading}
                    onClick={() => void loadImages()}
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${imagesLoading ? "animate-spin" : ""}`} />
                    <span>{t("machineImagesRefreshBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    data-testid="machine-images-prune-btn"
                    disabled={!imagesReport || imagesReport.dangling_count === 0 || pruneBusy}
                    onClick={() => setPruneModalOpen(true)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    <span>
                      {t("machineImagesPruneBtn", {
                        size: formatImageBytesHuman(imagesReport?.dangling_size_bytes ?? 0),
                      })}
                    </span>
                  </Button>
                </div>
              }
            />
            <div className="p-4 space-y-2.5 text-xs">
              {imagesReport ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-50 px-3 py-2">
                    <span className="text-slate-700">
                      {t("machineImagesTotalStats", { summary: imagesReport.summary })}
                    </span>
                    <Badge tone={imagesReport.engine_reachable ? "good" : "warn"}>
                      {imagesReport.engine_reachable
                        ? formatImageBytesHuman(imagesReport.total_size_bytes)
                        : t("machineImagesEngineOffline")}
                    </Badge>
                  </div>
                  {imagesReport.images.length === 0 ? (
                    <EmptyHint>{t("machineImagesEmpty")}</EmptyHint>
                  ) : (
                    <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
                      {imagesReport.images.map((img, idx) => (
                        <div
                          key={`${img.image_id}-${idx}`}
                          className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                        >
                          <div className="flex items-center gap-2 font-mono text-[11px]">
                            <HardDrive className="h-3.5 w-3.5 text-slate-400" />
                            <span className="font-semibold text-slate-800">
                              {img.repository}:{img.tag}
                            </span>
                            {img.dangling && (
                              <Badge tone="warn">{t("machineImagesDanglingBadge")}</Badge>
                            )}
                          </div>
                          <div className="flex items-center gap-3 font-mono text-[11px] text-slate-500">
                            <span>{img.size_human}</span>
                            <span>{img.created_since}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </>
              ) : (
                <EmptyHint>{t("machineImagesEmpty")}</EmptyHint>
              )}

              {pruneResult && (
                <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900">
                  {pruneResult.summary}
                </div>
              )}
              {pruneError && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-rose-900">
                  {pruneError}
                </div>
              )}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("machineOrphanVolumesTitle")}
              desc={t("machineOrphanVolumesDesc")}
              action={<Badge>{orphanVolumes.length}</Badge>}
            />
            <div data-testid="machine-orphan-volumes-panel" className="p-4 space-y-2 text-xs">
              {orphanMsg && (
                <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900">
                  {orphanMsg}
                </div>
              )}
              {orphanVolumes.length === 0 ? (
                <EmptyHint>{t("machineOrphanVolumesEmpty")}</EmptyHint>
              ) : (
                <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
                  {orphanVolumes.map((vol) => (
                    <div
                      key={vol.id}
                      className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                    >
                      <div className="space-y-0.5">
                        <div className="font-mono font-semibold text-slate-800">
                          {vol.compose_project}{" "}
                          <span className="font-normal text-slate-500">({vol.project_id})</span>
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {vol.created_at}
                          {vol.root_path ? ` · ${vol.root_path}` : ""}
                          {vol.note ? ` · ${vol.note}` : ""}
                        </div>
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={orphanBusy}
                        onClick={() => setOrphanConfirmTarget(vol)}
                      >
                        <Trash2 className="h-3 w-3" />
                        <span>{t("machineOrphanVolumesClearBtn")}</span>
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("machineCatalogTitle")}
              desc={t("machineCatalogDesc")}
              action={
                <Badge>
                  {t("machineCatalogCount", { count: filteredCapabilities.length })}
                </Badge>
              }
            />
            <div className="p-4 space-y-3 text-xs">
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
                <input
                  data-testid="machine-catalog-search"
                  value={catalogFilter}
                  onChange={(e) => setCatalogFilter(e.target.value)}
                  placeholder={t("machineCatalogSearchPlaceholder")}
                  className="w-full rounded-xl border border-slate-200 bg-white py-2 pl-8 pr-3 text-xs"
                />
              </div>
              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                {filteredCapabilities.map((cap) => (
                  <div
                    key={cap.capability_id}
                    className="rounded-xl border border-slate-200 bg-slate-50 p-3 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900">{cap.display_name}</span>
                      <Badge>{cap.category}</Badge>
                    </div>
                    <p className="text-[11px] text-slate-600">{cap.description}</p>
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-slate-500">
                      <code>{cap.image}</code>
                      <span>· {cap.default_resources.mem_limit_mb} MiB</span>
                      <span>· {cap.service_role}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </Panel>
        </div>
      )}

      {/* Tab 4: Lightweight Managed Runtimes & Hardware Serial */}
      {currentTab === "runtimes" && (
        <div data-testid="machine-panel-runtimes" className="space-y-4">
          <OverviewTab
            sections={["runtimes"]}
            projectDir=""
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            hwReport={hwReport}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
            onProfileChanged={onProfileChanged}
          />

          <TestingTab
            sections={["serial"]}
            projectDir=""
            refreshToken={refreshToken}
          />

          <IssuesAgentsTab
            sections={["agents"]}
            projectDir=""
            refreshToken={refreshToken}
          />
        </div>
      )}

      <ConfirmL3Modal
        open={pruneModalOpen}
        title={t("machineImagesPruneModalTitle")}
        description={t("machineImagesPruneModalDesc")}
        targetSummary={`${imagesReport?.dangling_count ?? 0} dangling (${formatImageBytesHuman(imagesReport?.dangling_size_bytes ?? 0)})`}
        confirmLabel={t("machineImagesPruneModalConfirm")}
        danger
        busy={pruneBusy}
        onCancel={() => setPruneModalOpen(false)}
        onConfirm={() => void handleConfirmPruneDangling()}
      />
      <ConfirmL3Modal
        open={orphanConfirmTarget !== null}
        title={t("machineOrphanVolumesClearModalTitle")}
        description={t("machineOrphanVolumesClearModalDesc", {
          id: orphanConfirmTarget?.id ?? "",
        })}
        targetSummary={orphanConfirmTarget?.compose_project ?? undefined}
        confirmLabel={t("machineOrphanVolumesClearModalConfirm")}
        danger
        busy={orphanBusy}
        onCancel={() => setOrphanConfirmTarget(null)}
        onConfirm={() => void handleConfirmClearOrphanVolume()}
      />
    </div>
  );
}
