import { Square } from "lucide-react";
import type { HardwareReport_Serialize } from "../bindings";
import DeliveryTab from "../components/DeliveryTab";
import OverviewTab from "../components/OverviewTab";
import TestingTab from "../components/TestingTab";
import { useI18n } from "../i18n";
import type { ProfileRuntimeInfo, RunningServiceSummaryDto } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  hwReport: HardwareReport_Serialize | null;
  runningServices: readonly RunningServiceSummaryDto[];
  stoppingServices: boolean;
  servicesNotice: string | null;
  servicesError: string | null;
  onStopAllServices: () => void;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onProfileChanged: () => void;
}

export default function MachineView({
  refreshToken,
  profileInfo,
  hwReport,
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

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="machine">{t("tipMachine")}</TipBanner>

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
            <div role="alert" className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
              {servicesError}
            </div>
          )}
          {servicesNotice && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
              {servicesNotice}
            </div>
          )}
          {runningServices.length === 0 ? (
            <EmptyHint>{t("shellRunningServicesEmpty")}</EmptyHint>
          ) : (
            <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
              {runningServices.map((svc) => (
                <div
                  key={`${svc.project_id}:${svc.worktree_id ?? ""}:${svc.service_id}`}
                  className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs"
                >
                  <div className="flex items-center gap-2 font-medium text-ink-900">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" />
                    <span>{svc.project_name}</span>
                    {svc.worktree_id && <code>{svc.worktree_id}</code>}
                    <span className="text-ink-400">·</span>
                    <code className="text-ink-700">{svc.service_id}</code>
                  </div>
                  <div className="flex items-center gap-3 font-mono text-[11px] text-ink-500">
                    {svc.port !== null && <span>:{svc.port}</span>}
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
        sections={["hardware", "runtimes"]}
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

      <TestingTab
        sections={["serial"]}
        projectDir=""
        refreshToken={refreshToken}
      />
    </div>
  );
}
