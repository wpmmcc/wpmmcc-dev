import { ShieldAlert, ShieldCheck } from "lucide-react";
import type { HardwareReport_Serialize } from "../bindings";
import AssociatedResourcesPanel from "../components/AssociatedResourcesPanel";
import AssociationMappingPanel from "../components/AssociationMappingPanel";
import BoardTab from "../components/BoardTab";
import CloudCollabTab from "../components/CloudCollabTab";
import DeliveryTab from "../components/DeliveryTab";
import IssuesAgentsTab from "../components/IssuesAgentsTab";
import OverviewTab from "../components/OverviewTab";
import TestingTab from "../components/TestingTab";
import WorkspaceSafetyTab from "../components/WorkspaceSafetyTab";
import { useI18n, type MessageKey } from "../i18n";
import type {
  IndexedProjectDto,
  ProfileRuntimeInfo,
  RunningServiceSummaryDto,
} from "../services/bridge";
import type { GlobalViewId, ProjectViewId } from "../shell/navigation";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, EmptyHint, Panel, PanelHeader } from "../shell/primitives";
import EnvironmentView from "./EnvironmentView";

interface Props {
  view: ProjectViewId;
  projectDir: string;
  activeProject: IndexedProjectDto | null;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  hwReport: HardwareReport_Serialize | null;
  runningServices: readonly RunningServiceSummaryDto[];
  servicesError: string | null;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onProfileChanged: () => void;
  onNavigateView: (view: ProjectViewId) => void;
  onGoMachine: () => void;
  onGoGlobal: (view: GlobalViewId) => void;
  onOpenWizard: () => void;
  onOpenTrustModal: () => void;
  onBackToHome: () => void;
}

const TIP_BY_VIEW: Record<ProjectViewId, MessageKey> = {
  overview: "tipOverview",
  environment: "tipEnvironment",
  resources: "tipResources",
  board: "tipBoard",
  preview: "tipPreview",
  issues: "tipIssues",
  safety: "tipSafety",
  collab: "tipCollab",
  delivery: "tipDelivery",
};

export default function ProjectViews({
  view,
  projectDir,
  activeProject,
  refreshToken,
  profileInfo,
  hwReport,
  runningServices,
  servicesError,
  onSelectProjectDir,
  onProjectsChanged,
  onProfileChanged,
  onNavigateView,
  onGoMachine,
  onGoGlobal,
  onOpenWizard,
  onOpenTrustModal,
  onBackToHome,
}: Props) {
  const { t } = useI18n();
  const trusted = activeProject?.exec_trusted_by_human !== false;

  if (!projectDir.trim()) {
    return (
      <div className="mx-auto max-w-6xl space-y-4">
        <EmptyHint>
          <div className="space-y-3">
            <p>{t("shellNoProjectSelected")}</p>
            <div className="flex justify-center gap-2">
              <Button size="sm" variant="secondary" onClick={onBackToHome}>
                {t("shellBackToHome")}
              </Button>
              <Button size="sm" onClick={onOpenWizard}>
                {t("shellNewProjectBtn")}
              </Button>
            </div>
          </div>
        </EmptyHint>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <TipBanner key={view} id={`project-${view}`}>
        {t(TIP_BY_VIEW[view])}
      </TipBanner>

      {view === "overview" && (
        <>
          <AssociatedResourcesPanel
            projectDir={projectDir}
            projectId={activeProject?.project_id}
            refreshToken={refreshToken}
            runningServices={runningServices}
            onNavigateView={onNavigateView}
            onGoGlobal={onGoGlobal}
            onGoMachine={onGoMachine}
          />
          <OverviewTab
            sections={["mainline", "spec"]}
            projectDir={projectDir}
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            hwReport={hwReport}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
            onProfileChanged={onProfileChanged}
            onNavigate={onNavigateView}
            onOpenWizard={onOpenWizard}
          />
        </>
      )}

      {view === "environment" && (
        <EnvironmentView
          projectDir={projectDir}
          activeProject={activeProject}
          refreshToken={refreshToken}
          runningServices={runningServices}
          servicesError={servicesError}
          hwReport={hwReport}
          onProjectsChanged={onProjectsChanged}
          onNavigateView={onNavigateView}
          onGoMachine={onGoMachine}
        />
      )}

      {view === "resources" && (
        <div className="space-y-4" data-testid="project-resources-view">
          <AssociatedResourcesPanel
            projectDir={projectDir}
            projectId={activeProject?.project_id}
            refreshToken={refreshToken}
            runningServices={runningServices}
            onNavigateView={onNavigateView}
            onGoGlobal={onGoGlobal}
            onGoMachine={onGoMachine}
          />
          <AssociationMappingPanel
            projectDir={projectDir}
            refreshToken={refreshToken}
            onGoServers={() => onGoGlobal("servers")}
          />
        </div>
      )}

      {view === "board" && (
        <BoardTab
          projectDir={projectDir}
          projectId={activeProject?.project_id}
          refreshToken={refreshToken}
        />
      )}

      {view === "preview" && (
        <TestingTab
          sections={["proxy", "runner"]}
          projectDir={projectDir}
          refreshToken={refreshToken}
        />
      )}

      {view === "issues" && (
        <IssuesAgentsTab projectDir={projectDir} refreshToken={refreshToken} />
      )}

      {view === "safety" && (
        <>
          <Panel>
            <PanelHeader
              title={t("shellTrustPanelTitle")}
              desc={t("shellTrustPanelDesc")}
              action={
                !trusted && activeProject ? (
                  <Button
                    size="sm"
                    data-testid="trust-project-panel-btn"
                    onClick={onOpenTrustModal}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{t("trustProjectBtn")}</span>
                  </Button>
                ) : null
              }
            />
            <div className="flex flex-wrap items-center gap-2 px-4 py-3.5 text-xs text-ink-700">
              <span>{t("shellTrustCurrentStatus")}</span>
              <Badge tone={trusted ? "good" : "warn"}>
                {trusted ? (
                  <>
                    <ShieldCheck className="h-3 w-3" />
                    <span>{t("shellTrustBadgeTrusted")}</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="h-3 w-3" />
                    <span>{t("shellTrustBadgeUntrusted")}</span>
                  </>
                )}
              </Badge>
              {trusted && <span className="text-ink-500">{t("shellTrustAlreadyTrusted")}</span>}
            </div>
          </Panel>

          <WorkspaceSafetyTab
            sections={["checkpoints", "secrets", "templates", "l3", "operations"]}
            projectDir={projectDir}
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
          />
        </>
      )}

      {view === "collab" && (
        <CloudCollabTab
          sections={["identity", "localBundle", "assist", "netSync"]}
          projectDir={projectDir}
          refreshToken={refreshToken}
          profileInfo={profileInfo}
          onProjectsChanged={onProjectsChanged}
          onNavigateProjectView={onNavigateView}
        />
      )}

      {view === "delivery" && (
        <DeliveryTab
          sections={["delivery", "guides"]}
          projectDir={projectDir}
          refreshToken={refreshToken}
        />
      )}
    </div>
  );
}
