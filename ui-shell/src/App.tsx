import AppChrome from "./components/AppChrome";
import CreateProjectWizard from "./components/CreateProjectWizard";
import GlobalSideRail from "./components/GlobalSideRail";
import ProjectMenuRail from "./components/ProjectMenuRail";
import TopBar from "./components/TopBar";
import AccountView from "./components/global/AccountView";
import HomeView from "./components/global/HomeView";
import MachineView from "./components/global/MachineView";
import SettingsView from "./components/global/SettingsView";
import TemplatesView from "./components/global/TemplatesView";
import BoardView from "./components/project/BoardView";
import CollabView from "./components/project/CollabView";
import DeliveryView from "./components/project/DeliveryView";
import EnvironmentView from "./components/project/EnvironmentView";
import IssuesView from "./components/project/IssuesView";
import OverviewView from "./components/project/OverviewView";
import PreviewView from "./components/project/PreviewView";
import SafetyView from "./components/project/SafetyView";
import { ToastStack } from "./components/ui/primitives";
import { ShellStoreProvider, useShellStore } from "./store/ShellStore";

function ShellRoot() {
  const {
    shell,
    activeProject,
    toasts,
    dismissToast,
    services,
    l3Queue,
    issues,
    setProjectView,
  } = useShellStore();

  const inProject = shell.kind === "project" && !!activeProject;
  const running = services.filter((s) => s.state === "running").length;
  const openIssues = activeProject
    ? issues.filter(
        (i) =>
          i.projectId === activeProject.id &&
          (i.status === "open" || i.status === "retest")
      ).length
    : 0;

  return (
    <>
      <AppChrome
        side={inProject ? <ProjectMenuRail /> : <GlobalSideRail />}
        top={<TopBar />}
        statusLeft={
          <>
            <span>{running} 服务运行中</span>
            {l3Queue.length > 0 && <span>L3 待批 {l3Queue.length}</span>}
            {inProject && openIssues > 0 && <span>待处理 Issue {openIssues}</span>}
          </>
        }
        statusRight={
          inProject && activeProject ? (
            <span>
              存储{" "}
              {Math.round(
                (activeProject.env.storageUsedMb /
                  activeProject.env.storageBudgetMb) *
                  100
              )}
              %
            </span>
          ) : null
        }
      >
        <div className="animate-soft-in h-full px-4 py-3 md:px-5 md:py-4">
          {inProject && activeProject ? (
            <>
              {!activeProject.trusted && (
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[12px] text-amber-950">
                  <span>未信任项目：环境启停与敏感操作已锁定。</span>
                  <button
                    type="button"
                    className="font-semibold underline"
                    onClick={() => setProjectView("safety")}
                  >
                    去处理
                  </button>
                </div>
              )}
              {shell.view === "overview" && <OverviewView project={activeProject} />}
              {shell.view === "environment" && (
                <EnvironmentView project={activeProject} />
              )}
              {shell.view === "board" && <BoardView project={activeProject} />}
              {shell.view === "preview" && <PreviewView project={activeProject} />}
              {shell.view === "issues" && <IssuesView project={activeProject} />}
              {shell.view === "safety" && <SafetyView project={activeProject} />}
              {shell.view === "collab" && <CollabView project={activeProject} />}
              {shell.view === "delivery" && <DeliveryView project={activeProject} />}
            </>
          ) : (
            <>
              {shell.kind === "global" && shell.view === "home" && <HomeView />}
              {shell.kind === "global" && shell.view === "templates" && (
                <TemplatesView />
              )}
              {shell.kind === "global" && shell.view === "machine" && <MachineView />}
              {shell.kind === "global" && shell.view === "account" && <AccountView />}
              {shell.kind === "global" && shell.view === "settings" && (
                <SettingsView />
              )}
            </>
          )}
        </div>
      </AppChrome>
      <CreateProjectWizard />
      <ToastStack items={toasts} onDismiss={dismissToast} />
    </>
  );
}

export default function App() {
  return (
    <ShellStoreProvider>
      <ShellRoot />
    </ShellStoreProvider>
  );
}
