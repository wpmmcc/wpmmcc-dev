import { Bot } from "lucide-react";
import IssuesAgentsTab from "../components/IssuesAgentsTab";
import { useI18n } from "../i18n";
import TipBanner from "../shell/TipBanner";
import { Panel, PanelHeader } from "../shell/primitives";

interface Props {
  projectDir: string;
  refreshToken: number;
}

/** T04 global Agents rail — IssuesAgentsTab agent section focused. */
export default function AgentsView({ projectDir, refreshToken }: Props) {
  const { t } = useI18n();

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="agents-workbench">
      <TipBanner id="agents-workbench">{t("tipAgentsWorkbench")}</TipBanner>

      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Bot className="h-3.5 w-3.5" />
              {t("shellGlobalAgents")}
            </span>
          }
          desc={t("shellGlobalAgentsDesc")}
        />
        <div className="space-y-2 px-4 py-3 text-xs text-ink-600">
          <p>{t("agentsWorkbenchIntro")}</p>
          <ol className="list-decimal space-y-1 pl-4">
            <li>{t("agentsLayerDetect")}</li>
            <li>{t("agentsLayerInstall")}</li>
            <li>{t("agentsLayerMcp")}</li>
          </ol>
        </div>
      </Panel>

      <IssuesAgentsTab
        projectDir={projectDir}
        refreshToken={refreshToken}
        sections={["agents", "runs"]}
      />
    </div>
  );
}
