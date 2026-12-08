import { Server } from "lucide-react";
import RemoteDeployPanel from "../components/RemoteDeployPanel";
import { useI18n } from "../i18n";
import TipBanner from "../shell/TipBanner";
import { Panel, PanelHeader } from "../shell/primitives";

interface Props {
  projectDir: string;
  refreshToken: number;
}

/** T04 global Servers rail — remote targets / Staging / RemoteDeployPanel. */
export default function ServersView({ projectDir, refreshToken }: Props) {
  const { t } = useI18n();

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="servers-workbench">
      <TipBanner id="servers">{t("tipServers")}</TipBanner>

      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Server className="h-3.5 w-3.5" />
              {t("shellGlobalServers")}
            </span>
          }
          desc={t("shellGlobalServersDesc")}
        />
        <div className="space-y-2 px-4 py-3 text-xs text-ink-600">
          <p>{t("serversWorkbenchIntro")}</p>
          {!projectDir.trim() && (
            <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900">
              {t("serversWorkbenchNeedProject")}
            </p>
          )}
        </div>
      </Panel>

      <RemoteDeployPanel projectDir={projectDir} refreshToken={refreshToken} />
    </div>
  );
}
