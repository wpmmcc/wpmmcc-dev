import { Download, RefreshCw } from "lucide-react";
import WorkspaceSafetyTab from "../components/WorkspaceSafetyTab";
import { useI18n } from "../i18n";
import type {
  DiagnosticBundleReportDto,
  OwnerStatusDto,
  ProfileRuntimeInfo,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";

interface Props {
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  ownerStatus: OwnerStatusDto | null;
  ownerActionBusy: boolean;
  diagBusy: boolean;
  diagReport: DiagnosticBundleReportDto | null;
  onRestartOwner: (safeMode: boolean) => void;
  onExportDiagnostics: () => void;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  renderDiagSummary?: (report: DiagnosticBundleReportDto) => React.ReactNode;
}

export default function SettingsView({
  refreshToken,
  profileInfo,
  ownerStatus,
  ownerActionBusy,
  diagBusy,
  diagReport,
  onRestartOwner,
  onExportDiagnostics,
  onSelectProjectDir,
  onProjectsChanged,
  renderDiagSummary,
}: Props) {
  const { locale, setLocale, t } = useI18n();

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="settings">{t("tipSettings")}</TipBanner>

      <Panel>
        <PanelHeader
          title={t("shellSettingsLangTitle")}
          desc={t("shellSettingsLangDesc")}
        />
        <div className="flex flex-wrap gap-2 px-4 py-4">
          <Button
            size="sm"
            variant={locale === "zh" ? "primary" : "secondary"}
            onClick={() => setLocale("zh")}
          >
            {t("shellLangZh")}
          </Button>
          <Button
            size="sm"
            variant={locale === "en" ? "primary" : "secondary"}
            onClick={() => setLocale("en")}
          >
            {t("shellLangEn")}
          </Button>
        </div>
      </Panel>

      <WorkspaceSafetyTab
        sections={["updater"]}
        projectDir=""
        refreshToken={refreshToken}
        profileInfo={profileInfo}
        onSelectProjectDir={onSelectProjectDir}
        onProjectsChanged={onProjectsChanged}
      />

      <Panel>
        <PanelHeader
          title={t("shellSettingsDataTitle")}
          desc={t("shellSettingsDataDesc")}
          action={
            <Button
              size="sm"
              variant="secondary"
              disabled={diagBusy}
              onClick={onExportDiagnostics}
            >
              <Download className="h-3.5 w-3.5" />
              <span>{diagBusy ? t("exportingDiagnostics") : t("exportDiagnostics")}</span>
            </Button>
          }
        />
        <div className="space-y-3 px-4 py-4">
          <Field label={t("shellSettingsDataDirLabel")}>
            <div className="rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-xs text-ink-700">
              {profileInfo?.data_dir ?? "-"}
            </div>
          </Field>
          <Field label={t("shellSettingsRuntimesDirLabel")}>
            <div className="rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-xs text-ink-700">
              {profileInfo?.runtimes_dir ?? "-"}
            </div>
          </Field>
          {diagReport && renderDiagSummary && renderDiagSummary(diagReport)}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={t("shellSettingsOwnerTitle")}
          desc={t("shellSettingsOwnerDesc")}
          action={
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={ownerActionBusy}
                onClick={() => onRestartOwner(false)}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{t("shellSettingsRestartOwnerBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={ownerActionBusy}
                onClick={() => onRestartOwner(true)}
              >
                <span>{t("ownerRestartSafeBtn")}</span>
              </Button>
            </div>
          }
        />
        <div className="flex flex-wrap items-center gap-3 px-4 py-4 text-xs text-ink-700">
          <Badge tone={ownerStatus?.state === "ready" ? "good" : "warn"}>
            {ownerStatus?.state ?? "unknown"}
          </Badge>
          {ownerStatus && (
            <>
              <span>
                {t("ownerSupervisorRestartsMeta", {
                  count: ownerStatus.recent_restarts,
                  max: ownerStatus.max_restarts_per_window,
                })}
              </span>
              {ownerStatus.safe_mode && <Badge tone="warn">Safe Mode</Badge>}
              {ownerStatus.last_error && (
                <span className="font-mono text-rose-700">{ownerStatus.last_error}</span>
              )}
            </>
          )}
        </div>
      </Panel>
    </div>
  );
}
