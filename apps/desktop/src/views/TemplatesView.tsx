import { FolderPlus } from "lucide-react";
import WorkspaceSafetyTab from "../components/WorkspaceSafetyTab";
import { useI18n } from "../i18n";
import type { ProfileRuntimeInfo } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Button } from "../shell/primitives";

interface Props {
  projectDir: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onOpenWizard: () => void;
}

export default function TemplatesView({
  projectDir,
  refreshToken,
  profileInfo,
  onSelectProjectDir,
  onProjectsChanged,
  onOpenWizard,
}: Props) {
  const { t } = useI18n();

  const hasProjectDir = projectDir.trim().length > 0;

  return (
    <div className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="templates">{t("tipTemplates")}</TipBanner>

      <div className="flex flex-wrap items-center justify-between gap-2">
        {!hasProjectDir ? (
          <p className="text-xs text-slate-600">{t("templatesProjectHint")}</p>
        ) : (
          <span />
        )}
        <Button size="sm" onClick={onOpenWizard}>
          <FolderPlus className="h-3.5 w-3.5" />
          <span>{t("shellCtaOpenWizard")}</span>
        </Button>
      </div>

      <WorkspaceSafetyTab
        sections={
          hasProjectDir
            ? ["official", "cloudMarket", "templates"]
            : ["official", "cloudMarket"]
        }
        projectDir={projectDir}
        refreshToken={refreshToken}
        profileInfo={profileInfo}
        onSelectProjectDir={onSelectProjectDir}
        onProjectsChanged={onProjectsChanged}
      />
    </div>
  );
}
