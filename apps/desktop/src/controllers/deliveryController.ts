import { translate, type Locale } from "../i18n";

export interface ComposeProjectNameInput {
  matchedHistoryComposeProjectName?: string | null;
  preparedComposeProjectName?: string | null;
}

export function resolveComposeProjectName(input: ComposeProjectNameInput): string {
  const fromHistory = input.matchedHistoryComposeProjectName?.trim();
  if (fromHistory) {
    return fromHistory;
  }
  const fromPrepared = input.preparedComposeProjectName?.trim();
  if (fromPrepared) {
    return fromPrepared;
  }
  return "<compose_project_name>";
}

export interface OfflineDeployCommandsInput {
  archiveName: string;
  targetDirName: string;
  composeProjectName: string;
  locale?: Locale;
}

export interface OfflineDeployCommands {
  standardComposeCmd: string;
  onePanelCmd: string;
  baotaCmd: string;
  coolifyDokployCmd: string;
  rollbackCmd: string;
}

export function buildOfflineDeployCommands(
  input: OfflineDeployCommandsInput
): OfflineDeployCommands {
  const { archiveName, targetDirName, composeProjectName, locale = "zh" } = input;
  const projectName = composeProjectName.trim() || "<compose_project_name>";
  const tr = (
    key: Parameters<typeof translate>[1],
    vars?: Record<string, string | number>
  ) => translate(locale, key, vars);

  const standardComposeCmd = [
    `mkdir -p ${targetDirName}`,
    `tar -xzf ${archiveName} -C ${targetDirName}`,
    `cd ${targetDirName}`,
    `sh deploy/init-env.sh`,
    `docker compose -p ${projectName} -f deploy/docker-compose.prod.yml --env-file .env up -d --build`,
  ].join("\n");

  const onePanelCmd = [
    tr("deliveryCmd1Panel1", { archive: archiveName, dir: targetDirName }),
    `cd /opt/apps/${targetDirName}`,
    `sh deploy/init-env.sh`,
    tr("deliveryCmd1Panel2"),
    `#    /opt/apps/${targetDirName}/deploy/docker-compose.prod.yml`,
    tr("deliveryCmd1Panel3"),
  ].join("\n");

  const baotaCmd = [
    tr("deliveryCmdBaota1", { archive: archiveName, dir: targetDirName }),
    `cd /www/wwwroot/${targetDirName}`,
    `sh deploy/init-env.sh`,
    tr("deliveryCmdBaota2"),
    tr("deliveryCmdBaota3", { dir: targetDirName }),
    tr("deliveryCmdBaota4"),
    `docker compose -p ${projectName} -f deploy/docker-compose.prod.yml --env-file .env up -d --build`,
  ].join("\n");

  const coolifyDokployCmd = [
    tr("deliveryCmdCoolify1"),
    `tar -xzf ${archiveName} -C ${targetDirName} && cd ${targetDirName}`,
    `sh deploy/init-env.sh`,
    tr("deliveryCmdCoolify2"),
    tr("deliveryCmdCoolify3"),
    tr("deliveryCmdCoolify4"),
    tr("deliveryCmdCoolify5"),
  ].join("\n");

  const rollbackCmd = `docker compose -p ${projectName} -f deploy/docker-compose.prod.yml --env-file .env up -d`;

  return {
    standardComposeCmd,
    onePanelCmd,
    baotaCmd,
    coolifyDokployCmd,
    rollbackCmd,
  };
}
