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
  const { archiveName, targetDirName, composeProjectName } = input;
  const projectName = composeProjectName.trim() || "<compose_project_name>";

  const standardComposeCmd = [
    `mkdir -p ${targetDirName}`,
    `tar -xzf ${archiveName} -C ${targetDirName}`,
    `cd ${targetDirName}`,
    `sh deploy/init-env.sh`,
    `docker compose -p ${projectName} -f deploy/docker-compose.prod.yml --env-file .env up -d --build`,
  ].join("\n");

  const onePanelCmd = [
    `# 1. 在 1Panel「文件」中上传并解压 ${archiveName} 至 /opt/apps/${targetDirName}`,
    `cd /opt/apps/${targetDirName}`,
    `sh deploy/init-env.sh`,
    `# 2. 进入 1Panel「容器 -> 编排 -> 创建编排」，选择路径模式指向:`,
    `#    /opt/apps/${targetDirName}/deploy/docker-compose.prod.yml`,
    `#    并加载同级 .env 后点击确认启动`,
  ].join("\n");

  const baotaCmd = [
    `# 1. 在宝塔面板「文件」上传 ${archiveName} 并解压至 /www/wwwroot/${targetDirName}`,
    `cd /www/wwwroot/${targetDirName}`,
    `sh deploy/init-env.sh`,
    `# 2. 进入宝塔「Docker -> Compose -> 添加 Compose 项目」`,
    `#    选择 /www/wwwroot/${targetDirName}/deploy/docker-compose.prod.yml 并启动`,
    `#    或直接在终端运行:`,
    `docker compose -p ${projectName} -f deploy/docker-compose.prod.yml --env-file .env up -d --build`,
  ].join("\n");

  const coolifyDokployCmd = [
    `# 1. 先在本机或目标机解压并生成安全随机密钥模板:`,
    `tar -xzf ${archiveName} -C ${targetDirName} && cd ${targetDirName}`,
    `sh deploy/init-env.sh`,
    `# 2. 在 Coolify / Dokploy 新建 Docker Compose 应用:`,
    `#    - Compose 文件路径填写: deploy/docker-compose.prod.yml`,
    `#    - 将 .env 中生成的环境变量复制粘贴到面板 Environment Variables`,
    `#    - 点击 Deploy 启动（全程无需向 wpmmcc-dev 提供任何服务器地址或凭据）`,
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
