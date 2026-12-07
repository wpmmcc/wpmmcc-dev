# 08 标准化离线打包与交付物生成

## 1 定位与边界

在完成开发与人工测试验收后，团队既需要**一键生成标准化的自包含离线交付包（零密钥泄露、命名空间冲突隔离）**以交付给运维人员或客户，也需要保留**脱敏排错诊断快照**以辅助远程排查：

- **发布前硬门禁 (`release.preflight`)**：在打包或发布前自动扫描配置完整性、`.env`/私钥明文泄露风险、符号链接逃逸、容器生产最佳实践，并联动提醒未清零缺陷或待测看板卡。
- **离线自包含交付物 (`release.prepare` / `release.export`)**：生成标准化 `releases/v<version>/` 目录与 `<deploy_slug>-v<version>-delivery.tar.gz` 离线压缩包（附 SHA-256 摘要），内置 **POSIX `0o755` `deploy/init-env.sh` 密钥初始化助手**、锁定镜像摘要（`deploy/image-digests.lock.json`）及按业务场景裁剪的 **`DEPLOY.md` 运维说明**。
- **命名空间强隔离**：通过 `effective_deploy_slug` 生成唯一 Docker Compose 工程名 `-p <deploy_slug>`（含项目 ID 短尾码），确保同服务器部署多套项目互不冲突。
- **多生态离线引导 & 脱敏诊断归档**：桌面端提供 Docker Compose、1Panel、宝塔面板、Coolify/Dokploy 离线操作命令面板；`diagnostics.export` 生成严格剔除密钥与 `.env` 的排障包。

---

## 2 架构与代码位置

| 模块 / 文件 | 核心职责 |
|---|---|
| [../../crates/delivery/src/lib.rs](../../crates/delivery/src/lib.rs) | 实现 `run_release_preflight`、`validate_delivery_entrypoints`、`prepare_release_bundle_with_docker`、`export_release_archive_with_docker`、`render_init_env_sh`、`render_deploy_md_with_context` 与发布历史持久化 |
| [../../crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs) | 分发 `release.*` / `deploy.history.list` 与 `handle_diagnostics_export`（执行日志头部+尾部安全截断优先及正则脱敏） |
| [../../crates/protocol/src/lib.rs](../../crates/protocol/src/lib.rs) | 定义 `ReleasePreflightReport`、`DeployHistoryRecord`、`DeployHistoryReport` 等结构体 |
| 桌面端视图 | [DeliveryTab.tsx](../../apps/desktop/src/components/DeliveryTab.tsx) & [deliveryController.ts](../../apps/desktop/src/controllers/deliveryController.ts) |

---

## 3 功能清单

| 功能 | 命令 ID | 权限级 | 入口（桌面 · CLI · MCP） |
|---|---|---|---|
| **发版前门禁预检** | `release.preflight` | `L0Read` | 桌面 (`DeliveryTab`) · CLI (`release preflight`) · 无 MCP |
| **生成/刷新待发布工作目录** | `release.prepare` | `L2ControlledEnv` | 桌面 · CLI (`release prepare`) · MCP (`prepare_release_artifacts`) |
| **打包最终离线 `.tar.gz` 并入账** | `release.export` | `L3HumanOnly` | 桌面 (`DeliveryTab`, 弹窗确认) · CLI（需 `--ui-ticket`） · 禁止 MCP |
| **读取当前交付清单 JSON** | `release.export.manifest` | `L0Read` | 桌面 · CLI (`release manifest`) · 无 MCP |
| **查询版本导出与历史台账** | `deploy.history.list` | `L0Read` | 桌面 (`DeliveryTab`) · CLI · 无 MCP |
| **导出宿主机与服务脱敏诊断包** | `diagnostics.export` | `L1LocalSoftWrite` | 桌面 · CLI (`diagnostics export`) · 无 MCP |

---

## 4 业务流

### 4.1 标准化发版打包（`preflight -> prepare -> export`）

```mermaid
flowchart TD
    Pre["1. L0 release.preflight\n入口校验+源码/dist密钥扫描\n符号链接逃逸+Compose规范+未决缺陷/卡片"] --> Pass{"是否存在阻塞型 Error?"}
    Pass -->|"是"| Block["阻断打包并输出定位行号与修复提示"]
    Pass -->|"否 (允许含 Advisory Warning)"| Prep["2. L2 release.prepare\n写入 releases/v{version}/:\napp/ + deploy/ + .env.prod.example + DEPLOY.md"]
    Prep --> Digest["3. 可选调用本地 Docker 解析\ndeploy/image-digests.lock.json\n+ 写出 release-manifest.json"]
    Digest --> Exp["4. L3 release.export (人类拍板)\n流式过滤真实 secrets/* 与 .env*\n设置 deploy/init-env.sh 为 0o755"]
    Exp --> Out["产出 {deploy_slug}-v{version}-delivery.tar.gz\n计算流式 SHA-256 并写入 export-history.json"]
```

### 4.2 客户机离线部署接收端流程（含 `deploy/init-env.sh`）

```mermaid
sequenceDiagram
    participant Ops as 运维人员 / 客户机 (离线目标服务器)
    participant Tar as "{deploy_slug}-v{ver}-delivery.tar.gz"
    participant Script as "deploy/init-env.sh (0o755)"
    participant Engine as "Docker Compose / 面板"

    Ops->>Tar: 1. 上传并 tar -xzf 解压至发布目录
    Ops->>Script: 2. 执行 sh deploy/init-env.sh
    Script-->>Ops: 从 .env.prod.example 生成 .env 并检查 secrets/*.example
    Note over Script: 检测是否仍存在占位符或空必填密钥\n补齐后自动执行 chmod 600 收紧文件权限
    Ops->>Engine: 3. 运行 docker compose -p {deploy_slug} --env-file .env -f deploy/docker-compose.prod.yml up -d --build
    Engine-->>Ops: 4. 请求 health_check_path 返回 HTTP 200
```

---

## 5 数据与存储

### 5.1 离线交付目录与归档标准结构（`releases/v<version>/`）

| 路径 | 角色与内容说明 |
|---|---|
| `app/` | 纯净代码与可交付 `dist/` 产物（严格禁止包含任何真实 `.env` / `.env.<tier>`） |
| `deploy/docker-compose.prod.yml` | 生产容器编排文件（附 `restart:`、`healthcheck:`、端口/项目名 `-p <deploy_slug>` 隔离规范） |
| `deploy/Dockerfile` / `deploy/Caddyfile` | 按项目类型可选随附的镜像构建文件与反向代理规则 |
| `deploy/image-digests.lock.json` | 镜像不可变内容摘要锁（`schema_version: "1.0"`, 记录每个服务关联镜像的 `RepoDigests`） |
| `deploy/init-env.sh` | **独立自检引导脚本（tar 归档模式强制 `0o755`）**：校验外部 API Key、占位符与 `chmod 600` 密钥权限 |
| `secrets/*.example` | 密钥文件占位模板（tar 导出阶段会显式跳过非 `.example` 的真实 `secrets/*`） |
| `.env.prod.example` | 合并声明与代码扫描所需的生产环境变量键列表 |
| `DEPLOY.md` | 按 6 大 `ProjectProfile`（Web / Script / AiLlm / Monorepo / App / Hardware）量身定制的 6 段式离线部署文档，附 `external` 共享资源与 Cron 主服务提醒 |
| `release-manifest.json` | 机器可读的交付元数据清单（含 `deploy_slug`、`compose_project_name`、`required_env_keys`、`required_secret_files`、`external_shared_resources`、`advisory_warnings`、`deploy_entry`） |
| `../<deploy_slug>-v<version>-delivery.tar.gz` | 可分发的单文件离线交付归档包 |

### 5.2 发布台账与脱敏诊断包

- **`.wpmmcc-dev/export-history.json`**：以原子写追加记录每次导出时间戳、版本号、归档路径、字节数与 `manifest_sha256`/归档 SHA-256。
- **`diagnostics.tar.gz`**（`handle_diagnostics_export`）：收集宿主机指纹、服务日志及 `desktop_shell` 日志（优先保留关键头部+最新尾部且做 UTF-8 安全字符边界截断），全量通过秘密值脱敏过滤且永不纳入任何 `.env` 文件。

---

## 6 安全与权限

- **零实密钥泄漏三道关**：
  1. `run_release_preflight` 扫描源码与待交付文件拒绝私钥及未列外常规密钥文件；
  2. `prepare_release_bundle_with_docker` 在复制到 `app/` 时再次阻断 `.env` 及非 `.example`/`.sample` 的 `.env.*`；
  3. `export_release_archive_with_docker` 在流式打包 `.tar.gz` 时硬编码剔除真实 `.env*` 与非 `.example` 的 `secrets/*`，同时验证 `dist/` 目录及父路径无任何符号链接穿越风险（`ensure_no_symlink_components_and_contained`）。
- **发版与遗留问题门禁联动**：`scan_open_issues_and_board` 会在 `Testing` 列尚有待验卡片或项目仍有 `Open` / `InProgress` / `ReadyForRetest` / `Reopened` 缺陷时在预检报告中强制告警，辅助团队规避“带病发版”。
- **Agent 隔离与 L3 把关**：MCP 仅授权 `prepare_release_artifacts`（`release.prepare` L2 生成待交付草稿）；真正签发版本台账和生成可对外交付 `.tar.gz` 的 `release.export` 严格保留在 `L3HumanOnly`。

---

## 7 测试与验证

| 验证层级 | 测试来源 / 脚本 | 覆盖内容（2026-12-07 实测基线） |
|---|---|---|
| **Rust 单元测试** | `cargo test -p wpmmcc-delivery -p wpmmcc-core-bus` | **delivery 35 · core-bus 93**，全量通过；验证 `preflight` 泄露拦截、`dist` 符号链接阻断、`0o755 init-env.sh` 实测从 pending -> placeholder 拒绝 -> real value ready (`chmod 600`) 状态流、`DEPLOY.md` 多工程隔离与 Cron 主服务名渲染、诊断包截断与零 `.env` 导出 |
| **前端控制层单元测试** | [../../apps/desktop/tests/deliveryCommands.test.mjs](../../apps/desktop/tests/deliveryCommands.test.mjs) | **5 passed**，校验离线指南拼装命令（`-p <deploy_slug>`、`sh deploy/init-env.sh` 等） |
| **端到端综合验证** | [../../scripts/verify-iss-01-23.py](../../scripts/verify-iss-01-23.py)<br/>[../../scripts/verify-beginner-workflow-e2e.py](../../scripts/verify-beginner-workflow-e2e.py)<br/>[../../scripts/verify-fix-review-r01-17.py](../../scripts/verify-fix-review-r01-17.py) | 动态跑通 `release.preflight` -> `prepare` -> L3 `release.export` 打包、导出历史记录与 `diagnostics.export` 脱敏归档 |

---

## 8 相关文档

- 上游架构决策：[../architecture/15-integrated-environment-acceptance.md](../architecture/15-integrated-environment-acceptance.md) · [../architecture/18-remote-deployment-broker-and-plan.md](../architecture/18-remote-deployment-broker-and-plan.md)
- 容器配置前置依赖：[./06-containers-and-environments.md](./06-containers-and-environments.md)
- 自动化远程部署控制面：[./09-remote-server-deployment.md](./09-remote-server-deployment.md)
