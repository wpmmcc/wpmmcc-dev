# 文档 09：标准化离线交付打包、密钥安全与多平台部署指引规范

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-09`（对应文件名 `09-delivery-packaging-and-external-triggers.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md) |
| **下游关联文档** | [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/delivery` |

---

## 一、交付核心原则：锁定纯离线边界 + 标准产物独立可跑

严格锁定产品边界：**`wpmmcc-dev` 专注于本地开发、测试验收，以及生成脱离工具即可独立上线的标准离线交付包与部署文档——绝不连接用户生产服务器，绝不在应用内收集服务器 IP/域名、SSH 私钥/密码或第三方服务器面板 API Token。**

点击交付导出时，内核将离线生成完整交付目录 `<project>/releases/vX.Y.Z/`，并由人类通过 L3 确认导出带**流式 SHA-256 校验**（不将整包读入内存）与碰撞免疫命名的标准归档包 `<project>/releases/<slug>-<proj8>-vX.Y.Z-delivery.tar.gz`（同时原子追加记录至本地 `.wpmmcc-dev/export-history.json`，损坏时自动备份 `.corrupt-*.bak` 而不静默清空）；导出前输出体量与大文件清单，生成 `Dockerfile` 严格遵循项目统一解析的 JS 包管理器（`workspace.toml` → `package.json#packageManager` → lockfile → `npm`）。

### 标准交付包目录结构

```text
releases/
├── <slug>-<proj8>-v1.0.0-delivery.tar.gz  # 碰撞免疫（<=64 字符小写 ASCII）一键离线交付压缩包
└── v1.0.0/
    ├── release-manifest.json              # 机器可读清单（含 deploy_slug、compose_project_name、必填环境变量键名、健康检查入口、SHA256）
    ├── DEPLOY.md                          # 固定 6 章节大白话离线部署文档（含标准 Compose / 1Panel / 宝塔 / Coolify & Dokploy 指引）
    ├── .env.prod.example                  # 生产环境变量模板（带中文说明，绝不含任何真实密钥）
    ├── deploy/                            # 按项目技术栈自动生成对应的生产启动产物
    │   ├── Dockerfile                     # Web/API/Monorepo/AI 服务：多阶段非 root 构建（自动适配 Python / Node / Go 等技术栈）
    │   ├── docker-compose.prod.yml        # 一键 Compose（含小写规范 image、healthcheck 与 restart: unless-stopped，兼容 1Panel/宝塔）
    │   ├── init-env.sh                    # 可执行离线密钥初始化脚本（0755）：从 .env.prod.example 生成 0600 权限 .env 并填充强随机密码
    │   ├── models.lock                    # AI 项目：Ollama/权重版本校验清单与硬件要求
    │   ├── schedule.example               # 后端脚本：systemd / cron / 容器定时运行示例
    │   └── firmware/                      # 硬件项目（三期）：编译固件 .bin/.hex 与接线烧录白话指南
    └── app/                               # 干净源码或编译产物（已物理剔除 .wpmmcc-dev/、node_modules/、.env、缓存）
```

### `DEPLOY.md` 强制 6 章节规范
通过领域模板、内核渲染与 `SKILL.md` 引导外部 Agent 同步维护 `DEPLOY.md`，必须涵盖：
1. 服务器/运行环境最低要求（CPU / RAM / VRAM / 开放端口）；
2. 上线前准备清单（域名解析、`.env.prod.example` 各密钥获取指引与 `sh deploy/init-env.sh` 离线密钥生成步骤）；
3. 3 步快速启动指南（含 **标准 Linux Docker Compose / 1Panel / 宝塔面板 / Coolify & Dokploy** 离线上传与图形化导入指引）；
4. 首次运行验证方法（访问哪条健康链接或运行哪条自检命令）；
5. 数据备份与版本回滚步骤；
6. 3–5 条高频常见报错排查速查。

---

## 二、发版前 5 项硬性安全体检与 Compose 碰撞免疫重写（Release Preflight Gate）

每次准备离线交付包或准备推送 Git 远程仓库前，`crates/delivery` 内核强制运行 5 项离线检查，任意一项命中高危立即拦截并高亮定位文件与行号：

1. **分块二进制 / UTF-16 / 高危密钥库敏感凭据防泄漏门禁（`K23` · 集成 Gitleaks MIT 规则集）**：
   * 采用**分块流式 `regex::bytes::Regex`**（带跨块重叠滑窗）直接扫描原始字节流，避免大文件 OOM 或因非 UTF-8 字节绕过文本扫描；
   * 同步识别 **UTF-16LE / UTF-16BE** 编码的敏感凭据（含 BOM 与零字节交错 ASCII 密钥模式），严厉拦截残留真实 `.env` 文件、API Key（`sk-`、云厂商 AK/SK、数据库连接串）与私钥内容；
   * **高危密钥库与私钥扩展名硬黑名单**：无论是否可读文本，一律硬拦截 `.p12`、`.pfx`、`.jks`、`.keystore`、`.kdbx`、`.key`、`.pem`、`.der` 文件进入交付物；
   * 超过扫描体积阈值的普通媒体/二进制资产给出结构化非阻断 **`AdvisoryWarning`**（透明告警而不静默跳过）。
2. **本地硬编码地址扫描**：标记代码与生产配置中硬编码的回环 HTTP URL。Compose `services.<service>.healthcheck.test` 中单行 exec 形式的 `curl`/`wget` 回环探针不是应用访问地址，仍执行密钥扫描。Ghost、BookStack 和 n8n 的离线包要求使用者在目标环境填写 `PUBLIC_URL`，不复用本机预览地址。
3. **环境变量对齐核验**：核对代码中读取的环境变量键名是否已全部登记在 `.env.prod.example` 与 `release-manifest.json`。
4. **无关缓存物理剔除确认**：强制过滤 `.git/`、`.wpmmcc-dev/`、`node_modules/`、`.venv/`、`target/`、`__pycache__/` 与测试截图。
5. **生产编排静态校验与 Compose 碰撞免疫重写（`N-01` / `E-01` / `F-01`）**：
   * 验证 `docker-compose.prod.yml`（如有）包含服务重启策略、`healthcheck` 探活路径、碰撞免疫命名与非硬编码密码引用。
   * **非 `external` 资源与变量名自动前缀（`N-01` / `E-01`）**：对非 `external: true` 的 `volumes`、`networks` 与 `container_name`（包括变量形式 `${...}`）自动注入 `{compose_ns}-` 前缀（如 `{compose_ns}-${...}`），彻底杜绝同一宿主机/面板部署多套项目时的卷、网络或容器名冲突；显式标记 `external: true` 的外部资源保持原样。
   * **`build + image` 重写与同文件兄弟服务联动（`F-01`）**：同时声明 `build` 与本地 `image` 的服务统一重写为碰撞免疫标签 `{compose_ns}-{svc}:{ver}`，并**联动改写同一 Compose 文件中仅引用该本地镜像的兄弟服务**；若 `image` 显式包含远端 registry 域名（如 `ghcr.io/...` 或自定义镜像仓域名），则保留原远端引用并发出清晰告警。
   * **`build: { args: ... }` 缺省 `context` 注入**：对象形式 `build` 块若省略 `context`，内核自动补全默认构建上下文以确保离线构建稳定通过。

---

## 三、本地多环境 `.env` 可视化安全表单与 Fail-Closed OS 钥匙串（`K18` / `K16`）

针对小白最容易弄丢或泄露本地开发密码的痛点，桌面端「交付与打包」视图提供**本地环境变量与密钥表单**：
* 支持多 Profile 本地切换（例如 `local-dev` / `staging-test`），参数修改自动保存局部历史版本支持一键回退；
* **OS 钥匙串默认 Fail-Closed 策略（`K18`）**：
  * 本地开发密钥、可选云端账号令牌与 Git Token 在生产默认 Profile（`default`）下**强制存储于系统原生钥匙串**（`keyring` Crate：macOS Keychain / Windows Credential Manager / Linux Secret Service），绝不以明文写入 SQLite 或项目配置文件；**应用内绝不收集或存储任何生产服务器地址、SSH 私钥/密码或第三方服务器面板 API Token**；
  * 当系统钥匙串未解锁或不可用时，**默认 Fail-Closed 报错（`ErrorCode::KeyringUnavailable`）并引导用户解锁系统钥匙串，绝不静默降级落盘为明文文件**；
  * 仅在用户显式配置环境变量 **`WPMMCC_SECRET_BACKEND=file`**、在桌面设置中手动开启文件降级开关，或处于隔离的测试/开发非默认 Profile 时，才允许使用 `profile.data_dir/secrets-vault.json`（`0600` 权限 + Profile 级 `fs2` 串行锁）；
  * **钥匙串恢复自动回迁**：一旦系统钥匙串恢复可用，内核自动将遗留 fallback 文件中的密钥迁移回 OS 钥匙串并安全清理 fallback 文件。
* **密钥库损坏只拒不覆写（`K16`）**：`secrets-vault.json` 发生截断或 JSON 损坏时严格 Fail-Closed 报错并保留原文件，绝不视为空表 `{}` 在下次写入时覆盖清空已有密钥（详见 [compatibility.md](./compatibility.md)）。
* 对外部 Agent 工具永远只暴露缺失的**键名清单**（`["DB_PASSWORD", "OPENAI_API_KEY"]`），物理封死向大模型透传真实密钥值的通道。

---

## 四、离线平台部署指南与可复制编排包指引（Offline Platform Deployment Guides）

**离线路径永久保留**：用户可在本地完成导出后，将 `.tar.gz` 与 `DEPLOY.md` 中的可复制指令用于任意目标平台，无需本应用联网。

**可选 Secret-Broker 远程路径（ARCH-18 / Q26–Q29）**：本应用可在用户 L3 授权下，由内核通过 `russh` / 面板 REST **代持 Keyring 凭据**执行探测与部署；`release.trigger` 仍禁止；凭据与明文主机密钥不得进入 Agent/MCP/项目源码/`.tplpkg`。离线表如下：

| 目标部署平台 | 离线交付方式与合规边界 | 推荐操作流程（全部在用户自有服务器/面板完成） |
|---|---|---|
| **标准 Linux + Docker Compose** | 纯离线 `.tar.gz` + `deploy/init-env.sh` + `docker-compose.prod.yml`（零远程连接） | 将 `<slug>-<proj8>-vX.Y.Z-delivery.tar.gz` 上传至服务器并解压 -> 执行 `sh deploy/init-env.sh` 自动生成 `0600` 权限 `.env` -> 运行 `docker compose -f deploy/docker-compose.prod.yml up -d --build` |
| **1Panel** | 面板友好相对路径离线 Compose 包（1Panel 为 GPLv3，零源码嵌入、零 API Token 收集） | 在 1Panel 文件管理上传并解压交付包 -> 进入「容器 -> 编排 -> 创建编排」指向 `deploy/docker-compose.prod.yml` 并填入由 `init-env.sh` 或 `.env.prod.example` 准备好的环境变量 -> 点击启动 |
| **宝塔面板** | 离线 Docker 编排包与可视化 `.env` 表单指引（零源码嵌入、零 SSH/面板密钥收集） | 在宝塔文件管理上传解压交付包 -> 打开「Docker -> Compose 项目 -> 添加 Compose」选择 `deploy/docker-compose.prod.yml` -> 按 `DEPLOY.md` 核对端口映射与反向代理域名即可上线 |
| **Coolify / Dokploy** | 基于标准 `Dockerfile` / `docker-compose.prod.yml` 与用户自有 Git 仓库或离线上传包（零 API Token 收集） | 将干净交付目录推入用户自有 Git 仓库或上传至平台 -> 选择 `deploy/docker-compose.prod.yml`（或 `deploy/Dockerfile`） -> 按 `.env.prod.example` 在平台面板填写生产密钥并触发构建 |

### AI 与生产环境的绝对防火墙（纯离线导出 + L3 人类确认红线）

```mermaid
flowchart LR
    Agent["外部 Agent 工具\n(L2 权限：准备 Dockerfile / Compose / DEPLOY.md)"]
    Kernel["wpmmcc-dev 离线交付中心\n(L3 人类确认：5 项安全体检 + 打包 .tar.gz)"]
    Bundle["离线标准交付包\n(<slug>-<proj8>-vX.Y.Z-delivery.tar.gz\n+ DEPLOY.md + deploy/init-env.sh)"]
    Target["用户自有部署平台\n(Linux Compose / 1Panel / 宝塔 / Coolify / Dokploy)"]

    Agent -->|"1. prepare_release_artifacts"| Kernel
    Kernel -->|"2. 小白在 GUI 点「确认导出离线交付包」"| Bundle
    Bundle -->|"3. 用户按 DEPLOY.md 手动上传/导入自有服务器"| Target
    Kernel -.->|"可选：L3 授权后 Secret-Broker\nremote.*（凭据仅 Keyring，MCP 0 L3）"| Target
```

