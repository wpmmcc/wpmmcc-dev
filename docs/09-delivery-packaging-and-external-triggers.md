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

点击交付导出时，内核将离线生成完整交付目录 `<project>/releases/vX.Y.Z/`，并由人类通过 L3 确认导出带 SHA-256 校验与碰撞免疫命名的标准归档包 `<project>/releases/<slug>-<proj8>-vX.Y.Z-delivery.tar.gz`（同时原子追加记录至本地 `.wpmmcc-dev/export-history.json`，损坏时自动备份 `.corrupt-*.bak` 而不静默清空）。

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

## 二、发版前 5 项硬性安全体检（Release Preflight Gate）

每次准备离线交付包或准备推送 Git 远程仓库前，`crates/delivery` 内核强制运行 5 项离线检查，任意一项命中高危立即拦截并高亮定位文件与行号：

1. **敏感凭据防泄漏扫描（集成 Gitleaks MIT 规则集）**：正则 + 香农熵扫描全目录，严厉拦截残留真实 `.env` 文件、私钥（`.pem` / `id_rsa`）、API Key（`sk-`、云厂商 AK/SK、数据库连接串）。
2. **本地硬编码地址扫描**：拦截代码与生产配置中未抽离为环境变量的 `localhost:`、`127.0.0.1:`、`*.localhost`。
3. **环境变量对齐核验**：核对代码中读取的环境变量键名是否已全部登记在 `.env.prod.example` 与 `release-manifest.json`。
4. **无关缓存物理剔除确认**：强制过滤 `.git/`、`.wpmmcc-dev/`、`node_modules/`、`.venv/`、`target/`、`__pycache__/` 与测试截图。
5. **生产编排静态校验**：验证 `docker-compose.prod.yml`（如有）包含服务重启策略、`healthcheck` 探活路径、碰撞免疫项目名与非硬编码密码引用。

---

## 三、本地多环境 `.env` 可视化安全表单与 OS 钥匙串

针对小白最容易弄丢或泄露本地开发密码的痛点，桌面端「交付与打包」视图提供**本地环境变量与密钥表单**：
* 支持多 Profile 本地切换（例如 `local-dev` / `staging-test`），参数修改自动保存局部历史版本支持一键回退；
* 本地开发密钥、可选云端账号令牌与 Git Token **统一存储于系统原生钥匙串（`keyring` Crate：macOS Keychain / Windows Credential Manager / Linux Secret Service）**，绝不以明文写入 SQLite 或配置文件；**应用内绝不收集或存储任何生产服务器地址、SSH 私钥/密码或第三方服务器面板 API Token**；
* 对外部 Agent 工具永远只暴露缺失的**键名清单**（`["DB_PASSWORD", "OPENAI_API_KEY"]`），物理封死向大模型透传真实密钥值的通道。

---

## 四、离线平台部署指南与可复制编排包指引（Offline Platform Deployment Guides）

`wpmmcc-dev` 不内置 SSH 客户端，也不向第三方服务器面板发起任何远程 HTTP Webhook/API 调用（CLI/Protocol 物理移除 `release.trigger` 与 `russh` 依赖）。用户在本地完成导出后，直接将 `.tar.gz` 离线交付包与 `DEPLOY.md` 中的可复制指令用于任意目标平台：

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
    Kernel -.->|"❌ 物理隔离：\n绝不连接客户服务器、绝不收集 SSH/面板凭据"| Target
    Kernel -->|"2. 小白在 GUI 点「确认导出离线交付包」"| Bundle
    Bundle -->|"3. 用户按 DEPLOY.md 手动上传/导入自有服务器"| Target
```
