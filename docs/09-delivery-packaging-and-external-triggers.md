# 文档 09：标准化交付打包、密钥安全与外部部署触发器规范

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-09`（对应文件名 `09-delivery-packaging-and-external-triggers.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md) |
| **下游关联文档** | [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/delivery`, `registry/deploy-triggers/` |

---

## 一、交付核心原则：标准产物独立可跑 + 极薄外部触发

严格遵守立项边界：**`wpmmcc-dev` 不接管生产服务器运维**。不论用户是否使用外部服务器面板，点击交付时平台都必须生成一份**脱离 `wpmmcc-dev` 也能独立上线或运行**的标准交付包（存放在 `<project>/releases/vX.Y.Z/` 并支持一键导出 `.zip` / `.tar.zst`）。

### 标准交付包目录结构

```text
releases/v1.0.0/
├── release-manifest.json      # 机器可读清单（含最低硬件要求、必填环境变量键名、健康检查入口、SHA256）
├── DEPLOY.md                  # 固定 6 章节大白话部署与运行文档（供小白/运维人员照做）
├── .env.prod.example          # 生产环境变量模板（带中文说明，绝不含任何真实密钥）
├── deploy/                    # 按项目 profile 自动生成对应的生产启动产物
│   ├── Dockerfile             # Web/API/AI 服务：多阶段非 root 构建（结合 Railpack 计划）
│   ├── docker-compose.prod.yml# 一键 Compose（含健康检查与 restart: unless-stopped，兼容 1Panel/宝塔）
│   ├── models.lock            # AI 项目：Ollama/权重版本校验清单与硬件要求
│   ├── schedule.example       # 后端脚本：systemd / cron / 容器定时运行示例
│   └── firmware/              # 硬件项目（三期）：编译固件 .bin/.hex 与接线烧录白话指南
└── app/                       # 干净源码或编译产物（已物理剔除 .wpmmcc-dev/、node_modules/、.env、缓存）
```

### `DEPLOY.md` 强制 6 章节规范
通过领域模板与 `SKILL.md` 引导外部 Agent 同步维护 `DEPLOY.md`，必须涵盖：
1. 服务器/运行环境最低要求（CPU / RAM / VRAM / 开放端口）；
2. 上线前准备清单（域名解析与 `.env.prod.example` 各密钥获取指引）；
3. 3 步快速启动指南（含 **1Panel / 宝塔 / Coolify / Komodo** 图形化导入指引）；
4. 首次运行验证方法（访问哪条健康链接或运行哪条自检命令）；
5. 数据备份与版本回滚步骤；
6. 3–5 条高频常见报错排查速查。

---

## 二、发版前 5 项硬性安全体检（Release Preflight Gate）

每次生成交付包或准备推送 Git 远程仓库前，`crates/delivery` 内核强制运行 5 项离线检查，任意一项命中高危立即拦截并高亮定位文件与行号：

1. **敏感凭据防泄漏扫描（集成 Gitleaks MIT 规则集）**：正则 + 香农熵扫描全目录，严厉拦截残留真实 `.env` 文件、私钥（`.pem` / `id_rsa`）、API Key（`sk-`、云厂商 AK/SK、数据库连接串）。
2. **本地硬编码地址扫描**：拦截代码与生产配置中未抽离为环境变量的 `localhost:`、`127.0.0.1:`、`*.localhost`。
3. **环境变量对齐核验**：核对代码中读取的环境变量键名是否已全部登记在 `.env.prod.example` 与 `release-manifest.json`。
4. **无关缓存物理剔除确认**：强制过滤 `.git/`、`.wpmmcc-dev/`、`node_modules/`、`.venv/`、`target/`、`__pycache__/` 与测试截图。
5. **生产编排静态校验**：验证 `docker-compose.prod.yml`（如有）包含服务重启策略、`healthcheck` 探活路径与非硬编码密码引用。

---

## 三、多环境 `.env` 可视化安全表单与 OS 钥匙串

针对小白最容易弄丢或泄露密码的痛点，桌面端「交付与同步」视图提供**可视化环境变量与密钥表单**：
* 支持多 Profile 本地切换（例如 `local-dev` / `staging-test`），参数修改自动保存局部历史版本支持一键回退；
* 所有生产密钥、面板 API Token、云端账号令牌与 Git Token **统一存储于系统原生钥匙串（`keyring` Crate：macOS Keychain / Windows Credential Manager / Linux Secret Service）**，绝不以明文写入 SQLite 或配置文件；
* 对外部 Agent 工具永远只暴露缺失的**键名清单**（`["DB_PASSWORD", "OPENAI_API_KEY"]`），物理封死向大模型透传真实密钥值的通道。

---

## 四、极薄外部部署触发器（松耦合扩展，零运维包袱）

通过声明式配方或标准 `stdin/stdout` NDJSON 子进程扩展外部触发器，绝不在客户端内写死重运维逻辑：

| 外部触发器类别 | 开源协议边界 | 触发能力与定位 |
|---|---|---|
| **1Panel / 宝塔编排包与 API** | **外部 HTTP API 对接**（1Panel 为 GPLv3，零源码嵌入） | 一键生成面板友好相对路径 Compose 包；填好面板 URL 与 API Key 后可触发创建/重建编排并拉回脱敏部署状态 |
| **Coolify / Komodo 外部触发** | **外部 REST API / Webhook 对接**（Coolify Apache-2.0 / Komodo GPLv3，零源码嵌入） | 将交付包或 Git 仓库绑定到用户自有 Coolify/Komodo 实例，桌面端点一下触发发布构建并轮询上线健康状态 |
| **通用 SSH + Compose / Kamal 导出** | MIT 范式导出 | 导出 `deploy.yml` 与 `compose.prod.yml` 及一键执行命令，供用户贴进自有 VPS 或面板执行 |
| **静态站点与开源发行版触发** | 官方 API | 支持触发 GitHub / Gitee Releases 上传（客户端/硬件固件产物），或推送纯静态构建至 Cloudflare Pages / 阿里云 OSS / 腾讯云 COS |

### AI 与生产环境的绝对防火墙（L3 红线）

```mermaid
flowchart LR
    Agent["外部 Agent 工具\n(L2 权限：准备 Dockerfile / Compose / DEPLOY.md)"]
    Kernel["wpmmcc-dev 交付中心\n(L3 人类确认 + OS keyring 凭据注入)"]
    Ext["外部独立服务器面板\n(1Panel / Coolify / Komodo / Releases)"]

    Agent -->|"1. prepare_release_artifacts"| Kernel
    Kernel -.->|"❌ MCP 物理屏蔽：\n绝不暴露面板 Token 与发布触发工具"| Agent
    Kernel -->|"2. 小白在 GUI 点「确认触发发布」"| Ext
    Ext -->|"3. 若失败：日志经密钥脱敏后生成 deploy_failure Issue"| Kernel
    Kernel -->|"4. 回流脱敏诊断给 Agent 修复配置文件"| Agent
```
