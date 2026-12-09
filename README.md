# wpmmcc-dev：跨平台标准化本地开发环境、人机规范协同与项目交付平台

> **双边中立平台定位**：连接**非技术/低基础用户（甲方）**与**外部 AI Agent 工具（乙方）**。免费免登录即可初始化本机硬件体检、多引擎容器/运行时环境、规范化项目管理与标准交付打包；面向专业模板创作者与协同团队提供会员制模板授权与 P2P/中转加密协同。

---

## 一、核心定位与设计铁律

`wpmmcc-dev` 不是另一个聊天式 AI IDE，也不接管线上生产服务器运维，而是聚焦于以下 **4 大核心职责**：

1. **本机硬件系统协助 + 多引擎环境编排**：自动体检 CPU/内存/GPU 显存/WSL2/串口驱动/代理冲突，按项目目标动态组合 **Docker Engine + Docker Compose v2 / Mise / uv / Pixi / Caddy / mkcert / Ollama**（以及二三期的 App / 智能硬件工具链；配方仍兼容历史 `"podman-compose"` 别名），零污染私有托管在 `~/.wpmmcc-dev/runtimes/`。
2. **零内置 LLM 的人机规范共创（软引导 + 硬红线）**：小白填极简启动卡，外部专业 Agent 通过官方 `wpmmcc-dev` CLI 与 `wpmmcc-dev-mcp` 反向发起白话澄清并起草规格书与验收单；流程采用**软规范引导（不卡死编码与提测）**，安全守死 **L3 人类独占红线**（项目作用域监禁、路径穿越拦截、`.env` 隔离脱敏、人类独占离线交付导出；MCP 严格 **11 / 0 L3**）。
3. **跨平台图形界面 + 完整 CLI/MCP 同源控制面**：基于 **Rust 统一内核 + Tauri 2 + React/TS** 构建，所有业务能力收口在 `CommandBus`，编译期通过 `tauri-specta`、`clap` 与官方 Rust MCP SDK `rmcp`（**stdio-first**，`MCP_CONTRACT_VERSION = "2.1"`，严格注册 **11 个 L0–L2 工具、0 个 L3**，单项目 `cwd` 囚笼，拒绝固定端口静态 Token HTTP MCP）同源暴露。
4. **可闭源商用的分层生态**：核心客户端、项目管理引擎、模板引擎、P2P 协同与云端控制面严格采用 **MIT / Apache-2.0 / BSD-3** 宽松依赖（彻底零 GPL/AGPL 源码传染）；协作平台（GitHub、Gitee、Forgejo、Plane）仅在用户显式 L3 授权下通过外部 HTTP API 同步看板/Issue（`board.sync.external`）；离线交付包与 `DEPLOY.md` 永久可用；可选 Secret-Broker 远程部署仅经应用内 `remote.*` + 人类 L3/Staging 租约，生产写仍须人工签核。

---

## 二、总体架构速览

```mermaid
flowchart TB
    subgraph Client["wpmmcc-dev 桌面端与同源控制面 (Tauri 2 + Rust · 可闭源商用)"]
        UI["5 视图极简 GUI (React + TS + tauri-specta)"]
        CLI["wpmmcc-dev CLI (--json / --profile)"]
        MCP["wpmmcc-dev-mcp (rmcp: stdio-first · 11 L0-L2 / 0 L3)"]
        Bus["Rust 统一内核 (CommandBus + L0~L3 安全红线)"]
        HW["本机硬件/系统协助 (hw-advisor)"]
        Env["多引擎环境组合编排 (Docker Compose v2 / Mise / uv / Pixi / Caddy / Ollama)"]
        PM["本地项目管理 + 活模板引擎 + Axum 反代预览探针 + 标准交付打包"]
        P2P["P2P 加密协同引擎 (自建 Ed25519 + ChaCha20-Poly1305 E2EE)"]
        UI --> Bus
        CLI --> Bus
        MCP --> Bus
        Bus --> HW
        Bus --> Env
        Bus --> PM
        Bus --> P2P
    end

    ExtAgent["外部 AI Agent 工具\n(Claude Code / Codex / TRAE / WorkBuddy / Qoder / Cursor 等)"]
    ExtBoard["外部 Git 与看板托管平台\n(GitHub / Gitee / Forgejo / Plane)"]
    OfflineBundle["纯离线交付包\n(.tar.gz + DEPLOY.md · 手动导入 1Panel / 宝塔 / Coolify / Dokploy)"]
    Cloud["轻云端商业控制面\n(官网 OAuth / $15 年费 / 万级模板 ACL / 10Mbps 计量中转)"]

    ExtAgent <-->|"CLI / MCP / AGENTS.md / SKILL.md"| MCP
    PM -.->|"board.sync.external (L3 显式授权)"| ExtBoard
    PM -->|"release.export (L3 · 离线交付基线)"| OfflineBundle
    P2P <-->|"优先直连 (TCP/UDP); 兜底走自建 app-relay 计量中转"| Cloud
```

---

## 三、六大支持平台与商业化分层

### 1. 全平台支持矩阵

| 操作系统 | x86_64 架构 | ARM64 架构 | 打包与关键兜底机制 |
|---|---|---|---|
| **Windows** | `win-x64` | `win-arm64` | NSIS 每用户安装免 UAC、代码签名、WSL2/驱动检测、C 盘一键搬家 |
| **macOS** | `darwin-x64` | `darwin-arm64` | 签名与公证、AppleHV/Rosetta 检测、Metal 统一内存检测 |
| **Linux** | `linux-x64` | `linux-arm64` | `ubuntu-22.04` LTS 基线构建、AppImage/DEB、NVIDIA/Wayland 防白屏兜底 |

### 2. 商业化与免费权益概览

| 权益项 | 免费版（免登录即用） | 付费会员（$15 / 年 · 官网登录） | 增值流量包（$3 / 1 TB） |
|---|---|---|---|
| **本地硬件/系统体检、多引擎环境、CLI/MCP、本地项目管理、交付打包** | 全功能 · 不限项目 | 全功能 · 不限项目 | — |
| **导入模板** | 无限导入公开免费模板 | 免费模板 + 被授权的指定付费模板 | — |
| **发布与授权模板** | 仅本地私有复用 | 最多发布 **100 个**模板；支持公开或指定 **10,000+** 付费用户使用 | — |
| **共享项目（P2P 协作）** | — | 创建或加入最多 **100 个**共享项目，单项目最多 **5 人** | — |
| **官方中转兜底流量** | — | 默认赠送 **1 TB**（最高带宽 **10 Mbps**，P2P 直连免费不限速） | 用完叠加 **$3 / 1 TB** |

---

## 四、立项文档全集索引

完整阅读拓扑、模块映射矩阵与术语基准表请先参阅：[docs/README.md](./docs/README.md)。

| 文档编号 | 文档标题与链接 | 核心内容摘要 |
|---|---|---|
| **治理总览** | [AGENTS.md](./AGENTS.md) / [docs/compatibility.md](./docs/compatibility.md) | 仓库级 AI Agent 与贡献者红线、原子写与错误处理铁律、SQLite/JSON 兼容性与迁移规范；活跃批次见 [modular-workspace-evolution/11](./docs/modular-workspace-evolution/11-active-execution-plan.md) |
| **索引总表** | [docs/README.md](./docs/README.md) · [docs/panorama/README.md](./docs/panorama/README.md) | 角色阅读导图、文档双向依赖拓扑、文件级 `Code -> Doc -> Test` 追溯矩阵与全局常量词典；全景架构/业务流入口 |
| **DOC-00** | [00-project-charter-and-positioning.md](./docs/00-project-charter-and-positioning.md) | 立项背景、双边中立平台定位、核心边界铁律与 12 项锁定决策 |
| **DOC-01** | [01-business-architecture-and-commercialization.md](./docs/01-business-architecture-and-commercialization.md) | 市场竞品对标、6 大业务域、零内置 LLM 共创、软硬治理、商业化与单位经济核算 |
| **DOC-02** | [02-technical-architecture-and-oss-compliance.md](./docs/02-technical-architecture-and-oss-compliance.md) | 五层技术架构、商业开源合规防火墙、六平台开源选型矩阵、Monorepo 与物理隔离 |
| **DOC-03** | [03-hardware-advisor-and-multi-engine-env.md](./docs/03-hardware-advisor-and-multi-engine-env.md) · [ARCH-16](./docs/architecture/16-unified-docker-and-smart-image-rules.md) | 本机硬件/系统协助、**Docker Engine + Compose v2** 统一容器底座、`workspace.toml` 与镜像加速 |
| **DOC-04** | [04-template-standard-and-acl-ecosystem.md](./docs/04-template-standard-and-acl-ecosystem.md) | `.tplpkg` 标准、6 类模板差异规范、活模板升级、万级付费用户 ACL 与 CDN 授权 |
| **DOC-05** | [05-unified-control-plane-cli-mcp-protocol.md](./docs/05-unified-control-plane-cli-mcp-protocol.md) | `CommandBus` 单总线、**11 个** stdio-first L0–L2 MCP 工具（0 L3）、有界等待/幂等对账、`B3` 执行信任门禁 |
| **DOC-06** | [06-agent-integration-skills-and-plugins.md](./docs/06-agent-integration-skills-and-plugins.md) | 外部 Agent 三层渐进对接（`AGENTS.md` / `SKILL.md` / MCP）、10+ 工具热更矩阵与防呆 |
| **DOC-07** | [07-ui-ux-and-domain-adaptive-interaction.md](./docs/07-ui-ux-and-domain-adaptive-interaction.md) | 5 视图桌面信息架构、6 类项目动态 UI 适配、Axum 反代预览抓错与防呆体验 |
| **DOC-08** | [08-p2p-collaboration-cloud-and-billing.md](./docs/08-p2p-collaboration-cloud-and-billing.md) | 双维项目管理、**自建** E2EE P2P + `app-relay` 计量中转（非 iroh）、10Mbps/年费 1TB、回环 PKCE 与邀请制协作 |
| **DOC-09** | [09-delivery-packaging-and-external-triggers.md](./docs/09-delivery-packaging-and-external-triggers.md) · [ARCH-18](./docs/architecture/18-remote-deployment-broker-and-plan.md) | 离线交付基线 + 可选 Secret-Broker 远程；Fail-Closed 钥匙串与多平台 `DEPLOY.md` |
| **DOC-10** | [10-qa-sre-dogfooding-and-roadmap.md](./docs/10-qa-sre-dogfooding-and-roadmap.md) | 六层 QA 测试防线、六平台 CI 签名与双轨更新、自举压测（Dogfooding）与分期路线 |
| **DOC-11** | [11-public-beta-readiness-and-iteration-plan.md](./docs/11-public-beta-readiness-and-iteration-plan.md) | 公测成熟度、本地 Mock 水位与生产门禁（签名/真机/实付仍外置） |
