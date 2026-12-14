# 文档 02：总体技术架构、开源合规防火墙与 Monorepo 规划

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-02`（对应文件名 `02-technical-architecture-and-oss-compliance.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [00-project-charter-and-positioning.md](./00-project-charter-and-positioning.md) |
| **下游关联文档** | [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [06-agent-integration-skills-and-plugins.md](./06-agent-integration-skills-and-plugins.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md), [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | 全仓 `Cargo.toml`, `crates/*`, `apps/*`, `registry/*` |

---

## 一、五层解耦技术架构（自研控制面 + 开源引擎编排）

吸取旧原型“直接魔改或耦合多个母体易陷入升级泥潭、入口逻辑膨胀击穿总线”的教训，`wpmmcc-dev` 采用 **「统一自研 Rust 控制面 + 未魔改开源引擎 Sidecar/库编排 + 局部规范借鉴」** 的五层六边形架构：

```mermaid
flowchart TB
    subgraph L1["1. 四端零业务薄壳层 (Thin Surfaces)"]
        UI["Tauri 2 桌面端\n(React + TS + shadcn/ui + tauri-specta)"]
        CLI["wpmmcc-dev CLI\n(clap + --json + --profile)"]
        MCP["wpmmcc-dev-mcp\n(官方 rmcp: stdio-first · 11 L0-L2 / 0 L3)"]
        Portal["官网与创作者管理台\n(apps/web-portal)"]
    end

    subgraph L2["2. Rust 统一稳定内核 (Core Control Plane)"]
        Bus["CommandBus 单总线 + L0~L3 安全红线 + 单写者守护"]
        HW["hw-advisor\n(硬件/GPU/WSL2/串口/磁盘诊断)"]
        PM["pm-engine\n(FS+gix 真源 / SQLite FTS5 / 模板引擎)"]
        Preview["preview-proxy\n(Axum 本地反代抓错 / 表单测试 / 串口)"]
        P2P["p2p-sync\n(iroh QUIC E2EE + 远程协助 + 增量同步)"]
        Delivery["delivery\n(Gitleaks 规则扫描 / 离线交付包 / DEPLOY.md)"]
    end

    subgraph L3["3. 私有化运行时与环境编排层"]
        RM["runtime-mgr\n(按需下载 / mirrors.json 2秒测速 / SHA256 / 离线导入)"]
        EP["env-providers\n(Trait: EnvironmentProvider)"]
    end

    subgraph L4["4. 宽松许可开源引擎 Sidecar / 库"]
        S1["Docker Engine / Compose v2 CLI\n(Colima+Lima / Docker CE · 2026-12-05 Q20收敛)"]
        S2["Mise (MIT) + uv (MIT/Apache) + Pixi (BSD-3)"]
        S3["Caddy (Apache-2.0) + mkcert (BSD-3) + Ollama (MIT)"]
        S4["二三期：FVM (MIT) / PlatformIO & Arduino CLI (Apache-2.0)"]
    end

    subgraph L5["5. 轻云端商业服务与外部独立系统"]
        Cloud["cloud-api (Rust Axum + PG + Redis) + R2/OSS CDN"]
        Relay["relay-server (基于 MIT/Apache iroh-relay 定制限速计量)"]
        Ext["外部 Git 与看板同步 API：GitHub / Gitee / Forgejo / Plane"]
    end

    UI --> Bus
    CLI --> Bus
    MCP --> Bus
    Bus --> HW
    Bus --> PM
    Bus --> Preview
    Bus --> P2P
    Bus --> Delivery
    Bus --> EP
    EP --> RM
    EP --> S1
    EP --> S2
    EP --> S3
    EP --> S4
    P2P <--> Relay
    PM <--> Cloud
    Portal <--> Cloud
    PM -.->|"board.sync.external (L3 显式授权)"| Ext
```

---

## 二、商业化开源合规防火墙（不可逾越的法务底线）

因为模板体系、项目管理协同与云端中转明确走**商业闭源 / Open-Core** 路线，全仓严格执行**三区许可隔离制度**：

| 合规分区 | 允许许可类型 | 适用范围 | 合规规则 |
|---|---|---|---|
| **核心安全区（可闭源商用）** | **MIT / Apache-2.0 / BSD-2 / BSD-3 / ISC** | `apps/desktop`、`crates/*`、`apps/cloud-api`、`apps/relay-server`、`apps/web-portal` | 可自由修改、静态编译并闭源商业分发；CI 自动通过 `cargo-deny` 校验依赖许可证 |
| **独立文件隔离区（谨慎使用）** | **MPL-2.0** | 如三期可选的串口 crate `serialport` 或可选的外部 `DevPod` 调用 | 仅在独立文件/进程边界使用；若修改了 MPL-2.0 源文件须保留其文件级开源声明，不传染其余闭源模块 |
| **外部进程/API 隔离区** | **GPLv3 / AGPLv3** | `Forgejo` (GPLv3)、`Plane` (AGPLv3)、`1Panel` (GPLv3)、`Komodo` (GPLv3) | **零源码嵌入、零随包捆绑**！`Forgejo / Plane` 仅允许用户自行部署并在显式 L3 确认后通过 HTTP REST API 同步看板（`board.sync.external`）；`1Panel / Komodo` 仅通过离线交付包与 `DEPLOY.md` 由用户手动导入（零服务器直连/零面板 API 触发） |
| **严禁进入选型黑名单** | **GPLv2-only / BSL / SSPL / 商业收费软件** | Docker Desktop、OrbStack 闭源本体、Dokploy 商业版、n8n SUL 等 | **绝不捆绑、绝不内置**；仅限 `hw-advisor` 探测用户电脑上自己是否已经安装，如已安装则礼貌兼容复用 |

---

## 三、全分层开源项目选型总矩阵（六平台合规验证）

> **六平台基线**：`win-x64`、`win-arm64`、`darwin-x64`、`darwin-arm64`、`linux-x64`、`linux-arm64`。

| 所属层 | 选定开源项目 | 开源协议 | 六平台支持实况 | 集成形态与工程取舍说明 |
|---|---|---|---|---|
| **桌面壳与通信** | **Tauri 2** + **`tauri-specta`** | MIT / Apache-2.0 | ✅ 全六平台 | 安装包 ~15MB；全纯 Rust `rustls` TLS 避开 OpenSSL 交叉编译坑；`tauri-specta` 消灭 `ts-rs` 符号链接跨端故障 |
| **MCP 与 CLI** | **`rmcp` (official Rust SDK)** + **`clap`** | Apache-2.0 / MIT | ✅ 全六平台 | `rmcp` 采用 **stdio-first**（`transport-io`，拒绝固定端口静态 Token HTTP MCP）+ `schemars` 自动 Schema；`clap` 提供单二进制 CLI |
| **容器底座** | **标准 Docker Engine (`docker` + `docker compose v2`)**<br>*(macOS: Colima+Lima · Win: WSL2 Docker CE · Linux: Docker CE)* | MIT / Apache-2.0 | ✅ 全六平台开源载体 | **2026-12-05 已按 [Q20](./architecture/00-open-questions.md) 与 [架构 16](./architecture/16-unified-docker-and-smart-image-rules.md) 从早期 `Podman + bollard` 草案收敛**：以外部 `docker compose` CLI 对接标准开源 Docker 引擎（已有 Docker Desktop/OrbStack 仅做探测复用，绝不捆绑闭源本体）；`recipe-parser` 保留 `"podman-compose"` 兼容别名 |
| **多语言运行时** | **Mise** + **uv** *(+ Pixi 待开放)* | MIT / Apache-2.0 / BSD-3 | ✅ 全六平台（均为 Rust 单二进制） | Mise 管 Node/Go/Rust/PHP/Java/Flutter；uv 管常规 Python；`Pixi` 已有 `runtime-mgr` 镜像目录资产，暂待 `recipe-parser` 开放 service provider |
| **本地路由 HTTPS** | **Caddy** + **mkcert** | Apache-2.0 / BSD-3 | ✅ 全六平台（Go 单二进制） | 私有托管，负责 `https://*.localhost` 本地域名路由与本地静态/反代服务 |
| **本地 LLM** | **Ollama** | MIT | ✅ 全六平台（原生 Metal/CUDA/ROCm/CPU） | 宿主机原生调用 GPU，绝不装进 Linux 容器；Rust 内核通过 HTTP API 管控模型生命周期 |
| **本地 Git 引擎** | **gitoxide (`gix`)** | MIT / Apache-2.0 | ✅ 全六平台 | 纯 Rust 实现，零 C 库 `libgit2` 编译依赖，支撑影子快照与跨端增量差异 |
| **本地索引** | **SQLite (`rusqlite` bundled + WAL + FTS5)** | Public Domain / MIT | ✅ 全六平台 | 仅作可 1 秒重建的衍生查询索引，真源永远留在项目目录文件 |
| **P2P 与中转** | **`iroh`** + **`iroh-relay`** | MIT / Apache-2.0 | ✅ 全六平台 | 纯用户态 QUIC E2EE，不装虚拟网卡不冲突 Clash/VPN；基于 `iroh-relay` 定制 10Mbps 限速与 1TB 计量中转 |
| **硬件探测** | **`sysinfo`** + **`hwscan`** / **`gfxinfo`** + **`wgpu`** + **`nvml-wrapper`** | MIT / Apache-2.0 | ✅ 全六平台（含 WSL2 `/dev/dxg`） | 多层降级探测真实内存、磁盘、NVIDIA CUDA、Apple Metal 与 USB 串口 |
| **交付构建与安检** | **Railpack** + **Gitleaks 规则** | MIT / OSS | ✅ Linux 容器 BuildKit 统一执行 | 取代进入维护模式的 Nixpacks；发版前强制正则+熵扫描拦截密钥 |
| **部分参考借鉴** | **Vibe Kanban** (Apache-2.0)、**OpenSpec** (MIT)、**Copier** (MIT)、**FlyEnv** (BSD-3) | MIT / Apache-2.0 / BSD-3 | — | 借鉴看板/Worktree/Delta 变更/活模板更新/`FlyEnv` 本地栈配方；**不直接 Fork**（规避 FlyEnv 缺官方 Win ARM64 与合并包袱，也不引入 DevPod 放缓维护风险） |
| **二三期扩展引擎** | **FVM** (MIT)、**PlatformIO Core** (Apache-2.0)、**Arduino CLI** (Apache-2.0)、**serialport** (MPL-2.0) | MIT / Apache-2.0 / MPL-2.0 | ✅ 全六平台 | 二期接 App 移动/桌面构建；三期接嵌入式编译与串口监视 |

---

## 四、Monorepo 工程目录规划

```text
wpmmcc-dev/
├── Cargo.toml                        # Rust Workspace（启用 workspace.lints 与 cargo-deny 合规检查）
├── pnpm-workspace.yaml               # 前端与官网包管理
├── crates/
│   ├── protocol/                     # 纯数据契约、错误码、L0~L3 权限标签、tauri-specta 导出
│   ├── core-bus/                     # 唯一 CommandBus、门禁中间件、单写者守护、EventBus、--profile 隔离
│   ├── hw-advisor/                   # CPU/RAM/GPU/WSL2/磁盘/代理/驱动探测与系统配置协助
│   ├── runtime-mgr/                  # 私有化运行时托管、mirrors.json 2秒并发测速、SHA256、离线导入
│   ├── env-providers/                # EnvironmentProvider Trait 及各引擎实现
│   ├── pm-engine/                    # FS/gix 真源、SQLite FTS5、软规范引擎、.tplpkg 活模板引擎
│   ├── p2p-sync/                     # iroh P2P 打洞、远程协助 RPC、增量同步与 E2EE 密钥隔离
│   ├── preview-proxy/                # Axum 本地反代 Web 探针、run.json 表单运行器、串口桥
│   ├── delivery/                     # 密钥扫描、标准离线交付包生成器与多平台 DEPLOY.md 渲染
│   ├── agent-adapters/               # 声明式热更扫描与 TOML/JSONC 无损配置注入
│   ├── app-cli/                      # 纯薄壳 CLI 二进制 (wpmmcc-dev)
│   └── app-mcp/                      # 纯薄壳 MCP 二进制 (wpmmcc-dev-mcp, 基于 rmcp)
├── apps/
│   ├── desktop/                      # Tauri 2 + React 19 + TS + shadcn/ui 桌面工作台
│   ├── web-portal/                   # 官网、会员购买、模板市场与万级授权管理后台
│   ├── cloud-api/                    # 轻云端控制面 (Rust Axum + PostgreSQL + Redis + R2/OSS)
│   └── relay-server/                 # 商业计量中转服务 (基于 iroh-relay 扩展票据鉴权/10Mbps/1TB 计量)
├── registry/                         # 轨道 B 可热更新静态资产（mirrors.json, agent-adapters.json, 免费模板）
└── .github/workflows/                # 六平台构建、代码签名、契约防漂移、L3 越权门禁、E2E
```

---

## 五、目录物理三权分立与 `--profile` 自举隔离

为保障升级、卸载、多实例调试与测试绝对互不污染，全系统严格执行物理目录三权分立：

| 目录角色 | 默认路径 | 存放内容 | 生命周期与隔离策略 |
|---|---|---|---|
| **1. 无状态程序安装目录** | Win: `%LOCALAPPDATA%\wpmmcc-dev\`<br/>Mac: `/Applications/wpmmcc-dev.app` | 主程序二进制与内置前端静态资源 | 升级整包替换，卸载彻底清空，严禁写入用户数据 |
| **2. 应用数据与私有运行时 (`WPMMCC_HOME`)** | `~/.wpmmcc-dev/`<br/>（支持一键搬家子目录） | `settings.json`、`daemon.json`、`index.sqlite`、`bin/wpmmcc-dev-mcp`、`runtimes/`、`backups/`、`logs/` | 升级完整保留；卸载默认保留；`bin/wpmmcc-dev-mcp` 路径永久固定 |
| **3. 用户项目工作区** | `~/wpmmcc-projects/`（可自由指定盘符） | 项目源码、`wpmmcc.json`、`workspace.toml`、`specs/`、`board/`、`issues/`、`releases/` | **永久受保护**，任何更新、卸载或软件重装绝不触碰删除 |

* **`--profile <name>` 隔离机制（专为 Dogfooding 自举与 E2E 设计）**：传入 `--profile dev` 或 `--profile test-e2e` 时，桌面端、CLI 与守护进程自动切换为独立的数据目录 `~/.wpmmcc-dev-<profile>/`、独立的单实例锁 ID 与独立的守护进程 Socket，彻底解决“用本应用开发/测试本应用新版本”时新旧进程互撞的问题。
