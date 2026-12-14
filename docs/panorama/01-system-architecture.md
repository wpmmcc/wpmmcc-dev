# 01 总体系统架构与统一控制面

## 1 定位与边界

`wpmmcc-dev` 采用 **“桌面端控制面主导 + 单 Owner 运行时守护进程 + 瘦 CLI / MCP 适配 + 纯 Rust 内核领域包”** 的本地优先架构。核心原则：

- **单一真相源**：所有业务规则、权限校验、密钥代持与磁盘写入全部收敛在 `crates/core-bus` 及其调用的领域 Crates 中；桌面端 React UI、CLI 与 MCP Server 均不直接修改状态库或绕过门禁。
- **单实例互斥与可重连**：每个配置文件隔离环境（`--profile <name>`）至多存在一个激活的 `OwnerServer` HTTP 守护进程，由文件锁与状态文件协同保证进程级互斥。
- **人机边界清晰**：外部 AI Agent 通过受限 MCP 工具（仅 L0–L2）与 CLI 协作；涉及密钥、规格冻结、验收结单、模板覆盖、离线导出与生产发布的 **46 项 L3 指令** 必须经人类在桌面端审批。

---

## 2 架构与代码位置

### 2.1 分层拓扑

```mermaid
flowchart TB
    subgraph Surfaces["交互入口层（零业务核心逻辑）"]
        UI["桌面端 React UI\napps/desktop/src"]
        CLI["统一命令行 wpmmcc-dev\ncrates/app-cli"]
        MCP["MCP stdio 服务 wpmmcc-dev-mcp\ncrates/app-mcp"]
        CloudWeb["云端门户 SPA\napps/web-portal"]
    end

    subgraph IPC["桌面宿主与单实例总线网关"]
        Tauri["Tauri 2 宿主与 UI Bridge HTTP\napps/desktop/src-tauri/src/lib.rs"]
        Client["OwnerClient HTTP 客户端\ncrates/core-bus/src/owner.rs"]
        Server["OwnerServer 守护进程\n127.0.0.1 daemon.json + owner.lock"]
    end

    subgraph Kernel["Rust 核心控制总线"]
        Bus["CommandBus\ncrates/core-bus/src/lib.rs"]
        Guard["Sandbox + HostAdmission + Profile\ncrates/core-bus/src/{sandbox,host_admission,profile}.rs"]
    end

    subgraph Domain["领域引擎层 (crates/*)"]
        PM["pm-engine\n项目/规格/看板/缺陷/模板/检查点"]
        ENV["hw-advisor · runtime-mgr\nrecipe-parser · env-providers"]
        ADP["agent-adapters · preview-proxy"]
        DEL["delivery · remote-deploy · p2p-sync"]
    end

    subgraph Cloud["可选云端与中继服务"]
        CloudApi["wpmmcc-cloud-api\napps/cloud-api"]
        Relay["wpmmcc-relay-server\napps/relay-server"]
    end

    UI --> Tauri
    Tauri --> Client
    CLI --> Client
    MCP --> Client
    Client --> Server
    Server --> Bus
    Bus --> Guard
    Bus --> PM
    Bus --> ENV
    Bus --> ADP
    Bus --> DEL
    CloudWeb --> CloudApi
    DEL --> CloudApi
    DEL --> Relay
```

### 2.2 全工作区 Crate 与应用职责表

| 模块 / Crate | 源码路径 | 职责摘要 |
|---|---|---|
| **wpmmcc-protocol** | [../../crates/protocol/src/lib.rs](../../crates/protocol/src/lib.rs) | 协议 v2.0 与 MCP v2.1 契约、128 个 `CommandDescriptor`、DTO、错误码、`TEMPLATE_CATEGORY_TAXONOMY` |
| **wpmmcc-core-bus** | [../../crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs) | 统一调度总线 `CommandBus`、Single Owner (`owner.rs`)、`ProfileConfig` (`profile.rs`)、沙箱与 L3 票据验证 |
| **wpmmcc-pm-engine** | [../../crates/pm-engine/src/lib.rs](../../crates/pm-engine/src/lib.rs) | SQLite 双库存储、45 套官方模板、`.tplpkg` 打包升级、智能容器合成、影子检查点、Worktree、Keyring Vault、GitHub 软扫描、外部 Issue 同步 |
| **wpmmcc-hw-advisor** | [../../crates/hw-advisor/src/lib.rs](../../crates/hw-advisor/src/lib.rs) | 宿主机 CPU/RAM/GPU/WSL2/Docker 探测与 5 项开机体检 |
| **wpmmcc-recipe-parser** | [../../crates/recipe-parser/src/lib.rs](../../crates/recipe-parser/src/lib.rs) | `workspace.toml` 解析校验与多引擎 provider 归一化 |
| **wpmmcc-env-providers** | [../../crates/env-providers/src/lib.rs](../../crates/env-providers/src/lib.rs) | 多引擎拉起/停机、Compose 驻留预算与孤儿清理、进程管理、串口、日志脱敏 |
| **wpmmcc-runtime-mgr** | [../../crates/runtime-mgr/src/lib.rs](../../crates/runtime-mgr/src/lib.rs) | 隔离运行时下载（SHA256 + 206 续传）、全球智能镜像调度与兼容分析、Track-B Ed25519 清单验签 |
| **wpmmcc-preview-proxy** | [../../crates/preview-proxy/src/lib.rs](../../crates/preview-proxy/src/lib.rs) | 本地 HTTPS 反向代理、浏览器控制台/错误/请求遥测注入、租约回收 |
| **wpmmcc-agent-adapters** | [../../crates/agent-adapters/src/lib.rs](../../crates/agent-adapters/src/lib.rs) | 16 家外部 AI IDE/CLI 适配器（JSON/JSONC/TOML/插件包、`AGENTS.md`/`SKILL.md` 融合） |
| **wpmmcc-delivery** | [../../crates/delivery/src/lib.rs](../../crates/delivery/src/lib.rs) | 发版 5 关预检、标准交付包生成器、多面板 `DEPLOY.md` 与历史记录 |
| **wpmmcc-remote-deploy** | [../../crates/remote-deploy/src/lib.rs](../../crates/remote-deploy/src/lib.rs) | `ARCH-18` 纯 Rust SSH/SFTP (`russh`)、OS 原生守护、8 面板 REST 连接器、多机 DAG 拓扑与集群编排 |
| **wpmmcc-p2p-sync** | [../../crates/p2p-sync/src/lib.rs](../../crates/p2p-sync/src/lib.rs) | 设备 Ed25519 身份、ChaCha20-Poly1305 E2EE 增量同步包、DirectSync 打洞与 Live Assist 协作 |
| **wpmmcc-app-cli** | [../../crates/app-cli/src/main.rs](../../crates/app-cli/src/main.rs) | 统一命令行 `wpmmcc-dev` 瘦适配（含 `remote` 子命令树与内部 `__owner`） |
| **wpmmcc-app-mcp** | [../../crates/app-mcp/src/main.rs](../../crates/app-mcp/src/main.rs) | MCP stdio 服务 `wpmmcc-dev-mcp`，仅暴露 11 个 L0–L2 工具 |
| **wpmmcc-desktop** | [../../apps/desktop/src-tauri/src/lib.rs](../../apps/desktop/src-tauri/src/lib.rs) | Tauri 2 桌面应用 + UI Bridge（`--ui-bridge`）+ Specta 类型导出 |
| **wpmmcc-cloud-api** | [../../apps/cloud-api/src/lib.rs](../../apps/cloud-api/src/lib.rs) | 可选商用云后端（认证、模板市场、P2P/共享、Stripe/支付宝/微信计费、管理后台） |
| **wpmmcc-relay-server** | [../../apps/relay-server/src/lib.rs](../../apps/relay-server/src/lib.rs) | 高并发计量加密中继（字节/带宽限流与出账校验） |
| **web-portal** | [../../apps/web-portal/src/App.tsx](../../apps/web-portal/src/App.tsx) | 官网商业门户 SPA（账户、模板市场、共享项目、账单、生态清单、管理控制台） |

---

## 3 功能清单

### 3.1 控制面基础设施指令与权限总分布

协议 [crates/protocol/src/lib.rs](../../crates/protocol/src/lib.rs) 共注册 **128** 条命令描述符：

| 权限级别 | 枚举值 | 数量 | MCP 暴露 | 典型控制范围与代表指令 |
|---|---|---:|---:|---|
| **L0 只读探查** | `PermissionLevel::L0Read` | 52 | 4 (`brief.get`/`secret.list_keys`, `spec.get`/`change.delta.list`, `board.list`, `issue.list`, `vcs.checkpoint.status`) | 项目/规格/看板/缺陷列表、硬件与镜像体检、`remote.probe`/`remote.logs`、`PureRead` 零副作用 |
| **L1 本地软写** | `PermissionLevel::L1LocalSoftWrite` | 17 | 7 (`asset.upsert`, `board.upsert`, `change.delta.create`, `decision.create`, `issue.claim`/`create`/`resolve`, `spec.propose`, `test.submit`, `vcs.checkpoint.create`) | 起草需求变更与提案（含 `remote.plan.propose`）、更新看板（不含 `Done`）、创建快照、打包同步草包 |
| **L2 受控环境** | `PermissionLevel::L2ControlledEnv` | 13 | 3 (`env.control`, `operation.manage`, `release.prepare`) | 启动/停止/执行环境、项目初始化、测试运行、`.tplpkg` 校验与打包、P2P 推送 |
| **L3 人类高危专属** | `PermissionLevel::L3HumanOnly` | **46** | **0（严格禁止）** | 规格冻结、验收结单、缺陷关闭验证、检查点恢复、写入 Keyring、导入/升级/发布模板、导出交付包、远程部署/回滚与授权租约 |

### 3.2 总线、操作与诊断基础指令

| 功能 | 命令 ID | 权限级 | 入口（桌面 · CLI · MCP） |
|---|---|---|---|
| 管理长耗时异步操作（查询/等待 `<=45s`/取消） | `operation.manage` | `L2ControlledEnv` | 桌面（IPC + 轮询） · CLI · MCP (`manage_operation`) |
| 导出脱敏本地命令审计流水 | `audit.log.list` | `L0Read` | 桌面 · CLI (`audit list`) · 无 MCP |
| 导出核心配置 JSON Schema | `schemas.export` | `L0Read` | 桌面 · CLI (`schemas export`) · 无 MCP |
| 导出脱敏主机/服务诊断包 | `diagnostics.export` | `L1LocalSoftWrite` | 桌面 · CLI (`diagnostics export`) · 无 MCP |
| 设置可信执行项目标记 | `project.trust.set` | `L3HumanOnly` | 桌面 · CLI（需票据） · 无 MCP |

---

## 4 业务流

### 4.1 三端调用与 L3 票据授权闭环

```mermaid
sequenceDiagram
    participant CLI as "CLI / Agent 终端"
    participant MCP as "wpmmcc-dev-mcp"
    participant Owner as "OwnerServer HTTP"
    participant Bus as "CommandBus"
    participant DB as "control.sqlite"
    participant UI as "桌面端 ConfirmL3Modal"

    MCP->>Owner: "MCP 工具调用 (CallerContext::AgentMcp)"
    Owner->>Bus: "precheck_caller_scope_for_owner"
    Note over Bus: "检查 is_mcp_exposed & session_project_id 围栏\n任何 L3 指令直接拒绝"

    CLI->>Owner: "执行 L3 指令 (无 --ui-ticket)"
    Owner->>Bus: "authorize_caller(LocalCli)"
    Bus->>DB: "写入 l3_pending_requests (l3req_*, TTL 5分钟)"
    Bus-->>CLI: "返回 AUTH_HUMAN_APPROVAL_REQUIRED + request_id"

    UI->>Owner: "列表拉取待审请求并弹出 ConfirmL3Modal"
    UI->>Owner: "人类确认 -> 签发一次性 HMAC 票据 tkt"
    CLI->>Owner: "携带 --ui-ticket tkt 重试"
    Owner->>Bus: "verify_and_consume_l3_ticket (绑定项目+参数SHA256+单次消费)"
    Bus-->>CLI: "执行完成并记录审计日志"
```

### 4.2 长耗时任务与事件重同步机制

- 被标记 `long_running = true` 的指令（如 `env.control`、`release.prepare`/`export`、`template.import`/`upgrade`、`runtime.install`、`remote.deploy`）支持返回 `OperationState` 与 `operation_id`。
- Owner 维护单调递增的 `epoch` 与 `seq` 事件环（容量 `EVENT_RING_CAPACITY = 2048`，定义于 [crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs)）；若客户端断线或 Owner 重启导致 `epoch` 变化，事件接口下发 `bus.resync_required` 提示前端全量刷新。

---

## 5 数据与存储

按 `ProfileConfig::resolve_with_home`（[crates/core-bus/src/profile.rs](../../crates/core-bus/src/profile.rs)）实施按配置环境严格隔离：

- 默认 profile 目录为 `~/.wpmmcc-dev/`、项目工作区目录为 `~/wpmmcc-projects/`；指定 `--profile <name>` 时隔离为 `~/.wpmmcc-dev-<name>/` 与 `~/wpmmcc-projects-<name>/`。
- 全局数据目录核心文件与 SQLite 表（建表语句见 [crates/pm-engine/src/index.rs](../../crates/pm-engine/src/index.rs)）：
  - `daemon.json`、`owner.lock`：单 Owner 守护进程监听地址、Bearer Token 与互斥锁。
  - `index.sqlite`：项目索引表 `projects` 及全文检索索引（FTS5）。
  - `control.sqlite`：`schema_migrations`、`port_leases`、`l3_ui_tickets`、`l3_pending_requests`、`command_audit_logs`、`operations`、`executions`、`environment_instances`、`agent_runs`、`remote_staging_leases`。
  - `remote-targets.json`（`0o600`）：无明文凭据的远程目标元数据清册。
  - `runtimes/`、`logs/`、`backups/`、`bin/`、`registry/`。

---

## 6 安全与权限

- **调用方身份隔离 (`CallerContext`)**：分为 `HumanUi`、`LocalCli { interactive_tty, ui_nonce }` 与 `AgentMcp { session_project_id, session_id }`。禁止通过交互式终端自行确权（R-01）；CLI 唯一合法通道为人类桌面端签发的单次 HMAC `--ui-ticket`（或针对远程 Staging 的限时租约）。
- **幂等重放防护**：[crates/core-bus/src/owner.rs](../../crates/core-bus/src/owner.rs) 在命中 `idempotency_key` 缓存前会先检验 L3 票据与参数 SHA256 指纹绑定，防止无票据 CLI 借重放绕过审批。
- **沙箱与符号链接防逃逸**：所有项目内路径写操作经 `resolve_sandbox_path_no_symlink` 阻断 `..`、绝对路径、Windows 盘符及符号链接穿透。
- **构建期合规红线**：根 [Cargo.toml](../../Cargo.toml) workspace 启用 `unsafe_code = "forbid"` 思路下的严格检查（具体Crate以各 `Cargo.toml` 为准），且全仓 `734` 个依赖 Crate 保持 **0 OpenSSL / 0 GPL/AGPL/SSPL/BSL**。

---

## 7 测试与验证

| 测试层级 | 覆盖范围与定位 | 2026-12-07 实测结果 |
|---|---|---|
| **协议契约单测** (`wpmmcc-protocol`) | `ALL_COMMAND_DESCRIPTORS` 完整性、L3 零 MCP 暴露、错误码序列化、向后兼容 | **11 passed** |
| **控制总线集成测** (`wpmmcc-core-bus`) | L3 审批票据单次性与参数防篡改、MCP 跨项目越权阻断、Staging 租约隔离、日志截断脱敏、`AgentRun` 归因 | **93 passed** |
| **前端 PureRead & Bridge 门禁** (`apps/desktop`) | `PURE_READ_REQUEST_COMMANDS` 52 项对齐、`bridgeEvents`、`busEventFiltering`、`boardErrorCodes` | 含在桌面 **63 passed** 中 |
| **端到端 Owner & 协议套件** | `scripts/run-mcp-full-e2e.py`、`scripts/verify-host-admission-e2e.py`、`scripts/verify-fix-review-r01-17.py` | 全量门禁 **10/10** |

---

## 8 相关文档

- 上位立项文档：[../02-technical-architecture-and-oss-compliance.md](../02-technical-architecture-and-oss-compliance.md)、[../05-unified-control-plane-cli-mcp-protocol.md](../05-unified-control-plane-cli-mcp-protocol.md)
- 安装布局分析：[../architecture/17-installer-layout-collab-analysis-and-iteration-plan.md](../architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)
- 下一篇阅读：[02-project-management.md](./02-project-management.md)
