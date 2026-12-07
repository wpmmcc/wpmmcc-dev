# 07 AI Agent 三层接入与安全协作架构

## 1 定位与边界

`wpmmcc-dev` 是面向人类研发负责人与外部 AI 编程 Agent 的**双边安全协作底座**——应用本身不做通用大模型代理对话界面，而是为 Cursor、Claude Code、Codex、Antigravity、CodeBuddy 等外挂编码 Agent 提供**结构化项目上下文、受控执行工具、安全隔离边界与人类 L3 审批护栏**：

- **三层上下文注入**：项目根目录的 `AGENTS.md`（规则红线）、`SKILL.md` 与适配工具原生规则桥文件（工程流程引导）、外部客户端发现并连接的 **MCP 服务（`wpmmcc-dev-mcp`）**。
- **严格收口的 MCP 协议面**：MCP Contract `v2.1` **仅暴露 11 个 `L0–L2` 工具、零个 `L3` 高危工具**，并绑定握手期项目会话指纹（`session_project_id`）防止跨会话劫持。
- **L3 人类审批与 Staging 限时租约机制**：所有高危写操作在无一次性 HMAC 票据（`--ui-ticket`）时自动 Fail-Closed 进入异步队列等待桌面端弹窗放行；面向远程部署场景，人类仅能在桌面端向 Staging 方案授予限时免密租约，Production 强制逐次票据确认且绝不下发任何 SSH 私钥或 API Token 明文给 Agent。

---

## 2 架构与代码位置

| 模块 / 文件 | 核心职责 |
|---|---|
| [../../crates/agent-adapters/src/lib.rs](../../crates/agent-adapters/src/lib.rs) | 外部 Agent 探测扫描（`adapter.scan`）、安全改动预演（`agent.adapter.preview`）及 5 步手术级配置安装/卸载（支持 JSON/JSONC/TOML/Markdown） |
| [../../registry/agent-adapters.json](../../registry/agent-adapters.json) | 16 家外部 AI Agent / IDE / CLI 适配元数据注册表（配置路径、格式、规则桥路径、桌面探测路径） |
| [../../crates/app-mcp/src/main.rs](../../crates/app-mcp/src/main.rs) | Stdio MCP 服务器 `wpmmcc-dev-mcp`，注册 strictly-11 工具路由器、`session_project_id` 会话围栏、`MCP_BOUNDED_WAIT_MS = 45000ms` 限制及统一脱敏转发 |
| [../../crates/app-cli/src/main.rs](../../crates/app-cli/src/main.rs) | `wpmmcc-dev` CLI 客户端，承载 `--ui-nonce` / `--ui-ticket` 一次性票据校验、L3 排队提示及 `remote` 等细粒度命令 |
| [../../crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs) | 实现 L0–L3 权限矩阵拦截、HMAC 单次票据签发验证、`L3PendingRequest`（5 分钟 TTL）、`agent_runs` 会话归因与 Staging 租约验证 |
| [../../crates/pm-engine/src/worktree.rs](../../crates/pm-engine/src/worktree.rs) | 多 Agent 并发工作树管理器（`.wpmmcc-dev/worktrees/<card_id>`），防止并行开发互踩文件 |
| 桌面端组件 | [IssuesAgentsTab.tsx](../../apps/desktop/src/components/IssuesAgentsTab.tsx)（Agent 运行历史与外接工具状态）、[ConfirmL3Modal.tsx](../../apps/desktop/src/components/ConfirmL3Modal.tsx)（L3 审批队列）、[GlobalSidePanel.tsx](../../apps/desktop/src/shell/GlobalSidePanel.tsx) |

---

## 3 功能清单

### 3.1 严格收口的 11 个 MCP 工具矩阵（`crates/app-mcp/src/main.rs` · 契约 `v2.1`）

| # | MCP 工具名 | 支持 `action` / 参数 | 映射底盘指令 | 权限级与约束 |
|---|---|---|---|---|
| **1** | `get_project_brief` | `include_standards`, `include_open_issues` | `brief.get` | `L0Read`；返回章程/规范/环境/缺陷计数/脱敏后的 `secret_keys` 名称及 `remote_deploy_summary`（**绝不含密文值**） |
| **2** | `manage_spec` | `get`, `propose`, `list_deltas`, `propose_delta` | `spec.get`/`propose`, `change.delta.*` | `L0Read`/`L1`；禁止 `spec.freeze`（冻结仅限人类桌面 L3） |
| **3** | `request_user_decision` | `question_plain`, `context_plain`, `options` | `decision.create` | `L1LocalSoftWrite`；向人类发起白话澄清/架构单选或多选卡 |
| **4** | `env_control` | `status`, `prepare`, `up`, `down`, `exec`, `logs` | `env.control` | `L2ControlledEnv`；受沙盒、Residency 预算及脱敏保护约束 |
| **5** | `update_board_card` | `list`, `upsert` | `board.list` / `board.upsert` | `L0`/`L1`；严格拦截 `column="done"`，并返回 `AUTH_HUMAN_APPROVAL_REQUIRED` |
| **6** | `submit_for_testing` | `card_id`, `summary_plain`, `checklist[]` | `test.submit` | `L1LocalSoftWrite`；生成带白话验收清单的提测卡并迁入 `Testing` |
| **7** | `manage_issues` | `list`, `create`, `claim`, `resolve` | `issue.*` | `L0`/`L1`；强制先认领后修复且可附带 `knowledge_note`；禁止关闭（`issue.verify` 为 L3） |
| **8** | `sync_project_assets` | `requirement`, `doc`, `knowledge`, `run_manifest` | `asset.upsert` | `L1LocalSoftWrite`；严禁篡改 `.env` 及只读冻结规范 |
| **9** | `vcs_checkpoint` | `status`, `create` | `vcs.checkpoint.status`/`create` | `L0`/`L1`；高危重构前打标备份，回滚（`restore`）为 L3 |
| **10** | `prepare_release_artifacts` | `version`, `strict` | `release.prepare` | `L2ControlledEnv`；生成标准本地待发包目录，`release.export` 归档需人类 L3 |
| **11** | `manage_operation` | `get`, `wait`, `cancel` | `operation.manage` | `L2ControlledEnv`；查询/阻塞等待（上限 **45000ms**）/取消长耗时异步操作 |

### 3.2 16 家外部 AI Agent 适配器矩阵（`registry/agent-adapters.json`）

| 区域分组 | 适配器 ID（16 家） | 配置文件格式与特性 |
|---|---|---|
| **中国大陆生态（4）** | `codebuddy`, `trae`, `qoder`, `kimi-code` | 统一采用 `json` MCP 配置注入与规则桥接；其中 `agent-adapters` 按声明的 `config_dirs`/`cli_names`/`desktop_paths` 探测本机安装状态 |
| **全球主流生态（12）** | `antigravity`, `claude-code`, `codex`, `factory-droid`, `opencode`, `cursor`, `vscode`, `windsurf`, `cline`, `claude-desktop`, `gemini-cli`, `github-copilot` | **多数为 `json`**，其中 **`codex` 为 `toml`**（经 `toml_edit` 无损保注释增量写入）、**`opencode` 为 `jsonc`**（保留注释安全注入）；`cursor` 规则桥自动附加 `CURSOR_MDC_FRONTMATTER`（`alwaysApply: true`） |

### 3.3 L3 安全防线、Worktree 与适配器指令

| 功能 | 命令 ID | 权限级 | 说明 |
|---|---|---|---|
| 扫描本机 AI Agent 环境与当前连接状态 | `adapter.scan` | `L0Read` | 检查客户端存在性与配置挂载是否正常 |
| 预览适配器即将改动的文件 Diff | `agent.adapter.preview` | `L0Read` | 不落盘，只展示 MCP 与规则桥变更摘要 |
| 执行 5 步安全注入/卸载 | `adapter.install` / `adapter.uninstall` | `L3HumanOnly` | 写入前备份至多 **5** 份（`MAX_BACKUPS_PER_AGENT = 5`）并用原子写保护用户其余设置 |
| 创建/切换多 Agent 隔离工作树 | `worktree.list` / `create` / `remove` | `L0Read` / `L3` | 将并行开发的任务卡片隔离至独立 Git Worktree 目录与分支 |

---

## 4 业务流

### 4.1 外部 Agent 日常开发与人类 L3 异步审批工作流

```mermaid
sequenceDiagram
    participant IDE as 外部 Agent (如 Cursor/Claude Code)
    participant MCP as wpmmcc-dev-mcp (MCP)
    participant CLI as wpmmcc-dev CLI
    participant Bus as Owner CommandBus
    participant UI as 桌面端 ConfirmL3Modal

    IDE->>MCP: 1. get_project_brief()
    MCP-->>IDE: 绑定 session_project_id，返回规范、Open Issues 与 remote_deploy_summary
    IDE->>MCP: 2. vcs_checkpoint(create) + update_board_card(upsert, doing)
    Note over IDE: 在代码或 Worktree 中开发，调用 env_control(up/logs) 调试
    IDE->>MCP: 3. submit_for_testing(checklist)
    Note over IDE,CLI: 若 Agent 尝试通过 CLI 调用 L3 指令 (如 remote.plan.apply)
    CLI->>Bus: 发起 L3 请求 (无 --ui-ticket)
    Bus-->>CLI: 拦截 AUTH_HUMAN_APPROVAL_REQUIRED + 写入 L3PendingRequest (request_id)
    Bus-->>UI: 推送事件 l3.approval_requested
    UI->>Bus: 人类审阅 Diff 后签发单次 HMAC --ui-ticket
    CLI->>Bus: 携带 --ui-ticket 重试执行
    Bus-->>CLI: 校验 Scope/Params SHA256/单次消费后放行执行
```

### 4.2 手术级 5 步适配器安全安装流

```mermaid
flowchart LR
    Step1["1. 解析并校验路径\n阻止 symlink 超过 16 层或越狱"] --> Step2["2. 检查并保留历史备份\n超过 5 份自动轮转清理"]
    Step2 --> Step3["3. 按格式无损注入 wpmmcc-dev 条目\njson / jsonc / toml_edit"]
    Step3 --> Step4["4. 写入标记区 RULE_BRIDGE\n保留原有系统提示词"]
    Step4 --> Step5["5. 原子落盘并刷新状态\n支持随时一键回滚卸载"]
```

---

## 5 数据与存储

- **规则桥接文档**：仓库级规范 [../../AGENTS.md](../../AGENTS.md) 与各项目内生成的 `.agents/skills/wpmmcc-workflow/SKILL.md`，以及针对各客户端路径（如 Cursor `.cursor/rules/wpmmcc-dev.mdc`）中夹带 `<!-- wpmmcc-dev:begin -->` 至 `<!-- wpmmcc-dev:end -->` 标记的受控段落。
- **`.wpmmcc-dev/worktrees/<card_id>`**：多 Agent 并行工作时的独立 Git Worktree 沙盒目录。
- **Adapter 备份目录**：每个适配器安装或卸载前留存最近 **5** 个版本配置文件备份，防止破坏用户现有 MCP 服务器列表或环境变量配置。
- **`control.sqlite` L3 队列与审计表**：
  - `l3_pending_requests`：存有 `request_id`（`l3req_*`）、规范化参数 `params_sha256`、已脱敏参数 JSON 及 `5` 分钟有效期（`expires_at_ms`）。
  - `command_audit_logs`：持久化所有来源于桌面端、CLI 及 MCP 的指令调用主体（`caller_kind`、`caller_id`）、耗时、结果与脱敏细节。

---

## 6 安全与权限

- **Zero-L3 MCP 铁律**：`crates/app-mcp/src/main.rs` 单元测试强制断言工具数量 **严格为 11 个、0 个 L3 工具**；同时文档和工具描述中剔除了任何直接操作生产 SSH 私钥的误导描述。
- **`session_project_id` 会话隔离锁**：每个启动的 `wpmmcc-dev-mcp` 进程在初始化时锁定当前项目的真实 UUID，所有发往 Owner `CommandBus` 的 MCP 调用强制校验归属同一 `project_id`，彻底阻断双开 IDE 会话串台写入。
- **Owner-Down Fail-Closed**：当桌面 Owner 守护进程锁定但不可达时，MCP 与 CLI 强制失败退出（`OWNER_UNAVAILABLE`），绝不绕过总线权限表私写项目数据或重新试放未幂等的变更操作。
- **Staging 免密与 Production 铁闸分层授权**：
  - 用户需通过远程配置/方案提案流与 Agent 互动：Agent 只能通过 CLI 提交 `remote.plan.propose`（L1 方案草案）交由人工审查并执行 L3 `remote.plan.apply`；
  - 对于 **Staging** 方案，人类可在桌面端点击签发有时限（`5..=1440` 分钟，默认 `120` 分钟）的 **Staging 临时租约（`remote.lease.grant`）**，授权 Agent 在无人工干预弹窗下执行日常部署、更新与回滚；
  - 对于 **Production** 方案，代码层面禁止签发 Staging 租约（强制返回 `AuthHumanApprovalRequired`），任何线上发布和配置生效必须依赖一次性 `--ui-ticket`。

---

## 7 测试与验证

| 验证层级 | 测试来源 / 脚本 | 覆盖内容（2026-12-07 实测基线） |
|---|---|---|
| **Rust 单元测试** | `cargo test -p wpmmcc-agent-adapters -p wpmmcc-app-mcp -p wpmmcc-app-cli -p wpmmcc-core-bus` | **agent-adapters 22 · app-mcp 11 · app-cli 7 · core-bus 93**，全量通过；验证 TOML/JSONC 无损修改、备份轮转、严格 11 工具+0 L3 断言、双 MCP 会话防串台、HMAC 单次票据、Owner 异常 Fail-Closed |
| **真实 MCP Stdio & L3 端到端** | [../../scripts/run-mcp-full-e2e.py](../../scripts/run-mcp-full-e2e.py)<br/>[../../scripts/verify-cursor-adapter-e2e.py](../../scripts/verify-cursor-adapter-e2e.py) | 经 `wpmmcc-dev-mcp` 全双工 newline-delimited JSON-RPC 2.0 驱动全部 11 工具、`update_board_card(done)` 拦截、真实 L3 `--ui-ticket` 闭环及 Cursor 真实发现测试 |
| **远程代理与 Agent 协同专项** | [../../scripts/run-remote-agent-broker-e2e.py](../../scripts/run-remote-agent-broker-e2e.py) | 验证 Agent CLI 提出方案草案 -> L3 审批落盘 -> Staging 租约免密发布 -> Production 强制阻断租约的全流程（**7/7**） |

---

## 8 相关文档

- 上位治理契约：[../../AGENTS.md](../../AGENTS.md) · [../architecture/12-flow-command-norms.md](../architecture/12-flow-command-norms.md) · [../architecture/06-agent-code-vs-runtime-boundary.md](../architecture/06-agent-code-vs-runtime-boundary.md)
- 上游需求与测试闭环：[./03-requirements-and-spec.md](./03-requirements-and-spec.md) · [./04-testing-feedback-and-issues.md](./04-testing-feedback-and-issues.md)
- 远程部署方案协同与 Secret Broker：[./09-remote-server-deployment.md](./09-remote-server-deployment.md)
