# 04 看板验收、人工测试反馈与缺陷闭环

## 1 定位与边界

本域解决 AI 编程中 **“Agent 自称已完成但人工一测就坏、缺乏可验收步骤、Bug 反复重现”** 的核心痛点。核心设计原则是 **人类验收主权与可追溯闭环**：

- **Agent 严禁私自结单**：Agent 只能在看板的 `Todo` 与 `Doing` 列活动；完成开发和本地运行后必须调用 `test.submit`（MCP `submit_for_testing`）把卡片推入 `Testing` 并附带 **白话逐条验收清单**（`ChecklistItem`：`step`、`action`、`expected`）。只有人类在桌面端勾选测试步骤并执行 L3 `board.complete` 才能迁入 `Done`。
- **缺陷闭环与知识沉淀**：人类测试发现 Bug 后提交 Issue（或通过桌面端 `IssuesAgentsTab`）；Agent 先认领（`issue.claim`），修复后调用 `issue.resolve` 附带修复说明与可复用避坑笔记（`knowledge_note` 同步沉淀），最后由人类复测验证并通过 L3 `issue.verify` 决定关闭（`Closed`）或打回重开（`Reopened`）。
- **可观测关联**：结合本地 `preview-proxy` 捕获的前端遥测（`preview_telemetry`）与 `AgentRun` 操作归因记录，帮助定位问题并量化 Agent 会话产出。

---

## 2 架构与代码位置

| 模块 / 文件 | 核心职责 |
|---|---|
| [../../crates/protocol/src/lib.rs](../../crates/protocol/src/lib.rs) | 定义 `BoardColumn`（`Todo`/`Doing`/`Testing`/`Done`）、`BoardCard`、`ChecklistItem`、`IssueStatus`（`Open`/`InProgress`/`ReadyForRetest`/`Closed`/`Reopened`）、`IssueRecord`、`AgentRunRecord`、`PreviewTelemetrySummary` 与相关指令 |
| [../../crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs) | 看板状态流转、租约锁、`AgentRun` 会话活动追踪与改动文件归因、Checklist 完成态校验、Issue 生命周期与乐观锁（`expected_revision`）、发版前遗留问题提醒联动 |
| [../../crates/pm-engine/src/issue_sync.rs](../../crates/pm-engine/src/issue_sync.rs) | 外部 Issue / 看板双向同步驱动（`ExternalIssueProvider` 支持 GitHub 与 Plane；`SyncDirection` 支持双向同步及跳过 PR 过滤、幂等防重复） |
| [../../crates/preview-proxy/src/lib.rs](../../crates/preview-proxy/src/lib.rs) | 运行本地反向代理收集浏览器 `console_error`、`window_error`、`unhandled_rejection`、失败 `fetch` 遥测并供 `brief.get`/`env.control(status)` 读取 |
| 桌面端组件 | [BoardTab.tsx](../../apps/desktop/src/components/BoardTab.tsx)、[TestingTab.tsx](../../apps/desktop/src/components/TestingTab.tsx) + [testingController.ts](../../apps/desktop/src/controllers/testingController.ts)、[IssuesAgentsTab.tsx](../../apps/desktop/src/components/IssuesAgentsTab.tsx) |

---

## 3 功能清单

### 3.1 看板与验收测试指令

| 功能 | 命令 ID | 权限级 | 入口（桌面 · CLI · MCP） |
|---|---|---|---|
| 读取全部看板卡片与状态 | `board.list` | `L0Read` | 桌面 (`BoardTab`) · CLI (`board list`) · MCP (`update_board_card`) |
| 创建或更新 `Todo` / `Doing` 卡片 | `board.upsert` | `L1LocalSoftWrite` | 桌面 · CLI (`board upsert`) · MCP (`update_board_card`, 禁止 `Done`) |
| 释放卡片会话占用租约 | `board.release_lease` | `L1LocalSoftWrite` | 桌面 (`BoardTab`) · CLI · 无 MCP |
| 提交提测与白话验收步骤清单 | `test.submit` | `L1LocalSoftWrite` | 桌面 · CLI (`test submit`) · MCP (`submit_for_testing`) |
| 逐条勾选/取消人类测试步骤 | `board.checklist.toggle` | `L3HumanOnly` | 桌面 (`TestingTab`) · CLI（需票据） · 禁止 MCP |
| 人工确认通过并将卡片迁至 `Done` | `board.complete` | `L3HumanOnly` | 桌面 (`BoardTab`/`TestingTab`) · CLI（需票据） · 禁止 MCP |
| 触发项目注册测试脚本 (`test.run`) | `test.run` | `L2ControlledEnv` | 桌面 (`TestingTab`) · CLI (`test run`) · 无 MCP |
| GitHub / Plane 外部看板双向同步 | `board.sync.external` | `L3HumanOnly` | 桌面 (`BoardTab`) · CLI（需 `--ui-ticket`） · 禁止 MCP |

### 3.2 缺陷反馈与 Agent 归因指令

| 功能 | 命令 ID | 权限级 | 入口（桌面 · CLI · MCP） |
|---|---|---|---|
| 查询项目缺陷列表 | `issue.list` | `L0Read` | 桌面 (`IssuesAgentsTab`) · CLI (`issue list`) · MCP (`manage_issues:list`) |
| 登记新缺陷（可关联卡片/步骤/日志摘要） | `issue.create` | `L1LocalSoftWrite` | 桌面 · CLI (`issue create`) · MCP (`manage_issues:create`) |
| 认领缺陷并将状态推进至修复中 | `issue.claim` | `L1LocalSoftWrite` | 桌面 · CLI (`issue claim`) · MCP (`manage_issues:claim`) |
| 提交修复总结并可选沉淀知识笔记 | `issue.resolve` | `L1LocalSoftWrite` | 桌面 · CLI (`issue resolve`) · MCP (`manage_issues:resolve`) |
| 人类复测拍板关闭或打回重开 | `issue.verify` | `L3HumanOnly` | 桌面 (`IssuesAgentsTab`) · CLI（需 `--ui-ticket`） · 禁止 MCP |
| 查询 Agent 会话执行与文件归因记录 | `agent.run.list` | `L0Read` | 桌面 (`IssuesAgentsTab`) · CLI · 无 MCP |

---

## 4 业务流

### 4.1 看板与人工测试验收双闭环

```mermaid
flowchart LR
    Todo["Todo"] -->|"L1 board.upsert"| Doing["Doing (绑定会话租约与文件改动归因)"]
    Doing -->|"L1 test.submit\n附带 ChecklistItem 步骤"| Testing["Testing (人类验收队列)"]
    Testing -->|"L3 board.checklist.toggle"| Verify{"全部步骤通过?"}
    Verify -->|"是 -> L3 board.complete"| Done["Done"]
    Verify -->|"否 -> L1 issue.create"| Issue["产生缺陷单进入修复流程"]
```

### 4.2 缺陷状态机（`IssueStatus`）

```mermaid
stateDiagram-v2
    [*] --> Open: "issue.create 登记 Bug"
    Open --> InProgress: "issue.claim Agent 认领"
    InProgress --> ReadyForRetest: "issue.resolve 提交修复总结与 knowledge_note"
    ReadyForRetest --> Closed: "L3 issue.verify 人类复测通过"
    ReadyForRetest --> Reopened: "L3 issue.verify 人类复测未通过打回"
    Reopened --> InProgress: "issue.claim 再次认领修复"
```

---

## 5 数据与存储

- `board/<card_id>.json`：包含卡片状态列、`revision`、`checklist` 各项执行结果、占用会话与租约过期时间戳、`baseline_commit` 及三类文件变更属性（`attributed_files`、`heuristic_mtime_files`、`unattributed_dirty_files`）。
- `issues/<issue_id>.json`：记录缺陷标题、复现/上下文、当前 `IssueStatus`、认领人、修复总结与关联 `knowledge_note`。
- `knowledge/`：当 `issue.resolve` 附带 `knowledge_note` 时自动归档为可复用项目知识条目。
- `control.sqlite` 中的 `agent_runs` 表：持久记录每个 Agent 会话关联的 `card_id`、`issue_id`、`worktree_path`、命令执行计数及完成态（注意 Worktree 中的 `issue.resolve` 不会错误继承卡片的 `card_id`，保证归因纯净）。

---

## 6 安全与权限

- **三重防自批门禁**：
  1. MCP 暴露的 `update_board_card` 若传入 `column = "done"` 直接被 `CommandBus` 以 `AuthHumanApprovalRequired` 阻断；
  2. `board.checklist.toggle`、`board.complete` 与 `issue.verify` 均属 **L3 人类专属**，External Agent 彻底无权访问，Local CLI 必须持有人类在桌面端点击审批后签发的一次性 `--ui-ticket`；
  3. 仅当非空清单全量勾选完成（或无额外未勾选步骤约束）方允许人类签核结单。
- **乐观锁防并发踩踏**：看板与缺陷提交更新支持 `expected_revision` / 状态约束校验，碰撞时返回 `VersionConflict`。
- **发版联动守护**：在运行打包前预检（`release.preflight`）时，若 `issues/` 仍存在未达 `Closed` 状态的问题单或看板存在未完成项，自动生成明确警告提醒先完成验收。

---

## 7 测试与验证

| 测试源 | 核心覆盖场景 | 2026-12-07 实测 |
|---|---|---|
| `wpmmcc-core-bus` 单测 | 卡片并发 `expected_revision` 冲突、禁止 MCP 直接迁 `Done`、`checklist` 未勾选拦截、Worktree 内解决缺陷不混入 `card_id` 归因、Issue 五状态机闭环 | 含在 **93 passed** 中 |
| `wpmmcc-pm-engine` 单测 | 外部 GitHub/Plane 同步驱动（含 PR 跳过、幂等与错误处理） | 含在 **85 passed** 中 |
| `wpmmcc-app-mcp` 单测 | `mcp_update_board_card_preserves_title_column_and_checks_submit_revision`、`mcp_manage_issues_supports_claim_action_and_enforces_lock` | 含在 **11 passed** 中 |
| `wpmmcc-preview-proxy` 单测 | 本地 HTTP/HTTPS 反代、浏览器报错收集与租约失效清理 | **19 passed** |
| 桌面端测试 (`apps/desktop/tests`) | `testingTab.test.mjs` (**10**)、`attributionAndAgentRuns.test.mjs` (**4**)、`boardErrorCodes.test.mjs` (**3**) | 共计 **17 passed**（含在桌面 **63** 项中） |
| 端到端实测脚本 | `scripts/run-external-api-mock-e2e.py` (`GitHub + Plane` 同步 3 项通过)；`scripts/verify-game-preview-e2e.py` | `run-external-api-mock-e2e.py` **32/32** 通过 |

---

## 8 相关文档

- 上位交互与协议规范：[../07-ui-ux-and-domain-adaptive-interaction.md](../07-ui-ux-and-domain-adaptive-interaction.md)、[../05-unified-control-plane-cli-mcp-protocol.md](../05-unified-control-plane-cli-mcp-protocol.md)
- 上一篇：[03-requirements-and-spec.md](./03-requirements-and-spec.md) · 下一篇：[05-templates.md](./05-templates.md)
