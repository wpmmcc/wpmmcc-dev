# 03 项目需求、规格治理与决策澄清

## 1 定位与边界

`wpmmcc-dev` 将 **“需求对齐与范围受控”** 嵌入 AI 编程前序流程，避免 AI Agent 在需求模糊时盲写代码或擅自篡改核心工程约束。整体采用四件套分工：

1. **红线宪法（`standards/constitution.md`）**：人类/团队维护的只读规则底座，任何 Agent 禁止改写。
2. **项目章程与规格基线（`specs/charter.md`、`specs/spec.md`）**：由 Agent 协同起草，人类审查后通过 L3 `spec.freeze` 冻结生效。
3. **白话澄清决策卡（`decisions/`）**：遇到需求歧义或架构权衡时，Agent 发起带利弊选项的通俗选择题，由人类在桌面端一锤定音。
4. **OpenSpec 变更增量（`changes/`）与项目文档资产（`docs/`、`knowledge/`）**：规格冻结后不得随意直接改写正式规格，一切后续范围调整须经 `change.delta.create`（`propose_delta`）留痕评审。

---

## 2 架构与代码位置

| 模块 / 文件 | 核心职责 |
|---|---|
| [../../crates/protocol/src/lib.rs](../../crates/protocol/src/lib.rs) | 定义 `SpecDocument`、`DecisionCard`、`DecisionOption`、`ChangeDeltaCard`、`AssetType`（`Requirement` / `Doc` / `Knowledge` / `RunManifest`）及规格/决策/资产指令描述符 |
| [../../crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs) | 实现 `spec.*`、`change.delta.*`、`decision.*`、`asset.upsert` 与 `brief.get` 中宪法/章程摘要装配 |
| [../../crates/app-mcp/src/main.rs](../../crates/app-mcp/src/main.rs) | 暴露 `manage_spec`（读取/起草规格与提交增量）、`request_user_decision`（发起决策卡）、`sync_project_assets`（同步需求/文档/知识/`run.json`）及 `get_project_brief` |
| [../../crates/pm-engine/src/lib.rs](../../crates/pm-engine/src/lib.rs) | `render_constitution_md`、`render_charter_md` 模板渲染与只读/沙箱保护 |
| 桌面端组件 | [../../apps/desktop/src/components/OverviewTab.tsx](../../apps/desktop/src/components/OverviewTab.tsx)（章程、规格预览与冻结按钮、决策卡答复、宪法展示） |

---

## 3 功能清单

| 功能 | 命令 ID | 权限级 | 入口（桌面 · CLI · MCP） |
|---|---|---|---|
| 会话启动全貌（含宪法与章程内容） | `brief.get` | `L0Read` | 桌面 · CLI (`brief`) · MCP (`get_project_brief`) |
| 读取当前规格书与冻结状态 | `spec.get` | `L0Read` | 桌面 (`OverviewTab`) · CLI (`spec get`) · MCP (`manage_spec:get`) |
| 起草 / 更新项目需求规格草案 | `spec.propose` | `L1LocalSoftWrite` | 桌面 · CLI (`spec propose`) · MCP (`manage_spec:propose`) |
| 冻结正式规格基线（不可由 Agent 自行触发） | `spec.freeze` | `L3HumanOnly` | 桌面 (`OverviewTab` 经 `ConfirmL3Modal`) · CLI（需 `--ui-ticket`） · 禁止 MCP |
| 列出 / 提交 OpenSpec 变更增量 | `change.delta.list` / `change.delta.create` | `L0Read` / `L1LocalSoftWrite` | 桌面 · CLI · MCP (`manage_spec:propose_delta` / `list`) |
| 列出待决 / 已决澄清卡片 | `decision.list` | `L0Read` | 桌面 (`OverviewTab`) · CLI (`decision list`) · 无 MCP |
| 发起带利弊选项的白话决策卡 | `decision.create` | `L1LocalSoftWrite` | 桌面 · CLI (`decision create`) · MCP (`request_user_decision`) |
| 人类拍板确认决策卡选项 | `decision.resolve` | `L3HumanOnly` | 桌面 (`OverviewTab`) · CLI（需 `--ui-ticket`） · 禁止 MCP |
| 同步项目需求、文档、知识库或 `run.json` | `asset.upsert` | `L1LocalSoftWrite` | 桌面 · CLI · MCP (`sync_project_assets`) |

---

## 4 业务流

```mermaid
sequenceDiagram
    participant Human as "人类开发者（桌面 OverviewTab）"
    participant Agent as "外部 AI Agent（MCP / CLI）"
    participant Bus as "CommandBus"
    participant Files as "specs/ & decisions/ & changes/"

    Agent->>Bus: "get_project_brief"
    Bus-->>Agent: "返回 constitution_markdown, charter_markdown, spec, open_issues_count 等"

    alt 存在需求歧义或技术选型分歧
        Agent->>Bus: "request_user_decision (白话问题+选项利弊)"
        Bus->>Files: "写入 decisions/*.json"
        Human->>Bus: "L3 decision.resolve 选定方案"
    end

    Agent->>Bus: "manage_spec(action='propose', markdown=...)"
    Bus->>Files: "更新 specs/spec.md（未冻结态）"
    Agent->>Bus: "sync_project_assets (写入 requirements/*.md / docs/*.md / run.json)"

    Human->>Bus: "ConfirmL3Modal 确认 -> L3 spec.freeze"
    Bus->>Files: "标记 wpmmcc.json spec_frozen = true"

    Note over Agent,Files: "冻结后若需调整需求或架构范围："
    Agent->>Bus: "manage_spec(action='propose_delta', ...)"
    Bus->>Files: "写入 changes/{id}/delta.json + delta.md 等待评审与跟进"
```

---

## 5 数据与存储

- `wpmmcc.json`：记录 `spec_frozen: bool` 开关及项目级 `governance_level`（默认 `"soft_advisory"`）。
- `standards/constitution.md`：只读合规宪法，初始化后任何 `asset.upsert` 或 MCP 工具均无法覆盖改写。
- `specs/charter.md` & `specs/spec.md`：存储产品愿景章程与详细功能/非功能规格文档；`brief.get` 会一并返回其 Markdown 原文。
- `decisions/<decision_id>.json`：保存问题标题、选项列表（含利弊描述 `pros`/`cons` 或白话说明）、推荐选项及最终人类批复记录。
- `changes/<delta_id>.json`：OpenSpec 结构化变更增量（记录 `title`、变更理由、受影响范围与状态）。
- `docs/`、`knowledge/` 与 `run.json`：由 `asset.upsert` 按 `AssetType`（`Requirement` / `Doc` / `Knowledge` / `RunManifest`）严格路由入对应目录，严禁越权写出至受保护文件或工作区外。

---

## 6 安全与权限

- **只读宪法红线**：在 `CommandBus` 资产写入入口与 MCP 指令层面显式拦截对 `standards/constitution.md`、`wpmmcc.json` 及真实 `.env*` 文件的篡改请求，返回 `ErrorCode::GuardrailReadOnlyAsset` 或 `GuardrailPathOutOfSandbox`。
- **L3 拍板权威**：无论是正式锁定需求基线的 `spec.freeze`，还是直接影响架构方向的 `decision.resolve`，权限级别均为 `PermissionLevel::L3HumanOnly`，外部 MCP 彻底不可见（`is_mcp_exposed() == false`）。
- **冻结后可追溯变更**：当项目需求确定进入 `spec_frozen = true` 后，Agent 只能通过 `change.delta.create` 提交增量草案以保留清晰需求演进脉络。

---

## 7 测试与验证

| 验证项 | 覆盖核心行为 | 位置与实测 |
|---|---|---|
| `core-bus` 只读资产与越界防护单测 | 拦截修改 `standards/constitution.md`、`.env`、目录穿越及无票据调用 `spec.freeze` / `decision.resolve` | 含在 `wpmmcc-core-bus` **93 passed** 中 |
| `app-mcp` 工具契约测试 | `manage_spec` / `request_user_decision` / `sync_project_assets` 参数校对及冻结边界 | 含在 `wpmmcc-app-mcp` **11 passed** 中 |
| 端到端入门全闭环测试 | `scripts/verify-beginner-workflow-e2e.py`（涵盖 Rich Brief、Spec 提案、L3 UI Bridge 冻结、Decision 拍板） | 由 `verify-beginner-workflow-e2e.py` 与 `run-mcp-full-e2e.py` 覆盖 |

---

## 8 相关文档

- 上位总线与规范：[../05-unified-control-plane-cli-mcp-protocol.md](../05-unified-control-plane-cli-mcp-protocol.md)、[../architecture/05-project-centric-management-and-vcs.md](../architecture/05-project-centric-management-and-vcs.md)
- 上一篇：[02-project-management.md](./02-project-management.md) · 下一篇：[04-testing-feedback-and-issues.md](./04-testing-feedback-and-issues.md)
