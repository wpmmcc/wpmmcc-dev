# 10 端到端核心业务流全景

## 1 定位与边界

前序章节按领域拆解了项目、需求、测试、模板、容器、Agent、打包和远程部署能力；本章将这些域沿真实研发交付时间线串成**端到端一体化业务主链路**，并补充**模板活体升级**与**P2P E2EE 多人协同**两大核心分支流，帮助开发者、测试人员与 AI Agent 快速定位任一步骤在系统中的坐标：

- **每一跳都有明确控制面坐标**：写明操作触发者（人类桌面 UI vs 外部 AI Agent MCP/CLI）、协议指令 ID、所属安全权限级（`L0`–`L3`）以及状态落盘实体。
- **人机边界全流程一以贯之**：需求拍板（`spec.freeze`）、测试结单（`board.complete`）、缺陷关闭（`issue.verify`）、离线归档导出（`release.export`）及远程方案落盘/Production 发布全部牢牢锚定在人类手中。

---

## 2 架构与代码位置（主链路总览映射表）

| 阶段 | 执行主体 | 核心指令（协议 ID） | 权限级 | UI 视图 / 主要模块 | 详述章节 |
|---|---|---|---|---|---|
| **1. 项目初始化** | 人类 | `project.init` / `project.smart_init` / `template.instantiate.official` | `L2` / `L3` | `HomeView` · `TemplatesView` · `pm-engine` | [02](./02-project-management.md) / [05](./05-templates.md) |
| **2. 需求与澄清** | Agent / 人类 | `spec.propose` · `decision.create` -> `decision.resolve` · `spec.freeze` | `L1` -> `L3` | `OverviewTab` · `pm-engine` | [03](./03-requirements-and-spec.md) |
| **3. 环境与容器** | Agent / 人类 | `hw.setup_check` · `container.rules.synthesize` · `env.control(up)` | `L0` / `L2` | `EnvironmentView` · `env-providers` · `runtime-mgr` | [06](./06-containers-and-environments.md) |
| **4. 开发与隔离** | Agent | `brief.get` · `vcs.checkpoint.create` · `worktree.create` · `board.upsert` | `L0`–`L3` | `BoardTab` · `worktree.rs` · `app-mcp` | [07](./07-agent-integration.md) |
| **5. 提测与验收** | Agent -> 人类 | `test.submit` -> `board.checklist.toggle` -> `board.complete` | `L1` -> `L3` | `TestingTab` · `preview-proxy` | [04](./04-testing-feedback-and-issues.md) |
| **6. 缺陷闭环** | 人类 <-> Agent | `issue.create` -> `issue.claim` -> `issue.resolve` -> `issue.verify` | `L1` -> `L3` | `IssuesAgentsTab` · `core-bus` | [04](./04-testing-feedback-and-issues.md) |
| **7. 预检与打包** | Agent / 人类 | `release.preflight` -> `release.prepare` -> `release.export` | `L0`/`L2` -> `L3` | `DeliveryTab` · `delivery` | [08](./08-packaging-and-delivery.md) |
| **8. 远程部署** | Agent / 人类 | `remote.plan.propose` -> `remote.plan.apply` -> `remote.probe` -> `remote.deploy`/`rollback` | `L1` -> `L3`/租约 | `RemoteDeployPanel` · `remote-deploy` | [09](./09-remote-server-deployment.md) |

---

## 3 功能清单（端到端核心协作流全景）

本全景涵盖三条关键路径：
1. **主研发交付流水线（Standup -> Spec -> Env -> Code -> Human QA -> Package -> Deploy）**；
2. **多人端到端加密协作与 Live Assist 助教分支流（`p2p-sync`）**；
3. **模板基线演进与非破坏性活体升级分支流（`template.upgrade*`）**。

---

## 4 业务流

### 4.1 软件开发、测试与上线端到端全景流程图

```mermaid
flowchart TB
    subgraph S1["1. 立项与需求定调"]
        Init["L2/L3 创建项目或实例化模板\n写入 wpmmcc.json + AGENTS.md/SKILL.md"]
        Spec["L1 spec.propose / decision.create\n-> L3 decision.resolve + spec.freeze 冻结规格"]
        Init --> Spec
    end

    subgraph S2["2. 环境准备与本地调试"]
        EnvCheck["L0 hw.setup_check + container.rules.synthesize\n合成零 :latest Compose 与隔离运行时"]
        EnvUp["L2 env.control(up)\n受 Residency 预算保护 + 挂载 preview-proxy"]
        Spec --> EnvCheck --> EnvUp
    end

    subgraph S3["3. Agent 开发、提测与人工 Bug 闭环"]
        Dev["MCP get_project_brief + vcs_checkpoint(create)\n在 Todo/Doing 开发并实时收集 preview_telemetry"]
        Submit["MCP submit_for_testing\n推入 Testing 并提交 ChecklistItem"]
        HumanQA{"人类在 TestingTab\n逐条勾选测试通过?"}
        BugLoop["发现问题 -> issue.create -> issue.claim\n-> issue.resolve(附 knowledge_note) -> L3 issue.verify"]
        PassCard["L3 board.complete 迁入 Done"]
        EnvUp --> Dev --> Submit --> HumanQA
        HumanQA -->|"未通过"| BugLoop --> Submit
        HumanQA -->|"全过"| PassCard
    end

    subgraph S4["4. 离线打包或零明文远程发布"]
        Pre["L0 release.preflight\n预检密钥泄露与未决 Testing/Issues"]
        Pkg["L2 release.prepare -> L3 release.export\n产出含 init-env.sh(0o755) 的离线归档"]
        Remote["L1 remote.plan.propose -> L3 remote.plan.apply\n-> 按 DAG 波次 remote.deploy (失败自动 rollback)"]
        PassCard --> Pre
        Pre --> Pkg
        Pre --> Remote
    end
```

### 4.2 人类研发与外部 Agent 人机协同时序图（跨越 MCP / CLI / UI Bridge）

```mermaid
sequenceDiagram
    participant Human as 人类开发者 (桌面端 UI)
    participant Agent as 外部 AI Agent (MCP/CLI)
    participant Owner as Owner CommandBus (单守护进程)
    participant Target as 运行环境 / 远端节点

    Agent->>Owner: MCP get_project_brief()
    Owner-->>Agent: 锁住 session_project_id 并返回规范/缺陷/deploy摘要
    Agent->>Owner: MCP vcs_checkpoint(create) & update_board_card(doing)
    Agent->>Owner: MCP env_control(up)
    Owner->>Target: 拉起隔离环境并挂载浏览器错误探针
    Agent->>Owner: MCP submit_for_testing(checklist)
    Owner-->>Human: TestingTab 出现待人工勾选的验收清单
    Human->>Owner: L3 board.checklist.toggle -> 不通过则 issue.create
    Agent->>Owner: MCP manage_issues(claim -> resolve + knowledge_note)
    Human->>Owner: L3 issue.verify(closed) + L3 board.complete(done)
    Agent->>Owner: CLI remote plan propose (L1)
    Human->>Owner: L3 remote.plan.apply + 签发 Staging 租约或 Production --ui-ticket
    Agent->>Owner: CLI remote deploy
    Owner->>Target: 后台从 OS Keyring 取密并分波次部署，日志严格脱敏回传
```

### 4.3 P2P E2EE 协同与 Live Assist 远程协助分支流

```mermaid
flowchart LR
    Pack["L1 p2p.sync.pack\n校验 .syncignore 与 .env 护盾\n规范化 LF 行尾并加密分片"] --> Push["L2 p2p.net.push\nDirectSync直连 或 中继 Relay 推送"]
    Push -->|"付费云会员配额校验"| Pull["L3 p2p.net.pull / inbox\n对方拉取密文包"]
    Pull --> Diff["L0 p2p.sync.diff 预览文件差异\n-> L3 p2p.sync.apply 落盘"]
    AssistReq["远端协作者发起协助:\nL2 p2p.assist.propose"] --> AssistApprove["本地宿主 L3 p2p.assist.approve\n按严格权限分级放行"]
```

---

## 5 数据与存储

- **全局到项目双层级联动**：全局层由 `~/.wpmmcc-dev[-<profile>]/` 维护 `control.sqlite`（项目索引、FTS5 全文检索、L3 审批队列、`agent_runs` 归因、Staging 租约、审计日志）与 `remote-targets.json`；项目层由工作目录存储 `wpmmcc.json`、`charter.md`、`constitution.md`、`specs/`、`board/`、`issues/`、`knowledge/`、`.template-lock.json` 与 `.wpmmcc-dev/`。
- **跨步断点恢复机制**：`vcs_checkpoint` 在开发重构与 `template.upgrade` 之前均提供基于内容寻址缓存（CAS）的快照；长耗时环境拉取或构建由 `operation.manage` 提供 `cursor` 重同步，客户端断线不丢进度。

---

## 6 安全与权限

- **跨全链路的单 Owner 串行仲裁**：无论是人类桌面操作、脚本批量调用还是外部 Agent 并发修改，所有写操作收敛至唯一持有 `daemon.lock` 的 Owner 控制面。
- **三层隔离纵深防御**：
  1. **入口裁剪**：MCP 彻底剔除所有 46 个 L3 指令与 Done 迁入权限；
  2. **参数防线**：沙盒路径禁止符号链接穿越，`.env` 在模板打包/P2P 同步/发布归档/诊断导出四处独立链路均设硬性拦截器；
  3. **密钥边界**：环境运行密钥与远程节点密钥全程留在 OS Keyring Vault，CLI 与 MCP 仅传参数和状态。

---

## 7 测试与验证

| 验证套件 / 脚本 | 串联覆盖的端到端链条（2026-12-07 基线） |
|---|---|
| [../../scripts/verify-beginner-workflow-e2e.py](../../scripts/verify-beginner-workflow-e2e.py) | 完整串联模板导入/活体升级、规格冻结、Brief 查询、MCP 双会话隔离、Checklist 验收、缺陷状态机、Preview Proxy 抓错、`release.export` 打包及诊断脱敏 |
| [../../scripts/run-mcp-full-e2e.py](../../scripts/run-mcp-full-e2e.py) | 贯穿 live Desktop Owner `--ui-bridge`、stdio JSON-RPC MCP 11 工具、Done 拦截及真实 PTY CLI `--ui-ticket` 闭环 |
| [../../scripts/run-local-mock-e2e.py](../../scripts/run-local-mock-e2e.py) / [run-postgres-prod-e2e.py](../../scripts/run-postgres-prod-e2e.py) | 贯穿 Admin/Creator/Free/Collaborator 四角色商业化闭环：模板发布/审查 -> 购买/免费创建 -> E2EE Relay 同步 -> Live Assist -> 退款降级（SQLite 与 PG 16 双后端验证） |
| [../../scripts/run-remote-agent-broker-e2e.py](../../scripts/run-remote-agent-broker-e2e.py) | 贯穿桌面 Vault 录密 -> Agent CLI 方案提案 -> 人工 L3 审批 -> Staging 租约免密部署 -> Production 阻断 -> 撤销租约的全链闭环（**7/7**） |
| [../../scripts/run-product-qa-flow.py](../../scripts/run-product-qa-flow.py) / [run-product-qa-collab-deep.py](../../scripts/run-product-qa-collab-deep.py) | 按业务依赖序串跑全客户端创建、容器拉起与深度多人协同 E2EE/P2P QA 链路 |

---

## 8 相关文档

- 架构总览与控制面：[./01-system-architecture.md](./01-system-architecture.md)
- 上游需求、测试、打包与远端专项：[./03-requirements-and-spec.md](./03-requirements-and-spec.md) · [./04-testing-feedback-and-issues.md](./04-testing-feedback-and-issues.md) · [./08-packaging-and-delivery.md](./08-packaging-and-delivery.md) · [./09-remote-server-deployment.md](./09-remote-server-deployment.md)
- 测试矩阵与复现指南：[./11-test-matrix.md](./11-test-matrix.md)
