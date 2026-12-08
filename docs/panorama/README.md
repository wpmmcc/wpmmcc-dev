# wpmmcc-dev 系统全景文档目录（项目 · 模板 · 容器 · Agent）

本目录是 **`wpmmcc-dev`**（本地优先项目托管、环境编排与双边交付控制面）在当前代码基线上的**统一系统参考手册**，按系统核心域系统整理**架构、功能清单、业务流与测试体系**。协议描述符口径 **128**、MCP **11/0 L3** 与非签名门禁证据以 [DOC-05](../05-unified-control-plane-cli-mcp-protocol.md) / [ARCH-19 §7](../architecture/19-public-release-execution-plan.md) 为准（2026-12-08 回写）；下表部分「全量实测」行仍标注 2026-12-07 基线，重跑全仓后应刷新数字。

---

## 1 阅读路径推荐

| 读者角色 | 推荐阅读顺序 | 关注重点 |
|---|---|---|
| **架构师 / 后端工程师** | `01` → `07` → `02` → `06` → `09` | 单 Owner 控制总线、L0–L3 安全模型、Secret Vault 代持、SSH/面板驱动 |
| **项目经理 / QA 测试人员** | `02` → `03` → `04` → `10` → `11` | 需求冻结/变更、人工验收 Checklist、缺陷闭环、端到端主链路与测试矩阵 |
| **模板作者 / 生态开发者** | `05` → `06` → `08` | 45 官方模板、`.tplpkg` 活体升级、36 能力积木、离线交付与云市场验证 |
| **AI Agent 接入开发者** | `07` → `03` → `04` → `09` | 11 个 L0–L2 MCP 工具、16 适配器、L3 队列与 `--ui-ticket`、Staging 租约 |

---

## 2 全景文档清单

| 编号 | 文件与标题 | 核心覆盖范围 |
|---|---|---|
| **01** | [01-system-architecture.md](./01-system-architecture.md)<br/>总体系统架构与统一控制面 | 桌面端/CLI/MCP 三入口、`CommandBus` + 单 Owner 守护进程、L0–L3 权限与票据、`ProfileConfig` 布局、全 crate 职责表 |
| **02** | [02-project-management.md](./02-project-management.md)<br/>项目管理全生命周期与工程治理 | 初始化/智能创建/GitHub 软扫描、项目文件骨架、SQLite FTS5 搜索、影子检查点、Git Worktree、Keyring Vault、P2P/云协同 |
| **03** | [03-requirements-and-spec.md](./03-requirements-and-spec.md)<br/>项目需求、规格治理与决策澄清 | `charter.md`/`constitution.md`/`spec.md`、`spec.propose`/`freeze`、OpenSpec `change.delta.*`、白话决策卡、资产同步 |
| **04** | [04-testing-feedback-and-issues.md](./04-testing-feedback-and-issues.md)<br/>看板验收、人工测试反馈与缺陷闭环 | 看板四列与租约、白话 `test.submit` 清单、`board.checklist.toggle`/`complete`、缺陷状态机与知识沉淀、外部同步、`preview_telemetry`、`AgentRun` |
| **05** | [05-templates.md](./05-templates.md)<br/>项目模板体系与 `.tplpkg` 活体生态 | 45 套官方模板（6 大类型）、8 主组×33 子类体系、`.tplpkg` 打包/验签/向导导入/活体升级、云市场与校验报告 |
| **06** | [06-containers-and-environments.md](./06-containers-and-environments.md)<br/>容器编排、隔离运行时与智能镜像调度 | `workspace.toml` 引擎、宿主机 5 灯自检、36 能力积木与 25 预设（禁 `:latest`）、隔离运行时与全球 15 镜像站智能解析、预览代理 |
| **07** | [07-agent-integration.md](./07-agent-integration.md)<br/>AI Agent 三层接入与安全协作架构 | `AGENTS.md`/`SKILL.md`/MCP 三层注入、16 个主流工具适配器、严格 11 个 MCP 工具、`session_project_id` 围栏、L3 票据与 Staging 租约 |
| **08** | [08-packaging-and-delivery.md](./08-packaging-and-delivery.md)<br/>标准化离线打包与交付物生成 | `release.preflight` 预检、`release.prepare`/`export` 冲突隔离交付包（`init-env.sh` + `DEPLOY.md`）、多面板离线指引、脱敏诊断导出 |
| **09** | [09-remote-server-deployment.md](./09-remote-server-deployment.md)<br/>远程服务器部署控制面与 Secret Broker | 5 种部署策略、纯 Rust SSH/SFTP 与 OS 原生守护（systemd/launchd/WinSW+Caddy）、8 面板连接器、多节点 DAG、Staging 租约与 Mock 验证边界 |
| **10** | [10-end-to-end-business-flows.md](./10-end-to-end-business-flows.md)<br/>端到端核心业务流全景 | 立项 → 需求冻结 → 环境拉起 → Agent 开发 → 提测验收/缺陷闭环 → 打包/远程部署全景图，及 P2P 协同/模板升级分支流 |
| **11** | [11-test-matrix.md](./11-test-matrix.md)<br/>全仓测试矩阵、发布门禁与实测基线 | 2026-12-07 实测（Rust 568 + 桌面前端 63 + Web 25 + E2E + 10 静态门禁）、分领域测试映射、全量 `scripts/` 索引与复现命令 |

---

## 3 核心规模与实测指标速览（2026-12-07 核验基线）

| 指标维度 | 当前源码 / 实测数值 | 核验来源 |
|---|---|---|
| 协议控制指令总数 (`ALL_COMMAND_DESCRIPTORS`) | **128**（L0Read **52** · L1 **17** · L2 **13** · L3 **46**） | `crates/protocol/src/lib.rs` |
| MCP 协议暴露工具数 | **11 个 L0–L2 工具 / 0 个 L3**（契约 `v2.1`） | `crates/app-mcp/src/main.rs` |
| 前端纯读表 (`PURE_READ_REQUEST_COMMANDS`) | **52**（与协议 `PureRead` 严格 1:1 对齐） | `apps/desktop/src/services/bridge.ts` |
| 内置官方项目模板数 | **45**（6 大 `ProjectProfile`：`15 + 30`） | `crates/pm-engine/src/official_templates*.rs` |
| 模板市场分类体系 | **8** 一级分类 × **33** 二级子类 | `crates/protocol/src/lib.rs` |
| 智能容器能力积木 & 场景预设 | **36** 能力积木 / **25** 场景预设（严格零 `:latest`） | `registry/capability-catalog.json` / `smart_container.rs` |
| 全球镜像枢纽与管理运行时 | **15** 站、**6** 区域预设、**7** 层策略；**7** 托管工具/**39** 平台 SHA256 | `registry/mirrors.json` / Gate 02 |
| 外部 AI Agent 适配器 | **16** 个主流客户端/CLI | `registry/agent-adapters.json` |
| 远程面板与部署策略 | **8** 面板连接器 · **5** 部署策略 · **4** 类集群编排 | `crates/remote-deploy/src/` |
| Rust 全工作区测试 (`cargo test --workspace`) | **568 passed / 0 failed**（Clippy `-D warnings` **0** 警告） | 2026-12-07 全量实测 |
| 桌面端 & Web Portal 测试 (`pnpm test`) | 桌面 **63 passed**（11 个测试集）· Web Portal **25 passed** | 2026-12-07 全量实测 |
| 静态门禁与合规扫描 | **10/10** 静态门禁通过 · **734** crates（**0** OpenSSL / **0** 禁用许可） | `scripts/public-beta-go-nogo.py` / `generate-third-party-licenses.py` |

---

## 4 文档关系拓扑图

```mermaid
flowchart TD
    README["panorama/README.md\n系统全景索引"] --> A01["01 总体系统架构与控制总线"]
    A01 --> A02["02 项目管理与工程治理"]
    A01 --> A07["07 AI Agent 接入与安全闭环"]
    A02 --> A03["03 项目需求、规格与决策"]
    A02 --> A04["04 看板验收、测试反馈与缺陷"]
    A02 --> A05["05 模板体系与活体生态"]
    A05 --> A06["06 容器、运行时与智能镜像"]
    A06 --> A08["08 离线打包与标准交付"]
    A06 --> A09["09 远程部署与 Secret Broker"]
    A07 --> A09
    A03 --> A10["10 端到端核心业务流全景"]
    A04 --> A10
    A08 --> A10
    A09 --> A10
    A10 --> A11["11 全仓测试矩阵与发布门禁"]
```

---

## 5 与既有文档体系的关系

- 上位立项与工程治理文档集：见 [../README.md](../README.md)（包含 `DOC-00` 至 `DOC-11` 立项约束与双向追溯矩阵）。
- 专题架构决策与演进方案：见 [../architecture/README.md](../architecture/README.md)（包含 `Q1–Q27` 架构决策、容器演进 `16`、布局与协同 `17`、远程部署与 Secret Broker 方案 `18`）。
- 兼容性、容灾与第三方许可规范：见 [../compatibility.md](../compatibility.md)、[../ops-dr-runbook.md](../ops-dr-runbook.md)、[../THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md)。
