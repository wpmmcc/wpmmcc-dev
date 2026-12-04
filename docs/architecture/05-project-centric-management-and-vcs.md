# 05 · 以项目为唯一管理维度（代码 · 环境 · 测试 · 打包 · Agent · Git）

| 属性 | 内容 |
|---|---|
| **状态** | **已确认**（**Q3=D / Q8=A** baseline 在 `wpmmcc.json`；**Q6=C / Q9=B** 删卷默认保留可覆盖） |
| **关联基线** | [DOC-00](../00-project-charter-and-positioning.md)、[DOC-05](../05-unified-control-plane-cli-mcp-protocol.md)、[DOC-06](../06-agent-integration-skills-and-plugins.md)、[DOC-09](../09-delivery-packaging-and-external-triggers.md) |
| **日期** | 2026-12-04 |

---

## 1. 原则

**项目是运营与治理的主维度**（Q18；非「唯一物理层」——引擎/镜像缓存/Agent 本体属机器层，权益属账号层，见 [10 §3](./10-review-config-template-and-relationship.md)）。  
模板只负责「进入项目」；进入之后，大厅、环境、测试、打包、Agent 对接、版本与远程仓库配置，全部挂在该 `project_id` 下。

```text
项目 Project
├── 身份与元数据     wpmmcc.json / 索引库记录
├── 代码工作区       scaffold 衍生 + 用户/Agent 修改
├── 版本管理         初始版本 + 后续版本 +（可选）远程 Git
├── 环境与容器       workspace.toml → 本项目 Compose 栈
├── 测试与预览       run.json / smoke / preview-proxy
├── 打包与交付       release / delivery 产物
├── 模板血缘         .template-lock.json（可升级 managed 路径）
└── Agent 对接记录   适配安装、会话作用域、Issue 认领、运行摘要
```

---

## 2. 代码版本：初始版 vs Agent 后续版

| 阶段 | 含义 | 落点（Q3=D 已锁定） |
|---|---|---|
| **初始版本（v0）** | 从模板创建/导入完成瞬间的「最初的代码」 | **写入 `wpmmcc.json` 的 baseline 元数据**（Q8=A，如 `code_baseline.marked_at` + 来源/模板版本引用）；**不**自动 `git commit`，**不**强制自动 checkpoint；`.template-lock.json` 只保留模板血缘 |
| **后续版本** | 人类或 Agent 修改后的演进 | 用户/Agent 主动 Git commit、可选 checkpoint、看板关联变更点 |
| **非版本** | 容器可写层、Volume 数据、本机端口租约 | 不进「代码版本」 |

产品话术：

> 项目落地时带上模板给的第一版代码，并用元数据标成初始版本；接上 Agent 之后的修改由你或 Agent 纳入后续版本（Git 等）。远程仓库在「项目管理」里配，不在模板里配。

---

## 3. Git 与远程仓库

项目管理应支持（最小集）：

| 能力 | 说明 |
|---|---|
| 本地 Git 初始化 | 创建项目时可自动 `git init`（若尚未是仓库） |
| 远程配置 | `origin` URL、默认分支；凭据走系统钥匙串 / 用户已有 credential helper，平台不存明文 token（对齐 L3 边界） |
| 状态只读展示 | ahead/behind、脏文件摘要（可供 Agent brief） |
| 推送/强制操作 | **L3 人类确认**（与 DOC-05 一致） |

模板 **不应** 写死作者的私人 remote；最多给「建议的 `.gitignore` / 远程占位说明」。真正的 remote 属于 **该项目配置**。

---

## 4. 项目下的子域（管理面）

| 子域 | 用户/Agent 感知 | 内核能力 |
|---|---|---|
| **代码** | 工作区文件；版本时间线 | 沙箱路径、checkpoint、（Git） |
| **容器/环境** | 环境 Tab：服务灯、端口、日志 | `env.control`；compose `-p wpmmcc-{id}` |
| **测试** | 表单跑测、冒烟、预览 | `test.*`、preview-proxy 遥测 |
| **打包** | 离线交付包、DEPLOY | `release.*`（export 为 L3） |
| **Agent 对接** | 已装适配器、MCP 作用域、Issue/看板协作记录 | `agent_*`、`manage_issues`、board；记录挂项目 |
| **模板血缘** | 来源模板与版本、可升级提示 | `.template-lock.json`；升级 L3 |

跨项目列表（大厅）只做导航；**点进项目后**才是完整管理面。

---

## 5. Agent 接入后的项目作用域

- MCP 以项目目录 `cwd` 锁定单一 `project_id`（DOC-06）。
- Agent 改的是 **本项目代码**；环境操作用 `env_control`。
- Agent 对接「记录」（安装过哪些适配、最近 runs、认领过的 Issue）归属该项目，便于审计与换机理解上下文。
- 多 Agent 并行：Issue `claimed_by` + 环境互斥锁，仍在同一项目命名空间内。

详见 [06-agent-code-vs-runtime-boundary.md](./06-agent-code-vs-runtime-boundary.md)。

---

## 6. 多项目并行时的资源观

- 每个项目独立：代码目录、栈、端口租约、WebView 存储、Agent 会话 token。
- 镜像层可共享；**管理与计费叙事仍按项目**，不按「全机容器个数」为主模型。
- 闲置项目可 down。
- **删除项目与卷（Q6=C / Q9=B）**：**全局默认保留卷**；删除弹窗可本次覆盖；勾选「删除数据卷」必须 L3，文案写清不可恢复。

---

## 7. 验收清单

- [x] 控制面以项目为主维度（三层模型见 [10](./10-review-config-template-and-relationship.md)）；环境/测试/打包/Agent/版本挂在项目下。
- [x] 创建/导入后在 **`wpmmcc.json`** 写入强类型 `code_baseline`；pack 剥离（W1.3）；无强制首 commit。
- [x] `project.git_remote.get/set`（set=L3）；无 remote 时可引导（W4.4）。
- [x] brief 暴露 `recommended_agents` / `agent_runs`；Agent 台账可按项目过滤（W4.2/W4.3）。
- [x] 删除项目：全局默认保留卷 + 弹窗可覆盖；删卷走 L3；孤儿卷墓碑（W1.5/W5.1）。
- [x] 已有项目用模板：有 lock → upgrade；无 lock → `template.adopt`；overwrite 显式危险（W1.4）。
