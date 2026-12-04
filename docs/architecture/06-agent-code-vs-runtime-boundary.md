# 06 · Agent：项目代码 vs 容器运行时边界

| 属性 | 内容 |
|---|---|
| **状态** | **已确认**（随 Q1–Q6 一并锁定） |
| **关联基线** | [DOC-05](../05-unified-control-plane-cli-mcp-protocol.md)、[DOC-06](../06-agent-integration-skills-and-plugins.md) |
| **日期** | 2026-12-04 |

---

## 1. 区分规则

| | **项目代码（Agent 主战场）** | **容器 / 运行时** |
|---|---|---|
| 内容 | 工作区源码、主题/插件、脚本、项目内配置 | 镜像层、进程、Volume 数据 |
| 权威存储 | 磁盘上的项目目录 + Git/checkpoint | 引擎管理的实例；数据在卷中 |
| Agent 路径 | 外部 Agent 原生 FS/编辑器 | `env_control`（status/up/down/exec/logs） |
| 交付 | 可进版本与远程仓库 | 不作为「业务源码」提交 |

**禁止**：在容器可写层里改一坨文件当「项目代码」交付。若 CMS 类需要可改文件，必须 **bind mount 到项目工作区**（或明确的项目子目录）。

---

## 2. 同类产品对照（设计锚点）

| 产品形态 | 项目代码 | 运行时 |
|---|---|---|
| Dev Containers + Agent | 仓库 bind-mount 进容器 | 镜像 = 工具链；重建不丢源码 |
| Cursor 本地 / Worktree | 工作区 / 独立 checkout | 本机或 MCP 管服务 |
| Cursor Cloud Agents | VM 内 clone → PR | 环境快照 / Dockerfile；改的是仓库 |
| Replit Agent | sandbox 内 Git + checkpoint | microVM；开发库与生产库分离 |
| **wpmmcc-dev** | 项目目录；MCP 锁 project_id | 配方解析后 `env up`；按项目成栈 |

共性：**权威业务源码永远在可版本化的一侧。**

---

## 3. 写入 AGENTS.md 的推荐短句

> 你改的是本项目工作区里的文件；容器只是跑环境。改功能请编辑仓库文件；需要数据库/服务时用环境控制（`env_control`）。不要在容器可写层里「修代码」当交付。密钥与模板升级由人类确认。

---

## 4. 与模板 / 项目模型的衔接

- 模板提供 **初始项目代码 + 配方**（配置，非镜像包）。
- 项目保存 **版本演进**；Agent 只加速后续版本。
- 容器始终是项目环境的实例，随项目 up/down，不随模板「安装一份全局容器」。
