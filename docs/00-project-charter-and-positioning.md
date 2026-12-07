# 文档 00：立项总纲、双边平台定位与边界铁律

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-00`（对应文件名 `00-project-charter-and-positioning.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | 无（顶层纲领文档） |
| **下游关联文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md) |
| **对应工程模块** | 全仓总纲（`README.md`, `Cargo.toml`, `pnpm-workspace.yaml`） |

---

## 一、立项背景与市场痛点

AI Coding Agent（Claude Code、OpenAI Codex、TRAE、CodeBuddy/WorkBuddy、Qoder、Kimi Code、Cursor、OpenCode 等）正在重塑软件开发方式，但在「低代码/非技术背景用户（小白）借助外部 Agent 落地真实可用项目」这一高频场景下，市场仍存在 **4 处结构性断层**：

1. **环境门槛劝退**：小白卡死在 WSL2 未开启、Docker Desktop 商业收费与臃肿卡顿、Python/Conda/Node 版本污染、CUDA/Metal 硬件不匹配、国内镜像拉取失败以及端口/代理冲突上。
2. **上下文与规范双向失配**：小白只会用大白话描述需求，不懂架构边界、安全规范和验收标准；而外部 Agent 虽然工程知识专业，却不了解当前项目的真实约束，极易出现“自由发挥写乱结构、改新功能顺手改崩旧功能、口头宣称修好实际仍跑不起来”的问题。
3. **测试验收与排障割裂**：小白面对报错不知如何抓取前端 Console、HTTP 失败请求、容器日志或脚本堆栈；而只能用黑框命令行执行的脚本/AI 模型/硬件项目更是让非专业用户无从下手。
4. **模板生态与协作难以商业化**：市面上缺乏一种既能在本地免费免登录运行、又能让导师/工作室把完整环境与 AI 规范打包为“受权项目模板（支持上万名付费学员）”，并在遇阻时通过加密 P2P 请高手远程协助或拉取修复的平台。

`wpmmcc-dev` 是一套从零构建的新一代跨平台桌面应用与协同平台（仅吸收早期原型验证中的核心经验，不沿用旧代码与旧协议包袱）。

---

## 二、核心定位：双边中立规则与工作空间平台

`wpmmcc-dev` 在生态中既不是“替代外部 Agent 的大模型聊天软件”，也不是“替代 1Panel/Coolify 的生产服务器面板”，而是一个**中立的双边平台（Broker & Governance Platform）**：

```mermaid
flowchart LR
    Human["甲方：小白 / 业务发起人\n(懂目标 · 懂体感 · 掌握最终拍板权)"]
    Platform["wpmmcc-dev 平台\n(本机硬件与多引擎底座 + 双语规则契约 + P2P 协作网)"]
    Agent["乙方：外部 AI Agent 工具\n(懂架构 · 懂编码 · 懂排障 · 通过 CLI / MCP / Skills 接入)"]

    Human <-->|"极简桌面 GUI：\n填启动卡 · 选白话决策 · 看预览/点表单 · 提 Issue · 拍板交付"| Platform
    Platform <-->|"结构化控制面：\n读 Brief/宪法 · 发起澄清 · 起草 Spec · 环境 exec · 提测/修障"| Agent
```

### 平台为两类用户分别解决什么问题？
* **面向小白用户（甲方）**：把电脑硬件检查、多语言容器/运行时安装、AI 规范注入、可点击的测试台、所见即所提的 Issue 打包、以及一键标准交付封装进极简图形界面。
* **面向外部 Agent 工具（乙方）**：提供高信噪比、低 token 消耗的上下文入口（`wpmmcc-dev` CLI + `wpmmcc-dev-mcp` + `AGENTS.md` + 渐进式 `SKILL.md`），让专业 Agent 帮小白补全需求规范、在隔离环境安全试错并持续沉淀避坑知识。

---

## 三、产品边界的四条不可逾越铁律

1. **不抢外部 Agent 工具的饭碗**：不内置大模型对话窗口、不绑定特定模型 API Key、不强行接管 Agent 的推理与编辑主流程；专注做好环境、规范、测试、Issue、模板与交付底座。
2. **不抢线上生产运维面板的饭碗，但允许 Secret-Broker 受控远程部署（Q26–Q29）**：不内置入侵式常驻监控 Agent 或防火墙后台；**离线交付包**（Compose / 安装包 / 模型清单 / 固件包 / `DEPLOY.md`）永久保留为兜底。可选的远程部署由本应用内核代持 Keyring 凭据、经 `remote.*` + L3 人类审批执行；**禁止**把 SSH/面板密钥写入项目文件、`.tplpkg`、MCP 响应或 Agent 上下文，也禁止 Agent 自行拼接明文 `ssh`/`curl`。
3. **流程软引导，安全硬红线**：不搞“不写完 5 份文档就不许改代码”的教条式阻塞门禁（Spec、看板与冒烟检查以柔和告警引导为主）；但跨项目沙箱隔离、`.env` 敏感信息脱敏、项目宪法只读保护，以及涉及金钱/生产/外网推送的 **L3 高危权限必须由人类在桌面端或交互终端独占确认**。
4. **商业核心与外部开源严格隔离**：本应用自身核心代码面向商业化与 Open-Core 演进，所有内嵌依赖严格限制在 **MIT / Apache-2.0 / BSD-3**（以及文件级隔离的可选 MPL-2.0 Crate），**严禁合入任何 GPL/AGPL 源码**。

---

## 四、已锁定的 12 项立项基线决策

| 编号 | 决策项 | 锁定结论 | 承接文档 |
|---|---|---|---|
| **D1** | **核心许可合规边界** | 核心可闭源商用；仅用 MIT / Apache-2.0 / BSD-3 依赖，GPLv3/AGPLv3 仅走外部 API | [DOC-02](./02-technical-architecture-and-oss-compliance.md) |
| **D2** | **Agent 集成模式** | 纯外接工作台（CLI + MCP + Skills），绝不接管 Agent 会话 | [DOC-06](./06-agent-integration-skills-and-plugins.md) |
| **D3** | **环境底座策略** | 容器与原生运行时混合编排（标准 Docker Engine/Compose v2 单一容器底座 + Mise / uv / Caddy / Ollama 等原生引擎）；*注：早期草案中的 Podman 默认选型已按 [Q20](./architecture/00-open-questions.md) 与 [架构文档 16](./architecture/16-unified-docker-and-smart-image-rules.md) 收敛为统一 Docker 协议* | [DOC-03](./03-hardware-advisor-and-multi-engine-env.md) |
| **D4** | **本机硬件系统协助** | 内置 `hw-advisor` 探测 GPU/RAM/WSL2/磁盘/代理/串口，支持 C 盘搬家与性能匹配 | [DOC-03](./03-hardware-advisor-and-multi-engine-env.md) |
| **D5** | **技术栈选型** | Rust 统一内核/CLI/MCP（`rmcp` + `clap`）+ Tauri 2 桌面壳（React + TS + `tauri-specta`） | [DOC-02](./02-technical-architecture-and-oss-compliance.md), [DOC-05](./05-unified-control-plane-cli-mcp-protocol.md) |
| **D6** | **六大目标平台** | `win-x64`、`win-arm64`、`darwin-x64`、`darwin-arm64`、`linux-x64`、`linux-arm64` 全覆盖 | [DOC-02](./02-technical-architecture-and-oss-compliance.md), [DOC-10](./10-qa-sre-dogfooding-and-roadmap.md) |
| **D7** | **零内置 LLM 共创** | 小白填启动卡，外部 Agent 通过 MCP 发起白话澄清并起草 Spec，小白拍板冻结 | [DOC-01](./01-business-architecture-and-commercialization.md), [DOC-05](./05-unified-control-plane-cli-mcp-protocol.md) |
| **D8** | **软规范与 L3 硬红线** | 工作流软提示不卡死开发；L3 人类独占权绝对不可越权绕过 | [DOC-01](./01-business-architecture-and-commercialization.md), [DOC-05](./05-unified-control-plane-cli-mcp-protocol.md) |
| **D9** | **模板标准化与授权** | `.tplpkg` 分类型规范 + 活模板升级 + 万级指定付费用户 ACL 授权 | [DOC-04](./04-template-standard-and-acl-ecosystem.md) |
| **D10** | **双维项目管理与 P2P** | 本地免费免登录；付费开启 `iroh` P2P 共享（100 项目 × 5 人）与 10Mbps/1TB 中转 | [DOC-08](./08-p2p-collaboration-cloud-and-billing.md) |
| **D11** | **商业定价与流量包** | 会员 **$15/年**（发布 100 模板，100 共享项目，送 1TB 中转），加购 **$3/1TB** | [DOC-01](./01-business-architecture-and-commercialization.md), [DOC-08](./08-p2p-collaboration-cloud-and-billing.md) |
| **D12** | **分期与自举落地** | 一期打透 Web / 脚本 / AI-LLM（含基础 Monorepo）并从早期即开启本应用自举开发 | [DOC-10](./10-qa-sre-dogfooding-and-roadmap.md) |
