# 17 · 安装检验、客户端菜单布局、CLI/Agent/MCP 与独立合作协同——综合分析报告与后续迭代规范

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `ARCH-17`（对应文件名 `17-installer-layout-collab-analysis-and-iteration-plan.md`） |
| **文档定位** | 综合产品架构分析报告、UI/CLI/协同标准化补正规范、后续迭代计划（W6–W9）与测试改造记录 |
| **版本状态** | `v1.0.0` · 2026-12-05 审计归档（严格区分「**当前已落地基线**」与「**W6–W9 待执行调整**」） |
| **上游依据** | [00-open-questions.md](./00-open-questions.md)（Q1–Q25）、[15-integrated-environment-acceptance.md](./15-integrated-environment-acceptance.md)、[16-unified-docker-and-smart-image-rules.md](./16-unified-docker-and-smart-image-rules.md)、[DOC-01](../01-business-architecture-and-commercialization.md)、[DOC-02](../02-technical-architecture-and-oss-compliance.md)、[DOC-03](../03-hardware-advisor-and-multi-engine-env.md)、[DOC-05](../05-unified-control-plane-cli-mcp-protocol.md)、[DOC-06](../06-agent-integration-skills-and-plugins.md)、[DOC-07](../07-ui-ux-and-domain-adaptive-interaction.md)、[DOC-08](../08-p2p-collaboration-cloud-and-billing.md)、[DOC-10](../10-qa-sre-dogfooding-and-roadmap.md)、[DOC-11](../11-public-beta-readiness-and-iteration-plan.md) |
| **对应工程模块** | `apps/desktop/src/{shell,views,components,services,i18n.tsx}`, `apps/desktop/src-tauri/`, `crates/{protocol,core-bus,app-cli,app-mcp,hw-advisor,runtime-mgr,env-providers,pm-engine,agent-adapters,p2p-sync}/`, `registry/`, `scripts/` |

---

## 一、核心背景与人群定位校准：小白用户 × 跨多行业 × 独立合作模式

本分析基于一个区别于传统 DevOps 工具与企业重型协作软件的关键事实：

1. **使用者画像是“小白 / 半技术发起人”，且跨越多业务领域**：用户可能一人或小微工作室同时做网站后台（Web）、自动化脚本/BI（Script）、本地 AI 知识库（AI-LLM）、桌面/移动应用（App）或物联网联调（Hardware/IoT）。他们懂业务结果，但不熟悉虚拟化、端口分配、镜像仓库、跨平台构建差异与底层命令行排障。
2. **协作关系是“独立合作”而非“单一公司大团队集中管控”**：典型场景是**发起人（甲方小白，付费会员） ↔ 外包/技术合伙人/AI 导师（乙方高手，付费会员）**的松散独立合作（支持最多 `100` 共享项目 × 单项目 `5` 人，详见 [DOC-08](../08-p2p-collaboration-cloud-and-billing.md)）：
   * 双方不在同一个公司内网、没有统一的云端 GitLab/K8s/Harbor；
   * 甲方不愿把完整源码与私有 `.env` 托管到重型第三方平台，只希望对方**远程帮忙修环境（Live Assist）**或**拉到对方电脑用强 Agent 修好后安全回传（Pull → Local → Sync Back）**；
   * 乙方需要拿回来就能还原出一模一样的容器环境与需求上下文，改完推回去后甲方点两下就能验证、不满意能一键回滚。

在这个前提下，如果客户端安装流程不兜底、容器与镜像概念混淆、桌面布局堆叠、协同缺乏环境握手，小白会在**前 15 分钟彻底劝退**，独立合作双方则会在**“我这里能跑、你那里报错”**和**“不敢应用对方同步代码”**中消耗大量精力。

---

## 二、最相似同行产品综合对标与“项目管理/协同”经验吸收

市面上没有一个单一竞品同时解决「跨行业本地双轨环境 + 外部 Agent 中立治理 + 面向小白的独立合作共享」，但以下 **6 组标杆同行**分别代表了最接近我们某一核心切片的最佳工程实践：

### 2.1 全维度对比矩阵（2025–2026 基线）

| 对标维度 | **ServBay** | **FlyEnv** *(原 PhpWebStudy)* | **DDEV** | **Conductor** *(conductor.build)* | **DevPod** *(Loft Labs)* | **Linear / Vibe Kanban / OpenSpec** | **`wpmmcc-dev`（本应用差异化定位）** |
|---|---|---|---|---|---|---|---|
| **底座架构** | 全宿主原生多语言/DB 桌面控制台（无 Docker） | 开源跨平台全原生多栈管理（含 Ollama） | **固定 Docker + Compose v2**（兼容 Colima/OrbStack/WSL2） | 宿主 Worktree + tmux + 端口复用协调 | `devcontainer.json` 容器工作区（Docker/K8s/Cloud） | 纯云端/本地看板或 Markdown CLI 规范流程 | **固定标准 Docker Compose v2 + 宿主原生 Ollama/Mise/uv/串口双轨混编** |
| **行业覆盖度** | Web + DB + 本地 MCP/AI 辅助 | 多语言 Web + 常规中间件 | 主攻 PHP / CMS / Node Web | 语言无关，但不自带 DB/中间件服务编排 | 依赖项目手写 DevContainer | 无环境管理能力 | **6 大业务域 × 24 套细分场景预设 + 35 个能力镜像原子** |
| **规则与自动化** | 内置 40+ 工具点击即用，偏人工勾选 | 模块启停与配置编辑 | **选业务预设自动合成完整 Compose** | 一键为并行分支开 Worktree 防撞车 | 忠实执行固定 Dockerfile | Delta/Issue/验收工作流定义 | **硬件/OS 物理边界 + 源码扫描 + 能力目录自适应合成（禁 `:latest` / 强制配额隔离）** |
| **Agent / MCP 管理** | 内置支持 MCP 与本地 AI 模型接口 | 偏环境面板，无 Agent 治理层 | 无内置 Agent / MCP 控制面 | **极强**：原生多终端并发调度 Claude/Codex | 无协同审批流程 | **极强**：明确“待确认/待验收/Diff”人工拍板位 | **3 层对接（`AGENTS.md` + `SKILL.md` + `stdio` MCP 11 工具 0 L3）+ `cwd` 锁项目 + `agent_runs` 审计** |
| **项目管理与合作** | 单机工具，无协作网络 | 单机工具 | 团队靠 Git 提交 `.ddev/` 协同 | 面向单开发者（macOS 为主）并行多 Agent | 无独立合作方双向传输与小白审阅 | 强绑定统一团队空间，无本机运行环境传递 | **单机免费免登录 + $15/年付费独立合作 P2P（纯 Rust E2EE 直连/10Mbps 计量中转 + Delta 安全回滚快照 + 远程 L3 协助）** |

### 2.2 我们从同行在“独立合作 × 项目管理 × 环境”上学到了什么（及未直接照搬的取舍）

1. **向 DDEV 学「单容器内核收敛 + 意图合成配置」**
   * **已吸收**：彻底放弃双后端互抢（已在 [16](./16-unified-docker-and-smart-image-rules.md) 收敛为统一 Docker Engine + Compose v2），并让用户只选“业务类型与积木能力”，由规则引擎合成隔离安全的 `workspace.toml` + `deploy/docker-compose.yml`。
   * **刻意超越**：放弃 DDEV 占用宿主机 `80/443` 的共享路由器模型，全部使用 `18100–18999` 动态高位端口租约 + 多副本/Worktree 隔离，兼顾原生 GPU Ollama 与串口硬件。
2. **向 ServBay / FlyEnv 学「极低门槛的本机状态可视化 + 快速原生启动」**
   * **已吸收**：保留 `Mise`/`uv`/`Caddy`/`Ollama` 原生轻量轨与简洁“运行中服务绿/红灯”。
   * **下一步要补的短板**：ServBay 在「一眼看清本机装了什么工具、占多少磁盘、镜像/服务处于哪一阶段」上非常直觉；我们当前的 `MachineView` 信息垂直堆叠过长，需要在布局上向 ServBay 学习**分标签分类一目了然**。
3. **向 Conductor 学「并行 Worktree × 外部强 Agent 的低摩擦流」**
   * **已吸收**：已有卡级 `worktree_create` / `worktree_remove`、工作树独立端口基址与卡级变更文件归因（[BoardTab.tsx](file:///Users/macos/wpmmcc-dev/apps/desktop/src/components/BoardTab.tsx)）。
   * **下一步要补的短板**：目前建 Worktree 和接通 Agent 之间还差**“看板任务卡一键复制带工作树路径与任务指纹的启动指令”**，让小白/协作者点一下就能把 Claude Code/Codex 直接拉进对应任务上下文。
4. **向 Linear / Vibe Kanban / OpenSpec 学「人机职责分明但零教条的轻量协同」**
   * **已吸收**：严格 4 列看板（`Todo → Doing → Testing → Done`，Agent 不能跳过验收直接标 `Done`）、`CHG-xxx` 增量变更夹、白话 `DecisionCard` 澄清卡、Axum 反代框选自动附带错误堆栈提 Issue。
   * **面向“独立合作”的独特补强点（同行普遍缺失）**：在独立合作模式下，甲方（小白）收到的往往不是一个 PR 链接，而是乙方通过 P2P 传回来的真实本地增量包。**“协同不仅是同步代码文件，必须连同容器环境就绪度检查、`.env` 缺失键名引导和一键回滚安全快照一起交接。”**——这是下一轮协同迭代的发力点。

---

## 三、从安装到「容器 + 镜像源」检验的标准化全流程规范

以下将“安装器落盘 → 安装后首检 → 日常建项/协同校验”固化为标准流程规范（**区分「已实现」与「W6 待补齐」**）：

```mermaid
flowchart TD
    S0["阶段 0：安装包分发与启动自落地\n(~15MB Tauri 2 + wpmmcc-dev / wpmmcc-dev-mcp Sidecar)"]
    S1["阶段 1：系统盘/存储选址与前置环境体检\n(hw.doctor + C 盘余量 <20GB 提前预警 + --profile 隔离)"]
    S2["阶段 2：Docker 引擎双段探测与开源引导 (L3)\n(ready / stopped_vm / missing_daemon / missing_cli)"]
    S3["阶段 3：四层镜像加速与签名源验证\n(mirrors.json 2s 竞速 + daemon-mirrors.json + Track-B Ed25519)"]
    S4["阶段 4：外部 Agent 无损探测与 `--self-check` 自检\n(agent.scan -> 5 步安全合并 -> stdio 握手校验)"]

    S0 --> S1 --> S2 --> S3 --> S4
```

### 3.1 安装包与冷启动 Staging 红线（对应 `DOC-02` / `profile.rs` / `tauri.conf.json`）
1. **极轻主包与白名单隔离**：安装包只包含 Tauri 桌面壳、`wpmmcc-dev` 与 `wpmmcc-dev-mcp` 两个 Sidecar 二进制，严禁打包闭源 Docker Desktop / OrbStack 或庞大基础镜像。
2. **固定不变路径与杀软友好自检**：首次启动由 `ProfileConfig::resolve` 将 Sidecar 原子落位于 `~/.wpmmcc-dev/bin/`（Windows 带 `.exe`），保证第三方 Agent 配置的 MCP 路径跨版本升级永久不失效；如遇杀毒软件占用或权限失败，`StagingError` 必须在 UI 顶部显式展示路径与处理步骤。
3. **跨端平台钩子**：macOS 须确保非登录壳双击启动时同步登录 Shell `PATH` 与代理变量（包含 `NO_PROXY`/`no_proxy` 的回环地址豁免）；Windows NSIS 注册表写入 `HKCU:\Software\Classes\wpmmcc`（无需管理员提权修改 HKLM）；Linux 探测 Wayland/NVIDIA 防白屏环境变量。

### 3.2 安装后「容器 + 镜像源」首检规程（现状与 W6 升级）
* **当前已实现基线**：
  * `hw-advisor` 的 `probe_docker_engine_status` 已区分 4 种状态（`ready` / `stopped_vm` / `missing_daemon` / `missing_cli`）与多提供方（Colima/OrbStack/Docker Desktop/WSL2 Docker CE/Linux Docker CE）；
  * `hw.docker.assist`（L3）支持 `oss_default`（校验 SHA256 下载托管 `docker` / `docker-compose` / `colima` + 国内场景 `--mirror Aliyun` 及系统初始化指引）、`start_existing`（唤醒休眠 VM）、`configure_mirrors`（写 `<runtimes_dir>/docker/daemon-mirrors.json` 并在存在 `~/.colima/default/colima.yaml` 时保留 `.wpmmcc.bak` 备份安全更新 `docker.registry-mirrors`）及 `external_guide`；
  * `runtime-mgr` 支持 `mirrors.json` 四层并发测速（覆盖 `binaries` / `containers` `/v2/` / `package_managers` / `models` 并返回 `layer_summary`）、`HF_ENDPOINT`/`MODELSCOPE_MIRROR`/Rust Cargo/uv Python/mise Node/受管 `PIXI_HOME/config.toml` 注入、Range 断点续传与强制 64 位 SHA256 校验，并写入 `NO_PROXY`/`no_proxy`。
* **W6 须补齐的标准化首检调整**：
  1. **前置磁盘余量分流引导**：首次运行检测到宿主默认目录所在磁盘（特别针对 Windows `C:\`）可用 `< 20 GiB` 且未设置 `storage-override.json` 时，在 `MachineView` 与首次开箱条置顶提供“**先选大容量盘作为重资产目录**”快捷跳转，防止先下镜像再迁移。
  2. **安装后“一健环境体检链路”（新增 `hw.setup_check` / `hw setup-check`）**：把「硬件/虚拟化可用性 + Docker CLI/Daemon 双段探测 + `daemon-mirrors.json` 状态 + `mirrors.json` 2 秒镜像测速连通结果 + `agent.scan` 检测结果」收拢为单条 **L0 综合自检摘要**，桌面端首次打开默认呈现五色体检灯；**只给温和警示与一键修复引导，绝不阻断小白免登录浏览大厅或纯文档工作**。
  3. **企业内网/私有镜像兜底说明**：当前 `capability-catalog.json` 均指向标准 `docker.io`/`ghcr.io` 明确版本标签；在镜像加速器校验失败（内网/离线）时，界面需明确提示“内网配置私有 Harbor Registry Mirror 或改走离线导入 `runtime.install --offline-file`”，不再让用户只看到模糊网络超时。

---

## 四、桌面客户端菜单与信息架构标准化（UI Layout 重构方案）

核心指导原则：**用“作用域”代替“技术术语”做一级菜单分区——机器共享资产绝不混进单项目菜单，软件下载镜像加速与业务容器能力积木严格分层命名。**

### 4.1 全局 + 项目双层菜单定位总表（当前基线 + W7 布局优化）

```text
wpmmcc-dev 桌面壳（左 58px 全局栏 · 248px 上下文侧栏 · 44px 顶栏 · 主工作区 · 24px 底部状态栏）
│
├── 【全局 5 项视图 GLOBAL_VIEWS】（整台电脑 & 账号级资产）
│   ├── 1. 项目大厅 (home)          ── 本地与协同项目检索、+ 新建项目向导（业务域/场景预设/积木合成）、导入已有目录/Git
│   ├── 2. 模板市场 (templates)     ── 官方免费库、云端会员市场、作者打包 .tplpkg（含打包前智能规则预配）
│   ├── 3. 本机环境 (machine)       ── [W7 重构为 4 子标签]：① 硬件与跨项目服务总览 ｜ ② 容器底座与加速镜像 ｜ ③ 能力镜像目录与本地缓存 ｜ ④ 运行时与串口
│   ├── 4. 账号与会员 (account)     ── 免登录原则提示、$15/年会员状态、设备并发与 1TB 中转用量
│   └── 5. 系统设置 (settings)      ── Profile 与数据目录、Owner 守护重启、一键脱敏诊断包、自动更新、ZH/EN 切换
│
└── 【单项目 8 项视图 PROJECT_VIEWS】（严格隔离在当前 project_id 内）
    ├── 1. 概览与规范 (overview)    ── 6 步新手向导引导、ProjectBrief、Spec 提案冻结、CHG Delta、Decision 白话拍板
    ├── 2. 项目环境 (environment)   ── 本项目 workspace.toml 拓扑卡、[W7 新增] 智能配方微调入口、Prepare/Up/Down/Logs 与端口租约
    ├── 3. 任务看板 (board)         ── 4 列看板 + 增量变更关联 + Worktree 分支管理 + [W8 新增] 一键复制带指纹指令唤起 Agent
    ├── 4. 测试与预览 (preview)     ── Axum 本地反代框选提 Issue / run.json 中文表单 / AI 对照 / 串口监视
    ├── 5. 问题与 Agent (issues)    ── 白话 Issue 流转 + 外部 Agent 一键无损接入 + agent_runs 只读行为审计台
    ├── 6. 安全与密钥 (safety)      ── B3 项目执行信任开关、gitoxide 影子时光机快照、OS Keyring 分环境密钥、CLI L3 审批队列
    ├── 7. 项目协同 (collab)        ── [W8 优化] 独立合作共享（成员邀请收件箱 + P2P/中继拉推同步 + 协同环境对齐检查 + Live Assist L3 协助记录）
    └── 8. 交付导出 (delivery)      ── 5 项发版安检（密钥/路径/浮动镜像）+ 离线 .tar.gz 打包（L3）+ 多平台 DEPLOY.md
```

### 4.2 当前 UI 布局的 4 项具体调整清单（对标 W7）

1. **`MachineView` 拆为 4 个水平子 Tab（解决当前垂直堆叠过长与概念混杂）**
   * **Tab 1 · 硬件诊断与运行中服务**：CPU/RAM/GPU 匹配摘要、Windows C 盘存储搬家、`RunningServices` 跨项目服务列表与「一键全部休眠停止」。
   * **Tab 2 · Docker 容器底座与加速源**：`DockerEngineStatus` 四态卡、`oss_default` / `start_existing` / `configure_mirrors`、`daemon-mirrors.json` 状态、`native_os_boundaries` 物理限制提示与 `mirrors.json` 镜像测速 / Track-B 签名热更新。
   * **Tab 3 · 能力镜像目录与缓存清理**：展示 `capability-catalog.json` 的 35 个能力积木（按 `runtime / data / middleware / ai / iot / app_backend / bi_data` 过滤、附最低内存门槛与本机匹配状态）+ **本地已拉取 Docker 镜像列表、空间占用与 L3 悬空镜像清理 (`container.images.prune`)**。
   * **Tab 4 · 语言运行时与串口**：`runtime-mgr` 单二进制工具（uv / Mise / Caddy / mkcert / Ollama / Arduino CLI）及 USB 串口实时监控。
2. **「项目内环境页 (`EnvironmentView`)」补齐智能容器规则微调与拓扑展示**
   * 在 [EnvironmentView.tsx](file:///Users/macos/wpmmcc-dev/apps/desktop/src/views/EnvironmentView.tsx) 顶部直接可读展示当前项目的 Docker 服务 + 原生进程拓扑（明确哪些跑在容器、哪些跑在宿主），并允许点击「微调智能容器配置」打开简化弹窗（调用已实现的 `template.smart_configure`，自动建影子快照保护）。
3. **「新建项目向导 (`OverviewTab` Step 1 & Step 3)」增设硬件匹配实时门禁提示**
   * Step 1 选 6 大画像与 24 个细分场景预设；Step 3 勾选能力积木时，实时对照 `hwReport` 标注 `VRAM/RAM` 适用度与 `blocked_os` 红黄绿灯，默认突出“**创建绝不自动启动容器**”。
4. **「项目协同页 (`CloudCollabTab`)」聚焦独立合作交接闭环（详见第六节）**
   * 拉取同步包到达或首次加入共享项目时，顶部突出「协同环境对齐检查单」（还差哪些本机 Keyring 密钥占位 / 哪些 Docker 镜像需点击一次 Prepare）。

---

## 五、CLI 架构、外部 Agent 对接与 MCP 治理规范（对照现码与演进）

> 本节确认与固化 [DOC-05](../05-unified-control-plane-cli-mcp-protocol.md) 与 [DOC-06](../06-agent-integration-skills-and-plugins.md) 的工程架构规范，所有新增控制面能力严格保持同源协议。

### 5.1 控制面单一真相源架构（Protocol → CoreBus → 4 Surfaces）
* **单一指令总表（`crates/protocol`）**：当前已定义 **131 条** `CommandRequest` / `CommandDescriptor`（含 `template.demo.run|stop|promote` [L3]、`hw.docker.assist` [L3]、`container.capabilities.list` / `container.images.*` [L0]、`container.rules.synthesize` [L0]、`project.smart_init` [L2]、`template.smart_configure` [L2]、`operation.manage`、`agent.run.list`、远程部署族等），通过 `tauri-specta` 编译/测试导出 `apps/desktop/src/bindings.ts`（TS 前端强类型），通过 `schemars` 导出 MCP Tool JSON Schema。
* **Fail-Closed 单写者守护（`OwnerServer` / `OwnerClient`）**：Desktop UI、CLI、MCP、P2P 通道严禁私自直写 SQLite 或绕过 `CommandBus`；一旦 `owner.lock` 被占用而健康检查失联，一律 Fail-Closed 返回 `ErrorCode::OwnerUnavailable`（由 `idempotency_key` 对账，防止重放双写）。

### 5.2 CLI 架构调整规范（[crates/app-cli/src/main.rs](file:///Users/macos/wpmmcc-dev/crates/app-cli/src/main.rs)）
* **现行基线命令扩展（已落地）**：
  * `wpmmcc-dev container capabilities`（L0：列出能力镜像目录与 24 个场景预设）
  * `wpmmcc-dev container synthesize --name ... --project-type ... --archetype ... --capability ... --scan-dir ...`（L0：离线试算方案、预算与跨 OS 边界告警）
  * `wpmmcc-dev init --dir ... --name ... --project-type ... [--archetype ... --capability ... --scan-dir ...]`（经典兼容 + 智能初始化）
  * `wpmmcc-dev template smart-configure ... [--overwrite]`（L2：模板打包前在已有工程合成标准容器配置，带影子快照）
  * `wpmmcc-dev hw docker-assist [--execute] --action <oss_default|start_existing|configure_mirrors|external_guide> --preset <auto|cn|global>`（L3：桌面交互/凭 `--ui-nonce` 执行，非交互一律拦截）
* **W6–W8 新增 CLI 规划（仅扩 CLI & CoreBus，不塞入 MCP）**：
  * `wpmmcc-dev hw setup-check --json`（L0：安装后合并硬件、Docker 双段探测、镜像加速器与默认源连通性的统一首检报告）
  * `wpmmcc-dev container images-list --json`（L0：查询本机 `wpmmcc-` 相关与通用缓存 Docker 镜像大小/占用）
  * `wpmmcc-dev container images-prune [--dangling-only] --json`（L3：人类确认清理未被引用的悬空镜像，严禁无差别删卷或停服）
  * `wpmmcc-dev p2p env-check --json`（L0：协作者 Pull 共享项目后，核验本机缺失的 Keyring 密钥键名、Docker 就绪度与未拉取镜像清单）

### 5.3 外部 Agent 对接与 MCP 管理铁律（[crates/app-mcp](file:///Users/macos/wpmmcc-dev/crates/app-mcp/src/main.rs) + [crates/agent-adapters](file:///Users/macos/wpmmcc-dev/crates/agent-adapters/src/lib.rs)）
1. **MCP 工具上限与 0 L3 红线永久不变**：
   * `wpmmcc-dev-mcp` (`MCP_CONTRACT_VERSION = "2.1"`) **严格保持 11 个 L0–L2 工具、0 个 L3 工具**（`get_project_brief`、`manage_spec`、`request_user_decision`、`env_control`、`update_board_card`、`submit_for_testing`、`manage_issues`、`sync_project_assets`、`vcs_checkpoint`、`prepare_release_artifacts`、正交异步管理 `manage_operation`）。
   * 诸如 `hw.docker.assist`、`container.images.prune`、`project.smart_init` 等安装/全局系统/高危改动均**不接入 MCP**；Agent 只需在 `get_project_brief` 读取 `docker_readiness` 与环境摘要即可获知本机容器底座是否需要提醒人类去「本机环境」处理。
2. **上下文最小化与三层防错机制**：
   * `AGENTS.md`（`<1.5KB`）明确划定“代码归宿主机 worktree/目录，环境调 `env_control`，禁止改容器可写层交作业”；
   * `.agents/skills/` 按任务懒加载（含针对 24 场景/容器排查指南）；
   * `wpmmcc-dev-mcp` 启动即用进程 `cwd` 向上寻址锁定单一 `project_id` 会话令牌，配合 **B3 执行信任门禁**（来自 `p2p_sync` / `opened_existing` / 第三方模板的项目必须经人类在桌面点击信任，才放行 MCP `env_control(prepare/up/exec)`）；
   * 安装适配器走 `registry/agent-adapters.json` 5 步滚存备份 + `toml_edit`/`jsonc-parser` 外科合并 + `--self-check` 实测；所有适配器项目路径在 `.tplpkg pack` 时自动黑名单过滤。

---

## 六、面向“小白独立合作”的项目协同优化方案

结合付费核心价值（`$15/年` 跨节点项目共享：`100 共享项目 × 5 人` + 纯 Rust Ed25519 / ChaCha20-Poly1305 E2EE 直连与 10Mbps/1TB 分片中继），针对**“甲方小白 + 乙方外包/协作者独立合作”**场景做 4 项关键体验升级（**W8 工作包**）：

1. **协同环境对齐清单（Environment Parity Handoff）**
   * **痛点**：协作者 Pull 下代码却因没设 Keyring 密钥（如 `PG_PASS` / `OPENAI_API_KEY`）、没装同款 Docker 引擎或缺镜像而跑不起来，又得微信/电话反复问甲方。
   * **方案**：在 Pull/Sync 应用后或 `p2p env-check` 时，结合 `.env.prod.example`、`env-schema.json` 与 `workspace.toml` 的声明自动核对本机缺少的**密钥键名**（永不传明文，只告诉缺少哪些 Key 让协作者填入自己本地沙箱测试值）与**未缓存镜像**，并在 `CloudCollabTab` 给出一键「准备协同环境（`env prepare`）」入口。
2. **面向小白的“同步变更安全阅览室”与一键后悔药**
   * **痛点**：小白看不懂满屏 Git diff，不敢点“应用协作者同步包”。
   * **方案**：沿用内核已实现的增量 Delta 备份快照 + `.syncignore` 保护，UI 层面把即将更新的文件按**“核心业务代码 / 环境与容器配方 (`workspace.toml`, `compose`) / 规范与任务”**三类白话分组展示；若乙方改了容器端口或增加了依赖镜像，显著高亮标黄提示，点击应用后如实测跑不通可一键瞬时还原回应用前快照。
3. **Live Assist 实时远程协助透明授权账单**
   * **痛点**：小白怕高手远程连自己电脑“乱跑命令”。
   * **方案**：强化已有的 `只读诊断 / 配置协助 / 受控协助` 三级阶梯——协作者发来的每条 `workspace.toml` 修改提案以前后对比卡呈现；涉及本机运行排查命令必须经过甲方桌面 L3 授权弹窗（明确显示命令文本与过期时间，物理禁止读 `.env`）。
4. **看板卡 + 推荐 Agent 指纹复制（借鉴 Conductor 精髓）**
   * 在看板任务卡增加「复制协作指令（给本地或协作者 Agent）」按钮，自动携带 `[proj:<project_id>] [card:<card_id>] [spec_frozen:<bool>]`，协作者拿到项目后贴进自己的 Cursor/Claude Code 就能直接定位任务上下文，配合 `claimed_by` 防止甲方、乙方各自接的 Agent 同时修改同一 Issue 撞车。

---

## 七、后续迭代改进计划（W6–W9）与对应测试 / CI 调整记录

### 7.1 迭代路线图（接续架构 [11](./11-public-beta-readiness-and-iteration-plan.md) 的 W1–W5 与架构 [16](./16-unified-docker-and-smart-image-rules.md) Step 1–3）

| 波次 | 主题 | 具体改动项 | 核心落盘文件预计范围 | 当前状态 / 目标成熟度 |
|---|---|---|---|---|
| **W6** | **安装首检与磁盘分流加固** | 1. 首次启动 C 盘余量 (`<20 GiB`) 检查与非阻塞 5 绿灯横幅（`SetupHealthBanner`）；<br>2. 新增 `hw.setup_check`（协议描述符/CoreBus/CLI；当前协议总数 128）：合并系统虚拟化、Docker 双段探测、`daemon-mirrors.json`、Agent 与默认镜像源连通探针；<br>3. 内网/国内场景一键测速与加速配置跳转；<br>4. 清理文档中历史遗留的 Podman/10 MCP/过期 i18n 数字同步 | `crates/{protocol,hw-advisor,runtime-mgr,core-bus,app-cli}/`, `apps/desktop/src/App.tsx`, `apps/desktop/src/components/SetupHealthBanner.tsx`, `apps/desktop/src/views/HomeView.tsx` | **`本地实现与回归已验证`**（待 W9 六平台真机冷启动） |
| **W7** | **UI 布局重组与镜像缓存管理** | 1. `MachineView` 拆分为互斥 4 子 Tab（`hardware` / `docker` / `catalog` / `runtimes`）；<br>2. 新增 `container.images.list` (L0) & `container.images.prune` (L3 悬空层清理，校验本机 Socket/禁用远程 `DOCKER_HOST`)；<br>3. `EnvironmentView` 增加服务拓扑图卡与「智能规则微调 (`template.smart_configure`)」；<br>4. 新建向导能力积木实时叠加 `hwReport` 硬件红绿灯标色 | `crates/{protocol,env-providers,core-bus,app-cli}/`, `apps/desktop/src/views/{MachineView,EnvironmentView}.tsx`, `apps/desktop/src/components/OverviewTab.tsx`, `apps/desktop/src/i18n.tsx` | **`本地实现与回归已验证`** |
| **W8** | **面向小白独立合作的协同升级** | 1. 新增 `p2p.env_check` (L0 零明文)：协作者 Pull 后比对本地缺失 Keyring 键名、Docker 就绪态与未拉取镜像；<br>2. `CloudCollabTab` 增加「协同环境齐套检查 (`env prepare`)」与「业务代码/环境配方/规范」三分组 Diff；<br>3. 看板卡增加「复制协作 Agent 提示词 (`[proj:][card:][worktree:]`)」；<br>4. MCP `get_project_brief` 补充 `docker_readiness` 只读字段（严格维持 11 工具 0 L3） | `crates/{protocol,core-bus,app-cli,app-mcp}/`, `apps/desktop/src/components/{CloudCollabTab,BoardTab}.tsx`, `apps/desktop/src/utils/capabilityCompat.ts` | **`本地实现与回归已验证`**（待外部 NAT/云端协同实跑） |
| **W9** | **六平台真机 Docker 实测与公开测试闭环** | 1. `verify-6platform-runner.py` 接入 `hw setup-check`，`verify-all-profile-containers.py` 接入 `[7/7] smart-init`，`run-product-qa-collab-deep.py` 接入 `p2p env-check`；<br>2. 在 GitHub Actions / 干净物理机完成 Win11 WSL2 CUDA `/dev/dxg`、macOS Colima、Linux `dialout` 串口及 Apple 公证/Azure 签名实测；<br>3. 完成生产 PG / Relay / 真实小额支付与 ICP/WAF 线上试跑 | `.github/workflows/`, `scripts/{verify-6platform-runner,verify-all-profile-containers,run-product-qa-collab-deep,public-beta-go-nogo}.py` | **脚本对齐已合入；待外部 6-OS Runner 与生产云环境实测 (`T4/T5`)** |

### 7.2 对应测试体系与门禁脚本的同步调整清单

为确保所有上述调整有据可查、回归可信，对应测试调整拆分为四层：

1. **Rust 内核单测与协议红线 (`cargo test`)**
   * `crates/protocol`：描述符总数已推进至 **131 条**（包含 `template.demo.*` / `hw.setup_check` / `container.images.list` / `container.images.prune` / `p2p.env_check` / `operation.manage` / 远程部署族等）；强制校验 **0 个 L3 工具暴露给 MCP**，且新命令严格归类 `L0Read` / `L3HumanOnly`。
   * `crates/core-bus`：`l3_commands_blocked_for_mcp_and_non_interactive_cli` 自动遍历全部声明式 L3，覆盖 `hw.docker.assist` 与 `container.images.prune`；`w6_w7_w8_setup_check_image_list_and_p2p_zero_plaintext_env_check` 验证零明文键值泄漏。
   * `crates/env-providers` & `crates/hw-advisor`：Docker 镜像 `image ls` 与 `image prune -f`（拒绝 prune 远程 `DOCKER_HOST`、严格禁止 `--all`）及 `hw.setup_check` 5 绿灯单测已合入。
   * `crates/app-mcp`：`mcp_registers_exactly_eleven_tools_and_zero_l3_tools` 维持 **11 个工具**不变；`get_project_brief` 透出 `docker_readiness` 只读字段。

2. **桌面端 AST / SSR / 并发状态测试 (`apps/desktop/tests/*.test.mjs`)**
   * **i18n 与 AST 门禁**：`tests/i18n.test.mjs` 一票否决任何 `.ts/.tsx` 硬编码中文文本与 ZH/EN 键不对齐（已更新至 **1697 键** 1:1 校验）。
   * **新组件 SSR 与切项目防串扰**：针对 `MachineView` 4-Tab 切换、`EnvironmentView` 智能配置重合成弹窗、以及 `CloudCollabTab` 协同环境检查单，补充与现有 M-11/M-12/M-13 同等级的“快速切换项目不串写异步返回值”测试。

3. **自动化跨端 / 容器实测 Python 套件 (`scripts/`)**
   * `scripts/verify-all-profile-containers.py`：从原 6 大代表样本扩展覆盖 **智能容器合成流程**（`project.smart_init` → 验证生成的 `deploy/docker-compose.yml` 通过 `compose_isolation` 与 `compose_residency` 检查 → `env up` 健康探针通过 → 验证动态端口租约无碰撞），不再依赖 `podman-compose` 默认假定。
   * `scripts/verify-6platform-runner.py`（W9 重点补强）：在 `PLAT-01..PLAT-07` 中接入 `hw setup-check --json` 冷启动检验与 `Sidecar` 权限验证，对 Windows Runner 检查 WSL2 状态分支（缺虚拟化时走诚实提示而不虚假通过）。
   * `scripts/run-product-qa-collab-deep.py`（W8 配合）：新增协同后协作者侧 `p2p env-check --json` 断言——验证拉取加密增量包后能精准报出缺失 `OPENAI_API_KEY`/`PG_PASS` 等键名且零明文泄露。

4. **静态合规审计门禁 (`scripts/public-beta-go-nogo.py`)**
   * **拟新增静态子检（Gate 02 / Gate 03 增补）**：
     1. 校检 `registry/capability-catalog.json` 零 `:latest` 标签、全部字段合法且与内置镜像源无闭源捆绑；
     2. 校检 `docs/`、`README` 与协议常量（MCP `11` 工具、`0 L3`、最新描述符总数）之间不出现矛盾退化；
     3. 保持三段式诚实报告原则，仅当六平台真机 `verify-6platform-runner.py` 实测证据（含 `--evidence`）+ T5 生产实测签核完整归档后，才允许切换公开测试 Verdict。
