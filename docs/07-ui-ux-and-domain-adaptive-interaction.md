# 文档 07：桌面端 UI/UX 交互规范与分类型动态适配设计

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-07`（对应文件名 `07-ui-ux-and-domain-adaptive-interaction.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [06-agent-integration-skills-and-plugins.md](./06-agent-integration-skills-and-plugins.md) |
| **下游关联文档** | [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md), [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `apps/desktop`, `crates/preview-proxy` |

---

## 一、标杆产品体验借鉴清单

| 标杆产品 | 吸收的核心交互设计 | 在 `wpmmcc-dev` 中的落地模块 |
|---|---|---|
| **LocalWP / FlyEnv** | 极简左侧项目栏（名称 + 类型标 + 绿/灰运行灯）与单一显眼启停主按钮，隐藏底层进程黑盒 | 左侧全局项目树 + 顶部控制条 |
| **OrbStack** | 高信任感原生桌面质感、零视觉监控曲线冗余、分阶段确定性进度提示（绝不无声转圈） | 硬件体检向导 + 环境启停分步条 |
| **Linear + Vibe Kanban** | 高密度极简卡片 + 右侧滑出详情抽屉，不打断看板上下文 | 4 列看板 + 增量变更视图 + Issue 抽屉 |
| **Vercel Preview / Marker.io** | 页面边缘极简悬浮条，用户鼠标框选页面写大白话，后台静默捆绑报错 | Axum 反代 Web 测试预览窗口 |
| **Raycast / n8n** | 命令行参数渲染为中文表单与结果预览卡片，消灭终端恐惧 | 脚本与 AI/LLM 可视化测试台 (`run.json`) |

---

## 二、桌面端信息架构：全局活动栏 + 上下文侧栏 + 8 项项目菜单

整体采用 **「远左 58px 全局活动栏 + 248px 上下文侧栏 + 顶栏控制条（44px） + 主工作区 + 24px 底部状态栏」** 的 IDE 工作台式三层结构，坚持**免登录核心可用、全局与项目职责分离、渐进提示引导**原则：

* **全局活动栏（58px）**：提供 5 个全局入口 —— **项目大厅**（`home`）、**模板市场**（`templates`）、**本机环境**（`machine`）、**账号与会员**（`account`）、**系统设置**（`settings`）；在「本机环境」图标展示待处理的 CLI L3 数量徽标，在「账号与会员」图标展示登录状态指示点。
* **上下文侧栏（248px）**：
  * 全局视图下展示可按名称/路径筛选的**本地与共享项目列表**，或当前全局视图的引导说明与最近项目快捷跳转。
  * 进入具体项目后切换为 **项目菜单侧栏**：包含「返回项目大厅」、深色项目摘要卡（名称、路径、领域画像、只读工程模式胶囊）、`<select>` 单击快速切换项目，以及 **8 项项目专有菜单**（并附带重新索引 / 删除操作）。
* **顶栏控制条（44px）**：全局模式下显示当前视图定位及项目全文检索入口；项目模式下展示当前项目菜单、只读生命周期模式徽章（由初始化模板决定）、执行信任状态、只读项目路径、时光机直达按钮、按项目类型动态切换的主 CTA（如「打开网页预览」/「运行任务」/「进入评测与调优」/「管理服务」）以及 `⌘K` 全局命令面板入口。
* **底部状态栏（24px）**：实时展示本地引擎就绪态、可点击跳转到「本机环境」的跨项目运行中服务计数、Owner 守护状态、Profile 标签、账号登录态及右上-右下统一的 ZH/EN 语言切换开关。
* **渐进式引导横幅（`TipBanner`）**：每个全局视图与项目视图顶部均配备可一键关闭且通过 `localStorage` 记忆的提示条，向导与页面职责边界一目了然。

### 项目 8 项专有菜单与能力迁移对照

| 旧版 7 标签 | 新版归属 | 承载能力与说明 |
|---|---|---|
| **概览与规范** | 项目 › **概览与规范** (`overview`) + 全局迁移 | 保留 6 步主线引导与 Spec/变更/决策卡；**硬件体检 / 托管运行时 / 存储迁移 / WSL2** 迁至 **本机环境**，**新建项目向导** 迁至 **项目大厅** / 弹窗向导 |
| **测试与预览** *(拆分)* | 项目 › **项目环境** (`environment`) | 独立承载当前项目的容器/服务引擎控制、依赖 Prepare 与脱敏日志查看 |
| **任务看板** | 项目 › **任务看板** (`board`) | 4 列状态流转、Worktree 与操作审计流保持不变 |
| **测试与预览** *(拆分)* | 项目 › **测试与预览** (`preview`) + 全局迁移 | 专注 Axum 本地反代 Web 预览、报错探针转 Issue 与 `run.json` 执行台；**USB 串口扫描与监视** 迁至 **本机环境** |
| **问题与 Agent** | 项目 › **问题与 Agent** (`issues`) | 白话 Issue、复测流转、MCP 适配器一键接入与 `agent_runs` 只读记录 |
| **安全与模板** *(重命名+拆分)* | 项目 › **安全与密钥** (`safety`) + **模板市场** + **系统设置** | 保留项目执行信任策略、影子时光机快照、OS Keyring 分环境密钥与 L3 人工审批队列；**官方/云端模板市场与 `.tplpkg`** 迁至 **模板市场**，**桌面自动更新** 迁至 **系统设置** |
| **会员与协同** *(重命名+拆分)* | 项目 › **项目协同** (`collab`) + **账号与会员** | 保留 P2P 节点身份、离线加密包、Live Assist 与跨网同步收件箱；**云端登录与配额权益对照** 迁至 **账号与会员** |
| **交付与镜像** *(重命名+拆分)* | 项目 › **交付导出** (`delivery`) + **本机环境** | 保留 5 项安全门禁预检、`.tar.gz` 打包与 1Panel/宝塔/Compose 离线指南；**镜像测速与 Ed25519 签名源热更新** 迁至 **本机环境** |
* **跨项目运行中服务**（原顶栏弹窗）：统一沉淀为全局 **本机环境** 内的「跨项目运行中服务总览」常驻面板；**语言切换 / Profile 数据目录 / 诊断脱敏导出 / Owner 重启** 统一归口 **系统设置**。

---

## 三、分类型动态适配规范（Data-Driven UI）

桌面端拒绝为不同项目类型硬编码几套分裂界面，而是通过统一引擎读取 `wpmmcc.json` + `workspace.toml` + `run.json` 驱动 3 处动态插槽：

| 项目类型 (`profile`) | 初始化向导动态步骤 (`wizard.schema.json`) | 顶部控制条主按钮 | 「测试与预览」核心工作区形态 |
|---|---|---|---|
| **`web`** (Web 全栈/CMS) | 域名后缀、是否包含数据库/Redis、自动体检端口 80/443 冲突 | `[打开网页预览]` | **Axum 本地反代内嵌预览窗** + 悬浮框选提 Issue 条 + 右侧逐条打勾验收单 |
| **`script`** (后端脚本/自动化) | Python/Node 版本偏好、是否需要 Playwright 无头浏览器隔离 | `[运行主任务]` | **`run.json` 可视化参数表单** + 结构化结果/表格/文件预览卡片 + 「一键转 Issue」 |
| **`ai-llm`** (AI/LLM 应用) | **实时显示硬件匹配灯**（VRAM/RAM 决定推荐本地量化模型或云 API） | `[打开评测/对话台]` | 模型服务连通灯 + 批量测试集表单 + **改前/改后输出并排对比卡** |
| **`app`** *(二期)* (客户端/移动 App) | 目标 OS/ABI 勾选、检测本地 Flutter/Xcode/Android SDK 就绪态 | `[启动模拟器/运行]` | 目标设备选择下拉 + 一键编译进度分步 + 崩溃日志折叠视图 |
| **`hardware`** *(三期)* (智能硬件/IoT) | 自动下拉已插入的 USB 串口设备、板卡型号、引脚映射模板 | `[烧录并打开串口]` | **Flash/RAM 占用进度条** + `xterm.js` 实时串口监视与报文抓包转 Issue |
| **`monorepo`** (复合多服务) | 勾选需要组合的子服务配方并自动校验端口区间 | `[全部启动 / 选服务预览]` | 顶部子服务多标签切换条（Web 预览 Tab + 脚本表单 Tab + 模型灯）+ 分服务日志流 |

---

## 四、P0 技术硬骨头：Axum 本地反代与无缝抓错探针

在 Tauri 2 中如果直接使用裸 `iframe` 加载用户开发中的本地站点，会遇到 `X-Frame-Options: DENY`、严苛 CSP、以及跨域无法读取浏览器 Console 和 Fetch 报错的死局。`crates/preview-proxy` 在内核内置轻量 **Axum + Hyper 本地反向代理** 彻底根治该问题：

```mermaid
flowchart LR
    WebView["Tauri Child WebView\n(独立存储分区 data_directory)"]
    Proxy["Axum 本地反代网关\n(127.0.0.1:动态端口)"]
    Target["用户项目服务\n(Caddy / Node / PHP / Python)"]

    WebView -->|"1. 访问预览页"| Proxy
    Proxy -->|"2. 剥离 X-Frame-Options/阻断 CSP\n注入 ~3KB 轻量探针"| Target
    Target -->|"3. 返回页面"| Proxy
    Proxy -->|"4. 探针上报 Console Error /\nFetch>=400 / 框选区域截图坐标"| Core["CommandBus + 日志脱敏器 -> ISS-xxx.json"]
```

* **Cookie 与登录态零污染**：每个项目使用独立的 Child WebView `data_directory`，即使降级到回环端口预览，项目 A 和项目 B 的登录 Cookie 与 `localStorage` 也物理隔离；WebView 仅在切换到测试台时按需挂载，后台失焦超 60 秒自动释放，保障静默驻留内存 `< 80MB`。

---

## 五、面向小白的 4 项防呆体验底线

1. **模板与环境操作先预览后执行**：导入外部 `.tplpkg` 前强制弹出「安全预览单」（透明展示会装哪些托管运行时、开放哪些端口），拒绝黑盒运行。
2. **后台长耗时任务全局托盘**：顶部右上角提供全局「任务气泡」（无任务时隐藏），用户点击初始化容器或跑耗时脚本后切去浏览别的项目，随时可查看所有项目进度、取消任务并在完成后通过原生通知直达对应页面。
3. **宿主机算力防卡死提示**：当电脑同时启动第 3 个重容器项目或可用内存 `< 2GB` 时，弹出温和二选一弹窗，默认推荐「暂停其他闲置项目并启动当前项目」，并提供顶部一键「全部休眠释放内存」。
4. **通知与未读红点严格按项目聚合**：左侧项目卡片直接挂各自待测/待复测红点，点击系统通知自动切换选中对应项目并直达相应测试页或 Issue 抽屉。

---

## 六、智能容器交互落地与布局标准化迭代调整（2026-12-05 架构 16/17 对齐）

1. **已接入的桌面端增量（[16](./architecture/16-unified-docker-and-smart-image-rules.md) Step 3）**：
   * 全局「本机环境」接入 Docker 双段状态卡与 L3 开源安装/唤醒/镜像加速/外部官方官网引导；
   * 「新建项目向导」Step 1/Step 3 接入 24 套场景预设、源码目录扫描与 35 个能力积木实时合成（显示 `blocked_os` 与内存预算，创建绝不自动启容器）；
   * 「模板市场」打包卡片接入「智能容器预配 (`template.smart_configure`)」折叠面板；`i18n.tsx` 已扩充并维持 **1273** 键中英严格 1:1 对齐。
2. **下一波界面布局标准化调整（W6–W8 规划，详见 [17](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)）**：
   * **`MachineView` 4-SubTab 拆分**：拆分为「① 硬件与运行总览 ｜ ② 容器底座与加速源 ｜ ③ 能力镜像目录与本地缓存清理 ｜ ④ 语言运行时与硬件串口」，彻底消除软件源镜像与能力积木镜像的命名歧义并减少纵向堆叠；
   * **`EnvironmentView` 项目内微调入口**：在当前项目环境页内直接展示「宿主原生 + Docker 服务拓扑」并提供智能配置微调（走影子备份），无需切去模板市场；
   * **`CloudCollabTab` & 看板联动**：新增协同环境对齐检查单（缺失 Keyring 键名 / 未拉取镜像提示）、分组同步变更预览，以及看板任务卡一键复制带任务与工作树指纹指令唤起外部 Agent。
