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

## 二、桌面端 5 视图极简信息架构（免登录立即可用）

整体采用 **「左侧窄项目与生态栏（240px） + 顶部统一环境控制条（56px） + 5 视图主工作区」** 布局，严格坚守**留白优先、双语隔离、隐藏终端黑窗**：

* **左侧栏**：我的本地项目、共享协同项目（付费解锁，带成员数与 P2P/中转状态标）、模板市场入口、左下角硬件体检灯与账号状态胶囊（未登录时显示“本地免费版 · 无需登录”）。
* **顶部全局控制条**：当前项目名 + 三态模式胶囊（本地开发 / 内容验收 / 发布交付）+ 环境健康灯（按子服务聚合）+ Agent 连接徽章（如 `TRAE 已接入`）+ 分类型主动作按钮 + 时光机快照按钮 + 「在 Agent 中开始」。

### 主工作区 5 大核心视图
1. **概览与规范（Charter & Specs）**：置顶待拍板澄清决策卡、项目启动卡、可视化规格书与「冻结基线」按钮、增量变更 Delta 差异卡片、开关式“给 AI 的项目宪法”。
2. **任务看板（Board）**：`待开发`、`开发中`、`待我测试`、`已完成` 4 列；缺失 Spec/冒烟告警以柔和黄色微标提示，点击「待我测试」卡片直跳测试台与验收清单。
3. **测试与预览（Test & Preview）**：根据 `workspace.toml` 的 `profile` 动态切换测试形态（详见下节）。
4. **问题与知识（Issues & Knowledge）**：按 `待修复`、`待我复测`（高亮 Agent 白话修复说明 + `去复测 / 确认修好 / 还是不行`）、`已关闭` 分组，技术堆栈默认折叠在底部；联动展示避坑知识库与使用文档。
5. **交付与同步（Delivery & Sync）**：多 Profile `.env` 安全可视化表单、时光机快照时间轴、标准离线交付包安全体检导出（`.tar.gz` + `DEPLOY.md`，含 Linux Compose / 1Panel / 宝塔 / Coolify & Dokploy 离线导入复制指引，零服务器连接）、共享协作管理面板。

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
