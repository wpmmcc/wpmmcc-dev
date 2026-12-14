# 02｜项目、模板、容器、Agent 怎么配合

**日常在同一 Profile 同时做多个独立项目是可行路径。** 一个项目可以有多个服务和多张任务卡；服务不是 Agent 的私有容器，Agent 也不是项目里常驻的一套模型。要并行修改同一项目，应把会话放进各自的任务工作树。现有隔离不等于整机配额、公用端口总账或多人同时编辑同一个文件时能自动合并。

## 绑定与生命周期

| 对象 | 身份、作用域与入口 | 可以证明什么，不能证明什么 |
|---|---|---|
| 项目 | 新建/智能建项、导入目录或 Git、从模板创建；用 `project_id` 和项目根路径标识。全局大厅切焦点，项目视图接收具体路径。已有外部工程由人确认本机执行信任。[向导派发](../../apps/desktop/src/components/OverviewTab.tsx#L1067)、[桌面按项目筛选服务](../../apps/desktop/src/App.tsx#L950)、[信任门](../../crates/core-bus/src/lib.rs#L8133)。 | 创建是落盘，不代表运行或已验收。移出管理与永久清除不同：默认保留用户源文件和持久化数据，永久删除另需明确确认；不要拿全局清理当单项目停服。 |
| 服务/容器 | `project_id` 加可选 `worktree_id` → `env_project_id` → Compose 工程名、租约命名空间；服务 ID 只在实例内解释。原生进程与 Compose 都进服务清单，不能用容器 PID 作为项目主键。[绑定记录](../../crates/core-bus/src/lib.rs#L6248)、[Compose 显式工程名](../../crates/env-providers/src/lib.rs#L1732)、[环境页只选主实例](../../apps/desktop/src/views/EnvironmentView.tsx#L78)。 | [隔离校验](../../crates/env-providers/src/compose_isolation.rs#L85)限制外部资源、固定容器名和越界挂载；同名服务不是共用卷的理由。单停、全局全部休眠、移除容器、删卷须在 UI 上说清影响对象。 |
| Agent/任务 | 外部工具发现与有备份的项目/全局配置适配 → stdio MCP 从启动目录向上找项目 → Owner 检查会话项目 → 认领卡/Issue、工作树、修复、提测。工作树按卡建，卡不是独立项目身份。[适配器](../../crates/agent-adapters/src/lib.rs#L146)、[MCP 绑定](../../crates/app-mcp/src/main.rs#L193)、[Owner 围栏](../../crates/core-bus/src/lib.rs#L3259)、[工作树](../../crates/pm-engine/src/worktree.rs#L198)。 | 换 GUI 项目不会替终端 Agent 换项目。活跃租约和 `expected_revision` 防止抢卡或覆盖旧状态；自由编辑同一路径的两个外部进程不在此保护之内。工作树差异、时间戳推测和无归属脏文件应分开显示，不能把最后改文件的人猜成唯一作者。 |
| 模板 | 模板 ID＋版本＋包哈希＋分类描述一个**起点**。实例化得到用户自己的项目；`.template-lock.json` 记录来源、受管路径、答案与迁移状态。它既不是一个常驻容器，也不是远端更新所有实例的通道。[打包](../../crates/pm-engine/src/template.rs#L357)、[锁/暂存提交](../../crates/pm-engine/src/template.rs#L1397)、[活升级](../../crates/pm-engine/src/template.rs#L1699)。 | 同一模板可以用于 A/B 两个项目；升级一个实例不应改另一个。用户业务代码默认不是自动覆盖区。已有工程采纳模板、给已有实例升级、用新版另建项目是三件事。 |

## 多开实测：不要把三种并发混成一个“支持”

| 场景 | 证据 | 判断 |
|---|---|---|
| 同 Profile、不同项目 | W 本机新建三个不同 ID 的 Web 项目。第一 Profile 内 A 的 `web/api/edge` 为 `18310/18311/18312`，B 为 `18100/18101/18102`。H 的[真实双 PostgreSQL 作业](https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47630662874)成功；[断言](../../scripts/verify-compose-running-services.py#L119)检查端口、卷、网络、各自 SQL 标记、单停不伤邻居。 | W 的结果是**未启动时分配**，H 的结果是**真实引擎运行**。这支持同 Profile 的正常路径，不是所有容器或任意规模都通过。 |
| 同项目、多 Agent 或工作树 | W 本机双会话认领同一 Issue 的回归通过，另一会话不能提交其修复；跨项目操作状态回归通过。H 六平台步骤有[双项目加工作树的三端口 HTTP 验证](../../scripts/verify-6platform-runner.py#L19)。看板有[复制带任务信息的提示](../../apps/desktop/src/components/BoardTab.tsx#L966)。 | 能隔离任务与受控操作，不代表同时运行了所有外部 Agent 或自动合并源码。应确认工作目录、卡和目标实例再启动；一个 Agent 的技术测试不为邻居项目或用户签字。 |
| 同机、不同 Profile | W 新建的第二 Profile 内 C 在 A 尚未启动时，也取得 `18310/18311/18312`。原因是[分配先查本 Profile 控制库，后瞬时探测回环端口](../../crates/pm-engine/src/index.rs#L469)，并不持有系统监听或跨 Profile 租约。 | **R05 已复现重复预约。** 没启动服务、没观测到读错数据；不能宣传跨 Profile 的端口一定不撞。优先同一 Profile 管理多项目，跨 Profile 要么协调，要么在启动前向用户明确冲突并安全重分配/拒绝。 |
| 多种资源并行 | 规则合成结合硬件/OS；[宿主启动准入](../../crates/core-bus/src/lib.rs#L6553)和[可选 Docker 常驻预算](../../crates/env-providers/src/compose_residency.rs#L75)不是一回事。后者缺策略即不启用；以实际引擎身份区分预算。 | 服务运行时硬限、重型启动并发、已占用总预算、主动伸缩是四件事。不能把 Compose 限额外推给原生模型、GPU、USB 或机器上所有容器。没有该候选按主机等级测出的最大项目数或长稳 SLA。 |

## 模板：作者到使用者，再到升级

| 阶段 | 当前入口和数据 | 验收要点 |
|---|---|---|
| 1. 从可运行的项目制作 | 模板工作室或项目“安全与密钥”中的模板区选择工程，配置 ID、版本、两级分类、受管路径、向导字段、迁移和干净骨架，执行 [pack](../../apps/desktop/src/controllers/workspaceSafetyController.ts#L990)。与“交付客户”的按钮分开。 | 打开预览确认包里是配方和占位声明，不含真实密钥、用户数据、缓存或作者的工具配置；不要因作者机器已有镜像就省略依赖。 |
| 2. 验证同一份包 | [工作室 validate](../../apps/desktop/src/controllers/workspaceSafetyController.ts#L1029)：L-A 静态，L-B 临时实例化，L-C 运行环境并采证。W 本机 45 套全量回归逐套实例化、重打包、预览和 L-B；Web 10，其余五画像各 7。 | L-B 不是起服务；L-C 的健康、容器和镜像身份也不是业务验收。对外承诺某模板时，至少记录一个能观察业务产出的动作和一次重启后的数据检查。 |
| 3. 发布 | 官网创作者入口或桌面发布路径上传包及匹配的 Validation Bundle。云服务核版本、包哈希、扫描及会员配额；免费社区至少 L-B，指定付费/官方 L-C，L-C 另核受信验证器签名。[规则](../../apps/cloud-api/src/templates.rs#L1935)、[验签](../../apps/cloud-api/src/templates.rs#L2028)、[社区首发](../../apps/cloud-api/src/templates.rs#L767)。 | 公开免费指**消费者**可免登录取用，不代表免费账户可向云市场发布。扫描触发复核才进入 `pending_review`，不是每一包都经人工审核。验证证明、分发签名和平台安装包签名不能互相代替。 |
| 4. 发现、授权、创建 | 桌面市场“使用”把模板、分类或云 ID 带到向导。[内置与云端新版入口](../../apps/desktop/src/views/TemplatesView.tsx#L283)、[云预览/安装](../../apps/desktop/src/components/OverviewTab.tsx#L1272)；云 `acquire` 检查可见性、状态与授权，签发短期下载地址。[获取](../../apps/cloud-api/src/templates.rs#L1606)、[有效期](../../apps/cloud-api/src/templates.rs#L1713)。 | 内置可离线、第三方应先预览。授权学生不是作者；待审/下架/无授权不能按正常路径获取。下载 `.tplpkg` 还没有开发环境，要创建到新目录并准备运行。 |
| 5. 给已有项目升级、回退 | 工作室支持冲突与迁移；采纳默认只管骨架，额外受管路径显式选择。[控制器](../../apps/desktop/src/controllers/workspaceSafetyController.ts#L1410)、[采纳冲突](../../crates/pm-engine/src/template.rs#L1632)。 | 市场“用最新版本新建”不是升级原项目；云 `acquire` 当前取最新，不是历史版本选择器。保留旧包/锁与本地检查点，不能把服务器上还存在旧对象说成用户可任选版本回退。另见 R07 覆盖导入回滚错误。 |

## 哪些边界还要实测

六画像（Web、脚本、AI、App、硬件、Monorepo）描述项目形态，不是六种操作系统。规则库的 36 种能力和 16 个 Agent 适配器是配置数量，不是实机通过数量。建议按**动作**选样，而非只按容器名称点绿灯：Web 写读业务记录；脚本用两组输入核输出；AI 固定模型离线复现；App 与另一个实例互不抢窗口/数据；硬件实连设备、拔出再连；Monorepo 单停一个依赖不损兄弟服务。无 GPU、设备、许可证或支持的宿主时记录“不适用/未测”，保留文档工作入口。与[发布门禁](06-release-gates.md)对应，不扩大已验证范围。
