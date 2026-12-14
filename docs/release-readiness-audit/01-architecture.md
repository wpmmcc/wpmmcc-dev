# 01｜架构能否长期维护？

**能作为本地开发平台继续演进，但不能原样作为公开发行版。** 值得保留的是统一命令协议、每个 Profile 一个运行时写入者、独立项目文件和标准离线包。短板不是少一种服务器连接器，而是同一份产品出现了互斥的交付规则，升级和回退也还不能保证旧客户端拒写新数据。

本文的 W 指本次工作区；H 指[已提交的对照版本](https://github.com/wpmmcc/wpmmcc-dev/commit/a936797a0170d4dd4ce494a38bdc8fdb4d7088d7)。下列行号定位 W。证据强弱见[实测记录](05-verification.md)。

## 谁持有什么，谁可以写

```text
人 ── 桌面 React / Tauri ───────┐
人或外部工具 ── CLI ────────────┼→ OwnerClient → 本 Profile 的 __owner → CommandBus
外部 Agent ── cwd 绑定的 stdio MCP ┘                                  │
                        ┌────────────────────────────────────────────┤
                        ↓                       ↓                    ↓
              项目文件、规范、卡片、Issue    本机索引与控制库     项目环境、工作树、预览
              源码与离线交付包              信任、租约、操作归因   Docker Compose / 宿主进程

浏览器 → 官网 Portal / 管理台 → Cloud API → 账号、会员、目录、授权、对象存储
桌面   → 经授权的云端 API / P2P / Relay → 模板分发或协作增量，不是本机项目写入者
运维   → 平台自己的官网服务栈；客户项目则由人接收离线包，在平台外上线
```

* **桌面不是第二套数据库客户端。** `ProfileConfig` 将可执行文件、发现文件和锁分到 Profile；`OwnerClient` 连接或重连现有 Owner，独占锁失败不是直写磁盘的许可。[Profile 布局](../../crates/core-bus/src/profile.rs#L90)、[独占锁](../../crates/core-bus/src/owner.rs#L166)、[桌面连接入口](../../apps/desktop/src-tauri/src/lib.rs#L472)。`ui-shell` 是[无后端的原型](../../ui-shell/package.json#L6)，不计入功能覆盖。
* **磁盘上的东西用途不同。** `wpmmcc.json` 标识项目，`workspace.toml` 声明环境，`run.json` 声明可运行目标；需求、知识、卡片、Issue 在项目目录随工作内容存在。`index.sqlite` 是查询索引，**但也保存本机赋予的执行信任**，不能从他人送来的项目文件恢复授权。`control.sqlite` 保存端口、环境实例、操作和审计等状态；这两库不能当普通缓存一起删除。[执行信任](../../crates/core-bus/src/lib.rs#L8133)、[库的分工与版本](../compatibility.md#L18)、[环境实例登记](../../crates/core-bus/src/lib.rs#L6254)。
* **官网不是云 IDE。** Portal 提供账户、账单、模板、共享及管理；Cloud API 做准入、授权、存储和签发。生产拓扑有 PostgreSQL、对象存储接口、Relay、Caddy 与监控；免费本机工作不以账户、支付、云 API 或 Docker 已启动为前提。P2P 是独立协作路径，不等于把工程上传官网，更不是客户生产运维。[Portal 入口](../../apps/web-portal/src/App.tsx#L28)、[生产栈](../../deploy/docker-compose.prod.yml#L20)、[P2P 依赖](../../crates/p2p-sync/Cargo.toml#L13)。
* **交付物有三种，不可混用。** 平台安装包用来安装桌面；`.tplpkg` 用来从一个可复用起点创建或更新项目；项目交付 `.tar.gz` 加操作说明供人在平台外部署。一个下载按钮、一种签名或一次测试不能同时证明这三件事。

## 原需求与现状对账

| 原需求和依据 | 当前能成立的部分 | 不成立或还需要决定的部分 |
|---|---|---|
| [立项 D3/D4/D6](../00-project-charter-and-positioning.md#L61)：六平台、容器和原生混合 | Docker 是标准容器引擎；本机适配器、硬件体检、端口与原生工具链有独立模块。 | 六种桌面 OS/CPU 组合不是六种目标应用均可跨编或连接物理设备。安装与设备验收单列。 |
| [立项 D2/D7/D8](../00-project-charter-and-positioning.md#L59)：外部 Agent，用户定需求、拍板 | 有项目简报、需求提案、冻结、变更、任务、提测、人工复验指令。 | Agent 自测不是用户满意；共同写一份业务说明没有像卡片那样的旧版本冲突检测。见[人机流程](03-human-acceptance.md)。 |
| [模板合同](../04-template-standard-and-acl-ecosystem.md#L18)：可制作、可消费、可升级、有授权 | 本地包、云端校验、审批分支、按授权获取、工作区锁文件及冲突处理各有入口。 | 运行探针覆盖不等于逐项业务行为；本地恢复不能保证用户能从商店取回任意旧版。 |
| [14 条业务线](../user-operation-business-lines.md#L14)：用户、会员、作者和管理员 | 已按角色划分业务线；Portal 有真实表单，桌面有 5 个全局和 8 个项目菜单。 | 覆盖“访客门户”和“桌面首启”之间少了“访客取得正确安装包”这一步。 |
| [立项交付边界](../00-project-charter-and-positioning.md#L46)：人配打包、最终上线由人 | 人定版本、依赖和交付方式；Agent 可准备离线交付目录；人执行最终导出、转交和部署。 | 用户期望“给服务器，让 Agent 发上去”与现行规则冲突。不能以产品文档、一次授权或对凭据脱敏取代这条边界。 |

## 一个不能靠 UI 措辞解决的冲突（R01）

[仓库规则第 12–15 行](../../AGENTS.md#L12)明确禁止生产直连、收集主机/凭据及引入 `russh`。W 的 [Cargo 工作区](../../Cargo.toml#L12)及[依赖](../../Cargo.toml#L66)已纳入远程部署；[交付视图](../../apps/desktop/src/components/DeliveryTab.tsx#L1379)加载了[目标信息表单](../../apps/desktop/src/components/RemoteDeployPanel.tsx#L364)，[配置模型](../../crates/remote-deploy/src/config.rs#L169)接受 production，Owner 有[保存目标](../../crates/core-bus/src/lib.rs#L5491)与[派发部署](../../crates/core-bus/src/lib.rs#L5755)的代码。连 MCP 的[离线准备工具说明](../../crates/app-mcp/src/main.rs#L592)也指向远程能力。

这是可达代码与发行规则矛盾，不是仅有一份未来设计，也没有证据说明已经连接了任何真实服务器。`crates/remote-deploy`、该面板和 [ARCH-18](../architecture/18-remote-deployment-broker-and-plan.md) 在本机未跟踪，不在 H 的树内。W 的 CLI/MCP 本机编译确实编入该 crate。**11 工具、零 L3 的自检可以通过，不能据此证明整个客户端守住离线边界。** 建议先形成不包含这些入口、依赖与承诺的候选，再交付评审；本次没有回退或删除他人工作。

## 长期维护的取舍

| 维度 | 能保留的设计 | 应解决的问题 |
|---|---|---|
| 契约 | [`protocol` 命令描述符](../../crates/protocol/src/lib.rs#L3793)、桌面绑定、OpenAPI、双语词表、SQLite/PG 和回归有[同步规则](../../AGENTS.md#L32)。 | W 的 128 个描述符是 W 的测试断言，不是 H 的 CI 数字。给每个候选记录协议、数据版本、禁用能力和签名资产，检查成品而不只检查源码。 |
| 兼容与故障恢复 | 分库、事务迁移、检查点、原子写入均有明确职责。 | **R02 实测：** 一次性数据中把两库版本从 5 标为 99 后，当前 Owner 仍允许新建项目，索引行数从 1 增为 2。不需要改动表结构即可否定“遇未来水位只拒不写”。先读两库版本、同时通过才允许初始化或写入；测试旧升新、旧开新、半次迁移。 |
| 变更成本 | 运行时、模板、交付、Agent 适配器都有可独立验证的 crate；不要推倒重做。 | W 的 `core-bus/src/lib.rs` 28,967 行、`OverviewTab.tsx` 3,731 行，云 `lib.rs` 16,917 行、`pg_store.rs` 6,856 行，含测试。风险不是行数本身，而是一个工作流常需同时改派发、权限、两种存储和多个视图。优先按已存在的合同边界抽出用例；同一变更提供回归，不做无目的大拆分。 |
| 可诊断性 | 异步操作、事件、脱敏输出、Agent 归因能帮助人找到问题所属项目。 | 不是完整取证账本：[Agent 活动记录](../../crates/core-bus/src/lib.rs#L3304)忽略入库失败，[首次体检请求](../../apps/desktop/src/App.tsx#L352)吞掉异常。界面应区分“没有活动”和“记录不可用”，给恢复入口，而不是让用户重做一遍。 |
| 文档可信度 | DOC-00…11、ARCH、全景目录、QA 记录分别适合查需求、设计和回归。 | 根 [README](../../README.md#L11)还以 Podman 介绍；[ARCH-16](../architecture/16-unified-docker-and-smart-image-rules.md#L26)和[实际解析器](../../crates/env-providers/src/lib.rs#L1742)以 Docker 为准。Portal 首屏写 `iroh`，[DOC-11](../11-public-beta-readiness-and-iteration-plan.md#L30)与实际依赖说明是自研协议。对外支持表应注明候选和证据日期。 |

优先保留统一 Owner、标准 Docker、模板锁和人工审批；先修数据安全与交付链，再扩作者生态与付费公网能力。详细顺序见[放行台账](06-release-gates.md)。
