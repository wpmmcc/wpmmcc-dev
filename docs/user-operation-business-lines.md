# 用户实际使用：操作业务线全景

| 文档属性 | 内容 |
|---|---|
| **文档性质** | 产品使用侧分析（非立项架构编号文档） |
| **版本** | `v1.3` · 业务线测试点 ↔ 真实页面/表单对齐表（含错位修正） |
| **读者** | 产品 / 运营 / QA / 支持 / 增长 |
| **关联** | [DOC-01](./01-business-architecture-and-commercialization.md)、[DOC-07](./07-ui-ux-and-domain-adaptive-interaction.md)、[测试编排映射](./product-qa-business-line-test-map.md)、`scripts/run-product-qa-flow.py` |

---

## 一、一句话结论

**对「普通用户在客户端把项目做完」：基本覆盖。**  
**对「客户端 + 官网的全部操作（含免费用户边界、会员、管理员）"：初版 12 条不够，现补为 14 条主业务线。**

| 层级 | 数量 | 含义 |
|---|---|---|
| **主操作业务线** | **14** | 端到端路径（含系统设置合规、官网运营后台） |
| **领域画像变体** | **6** | Web / 脚本 / AI / App / 硬件 / Monorepo |
| **付费支线** | **3** | 会员入会、模板商业、协同+中转 |
| **入口表面** | **4** | 桌面、Agent MCP/CLI、官网 Portal、终端 CLI |
| **角色视角** | **5** | 免费用户、普通会员、模板作者/协作者、外部 Agent、**官网管理员** |

### 覆盖判定（直接回答）

| 问题 | 判定 |
|---|---|
| 客户端项目侧主路径（立项→环境→Agent→验收→交付）？ | ✅ 已覆盖（L01～L10） |
| 官网普通用户四面板（Account / Billing / Templates / Shared）？ | ✅ 已覆盖（主要在 L01/L11/L12；账号卫生并入 L11/L14） |
| 免费用户「能做什么 / 被墙什么」？ | ✅ 用矩阵显式标出（见「身份 × 表面」） |
| 官网**管理员后台**（审核/封号/退款/审计/发官方模板）？ | ⚠️ 初版只夹在 L11「退款」一句 → **现单列为 L13** |
| 桌面**系统设置**（语言/更新/诊断/Owner 重启）与官网**法律合规页**？ | ⚠️ 初版未单列 → **现单列为 L14** |

> 架构「6 域」≠ 操作业务线；业务线按用户**会不会反复走的路径**切分。

---

## 二、总览图：14 条主业务线

```mermaid
flowchart TB
    subgraph Free["免费免登录核心（日常最高频）"]
      L01["L01 立项与模板开箱"]
      L02["L02 本机硬件与运行时治理"]
      L03["L03 项目环境启停与隔离"]
      L04["L04 需求共创与规格冻结"]
      L05["L05 看板迭代与变更"]
      L06["L06 测试验收与预览"]
      L07["L07 缺陷闭环与知识沉淀"]
      L08["L08 Agent 对接工作台"]
      L09["L09 安全密钥与 L3 审批"]
      L10["L10 离线交付导出"]
      L14["L14 系统设置与合规公示"]
    end

    subgraph Paid["会员后才走得通"]
      L11["L11 账号会员与计费"]
      L12["L12 共享协同与 P2P/中转"]
    end

    subgraph Ops["运营侧（非终端用户）"]
      L13["L13 官网管理员后台"]
    end

    L01 --> L03
    L02 --> L03
    L01 --> L04 --> L05
    L03 --> L06
    L05 --> L06 --> L07
    L08 --> L04
    L08 --> L05
    L08 --> L07
    L09 --> L10
    L06 --> L10
    L11 --> L12
    L11 -.->|"解锁模板发布"| L01
    L13 -.->|"退款/封禁影响"| L11
    L13 -.->|"官方模板上架"| L01
```
---

## 三、12 条主业务线详表

每条线给出：**用户目标 → 典型步骤 → 主要入口 → 是否收费 → 画像敏感度**。

### L01｜立项与模板开箱

| 项 | 内容 |
|---|---|
| **用户目标** | 从 0 得到一个「能跑、有规矩」的本地项目 |
| **典型步骤** | 选官方模板 / 导入 `.tplpkg` → 填启动卡 → 生成 `wpmmcc.json` + 宪法 → 落到项目大厅 |
| **入口** | 桌面 · 项目大厅 / 模板市场；官网 · 模板市场（浏览） |
| **收费** | 免费模板免登录；指定付费模板需会员且被授权 |
| **画像敏感** | 高（六画像模板不同：WordPress / ETL / RAG / IoT / Tauri / Monorepo…） |

### L02｜本机硬件与运行时治理

| 项 | 内容 |
|---|---|
| **用户目标** | 把电脑变成「能开发」的状态，而不是卡在 Docker/WSL/镜像 |
| **典型步骤** | 硬件体检 → 运行时托管安装（uv/mise/…）→ 镜像源测速与签名校验 → 可选存储搬家 / WSL 协助 → 跨项目运行服务总览 |
| **入口** | 桌面 · 本机环境 |
| **收费** | 全免费 |
| **画像敏感** | 中（AI 更吃显存灯；硬件更吃串口） |

### L03｜项目环境启停与隔离

| 项 | 内容 |
|---|---|
| **用户目标** | 一键把当前项目的 DB/Web/Broker/向量库等拉起来或停掉 |
| **典型步骤** | Prepare 依赖 → env up → 看健康/日志 → 休眠或 down → 端口与 compose 隔离 |
| **入口** | 桌面 · 项目环境；MCP/CLI `env_control` |
| **收费** | 全免费 |
| **画像敏感** | **极高**（见下文「六画像变体」） |

### L04｜需求共创与规格冻结

| 项 | 内容 |
|---|---|
| **用户目标** | 用白话把需求说清楚，并留下可验收的 Spec |
| **典型步骤** | Agent 读 Brief → 弹决策卡 → 人类点选 → Agent 起草 Spec → 人类冻结（或通道 C 跳过） |
| **入口** | 桌面 · 概览与规范；MCP `request_user_decision` / `manage_spec` |
| **收费** | 全免费（能力在本地） |
| **画像敏感** | 低（契约形态统一，内容随领域变） |

### L05｜看板迭代与变更

| 项 | 内容 |
|---|---|
| **用户目标** | 按任务推进开发，大改走 Delta，小改走快速通道 |
| **典型步骤** | 建卡 / 认领 → 清单勾选 → 提测 → 完成；或开 CHG 增量变更；可选 worktree / 外部看板同步 |
| **入口** | 桌面 · 任务看板；MCP `update_board_card` / `submit_for_testing` |
| **收费** | 全免费 |
| **画像敏感** | 低 |

### L06｜测试验收与预览

| 项 | 内容 |
|---|---|
| **用户目标** | 自己点一点、跑一跑，确认「能用」 |
| **典型步骤** | 打开预览/表单/评测台 → 勾验收点 → 软冒烟告警 → 框选/失败转 Issue |
| **入口** | 桌面 · 测试与预览；MCP `env_control` + run targets |
| **收费** | 全免费 |
| **画像敏感** | **极高**（Web 反代预览 vs 脚本表单 vs 模型对比台 vs 串口…） |

### L07｜缺陷闭环与知识沉淀

| 项 | 内容 |
|---|---|
| **用户目标** | 报障 → Agent 修 → 复测 → 关掉，并留下避坑笔记 |
| **典型步骤** | 建 Issue（截图/堆栈脱敏）→ Agent 认领修复 → 人类复测关闭 → `knowledge/KB-xxx` |
| **入口** | 桌面 · 问题与 Agent；MCP `manage_issues` |
| **收费** | 全免费 |
| **画像敏感** | 中（报错源不同：Console / 脚本栈 / 串口报文） |

### L08｜Agent 对接工作台

| 项 | 内容 |
|---|---|
| **用户目标** | 让 Cursor / Claude / TRAE 等真正连上本项目的 MCP 与规范 |
| **典型步骤** | 扫描本机 Agent → 安装适配器（L3）→ Skills/`AGENTS.md` 同步 → IDE 冷启动调 MCP → 日常走 L04～L07 |
| **入口** | 桌面 · 问题与 Agent；CLI `agents install`；Cursor `~/.cursor/mcp.json` |
| **收费** | 全免费 |
| **画像敏感** | 低（适配器与项目画像正交） |

### L09｜安全、密钥与 L3 审批

| 项 | 内容 |
|---|---|
| **用户目标** | 管好密钥，并对高危动作做人肉闸门 |
| **典型步骤** | 保险箱写入密钥 → 执行信任策略 → 审批 CLI/桌面 L3 队列（安装 Agent、apply 同步包、导出交付、Assist 批准等） |
| **入口** | 桌面 · 安全与密钥 / 本机环境 L3 徽标；`--ui-ticket` |
| **收费** | 全免费（闸门本身） |
| **画像敏感** | 低 |

### L10｜离线交付导出

| 项 | 内容 |
|---|---|
| **用户目标** | 打出可离开本平台的标准包，交给自有服务器/面板 |
| **典型步骤** | 发版安检 5 门 → `release.prepare` → 人类 L3 `release.export` → 得到 `.tar.gz` + `DEPLOY.md` |
| **入口** | 桌面 · 交付导出；MCP 仅到 prepare，导出必须人类 |
| **收费** | 全免费 |
| **画像敏感** | 中（交付物形态随领域：Compose / 模型清单 / 固件说明等） |

### L11｜账号、会员与计费（普通用户侧）

| 项 | 内容 |
|---|---|
| **用户目标** | 登录官网身份，开通会员/买流量包，管理会话与账号卫生 |
| **桌面实际页面** | 全局 · **账号与会员** = `AccountView`：`CloudCollabTab(sections=account)`（PKCE/手动码登录、登出、配额只读）+ **Free/Pro 对照表** + Profile 数据目录只读 |
| **官网实际面板** | **账号与设备会话**：注册/登录/重置密码/邮箱验证/会话踢下线/桌面授权码/导出/注销；**会员订阅与电子收据**：Checkout、订单、收据、流量包 |
| **典型步骤** | 见上——**计费下单与账号卫生表单以官网为准**；桌面侧重登录态与权益对照 |
| **收费** | **付费支线本体** |
| **画像敏感** | 无 |
| **免费用户** | 可注册登录并浏览计费页，但创建共享/发模板会被墙；**可不登录**继续用 L01～L10/L14 |
| **对齐注意** | ⚠ 勿在「仅测桌面账号页」时期望出现踢会话/注销/Checkout 表单——那些在 Portal |

### L12｜共享协同与 P2P / 中转

| 项 | 内容 |
|---|---|
| **用户目标** | 和付费协作者一起改同一共享项目，或请人 Live Assist |
| **典型步骤** | 创建共享项目 → 邀请（K29：接受/拒绝/撤回）→ 成员列表与移除 → 节点身份 → 离线 pack/diff/apply 或 Relay E2EE push/pull → Assist 提议/批准/拒绝 → 同步收件箱；可叠加 $3/TB |
| **入口** | 桌面 · 项目协同；官网 ·「共享项目 100×5」 |
| **收费** | **会员必需**；中转超额买流量包 |
| **画像敏感** | 低 |
| **免费用户** | 创建共享 403；被邀请时收件箱为空（防枚举，产品设计如此） |

### L13｜官网管理员后台（运营 / RBAC）

| 项 | 内容 |
|---|---|
| **用户目标** | 运营全站：审模板、管用户、退款、发官方模板、查审计 |
| **典型步骤** | Admin Secret / 账号会话 + 可选 TOTP → Overview → 模板安检审核/封禁/解封 → **发布官方免费系统模板** → 用户封禁/解封与 Pro 天数补偿 → 订单原路原子退款（含渠道重试）→ 审计日志；角色：`super_admin` / `billing_admin` / `template_reviewer` |
| **入口** | **仅官网 Portal · Admin Console**（普通用户工作台外） |
| **收费** | 运营内部能力，不是 C 端付费线 |
| **客户端** | ❌ 桌面无对等后台 |
| **与其它线关系** | 退款/封禁回流影响 L11；官方模板上架进入 L01 供给 |

### L14｜系统设置与合规公示

| 项 | 内容 |
|---|---|
| **用户目标** | 管客户端壳层与知晓法律/开源合规，不进入项目开发主线 |
| **典型步骤（桌面）** | 语言 ZH/EN → 桌面自动更新 → 查看 Profile 数据目录 → 导出脱敏诊断包 → Owner 守护进程重启 / 安全模式重启 |
| **典型步骤（官网）** | 页脚打开 Legal：服务条款 / 隐私 / 开源合规公示等只读页 |
| **入口** | 桌面 · 系统设置；官网 · 页脚合规链接 |
| **收费** | 全免费 |
| **画像敏感** | 无 |

---

## 四、六画像：L03 / L06 的领域变体（×6）

同一条「环境」「验收」业务线，用户体感完全不同：

| 画像 | 环境线（L03）用户在干什么 | 验收线（L06）用户在干什么 |
|---|---|---|
| **web** | 起 WordPress/CMS、DB、反代 | 打开网页预览、框选提 Issue |
| **script** | 起 Redis/队列等批处理依赖 | 填 `run.json` 表单跑主任务 |
| **ai-llm** | 起向量库 / 模型侧车 | 评测台、改前改后对比 |
| **app** | 起 App 配套 DB/前端 | 模拟器/桌面前端预览 |
| **hardware** | 起 MQTT 等遥测栈 + 串口 | 烧录/串口监视、报文转 Issue |
| **monorepo** | 多服务一起 up、按服务看健康 | 多 Tab 切换 Web/API/脚本验收 |

因此：

- **主业务线条数（产品口径）= 14**
- **若按「画像×环境/验收」展开操作剧本** ≈ \(14 - 2\) + \(2 × 6\) = **22 条可测剧本**（L13/L14 与画像无关）

---

## 五、三条付费支线（挂在 L11 / L12 / L01）

| 支线 | 触发条件 | 用户动作 | 失败/边界 |
|---|---|---|---|
| **P-A 会员入会** | 要发模板或建共享 | 注册登录 → 年费结算 | Free 创建共享 403 |
| **P-B 模板商业** | 作者发布 / 学员获取授权模板 | 发布≤100、指定 ACL；学员 acquire | Free 不可云端发布 |
| **P-C 协同网络** | 跨网协助、直连失败走中转 | 邀请接受/拒绝/撤回、P2P/Relay、Assist | Free 邀请进不了收件箱（防枚举）；中转用尽需流量包 |

---

## 六、身份 × 表面覆盖矩阵（免费 / 会员 / 管理员）

图例：✅ 可完整走通 · 🟡 可浏览或半程 · 🚫 产品墙/无入口 · — 不适用

### 6.1 按业务线

| 业务线 | 免费（可免登录） | 普通会员（Pro） | 管理员 |
|---|---|---|---|
| L01～L10、L14 本地核心 | ✅ | ✅ | ✅（管理员也是普通开发者时可走） |
| L01 云端**发布**模板 / 付费模板 ACL | 🚫 | ✅ | ✅ + L13 发**官方**模板 |
| L11 登录/计费/收据/会话 | 🟡 可登录可不付费 | ✅ | —（C 端账号）；运营退款走 L13 |
| L12 共享/邀请/P2P/中转 | 🚫 创建与收件箱 | ✅ | — |
| L13 Admin Console | 🚫 | 🚫 | ✅（按 RBAC 分角色） |

### 6.2 按产品表面菜单/面板是否有归属业务线

| 表面 | 菜单 / 面板 | 归属业务线 | 覆盖？ |
|---|---|---|---|
| **桌面全局** | 项目大厅 | L01 | ✅ |
| | 模板市场 | L01 / P-B | ✅ |
| | 本机环境 | L02（含跨项目服务、串口、镜像） | ✅ |
| | 账号与会员 | L11 | ✅ |
| | 系统设置 | L14 | ✅（v1.1 补齐） |
| **桌面项目** | 概览与规范 | L04 | ✅ |
| | 项目环境 | L03 | ✅ |
| | 任务看板 | L05 | ✅ |
| | 测试与预览 | L06 | ✅ |
| | 问题与 Agent | L07 + L08 | ✅ |
| | 安全与密钥 | L09 | ✅ |
| | 项目协同 | L12 | ✅ |
| | 交付导出 | L10 | ✅ |
| **官网 Portal** | 账号与设备会话 | L11 | ✅ |
| | 会员订阅与电子收据 | L11 / P-A / P-C | ✅ |
| | 模板市场与万级 ACL | L01 / P-B | ✅ |
| | 共享项目 100×5 | L12 | ✅ |
| | 页脚 Legal / 合规公示 | L14 | ✅（v1.1 补齐） |
| | **Admin Console**（概览/模板/用户/订单退款/审计） | **L13** | ✅（v1.1 单列；初版未覆盖） |

### 6.3 主业务线 ≠ 原子操作说明书（重要）

| 说法 | 是否成立 |
|---|---|
| 每个**菜单/面板**都能归到某条主业务线 | ✅ 成立（见 6.2） |
| 每条主线里的**典型步骤**覆盖该线的主路径 | ✅ 成立 |
| 主线正文已经**逐条罗列**客户端 CommandBus + 官网每个按钮/API | ❌ **不成立**——那是「原子操作清单」，见下文附录 A |
| 是否存在「无归属业务线」的用户可见操作 | ❌ 按附录 A 核对后：**没有悬空操作**；均挂靠 L01～L14 |

因此：

- **主业务线**：管「用户在干什么大事」与测试/支持分层。  
- **线内原子操作**：管「按钮/命令级回归」；挂在线下，**不**再拆成第 15、16 条主线。

---

## 七、按角色看：谁在走哪些线

| 角色 | 高频业务线 | 少碰或后置 |
|---|---|---|
| **免费用户（可免登录）** | L01～L10、L14；公开免费模板 | L11 可选登录；L12/L13 不可达 |
| **普通会员 / 小白甲方** | 上表 + L11；需要时 L12 | L13 不可达 |
| **模板作者 / 协作者** | L01 发布侧、L11、L12 + 本地 L03～L10 | L13 除非兼任运营 |
| **外部 Agent 乙方** | L04、L05、L03、L07、L06 | L09/L10 的 L3 终态；L11～L14 通常不经手 |
| **官网管理员** | **L13** 为主；偶尔用 C 端验证退款后的 L11/L12 | 桌面开发线非本职 |

---

## 八、按入口表面拆分（同一业务线的多入口）

| 业务线 | 桌面 GUI | Agent MCP | 官网 Portal | CLI |
|---|---|---|---|---|
| L01 立项 | ✅ 主入口 | 读 Brief | 模板浏览/用户发布 | `init` / template |
| L02 本机 | ✅ 主入口 | — | — | hw / runtime |
| L03 环境 | ✅ | ✅ `env_control` | — | ✅ |
| L04 Spec | ✅ 决策/冻结 | ✅ 主入口 | — | ✅ |
| L05 看板 | ✅ | ✅ | — | ✅ |
| L06 验收 | ✅ 主入口 | 协助提测 | — | test run |
| L07 Issue | ✅ | ✅ | — | ✅ |
| L08 Agent 对接 | ✅ 安装 | 被对接方 | — | `agents` |
| L09 安全/L3 | ✅ 主闸门 | ❌ 无 L3 工具 | — | 需 `--ui-ticket` |
| L10 交付 | ✅ 导出 | prepare only | — | prepare / export |
| L11 账号计费 | ✅ | — | ✅ 主结算/会话 | cloud login |
| L12 协同 | ✅ | 有限（同步侧） | ✅ 邀请/成员 | `p2p` |
| L13 管理员 | — | — | ✅ **唯一主入口** | admin HTTP API |
| L14 设置/合规 | ✅ 设置页 | — | ✅ Legal 页脚 | 诊断相关 |

---

## 九、三条自适应通道（如何串线）

| 通道 | 串起来的业务线 | 适用场景 |
|---|---|---|
| **A 向导式立项** | L01 → L02/L03 → L08 → L04 → L05 → L06 → L07 → L10（+L14 按需） | 从 0 到交付 |
| **B 增量变更** | L05(CHG) → L03 → L06 → L07 →（可选 L10） | 老项目加功能 |
| **C 快速微调** | L07 或对话 → 影子快照（L09）→ L06 | 改文案/小样式 |
| **D 商业协作** | L11 → L12（± P-C） | 请人协助 / 共享 |
| **E 运营治理** | L13（± 影响 L01/L11） | 审核、退款、封禁 |

---

## 十、对产品 / QA / 运营的用法建议

1. **产品排期**：14 条主线覆盖客户端+官网（含 Admin）；六画像优先砸在 L03/L06。  
2. **QA 用例分层**：  
   - 冒烟：通道 A + 免费用户墙（L12 创建 403）；  
   - 会员：L11 sandbox + L12 邀请接受；  
   - 运营：L13 按三角色各跑权限边界 + 一笔退款；  
   - 回归：L09 L3 永不进 MCP；L14 诊断导出可脱敏。  
3. **支持话术**：先定身份（免费/会员/是否管理员）再定业务线。  
4. **增长漏斗**：免费沉淀 L01～L10/L14；转化点在协作或授权模板 → L11/L12/P-B。

---

## 十一、附录：与立项「6 域」的对照

| DOC-01 业务域 | 覆盖的操作业务线 |
|---|---|
| 域 1 立项与意图标准化 | L01、L04 |
| 域 2 本机与多引擎环境 | L02、L03 |
| 域 3 双维协同与迭代 | L05、L12 |
| 域 4 软体检与验收 | L06、L07 |
| 域 5 知识与模板生命周期 | L01（发布侧）、L07（知识）、P-B、L13（官方模板） |
| 域 6 离线交付与密钥 | L09、L10 |
| （商业横切） | L11、P-A/P-C |
| （壳层与运营，本文补齐） | L13、L14 |

---

## 十二、附录 A：原子操作挂靠清单（CommandBus + 官网）

> 用途：证明「所有用户可见操作都有业务线归属」。主线正文不重复展开这些细项。  
> 来源：`apps/desktop/src/bindings.ts` 的 `CommandRequest` + Portal 各 Panel 用户动作。

### A.1 桌面 / CLI 控制面命令 → 业务线

| 业务线 | 原子命令 / 操作 |
|---|---|
| **L01** | `project_init` · `project_list` · `project_delete` · `project_reindex` · `project_search` · `template_catalog_official` · `template_instantiate_official` · `template_preview` · `template_import` · `template_pack` · `template_upgrade` · `template_upgrade_with_migrations` · `template_trust_reset` · `cloud_templates_list` · `cloud_template_install` |
| **L02** | `hw_doctor` · `hw_migrate_storage` · `hw_wsl_assist` · `mirror_race` · `registry_refresh` · `runtime_catalog_list` · `runtime_install` · `hardware_serial_list` · `hardware_serial_read` · `running_services_list` · `running_services_stop_all` |
| **L03** | `env_control`（prepare/up/down/status/logs/exec…）· `manage_operation`（取消/等待长任务） |
| **L04** | `brief_get` · `spec_get` · `spec_propose` · `spec_freeze` · `decision_list` · `decision_create` · `decision_resolve` · `change_delta_list` · `change_delta_create` |
| **L05** | `board_list` · `board_upsert` · `board_complete` · `board_checklist_toggle` · `board_release_lease` · `board_sync_external` · `worktree_list` · `worktree_create` · `worktree_remove` · `audit_log_list` · `test_submit` |
| **L06** | `test_run` · 预览反代 start/stop/telemetry/lease（桌面 IPC）· 框选/探针转 Issue（→L07） |
| **L07** | `issue_list` · `issue_create` · `issue_claim` · `issue_resolve` · `issue_verify` · `asset_upsert`（知识）· `agent_run_list`（只读） |
| **L08** | `agent_scan` · `agent_install` · `agent_uninstall` · `adapter_preview` |
| **L09** | `secret_set` · `secret_list_keys` · `project_set_exec_trusted` · `vcs_checkpoint_*` · `checkpoint_restore_preview` · L3 审批队列 / `--ui-ticket` · `p2p_assist_approve`（闸门形态，业务上亦属 L12） |
| **L10** | `release_preflight` · `release_prepare` · `release_export` · `release_export_manifest` · `deploy_history_list` |
| **L11** | `cloud_login` · `cloud_logout` · `cloud_session_status` · `cloud_auth_exchange_code` |
| **L12** | `cloud_shared_projects_list` · `cloud_shared_project_invite` · `cloud_invitation_list` · `cloud_invitation_respond` · `p2p_identity` · `p2p_sync_pack/diff/apply` · `p2p_net_push/pull` · `p2p_sync_inbox` · `p2p_assist_propose` · `p2p_assist_approve` |
| **L14** | `diagnostics_export` · `schemas_export` · 语言切换 · 自动更新 · Owner 重启/安全模式（设置页） |
| **横切（大厅）** | 项目切换、全局命令面板、TipBanner 关闭记忆 —— 挂 **L01/壳层**，不另开线 |

### A.2 官网 Portal 用户动作 → 业务线

| 业务线 | 面板动作 |
|---|---|
| **L11（Portal Account）** | 注册/登录 · 登出 · 邮箱验证 · 密码重置 · 会话列表 · 踢设备 · 桌面 PKCE/手动码 · 导出/注销 |
| **L11（桌面 Account）** | PKCE/手动码登录 · 登出 · 配额只读 · Free/Pro 对照表（**无**踢会话/注销/Checkout 表单） |
| **L11 / P-A / P-C（Portal Billing）** | 会员 SKU 下单 · 流量包下单 · 订单列表 · 收据 · 刷新支付状态 · 沙箱说明 |
| **L01 / P-B** | Templates：浏览目录 · acquire · redeem 邀请码 · 发布模板 · 发布新版本 · ACL CSV 授权 · 创建 invite-code |
| **L12** | Shared：创建共享项目 · 发邀请 · 收件箱接受/拒绝 · 撤回已发邀请 · 成员列表 · 移除成员 |
| **L13** | Admin：密钥/会话登录 · TOTP · Overview · 官方模板上传发布 · 模板审核封禁/解封 · 用户封禁/解封 · 会员天数补偿 · 订单原子退款/重试 · 审计日志 · 锁定控制台登出 |
| **L14** | 页脚 Legal 各 Tab（条款/隐私/开源合规等）只读 |

### A.3 核对结论

| 检查项 | 结果 |
|---|---|
| CommandBus 用户命令是否都能挂到 L01～L14 | ✅ 能（见 A.1） |
| Portal 四面板 + Admin + Legal 是否都能挂靠 | ✅ 能（见 A.2） |
| 主线正文是否写出了每一个原子操作 | ❌ 否——只需保证**归属**，细节在附录 A / 各线测试用例中展开 |
| 是否还要为「邮箱验证」「密码重置」「项目删除」等单开主线 | ❌ 不必——分别属于 L11、L01 线内细项 |

---

## 十三、附录 B：测试点 ↔ 真实页面 / 表单对齐（源码核对）

> 对照对象：`apps/desktop/src/{views,shell/navigation,components}`、`apps/web-portal/src/components/*Panel.tsx`、以及 `docs/local-product-ui-test-plan.md` 批次检查项。  
> 状态：✅ 一致 · ⚠ 部分一致（测点需拆桌面/官网） · ❌ 文档曾误导（已在 v1.3 修正）

### B.1 桌面全局 5 + 项目 8

| 业务线 | 测试计划批次要点 | 真实路由/组件 | 页面上可见的主要表单/区块 | 对齐 |
|---|---|---|---|---|
| L01 | B2 首页新建、B2 模板浏览、B3 六画像立项 | `HomeView`；向导 Modal；`TemplatesView`→`WorkspaceSafetyTab(official,cloudMarket,templates)` | 新建/添加已有；官方实例化；云市场列表/安装；本地 `.tplpkg` 预览/导入/打包/升级 | ✅ |
| L02 | B2 机器：硬件/运行时/停服 | `MachineView`：跨项目服务 + `OverviewTab(hardware,runtimes)` + `DeliveryTab(mirror,registry)` + `TestingTab(serial)` | 硬件医生、运行时安装、镜像赛跑/签名源、串口、一键停全部服务 | ✅ |
| L03 | B3 环境 up/健康 | `EnvironmentView` + 内嵌 `TestingTab(env)` | 服务目录指标；**prepare/up/down/logs** 在 TestingTab·env 区块 | ✅（勿只测摘要卡） |
| L04 | B8 Spec/决策 | `OverviewTab(mainline,spec)` | 主线引导、Spec/决策/变更 | ✅ |
| L05 | B8 看板；GAP-B8-01 深 UI | `BoardTab` | 建卡/清单/完成、worktree、外部同步、lease、审计 | ✅ 页面有；深点选仍 PARTIAL |
| L06 | B3 预览/运行 | `TestingTab(proxy,runner)` @ `preview` | Web 反代预览、run.json 表单；**不含串口** | ✅ |
| L07+L08 | B4 Agent | `IssuesAgentsTab` | Issue CRUD/认领/复测；adapters 扫描安装/引导 snippet | ✅ |
| L09 | B2/B8 L3 | `safety`：信任面板 + `WorkspaceSafetyTab(checkpoints,secrets,l3)` | 信任开关、快照、密钥、L3 队列 | ✅（模板打包不在此页） |
| L12 | B6 协同 | `CloudCollabTab(identity,localBundle,assist,netSync)` @ `collab` | 节点身份、pack/diff/apply、Assist、共享列表/邀请/收件箱/push-pull | ✅（登录不在此页） |
| L10 | B8 交付 | `DeliveryTab(delivery,guides)` @ `delivery` | 安检/prepare/export、部署指南；**不含镜像** | ✅ |
| L11 | B5 账号权益 | `AccountView`→`CloudCollabTab(account)` + 对照表 | **登录/登出/配额**；对照表 | ⚠ 与官网计费/账号卫生表单拆分 |
| L14 | B2 设置 | `SettingsView` | 语言、更新、诊断导出、Owner 重启 | ✅ |

### B.2 官网 Portal

| 业务线 | 测试计划 | 真实面板 | 主要表单 | 对齐 |
|---|---|---|---|---|
| L11 | B5/B7 登录计费 | `AccountPanel` + `BillingPanel` | 注册登录、验证邮箱、重置密码、会话踢下线、PKCE、导出/注销；Checkout/收据/流量包 | ✅（测点应落在此，而非仅桌面） |
| L01/P-B | B7 模板 | `TemplateMarketPanel` | 浏览、acquire、redeem、发布、升版、CSV ACL、invite-code | ✅ |
| L12 | B6/B7 共享 | `SharedProjectsPanel` | 创建、邀请、接受/拒绝/撤回、成员移除 | ✅ |
| L13 | 计划写「非用户主路径」 | `AdminConsolePanel` | 审核/封禁/补偿/退款/官方模板/审计/RBAC | ⚠ 产品测试计划弱化 Admin；业务线 L13 仍要运营测 |
| L14 | B7 Legal | `LegalComplianceModal` | 条款/隐私/开源合规 Tab | ✅ |

### B.3 曾不对齐 / 易测错的点（已修正认知）

| # | 问题 | 正确测法 |
|---|---|---|
| 1 | 把「踢会话 / 注销 / Checkout」当成桌面账号页必测表单 | 桌面只测登录态与配额；表单测 **Portal Account/Billing** |
| 2 | 在「项目 › 安全」找模板打包/升级 | 在 **全局 › 模板市场**（`WorkspaceSafetyTab` templates 段） |
| 3 | 在「项目 › 交付」找镜像测速 | 在 **全局 › 本机环境**（`DeliveryTab` mirror/registry） |
| 4 | 在「项目 › 测试预览」找串口 | 在 **全局 › 本机环境**（`TestingTab` serial） |
| 5 | 在「项目 › 协同」找登录框 | 登录在 **全局 › 账号**；协同页是 identity/bundle/assist/netSync |
| 6 | 环境页只有摘要就当 L03 测完 | 必须点到内嵌 **env 控制条**（prepare/up/down） |
| 7 | B7「Admin 模板发布非主路径」≠「没有 Admin 业务线」 | 用户旅程可不测；**运营回归走 L13** |

### B.4 总判

| 命题 | 结论 |
|---|---|
| 14 条主业务线与桌面 5+8、Portal 面板 **能否一一落到真实页面** | ✅ 能 |
| 业务线「典型步骤」是否都等于「该页上每一个表单」 | ❌ 否——尤其 L11 跨桌面/官网 |
| 按附录 B 拆表面后，测试点与功能/表单是否对应 | ✅ 对应；上表 ⚠ 项按拆分测即可 |
| 是否还存在「有页面/表单但无业务线」 | ❌ 未发现 |
| 是否还存在「业务线写了桌面有、实际只在官网」 | ⚠ 仅 L11 账号卫生与计费下单——已标注 |

---

## 修订记录

| 日期 | 说明 |
|---|---|
| 2026-12-03 | 初版：12 主线 + 6 画像变体 + 3 付费支线 |
| 2026-12-03 | v1.1：补 L13/L14 + 免费/会员/管理员矩阵 |
| 2026-12-03 | v1.2：澄清「主线覆盖路径与菜单，不等于原子操作说明书」；新增附录 A 全量挂靠清单 |
| 2026-12-03 | v1.3：附录 B 源码级页面/表单对齐；修正 L11 桌面 vs 官网职责；标出 7 类易测错点 |
