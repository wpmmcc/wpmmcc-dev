# 从官网到人工验收：架构与上线审计

**放行判断：当前工作区仍不适合直接开放下载或全面公测；本地研发和受控内测可以继续。** 审计当时的阻断（规则禁止远程、未来库可写、官网无桌面入口、缺六平台签名证据）已进入 [ARCH-19](../architecture/19-public-release-execution-plan.md) 收敛实现：规则已改为 Secret-Broker 合法化，工程侧补了 Fail-Closed / Portal 下载区 / UX 与并发修复，但 **正式放行仍取决于 06 台账关闭条件与签名密钥真机证据**，不得把「代码已改」当成「已公开放行」。

## 你关心的六个问题

| 问题 | 简答 |
|---|---|
| 架构能不能长期做？ | **有基础，不必重写。** 统一协议、每 Profile 单 Owner、工作树和离线包是正确的保留点。未来库拒写、共编辑冲突和可靠恢复比继续叠功能更紧急。 |
| 能开多个项目、容器和 Agent 吗？ | **同一 Profile 的独立项目可以并行。** 有真实双 PostgreSQL 项目和独立工作树证据；两个 Agent 不能抢同一活跃任务。不同 Profile 先预约未启动服务时，本机复现三个端口全部重复，不应承诺任意多开或完全互不影响。 |
| 模板能创建、发布、用回项目吗？ | 能，须区分本地制包、云端发布授权、向导实例化和已有项目升级。本轮 45 套逐包实例化/重打包验证通过，不等于 45 套业务实测或人工验收。 |
| 人与 Agent 能否共管？ | 用户决定需求，双方维护规格、文档和业务逻辑；Agent 自测提测、修复，人试用、反馈、复验。权限已有区分，但失败反馈缺少卡/步骤/版本关联；用旧稿保存同一文档还会覆盖先前修改。 |
| 官网与跨平台到哪一步？ | 已核实对照提交的 Fast、六平台 Nightly、模板矩阵全部成功。官网当前更像账户与作者控制台，不能让首次访客直接取得正确客户端；绿色 Runner 也不能替代同一签名候选的真实安装升级。 |
| 能否配置服务器让 Agent 直接上线？ | **不属于当前允许的产品能力。** 人配置离线交付，Agent 准备包与说明，人确认导出并在平台外部署。平台自己的官网安装运维是另一件事。 |

## 执行看板（门禁落地）

公开免费桌面的 **Definition of Done、G0–G5 与 R/F 对照** 见执行计划：

- **[../architecture/19-public-release-execution-plan.md](../architecture/19-public-release-execution-plan.md)**
- 六平台签名矩阵（G3/R04）：[../architecture/20-signed-six-platform-matrix.md](../architecture/20-signed-six-platform-matrix.md)
- 付费/协作单独签核（G5）：[../architecture/21-paid-collab-separate-signoff.md](../architecture/21-paid-collab-separate-signoff.md)

**门禁关闭回写：** 某 Gate / R / F 具备证据并正式关闭时，必须写回本目录的 [06-release-gates.md](06-release-gates.md)（责任行、关闭条件与证据链接），再同步更新 ARCH-19 门禁表「审计关闭」列。执行看板不能替代本审计台账。

## 阅读导航

1. [架构图、原需求对账与维护判断](01-architecture.md)
2. [四模块的绑定、并发和模板生命周期](02-four-domains.md)
3. [从官网下载到交付的小白流程与人工验收](03-human-acceptance.md)
4. [官网自身部署、客户端分发与六平台安装](04-website-and-installation.md)
5. [本轮实测、三个 GitHub run、历史缺陷及未测范围](05-verification.md)
6. [13 项缺口、责任角色、关闭条件与放行顺序](06-release-gates.md)
7. [最后一次 Mock 演练：真实本机入口下的日常操作断点](07-final-mock-rehearsal.md)（[脱敏机读结果](07-final-mock-evidence.json)）

第 7 篇是保留邮件、支付 Mock 的本机演练：4 项官网问题在 Chrome 和独立 Playwright WebKit 中均复现，另 2 项来自桌面模板发布流程与本机 Cloud。它不替代前 6 篇的正式发布判定，也不把自动化操作算成人工验收。

**先做什么：** 先锁定合规候选并修未来库拒写，再把官网入口、真实签名产物和六平台升级接成一条链；随后用同一候选让非开发用户亲自完成一次“验收失败 → Agent 修复 → 人工复验 → 离线交付”。付费和公网协作分开签核。跟进顺序与并行建议见 [ARCH-19](../architecture/19-public-release-execution-plan.md)。

**审计范围：** 2026-12-07 的本机工作区 W，与[已提交基线 H](https://github.com/wpmmcc/wpmmcc-dev/commit/a936797a0170d4dd4ce494a38bdc8fdb4d7088d7)分别判断。`iss/` 按[仓库规则](../../AGENTS.md#L27)完全排除；历史缺陷用可访问的 QA 文档、回归和注明版本的旧记录核对。只新增本目录内的报告和访客截图；不修改产品、不触发远端流水线、不部署。没有把草案、自动化模拟或会话中的同意算成桌面端人工签核。
