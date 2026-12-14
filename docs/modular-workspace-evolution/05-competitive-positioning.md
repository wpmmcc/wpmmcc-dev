# 05 · 竞品研究与产品定位

[总览](README.md) · [稳定性方案](06-runtime-and-mirror-reliability.md) · [产品与适配](07-product-workflows-and-compatibility.md) · [任务计划](08-execution-backlog.md)

**判断：首要竞品是 Coolify、Dokploy 和 1Panel；本地体验要对标 Local 与 DDEV；Replit 是争夺同一批新手的云端替代。** 用户不是按功能表买工具。若他只想让一个应用跑在服务器上，现有面板可能更合适。若他想**先在本机试用一个成熟开源项目，把它变成自己的工程，让人和外部 Agent 分工迭代，最后选择离线交付或发布到自有服务器**，这才是本产品应赢的任务。

范围：2026-12-08 核对的公开官方资料和当前项目源码。以下是有证据的功能重叠和产品判断，不是市场份额、横向实测、价格对比，也不以没找到的功能推断竞品没有。

## 1. 谁与我们争同一个入口

| 层级 / 产品 | 官方资料确认的能力 | 竞争含义与应取舍之处 |
|---|---|---|
| **直接：Coolify** | [服务工作方式](https://coolify.io/docs/services/how-services-work)展示一键模板和 Compose 部署到已连接服务器；[MCP](https://coolify.io/docs/mcp/what-is-mcp)可查基础设施与日志、做生命周期和资源操作，受团队及令牌权限约束。 | 正面竞争「开源应用部署」和「Agent 帮我管服务」。学其参数预览与部署反馈；不以服务器为第一步，也不让 MCP 执行真实部署。 |
| **直接：Dokploy** | [模板目录](https://dokploy.com/templates)提供预配置开源应用；[部署选项](https://docs.dokploy.com/docs/core/deployment-options)覆盖本机、SSH 远程服务器及 Swarm；[MCP](https://docs.dokploy.com/docs/core/mcp)封装其 API，权限随所用令牌，可创建项目、部署、查日志。 | **与“模板＋自有服务器＋Agent”重叠最大的一组。** 不比模板数量或远程动作数量，重点做本地试用转项目、需求与人工复验、生产动作由应用内的人确认。 |
| **直接：1Panel** | [官方仓库](https://github.com/1Panel-dev/1Panel)明确有 Linux 可视化运维、容器、精选商店和安装/升级；另有[官方 1Panel MCP 仓库](https://github.com/1Panel-dev/mcp-1panel)。 | 中文小白做服务器运维时的直接替代。学中文配置引导、状态表达、更新提醒。不复制数据库管理、WAF 或文件面板；对接面板只在实际需求与安全、许可边界明确后做。 |
| **相邻：Portainer、CasaOS** | [Portainer 应用模板](https://docs.portainer.io/user/docker/templates/application)能部署单容器或栈，也能用已有栈建立模板；[CasaOS](https://github.com/IceWhaleTech/CasaOS)主打个人云、精选商店和一键安装 Docker 应用。 | 比较容器归属、资源列表、模板试装与清理体验。偏容器管理或家庭 NAS，不必跟着扩到集群管理、文件与媒体中心。 |
| **相邻：Local、DDEV、Dev Containers** | [Local Blueprints](https://localwp.com/help-docs/local-features/how-to-use-blueprints/)复用 WordPress 主题、插件、页面和设置；[DDEV](https://ddev.com/)提供基于 Docker 的 PHP/Node.js 本地开发环境；[VS Code Dev Containers](https://code.visualstudio.com/docs/devcontainers/containers)用 `devcontainer.json` 定义编辑器内开发环境。 | **本地体验对标。** WordPress 的开箱体验比“能起容器”更难。学真实业务入口、依赖配齐、环境可复现；兼容已有工程惯例，不重做编辑器或强迫用户换开发配方。 |
| **相邻：Docker Desktop + MCP Toolkit** | [Images 视图](https://docs.docker.com/desktop/use-desktop/images/)可拉取、运行、检查和清理镜像；[MCP Profiles](https://docs.docker.com/ai/mcp-catalog-and-toolkit/profiles/)组织不同用途的 MCP 服务和配置。 | 既是底座也替代部分功能。「有容器页、有 MCP」不是差异。提供项目关系、运行边界和人机验收；不接管已有 Docker Desktop 全局配置。 |
| **跨路径替代：Replit** | [官方上手路径](https://docs.replit.com/build/build-and-publish-from-template)是设计模板 → Agent 生成应用 → Preview → 发布；[导入指南](https://docs.replit.com/build/import-from-providers)是导入现有材料后继续用 Agent。 | 当用户最在意最快看到新网站，云端无本地安装更有吸引力。我们面向要改成熟开源项目、保留本机项目/自管服务器、允许换 Agent 的人。不宣称首开一定比云更快。 |
| **局部替代和合作：GitHub Projects + Copilot** | [Projects](https://docs.github.com/en/issues/planning-and-tracking-with-projects/learning-about-projects/best-practices-for-projects)关联 Issues/PR；[Copilot on GitHub](https://docs.github.com/en/copilot/concepts/copilot-surfaces/copilot-on-github)支持在仓库、Issue/PR 流程中委派和审阅。 | 用成熟 Git 工作流做协作，不另造 Git 托管。我们的空位是**把本机真实运行、非开发人员按步骤试用、问题和复验版本连起来**。Claude Code、Codex 等首先是适配对象，不是本产品要取代的模型/IDE。 |

最实际的另一个替代方案是 **一个面板 + 一个本地开发工具 + GitHub + 自选 Agent**。它可以完成同一结果，也可逐件替换。我们需要证明，把这些步骤衔接起来确实减少了手工填配置、传敏感信息、翻日志、重复描述问题和误操作，而不是只把菜单放进一个窗口。

## 2. 定位、首批用户与不做什么

**一句话：给想自己掌握项目的用户，把精选开源软件从本机试用变成可开发、可协作、可自行交付的工程。Agent 可加入，不是使用前提。**

| 用户 | 入口承诺 | 能证明差异的结果 |
|---|---|---|
| 想改应用的小白、工作室和小团队 | 在应用内选模板、看可信来源和平台支持，先试用，再决定是否建项目。 | 点击一次进入实际业务页，遇阻知道原因和下一步；不需要先买 VPS、连 Agent、编辑 YAML 或给出真实凭据。 |
| 已有本地/Git 项目的开发者 | 纳管而不搬走原项目；从一个地方管理运行、需求、测试和交付，可在项目中接常用 Agent。 | 两个项目可安全并行。项目源码、Git 和数据仍可独立运行；不必为换工具重做项目。 |
| 模板作者 / 帮非技术用户交付的人 | 从成熟开源项目提取可重复的配置，检查来源、授权、架构和实际业务效果；有人机验收记录。 | 模板版本与镜像可复现；演示、项目和实际交付有独立数据与权限；后续作者能持续维护、撤销或安全升级。 |

**四条不为竞争让步：** 不内置大模型或自营 Agent；不做通用 VPS/集群管理平台；不追求支持所有镜像和任意第三方脚本；不以自动化代替用户验收和远程变更审批。无 Agent、没登录或不能联网时，本机基本能力按已具备的资源继续工作。

**先卖事实，再卖范围。** 首发叙事用两款已真测的官方模板、一段真实演示转项目、一条人工反馈复验、一份能自管的离线包。远程单机作为可选路径；更多模板数量、自动写生产、AI 全自动托管、任意系统/任意 Agent 不作承诺。商业假设可另访谈「团队模板维护、独立协作与支持」，不能用收费挡初次本地试用，也不在本提案里改现有价格和权益。

## 3. 如何验证不是自说自话

同批目标用户、同等初始条件，分别跑各产品**所擅长的真实入口**。对比保留产品版本、平台、前置安装、镜像是否缓存、网络、需要登录/服务器/凭据的每一步；不能让对手跑它本来不支持的路径后打零分。用实际成功标记，不用下载量、镜像数或截图数代替。

| 对照切片 | 参考对象 | 记录指标 |
|---|---|---|
| 第一次看到真实业务界面 | Local/WordPress；Coolify 或 Dokploy 对同类 Compose 应用；Replit 作云体验参照、结果单列 | 首次成功用时、操作次数、被迫求助点；一律分热缓存、冷缓存、完全离线。远程预置服务器耗时不得隐去。 |
| 本机两个项目与一套演示共跑，故障恢复 | DDEV、Docker Desktop、Portainer | 是否知道哪个资源属于谁；停止/重启是否保数据；资源不足时是否能按提示恢复；故障页面与 CLI 是否一致。 |
| 从预览问题到人工复验，再完成交付 | GitHub + Agent + 面板组合；本应用无 Agent 和有 Agent 两条独立路径 | 是否能定位项目/步骤/版本，双方改同一文档是否丢内容，是否需要复制凭据，能否回到旧产物。 |

这是待做的用户对照，不是本轮已跑过的基准。首轮以决策和失败观察为主，小样本不外推市场规模；执行和证据登记见[任务计划](08-execution-backlog.md)。
