# 04｜官网、客户端安装与发布链

“官网安装”包含两项不同的交付：访客从官网安装客户端，以及平台运维部署、升级官网本身。两者都不能用“本机 Vite 能打开”或“Compose 文件存在”代替。以下没有访问线上域名、操作真实账号或连接客户服务器。

## 1. 访客能否下载正确的安装包？

**仓库这套门户不能完成第一步。** 对 W 的 `apps/web-portal` 做无生产环境变量的 Vite production build，用新 Chromium 访客会话打开。首屏是“用户与创作者门户 / 官网管理员后台”、Cloud API 地址和登录表单。切换“模板市场与万级 ACL”进入 `.tplpkg` 上传、授权和下载路径。可交互元素和 [Portal 导航](../../apps/web-portal/src/App.tsx#L308)中均未找到桌面安装 CTA、系统/架构选择、签名校验或安装故障指南。[访客截图](portal-guest.png)。未测试仓库外可能存在的独立营销站或 CDN 页面。

此次故意拦截本机 API 请求，页面上的 `Failed to fetch` **不是线上故障**；它验证了 API 不可用时访客仍会看到什么。即使能加载模板，[模板“立即下载”](../../apps/web-portal/src/components/TemplateMarketPanel.tsx#L682)也只是取得模板包。源码默认 [Cloud API](../../apps/web-portal/src/api.ts#L1) 为访客机器的回环地址；官网运营必须在构建时绑定正确 API。修改云容器的运行时环境变量不会改写已构建的浏览器 JS。

**放行要求：** 首页公开、不登录即可取得签名发布版。优先提示当前系统，但提供手选六个目标、版本/大小/架构、发布者、校验值和升级/卸载说明；判断不出 CPU 时不要猜。没发布某平台就写“尚未提供”，不要发到错误的二进制。云 API 离线不应阻断下载页和首启指南；模板下载、客户端安装、用户项目交付必须用不同文字。

## 2. 桌面安装包已经有哪些基础？

* [Tauri release 配置](../../apps/desktop/src-tauri/tauri.release.conf.json#L2)把 CLI、MCP 作为 sidecar，配置 Windows NSIS hooks 和 macOS Info.plist；[Profile staging](../../crates/core-bus/src/profile.rs#L219)负责把随包程序放到稳定位置。精简安装器不应等同于随包附带 Docker Desktop、基础镜像或外部模型。
* 有项目大厅、可选账号、环境首检、Docker 引导和存储告警。[机器页分四栏](../../apps/desktop/src/views/MachineView.tsx#L35)，[向导](../../apps/desktop/src/components/OverviewTab.tsx#L1067)分离创建与实际运行。需另测双击启动与终端 PATH 差异、无虚拟化、磁盘不足、离线/代理和 sidecar 无法落盘后的恢复，而不只是“能编译”。
* 基础 [updater 配置](../../apps/desktop/src-tauri/tauri.conf.json#L49)没有生产公钥；本轮在移除公钥环境覆盖后，公钥校验以 exit 1 拒绝空值。这是正确的失败行为，**不是生产一定没有密钥**。tag 任务会验证密钥对并生成覆盖配置；普通 dispatch 明确关闭 updater artifacts。[发布流程](../../.github/workflows/release-6platform.yml#L97)。[客户端更新器](../../apps/desktop/src-tauri/src/lib.rs#L2744)在创建 updater 前拒绝无效公钥。
* 安装包的系统签名/公证、更新清单签名、模板分发签名和模板 L-C 证据签名是不同的信任关系。一次签名验证器自测成功不能替其中任何一份候选产物背书。

## 3. 六个平台：Runner 做到哪一步

[H 的 Nightly](https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47630626621)与[模板矩阵](https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47630618619)的作业状态已只读核实。下表最后一列写的是**待提交的证据**，不是六次失败。H 查询没有六平台签名 Release run；W 有未提交的流程和产品变化，不可能继承 H 的候选身份。

| OS/架构 | H 可核实的结果 | Release 工作流写了什么（未见本候选执行） | 仍须从官网下载起验收 |
|---|---|---|---|
| Windows x64 | Nightly、模板 L-B 成功 | NSIS 静默安装、检查安装目录和 sidecar、HKCU 深链、smoke、卸载保测试文件 | 普通账户双击、Authenticode/发布者、缺 WebView/WSL2 提示、旧版升级、用户工程保留 |
| Windows arm64 | 同上，原生 `windows-11-arm` | 同一 NSIS 流程，独立 ARM target | ARM 原生包与 sidecar、无虚拟化/无设备降级；不可借 x64 结果代签 |
| macOS x64 | Nightly（Intel）、模板 L-B 成功 | 检查 `.app` 的 plist、sidecar、`lipo`、直接运行 smoke | 签名公证的下载 DMG、普通用户首次打开、Gatekeeper、升级、移除 App 后工程仍在 |
| macOS arm64 | Nightly（Apple Silicon）、模板 L-B 成功 | ARM `.app` 同类检查 | 原生 ARM 二进制与实际签名更新；Intel 或 Rosetta 不能替代 |
| Linux x64 | Nightly、模板 L-B、**一套 Compose 夹具 L-C** 成功 | `.deb` 安装、包内文件、smoke、卸载保文件 | 干净桌面依赖、图形首启、签名清单升级与保留数据；另一包格式另验 |
| Linux arm64 | Nightly、模板 L-B 成功 | ARM `.deb` 同类生命周期 | ARM 发行版、原生依赖与镜像架构、升级卸载；没有独立的 linux-arm64 模板矩阵 L-C 作业 |

依据：[六个 target](../../.github/workflows/release-6platform.yml#L15)、[Windows](../../.github/workflows/release-6platform.yml#L136)、[Linux](../../.github/workflows/release-6platform.yml#L231)、[macOS](../../.github/workflows/release-6platform.yml#L280)。Nightly 的 L6 是 debug smoke 检查哨兵文件；macOS 原生窗口测试有价值，但不是从带隔离属性的下载包首次打开。Nightly 的公网镜像探测也不等于客户网络可用。移动设备、Windows GPU、Apple 工具链或真实串口须按目标功能另签。

## 4. 平台运维能否从零安装官网？

| 层 | 仓库已有 | 单靠它仍欠什么 |
|---|---|---|
| 入口/静态内容 | [Caddy](../../deploy/Caddyfile.prod#L36)将 `www` 转主站，分别服务 Portal、API、admin、mirrors、releases；有缓存头、TLS 配置与反代。 | [生产 Compose](../../deploy/docker-compose.prod.yml#L133)将 `portal_dist`、`admin_dist`、`mirrors_data`、`releases_data` 只读挂给 Caddy。该 Compose 没有向这些卷灌入成品的服务；空卷启动不是已经发布网站。 |
| 业务/数据 | Cloud API 与 PostgreSQL 有健康依赖，Relay 有持久卷和计量；Prometheus 与 Grafana 独立。[栈配置](../../deploy/docker-compose.prod.yml#L20)、[生产启动检查](../../apps/cloud-api/src/main.rs#L68)。 | 容器 healthy 不证明公开入口返回正确版本、静态包连对 API、对象可读、支付/邮件/授权链可用。缺配置时按功能关闭或明确失败，不回落到示例账号、回环 API 或演示支付。 |
| 分发/更新 | [releases 静态站](../../deploy/Caddyfile.prod#L162)能提供文件和签名；tag 构建创建 draft。 | 没见这两者在同一可核验清单里闭环。需明确谁从 draft 晋级、谁填发布卷、哪个目标取哪个清单、哪个旧版本能升级，版本不存在时应明确返回错误。 |
| 升级/容灾 | [运行手册](../ops-dr-runbook.md#L3)规定 PG 目标 RTO ≤30 分钟，模板对象 RPO ≤1 小时；有 PG＋S3 联合恢复演练。 | [演练边界](../ops-dr-runbook.md#L94)明示本机停写、临时身份，未测生产持续写、签名身份延续或 RTO/RPO 达标。回滚网页还需与 API、数据库、旧安装包及旧清单兼容，不是重建容器即可。 |

**运营交接顺序（由平台运维在获批环境执行）：** 定义域名、证书和各成品归属；从干净环境生成 Portal/admin 及准确 API 配置；记录静态包和各平台安装包哈希；装载卷后分别从访客、管理员和旧客户端验证；升级一次，再还原上一套静态资产及匹配配置；在新环境恢复一组对应的数据库和对象，让有权用户重新获取原模板字节、无权用户仍被拒。记录时间、证据、责任人。此处是平台方官网的验收条件，不是让产品连接客户服务器。
