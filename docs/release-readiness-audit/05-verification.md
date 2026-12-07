# 05｜实测、GitHub 作业与历史缺陷

审计日 **2026-12-07**，本机 macOS 14.8.9、Intel x86_64。记号：**W**＝本次未提交工作区；**H**＝[对照提交](https://github.com/wpmmcc/wpmmcc-dev/commit/a936797a0170d4dd4ce494a38bdc8fdb4d7088d7)；**旧**＝较早版本或记录。**源码**说明存在、缺少某条实现或有条件失败，不等同于实机结果。**待证**不是已经失败；“未授权/不触发”和“测试未通过”也不同。

## 本轮可复核的结果

| ID | 对象/入口 | 实际结果 | 能与不能证明 |
|---|---|---|---|
| E01 | W，`cargo build --locked --offline -p wpmmcc-app-cli -p wpmmcc-app-mcp`，新编译 MCP `--self-check` | build 成功，构建输出包含 `wpmmcc-remote-deploy`；自检 `ok:true, mcp_contract_version:"2.1", tool_count:11, l3_exposed:false`。 | 注册表本身仍守约，不意味着 CLI、桌面和所有依赖满足离线交付规则。这是产品二进制自检，不是本会话连上了产品 MCP。 |
| E02 | W，`pnpm --filter wpmmcc-desktop test`；`node --test apps/web-portal/tests/api.test.mjs` | 桌面 **63/63**、Portal **25/25**，各 0 失败、0 跳过。另做独立 Portal production build，Vite 转换 1,589 个模块，成功。 | 前端回归和打包；不是用户点击安装器、原生交互或业务验收。 |
| E03 | W，Chromium 访客实看本地 production build，点击“模板市场与万级 ACL” | 首屏显示 Cloud API 字段为回环地址，能进入市场，未出现桌面安装包入口。[现场截图](portal-guest.png)；静态服务器根路径与 JS/CSS 返回 200。 | 隔离构建、无真实账号，故意拦截默认 API；图中获取失败不用于指控线上 API。没有访问线上站点。会话和临时回环服务已关闭。 |
| E04 | W，新编译 CLI，临时 HOME、两个真实 Owner、A/B/C 三个新建项目 | 三个项目 ID 不同。同 Profile 的 A/B 端口交集为空；不同 Profile 的 A/C 都得到 `18310,18311,18312`；两个测试 Owner 均已停止。 | **复现 R05 的预约冲突**，不是用同一目录重复打开造成。只用了建项/状态，未拉镜像或启动服务，不作运行时串数据判断。 |
| E05 | W，临时 HOME，以真实 Owner 初始化一份 v5 Profile，停 Owner 后只将测试两库水位标为 99，重启并通过同一 CLI 新建项目 | `fixture_versions_before [5, 5]`；未来版本下 `init` 返回 `exit 0, ok True`；两库仍 `[99, 99]`，**索引项目数 `1 → 2`**。 | **复现 R02**：违反未来版本拒写；没有把水位降回 5，也没有声称实际损坏了用户数据。全程只操作一次性测试库。 |
| E06 | W，两个写入者持有同一份测试业务文档的基线，分别用 CLI `asset upsert` 保存不同新增段 | `two_writes_exit_codes [0, 0]`；最终第一段新增内容不存在，第二段存在。 | **复现 R11**：与卡片不同，普通文档最后一次整文保存获胜。两次调用模拟普通编辑者，不是真人或两个模型参加了会话。 |
| E07 | W，CoreBus 定向验收/Issue 回归 2 项，MCP 定向会话/操作归属回归 2 项，均 `--locked --offline` | **2/2 ＋ 2/2**。覆盖清单、强制完成/版本冲突、待复验归属、双会话争同一 Issue、跨项目异步操作。 | 是产品状态机和拒绝路径的技术验证，**没有消费真人的验收票据或关闭真人卡片**。 |
| E08 | W，CLI 官方目录 + `cargo test --locked --offline -p wpmmcc-pm-engine --lib all_45_official_templates_pass_pack_preview_validate_instantiate_and_category_mapping` | 目录 **45/45** 有两级分类；**1 个遍历全部 45 套的用例通过**（11.35 秒）。逐套创建、检查锁、重打包、预览、L-B，见[用例正文](../../crates/pm-engine/src/official_templates.rs#L2888)。 | 是全量包/实例验证，不是 45 次容器 L-C，更不是 45 个业务系统人工试用。 |
| E09 | W，签名验证器 `--self-test`；清除公钥环境覆盖后 `--verify-pubkey --tauri-conf apps/desktop/src-tauri/tauri.conf.json` | 临时密钥自测 **12/12**；默认公钥检查按预期 **exit 1：`TAURI_UPDATER_PUBKEY is empty (fail-closed)`**。 | 校验器可用，开发默认值不能用于发行；并未读取任何生产密钥。未在所查常规本机 `dist`、`release-artifacts`、`target/release/bundle` 输出位置发现六平台候选签名包；这不是全网资产不存在的结论。 |

E07 的用例位置：[卡片](../../crates/core-bus/src/lib.rs#L21513)、[Issue](../../crates/core-bus/src/lib.rs#L22363)、[同项目双会话](../../crates/app-mcp/src/main.rs#L872)、[双项目操作](../../crates/app-mcp/src/main.rs#L1424)。E04、E05、E06 都通过正常产品入口观察结果，不需要读真实 `.env`、访问真实项目或改动产品源码。复验 E05 务必使用抛弃式 Profile；验收结果应是未来版本报告明确错误且两库/工程均不再发生业务写入。

W 没有可代表全部改动的 Git SHA。下列是关键文件 SHA-256，供后来者识别“是不是同一份源码”，**不是安装包哈希**：

| 文件 | SHA-256 |
|---|---|
| `Cargo.lock` | `4cf5a3d2e834f7cca9c63722886ae3eec1458ea970dc5d40f8515d13045e02be` |
| `crates/core-bus/src/lib.rs` | `acb71c9e315015c9a1f10b75a34489ab444db3d5861e990944a423164ee2c03e` |
| `crates/pm-engine/src/index.rs` | `ff8caddbfed2057acd85b0b95948dfb07b56fd70f0344c72a78dd154f53cf4aa` |
| `crates/pm-engine/src/template.rs` | `2a353529c24b8d243bfe1bedc3820a437ffd8db00b7e97b2826e720d8318d5be` |
| `apps/web-portal/src/App.tsx` | `df429db0d0ceb71d8ba2eb71e73ef37ef2f776c9e75e4357133e3704b2fe71a8` |

## GitHub：只读核对已结束的作业，没有重新触发

按 H 的完整 SHA 查得三条工作流，`status=completed, conclusion=success`；又按 run 读取 job 和关键 step 的结论。这比看到 YAML 更强，但不是重新运行 W 或检查签名资产。

| H 的记录 | 核到的范围 | 不能外推 |
|---|---|---|
| [CI Fast Gates](https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47630662874) | 3 个 job 成功。核到完整 Rust workspace、Chrome Portal＋项目链路、真实双 PG 项目与全停步骤成功。 | 浏览器测试成功不代表有安装下载入口；双 PG 不代表任意同机 Profile 的预留端口都互斥。 |
| [Nightly 六平台](https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47630626621) | 六个 OS/CPU job 和独立 Linux 深测 job 均成功。六个 `PLAT-01..07` 步骤成功；两个 macOS WKWebView 步骤成功；Linux x64 有 PG 恢复和六画像容器步骤成功。 | 夜测使用 debug 二进制；不是六份签名安装包，非六平台 GPU/串口/所有模板全开。完整 JSON-RPC 脚本限非 Windows；不等于 Windows 没有 MCP 握手用例。 |
| [模板 L-B/L-C 矩阵](https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47630618619) | 6 个 L-B、1 个 linux-x64 L-C 及汇总成功。[脚本前半段](../../scripts/template-flow-validate.sh#L45)列 45 个条目并核分类，然后制作 `ci-flow-demo`；[L-C job](../../.github/workflows/template-flow-6platform.yml#L97)使用固定 Compose 夹具。 | 不要写“在六平台把 45 套业务系统都启动验收”。45 套逐包验证的证据另在 E08，运行级证据是不同集合。 |

没有在此次 H 查询中看到 [Release 工作流定义](../../.github/workflows/release-6platform.yml)对应的签名发行 run。没有把其他 SHA 的绿色结果相加；也没有重跑 W 的全仓测试、全仓 Clippy、全静态 GO/NO-GO 或完整原生桌面流程。本轮选择直接验证架构争议，不给全仓报一个虚构的新总数。[静态闸自身](../../scripts/public-beta-go-nogo.py#L2556)即使全部通过也只返回 `PENDING_DYNAMIC_AND_PROD_GATES`。

## 历史 bug 的处理：既不重复报旧账，也不凭旧绿灯销账

| 历史记录/教训 | 目前能确认什么 | 继续保留哪种回归 |
|---|---|---|
| [GAP-FLOW-02：桌面 UI E2E 挂起](../local-product-qa-flow-gaps.md#L15) | 旧记录给出 QA 功能未编入的原因及修复；[当前 main](../../apps/desktop/src-tauri/src/main.rs#L15)仍区分该参数；H 两个 macOS 窗口步骤成功。不列为本轮新缺陷。 | 保留无测试特性的发行版拒测钩子、测试版走原生窗口两条断言，不把测试版给客户。 |
| [模板 n8n 权限、pgweb 参数、硬件代理健康页](../product-qa-batch2-templates-findings.md#L23) | 旧记录有 30/30 冒烟。较早[本机验收对照提交](https://github.com/wpmmcc/wpmmcc-dev/commit/364fbe470f859fa2ae607efac80d9ac68e7af2f0)的独立续验摘要标为 `PASS_SELECTED_LOCAL_ONLY`，选测 n8n 和 Postgres Jobs 两个业务探针、重建保数据；不是 W 或 H 的新结果。 | 健康页之外检查工作流输出或 SQL 用户数据；硬件模板的模拟 HTTP 页面不能替代设备收发。 |
| [GAP-FLOW-01/03：栈生命周期、退出码与实际失败不符](../local-product-qa-flow-gaps.md#L13) | 历史证据问题，不是证明产品今天启动失败。 | 同时保留用例结果、进程退出码、跳过原因、清理后状态和候选身份；不单看日志中某一行 PASS。 |
| [K21/K28：同步状态或注销删除失败却报成功](../../AGENTS.md#L49) | W [同步路径](../../crates/core-bus/src/lib.rs#L11901)处理本地持久化错误；有[账户生命周期回归](../../crates/core-bus/src/lib.rs#L26964)，本轮没专门重跑。新发现的模板回滚假阳性（R07）属同类错误，不据此重开这两个旧单。 | 回归“第二步失败”，验证 UI 不报成功且恢复标记足以继续；不仅测正常完成。 |
| 较早的真实 Cursor 和原生 AppKit | 前轮记录过单一外部 Agent 认领、改码、提测和本机原生示例；用户会话反馈不等于桌面持久化签核。 | 新候选用两个不同项目重复交接和真人拒绝/复验；不能把旧样本变成全部 16 个适配器或全部原生目标的通过。 |

**未测或不应由本轮代做：** 当前候选六平台签名冷装/升级/卸载，真实公网 NAT/中继计量，真实商户收退款，平台生产备份恢复，真实 GPU/串口/移动设备，未注入帮助的新用户计时验收。以前记录过的 Windows 超限请求也不能由本轮推定已解决或仍失败；按 [DOC-04 上传边界](../04-template-standard-and-acl-ecosystem.md#L18)在承诺的平台核实超过上限的响应确为 HTTP 413，而非传输中断。客户生产直连不在测试范围内，也不是验收项目。
