# 06｜缺口、责任人与放行条件

**结论：当前工作区不放行公开下载或全面公测。** 可以继续内部开发和隔离验证。以下按影响排序，不把没有实测的能力写成产品必然失效。P0 是此次公开承诺的阻断；P1 在启用相应功能/人群前关闭，否则缩小公开范围；P2 是维护或体验债。负责人是建议的责任角色，不是指派给具体个人。E 编号对应[实测记录](05-verification.md)。

**工程修复跟踪（不等于本台账已关闭）：** 公开发布收敛实现见 [ARCH-19](../architecture/19-public-release-execution-plan.md) §7。截至本回写：R01 上位规则已改为 Secret-Broker 合法化（方案 2）；R02 Fail-Closed 单测已覆盖双库/单侧未来水位；R07 回滚文案区分已恢复/恢复失败；R03/R09 Portal 下载区与空卷冷装手册已落地（`scripts/build-portal-release.sh`）；签名包仍待 G3 密钥，回填用 `scripts/fill-releases-manifest.py`；R05 跨 Profile 宿主端口台账（单测绿）；R11 `expected_sha256` + `r11_asset_upsert_baseline_conflict_rejects_stale_sha`；R06 协议字段 + 看板步骤「提缺陷」绑定 + 复验清勾选；F01–F06 桌面/官网路径已改。  
**自动化验证（刻意不含生产签名 R04 / 真人走通）：**

| 手段 | 证据 |
|---|---|
| 源码契约套件 | `scripts/verify-release-gates-nonsign.py` 挂 CI Fast；`--skip-cargo` → `32 passed`；含 cargo ≈ `37` / `RELEASE_GATES_NONSIGN_OK` |
| Portal UI 单测 | `apps/web-portal/tests/desktop-download.test.mjs`（R03） |
| Portal CDP E2E | `run-web-portal-browser-e2e.py` 断言访客下载区 + F06 退出文案 |
| CI Fast Gates | https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47987339343 （`5029cbe`，3/3 绿；含 Broker mock + Deep Docker git-import/residency/compose/restore） |
| 六平台无签名矩阵 | https://github.com/wpmmcc/wpmmcc-dev/actions/runs/47890377186 （`21100e1`，`workflow_dispatch`，非 `v*`，6/6 绿） |
| 实现可信度 | 见 [ARCH-19 §7.1](../architecture/19-public-release-execution-plan.md#71-实现可信度分层排除-r04--真人2026-12-08-代码审计)：R02/R05/R06/R07/R11 + Broker/Deep Docker 行为测较强；仍偏浅仅 R09 空卷冷装、G0 Direct SSH 真机（Runner/本机不具备） |
| CLI↔MCP 缺口修复 | `wpmmcc-dev operation get\|wait\|cancel`、`agents runs`；DOC-05 口径 128；CI Fast 挂 `run-remote-agent-broker-e2e.py` |

**下一闸：**（正式发布前）签名 Secrets + `v*` tag → 回填 manifest → 真人走通 → 勾销本表 P0。非签名自动化里程碑已由 CI Fast `47987339343` 回写；仍缺条件项仅签名/真人/生产冷装与真 SSH。

## P0：先过这四关

| ID / 类型 | 问题、影响与定位 | 建议责任人及关闭条件 |
|---|---|---|
| **R01 · 规则冲突** | W 把生产目标/凭据表单、远程驱动、`russh` 和导向远程的 Agent 提示纳入产品。人点确认、凭据存本机，都不能解决“禁止收集和连接”这条上位规则。E01；[规则](../../AGENTS.md#L12)、[可达入口](../../apps/desktop/src/components/DeliveryTab.tsx#L1379)、[依赖](../../Cargo.toml#L66)。 | **架构＋发行负责人**：锁定不含该能力的候选，复核依赖树、绑定、协议描述符、CLI 帮助、MCP 描述、桌面导航和交付文案；每个入口都只承诺离线交付。不得通过隐藏菜单、转交 Agent 命令或将生产改名测试来结案。 |
| **R02 · 已复现** | 旧程序打开未来版本的 SQLite 仍写入。升级后误装旧版、回滚客户端都可能把未经兼容检查的数据写进新库。E05；[版本合同](../compatibility.md#L57)、[打开两库](../../crates/pm-engine/src/index.rs#L87)、[迁移顺序](../../crates/pm-engine/src/index.rs#L2404)。本次仅观测到写入，不宣称已破坏真实资料。 | **持久化＋升级 QA**：在任何迁移、建表或业务写前校验两库并明确提示升级；分别覆盖仅索引库较新、仅控制库较新、两库均较新、支持的旧库迁移。旧开新无写入，原行、版本和用户文件保持；正常升级和重入仍通过。 |
| **R03 · 已观察的入口缺失** | 仓库 Portal 的游客从首页能注册、付费和进市场，不能从该 UI 取得桌面安装包。E03；[首屏导航](../../apps/web-portal/src/App.tsx#L308)、[模板下载](../../apps/web-portal/src/components/TemplateMarketPanel.tsx#L682)。若实际另有下载站，应把它纳入候选验收，而不是推断存在。 | **官网产品＋前端**：普通访客、不登录、不配置 Cloud API，从主入口选择系统/架构、辨认版本并取得正确包；错误架构可纠正，未发布明确标注，云端故障仍能读离线指南。记录每个平台 URL 对应的候选哈希。 |
| **R04 · 候选证据不足** | 绿色 H Nightly、L-B、WKWebView 和签名自测都不是 W 的六份签名包。默认公钥拒绝空值正常；tag 可注入公钥，但本轮未拿到对应签名、清单、升级和系统验证链。E09；[tag 与 dispatch 的区别](../../.github/workflows/release-6platform.yml#L100)、[六平台缺哪一步](04-website-and-installation.md)。 | **发行工程＋六平台 QA**：同一锁定源码产生六目标清单（平台、版本、SHA-256、发布签名、更新源、run）；从 R03 的实际分发入口冷装、双击、前版升级、验证拒绝错误签名、卸载保真实测试工程；保留签核。签名私钥不进入报告/仓库。 |

## P1：有明确功能边界，不必推翻整个本地平台

| ID / 类型 | 问题与影响 | 修正方向与最小验收（责任角色） |
|---|---|---|
| **R05 · 已复现** | 各 Profile 的未启动项目可以预约相同宿主端口。E04；[已有租约直接返回与探测](../../crates/pm-engine/src/index.rs#L480)。不能把“同 Profile 多项目可用”外推成跨 Profile 永不碰撞。 | **环境内核**：启动前以宿主为单位协调或安全重分配；两个 Owner 先预约后并启，相同提示端口不串服务，后启动者拿替代端口或可理解的拒绝，预览/清单同步更新。再测单停、重启、工作树及回收，不影响邻居。 |
| **R06 · 工程已修 / 台账未勾销** | 协议与看板提缺陷已绑 `source_card_id`/`source_step`/`fix_baseline_commit`；复验清勾选；cargo `r06_issue_resolve_clears_*`。Testing 自由反馈不绑卡。正式勾销仍待真人走通。 | **业务验收人**：按看板路径走「提缺陷→修复→复验清勾选」；两张同名步骤卡只改目标项；例外不计通过。 |
| **R07 · 工程已修 / 台账未勾销** | 覆盖失败区分「已回滚」与「恢复失败非已回滚」；FS 单测覆盖提交失败回滚成功 + 注入恢复失败。[template.rs](../../crates/pm-engine/src/template.rs)。 | **模板＋QA**：保留抛弃式目录双失败断言在 CI；正式勾销仍待发布签核。 |
| **R08 · 覆盖缺口** | 45 套已全量验证包/实例化，不是全部业务就绪。固定 Compose L-C 和健康代理不能证明脚本实际输出、GPU 推理或实物联调。E08；[L-C 夹具](../../.github/workflows/template-flow-6platform.yml#L115)、[历史硬件替身](../product-qa-batch2-templates-findings.md#L29)。 | **模板作者＋生态 QA**：建“模板 ID/版本×支持宿主×证据等级”清单；对标为可用的模板留业务动作、重建保数据、错误环境降级和镜像身份。免费、付费、官方验证等级在首发/更新时随选择变化；暂缺证据的仅标 L-B/实验。 |
| **R09 · 官网运维交接** | 公共静态文件卷无 Compose 初始化者，未配置的 Portal bundle 指向访客回环。Caddy 宣告能服务安装包，不代表已有文件或 updater 清单。E03；[静态挂载](../../deploy/docker-compose.prod.yml#L133)、[API 默认值](../../apps/web-portal/src/api.ts#L1)。 | **Web 发行＋SRE**：做平台方空卷冷装及 N→N+1→N 资产演练，记录注入 API 的构建、资产清单/哈希、缓存切换与 rollback；访客、管理员、旧客户端各验证一次。不能让新手靠手改 API 地址修复官网。未满足时同时挡住 R03。 |
| **R10 · 商业及公网待证** | 本地 SQLite/PG、模拟支付、局域网或恢复夹具都不能证明真收退款、对称 NAT 中继、生产对象与签名身份恢复、万级授权或配额下的性能。合同目标不是实测吞吐。[DOC-11](../11-public-beta-readiness-and-iteration-plan.md#L22)、[恢复范围](../ops-dr-runbook.md#L94)。 | **平台运维＋支付/协同负责人**：在另行授权的**平台方**环境核对交易与权益回收、公网两端同步/断线恢复/计量、PG＋对象同点恢复及重新授权取包，实测目标 RTO/RPO；在合成负载下验 ACL 边界和延迟。未签核前不开放或承诺对应付费能力，不测试客户生产。 |
| **R11 · 已复现** | 人与 Agent 同改一份业务文档：两个编辑者基于同一旧稿保存都成功，先保存的内容消失。E06；[无基线的请求](../../crates/protocol/src/lib.rs#L2990)、[整文覆盖](../../crates/core-bus/src/lib.rs#L8037)。单写者解决磁盘竞争，不解决业务冲突。 | **协议＋项目管理**：文档保存带基线摘要/修订号，旧稿返回冲突并让人比较、合并；同步协议、绑定和 UI。验收“两人同读后异写”，第二人不无声覆盖，合并后两处业务规则都在，正常单人编辑不增加额外审批。 |

## P2：随相应功能迭代验收

| ID | 发现 | 责任人与验收 |
|---|---|---|
| **R12 · 维护与文案漂移** | 根 README、Portal 和多版架构文对 Docker/Podman、P2P 实现及命令数量的描述不同；超大的派发文件横跨多域，Agent 归因入库还可静默失败。[例与规模](01-architecture.md)、[归因写入](../../crates/core-bus/src/lib.rs#L3304)。 | **架构＋技术写作**：按候选生成支持表/契约数字；主入口只指向当前标准；按用例渐进拆分并保留协议测试。模拟归因存储不可用要显示“记录不完整”而非空活动。 |
| **R13 · 新手失败恢复** | 访客第一屏并列管理员、API 与商业术语；桌面体检请求失败时仅结束 loading，未报告该请求错误。[首页截图](portal-guest.png)、[请求处理](../../apps/desktop/src/App.tsx#L352)。没有真人无辅导完成率数据。 | **UX＋桌面 QA**：区分“未检测/缺依赖/连接失败”，文案给出下一步与重试，不阻止无容器的本地需求工作；至少让一位非开发用户走完首启、反馈、打回、复验和离线交付并记录中断点。 |

## 怎么决定放行

1. **内部研发：可继续。** 用隔离 Profile 和测试工程，不让任何人把 W 当成已发布版；固定产品边界，关闭 R01、R02，再切候选。
2. **公开免费桌面：当前不放行。** R01–R04 全关，R09 的官网冷装/升级到位；候选重跑矩阵。核心流程由人走一次，附真实失败反馈和复验。R05/R06/R07/R11 若未修，须限制对应并发、覆盖导入或协作承诺并明确保数据方案；不能拿“可内测”代替正式承诺。
3. **付费模板与跨网协作：单独签核。** 在免费路径之上关闭 R08、R10 相应范围。负责人交付证据而非勾选 YAML 名称。按模板、平台、功能逐项开放，不要求为发布一个离线功能而假装上线整个商业平台。
4. **客户生产部署：没有待放行的直连项。** 人配置项目交付参数，Agent 准备离线材料，最终导出和平台外部署由人负责。此结论不因平台方官网通过运维验收而改变。
