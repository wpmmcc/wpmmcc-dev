# 09 · 测试架构：本机、GitHub Runner、测试服务器与 Mock

[总览](README.md) · [迭代与验收](04-rollout-and-acceptance.md) · [运行和镜像](06-runtime-and-mirror-reliability.md) · [任务计划](08-execution-backlog.md)

**判断：现有测试强在契约、对抗回归和 Linux 真容器；对本提案最要紧的三个缺口是 macOS/Windows 的容器与钥匙串路径没有自动化证据、自写 Mock 没有漂移检查、真实 SSH 部署只有一次实验机冒烟且代码接受未钉扎的主机指纹。** 建议按「五级环境 + 三类替身」整理，不新增平行门禁；每条证据写明级别和候选 SHA，低级别不顶替高级别。

范围：2026-12-08 核对 `.github/workflows/`、`scripts/` 中的 Mock 与 E2E 入口、相关源码和本机实验室记录。没有重跑 CI、执行新测试或连接实验服务器。

## 1. 现在的测试跑在哪里

| 位置 | 触发 | 实际覆盖 | 证据边界 |
|---|---|---|---|
| **本机 macOS（Colima）** | 开发者手动；[按业务线编排](../product-qa-business-line-test-map.md)的 `run-product-qa-flow.py` | 深容器、官方模板批量、新手流程、原生 WKWebView 窗口。本机已有 batch2 30/30、beginner 63 通过 1 跳过的记录。 | 开发与操作者证据。仓内规定正式验收在 GitHub Runner（[ARCH-09](../architecture/09-iteration-plan.md)）。同一台 Mac 并跑 batch2 与 beginner 会遗留卡住的 `__owner`（[实验记录](../panorama/lab-evidence/SUMMARY.md)，未入库）。 |
| **CI Fast** | [每个 PR](../../.github/workflows/ci-fast.yml#L4)、`main` push、手动；`ubuntu-22.04` | 许可/漏洞、clippy、全量 cargo test、前端测试与构建、绑定漂移、静态门禁、Linux 版 PLAT、R01–R17（SQLite + PG16）、三套 Mock E2E、MCP E2E、[Deep Docker](../../.github/workflows/ci-fast.yml#L146)、新手流程（无容器）、Chrome CDP；另有[两套真实 PostgreSQL 的 Compose 任务](../../.github/workflows/ci-fast.yml#L164)。 | 唯一的合并门禁，全部在 Linux x64。 |
| **Nightly 六平台** | 每天 03:00 UTC 与手动 | 六系统都跑构建、PLAT-01..07、新手流程、L4/L5/L6。[两套 Mock E2E 只在 Linux](../../.github/workflows/nightly-e2e-l4-l5-l6.yml#L125)，[MCP 全量 E2E 跳过 Windows](../../.github/workflows/nightly-e2e-l4-l5-l6.yml#L133)，[PG 生产 E2E、六画像容器和 CDP 只在 ubuntu-22.04](../../.github/workflows/nightly-e2e-l4-l5-l6.yml#L137)，[原生窗口只在 macOS](../../.github/workflows/nightly-e2e-l4-l5-l6.yml#L149)。 | 跨系统主力证据；真实容器只在 Linux。 |
| **Template Flow** | 相关路径变更与手动 | 六平台 L-B 实例化；[L-C Compose smoke 只有 linux-x64](../../.github/workflows/template-flow-6platform.yml#L97)。 | L-B 不代表真实业务可用。 |
| **Release 六平台** | `v*` tag 与手动 | release 构建、strip、PLAT、签名自检、NSIS/deb/.app 安装与卸载冒烟；只有 tag 签名。 | 手动运行是无签名打包，不替代 [ARCH-20](../architecture/20-signed-six-platform-matrix.md)。 |
| **Registry Sync** | 每周一与手动 | 镜像源探测、OCI 清单检查、六画像活容器；batch2 30 模板串行需手动开启。 | 依赖公网镜像，适合观察趋势，不宜挡 PR。 |
| **实验服务器 A/B/C** | 人工，按[三机实验室计划](../panorama/12-lab-vps-test-plan.md)（未入库） | C：cloud-api + PG + 门户、Direct SSH 部署 nginx；B：外部 Mock + 中继；A：只能经 B 跳转。 | 一次性人工冒烟，尚无可重复脚本，也未绑定候选 SHA。 |
| **人工** | ARCH-20 签核表、[ARCH-19](../architecture/19-public-release-execution-plan.md) 真人走通 | 尚未执行。 | 唯一能签「可交付」的层。 |

仓内 [DOC-10](../10-qa-sre-dogfooding-and-roadmap.md) 的 L1–L6 是**测试防线**，与权限 L0–L3、模板验证 L-A/L-B/L-C 是三套独立编号。下文的 R0–R4 只表示**在哪里跑**，不再引入第四套含义。

### 测试替身清单

| 替身 | 实现 | 能证明 | 不能证明 |
|---|---|---|---|
| **外部 API 协议 Mock**（`run-external-api-mock-e2e.py`） | 回环 `ThreadingHTTPServer`，驱动真实 cloud-api 与 CLI；8 组：Stripe、支付宝、微信支付 v3、邮件、S3/R2 SigV4、GitHub/Plane 看板同步、离线交付、Track-B 签名注册表与镜像赛马。 | 签名与验签、防重放、篡改拒绝、生产默认不泄露、状态机。 | 厂商协议是否已变；真实 TLS、证书、限流与回调网络。 |
| **本地商业 Mock**（`run-local-mock-e2e.py`） | 真实 cloud-api + relay + CLI，`provider=sandbox` 走内部 HMAC。 | 多角色、配额、ACL、中继计量、Live Assist 门禁。 | 不是任何真实支付网关（[ARCH-19 §7.2](../architecture/19-public-release-execution-plan.md#L135)）。 |
| **远程 Broker Mock**（`run-remote-agent-broker-e2e.py`） | 回环 Mock 1Panel v2 与宝塔。 | 计划提议与审批、探测、staging 租约、生产隔离、撤销。 | 真实 SSH、Docker 权限、回滚、面板大版本差异。 |
| **内嵌 SSH 服务端单测** | `remote-deploy` 单测用随机主机密钥。 | 指纹匹配与不匹配。 | 真实 sshd 配置、认证方式、Compose 部署。 |
| **秘钥后端** | 夹具统一设 [`WPMMCC_SECRET_BACKEND=file`](../../scripts/validation_attestation_fixture.py#L85)。 | 隔离、可重复。 | macOS Keychain、Windows 凭据管理器、Linux Secret Service 的真实读写与不可用。 |

## 2. 核对发现

| ID | 发现与证据 | 对本提案的影响 | 建议 |
|---|---|---|---|
| **TA-01** | 真实容器只在 Linux Runner 跑（上表）。GitHub [托管 Runner 说明](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)写明 arm64 macOS Runner 不支持嵌套虚拟化。 | 「运行演示」「多 Profile 并发」在新手主力的 macOS/Windows 上只有本机记录。 | macOS/Windows 容器场景单列**操作者矩阵**（固定机器、引擎、版本与证据清单，Q07）。隔离的临时 VM Runner 就绪前，不用自托管 Runner 代替。 |
| **TA-02** | 所有 Mock/E2E 夹具使用文件秘钥后端。 | 「Keyring 不可用不回退明文」只有代码层保证。 | Nightly 六系统各做一次测试条目的写、读、删，加一次后端不可用的负例（Q04）；不读用户已有条目。 |
| **TA-03** | Mock 按文档自写，没有与真实厂商的对照；ARCH-19 §7.2 已说明厂商改签名或字段时要同时改代码和 Mock。 | 「换 endpoint 就能用」只在同协议代际成立。 | 每个厂商 Mock 标注对应 API 版本并保存官方样本作契约夹具；另设定期沙箱金丝雀（受保护 Environment、测试密钥、人工批准，失败开 Issue，不挡 PR）。 |
| **TA-04** | [SSH 客户端](../../crates/remote-deploy/src/ssh.rs#L55)在未保存期望指纹时接受任何主机密钥；[目标登记](../../crates/core-bus/src/lib.rs#L5598)的指纹可省略。实验机只部署过一次 nginx，首次回滚因无上一版本没有实际执行。 | 服务器工作台的「首次信任」「指纹变化」没有测试支撑；口令可能发给未核实的主机。 | 产品：未钉扎时只取指纹、不认证，人确认后再保存并认证（T11）。测试：CI 用本地 sshd 靶机跑 v1 → v2 → 回滚、换主机密钥、错误口令和无 Docker 权限（Q03）。 |
| **TA-05** | 实验计划与记录显示：三台机同时是另一套 HA 集群的 etcd/Patroni 成员；cloud-api `:8787` 与门户 `:8080` 以 `WPMMCC_ENV=production` 走公网明文 HTTP，B 的 Mock 在 `:443` 上也是明文 HTTP；CORS 默认 `*`；为完成部署把 `docker.sock` 改成 `666`；使用口令认证；文档写入公网地址；密码轮换要求前后矛盾。 | 结果可能受另一系统影响；明文链路证明不了 TLS；`666` 等于把宿主 root 交给任意本地账号。 | 加固前不把实验室结果计入 T12（Q05）：撤销 `666` 并查明会话缺组的原因；改用 WireGuard 内网或 SSH 隧道，确需公网时上 TLS；密钥认证；文档只写主机代号；统一轮换策略；优先换成不承载其他集群法定人数的独立机器。 |
| **TA-06** | 实验记录把「同一台 Mac 不要并跑 batch2 与 beginner」写成跑测规则。 | 正是 T01/T02 要解决的多项目并发问题。 | 当缺陷复现：两套隔离 Profile 同时跑，记录卡住的锁或进程，修复后加入 R1/R2 回归（Q06）。 |
| **TA-07** | **已收敛（2026-12-09）**：损坏/未来 schema Fail-Closed（不覆写空表）；写入走 `fs_atomic`；TTL 36h 登记时刷新；台账绑 `{profile_home}/.wpmmcc-dev-host`（非 ambient `$HOME`）。单测 `t01_host_port_*` / `r05_*`。 | 仍须关注：跨真实 Owner 长跑 37h+、时钟回拨夹具是否进 CI；旧文档勿再按「空表回落」重开缺陷。 | 保留 TTL/时钟夹具回归；操作者矩阵验证多 Profile 同机。 |
| **TA-08** | MCP 全量 E2E 不在 Windows 跑；Windows 上只有 PLAT-03 的 `tools/list` 与 `tools/call` 冒烟。 | 兼容矩阵中 Windows + Agent 只能标「仅指导配置」。 | 把会话绑定、跨项目拒绝等负例做成跨平台脚本，或在 Windows 操作者矩阵中逐项记录。 |
| **TA-09** | [测试矩阵](../panorama/11-test-matrix.md)手抄了 2026-12-07 的计数。 | 文档与实际结果会漂移。 | CI 产出计数摘要 artifact，文档只链接运行记录（Q08）。 |
| **TA-10** | 仓库是公开仓库；未入库的 `docs/panorama/lab-evidence/` 原始日志含主机地址。 | 一次 `git add docs` 就可能把实验室信息推到公开仓库。 | 原始日志放仓库外或 CI artifact；仓内只留脱敏的证据清单（Q01）。 |

## 3. 目标结构：五级环境，三类替身

| 级别 | 在哪里 | 做什么 | 不能证明 |
|---|---|---|---|
| **R0 开发机** | 本机 macOS/Colima 等 | 快速回归、复现失败、性能初测、操作者矩阵记录。 | 发布与跨平台兼容。 |
| **R1 PR 门禁** | GitHub 托管 Linux（CI Fast） | 确定性用例：协议与故障 Mock、本机容器、本地 sshd 靶机、本地 OCI registry 假源；不依赖外部服务的在线状态。 | macOS/Windows 行为、真实网络。 |
| **R2 夜间跨平台** | GitHub 托管六系统 | PLAT、真实钥匙串冒烟、Linux x64/arm64 容器、镜像源探测（只报告不挡）。 | 用户设备上的 Docker Desktop、Colima、WSL2。 |
| **R3 专用测试服务器** | 加固后的实验机 | 公网与 TLS、真实 SSH 部署与回滚、跨机 cloud-api/relay，使用同一提交的 Mock。 | 生产可用。 |
| **R4 人工与签核** | 真人、真机 | ARCH-20 六平台安装、A02/A07 非开发用户、发布签核。 | — |
| **旁路：厂商沙箱金丝雀** | 受保护 Environment | 发现协议漂移。 | 生产商户可用。 |

R3、R4 只接受已通过 R1、R2 的候选。同一失败在本机复现时，用相同命令和 `--bin-dir`，记录引擎、架构、路径的差异；本机通过不能关闭 Runner 的红灯。

### 本机与自托管 Runner

仓库是公开的。GitHub [安全使用说明](https://docs.github.com/en/actions/reference/security/secure-use)指出自托管 Runner 几乎不应该用于公开仓库，非临时机器可能被工作流代码持久入侵。这台开发机的 Keychain 存有实验室凭据，**不应注册为 Runner**。

如果以后要自动化 macOS/Windows 容器门禁，按[自托管 Runner 说明](https://docs.github.com/en/actions/reference/runners/self-hosted-runners)使用临时（`--ephemeral` 或 JIT）虚拟机：单独的 Runner 组只给指定工作流，只响应受保护分支上的 `workflow_dispatch` 或 `schedule`，不接 `pull_request`，不放实验室或生产凭据。在那之前，由 R0 的操作者矩阵和 R4 签核覆盖。

### 三类替身

1. **协议替身**：现有三套 Mock 留在 R1，只监听回环地址。
2. **故障替身**：在同一套 Mock 加模式开关，覆盖延迟、超时、429、5xx、截断响应、错误签名、重放和时钟偏移。镜像侧用本地 registry 容器提供错误摘要、缺失平台和旧 tag，对应 [06 §4](06-runtime-and-mirror-reliability.md)。
3. **契约样本与金丝雀**：样本随 Mock 版本入库并经评审；金丝雀只用测试密钥。

能低成本跑真实服务的就跑真实服务：PostgreSQL 16、S3 兼容存储（已用 SeaweedFS）、sshd、OCI registry、Docker Engine。Mock 只替代测试里无法拥有的外部服务。实验机 B 上的 Mock 必须来自同一提交的同一脚本，并记录提交 SHA。

**从 Mock 换成真实服务**，在 ARCH-19 §7.2 的边界之外还需满足：同一协议代际；TLS 校验开启，面板目标不用 `tls_insecure`；回调地址可达，签名密钥按环境分开；首次切换在 R3 执行，并有回退路径。

## 4. 需求到测试的映射

| 任务 | R1 PR 门禁 | R2 夜间 | R3 测试服务器 | R0 本机 / R4 人工 |
|---|---|---|---|---|
| **T00 基线** | 冻结 CI 运行链接与候选 SHA | 同左 | 主机代号、系统与引擎版本 | 本机目录与容器快照 |
| **T01 租约与归属** | 台账四个故障用例；两 Profile 共用 Engine 预约（扩展 `verify-compose-running-services.py`） | Linux arm64 同跑 | — | macOS 两 Profile 实跑（Q07） |
| **T02 操作恢复** | 启动中终止 Owner、Engine 断开、幂等重连 | 可跑容器的平台同跑 | — | 休眠恢复、磁盘不足（手工） |
| **T03 镜像路由** | 本地 registry 假源 + 故障 Mock；摘要或平台错配必须拒绝 | `--probe-mirrors` 只出报告 | 真实网络冷拉取计时（可选） | 国内网络冷缓存记录 |
| **T04 工作台与查询** | 读模型单测、旧入口跳转 | macOS 原生窗口 | — | 新旧入口状态一致抽查 |
| **T05/T06 演示** | 两款模板的 L-C 业务探针，不只看连通 | Linux arm64 L-C | — | macOS/Windows 热、冷缓存计时（Q07）；A02 人工 |
| **T07 纯人工主线** | 无账号、无 Agent 的 CLI 主线脚本 | 六系统 PLAT 加一项 | — | 非开发用户走 A07 |
| **T08 CLI/UI 对照** | 由命令描述符生成入口对照；报告写盘失败必须非零退出 | 同左 | — | — |
| **T09 共编与复验** | 扩展 R11/R06：仅新建、带基线、读后消失 | — | — | 人工复验记录 |
| **T10 适配器/MCP** | MCP E2E、自检 11/0、跨项目负例 | PLAT-03；补 Windows 负例（TA-08） | — | Claude Code、Codex 真实会话（R0 记录，R4 签核） |
| **T11 服务器登记** | Broker Mock + 本地 sshd：取指纹、拒绝未钉扎（Q03） | 真实钥匙串冒烟（Q04） | 加固后的登记与检查（Q05） | UI 走查 |
| **T12 单机代办** | 本地 sshd：v1 → v2 → 回滚、换主机密钥、无 Docker 权限（Q03） | — | staging 完整链路（Q05） | 人工审批与签核 |
| **T13 平台/发行** | — | Nightly + Release 手动矩阵 | — | ARCH-20 签核表 |
| **T14 用户对照** | — | — | — | R4 |
| **T15 独立环境** | 绑定与解绑不转移卷 | Linux arm64 | — | — |

## 5. 测试基建任务

这些任务已写入[任务计划](08-execution-backlog.md)的依赖，不单独成为发布门禁。

| 任务 / 优先级 | 前置 | 交付 | 过关证据 |
|---|---|---|---|
| **Q01 · P0 · 证据清单** | — | 统一 JSON：候选 SHA、二进制哈希、级别 R0–R4、环境代号、引擎/客户端/Mock 版本、运行链接、结果、已知限制；提交前做脱敏检查，不含公网地址、凭据和用户路径。 | 三套 Mock、Deep Docker 和一次实验室冒烟各产出一份，并通过脱敏检查。 |
| **Q02 · P0 · 故障替身与契约样本** | Q01 | **首片已挂 CI Fast**：`verify-q02-mock-fault-smoke.py`；external-api + broker 支持 `WPMMCC_MOCK_FAULT`；local-mock 为真 cloud-api（无 vendor Handler，fault N/A）。仍待：本地 registry 假源、默认 E2E 注入 FAULT 回归、厂商金丝雀。 | helper+loopback 429/200 在 R1 可重复；样本变更经评审。 |
| **Q03 · P0 · 本地 sshd 靶机** | Q01 | **library 片已挂 CI Fast**：`verify-q03-local-sshd.py`（russh in-process）。仍待：Runner 真 sshd + v1→v2→回滚/错口令/无 Docker ACL。 | library：未钉扎拒认证、`REMOTE_HOST_KEY_MISMATCH`；真 sshd 全案仍开。 |
| **Q04 · P0 · 真实钥匙串冒烟** | Q01 | **已挂 Nightly 六 OS**：`verify-q04-keyring-smoke.py`（`REQUIRE=0` soft-skip）。不可用负例 + 专用 service 前缀写读删。 | 不回退明文，不触碰已有条目；有钥匙串的 Runner 才算真 OS 轮次。 |
| **Q05 · P0 · 实验室加固** | Q01 | 撤销 `666`、密钥认证、内网或 TLS、收紧 CORS、主机代号、统一轮换策略；与其他集群隔离，或记录共存风险。 | 加固清单逐项复核后，R3 证据才计入 T12。 |
| **Q06 · P0 · 并发挂起复现** | T00 | 两套隔离 Profile 同时跑 batch2 与 beginner，定位卡住点。 | 有复现脚本和原因；修复后进入 R1 或 R2。 |
| **Q07 · P0（macOS）/ P1（Windows、ARM） · 操作者矩阵** | Q01, T00 | 固定机器、引擎和版本的本机容器跑法与记录格式。 | 至少一台 macOS 完成 A02/A03 的计时和故障记录。 |
| **Q08 · P1 · 测试摘要自动化** | Q01 | CI 产出计数摘要 artifact，文档改为链接。 | 测试矩阵不再手抄数字。 |

## 6. 业务线与 QA 编排

[业务线文档](../user-operation-business-lines.md)的 L01–L14 没有单列远程服务器。新服务器工作台落地时，建议增加 **L15「服务器与远程交付」**，并在 [QA 编排](../product-qa-business-line-test-map.md)中使用已空出的 P6 阶段：依赖 P2 建项与 P4 交付，默认跑 Broker Mock 和本地 sshd，`--lab` 时才连 R3。其余工作台与业务线的对应见 [01](01-module-and-resource-model.md)。
