# 15 · 项目环境闭环：实现与发布验收

本页接续 [已确认的执行计划](./11-unified-execution-plan.md) 与
[14 条用户业务线](../user-operation-business-lines.md)。组件已实现不等于用户流程已通过。

## 技术选择与成熟度边界

| 层 | 保留的方案 | 必须实证的边界 |
|---|---|---|
| 项目与配置 | 一个项目索引和 Owner；模板、Git 导入、空项目都落为正式项目；`workspace.toml` 描述环境，受控运行状态独立于配方 | 模板和仓库不是运行中实例；宿主源码和配置只在显式永久删除时清除；非工作树与任务工作树不能串写 |
| 容器 | [Docker Compose](https://docs.docker.com/compose/how-tos/networking/) 是现阶段已实测的多服务参考实现；复用原生引擎，不另写容器调度器 | 默认网络按 Compose 项目命名；显式外部卷、网络、容器名、固定端口等仍要检查。镜像层可共享，业务实例与可写数据不能默认共享 |
| 其他引擎 | 保留 [Podman Compose](https://docs.podman.io/en/latest/markdown/podman-compose.1.html) 与原生运行时适配器 | 当前 `docker-compose` 和 `podman-compose` 都归到同一适配器，由可用性探测选用引擎；配方名称不是实际引擎证明。Podman `compose` 转发给外部实现，不能用 Docker 或 mock 证明等价。记录引擎、实际 Compose 后端及版本；只有 [规范](https://compose-spec.github.io/compose-spec/spec.html) 的字段不代表宿主执行了限额。用运行态检查 CPU、内存及实际使用量 |
| Git | 复用 [Git CLI](https://git-scm.com/docs/git-clone) 浅检出，扫描仅给候选，配方和启动走同一 Owner | 先支持公开仓。分支和子目录、网络失败、已有文件、特殊 Compose 配置都要有明确结果。Dockerfile 的端口提示不等于可运行 Compose 配方。不自动执行仓库代码 |
| 桌面与外部 Agent | 桌面、CLI、stdio MCP 共用项目环境控制；Agent 只拿本项目 Brief 和允许的操作 | 从实际 Agent 冷启动，以及任务工作树、独立预览、日志、差异和人工验收验证。工作树不是安全沙箱；未知项目保留 B3，不给 MCP L3 |
| 模板交付 | L-B 实例化、L-C 实际运行、离线包解包启动分别验收；云端核验凭证，不代替客户端运行 | 包版本与哈希匹配；记录必需服务探针、宿主、引擎和镜像摘要；`_noop` 或未测的平台不算运行证明；不将所有模板标为支持所有宿主 |

产品交互参考 [DDEV 服务与地址](https://docs.ddev.com/en/stable/users/usage/commands/#describe)、
[Lando 配方](https://docs.lando.dev/landofile/recipes.html) 和
[Conductor 任务工作树](https://www.conductor.build/docs/concepts/workspaces-and-branches)。
无容器清单的项目可研究 [Railpack](https://railpack.com/) 的检测方式；不据此引入隐式构建或生产部署。

## 以实际用户路径签署

| 验收组 | 必测正向与反向情况 | 业务线 |
|---|---|---|
| 创建与导入 | 空白、官方/第三方模板、公开 Git URL；Compose、Dockerfile-only、仓库无配方、Monorepo 子目录、无效分支、网络失败、非空目标、重复导入；默认未启动，失败项目可打开并续作 | L01、L04 |
| 本机环境 | Docker/Colima、真实 Podman、原生；两份同仓及工作树分别启动、查看真实地址/健康和数据、单停/重启/全停、依赖异常、引擎不可用、预算不足；默认保存数据与源码，永久删除单独确认 | L02、L03、L06、L09 |
| Agent 任务 | 真实外部 Agent 在项目子目录冷启动；领卡、启动工作树、预览、日志、提交验收、Issue；未授权项目、跨项目、L3、Owner 失联拒绝 | L04–L09 |
| 模板市场与交付 | 真 L-B/L-C 发布、版本升级、审核/拒绝、重装、权限和密钥边界；离线包解包启动及业务探针；包不匹配、缺凭证、超限、浮动镜像均不误放行 | L01、L06、L09–L11、L13 |
| 产品与恢复 | 真实 Portal 面板、可恢复备份、协同冲突与密钥隔离、系统设置和签名安装；不以沙箱支付或局域网测试声称生产或公网覆盖 | L11–L14 |

- 项目画像按 Web、脚本、AI、原生客户端、硬件、Monorepo 分开出证据；工作流、游戏补各自的运行与验收场景。向量库不代替真实推理，MQTT 不代替真实设备，浏览器不代替原生客户端。
- 扩量先测单项目，再测同仓双实例和异构并发，随后在独立目录分批跑官方模板。记录拉取、构建、就绪、磁盘、内存、失败与清理情况；按真实宿主预算限制并发，不将命令退出 `0` 当健康。
- 每组可独立给出通过、失败、前置阻断、未执行；发布由最终聚合门槛决定。Linux、macOS、Windows 各自记录 x64/Arm64，不能将 Linux 上一个 L-C 夹具当成所有官方模板的证据。
- 第一阶段 **64 MiB / HTTP 413** 与离线 Nginx 修复保留；本机证据不代表新的远端六平台结果。自主部署仅指用户授权的本机 `prepare/up/health`，生产仍为离线导出。

## 2026-12-04 · 导入底座：本机证据

- 旧真实 CLI/Owner 复现：补写报告成功，随后 Brief 解析 `mode: "local"` 失败。新入口生成正式项目元数据和基线，Owner 将首次导入登记为 `opened_existing` / 未信任。登记、保留待处理项目与环境实际启动分别报告。
- 真实 Chromium + 桌面 UI Bridge 验证：探测并导入成功；无效分支通过「创建待处理项目」打开正式项目并看到错误；导入后仍为 0 个运行服务。
- [docker/awesome-compose](https://github.com/docker/awesome-compose) 的子目录和 [docker/getting-started](https://github.com/docker/getting-started) 优先判为 Compose；[docker/welcome-to-docker](https://github.com/docker/welcome-to-docker) 判为 Dockerfile；[expressjs/express](https://github.com/expressjs/express) 无这两类配置。只探测，未启动这些公开仓库。
- [`verify-git-import-e2e.py`](../../scripts/verify-git-import-e2e.py) 用真实 Git HTTP/Owner 验证两个相同仓库项目、无效分支恢复、不覆盖非空目录、Dockerfile 仅作建议。配合 `--with-containers` 实际启动两份已知测试仓的 Compose 栈，检查不同端口和 HTTP 内容、停一不影响另一个、保留宿主源码。配合 `--mcp /path/to/wpmmcc-dev-mcp` 验证子目录启动的 stdio MCP 能读项目 Brief，未授权前 `prepare`、`up`、`exec` 失败。
- 本轮 Docker 客户端 29.8.1、Colima 内引擎 29.5.2、Compose 5.5.1，系统 Git 2.39.5。该组合出证，不外推到真 Podman、Windows、任意 Compose、资源约束或大规模运行。

## Compose 总览与移出项目：本机证据

- 修复前，两份已能应答 HTTP 的 Compose 项目在总览返回 `[]`。根因是状态查询的插值占位覆盖了已投影的租约端口。另用真实桌面控制面复现移出索引后容器仍应答。
- 修复后，用 `verify-git-import-e2e.py --with-containers --desktop <desktop-bin> --mcp <mcp-bin> --browser` 验证：Docker 随机发布的宿主端口与租约不同时显示真实地址；无探针显示「运行中，未验证就绪」，失败探针显示「健康检查未通过」。
- 主项目和任务 worktree 与第二个项目同时运行。修改主项目配方后，移出只停主项目及其 worktree，第二个项目仍可访问。损坏的 PID 记录使操作失败，两个目标环境仍在运行，项目索引、源码、租约及卷保持不变。重开项目仍可读原卷中的数据，显式删卷只清理目标卷。
- Owner 并发用例拒绝在同一项目执行操作时移出。真实 Chromium 点击默认保留选项完成移出后，CLI 从保留的主目录和 worktree 再读 `status` 和 `logs`，不会复活索引、绑定或租约。重开项目挂回原卷读到 sentinel，显式删卷只清理目标。

## 资源和独占数据：本机证据

- Docker 旧行为实测允许第二个项目通过显式命名复用第一个项目的数据卷。新启动检查在创建容器前拒绝共享命名卷、外部卷、共享网络、宿主网络、指向另一项目的绑定路径及其符号链接；邻居仍可访问，改回独占配方后第二个项目正常启动。
- 真实 Owner 严格宿主门槛在拒绝启动时没有新容器或卷。Docker `inspect` 验证两个夹具各使用配置的 64 MiB 内存上限、32 MiB 软预留和 0.25 CPU 配额；软预留不是保底，夹具结果不代表所有配方自带限额。
- 两个 Ollama 兼容的子进程夹具验证端口占用时不接管。通过签名和 SHA-256 核验原生 Ollama 0.40.21 后，`verify-ollama-live-e2e.py --runtime-only` 实测两个独占回环 API、模型目录、停一份另一份仍在线、重启保留原租约、全部停服。Ollama Registry 在线拉取 `smollm2:135m` 仍前置阻断：本机 DNS 将模型 CDN 解析成非公网地址，Ollama 拒绝重定向并返回 HTTP 500；未关闭安全门禁，签名 URL 日志脱敏回归已通过。
- 独立离线 CPU 路径：`verify-ollama-live-e2e.py --gguf <stories260K.gguf> --ollama <ollama>` 使用 [固定修订的公开 GGUF](https://huggingface.co/ggml-org/tiny-llamas/blob/def3e2dd70df35ecbf6403ea347de4c5977220c1/stories260K.gguf)，校验大小与 SHA-256 后复制到临时目录。两个项目各自导入后各生成 8 token（`size_vram=0`），停一份不影响另一份；原租约重启后再次生成 8 token，两份权重字节哈希及清单摘要均保持。未覆盖 Ollama Registry 拉取、GPU 和大模型性能。
- `verify-host-admission-e2e.py` 用同一隔离用户目录下两个真实 Owner 验证共享准入。旧版在第一份原生 Ollama 仍启动时允许第二份启动。启用 `~/.wpmmcc-host/admission.json` 后，第二份收到可重试的 `RESOURCE_BUSY`，没有创建运行产物；第一份就绪后可重试，两份 API 同时响应。内存阈值取 Profile 和共享配置较高值；畸形配置拒绝启动但不阻止停服。
- `verify-compose-resources-e2e.py` 在 Colima/Docker 29.5.2 的 cgroup v2 环境通过 Owner 将 Nginx 从 1 个副本扩到 3 个再缩回 1 个。所有实例用实际回环端口返回 200，另一个 Redis 项目保持在线并保留数据。每容器内核限额为 0.25 CPU、64 MiB 内存、32 MiB 软保护、无 swap；持续占用触发 CPU 节流，96 MiB 分配触发 cgroup OOM。4 个容器同时运行时采样 18.5 MiB，硬上限总和 256 MiB，CPU 配额总和 1 核。采样不是峰值或吞吐量指标。
- 已验证签名和 SHA-256 的 Intel Podman 5.6.2 在隔离 AppleHV Linux VM（rootless `crun`、cgroup v2）实测通过。`podman compose` 明确委派给 Docker Compose 5.5.1，容器确实运行在 Podman，而非 Colima。Owner 启动两份 Redis，报告 Podman 引擎和不同回环端口，数据独立；单停不影响相邻项目，重建读回原命名卷。检查两份项目的容器、卷及网络无残留，临时 VM 已移除；未安装系统 helper。
- 共享门槛只管重型启动，副本数变更由配方显式触发，均不是常驻资源预算或自动伸缩。32 MiB 软保护不是保底。Docker 配方检查不等于沙箱；Podman 委派后端未验证同等隔离门禁、用量限制或切换引擎后的持久运行绑定。Windows 与 GPU 仍未验收。

### 小规模同驻测量

运行 `python3 scripts/verify-compose-resources-e2e.py --docker-socket <local-socket> --project-scale`。同一 macOS x64 主机的 Colima/Docker 29.5.2 有 4 vCPU、5923 MiB。采用已缓存镜像，不拉取、不构建；基线有 9 个非夹具运行容器，仅计数，不停服。

| 同驻项目 | 本阶段新增项目到全组通过探针 | 5 次内存采样最大值 | 硬上限总和 | CPU 配额总和 |
|---:|---:|---:|---:|---:|
| 1 Nginx | 1.32 s | 4.8 MiB | 64 MiB | 0.25 核 |
| 2 Nginx | 1.38 s | 9.6 MiB | 128 MiB | 0.50 核 |
| 2 Nginx + 2 Redis | 3.05 s | 17.3 MiB | 256 MiB | 1 核 |
| 4 Nginx + 4 Redis | 6.09 s | 34.4 MiB | 512 MiB | 2 核 |

8 个项目的空闲采样窗口为 14.69 s，CPU 平均约 0.14 核（含采样探针开销），同组可写层 344,064 B、Redis 卷 32 KiB（不含共享镜像、VM 或其他项目）；引擎 Linux `MemAvailable` 为 4791 MiB，不是 macOS 可用内存。独立回环地址均返回 HTTP 200，每份 Redis 的同名键返回自己的值。单个 Redis 停启后读回原命名卷的数据，其他 7 个项目持续健康；所有 8 个项目由 Owner 停止，最慢 0.58 s，随后仅清理本轮容器、卷和网络。原限额与 1→3→1 验证入口亦复验通过。

测试脚本以 512 MiB / 2 核的合计限额拒绝启动第 9 个夹具，**这不是产品的全宿主常驻配额功能**。分批顺序启动后同驻，不是同一时刻并行启栈；不代表宿主整体峰值、长稳、高负载容量、全部官方模板并发或自动伸缩。

## 外部 Agent 连接：本机证据

- Cursor Agent `2026.12.02-8b70b6c` 从隔离项目的子目录，通过独立的 Cursor 项目配置实际启动 stdio MCP 并读到 11 个工具，未发现 L3 工具。本地 MCP 协议与任务流程回归 15/15，含领卡、工作树、提交验收和人确认等控制面检查。
- `verify-cursor-adapter-e2e.py` 在 PATH 只有 `cursor-agent`、没有 `cursor` shim 时复现旧扫描的「未检测到」。修复后用桌面项目级安装生成 `.cursor/mcp.json`，真实 Cursor Agent 从隔离 Git 项目子目录完成显式启用并发现全部 11 个工具；项目移除接入后保留其他 MCP 条目，无全局 MCP 配置写入。该客户端从非 Git 子目录未发现根配置，macOS 测试使用规范路径以使工作区审批匹配。
- 隔离 Cursor 未登录。尚未执行模型驱动的领卡、修改、预览及人工验收，不将 MCP 回归当成 Agent 实际交付。

## 模板发布、重装和离线交付：本机证据

- 实际 CLI 打包并验证，真实 Chromium 上传社区 L-B（Base64）、付费 L-C 和官方 L-C（二进制）。L-C 夹具在 Colima/Docker 起 Nginx，探测 HTTP，采集镜像摘要。付费模板升级至 1.1.0；浏览器拒绝旧版证据，Cloud 拒绝错包哈希、错清单 ID 及错服务结果。旧版 Cloud 曾对错服务证据返回 200，修复后返回 400。没有可运行的 Compose 服务，或含验证器不支持的必需服务时，不能出具通过的 L-C 结果。
- 本机管理员通过浏览器驳回并恢复官方夹具；驳回时匿名获取返回 403，恢复后签名下载与原包一致。官方版本 API 使用新 L-C 证据发出 1.1.0，旧签名链接仍下载 1.0.0。Desktop 拒绝未钉扎的本地仓库且不写项目文件；显式钉扎后验证签名并安装两份独立的 1.1.0 项目，拒绝覆盖非空目录，保留用户文件，未授予执行信任。
- `verify-template-runtime-e2e.py` 实测 Nginx 及 Redis 依赖的真实容器与镜像内容 ID。回环 HTTP 必须绑定目标容器的实际已发布端口；也验证 Docker 健康检查，拒绝错端口、非回环和只有 `running` 的结果。无秘密哨兵证明 Compose 不继承 Owner 内部变量，受控端口仍被注入；正反用例均检查容器、卷和网络无残留。
- 隔离验证器签发针对归档与运行结果的 Ed25519 L-C 证据，独立验签后，Cloud 只接受钉扎验证器的签名。真实 Chromium 在 SQLite、本地对象存储上通过 30 项断言，零浏览器错误；Base64 请求被拒绝的情形包括未签名、陌生密钥自签、篡改宿主、警告、容器或就绪方式。归档身份、必需服务覆盖与迟到会话请求仍通过原有检查。
- 此签名证明受信验证器对本轮夹具出证，不是执行任意陌生包的安全保证，也不是正式发布签名。官方升级实测 API，未验官方升级 UI 或六平台。
- Beginner 离线交付回归 64 项通过、无跳过。Vite 和 Monorepo 的交付包在独立目录解包，用 Colima/Docker 构建并启动，两份首页与 `/health` 都返回 HTTP 200；没有连接生产服务器。未执行线上发布，不得据此放行。

## 六画像容器复验：macOS x64 / Colima Docker

- `verify-all-profile-containers.py` 使用新建工作区和独立 Profile，已有目录拒绝复用，原有测试文件不受影响。实测 6/6：脚本（Redis PING、ETL 退出 0）、硬件（MQTT CONNECT/CONNACK）、Monorepo（PostgreSQL 和 Web/API HTTP 200）、App（PostgreSQL 和前端 HTTP 200）、AI（Qdrant 健康和创建 collection）、Web（WordPress/MariaDB 安装页 HTTP 200）。另确认 Directus 配方可解析，未启动 Directus。
- 这是六代表模板的容器入口证据，不代表实体设备联调、原生 App 打包、模型推理、工作流/游戏或跨平台覆盖。按 [Ollama macOS 要求](https://docs.ollama.com/macos)，当前 Intel 宿主仅适用 CPU 推理，GPU 需其他受支持的真机。

## PostgreSQL 备份与恢复：本机证据

- `python3 scripts/run-postgres-prod-e2e.py --portal-restore` 使用临时 PostgreSQL 16、真实 Cloud API 和 Chromium，通过 32 项浏览器断言且无浏览器错误，包括钉扎签名拒绝用例。退出期间挂起刷新和邀请收件箱请求，验证旧会话不再被使用。沙箱模板兑换、配额购买和已签名的本机退款 webhook 都经过业务 API，没有直接插入夹具记录。
- 默认入口 `python3 scripts/run-postgres-prod-e2e.py` 此前在阶段 2 的付费模板上传返回 400：旧夹具没有 L-C 证据。改由真实 CLI 打包、独立 Owner 验证，并在 Cloud 钉扎一次性公钥后，完整套件通过 **16 个商业检查点、10 个管理检查点、4 个恢复检查点**。包括 5 设备会话上限、收据隔离、Webhook 验签和防重放、签名下载、TOTP、模板下架、封禁、数据导出与注销。Cloud 以相同本机对象目录重启后，仍可签名下载阶段 1 的官方模板 1.1.0，归档 SHA-256 匹配。
- 两个入口均实测拒绝错误校验和，并恢复到独立演练库。每个入口的 **12 张非空表**，源库与恢复库行数及完整行的 SHA-256 指纹逐表一致，含重复行。默认入口 67 行，Portal 入口 40 行；这不是对象存储恢复、真实扣款、生产 PostgreSQL 或故障转移。

## 商业、会员与八供应商：独立本机复验

- `run-local-mock-e2e.py --skip-build` 在隔离 SQLite、真实本机 Cloud/Relay 和 Desktop UI Bridge 上完成 **5 个场景、16 个检查点**。覆盖官方 raw/Base64 首发与 raw 版本、社区 L-B、付费 L-C、管理员审核、未付费 403、CSV 准入与邀请码、付费项目升级保留自定义文件、E2EE 同步与计量、成员撤销和沙箱退款降级。10,000 是邀请码上限校验，不是并发兑换测试。
- `run-local-membership-scenario-e2e.py` 自启临时回环 Cloud，不接收外部 API 地址或继承支付/数据库配置。免费与沙箱付费账户分别安装已签名模板；注销后原会话返回 401，切换时插件、备份和账户目录标记相互隔离，原数据保留。第二个 HOME 同名 Profile 启动独立 Owner，仅看到本地身份。这是 API/CLI 隔离旁证，不是网页表单或已装应用检测。
- 待发布包先由真实 CLI 和独立 Owner 生成证据。L-C 使用一次性 Nginx 就绪探针，覆盖发布合同而非 WordPress、AI 或 SaaS 完整运行栈；本机管理员也不能跳过 L-C 或发布画像不匹配的包。缺必需文件及非示例 `.env` 拒绝由扫描单测覆盖（6 项通过），可疑命令只作静态审核测试，没有执行。
- `run-external-api-mock-e2e.py` 通过 **8 组、30 项**：Stripe、支付宝、微信支付、邮件、S3 SigV4 上传及预签名安装、GitHub/Plane 双向同步、零服务器连接的离线交付、签名镜像及 HTTP Range 续传。供应商均是回环 Mock；不涉及真实支付、邮件投递、公网 Issue 同步、线上 S3/R2 或发布。

## L3 和 45 个官方模板：本机证据

- L3 回归从 33 个样例补到协议声明的 36 个，按命令 ID 比对集合。绑定到真实夹具项目的 MCP 调用者和无票据的非交互 CLI 均被拒绝。真实 MCP 自检仍为 2.1、11 个工具、0 个 L3。
- 45 个官方模板全部创建并通过零错误、零告警预检及离线自检。Ghost、BookStack、n8n 把应用访问地址改为显式 `PUBLIC_URL`；真实双项目 Docker 回归确认本机 Owner 分别注入各项目租约地址。预检仍报告应用硬编码回环 URL，但不误报常规 exec 形式的容器健康探针，密钥扫描未跳过。
- 三个模板均经桌面控制入口严格导出归档，并由真实 Docker Compose 验证解包配置：缺 `PUBLIC_URL` 拒绝，显式值保持。此项只验证这些交付包配置，不等于全部 45 个模板已实际启栈。Owner、交付、运行时、项目模板引擎共 252 个单测和四者严格 Clippy 通过。

## 工作流独立验收：macOS x64 / Colima Docker

- `verify-n8n-workflow-e2e.py` 从官方模板新建隔离项目，使用 `n8nio/n8n:1.72.1`；夹具仅绑定回环，关闭诊断和模板查询。实际 `/healthz` 就绪后，导入两节点工作流，执行 `Manual Trigger → Set`，断言返回本轮生成的唯一值。
- Owner 停服后容器已移除，重启是新容器。相同工作流无需重新导入且仍输出原值，验证命名卷保存数据。只清理本轮夹具。这不是公网 webhook、n8n 升级或游戏验收。

## 游戏独立验收：macOS x64 / Chromium

- `verify-game-preview-e2e.py` 通过 CLI Owner 启动独立本地进程，再用 Desktop 的真实回环代理试玩 `Treasure Steps`。方向键移动、撞墙不加步数、4 步赢局、重新开始、刷新保留最佳成绩均实测。停服和关闭代理后两个监听端口都关闭，夹具源码保持原样。
- 旧版打开 Desktop 时，把仍在运行原生服务的 CLI Owner 误判为空闲，在刷新 UI 握手时中断服务，预览返回 502。新版接入保留原 Owner；直接请求关闭返回 409 `RESOURCE_BUSY`，Desktop 人工重启也返回忙态而非假成功。显式停止服务后才允许关闭。未放宽 Desktop 的人类审批。
- 这是独立的浏览器游戏夹具，不等于验证原生游戏引擎、图形加速或多人联机。

## 2026-12-05 · M0 回归夹具复验

- 原 Review 和 ISS 分别在社区模板 raw 首发与 Base64 首发返回 HTTP 400，两者均未提供 `instantiate` 证据。旧套件改为实际 CLI 打包、独立 Owner 实例化归档；Review 用请求头上传证据，ISS 每个版本分别携带匹配的归档和 JSON 证据。未放宽 Cloud 的 L-B/L-C 门禁。
- Review 另复现 PostgreSQL 16 的 `/v1/me` 在迁移后短暂返回零会员赠送额度。Colima 数据库所在 VM 的时钟领先宿主约 5 秒，旧授权按数据库时间写入，却用宿主时间判断周期。PostgreSQL 会员授权的生成、读取、重算及扣减统一用数据库时间；未更改中转票据 TTL、SQLite 逻辑或迁移文件。
- `verify-fix-review-r01-17.py` 本机 **34/34**，含 SQLite 与 PostgreSQL 16 的旧额度回填、仅退新订单保留旧额度、原订单退款撤销、钉扎后的签名安装及完整性拒绝。
- `verify-iss-01-23.py` 本机 **23/23**，包括模板下架期间拒绝 1.0.1、解除后接受同一有效证据、非法 SemVer 拒绝、两个构建元数据版本的对象键和字节独立，以及 PostgreSQL 16 的成员上限并发。Windows 路径相关用例是在 macOS 上执行的单测。
- `verify-beginner-workflow-e2e.py --with-containers` 修后 **64 项通过、零跳过**，Vite 与 Monorepo 两份离线包在本机 Docker 解包、构建并启动，首页和 `/health` 均 200。`run-postgres-prod-e2e.py` 默认入口修后 **16 商业＋10 管理＋4 恢复**，12 张非空表恢复内容一致。
- 账号切换后，旧 Portal 测试会在登录自动刷新期间点击禁用按钮，或在目标项目卡片尚未渲染时操作。测试现在等待账号状态和目标项目卡片，没有改应用界面，也没有跳过成员移除。真实 Chromium 复验 SQLite **30 项**、PostgreSQL **32 项**，均无浏览器错误；PG 再通过 **4 项 SQL 恢复**。
- 最新 `cargo test --workspace --no-fail-fast` **518 项通过**，严格 Clippy 通过。上传边界用例覆盖八种请求形态的声明长度超限，另实传普通 raw 与 Base64 在边界进入包内容检查，并验证普通 raw 版本请求流式超过 64 MiB 时提前返回 413。没有逐个形态实传所有边界，也没有 Windows 真机结果。
- `prom/prometheus:v2.55.1` 的 `promtool` 在断网容器内只读验证告警：**9 条通过**。用本次调用的临时适配器让静态审计实际执行同一镜像的 `promtool`，返回 `promtool_verified: true`，不是在宿主全局安装。整体公开门槛仍为 `PENDING_DYNAMIC_AND_PROD_GATES`。

## 2026-12-05 · M1 模板对象联合恢复

- `python3 -B scripts/verify-template-object-restore-e2e.py`：macOS x64、Colima Docker 29.5.2、PostgreSQL 16 和 [SeaweedFS 4.56](https://github.com/seaweedfs/seaweedfs/releases/tag/4.56)，真实 S3 SigV4，非 mock。使用真实 CLI/Owner L-C 发布付费模板 1.0.0、1.1.0，并通过业务 API 授权一个账号；停写后记录 SQL 校验和、实际 S3 字节及每版 SHA-256。
- 源数据库和 S3 容器已清理，再恢复到另一 PostgreSQL 实例，每个恢复点用新 S3 实例。两个恢复点均由有权账号重新获取预签名 URL，下载字节与哈希相符；匿名 401、付费但无授权 403，均未发出 URL。1.1.0 的恢复还保留 1.0.0 对象；未扩展只发当前版本的 `acquire` 合同。
- 钉扎恢复夹具的 Registry 公钥后，真实 CLI 安装 1.1.0。缺对象时 S3 和 CLI 提示 `404 NoSuchKey`，同键读到 1.0.0 字节时 CLI 明确拒绝 SHA-256 不符，两种失败均未写目标目录。仅删除本轮容器及其匿名卷。
- 本机备份 1.0.0 / 1.1.0 分别用 1.32 s / 1.29 s；从开始恢复到对象核对和授权下载通过分别用 19.95 s / 21.30 s；包含启动和故障子用例的全程 66.64 s。既有 SQL-only 入口复验 30 项通过。未覆盖生产 S3/R2、持续写入、对象存储版本策略或签名身份恢复，不作为生产 RTO/RPO。

## 2026-12-05 · M1 本机异构同驻

```bash
python3 -B scripts/verify-mixed-resources-e2e.py \
  --docker-socket <本机-Unix-socket> --ollama <已验签的原生-ollama> \
  --gguf <已缓存的-stories260K.gguf> --report <尚不存在的结果文件.json>
```

需要 macOS 和本机 cgroup v2 Docker（至少 4 vCPU、4 GiB），以及已缓存的 `wordpress:php8.3-apache`、`mariadb:11`、`eclipse-mosquitto:2`、`redis:7-alpine`、`nginx:1.27-alpine`。脚本不拉镜像或在线模型。临时工作区和 Profile 独立；实际启动、停止走 Owner。本机是 8 逻辑核、16 GiB 的 Intel Mac，Colima VM 为 4 vCPU、5923 MiB，9 个既有运行容器保持运行。

四个项目先依次就绪，再并行施加约 15 秒的有界负载。WordPress 安装页和独立 MariaDB 写读、Mosquitto 发布与收取消息、宿主 Python ETL 每轮转换 100 条并写读 Redis、原生 Ollama 0.40.21 推理，每组均通过 15 轮。推理共生成 360 token，`size_vram=0`。从 Owner 启动到实际就绪，Web/DB 为 13.55 秒、MQTT 1.34 秒、ETL 1.27 秒、Ollama 含导入和首次推理 0.63 秒。MQTT 另测宿主发布端口可连接，不是设备联调；WordPress 测的是安装页，不是生产站点吞吐量。

| 资源域 | 阶段 | 内存采样高点 | 平均占用核数 | 相邻采样窗最高占用核数 |
|---|---|---:|---:|---:|
| Docker 四容器 cgroup 合计 | 空闲，6 样本 / 5.30 s | 331.6 MiB | 0.137 | 0.142 |
| Docker 四容器 cgroup 合计 | 负载，14 样本 / 15.21 s | 349.1 MiB | 0.578 | 0.690 |
| macOS Ollama 进程树 RSS | 空闲 | 34.2 MiB | 0.000 | 0.000 |
| macOS Ollama 进程树 RSS | 负载 | 36.9 MiB | 0.067 | 0.131 |

Docker 的 CPU 计数含容器内探针进程，RSS 合计可能重复计入共享页。负载时 VM `MemAvailable` 最低采样为 4654 MiB，不是 macOS 可用内存。负载后四容器可写层合计 60 KiB，命名卷合计 278.3 MiB，Ollama 模型目录中文件的已分配空间约 1.16 MiB；不含镜像、Docker 日志、VM 和其他项目占用。宿主 ETL 驱动、Owner 和 Docker/VM 开销未归入表中的项目用量。

**常驻预算验证仅在测试脚本内。** 四容器实际 cgroup 硬上限合计 976 MiB、CPU 配额合计 1.75 核。超预算的 Nginx 未进入 Owner 启动路径，也未创建容器、网络或卷。停止 ETL 后释放 96 MiB / 0.25 核的预算记账，三个邻居复测正常；同一 Nginx 重试 1.04 秒就绪。再停止 Nginx 并重启 ETL，原 Redis 数据仍在。最终原生监听和采样进程消失，所有夹具容器、网络和命名卷清理，未停既有容器。

**预算设计结论。** Docker VM 和宿主原生运行时分别记账；不可把 VM 的可用内存和 macOS RSS 相加，也不要用短窗口采样代替硬上限。Docker 先按服务硬上限和 CPU 配额预留，按引擎跨 Profile 原子检查并记账，只拒绝新需求；确认引擎已停或启动未留下实例后再释放，磁盘持久数据另计。原生 Ollama 的推理线程数和 RSS 是观察值，缺可靠上限时不算进承诺强制上限的预算池。以上不是默认配额，未验证产品级常驻预算、长稳、在线模型、GPU、真实设备、原生项目 App 或自动伸缩。

## 2026-12-05 · M1 Docker 常驻预算

设置方式见 [DOC-03](../03-hardware-advisor-and-multi-engine-env.md#四多项目-5-层物理隔离与宿主机零侵入共存)。`python3 -B scripts/verify-docker-residency-e2e.py --docker-socket <本机-Unix-socket>` 用两个独立 Profile 的真实 Owner 争用同一 Docker 引擎上的 **64 MiB / 250 mCPU**。仅一个启动成功；第二个重试返回 `RESOURCE_BUSY`，未创建容器、网络或卷。已运行实例的重复启动不重复占预算，同名数据不变；停止并移除旧容器后，另一个可启动；复启原项目仍读回原 Redis 卷。

实际 Docker `inspect` 为 `67108864` 字节和 `250000000` NanoCpus，含 `$` 的 `env_file` 值保持不变。超限扩副本、坏策略、以及模拟未完成启动留下 `.pending` 都拒绝新启动，停服不受阻。实测是本机 Linux Docker 容器模式，不覆盖其他引擎、自动伸缩、长稳或宿主级资源保底。

## 2026-12-05 · M1 真实 Cursor 模型提测

用户在独立 HOME 登录 Cursor Agent `2026.12.02-8b70b6c`。以 `Auto` 模型在合成工作区连接真实 stdio MCP，读取 Brief，将 `TASK-CURSOR-M1` 从 `todo` 领取为 `doing`，修改 Git 任务 worktree 的两个应用文件，然后提测为 `testing`（revision 3）。产品记录真实 worktree 文件归因，主检出不变。无项目工具允许项的初次 headless 会话未落盘；限定许可后复验通过，未开全自动批准。普通 Git 创建夹具 worktree，不将其计为产品 L3 审批证据。

提测后通过 Owner `test run` 执行 Node 语法检查，并经 Desktop 回环代理用真实 Chromium 复验页面计数 `0 → 1 → 2 → 0`，无未捕获 JS 异常。服务已停止。**用户在会话中确认验收通过**；产品看板仍为 `testing`，没有代替用户勾选清单或做桌面 L3 完成操作。仅关闭该场景的人工验收待项，不改变 M2 发布门槛。

## 2026-12-05 · M1 原生 AppKit 项目

`python3 -B scripts/verify-native-app-project-e2e.py --report <新文件.json>` 在 macOS 14.8.9 x86_64 上创建两个独立 `--project-type app` 项目，经真实 CLI/Owner 编译 Objective-C/AppKit  bundle，并由 Owner `test run` 验证 `Info.plist`、ad hoc 签名和严格 `codesign --verify`。Swift 工具链在独立 HOME 下编译超时后改用系统 clang；没有放宽 Owner 的 60 秒准备时限。

首次实测发现 `start_cmd = "exec ./ParcelCounter…"` 的可执行文件指纹被记为 shell 内建命令 `exec`，导致 App 已打开却被判为进程退出。`process_mgr.rs` 现跳过该前缀并记录替换后的真实可执行文件，新增反向身份匹配回归。所属包测试 **58/58**，全仓 **521 项通过、0 失败、0 忽略**，全仓严格 Clippy 通过。首轮全仓并行还暴露 Ollama 测试释放临时端口后的占用竞态；仅测试辅助代码对占用错误换端口重试，其他错误仍失败，生产 fail-closed 逻辑不变。

最终实测两个可见 AppKit 窗口，PID 和窗口号不同。文件驱动的 `NSButton.performClick` 分别验证 A `0→1→2→2`、B `0→1→0→1`；不是物理鼠标或真人操作。停 A 后 B 继续响应，A 重启恢复原计数 2，随后全停且运行清单为空，源码、配置、bundle 和计数文件保留。两次首次就绪为 **0.369 / 0.371 秒**，重启为 **0.376 秒**。证据为 `M1-原生AppKit实测.json`。这不证明 Developer ID、公证、Gatekeeper 安装、原生移动 App、实体设备或 GPU。

## 2026-12-05 · M2 本机官方模板续验

- `verify-n8n-workflow-e2e.py` 新增禁拉取与新文件报告。当前代码在独立 HOME/Profile 中运行 `official-script-n8n-workflows`，镜像内容 ID 为 `sha256:d4821fb2…f6e24`，仅回环发布并关闭遥测。真实 `Manual Trigger → Set` 产生预期数据，容器重建后仍执行成功；全程 **23.284 秒**，容器和测试卷清空。见 `M2-官方模板-n8n实测.json`。
- `verify-postgres-jobs-e2e.py` 运行 `official-script-postgres-jobs`。缺失的 `pgweb:0.16.2` 在测试前显式获取，摘要为 `sha256:8f1ed22e…44c6ed`，运行阶段两个服务均 `pull_policy: never`。pgweb 仅回环，PostgreSQL 未发布宿主端口；真实 JSONB 任务插入、marker 和默认 `pending` 状态读取通过，容器重建后原行仍在。全程 **17.665 秒**，容器、网络、测试卷清空。见 `M2-官方模板-PostgresJobs实测.json`。
- Colima 实测发现 `Path.resolve()` 产生的 `/private/var/folders/…` 别名会让 SQL bind 在容器内变成目录。最终测试使用宿主 home 下的独立临时目录，未改产品路径门禁。四次失败诊断产生的 root 所有空目录已逐一用 `rmdir` 清理并复查为空，没有使用 sudo。

这两项是当前工作区的本机模板子集，不是全部 45 个模板、六平台签名安装、生产发布或公网 webhook 证据；严格发布门槛不因此改为 GO。
