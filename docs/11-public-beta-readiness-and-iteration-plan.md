# 文档 11：公测可用性、商业化成熟度评估与全量迭代上线计划

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-11`（对应文件名 `11-public-beta-readiness-and-iteration-plan.md`） |
| **版本状态** | `v1.0.0` · 公测上线与商业化迭代总计划 |
| **上游依赖文档** | [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **下游关联文档** | 无（公测与商业化上线总执行路线图） |
| **对应工程模块** | 全仓（`crates/*`, `apps/*`, `registry/*`, `scripts/*`, `.github/workflows/`） |

---

## 一、全局成熟度评估与五级分级标准

### 1. 五级成熟度分级定义（5-Tier Maturity Taxonomy）

为确保工程进度、测试覆盖率与商业公测准入门槛保持绝对诚实与可追溯，本文档与 `scripts/public-beta-go-nogo.py` 统一采用以下 **5 级成熟度标签**：

1. **`设计`**：已完成需求、架构与接口契约设计，尚未形成可调用工程代码。
2. **`可调用原型`**：核心逻辑已落地并可通过单元测试，但未完成全栈多进程或负向对抗验证。
3. **`本地 Mock 与对抗回归已验证`**：已在本地真实进程栈（CLI / MCP / Desktop / Web Portal / Cloud API / Relay / PostgreSQL 16 容器 / 外部 API 协议级 Mock）中完成正向闭环与安全对抗回归（涵盖 `ISS-01..23`）。**此级别不等于可公测上线，绝不签发公测 `GO`。**
4. **`干净真机已验证`**：已在 6 目标操作系统干净物理/虚拟机上完成签名与公证安装包冷装、运行、验签热更新与保留用户目录卸载实测。
5. **`生产实测已验证`**：已在真实生产环境（线上域名 + WAF/ICP、生产 PostgreSQL + R2/S3、真实商户凭据小额收退款、公网双对称 NAT 跨网 P2P/Relay 联调）中通过真实流量验证。

### 2. 全局定性结论与分维度现状

基于对 `wpmmcc-dev` 全量代码、协议控制面、桌面端/官网门户/云端 API/中继服务与 `ISS-01..23` 专项加固的逐项核查，当前基线定性为：**“全栈核心功能与安全对抗修复已达到 `本地 Mock 与对抗回归已验证`，但仍存在 4 类外部/生产实测阻断项（`public_beta_verdict = PENDING_DYNAMIC_AND_PROD_GATES`），须补齐 `干净真机已验证` 与 `生产实测已验证` 后方可进入公开测试（Public Beta）与商业化收费（GA）。”**

> **协议与基线诚实说明**：
> - **P2P 协同协议**：当前实现采用**自研纯 Rust Ed25519 身份签名 + ChaCha20-Poly1305 E2EE + TCP/UDP 直连与自建 `app-relay` 分片中继协议**（未使用第三方 `iroh` 栈），全链路零 OpenSSL 并具备项目隔离命名空间与 `relay_usage_outbox` 持久化计量。
> - **Linux ARM64 构建基线差异**：`.github/workflows/release-6platform.yml` 中 `linux-x64` 使用 `ubuntu-22.04` Runner，而 `linux-arm64` 当前使用 GitHub 官方托管的 `ubuntu-24.04-arm` Runner（相较文档中 `Ubuntu 22.04` 低 glibc 目标存在基线差异），晋级 `干净真机已验证` 前必须在干净 ARM64 Ubuntu 22.04 / 24.04 环境中实测 glibc 兼容或改用容器化交叉构建。

| 评估维度 | 当前成熟度等级 | 已验证核心成果（`ISS-01..23` 与本地闭环） | 晋级 `干净真机已验证` / `生产实测已验证` 的必补阻断项 |
| --- | :---: | --- | --- |
| **1. 免费用户端到端体验** | **`本地 Mock 与对抗回归已验证`** | `hw-advisor` 体检、1-Click 运行时（强制每平台 64 位 SHA256 校验、移除非校验下载路径）、**45 套**官方模板、零 `/tmp` 默认路径、**中英 1697 键**一致、环境 `Prepare/Up/Down/Logs` 与 `ConfirmL3Modal` 全栈打通 | **干净真机已验证**：6-OS 干净真机双击安装、冷启动、无缺库/未签名拦截及卸载保留用户项目目录实测 |
| **2. 付费闭环与商业变现** | **`本地 Mock 与对抗回归已验证`** | `PostgreSQL 16` 全量 `sqlx` 事务 + `pg_advisory_xact_lock` 并发锁、`0004` 订单级权益批次表（`membership_grants` / `quota_topup_batches`）；Stripe 嵌套 Event + `/v1/refunds`、支付宝官方 `RSA2`、微信支付 v3 `RSA2048 + AEAD_AES_256_GCM` 及退款链路已在协议级 Mock 实测通过 | **生产实测已验证**：挂载真实 Stripe / 支付宝 / 微信商户沙箱与生产凭据完成小额实付、官方回调验签及上游原路退款实测 |
| **3. 官网管理员与运营后台** | **`本地 Mock 与对抗回归已验证`** | 独立 Admin RBAC + TOTP MFA + 不可篡改审计日志；模板下架防作者绕过重传 + 管理员 `unsuspend` 恢复；用户/订单/退款联动与 Track-B Ed25519 签名热更新闭环 | **生产实测已验证**：上线 `admin.wpmmcc.dev` 真实域名、MFA 运维演练、WAF/IP 策略与线上告警联调 |
| **4. 多环境容器与开发规范** | **`本地 Mock 与对抗回归已验证`** | 6 类 `ProjectProfile` 配方与真入口校验（ISS-10）、`EnvOrchestrator` 启停日志、Worktree 独立端口隔离、软规范看板、`Spec/Decision` 可视面板 | **干净真机已验证**：在 Win11（含 WSL2）/ macOS / Ubuntu 真机实测 Docker Compose/Mise/uv/Caddy 冷启动与释放（`recipe-parser` 保留 `podman-compose` 别名兼容） |
| **5. 外部 Agent 生态接入** | **`本地 Mock 与对抗回归已验证`** | MCP 严守 **11 个 L0–L2 工具与 0 个 L3 工具**、通过 Desktop UI Bridge 审批 `[L3 人类安全确认]` 与防伪造 `--ui-nonce` 阻断、`SKILL.md` 自动部署与 Windows 路径展开 | **干净真机已验证**：在真机桌面版 Cursor / Claude Desktop / Codex / Cline 实测 Sidecar 自动落位与 MCP 连接 |
| **6. 跨端打包与基础设施** | **`本地 Mock 与对抗回归已验证`** | 6 平台 CI 构建脚本、`stage-sidecars.py`、`Info.plist` / NSIS `hooks.nsh` 深链、`docker-compose.prod.yml`、`Caddyfile.prod`、Prometheus/Grafana 与 PG 备份恢复脚本 | **干净真机已验证 + 生产实测已验证**：配置 Apple 公证 / Azure Trusted Signing / Minisign 生产冷钥；解决 Linux ARM64 24.04 vs 22.04 glibc 基线；部署 5 个生产域名 + R2/S3 + WAF + 国内 ICP 备案 |
| **7. P2P 协同与安全合规** | **`本地 Mock 与对抗回归已验证`** | 自研纯 Rust Ed25519 + ChaCha20-Poly1305 E2EE + TCP/UDP/Relay 分片同步、`relay_usage_outbox` 持久化计量与项目命名空间隔离、零 OpenSSL/零 GPL (`cargo deny`)、严格 CORS 白名单与限流 | **生产实测已验证**：公网跨双对称 NAT 多地真实节点 P2P 打洞 / Relay 自动回落、10 Mbps 限速与长稳计量对账试验 |

---

## 二、按角色与核心流程的诊断结论

### 1. 免费用户全流程（安装 → 体检 → 运行时 → 模板 → 容器 → 提测交付）
* **二进制与路径一致性**：安装包需内置 `wpmmcc-dev` 与 `wpmmcc-dev-mcp` Sidecar，并在启动时自动落位 `~/.wpmmcc-dev/bin/`（Windows 带 `.exe`），同时彻底清除 UI 层所有 `/tmp/...` 默认路径硬编码。
* **缺失的关键 UI 闭环**：在桌面端补全环境服务 `Prepare / Up / Down / Logs` 控制台、`Decision Card` 白话决策收件箱、`Spec` 可视化审阅提案面板以及统一 `ConfirmL3Modal` 二次确认，并同步提供一键导出脱敏诊断包。
* **跨平台运行时与模板打磨**：`runtime-mgr` 须原生支持 Windows/macOS 高频 `.zip` 解压与单文件部署；`env-providers` 须兼容 Windows Python 命令调用与 `prepare_cmd` 依赖预装；官方内置 Web/Monorepo 模板 API 须支持完整健康检查与 CORS。

### 2. 付费用户全流程（账号 → $15/年 & $3/1TB → 模板市场 → 100×5 跨网协作）
* **存储与支付闭环**：`cloud-api` 须抽象 `CloudStore` 并实现全量异步 `PostgresStore`；对接 Stripe Checkout 与支付宝/微信当面付，产出真实支付跳转/二维码并完成幂等核销与退款降级。
* **官网与桌面端联动**：修复 `web-portal` 下载预签名 URL 拼接兼容、改 `.tplpkg` Base64 为真实文件上传+服务端安全校验；Desktop 内打通云端模板市场一键拉取，并将 `p2p-sync` UDP STUN/Relay 真正接入 `CloudCollabTab`。

### 3. 官网管理员与运营运维
* **管理台建设**：建立独立 `admin.wpmmcc.dev`（RBAC + TOTP MFA + 不可篡改审计日志），覆盖“待审模板自动安全扫描与人工上下架 → 用户与会员手动补偿 → 订单异常与原路退款联动 → Relay 带宽熔断监控 → Track-B 注册表签名发布与灰度”。

### 4. 多环境容器与多 Agent 规范协同
* **Agent 三层零摩擦落地**：解析 `registry/agent-adapters.json` 的 `desktop_paths` 与 `skills_dir`，在 Windows 正确展开 `%LOCALAPPDATA%` / `%APPDATA%`，一键连接时自动部署与清理 `SKILL.md`。
* **并行 Worktree 与容器端口隔离**：为每个 `worktree/<card_id>` 分配独立回环端口基址，防止多 Agent 并行启动容器服务发生端口冲突。

---

## 三、对标同类产品的定位与体验基线

| 对标赛道 | 竞品长板 | `wpmmcc-dev` 坚持的定位铁律 | 公测前必须补齐的体验基线 |
| --- | --- | --- | --- |
| **本地环境**<br>Mise / ServBay / Podman Desktop | 多服务启停可视化、实时日志与虚拟机引导 | 不造新包管理器，专注 `workspace.toml` 统一编排与硬件小白引导 | 容器 `Prepare/Up/Down/Logs` 面板、`.zip` 解压与 6 类配方差异化 |
| **AI 规范台**<br>Kiro / Cursor / OpenSpec | Spec→Tasks 可视化交互与上下文聚焦 | 不抢 Agent 饭碗，守住中立规则底座 + **11 个 L0–L2 MCP** 安全防火墙 | 可视 `Spec/Brief` 面板、白话决策收件箱、`SKILL.md` 自动部署 |
| **P2P 协同**<br>Tailscale / Syncthing / Linear | 零配置跨网打洞与丝滑验收流 | 免费端永久免登录 + 本地文件即真相 + E2EE P2P，$15/年不靠存储加价 | 桌面端一键云端项目配对与真实跨网 UDP/Relay 同步闭环 |
| **交付运维**<br>1Panel / Coolify / Dokploy | 生产部署一键化与监控运维 | 严守本地开发与交付边界，仅做 5 项体检与纯离线交付打包（零服务器连接、零 Webhook 触发） | 统一 L3 二次确认弹窗 + 一键导出与多平台 `DEPLOY.md` 离线导入清晰指引 |

---

## 四、面向公开测试上线（Public Beta）的四阶段迭代计划

### 阶段一：Beta-0 — 免费版“零报错开箱即用”攻坚（2~3 周）
1. **Sidecar 与深链基础设施**：`bundle.externalBin` 打包 `wpmmcc-dev` / `wpmmcc-dev-mcp`，启动自动落位 `bin_dir`（Windows `.exe` 适配）；注册 macOS `Info.plist` 与 Windows NSIS HKCU `wpmmcc://` / `wpmmcc-dev://` 协议；收紧桌面端 `csp`。
2. **核心桌面工作流补全**：补齐环境 `Prepare/Up/Down/Logs`、`Decision Inbox`、`Spec Propose` 可视化面板、全栈统一 `ConfirmL3Modal` 二次确认，并彻底清除 `/tmp/...` 路径硬编码。
3. **跨平台引擎与 Agent 完善**：纯 Rust `Deflate` + Zip-Slip 安全 `.zip` 解压；6 类 `ProjectProfile` 标准 `workspace.toml`；Worktree 独立端口基址分配；`agent-adapters` 自动同步 `SKILL.md` 与展开 `%LOCALAPPDATA%`；修复官方 Web/Monorepo 模板健康检查与 Windows `python3` 回退。

### 阶段二：Beta-1 — 商业化付费闭环与真实跨网 P2P 协同（3~4 周）
1. **生产 PostgreSQL 全量迁移**：将 `auth` / `billing` / `templates` / `collab` 全面落入 `sqlx` `PgPool` 事务存储，SQLite 降级为单机/CI 测试后端。
2. **真实支付收银台与账号闭环**：接入 Stripe Checkout 与支付宝/微信支付，完善邮箱验证、找回密码、设备 Session 管理、订单与电子收据页。
3. **云端模板与真实网络 P2P 打通**：修复 S3 绝对下载链接兼容、支持 `.tplpkg` 文件直传与服务端安全审计；Desktop 上线云端模板市场与基于 UDP STUN/Relay 的真实共享项目推拉同步。

### 阶段三：Beta-2 — 官网管理员后台、安全加固与生产基建（2~3 周）
1. **上线 `admin.wpmmcc.dev` 控制台**：RBAC + TOTP MFA + 操作审计日志、模板安全审核队列、用户/订单/退款联动、Relay 带宽监控与 Track-B 签名发布台。
2. **公网安全基线**：`cloud-api` 收紧 CORS 白名单、接入速率限制与 Cloudflare Turnstile/WAF；启用生产冷存 Minisign 密钥、Apple 公证与 Windows 代码签名证书。
3. **生产域名与可观测性**：正式部署 `wpmmcc.dev`、`api.wpmmcc.dev`、`mirrors.wpmmcc.dev`、`releases.wpmmcc.dev` 与多地边缘 Relay/STUN 节点，接入 Prometheus/Grafana 与自动 PG 备份演练。

### 阶段四：Beta-3 — 公开测试 Go/No-Go 门禁与灰度上线（1~2 周）
必须同时满足以下 **10 项一票否决门禁**：
1. Win11 / macOS / Ubuntu 干净真机双击安装无未签名拦截、无缺失二进制或 DLL；
2. 免费版全程离线/免登录跑通“体检 → 安装运行时 → 建项目 → 容器启停 → Agent 接入 → 交付打包”；
3. MCP 工具严守 0 个 L3 高危工具，Desktop 全部 L3 操作具备人类二次确认；
4. `cloud-api` 全量运行于生产 PostgreSQL + S3/R2 对象存储；
5. 真实小额支付 → 权益秒级生效 → 退款 → 权限回收全链路账实 100% 一致；
6. 双对称 NAT 真实网络下自动回落 Relay 完成同步且计量准确；
7. 恶意 `.tplpkg`（路径穿越/私钥/超大体积）上传被自动拦截并可秒级下架；
8. 管理后台全部运营操作留存不可篡改审计日志；
9. 服务条款、隐私政策、退款规则、模板规范及第三方开源许可清单（`cargo deny` 生成）官网公示完备（国内加速节点完成 ICP 备案）；
10. 桌面端一键导出脱敏诊断包与社区反馈/工单闭环就绪。

---

## 五、Beta-0 ~ Beta-3 工程交付进度与成熟度核对表

> 说明：以下工程项的本地自动化与对抗验证状态统一标注为 **`本地 Mock 与对抗回归已验证`**；凡涉及外部商户、公网对称 NAT、生产云基础设施与 6 平台干净真机签名的项，均单独列明晋级 **`干净真机已验证`** / **`生产实测已验证`** 的剩余门槛。

| 阶段 | 代码与工程交付项 | 主要落位文件 | 当前成熟度等级 | 晋级 `干净真机` / `生产实测` 剩余工作 |
| --- | --- | --- | :---: | --- |
| **Beta-0** | Tauri Sidecar 自动托管、`Info.plist`/`hooks.nsh` DeepLink、CSP 收紧、6 平台原生 Runner（`windows-latest`、`windows-11-arm`、`macos-15-intel`、`macos-latest`、`ubuntu-22.04`、`ubuntu-24.04-arm`）`PLAT-01..PLAT-07` 与安装包/卸载生命周期自动化验证 | `apps/desktop/src-tauri/`, `crates/core-bus/src/profile.rs`, `scripts/{stage-sidecars.py,verify-6platform-runner.py}`, `.github/workflows/{ci-fast,nightly-e2e-l4-l5-l6,release-6platform}.yml` | **`本地 Mock 与对抗回归已验证`**（6 平台原生 Runner 自动化流水线已补齐） | **仅剩外部生产前提**：注入 Apple 公证 / Azure Trusted Signing / Minisign 生产证书密钥并完成签名安装包真机终审 |
| **Beta-0** | 环境容器 `Prepare/Up/Down/Logs`、`Decision` 决策收件箱、`Spec` 可视编辑器、全栈 `ConfirmL3Modal`；**R-01 安全加固**：彻底移除 CLI PTY `y/N` 旁路，统一经 Desktop UI Bridge（`/api/ui/l3-pending` 脱敏队列 → `/api/ui/approve-l3-request` 签发一次性 `--ui-ticket`）审批；零 `/tmp` 路径 | `crates/protocol/`, `crates/core-bus/`, `crates/app-cli/`, `crates/env-providers/`, `apps/desktop/src-tauri/`, `apps/desktop/src/components/` | **`本地 Mock 与对抗回归已验证`** | 干净真机签名版 UI 交互与多引擎容器冷启动签核 |
| **Beta-0** | 纯 Rust `.zip` 安全解压、强制每平台 64 位 SHA256 与 **`installed-receipt.json` 凭据验签 + 断流保留 `.part` HTTP 206 续传（R-06/R-07）**、声明式 `[services.runtimes]` 优先走托管 `uv` 且无 `uv`/`mise` 与错版本宿主 Python 显式失败报 `ENV_UNAVAILABLE`（**R-17/R-17-UNMATCHED-NO-UV/P3**）、OCI Compose 缺 `podman`/`docker` CLI 显式报 `ENV_UNAVAILABLE`（**P0 #10**）、MCP `env_control(exec)` 命令白名单与危险内联代码拦截（**P0 #5**）、`manage_issues(claim)` 多 Agent 认领锁（**P0 #8**）、Worktree 端口隔离、`SKILL.md` 与 `%LOCALAPPDATA%` 同步 | `crates/runtime-mgr/`, `registry/mirrors.json`, `crates/delivery/`, `crates/agent-adapters/`, `crates/pm-engine/`, `crates/env-providers/`, `crates/core-bus/`, `crates/app-mcp/` | **`本地 Mock 与对抗回归已验证`** | 真实国内/海外公网镜像 CDN 实测下载与断点续传；真机外部 Agent 客户端冷接入实测 |
| **Beta-1** | **`0001`~`0006` PostgreSQL 迁移（含 `billing_refund_events`、存量回填 `mgr_legacy_*`/`bat_legacy_*` 关联 `order_id` 并支持存量订单退款回收、存量支付宝/微信 `CNY` 币种与收据描述修复，R-10/R-13）**、`pg_advisory_xact_lock` 并发事务锁、**USD/CNY 分币种计价与分账概览（R-13/S-01/S-02）**、支付宝原生 `text/plain` `"success"` ACK（**R-14**）、三通道部分退款累计及 Stripe `charge.refunded` + `refund.updated` 混合防双计（**R-11/R-11-MIXED/S-04**）、微信平台证书 `Wechatpay-Serial` 强制核验、未配置渠道 `checkout`/退款均 `502` 拒绝（**R-12/P0 #2**）、严格 Stripe `payment_intents/search` + 分页反查（**R-15/R-15-STRICT-STRIPE**）、不可逆已退款状态机（**R-16/S-03**）、**GDPR/PIPL 账号数据导出 `/v1/account/export` 与自助注销匿名化 `/v1/account/delete`（P0 #12）** | `apps/cloud-api/migrations/0005_currency_partial_refund_and_backfill.sql`, `apps/cloud-api/migrations/0006_legacy_order_links_currency_and_gdpr.sql`, `apps/cloud-api/src/{pg_store.rs,db.rs,auth.rs,billing.rs,payment_providers.rs,admin.rs}`, `apps/web-portal/src/components/{AccountPanel,BillingPanel,AdminConsolePanel}.tsx` | **`本地 Mock 与对抗回归已验证`**（`verify-fix-review-r01-17.py` + `run-postgres-prod-e2e.py` SQLite + PG 16 全覆盖） | **仅剩外部生产前提**：挂载生产 PostgreSQL 16 实例与真实 Stripe / 支付宝 / 微信商户凭据，执行小额实付与原路退款对账 |
| **Beta-1** | 桌面端云端模板直装（**P0 #4 Ed25519 签名 + SHA-256 + TOFU 公钥钉扎防篡改**）与**自研纯 Rust Ed25519 + ChaCha20-Poly1305 E2EE + TCP/UDP/Relay 分片同步**（非 `iroh`）：**R-02/S-05** 全成员基线一致才走增量且缺基线报 `SYNC_BASELINE_MISMATCH`、**R-03/R-08/R-09** `0.0.0.0` 非回环 LAN 直连 + ACK 前 Ed25519/AEAD 验签 + 拉取校验云端成员公钥、**R-04/R-04-FRESH/ISS-09-CONCURRENT** Relay SQLite 持久化、全新空库按票据 `issued_used_bytes` 防多票据超额与并发 poll 防双计、**R-05** `p2p-staging/` 显式 `transfer_id` 续传 | `crates/{protocol,core-bus,p2p-sync,app-cli}/`, `apps/cloud-api/src/templates.rs`, `apps/relay-server/src/{store.rs,metering.rs,lib.rs}`, `apps/desktop/src/components/{WorkspaceSafetyTab,CloudCollabTab}.tsx` | **`本地 Mock 与对抗回归已验证`** | 公网跨双对称 NAT 真实网络 P2P 打洞 / Relay 自动回落与多成员长稳压测 |
| **Beta-2** | 恶意 `.tplpkg` 二进制安全扫描、下架模板禁止作者绕过重传 + 管理员 `unsuspend`、`admin.rs` RBAC/TOTP 审计后台、**P0 #1/#2/#3 安全闭环**（无邮件服务拒绝密码重置 `503` 零令牌回显、空 `WPMMCC_ADMIN_SECRET` 拒绝 `401`、`WPMMCC_ENV=production` 拒绝开发默认密钥启动）、官网 Admin Console（USD/CNY 分账 KPI）、CORS 白名单、限流防刷、`/metrics` 与 `relay_usage_outbox` / 项目命名空间隔离（ISS-15/16/17） | `apps/cloud-api/src/{template_scan.rs,templates.rs,admin.rs,auth.rs,lib.rs,security.rs}`, `apps/relay-server/src/{store.rs,metering.rs}`, `apps/web-portal/src/components/AdminConsolePanel.tsx` | **`本地 Mock 与对抗回归已验证`** | 上线公网 `admin.wpmmcc.dev` + Cloudflare WAF/Turnstile + 线上 Prometheus/Grafana 告警实测 |
| **Beta-2/3** | 生产容器与 5 域名 Caddy/Prometheus/Grafana 编排、PG 备份与 **12 表 + 行级/外键零孤儿 + `MIN_USERS` 恢复演练脚本（P0 #17）**、CI 严格 `--frozen-lockfile` 与 `cargo deny check advisories licenses bans sources` 供应链门禁（**P0 #18**）、法务合规 UI、`THIRD_PARTY_LICENSES.md`、`public-beta-go-nogo.py`（ISS-18 诚实三段式审计 + 注册 `verify-fix-review-r01-17.py` & `verify-6platform-runner.py`，绝不单独签发公测 `GO`） | `deploy/`, `deny.toml`, `.github/workflows/{ci-fast,nightly-e2e-l4-l5-l6,release-6platform}.yml`, `scripts/{backup-postgres.sh,restore-drill.sh,generate-third-party-licenses.py,public-beta-go-nogo.py,verify-fix-review-r01-17.py,verify-6platform-runner.py}`, `apps/web-portal/src/components/LegalComplianceModal.tsx` | **`本地 Mock 与对抗回归已验证`**（静态工程资产 `10/10 PASS`；公测裁决 `PENDING_DYNAMIC_AND_PROD_GATES`） | 生产域名 DNS/TLS、Cloudflare R2/S3、定时 PG 恢复演练、国内镜像节点 ICP 备案上线，并归档全套 T4/T5 实测签核记录 |

---

## 六、2026-12-05 架构与指标基线演进补充（对应 `ARCH-16` / `ARCH-17`）

* **最新基线口径（已同步前文统计）**：当前官方内置模板为 **45 套**（6 类画像，含 `recipe-parser` 对 `"compose"` / `"podman-compose"` 兼容解析）；`MCP_CONTRACT_VERSION = "2.1"` 严格为 **11 个 L0–L2 工具、0 个 L3 工具**；桌面端 `i18n.tsx` 为 ZH/EN 1:1 校验（AST 门禁零硬编码中文）；协议总描述符 **131 条**（含 T06 `template.demo.*`）；容器底座已统一收敛为 **标准 Docker Engine + Docker Compose v2** 配合 35 项《能力镜像目录》与智能容器合成引擎（[16](./architecture/16-unified-docker-and-smart-image-rules.md)）。
* **W6–W8 代码实施状态（2026-12-05 合入并通过本地单测与构筑验证）**：依据 [17](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)，已完成 W6 启动五绿灯自检 (`hw.setup_check`) 与 C 盘 `<20 GiB` 提示、W7 `MachineView` 4-SubTab 隔离 + `container.images.{list,prune}` 悬空层清理 + `EnvironmentView` 拓扑与智能重装配、W8 协同零明文 `p2p.env_check` + 三分组 Diff + 看板 Agent 指纹复制及 `get_project_brief.docker_readiness`；W9 六平台真机实测与生产云基础设施签核继续归入外部发布门槛（`public_beta_verdict = PENDING_DYNAMIC_AND_PROD_GATES`）。
