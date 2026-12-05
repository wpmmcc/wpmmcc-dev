# 文档 10：六平台测试体系、发布运维、自举验证与实施路线图

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-10`（对应文件名 `10-qa-sre-dogfooding-and-roadmap.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [06-agent-integration-skills-and-plugins.md](./06-agent-integration-skills-and-plugins.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md) |
| **下游关联文档** | [11-public-beta-readiness-and-iteration-plan.md](./11-public-beta-readiness-and-iteration-plan.md) |
| **对应工程模块** | `.github/workflows/`, `tests/`, 全仓发布与自举体系 |

---

## 一、QA 视角：六层自动化质量防线

吸取早期原型仅靠少量手工脚本、缺乏跨平台安装包与权限穿透验证的教训，新项目从 Phase 0 立起 **6 层自动化测试金字塔**：

| 测试层级 | 核心验证对象与断言门禁 | 运行时机 |
|---|---|---|
| **L1：契约一致性与合规** | `cargo-deny` 校验零 GPL/AGPL 核心依赖；校验 `protocol` → `tauri-specta` (`bindings.ts`)、CLI `--json`、`rmcp` Schema 无漂移；校验前端 i18n 双语键全覆盖 | 每次 PR（< 3 分钟） |
| **L2：安全与权限渗透** | 遍历所有 **L3 高危指令**，断言在 `wpmmcc-dev-mcp` 工具表绝对不存在，且非交互 CLI 必定返回 `AUTH_HUMAN_APPROVAL_REQUIRED`；测试路径穿越、软链接逃逸、密钥脱敏、P2P 远程执行未授权拦截 | 每次 PR |
| **L3：Mock Agent 与多并发闭环** | 模拟多 Agent 并发调用：`立项澄清 → 冻结 → 提测软告警 → Issue 抢锁 → 活模板升级不覆盖用户代码 → 1 万条 ACL 权限鉴权压测` | 每次 PR |
| **L4：真实多引擎环境 E2E** | GitHub Runner 实测 Docker Compose / Mise / uv / Caddy / Axum 反代抓错探针的真实拉起、健康检查与内存释放（`recipe-parser` 保留 `podman-compose` 别名兼容） | 每日夜间 & 发版前 |
| **L5：P2P 弱网与计费精度压测** | 模拟对称 NAT 强迫切入 `app-relay`，实测 **10 Mbps 令牌桶限速误差**、断点续传、以及 **字节计量与账本扣减误差 `< 1%`** | 每次云端/中转发版前 |
| **L6：六平台装卸更新全生命周期** | 在 6 目标平台实测：**静默安装 → `--smoke-test` → 本地 Mock Server 离线模拟 `v0.1→v0.2` 公钥验签热更新 → 卸载并断言用户项目目录 100% 未被删** | 每次发版必跑硬门禁 |

### 五级验证成熟度分级标准（5-Tier Maturity Taxonomy）

为杜绝“静态资产扫描通过被误读为公测可上线”的口径混淆，全仓 QA 与发布评审统一执行以下五级成熟度标签：

| 等级 | 成熟度标签 | 准入定义与证据要求 | 当前代表性资产/套件 |
| :---: | --- | --- | --- |
| **T1** | **`设计`** | 完成架构、契约与威胁模型文档，尚未落地可运行代码 | 二期/三期部分规划项 |
| **T2** | **`可调用原型`** | 核心代码可编译、单测通过，但未完成跨进程闭环验证 | 早期模块骨架 |
| **T3** | **`本地 Mock 与对抗回归已验证`** | 通过本地真实多进程栈、协议级外部 API Mock、PostgreSQL 16 容器、`ISS-01..23` 与 `R-01..R-17` / `S-01..S-10` 对抗回归脚本及全 6 平台自动化 Runner 验证套件（`scripts/verify-fix-review-r01-17.py`、`scripts/verify-6platform-runner.py`、`scripts/verify-iss-01-23.py`、`run-external-api-mock-e2e.py`、`run-local-mock-e2e.py`、`run-postgres-prod-e2e.py`、`run-mcp-full-e2e.py`、`run-native-window-e2e.py`、`run-web-portal-browser-e2e.py`、`verify-all-profile-containers.py`） | 当前核心工程与安全加固基线 |
| **T4** | **`干净真机已验证`** | 在 6 平台原生 GitHub Runner（`windows-latest`、`windows-11-arm`、`macos-15-intel`、`macos-latest`、`ubuntu-22.04`、`ubuntu-24.04-arm`）已实现自动化 `PLAT-01..PLAT-07` 与原生安装包/卸载生命周期验证（NSIS `/S` + HKCU 深链、`.deb` `dpkg -i/-r`、`.app` `Info.plist`/`lipo`）；**仅剩外部生产前提**：注入 Apple Developer Notarization 与 Azure Trusted Signing 正式证书并完成真机签名公证签核 | 自动化 6 平台 Runner 已就绪；正式签名证书待注入 |
| **T5** | **`生产实测已验证`** | **仅剩外部生产前提**：在真实生产域名、PostgreSQL + R2/S3 + WAF/ICP、真实商户凭据（Stripe/Alipay RSA2/WeChat Pay v3）小额实付/部分退款/全额退款及公网双对称 NAT 跨网 P2P/Relay 环境中完成终审实测 | 公开测试与商业 GA 终审门槛 |

> **诚实门禁铁律（ISS-18）**：`scripts/public-beta-go-nogo.py` 定位为**工程资产与静态合规审计工具**（支持 `--evidence` 导入带时间戳和 commit 哈希的动态执行记录），绝不从静态文件检查单独签发公开测试 `GO` 结论；所有 T4/T5 生产阻断项必须独立签署后方可发布。

---

## 二、SRE 与发布运维：六平台构建、签名与双轨更新

### 1. 六平台 CI 构建与防坑矩阵

| 目标平台 | 编译构建与原生 Runner 自动化验证基线 | 安装包生命周期自动化验证与外部签名策略 | 专属防坑底线 |
|---|---|---|---|
| `win-x64` / `win-arm64` | 原生 `windows-latest` + `windows-11-arm` Runner + `rustls`；全量执行 `scripts/verify-6platform-runner.py`（`PLAT-01..PLAT-07`） | 自动验证 NSIS `*-setup.exe` 静默 `/S` 安装 → sidecar 与 `HKCU:\Software\Classes\wpmmcc` 校验 → `--smoke-test` → `/S` 卸载保留用户目录；正式发布叠加 **Azure Trusted Signing** 签名（外部证书前提） | 启动检测 WebView2 与 C 盘余量；处理带空格路径（`Program Files`）、`.cmd/.bat` 与 LF 规范化 |
| `darwin-x64` / `darwin-arm64` | 原生 `macos-15-intel` + `macos-latest` Runner；全量执行 `scripts/verify-6platform-runner.py` 与原生 WKWebView 烟雾测试 | 自动验证 `.app` `Info.plist` `wpmmcc` 深链、内嵌 sidecar、`lipo -info` 架构匹配与 `--smoke-test` 保留用户目录；正式发布叠加 **Apple Developer 签名 + Notarization 公证**（外部证书前提） | 桌面图标双击启动时自动从登录 Shell 提取真实 `PATH` 与代理 |
| `linux-x64` / `linux-arm64` | 原生 `ubuntu-22.04`（`x86_64` 低 glibc）+ `ubuntu-24.04-arm`（`aarch64`）Runner；全量执行 `scripts/verify-6platform-runner.py`，`ci-fast`/`nightly` 叠加 `postgres:16-alpine` 运行 `verify-fix-review-r01-17.py` 与 `verify-iss-01-23.py` | 自动验证 `.deb` `sudo dpkg -i` 安装 → sidecar 校验 → `--smoke-test` → `sudo dpkg -r` 卸载保留用户目录；主推 `.AppImage` + `.deb` | 入口自动探测 NVIDIA / Wayland 并设置 `WEBKIT_DISABLE_DMABUF_RENDERER=1` 防白屏；Ubuntu `usrmerge` 下采用封闭 `sh-only-path` 隔离（`P3`） |

### 2. 双轨热更新与灰度止损机制
* **轨道 A（核心本体）**：`tauri-plugin-updater` + **Ed25519 公钥强验签** + GitHub Releases 与国内高速镜像双源回退；支持按客户端版本哈希分批灰度放量（`5% → 20% → 100%`）与分钟级撤回止损。
* **轨道 B（易变资产）**：`mirrors.json`、`agent-adapters.json` 与官方免费模板列表全部采用带签名 JSON 在应用内异步热更新，国内外某个镜像源故障时 10 分钟内全网无感切换。

### 3. 三层可观测性与隐私安全诊断
* 桌面端按体积滚动写入脱敏本地日志（`~/.wpmmcc-dev/logs/`）；
* 免费版默认不强制上传任何遥测（匿名崩溃上报提供明确可选开关）；
* 设置页提供 **「一键导出脱敏诊断包」**（自动打包 `hw-advisor` 硬件画像、多引擎状态、最近报错日志，强制剥离 `.env`、Token 与业务源码），大幅降低售后与社区排障成本。

---

## 三、自举压力测试（Dogfooding）：用 `wpmmcc-dev` 开发 `wpmmcc-dev` 自身

本项目在结构上就是一台极佳的复杂度试金石（同时包含 `Tauri 2 桌面端`、`Next.js/React 官网`、`Rust Axum 云端 API`、`app-relay 中转服务` 与 `PostgreSQL + Redis`）。为确保从 Phase 1 晚期起即可开启**用 `wpmmcc-dev` 协助管理自身开发**，以下 **7 项自举级硬需求**已作为基线融入架构（分别回溯落位在 DOC-02/03/05/07/08/10）：

1. **`--profile dev` 实例完全隔离**（DOC-02）：调试新版本桌面端时自动启用独立 `~/.wpmmcc-dev-dev/` 目录、独立守护进程句柄与单实例锁，避免新旧版自己撞死自己。
2. **复合多服务 `services[]` 编排**（DOC-03）：`workspace.toml` 原生支持在同一个项目内同时管理官网、云端 API、中转节点、PG 与 Redis。
3. **多服务测试预览切换 Tab**（DOC-07）：测试台支持在多个本地预览端口与服务日志之间一键切换，探针自动关联对应后端日志。
4. **智能首错优先构建日志压缩**（DOC-05）：`cargo check` / `pnpm build` 报错时优先保留第一条真正根因错误块，避免海量编译输出撑爆 Agent 上下文。
5. **多套本地 `.env` Profile 切换**（DOC-09）：支持开发者在本地沙箱密钥与联调密钥之间安全切换与回退。
6. **跨 Win/Mac P2P 同步强制 LF 规范化**（DOC-08）：保障不同操作系统团队成员拉取同步本项目自身代码时不产生跨端构建噪声。
7. **二期多 Agent Git Worktree 预留**（DOC-02 / DOC-06）：前期用卡片认领锁防撞，为二期基于 `gitoxide` 按任务自动开独立 Worktree 留好扩展接口。

---

## 四、分阶段工程实施路线图（Roadmap）

```mermaid
flowchart LR
    P0["Phase 0 (1-2周)\n底座 · 六平台 CI · 自举隔离"]
    P1["Phase 1 (免费 MVP)\n硬件协助 · Web/脚本/AI · CLI/MCP/UI · 交付导出"]
    P2["Phase 2 (商业闭环)\n官网登录 · $15会员 · 万级模板ACL · P2P与10Mbps计量中转"]
    P3["Phase 3 (全生态扩展)\nApp与硬件引擎 · 远端协作双向同步 · Worktree真并行"]

    P0 --> P1 --> P2 --> P3
```

| 阶段 | 核心交付里程碑 (Definition of Done) |
|---|---|
| **Phase 0：底座与门禁先行** | 初始化全新 Monorepo；跑通 `protocol -> core-bus -> app-cli + app-mcp(rmcp) + Tauri 2 (tauri-specta)` 四端薄壳与 `--profile` 隔离；立起 `cargo-deny` 许可证门禁、L3 越权门禁及 **6 平台** GitHub Actions 打包框架 |
| **Phase 1：免费版 MVP（免登录上线）** | 完成 `hw-advisor`（含 GPU/WSL2/C 盘搬家）、`Docker Compose + Mise + uv + Caddy + Ollama` 组合编排（2026-12-05 Q20 已从早期 Podman 默认草案收敛为单一 Docker 底座）、`mirrors.json` 四层加速；上线零内置 LLM 共创、软规范看板、Axum 反代 Web 抓错 & `run.json` 表单、国内外 10+ Agent 一键配置、标准离线交付包与多平台 `DEPLOY.md` 指引；**开启内部自举开发** |
| **Phase 2：商业化与共享协同闭环** | 上线官网与 `$15/年` 会员 + `$3/1TB` 支付（Stripe + 支付宝 RSA2 + 微信支付 v3 RSA2048/AEAD）、`100 模板` 发布与活模板升级、万级指定用户 ACL（CSV/兑换码/Webhook）+ CDN 签名分发；上线**自研纯 Rust Ed25519 + ChaCha20-Poly1305 E2EE + TCP/UDP 直连与自建 `app-relay` 分片中继协议**（当前实现未采用第三方 `iroh` 栈，支持 `100 共享项目 × 5 人`、远程协助 L3 现场授权、拉取同步回传与 `relay_usage_outbox` 10Mbps/1TB 持久化计量） |
| **Phase 3：全领域与开放生态** | 接入二期 `app`（FVM/Android/桌面打包）与三期 `hardware`（PlatformIO/Arduino CLI/`serialport` 串口测试台）；开放 GitHub/Gitee/Forgejo/Plane 双向同步适配器与多 Agent 并行 Git Worktree |

> **[2026-12-05 演进补充 · 架构 16/17]**：
> 1. **测试与协议基线同步**：当前协议总描述符 **103 条**（MCP 保持 **11 工具 / 0 L3**）、桌面端 i18n 为 **1273 键**严格对称、`registry/mirrors.json` 受管工具 **9 项**（含 `docker` / `docker-compose` / `colima`，`public-beta-go-nogo` 验证 `managed_tools=7` 与 `39` 条每平台 SHA256），新增 `registry/capability-catalog.json`（35 原子）与 `crates/pm-engine/src/smart_container.rs`（24 套预设）规则单测回归。
> 2. **后续 W6–W9 测试调整**：针对即将开展的安装首检与 C 盘分流（W6）、`MachineView` 4-SubTab 与镜像缓存清理 UI（W7）、独立合作 `p2p.env_check`（W8）及六平台真机 Docker/WSL2/GPU 全链覆盖（W9），详细用例与脚本调整见 [17-installer-layout-collab-analysis-and-iteration-plan.md §七](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md#七后续迭代改进计划w6w9与对应测试--ci-调整记录)。
