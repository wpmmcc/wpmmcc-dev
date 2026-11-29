# 文档 10：六平台测试体系、发布运维、自举验证与实施路线图

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-10`（对应文件名 `10-qa-sre-dogfooding-and-roadmap.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [06-agent-integration-skills-and-plugins.md](./06-agent-integration-skills-and-plugins.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md) |
| **下游关联文档** | 无（验证闭环终点，反向校验全套文档与发版质量） |
| **对应工程模块** | `.github/workflows/`, `tests/`, 全仓发布与自举体系 |

---

## 一、QA 视角：六层自动化质量防线

吸取早期原型仅靠少量手工脚本、缺乏跨平台安装包与权限穿透验证的教训，新项目从 Phase 0 立起 **6 层自动化测试金字塔**：

| 测试层级 | 核心验证对象与断言门禁 | 运行时机 |
|---|---|---|
| **L1：契约一致性与合规** | `cargo-deny` 校验零 GPL/AGPL 核心依赖；校验 `protocol` → `tauri-specta` (`bindings.ts`)、CLI `--json`、`rmcp` Schema 无漂移；校验前端 i18n 双语键全覆盖 | 每次 PR（< 3 分钟） |
| **L2：安全与权限渗透** | 遍历所有 **L3 高危指令**，断言在 `wpmmcc-dev-mcp` 工具表绝对不存在，且非交互 CLI 必定返回 `AUTH_HUMAN_APPROVAL_REQUIRED`；测试路径穿越、软链接逃逸、密钥脱敏、P2P 远程执行未授权拦截 | 每次 PR |
| **L3：Mock Agent 与多并发闭环** | 模拟多 Agent 并发调用：`立项澄清 → 冻结 → 提测软告警 → Issue 抢锁 → 活模板升级不覆盖用户代码 → 1 万条 ACL 权限鉴权压测` | 每次 PR |
| **L4：真实多引擎环境 E2E** | GitHub Runner 实测 Podman / Mise / uv / Caddy / Axum 反代抓错探针的真实拉起、健康检查与内存释放 | 每日夜间 & 发版前 |
| **L5：P2P 弱网与计费精度压测** | 模拟对称 NAT 强迫切入 `app-relay`，实测 **10 Mbps 令牌桶限速误差**、断点续传、以及 **字节计量与账本扣减误差 `< 1%`** | 每次云端/中转发版前 |
| **L6：六平台装卸更新全生命周期** | 在 6 目标平台实测：**静默安装 → `--smoke-test` → 本地 Mock Server 离线模拟 `v0.1→v0.2` 公钥验签热更新 → 卸载并断言用户项目目录 100% 未被删** | 每次发版必跑硬门禁 |

---

## 二、SRE 与发布运维：六平台构建、签名与双轨更新

### 1. 六平台 CI 构建与防坑矩阵

| 目标平台 | 编译构建基线 | 安装包与签名公证策略 | 专属防坑底线 |
|---|---|---|---|
| `win-x64` / `win-arm64` | `windows-latest` Runner + `rustls` | NSIS 每用户安装包（免 UAC）+ **代码签名（Azure Trusted Signing）**防 SmartScreen 拦小白 | 启动检测 WebView2 与 C 盘余量；处理长路径与 LF 规范化 |
| `darwin-x64` / `darwin-arm64` | `macos-latest` 双架构构建 | Apple Developer 签名 + **Notarization 公证**（`.dmg` / `.app`） | 桌面图标双击启动时自动从登录 Shell 提取真实 `PATH` 与代理 |
| `linux-x64` / `linux-arm64` | 固定较老 LTS（`ubuntu-22.04` / ARM64 Runner）保证低 glibc 兼容 | 主推 `.AppImage` + `.deb` | 入口自动探测 NVIDIA / Wayland 并设置 `WEBKIT_DISABLE_DMABUF_RENDERER=1` 防白屏 |

### 2. 双轨热更新与灰度止损机制
* **轨道 A（核心本体）**：`tauri-plugin-updater` + **Ed25519 公钥强验签** + GitHub Releases 与国内高速镜像双源回退；支持按客户端版本哈希分批灰度放量（`5% → 20% → 100%`）与分钟级撤回止损。
* **轨道 B（易变资产）**：`mirrors.json`、`agent-adapters.json`、官方免费模板列表、`deploy-triggers` 配方全部采用带签名 JSON 在应用内异步热更新，国内外某个镜像源故障时 10 分钟内全网无感切换。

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
| **Phase 1：免费版 MVP（免登录上线）** | 完成 `hw-advisor`（含 GPU/WSL2/C 盘搬家）、`Podman + Mise + uv + Pixi + Caddy + Ollama` 组合编排、`mirrors.json` 四层加速；上线零内置 LLM 共创、软规范看板、Axum 反代 Web 抓错 & `run.json` 表单、国内外 10+ Agent 一键配置、标准交付包与外部面板触发器；**开启内部自举开发** |
| **Phase 2：商业化与共享协同闭环** | 上线官网与 `$15/年` 会员 + `$3/1TB` 支付、`100 模板` 发布与活模板升级、万级指定用户 ACL（CSV/兑换码/Webhook）+ CDN 签名分发；上线 `iroh` P2P 协同（`100 共享项目 × 5 人`，远程协助 L3 现场授权 + 拉取同步回传）与全球自建 `app-relay` 10Mbps/1TB 计量集群 |
| **Phase 3：全领域与开放生态** | 接入二期 `app`（FVM/Android/桌面打包）与三期 `hardware`（PlatformIO/Arduino CLI/`serialport` 串口测试台）；开放 GitHub/Gitee/Forgejo/Plane 双向同步适配器与多 Agent 并行 Git Worktree |
