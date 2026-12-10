# 11 全仓测试矩阵、发布门禁与实测基线

## 1 定位与边界

本章节汇总 `wpmmcc-dev` 在 **2026-12-07 全量实测基线** 下可直接复现的自动化测试、静态发布门禁与对抗性 E2E 脚本资产，明确区分**本地可自动化验证的能力边界**与**需外部生产基础设施才能签署的公测放行阻塞项**（由 [../../scripts/public-beta-go-nogo.py](../../scripts/public-beta-go-nogo.py) 显式划分）。

---

## 2 架构与代码位置（实测总览指标 · 2026-12-07）

> **Q08 · 活计数摘要：** 优先阅读 CI/本地生成的
> [generated/test-matrix-summary.md](./generated/test-matrix-summary.md)
>（同目录 [test-matrix-summary.json](./generated/test-matrix-summary.json)）。
> 生成命令：`python3 scripts/generate-test-matrix-summary.py <cargo-or-ci-log…>`。
> 若该文件尚不存在，下表手抄数字仅为 **2026-12-07 历史基线**，勿当作最新结果。
>
> **诚实声明：** 本章手抄行数 ≠ 当前 CI 绿灯证明。CI Fast 另含
> `verify-core-product-gaps-e2e.py`、`verify-official-skills-quality.py`、
> `run-product-qa-flow-ci.sh`（suite `ci-smoke`）、portal honesty triad 断言；
> 生产签名/真实支付/公网 NAT 仍属门禁外项，不得用本矩阵冒充已放行。

| 测试层级 | 执行命令 / 入口 | 实测通过结果（2026-12-07） |
|---|---|---|
| **Rust 工作区全量单测** | `cargo test --workspace` | **568 passed / 0 failed**（17 个 crate/app 测试目标全部通过） |
| **桌面端前端单测** | `pnpm --filter wpmmcc-desktop test` | **63 passed / 0 failed**（11 个 `.test.mjs` 测试集） |
| **Web Portal 前端单测** | `pnpm --filter wpmmcc-web-portal test` | **25 passed / 0 failed**（`api.test.mjs`） |
| **工程资产与静态红线门禁** | `python3 scripts/public-beta-go-nogo.py` | **10/10 静态门禁通过（PASS）** |
| **第三方开源许可合规检查** | `python3 scripts/generate-third-party-licenses.py --check` | **crates=734 · openssl=0 · banned_licenses=0** |
| **外部 API 协议 Mock E2E** | `python3 scripts/run-external-api-mock-e2e.py` | **32/32 通过**（覆盖 8 类外部对接及防重放/防篡改负例） |
| **远程 Secret Broker E2E** | `python3 scripts/run-remote-agent-broker-e2e.py` | **7/7 通过**（覆盖 Vault 代持、1Panel/宝塔分类、Staging 租约与 Prod 拦截） |

---

## 3 功能清单（按仓内模块与领域精细拆分）

### 3.1 Rust Workspace 单元测试明细（总计 568 passed）

| Crate / App | 通过用例数 | 核心验证域 |
|---|---|---|
| `core-bus` | **93** | 单 Owner 总线仲裁、128 指令路由、L3 HMAC 单次票据、`agent_runs` 归因、Staging 租约、诊断脱敏 |
| `cloud-api` | **88** | 认证/TOTP MFA、成员权益配额、模板云端审核、商业账单与防重放签名 |
| `pm-engine` | **85 + 1** (`template_lineage_tests`) | 项目初始化/GitHub 软扫描、FTS5 索引、CAS 检查点、Worktree、45 官方模板、`.tplpkg` 活体升级、Smart Container 规则 |
| `env-providers` | **67** | Docker/Compose v2、Residency 预算并发、Compose 清理、9 Provider 生命态、进程托管、Ollama |
| `delivery` | **35** | 发版前 5 重 Preflight 预检、`init-env.sh(0o755)`、多工程隔离与 `DEPLOY.md` 渲染 |
| `runtime-mgr` | **33** | 2 秒镜像赛马、EWMA 熔断器、HTTP `206`/`416` 断点续传+SHA256、Zip-Slip、Track-B 签名清单、CUDA/GGUF 解析 |
| `p2p-sync` | **29** | Ed25519 身份、ChaCha20-Poly1305 分片密文、`.syncignore`、LF 归一化、Live Assist 分级门控 |
| `desktop_lib` (`apps/desktop`) | **25** | Tauri IPC 桥接、`ui-bridge` 认证、安全边界与打包模式裁剪 |
| `agent-adapters` | **22** | 16 适配器的 JSON/JSONC/TOML 无损读写、5 份备份轮转、符号链接深度拦截 |
| `relay-server` | **19 + 1** | 加密中继房间、配额字节计量、限流与服务端鉴权校验 |
| `preview-proxy` | **19** | HTTP/WS 代理透传、16 MiB 上限、`__wpmmccProbe` 注入及 100 条遥测捕获 |
| `protocol` | **11** | 128 指令描述符自洽性、Schema 导出、8×33 模板分类校验、`ValidationBundle` 规范字节序列化 |
| `app-mcp` | **11** | 严格 11 工具+0 L3 断言、`session_project_id` 防跨会话劫持、`expected_revision` 检查 |
| `hw-advisor` | **10** | 主机硬件采样、Docker VM 配额推荐、WSL/存储/磁盘检查 |
| `remote-deploy` | **8** | Kahn DAG 环检验、Mesh 优先互联解析、Staging/Prod 方案配置及 Mock 面板连接器 |
| `app-cli` | **7** | CLI 参数解析、`--ui-ticket`/`--ui-nonce` 与远端命令路由 |
| `recipe-parser` | **4** | `workspace.toml` / `run.json` 解析及 9 家族别名归一化、路径越界阻止 |

### 3.2 前端单元测试明细（`apps/desktop` 63 + `apps/web-portal` 25）

| 前端项目 | 测试文件 | 用例数 | 覆盖重点 |
|---|---|---|---|
| `apps/desktop` | `workspaceSafetyTab.test.mjs` | **16** | L3 待审队列、Keyring 密钥键名展示与审计安全操作 |
| | `testingTab.test.mjs` | **10** | `ChecklistItem` 勾选状态同步、`test.submit` / `board.complete` 控制流 |
| | `wave3Integration.test.mjs` | **7** | 跨 Tab 状态联调、Bridge 分发集成 |
| | `shellNavigation.test.mjs` | **6** | 5 全局视图 + 8 项目导航视图（`GLOBAL_VIEWS` / `PROJECT_VIEWS`）跳转约束 |
| | `deliveryCommands.test.mjs` | **5** | 离线多面板引导命令生成（Docker / 1Panel / 宝塔 / Coolify·Dokploy） |
| | `attributionAndAgentRuns.test.mjs` | **4** | `AgentRun` 操作归因、Worktree 改动分离显示 |
| | `w678Ui.test.mjs` | **4** | 界面布局与协作组件渲染 |
| | `boardErrorCodes.test.mjs` | **3** | 看板错误码映射（如 `AUTH_HUMAN_APPROVAL_REQUIRED`） |
| | `bridgeEvents.test.mjs` | **3** | Bridge 事件消费与同步状态 |
| | `busEventFiltering.test.mjs` | **3** | `BusEvent` 按项目作用域与类型过滤 |
| | `i18n.test.mjs` | **2** | 中英双语翻译完整性核对 |
| `apps/web-portal` | `api.test.mjs` | **25** | 云端门户 API 客户端鉴权、桌面授权交换码、会员订单与模板市场接口 |

### 3.3 全仓 `scripts/` 自动化 E2E 与运维验证脚本索引

| 领域分类 | 脚本文件（位于 [../../scripts/](../../scripts/)） | 主要验证目的 |
|---|---|---|
| **发布门禁与合规审计** | [public-beta-go-nogo.py](../../scripts/public-beta-go-nogo.py)<br/>[generate-third-party-licenses.py](../../scripts/generate-third-party-licenses.py)<br/>[check-registry-and-images.py](../../scripts/check-registry-and-images.py)<br/>[verify-release-signing.py](../../scripts/verify-release-signing.py)<br/>[verify-release-strip.py](../../scripts/verify-release-strip.py)<br/>[stage-sidecars.py](../../scripts/stage-sidecars.py)<br/>[verify-6platform-runner.py](../../scripts/verify-6platform-runner.py) | 10 项静态发布门禁；零 OpenSSL/零禁用许可；注册表/官方模板静检；Tauri v2 Minisign 签名核验；Release 包剔除 `--ui-e2e` 调试符号验证；Sidecar 打包 Staging；6 OS/架构纯 Python 交叉验证器 |
| **综合工作流与对抗回归** | [verify-iss-01-23.py](../../scripts/verify-iss-01-23.py)<br/>[verify-fix-review-r01-17.py](../../scripts/verify-fix-review-r01-17.py)<br/>[verify-beginner-workflow-e2e.py](../../scripts/verify-beginner-workflow-e2e.py)<br/>[run-product-qa-flow.py](../../scripts/run-product-qa-flow.py)<br/>[run-product-qa-profile-matrix.py](../../scripts/run-product-qa-profile-matrix.py) | 专项回归 `ISS-01..23` 与 `R-01..17`（加密协议/HTTP 206/支付回调/并发锁）；新手全景防坑回归；按业务线依赖串行 QA 与全 Profile 矩阵创建验证 |
| **Agent、MCP 与远程 Broker** | [run-mcp-full-e2e.py](../../scripts/run-mcp-full-e2e.py)<br/>[verify-cursor-adapter-e2e.py](../../scripts/verify-cursor-adapter-e2e.py)<br/>[run-remote-agent-broker-e2e.py](../../scripts/run-remote-agent-broker-e2e.py) | `wpmmcc-dev-mcp` stdio 全双工 11 工具与 PTY L3 `--ui-ticket` 闭环；Cursor 规则与发现探测；Secret Broker + Staging/Prod 租约隔离 E2E |
| **模板与 Git 导入** | [template-flow-validate.sh](../../scripts/template-flow-validate.sh)<br/>[template-lc-fixture.sh](../../scripts/template-lc-fixture.sh)<br/>[validation_attestation_fixture.py](../../scripts/validation_attestation_fixture.py)<br/>[test-official-templates-batch2-create-only.py](../../scripts/test-official-templates-batch2-create-only.py)<br/>[test-official-templates-batch2-env-serial.py](../../scripts/test-official-templates-batch2-env-serial.py)<br/>[verify-template-object-restore-e2e.py](../../scripts/verify-template-object-restore-e2e.py)<br/>[verify-template-runtime-e2e.py](../../scripts/verify-template-runtime-e2e.py)<br/>[verify-git-import-e2e.py](../../scripts/verify-git-import-e2e.py) | CI `.tplpkg` 打包与 L-B/L-C 校验、Batch-2 官方模板批量创建与串行容器拉起、Postgres+S3 检查点恢复与临时 HTTP Git 仓库导入验证 |
| **容器、资源、硬件与预览** | [verify-all-profile-containers.py](../../scripts/verify-all-profile-containers.py)<br/>[run-product-qa-deep-containers.py](../../scripts/run-product-qa-deep-containers.py)<br/>[verify-compose-resources-e2e.py](../../scripts/verify-compose-resources-e2e.py)<br/>[verify-compose-running-services.py](../../scripts/verify-compose-running-services.py)<br/>[verify-docker-residency-e2e.py](../../scripts/verify-docker-residency-e2e.py)<br/>[verify-host-admission-e2e.py](../../scripts/verify-host-admission-e2e.py)<br/>[verify-mixed-resources-e2e.py](../../scripts/verify-mixed-resources-e2e.py)<br/>[verify-n8n-workflow-e2e.py](../../scripts/verify-n8n-workflow-e2e.py)<br/>[verify-native-app-project-e2e.py](../../scripts/verify-native-app-project-e2e.py)<br/>[verify-ollama-live-e2e.py](../../scripts/verify-ollama-live-e2e.py)<br/>[verify-postgres-jobs-e2e.py](../../scripts/verify-postgres-jobs-e2e.py)<br/>[verify-game-preview-e2e.py](../../scripts/verify-game-preview-e2e.py) | 6 大画像真实容器栈、双 Owner Residency 预算竞争、`stop_all` 多实例隔离、n8n/Postgres/AppKit 原生应用/Ollama 双隔离与本地游戏 Preview Proxy 抓错测试 |
| **云服务、桌面与容灾** | [run-local-mock-e2e.py](../../scripts/run-local-mock-e2e.py)<br/>[run-postgres-prod-e2e.py](../../scripts/run-postgres-prod-e2e.py)<br/>[run-external-api-mock-e2e.py](../../scripts/run-external-api-mock-e2e.py)<br/>[run-local-membership-scenario-e2e.py](../../scripts/run-local-membership-scenario-e2e.py)<br/>[run-local-official-stack.py](../../scripts/run-local-official-stack.py)<br/>[run-product-qa-collab-deep.py](../../scripts/run-product-qa-collab-deep.py)<br/>[run-native-window-e2e.py](../../scripts/run-native-window-e2e.py)<br/>[run-web-portal-browser-e2e.py](../../scripts/run-web-portal-browser-e2e.py)<br/>[backup-postgres.sh](../../scripts/backup-postgres.sh)<br/>[restore-drill.sh](../../scripts/restore-drill.sh) | SQLite & PG 16 全角色商业/P2P 协同（`run-postgres-prod-e2e` 自动启动临时 PG16 容器及 TOTP MFA）、8 家外部 API 协议 Mock、Tauri WKWebView 真窗 DOM 测试、Chrome Headless CDP 测试与 PG 备份还原演练 |

---

## 4 业务流（复现验证推荐执行顺序）

```mermaid
flowchart LR
    G0["1. 静态门禁与合规检查\npublic-beta-go-nogo.py\ngenerate-third-party-licenses.py --check"] --> U1["2. 全仓单元与前端测试\ncargo test --workspace\npnpm desktop & web-portal test"]
    U1 --> M1["3. 核心协同比对 Mock E2E\nrun-external-api-mock-e2e.py\nrun-remote-agent-broker-e2e.py\nrun-mcp-full-e2e.py"]
    M1 --> D1["4. 真实容器与数据库栈验证\nverify-all-profile-containers.py\nrun-postgres-prod-e2e.py"]
    D1 --> UI["5. 桌面/浏览器实窗验收与签名校验\nrun-native-window-e2e.py\nrun-web-portal-browser-e2e.py\nverify-release-strip.py"]
```

---

## 5 数据与存储（常用快速复现命令参考）

```bash
# 1. 静态门禁、注册表核验与开源许可扫描
python3 scripts/public-beta-go-nogo.py
python3 scripts/generate-third-party-licenses.py --check
python3 scripts/check-registry-and-images.py

# 2. Rust 与前端全量单元回归
cargo test --workspace
pnpm --filter wpmmcc-desktop test
pnpm --filter wpmmcc-web-portal test

# 3. 核心协同 / Broker / 外部 API Mock E2E
python3 scripts/run-external-api-mock-e2e.py
python3 scripts/run-remote-agent-broker-e2e.py
python3 scripts/run-mcp-full-e2e.py
```

---

## 6 安全与权限（测试环境硬隔离与实测声明边界）

- **测试隔离原则**：所有 E2E 脚本均在独立临时目录（`HOME` 或隔离 `--profile <suite>`）及随机 Loopback 端口上启动一次性实例，执行完毕自动清场，绝不污染开发者日常个人桌面配置或 `~/.wpmmcc-dev/`。
- **Mock 验证 vs 公网真实环境边界（必知）**：
  - `run-external-api-mock-e2e.py` 与 `run-remote-agent-broker-e2e.py` 均使用协议级精确本地 Mock 服务完成请求签名、防重放、错误处理与状态机闭环验证；
  - 以下外部发布依赖无法仅凭本地无网 Mock 代替公网实测，必须按 [../../scripts/public-beta-go-nogo.py](../../scripts/public-beta-go-nogo.py) 在上线前于目标基础设施完成最终签收：真实 Stripe / 支付宝 / 微信支付商业密钥与回调联调、公网生产 PostgreSQL + Cloudflare R2/S3、6 平台（Windows/macOS/Linux × x64/arm64）正式 GitHub Runner 代码签名及真实生产 VPS/域名 TLS 上线验证。

---

## 7 测试与验证

本文档自身即全仓测试与发布门禁的总索引手册：第 2、3 节统计的 **Rust 568 + 桌面端 63 + Web Portal 25 + 静态门禁 10/10 + 许可扫描 734 crates + E2E 实测指标** 均采自 **2026-12-07 全量运行实测值**，本地按第 5 节命令即可逐项复现（完整自动化流与人工放行项请参照第 6 节边界声明）。

---

## 8 相关文档

- 全景导览总纲：[./README.md](./README.md) · 总体系统架构：[./01-system-architecture.md](./01-system-architecture.md)
- 上位发布审计与演练规范：[../ops-dr-runbook.md](../ops-dr-runbook.md) · [../THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md) · [../architecture/17-installer-layout-collab-analysis-and-iteration-plan.md](../architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)
- 主业务流对照：[./10-end-to-end-business-flows.md](./10-end-to-end-business-flows.md)
