# wpmmcc-dev 立项文档中心与双向追溯矩阵

本目录为 **`wpmmcc-dev`** 项目的官方立项架构与工程治理文档集（基线版本 `v1.0.0`）。所有文档在**命名规范、商业常量、开源许可边界、架构模块与上下游依赖关系**上保持 100% 单源一致。

> **工程治理入口（必读）**：
> * 仓库级 AI Agent 与贡献者红线规范：[../AGENTS.md](../AGENTS.md)
> * 数据、配置、检查点与协议兼容性规范：[./compatibility.md](./compatibility.md)
> * 生产 PostgreSQL / R2 容灾演练手册：[./ops-dr-runbook.md](./ops-dr-runbook.md)
> * 全仓第三方依赖零 OpenSSL / 零 GPL 清单：[./THIRD_PARTY_LICENSES.md](./THIRD_PARTY_LICENSES.md)
> * **产品架构决策**：[./architecture/README.md](./architecture/README.md)（[决策 Q1–Q25](./architecture/00-open-questions.md) · [迭代 S0–S4](./architecture/09-iteration-plan.md) · [评审 10](./architecture/10-review-config-template-and-relationship.md) · [Docker 与智能镜像 16](./architecture/16-unified-docker-and-smart-image-rules.md) · [**安装/布局/协同与 W6–W9 测试计划 17**](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)）  
>   · 模板配置化**已满足、不再改架构**；容器底座收敛为**标准 Docker + Compose v2**；重心=关系/流程标准化与独立合作体验；正式测试=**GitHub 六平台 Runner**
> * **系统全景（项目/模板/容器/Agent 架构·功能·业务流·测试）**：[./panorama/README.md](./panorama/README.md)

---

## 一、文档依赖拓扑图

```mermaid
flowchart LR
    D00["DOC-00\n立项总纲与定位"]
    D01["DOC-01\n业务架构与商业化"]
    D02["DOC-02\n技术架构与合规"]
    D03["DOC-03\n硬件与多引擎环境"]
    D04["DOC-04\n项目模板与万级ACL"]
    D05["DOC-05\n统一总线 CLI 与 MCP"]
    D06["DOC-06\nAgent 三层对接"]
    D07["DOC-07\n桌面 UI/UX 适配"]
    D08["DOC-08\nP2P 协同与计量中转"]
    D09["DOC-09\n离线交付与部署指引"]
    D10["DOC-10\nQA/SRE 自举与路线"]
    D11["DOC-11\n公测成熟度与迭代计划"]

    D00 --> D01
    D00 --> D02

    D01 --> D04
    D01 --> D05
    D01 --> D07
    D01 --> D08
    D01 --> D09
    D01 --> D10

    D02 --> D03
    D02 --> D04
    D02 --> D05
    D02 --> D06
    D02 --> D07
    D02 --> D08
    D02 --> D09
    D02 --> D10

    D03 --> D04
    D03 --> D05
    D03 --> D07
    D03 --> D09
    D03 --> D10

    D04 --> D05
    D04 --> D07
    D04 --> D08
    D04 --> D09
    D04 --> D10

    D05 --> D06
    D05 --> D07
    D05 --> D08
    D05 --> D09
    D05 --> D10

    D06 --> D07
    D06 --> D10

    D07 --> D08
    D07 --> D09
    D07 --> D10

    D08 --> D10
    D09 --> D10
    D10 --> D11
```

---

## 二、文档双向依赖与工程模块追溯矩阵

每一份编号文档头部的「上游依赖文档」与「下游关联文档」均严格遵守下表定义的双向对称关系：

| 文档编号 | 文档文件与标题 | 上游依赖文档 | 下游关联文档 | 对应工程模块 |
|---|---|---|---|---|
| **DOC-00** | [00-project-charter-and-positioning.md](./00-project-charter-and-positioning.md)<br/>立项总纲、双边平台定位与边界铁律 | 无（顶层纲领文档） | `01`, `02` | 全仓总纲（`README.md`, `Cargo.toml`, `pnpm-workspace.yaml`） |
| **DOC-01** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md)<br/>完整业务架构、双维项目管理与商业化体系 | `00` | `04`, `05`, `07`, `08`, `09`, `10` | `crates/pm-engine`, `apps/web-portal`, `apps/cloud-api` |
| **DOC-02** | [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md)<br/>总体技术架构、开源合规防火墙与 Monorepo 规划 | `00` | `03`, `04`, `05`, `06`, `07`, `08`, `09`, `10` | 全仓 `Cargo.toml`, `crates/*`, `apps/*`, `registry/*` |
| **DOC-03** | [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md)<br/>本机硬件系统协助与多引擎环境组合编排规范 | `02` | `04`, `05`, `07`, `09`, `10` | `crates/hw-advisor`, `crates/runtime-mgr`, `crates/env-providers`, `registry/mirrors.json` |
| **DOC-04** | [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md)<br/>项目模板标准化协议、活模板升级与万级授权生态 | `01`, `02`, `03` | `05`, `07`, `08`, `09`, `10` | `crates/pm-engine`, `apps/cloud-api`, `apps/web-portal`, `registry/templates/` |
| **DOC-05** | [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md)<br/>统一指令总线、CLI 与 MCP 核心协议规范 | `01`, `02`, `03`, `04` | `06`, `07`, `08`, `09`, `10` | `crates/protocol`, `crates/core-bus`, `crates/app-cli`, `crates/app-mcp` |
| **DOC-06** | [06-agent-integration-skills-and-plugins.md](./06-agent-integration-skills-and-plugins.md)<br/>外部 Agent 三层对接规范（`AGENTS.md` / `Skills` / MCP 插件） | `02`, `05` | `07`, `10` | `crates/agent-adapters`, `crates/app-mcp`, `registry/agent-adapters.json` |
| **DOC-07** | [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md)<br/>桌面端 UI/UX 交互规范与分类型动态适配设计 | `01`, `02`, `03`, `04`, `05`, `06` | `08`, `09`, `10` | `apps/desktop`, `crates/preview-proxy` |
| **DOC-08** | [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md)<br/>P2P 共享协同、轻云端控制面与计量中转架构 | `01`, `02`, `04`, `05`, `07` | `10` | `crates/p2p-sync`, `apps/cloud-api`, `apps/relay-server`, `apps/web-portal` |
| **DOC-09** | [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md)<br/>标准化离线交付打包、密钥安全与多平台部署指引规范 | `01`, `02`, `03`, `04`, `05`, `07` | `10` | `crates/delivery` |
| **DOC-10** | [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md)<br/>六平台测试体系、发布运维、自举验证与实施路线图 | `01`, `02`, `03`, `04`, `05`, `06`, `07`, `08`, `09` | `11` | `.github/workflows/`, `tests/`, 全仓发布与自举体系 |
| **DOC-11** | [11-public-beta-readiness-and-iteration-plan.md](./11-public-beta-readiness-and-iteration-plan.md)<br/>公测可用性、商业化成熟度评估与全量迭代上线计划 | `10` | 无（公测与商业化上线总路线） | 全仓（`crates/*`, `apps/*`, `registry/*`, `scripts/*`, `.github/workflows/`） |

---

## 三、文件级工程追溯矩阵（`Code -> Doc -> Test`）

任何协议、状态机、落盘格式或安全边界改动，请按以下文件级索引同步更新文档并执行对应回归测试（详见 [../AGENTS.md](../AGENTS.md) 与 [./compatibility.md](./compatibility.md)）：

| 子系统 | 核心源码入口（Code） | 权威归属文档（Doc） | 对应验证与回归测试（Test） |
|---|---|---|---|
| **Protocol / Owner / CommandBus / Sandbox** | `crates/protocol/src/lib.rs`<br/>`crates/core-bus/src/{lib,owner,sandbox,daemon,profile}.rs` | [DOC-05](./05-unified-control-plane-cli-mcp-protocol.md)<br/>[compatibility.md](./compatibility.md)<br/>[AGENTS.md](../AGENTS.md) | `cargo test -p wpmmcc-protocol -p wpmmcc-core-bus`<br/>`scripts/verify-iss-01-23.py`<br/>`scripts/verify-fix-review-r01-17.py` |
| **MCP Server / CLI / Agent 适配器** | `crates/app-mcp/src/main.rs`<br/>`crates/app-cli/src/main.rs`<br/>`crates/agent-adapters/src/lib.rs`<br/>`registry/agent-adapters.json` | [DOC-05](./05-unified-control-plane-cli-mcp-protocol.md)<br/>[DOC-06](./06-agent-integration-skills-and-plugins.md) | `cargo test -p wpmmcc-app-cli -p wpmmcc-app-mcp -p wpmmcc-agent-adapters`<br/>`cargo run -p wpmmcc-app-mcp -- --self-check`<br/>`scripts/run-mcp-full-e2e.py` |
| **Checkpoints / BLAKE3 CAS / 索引 / 模板 / 智能容器 / Watcher** | `crates/pm-engine/src/{lib,checkpoint,index,template,smart_container,official_templates,watcher,lock}.rs` *(含 `fs_atomic` 统一原子写层)* | [DOC-04](./04-template-standard-and-acl-ecosystem.md)<br/>[DOC-05](./05-unified-control-plane-cli-mcp-protocol.md)<br/>[架构 16](./architecture/16-unified-docker-and-smart-image-rules.md)<br/>[compatibility.md](./compatibility.md) | `cargo test -p wpmmcc-pm-engine`<br/>`scripts/verify-beginner-workflow-e2e.py` |
| **Secrets Vault / Worktree / 外部看板同步** | `crates/pm-engine/src/secrets.rs`<br/>`crates/pm-engine/src/worktree.rs`<br/>`crates/pm-engine/src/issue_sync.rs` | [DOC-05](./05-unified-control-plane-cli-mcp-protocol.md)<br/>[DOC-09](./09-delivery-packaging-and-external-triggers.md)<br/>[compatibility.md](./compatibility.md) | `cargo test -p wpmmcc-pm-engine`<br/>`scripts/run-external-api-mock-e2e.py` |
| **P2P E2EE 协同与三向同步** | `crates/p2p-sync/src/{lib,sync_bundle,chunked,e2ee,identity,transport,stun_punch,assist}.rs` | [DOC-08](./08-p2p-collaboration-cloud-and-billing.md) | `cargo test -p wpmmcc-p2p-sync`<br/>`scripts/run-local-mock-e2e.py` |
| **硬件体检 / 运行时托管 / 多引擎环境 / 预览反代** | `crates/hw-advisor/src/lib.rs`<br/>`crates/runtime-mgr/src/{lib,signed_registry}.rs`<br/>`crates/env-providers/src/{lib,compose_cleanup,compose_isolation,compose_residency,process_mgr,app_hw}.rs`<br/>`crates/preview-proxy/src/lib.rs`<br/>`registry/{mirrors,capability-catalog}.json` | [DOC-03](./03-hardware-advisor-and-multi-engine-env.md)<br/>[DOC-07](./07-ui-ux-and-domain-adaptive-interaction.md)<br/>[架构 16](./architecture/16-unified-docker-and-smart-image-rules.md)<br/>[架构 17](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md) | `cargo test -p wpmmcc-hw-advisor -p wpmmcc-runtime-mgr -p wpmmcc-env-providers -p wpmmcc-preview-proxy`<br/>`scripts/verify-all-profile-containers.py`<br/>`scripts/verify-6platform-runner.py` |
| **离线交付打包与发版前安检** | `crates/delivery/src/lib.rs` | [DOC-09](./09-delivery-packaging-and-external-triggers.md) | `cargo test -p wpmmcc-delivery`<br/>`scripts/run-external-api-mock-e2e.py`<br/>`scripts/verify-beginner-workflow-e2e.py` |
| **Cloud API / Relay Server / Web Portal** | `apps/cloud-api/src/{lib,auth,billing,payment_providers,collab,templates,template_scan,admin,pg_store,db,storage,security}.rs`<br/>`apps/cloud-api/migrations/*.sql`<br/>`apps/cloud-api/openapi.yaml`<br/>`apps/relay-server/src/{lib,limiter,metering,store,ticket}.rs`<br/>`apps/web-portal/src/{App.tsx,api.ts}` | [DOC-04](./04-template-standard-and-acl-ecosystem.md)<br/>[DOC-08](./08-p2p-collaboration-cloud-and-billing.md)<br/>[ops-dr-runbook.md](./ops-dr-runbook.md) | `cargo test -p wpmmcc-cloud-api -p wpmmcc-relay-server`<br/>`node --test apps/web-portal/tests/api.test.mjs`<br/>`pnpm --filter wpmmcc-web-portal build`<br/>`scripts/run-postgres-prod-e2e.py`<br/>`scripts/run-web-portal-browser-e2e.py` |
| **Desktop GUI（Tauri 2 + React/TS）** | `apps/desktop/src-tauri/src/{lib,main,shell_log}.rs`<br/>`apps/desktop/src/{App.tsx,bindings.ts,i18n.tsx}`<br/>`apps/desktop/src/{components,controllers,services,utils}/` | [DOC-07](./07-ui-ux-and-domain-adaptive-interaction.md)<br/>[DOC-10](./10-qa-sre-dogfooding-and-roadmap.md)<br/>[DOC-11](./11-public-beta-readiness-and-iteration-plan.md) | `cargo test -p wpmmcc-desktop`<br/>`pnpm --filter wpmmcc-desktop test && pnpm --filter wpmmcc-desktop build`<br/>`scripts/run-native-window-e2e.py`<br/>`scripts/public-beta-go-nogo.py` |

---

## 四、按角色快速导读

* **架构师 / 核心研发**：按顺序精读 [AGENTS.md](../AGENTS.md) → [compatibility.md](./compatibility.md) → `DOC-00` → `DOC-02` → `DOC-03` → `DOC-05` → `DOC-08` → `DOC-10`。
* **产品经理 / UI 设计师**：重点阅读 `DOC-00` → `DOC-01` → `DOC-04` → `DOC-06` → `DOC-07`；用户操作路径见 [user-operation-business-lines.md](./user-operation-business-lines.md)（14 主业务线 + 身份覆盖矩阵）。
* **运营官 / 商业化负责人**：重点阅读 `DOC-01` → `DOC-04` → `DOC-08` → `DOC-09` → [user-operation-business-lines.md](./user-operation-business-lines.md)（付费支线、漏斗、L13 管理员）。
* **QA 测试 / SRE 发布运维**：重点阅读 `DOC-02` → `DOC-03` → `DOC-05` → `DOC-09` → `DOC-10` → `DOC-11` → [ops-dr-runbook.md](./ops-dr-runbook.md)；用例分层可对照 [user-operation-business-lines.md](./user-operation-business-lines.md)；**按用户操作流依赖序跑测**见 [product-qa-business-line-test-map.md](./product-qa-business-line-test-map.md)（入口 `scripts/run-product-qa-flow.py`）。

---

## 五、全局权威基准常量与术语注册表

所有代码模块与后续设计文档必须严格复用以下唯一命名，禁止私自变体：

| 类别 | 权威标识符 / 数值 | 说明与约束 |
|---|---|---|
| **项目与仓库** | `wpmmcc-dev` · `/Users/macos/wpmmcc-dev` | 本项目唯一规范名称与立项仓库根目录 |
| **CLI 二进制** | `wpmmcc-dev` | 支持 `--json`（非 TTY 自动净输出）与 `--profile <name>` 隔离参数 |
| **MCP Server** | `wpmmcc-dev-mcp` | 稳定安装路径：`~/.wpmmcc-dev/bin/wpmmcc-dev-mcp`；**stdio-first**（`rmcp` `transport-io`，拒绝固定端口静态 Token HTTP MCP）；`MCP_CONTRACT_VERSION = "2.1"`，严格暴露 **11 个 L0–L2 工具、0 个 L3** |
| **应用数据目录** | `~/.wpmmcc-dev/` | 带 `--profile <name>` 时隔离为 `~/.wpmmcc-dev-<profile>/` |
| **项目核心文件** | `wpmmcc.json`, `workspace.toml`, `.template-lock.json`, `run.json`, `AGENTS.md`, `.agents/skills/` | `wpmmcc.json` 为项目元数据；`workspace.toml` 为多引擎环境配方；`run.json` 为测试目标声明 |
| **6 大项目类型** | `web`, `script`, `ai-llm`, `app`, `hardware`, `monorepo` | 一期聚焦 `web` / `script` / `ai-llm` 与基础 `monorepo`，二期 `app`，三期 `hardware` |
| **6 大目标平台** | `win-x64`, `win-arm64`, `darwin-x64`, `darwin-arm64`, `linux-x64`, `linux-arm64` | 全平台统一由 `rustls` 纯 Rust TLS 构建，避免系统 OpenSSL 交叉编译问题 |
| **核心许可边界** | 可闭源商用 / Open-Core（核心仅限 MIT / Apache-2.0 / BSD-3；可选 MPL-2.0 文件级隔离） | **零 GPL/AGPL 源码嵌入**；外部 GPLv3/AGPLv3 看板系统（Forgejo/Plane）仅在用户显式 L3 确认后走 HTTP API 同步（`board.sync.external`），1Panel/Komodo 等运维面板仅通过离线交付包与 `DEPLOY.md` 手动导入（零服务器直连/零面板 API 触发） |
| **商业定价与配额** | 免费免登录；会员 **$15/年**；最多 **100** 个发布模板；单模板支持 **10,000+** 指定付费用户；最多 **100** 个共享项目；每共享项目最多 **5** 人；中转赠送 **1 TB**（限速 **10 Mbps**），叠加 **$3 / 1 TB** | P2P 直连（mDNS / IPv6 / QUIC 打洞）永久免费不限速 |
| **治理原则** | **流程软引导 + 安全 L3 硬红线** | Spec/看板/冒烟不死锁开发；L3（密钥、远程 Push、离线交付导出 `release.export`、Live Assist 宿主机命令执行、删库）人类独占 |
