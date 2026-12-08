# 文档 05：统一指令总线、CLI 与 MCP 核心协议规范

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-05`（对应文件名 `05-unified-control-plane-cli-mcp-protocol.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [01-business-architecture-and-commercialization.md](./01-business-architecture-and-commercialization.md), [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md), [03-hardware-advisor-and-multi-engine-env.md](./03-hardware-advisor-and-multi-engine-env.md), [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md) |
| **下游关联文档** | [06-agent-integration-skills-and-plugins.md](./06-agent-integration-skills-and-plugins.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [08-p2p-collaboration-cloud-and-billing.md](./08-p2p-collaboration-cloud-and-billing.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md), [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/protocol`, `crates/core-bus`, `crates/app-cli`, `crates/app-mcp` |

---

## 一、单源统一控制面架构（One CommandBus, Four Thin Surfaces）

`wpmmcc-dev env running`（`env.services.running`）在当前 Profile 内汇总宿主进程和 Compose 服务。`RunningServiceSummary.worktree_id` 在任务 worktree 中为任务 ID，主环境为 `null`；容器服务的 `pid` 为 `null`。容器项另含 `compose.engine`、`compose.state` 和 `compose.published_ports`（宿主地址、宿主端口、容器端口、传输协议）。`port` 是观测到的代表宿主端口，未观测到时为 `null`，不能用租约代替。`ready` 指引擎报告容器探针通过，`running` 不等于就绪；也区分 `starting`、`restarting`、`paused`、`unhealthy` 和部分容器已停止的 `degraded`。查询不完整时返回告警，不能把告警当成没有运行服务。`wpmmcc-dev env stop-all`（`env.services.stop_all`）只统计已确认停止的服务；部分失败返回错误并说明结果，不删除源码、配置或命名卷。这两个入口只对桌面与 CLI 开放。

`project.delete`（L3）在 Owner 中与同项目的主环境和任务 worktree 操作互斥。确认目标目录与环境绑定后，从本机引擎按精确 Compose 项目标识查询、停止并验证目标容器，而不依赖旧配方是否仍可解析。无法确认停服时不移出索引、不释放租约、不删源码或卷；此前已停止的服务不会自动重启。默认保留源码、配置和卷；显式 `delete_volumes` 仅移除可确认归属且未被占用的项目命名卷，不清理外部卷、自定义共享卷或绑定目录。目录清理和两个 SQLite 存储并非同一事务。移出后，针对保留目录的 `env.control(status|logs)` 不重新创建索引、环境绑定或端口租约。

`env.control(up)` 启动 Compose 或 Ollama 前检查当前宿主的可用内存。默认使用 `HOST_MEMORY_HEADROOM_LOW` 告警；启用 Profile 的 [严格启动门槛](./03-hardware-advisor-and-multi-engine-env.md#四多项目-5-层物理隔离与宿主机零侵入共存) 时，在内存不足、未知或同一 Owner 已有重型启动时返回可重试的 `RESOURCE_BUSY`，不停止其他项目。

实际引擎为 Docker 时，`env.control(up)` 先用 Compose 展开配方，拒绝共享卷或网络、宿主命名空间与项目外的挂载等不满足独占要求的配置。不能确认配置也返回 `INVALID_PARAMS`，不会调用 `compose up`。不记录展开后的配置或解析器输出。该检查不适用于 Podman，也不是运行态审计。

吸取早期原型因三端代码膨胀导致业务分裂与安全绕过的教训，新项目将全部业务编排、状态机、锁与权限校验物理收敛在 **`crates/core-bus`** 中。`apps/desktop`、`crates/app-cli`（`wpmmcc-dev`）与 `crates/app-mcp`（`wpmmcc-dev-mcp`）全部严格保持为**零业务逻辑的薄壳适配器**：

```mermaid
flowchart TB
    subgraph Surfaces["四端薄壳入口 (Zero Business Logic)"]
        UI["Tauri 2 桌面端\n(tauri-specta 自动生成强类型客户端)"]
        CLI["wpmmcc-dev CLI\n(clap + --json + --profile)"]
        MCP["wpmmcc-dev-mcp\n(官方 Rust SDK rmcp: stdio-first · 11 L0-L2 / 0 L3)"]
        P2PRPC["iroh P2P 远端受控协助 RPC"]
    end

    subgraph Gate["core-bus 统一拦截中间件"]
        Scope["1. 身份与项目作用域监禁\n(cwd -> Scoped Session Token)"]
        L3["2. L0~L3 权限硬红线 + B3 执行信任门禁\n(L3 绝不注册进 MCP; 非交互拒批)"]
        Lock["3. 单写者运行时 Owner 进程 & 项目资源锁\n(owner.lock + 本地 IPC；失联 Fail-Closed OwnerUnavailable)"]
    end

    subgraph Handlers["CommandBus 领域处理器 & EventBus"]
        Cmd["10 大控制面能力 + 正交异步操作处理器\n(附带软规范 Advisory 检测器)"]
        Events["EventBus 状态广播\n(桌面 UI 毫秒级增量刷新)"]
    end

    UI --> Scope
    CLI --> Scope
    MCP --> Scope
    P2PRPC --> Scope
    Scope --> L3 --> Lock --> Cmd --> Events
    Events -.->|"Tauri Event 增量推送"| UI
```

### 编译期单源类型同步与 stdio-first MCP 传输约束（`C9`）
* **`crates/protocol` + `tauri-specta`**：彻底废除早期脆弱的跨目录符号链接方案，Rust 结构体修改后在构建期直接生成前端 `apps/desktop/src/bindings.ts`（含类型与 IPC 调用封装），并同时用 `schemars` 为 `rmcp` 生成 JSON Schema 2020-12 工具参数定义，确保三端口径永远一致。
* **stdio-first MCP 传输（拒绝固定端口 HTTP MCP）**：`wpmmcc-dev-mcp` 严格采用 **`rmcp` `stdio`（`transport-io`）** 作为唯一受支持的 MCP 传输通道（稳定安装路径 `~/.wpmmcc-dev/bin/wpmmcc-dev-mcp`），**明确拒绝暴露固定端口 + 静态 Token 的 HTTP（`Streamable HTTP`）MCP 监听服务**，杜绝本机 CSRF、DNS Rebinding 与跨进程静态令牌劫持风险。启动时仅依据进程工作目录 `cwd`（或显式 `--project-dir`）向上定位 `wpmmcc.json` 并锁死单项目 `cwd` 囚笼，绝不跟随桌面 GUI 当前选中项目漂移。

---

## 二、统一控制面能力、11 个 MCP 工具（`MCP_CONTRACT_VERSION = "2.1"`）与 L0–L3 权限矩阵

系统全部核心能力统一收口为 **10 组领域能力 + 1 组正交异步操作管理能力**；`wpmmcc-dev-mcp`（契约版本 **`MCP_CONTRACT_VERSION = "2.1"`**）严格注册 **11 个 L0–L2 工具**（10 个原领域工具 + 正交 `manage_operation`）、**0 个 L3 工具**，并对每个工具返回清晰的不可用原因提示（如 `UntrustedProject`、`RecoveryRequired`、`KeyringUnavailable`、`OwnerUnavailable`）。其中：
* **L0（只读查询）**：MCP 默认免审批；锁定在当前会话 `project_id`，绝不吐出 `.env` 明文。
* **L1（本地安全写）**：允许在项目沙箱内落盘业务单据与打快照；工作流走**软规范引导**（缺关联文档只加提示不死锁）。
* **L2（受控环境与测试操作）**：操纵多引擎运行时与执行容器内命令；受项目互斥锁及 **`B3` 混合执行信任门禁**保护（未受人类信任的外部项目阻断 MCP 自动执行）。
* **L3（人类独占高危红线）**：**`wpmmcc-dev-mcp` 协议层物理不注册（0 个 L3 工具）**；CLI 检测到非人工交互或无桌面 UI 一次性确认票据（Confirmation Nonce）立即返回 `AUTH_HUMAN_APPROVAL_REQUIRED`。

| 能力域 | 内部 Command ID | `wpmmcc-dev` CLI 语法 | `wpmmcc-dev-mcp` 工具名（共 11 个） | 权限等级与治理规则 |
|---|---|---|---|---|
| **1. 上下文与立项** | `brief.get` / `secret.list_keys` | `wpmmcc-dev brief --json` | `get_project_brief` | **L0** · 按项目类型自适应返回硬件、服务端口、模型或串口摘要、密钥键名（绝不返回明文值）以及 **`preview-proxy` 遥测摘要**（`PreviewTelemetrySummary`：`console_error` / `window_error` / `unhandled_rejection` / 失败 `fetch`，`B1`）；分级裁剪防上下文爆炸 |
| **2. 需求与增量规范** | `spec.get` / `spec.propose` / `change.delta.list` / `change.delta.create` / `spec.freeze` | `wpmmcc-dev spec <get\|propose\|freeze> --json`<br/>`wpmmcc-dev change <list\|create> --json` | `manage_spec` *(仅 `spec.get` / `spec.propose` / `change.delta.*`；`spec.freeze` 仅限 UI/人类)* | **L0/L1 软规范**（读取/起草基线或 `CHG-xxx` Delta）；**`spec.freeze` 为 L3 人类独占** |
| **3. 澄清与决策** | `decision.list` / `decision.create` / `decision.resolve` | `wpmmcc-dev decision <list\|create\|resolve> --json` | `request_user_decision` *(仅 `decision.create`；`decision.list` 为 CLI/UI L0)* | **L1 发起**（支持立项澄清与方案拍板）；**`decision.resolve` 为 L3 人类独占** |
| **4. 硬件与多引擎环境** | `hw.doctor` / `env.control` | `wpmmcc-dev doctor --json`<br/>`wpmmcc-dev env <status\|prepare\|up\|down\|exec\|logs> --json` | `env_control` *(仅 `env.control`；`hw.doctor` 为 CLI/UI L0 独占)* | **L0/L2** · `hw.doctor` 为 L0，`env.control` 为 L2；`status` 同步返回 **`preview-proxy` 遥测摘要（`B1`）**；`prepare`/`up`/`exec` 受 **`B3` 混合执行信任门禁**与 `canonicalize` 路径校验保护；`B6` 作用域租约仅应用于 `preview-proxy`（桌面关闭/切项目或 75s 超时自动回收），CLI/MCP `env up` 服务常驻且桌面顶栏提供“运行中服务数 / 一键全停” |
| **5. 看板任务进度** | `board.list` / `board.upsert` / `board.release_lease` / `board.complete` / `board.checklist.toggle` / `board.sync.external` | `wpmmcc-dev board <list\|upsert\|complete\|checklist\|sync\|release-lease> --json` | `update_board_card` *(仅 `board.list` / `board.upsert`；`board.release_lease` 为 CLI/UI L1，`board.complete` / `board.checklist.toggle` / `board.sync.external` 为 L3 人类/UI)* | **L1 软引导**（允许灵活流转；未关联 Spec/未测直接流转挂柔和告警；人类编辑不延长 Agent 租约，`board.release_lease` 支持主动释放租约；`complete`/`checklist.toggle`/`sync.external` 为 L3） |
| **6. 提测与多形态运行** | `test.submit` / `test.run` | `wpmmcc-dev test submit --json`<br/>`wpmmcc-dev test run --target <target_id> --json` | `submit_for_testing` *(仅 `test.submit`；`test.run` 为 CLI/UI L2 独占)* | **L1/L2 软体检** · MCP `submit_for_testing` (`test.submit`) 为 L1 软规范提测，`test.run` 为 L2 受控执行（受 `B3` 执行信任门禁约束）；自动执行冒烟/健康校验，失败附结构化首错提示与柔和告警 |
| **7. 缺陷与闭环** | `issue.list` / `issue.create` / `issue.claim` / `issue.resolve` / `issue.verify` | `wpmmcc-dev issue <list\|create\|claim\|resolve\|verify> --json` | `manage_issues` *(仅 list/create/claim/resolve；`issue.verify` 仅人类)* | **L0/L1** · 支持 `claimed_by` 多 Agent 认领防撞；**`issue.verify`（关闭/打回）为 L3** |
| **8. 资产与运行声明** | `asset.upsert` / `secret.set` | `wpmmcc-dev asset upsert --json`<br/>`wpmmcc-dev secret <list\|set> --json` *(set 仅限 UI 票据)* | `sync_project_assets` *(仅 `asset.upsert`；`secret.set` 为 L3 CLI/UI 独占)* | **L1** · 硬性拒绝修改 `constitution.md` 与读取真实 `.env`；**R11** 已有文件缺/旧 `expected_sha256` → `VERSION_CONFLICT`；**`secret.set` 为 L3** |
| **9. 时光机与模板/协同** | `vcs.checkpoint.*` / `template.*` / `p2p.*` | `wpmmcc-dev checkpoint <status\|create\|restore>`<br/>`wpmmcc-dev template <pack\|preview\|import\|upgrade>` *(支持 `--clean-skeleton`、`--managed-path`、`--answer`、`--accept-conflict`、`--accept-new-path`)*<br/>`wpmmcc-dev p2p ...` | `vcs_checkpoint` *(仅 `vcs.checkpoint.status` / `vcs.checkpoint.create`；`template.*` 与 `p2p.*` 为 CLI/UI 独占)* | **L1 打快照**（Phase 2 默认 BLAKE3 CAS 存储于 `profile.data_dir/checkpoints/<project_id>/`，只读兼容旧 `.tar.zst`）；**还原、远程 Git Push、P2P 同意宿主机 exec、模板导入/升级/发布均为 L3** |
| **10. 交付打包与导出** | `release.preflight` / `release.prepare` / `release.export` / `deploy.history.list` | `wpmmcc-dev release <preflight\|prepare\|export\|history> --json` | `prepare_release_artifacts` *(仅 prepare)* | **纯离线打包与部署文档生成，零服务器直连**（不连接生产服务器、不收集 SSH/面板凭据）；**`preflight` / `history` 为 L0，`prepare` 为 L2，`export`（生成碰撞免疫 `.tar.gz` 离线包）为 L3 人类独占** |
| **11. 异步操作治理（正交）** | Owner Operations API (`/v1/operations/{id}`, `/wait`, `/cancel`, `/by-idempotency-key/{key}`) | `wpmmcc-dev operation <get\|wait\|cancel> --json` | **`manage_operation`** *(`action`: `get` / `wait` (`wait_ms <= 45000`) / `cancel`)* | **L0/L2 正交工具（`B2` / `A6`）** · 严格锁定当前会话 `project_id` 作用域，支持查询长耗时操作状态、有界等待（单次 `<= 45s`）及取消当前项目运行中任务；**0 个 L3 能力，禁止跨项目访问** |

> **预览遥测与浏览器交互边界（`B1`）**：`wpmmcc-dev` 内置 `preview-proxy`（限定仅回环上游、流式透传非 HTML 响应、`connect_timeout` + 响应头超时）自动采集 `console_error`、`window_error`、`unhandled_rejection` 与失败 `fetch`，并通过 `get_project_brief` / `env_control(status)` 脱敏暴露给外部 Agent；若需交互式点击、表单联调或 DOM 巡检，项目生成的 `AGENTS.md` / `SKILL.md` 引导外部 Agent 调用其自身内置浏览器 MCP，`wpmmcc-dev` 不内置无头浏览器或 CDP 驱动。

`template.validate` 是 CLI/UI 的 L2 命令，不进入 MCP。`wpmmcc-dev template validate --file <pkg> --level env_live --bundle-out <json>` 由 Profile Owner 生成证据，不发布模板。L-C 的 `smoke_results` 新增 `readiness` 和 `containers`，原 `image_ref` 与 `image_digest` 仍表示首个实际目标容器；`image_digest` 是本机镜像内容 ID。只有通过 L-C 且配置独立验证器私钥的 Owner 才签发可供 Cloud 核验的报告。L-A/L-B 不访问容器引擎。详见[发布验证门禁](./architecture/04-template-publish-client-validation-gate.md)。

> **[2026-12-08 控制面口径]**：`crates/protocol` 总命令描述符为 **139 条**（含 `template.demo.run` / `template.demo.stop` / `template.demo.promote`、`env.contrast.build`（UI+CLI；Desktop Environment `EnvContrastPanel` 只读对照表）、`project.resources.list`（CLI-only；独立工作台导航仍延后）、`env.managed.bind` / `env.managed.unbind`（UI+CLI；Desktop Environment `ManagedEnvPanel` 审阅解绑；运行中须 require_stopped∥retain_running）、`container.capabilities.list` / `container.rules.synthesize` / `container.images.*`、`project.smart_init` / `template.smart_configure`、`hw.setup_check` / `hw.docker.assist`、`p2p.env_check`、`operation.manage`、`agent.run.list`、远程部署族等）。CLI 对应 `wpmmcc-dev container|init|template|env|hw|p2p|operation|agents runs|remote|projects resources|associated …`（`template demo-run|demo-stop|demo-promote`；`env contrast|managed-bind|managed-unbind`；`projects resources` / `associated list`）。`template.demo.run` 在实例化后对演示工作区执行 prepare/up，返回诚实 `status`（ready/blocked/failed）与回环 `preview_url`；`template.demo.stop` 先对**该** `demo_run_id` 做 env down 再可选 purge。**`wpmmcc-dev-mcp` (`MCP_CONTRACT_VERSION = "2.1"`) 仍严格锁定为 11 个 L0–L2 工具、0 个 L3 工具**（见 [架构 17](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)）。

---

## 三、核心落盘文件与 JSON 通信契约

### 1. `wpmmcc.json`（项目清单与元信息）

```json
{
  "schema_version": "1.0",
  "project_id": "proj_01JXYZ8K9M2N",
  "slug": "ai-rag-kb",
  "name": "企业制度知识库",
  "profile": "ai-llm",
  "mode": "DEV_LOCAL",
  "governance_level": "soft_advisory",
  "created_at": "2026-11-28T06:00:00Z",
  "spec_frozen": false,
  "paths": {
    "workspace_recipe": "workspace.toml",
    "run_manifest": "run.json",
    "specs": "specs/",
    "changes": "changes/",
    "standards": "standards/",
    "board": "board/",
    "issues": "issues/",
    "knowledge": "knowledge/"
  },
  "guardrails": {
    "read_only_for_agent": ["standards/constitution.md", ".env", ".env.*"],
    "enforce_l3_human_only": true
  }
}
```

### 2. `run.json`（多形态可视化测试表单声明）

```json
{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "eval_rag",
      "label": "批量问答准确率评测",
      "description": "执行 RAG 问答评测并返回准确率摘要",
      "service_id": "web-api",
      "workdir": "services/api",
      "command": "uv run scripts/eval_rag.py --dataset {{dataset}} --top-k {{top_k}}",
      "inputs": [
        { "name": "dataset", "label": "测试集文件", "type": "file", "default": "samples/qa.jsonl" },
        { "name": "top_k", "label": "召回条数", "type": "number", "default": "5" }
      ],
      "smoke_command": "uv run scripts/eval_rag.py --self-check"
    }
  ]
}
```

* **严格 Schema 校验（`parse_and_validate_run_manifest`）**：`crates/protocol`、`crates/pm-engine` 与 `crates/preview-proxy` 共用严格解析器，仅接受上述声明字段（`id`、`label`、`description`、`command`、`inputs`、`smoke_command`、`service_id`、`workdir`/`cwd`）及可选 `"extensions"` 容器；任何未知字段（例如旧版无效字段 `kind`）均会被 Fail-Closed 拒绝，且 `inputs[].default` 统一按字符串字面量声明（如 `"5"`）。
* **`service_id`（严格闭环校验）**：声明目标命令绑定的 `workspace.toml` 服务标识；若指向未声明的 `service_id`，内核强制 Fail-Closed 拒绝执行（不静默回退到其他服务）。
* **`workdir`（沙箱子目录定位）**：支持指定项目沙箱内的相对工作目录（兼容 `cwd` 别名），执行前经 `canonicalize` 防越界校验并在该子目录下运行。

### 3. `issues/ISS-xxx.json` 与 `changes/CHG-xxx/delta.json`

* **`issues/ISS-xxx.json`**：包含 `issue_id`、`status`（`open | in_progress | ready_for_retest | closed | reopened`）、`claimed_by`（Agent 认领锁与活跃时间戳）、`user_report`（纯白话描述）、`captured_context`（按类型自动挂载 Web 截图 + Console/HTTP 报错、脚本 `exit_code` + `stderr`、硬件串口报文或部署脱敏堆栈）。
* **`changes/CHG-xxx/delta.json`**：借鉴 OpenSpec，只记录本次迭代相对冻结基线的 `added[]`、`modified[]`、`removed[]` 条目与关联 `acceptance_criteria`，防止迭代改动偏离。

### 4. 统一返回信封（`protocol_version: "2.0"`）、Owner 握手、有界等待与事件游标重同步

* **版本协商与兼容范围**：当前总线通信协议版本为 **`protocol_version: "2.0"`**，最低兼容客户端版本为 `min_supported_version: "1.0"`（接受 `1.0..=2.x`，拒绝 `0.*`、`>=3.*` 或非法版本串并返回 `ErrorCode::UnsupportedProtocolVersion` / `"UNSUPPORTED_PROTOCOL_VERSION"`）。MCP 工具契约版本独立声明为 **`MCP_CONTRACT_VERSION = "2.1"`**（11 个 L0–L2 工具、0 个 L3）。

#### 4.1 `CommandEnvelope` 返回信封

```json
{
  "protocol_version": "2.0",
  "ok": true,
  "command_id": "test.submit",
  "project_id": "proj_01JXYZ8K9M2N",
  "advisory_warnings": [
    {
      "code": "SOFT_SPEC_NOT_FROZEN",
      "message": "当前项目尚未冻结规格书基线，建议尽快请用户在桌面端确认验收条目。"
    }
  ],
  "data": { "card_id": "TASK-004", "column": "testing" },
  "error": null,
  "meta": {
    "duration_ms": 420,
    "truncated": false,
    "untrusted_log_excerpt": null,
    "full_log_path": ".wpmmcc-dev/logs/smoke-20261128.log"
  }
}
```

#### 4.2 单写者运行时 Owner 握手（`ProtocolHandshake`）

每个 `--profile` 仅存在唯一运行时执行 Owner（持有 `owner.lock` 与 `0600` 权限 `daemon.json`）。客户端通过 `GET /health` 与 `GET /v1/handshake` 获取当前 Owner 实例身份与纪元（`owner_instance_id` / `instance_id` 与 `epoch`）：

```json
{
  "protocol_version": "2.0",
  "min_supported_version": "1.0",
  "capabilities": ["owner_v2", "events_cursor", "idempotency", "l3_ui_secret"],
  "owner_instance_id": "own_01JXYZ8K9M2N",
  "epoch": "ep_01JXYZ8K9M2N",
  "pid": 42108,
  "profile": "default",
  "active_operations": 0
}
```

#### 4.3 单调事件游标 `seq` 与 `bus.resync_required` 重同步协议

`OwnerServer` 维护 2048 条环形事件缓冲区，每条 `BusEvent` 均携带 `event_id`、`epoch` 与严格单调递增的 `seq` 游标；客户端通过 `GET /v1/events?since_seq=<seq>&epoch=<epoch>` 增量拉取（`EventsPollResponse`）：

```json
{
  "epoch": "ep_01JXYZ8K9M2N",
  "current_seq": 128,
  "oldest_seq": 1,
  "resync_required": false,
  "events": [
    {
      "event_id": "ev_01JXYZ8K9M2N",
      "epoch": "ep_01JXYZ8K9M2N",
      "seq": 128,
      "event": "operation.completed",
      "project_id": "proj_01JXYZ8K9M2N",
      "env_id": "web-api",
      "execution_id": "exec_01JXYZ8K9M2N",
      "detail": { "command_id": "test.submit" },
      "resync_required": false
    }
  ]
}
```

当发生以下任一情形时，Owner 在响应中返回 **`resync_required: true`**，且桌面端事件桥接器向前端发出合成事件 **`bus.resync_required`**（`resync_required: true`），强制客户端丢弃增量假设并重新拉取完整状态快照：
1. **Owner 重启或实例切换**：客户端持有的 `epoch` / `owner_instance_id`（`instance_id`）与当前活跃 Owner 不一致。
2. **环形缓冲区溢出断层**：客户端请求的 `since_seq < oldest_seq`，或桌面广播通道发生 Lag 溢出。

#### 4.4 有界等待派发、长耗时操作对账与 SQLite 原子幂等（`A6` / `B2` / `N-04` / `E-02` / `G03`）

为消除长耗时环境/构建命令阻塞短超时连接或误触发重复执行，Owner 控制面提供有界等待与操作对账端点：

| Owner HTTP 端点 | 语义与约束 |
|---|---|
| **`POST /v1/dispatch?wait_ms=<ms>`** | 提交命令并在单次请求内有界等待完成（默认 `wait_ms = 45000`，即 45 秒上限）。若在窗口内完成则直接返回最终 `CommandEnvelope`；若仍在进行中则返回活动 `operation_id` 与 `state: "running"`，供调用方继续等待而不断链。 |
| **`GET /v1/operations/{id}/wait?wait_ms=<ms>`** | 对指定 `operation_id` 执行有界长轮询等待（强制上限 `wait_ms <= 45000`），供 `OwnerClient` 与 MCP `manage_operation(action="wait")` 使用。 |
| **`GET /v1/operations/{id}`** / **`POST /v1/operations/{id}/cancel`** | 查询单条操作记录或取消进行中任务；MCP `manage_operation` 严格校验 `project_scope` 归属当前 `cwd` 项目。 |
| **`GET /v1/operations/by-idempotency-key/{key}`** | 按调用方 `idempotency_key` 精确查询操作状态（`Running` / `Succeeded` / `Failed`），用于超时重连对账。 |

* **SQLite 原子幂等持久化（`control.sqlite` v5）**：`operations` 表在同事务内原子存储 `idempotency_key`、`project_scope` 与 `request_fingerprint`（彻底废弃旧版 4096 条侧车 JSON）。
* **精准释放 `idempotency_key`**：仅对明确零副作用失败（如 `ResourceBusy`、`OwnerUnavailable`、前置锁冲突或参数/指纹校验失败）释放 `idempotency_key`；严禁对所有 `retryable: true` 错误无差别释放，避免已产生副作用的写操作被重复执行。
* **超时与宕机分离**：`OwnerClient` 区分等待超时与 Owner 进程不可达——超时后通过 `operation_id` / `idempotency_key` 自动对账，而非误报 `OwnerUnavailable`。

---

## 四、CLI 人机双态规范、Fail-Closed 单写者路由与智能构建日志压缩

1. **TTY 人类模式 vs `--json` 机器模式 & Fail-Closed 单写者契约（禁止直连回退）**：
   * 检测到标准输出为非 TTY 或传入 `--json` 时，**强制关闭 ANSI 颜色、微调动画与进度条**，输出干净单行 JSON。
   * CLI、MCP 与 Desktop 统一通过 `OwnerClient::connect_or_spawn` 路由至对应 `--profile` 的唯一运行时 Owner（`wpmmcc-dev __owner`）：当 `owner.lock` 未被持有时自动拉起唯一 Owner；一旦 `owner.lock` 已被持有而 `/health` 或本地 IPC 不可达、握手失败或 Owner 异常退出，所有客户端必须 **Fail-Closed 返回 `ErrorCode::OwnerUnavailable`（`"OWNER_UNAVAILABLE"`, `retryable: true`）**，**严禁降级为本地文件锁直连内核或绕过 Owner 直接并发写入控制库**。
   * 空闲关闭在存在运行中的操作或 Owner 托管的原生进程时返回可重试的 `RESOURCE_BUSY`。Desktop 不会为刷新 UI 握手而中断已有原生服务，也不会绕过人类审批；需要换 Owner 时请先显式停服。
   * 当缓存连接遇到 `ErrorCode::OwnerUnavailable` 时，客户端应立即失效旧连接并重连新 Owner：仅允许对幂等只读命令（`L0PureRead`）自动重试一次；写命令（`L1`/`L2`/`L3`）禁止盲目重放，须按 `idempotency_key` 与 `/v1/operations/by-idempotency-key/{key}` 对账（完整区分 `Succeeded` / `Running` / `Failed`），并在 `epoch` / `instance_id` 变化时触发 `bus.resync_required`。
2. **类型感知与智能首错优先日志压缩**：针对 Rust `cargo`、Node `vite/tsc`、Python 等长构建输出，简单截取末尾 50 行会丢失第一条根因报错。`env.exec` 内核采用 **「首条错误块提取（Head Error Block）+ 尾部摘要（Tail）+ `full_log_path`」** 策略，严控单次返回给 Agent 的日志上限为 **50 行或 4KB**；密钥脱敏（`redact_secrets`）统一先脱敏再截断，避免超 64 KiB 输出截断泄露尾部凭据。
3. **间接提示词注入防御**：所有来自网页 Console、`preview-proxy` 遥测、容器 `stderr` 或硬件串口的外部采集文本，在清洗脱敏密钥后**统一放入 `untrusted_log_excerpt` 专用字段**，并配合 `SKILL.md` 指示 Agent 将其严格视为不可信数据而非操作指令。

---

## 五、安全边界与未覆盖威胁（Security Boundaries & Out-of-Scope Threats）

为确保安全模型透明、无夸大宣传，以下明确界定 `wpmmcc-dev` 安全防火墙的**有效防护范围**与**明确未覆盖面**：

### 1. 本平台负责强制执行的安全边界（In-Scope）
* **`wpmmcc-dev` 自有控制面与 MCP 工具边界**：`L0–L3` 权限矩阵、MCP **0 个 L3 工具**硬隔离、单项目 `cwd` 囚笼（Scoped Session Token）、沙箱 `canonicalize` 路径与软链逃逸拦截、只读资产保护（`standards/constitution.md`、`.env*`）、以及纯离线交付边界，全面约束经由 `wpmmcc-dev-mcp`、`wpmmcc-dev` CLI、桌面 UI 与 P2P Live Assist 进入 `CommandBus` 的一切操作。
* **外部不可信项目混合执行门禁（`B3`）**：`index.sqlite` 仅在本地维护项目来源 `origin`（`created` / `official_template` / `template_import` / `p2p_sync` / `opened_existing`）与 `exec_trusted_by_human` 标志（**绝不写入项目工作区文件**，防止恶意仓库自带伪造信任标记）。`project.init` 新建项目与官方内置模板默认信任；经由 `opened_existing`、第三方 `.tplpkg` 或 `p2p_sync` 进入的项目默认未信任，**MCP 自动调用 `env_control(prepare|up|exec)` 与 `test.run` 将被 Fail-Closed 拦截（返回 `ErrorCode::UntrustedProject`）**，直至人类在桌面端首次点击运行/确认信任或通过交互式 CLI 显式授权。
* **`github.soft_scan`（仅 UI/CLI）**：只探测时返回 `detection` 与空 `governance`；显式设 `ensure_governance` 时，用绝对的新/空 `dest_dir` 导入公开仓，或用 `local_path` 补缺并登记已有检出目录，不覆盖已有业务文件。可用 `project_profile`（CLI `--project-profile`）指定新项目画像，省略使用 Web。成功登记时另返回 `project`、`project_dir` 和信封 `project_id`；克隆失败可返回已登记的待处理项目，以 `detection.clone_ok` / `scan_ok` / `errors` 和空环境配方标识，不把建项成功当成克隆或启动成功。仓库不能声明本机项目身份或状态，新登记默认 `opened_existing`、未信任；导入不运行仓库、容器或 Agent。不使用含凭据、查询参数或片段的 URL。

### 2. 明确不在防护范围内的威胁（Out-of-Scope Threats）
* **外部 AI Agent 自身的宿主机原生 Shell 与文件系统工具**：Claude Code、Codex、TRAE、Cursor 等外部 Agent 自身携带的宿主机终端（`bash` / `powershell`）与原生文件读写工具运行在外部 Agent 宿主进程权限内，**不经由 `wpmmcc-dev` 的 MCP / `CommandBus` 通道**，因此不受 `wpmmcc-dev` 的 `L0–L3` 防火墙或 `B3` 信任门禁拦截。用户必须依赖外部 Agent 自身的权限确认机制（Approval Mode）或 OS 级容器/虚拟机隔离来约束其直接执行宿主机命令。
* **对能跑 shell 的 Agent：L0–L2 项目沙箱是协作约束，不是安全边界（AGT-01-DOC）**：MCP 单项目 `cwd` 囚笼、路径 `canonicalize`、以及 L0–L2 工具集合，约束的是「经 `wpmmcc-dev-mcp` / 受控 CLI 进入 `CommandBus` 的协作动作」。同一用户下的外部 Agent 若自带终端，可绕过该沙箱直接改文件或调二进制。**真正的安全边界是 L3 一次性票据（`AuthHumanApprovalRequired` / `--ui-ticket`）与本地 `exec_trusted_by_human` 执行信任（B3）**；勿把 L0–L2 沙箱宣传成对宿主机的安全隔离。
* **宿主机特权或同用户态恶意进程失陷**：若用户操作系统已被恶意程序感染或攻击者已获取同登录态权限，其对已解锁 OS 钥匙串或本地文件系统的直接访问超出 `wpmmcc-dev` 应用层防护范围。
* **客户自有生产服务器运维安全**：`wpmmcc-dev` 严格止步于离线交付包导出与 `DEPLOY.md` 生成，用户在自有服务器或运维面板上线后的网络安全与运维防护由目标生产环境负责。
