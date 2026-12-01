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

吸取早期原型因三端代码膨胀导致业务分裂与安全绕过的教训，新项目将全部业务编排、状态机、锁与权限校验物理收敛在 **`crates/core-bus`** 中。`apps/desktop`、`crates/app-cli`（`wpmmcc-dev`）与 `crates/app-mcp`（`wpmmcc-dev-mcp`）全部严格保持为**零业务逻辑的薄壳适配器**：

```mermaid
flowchart TB
    subgraph Surfaces["四端薄壳入口 (Zero Business Logic)"]
        UI["Tauri 2 桌面端\n(tauri-specta 自动生成强类型客户端)"]
        CLI["wpmmcc-dev CLI\n(clap + --json + --profile)"]
        MCP["wpmmcc-dev-mcp\n(官方 Rust SDK rmcp: stdio / Streamable HTTP)"]
        P2PRPC["iroh P2P 远端受控协助 RPC"]
    end

    subgraph Gate["core-bus 统一拦截中间件"]
        Scope["1. 身份与项目作用域监禁\n(cwd -> Scoped Session Token)"]
        L3["2. L0~L3 权限硬红线拦截\n(L3 绝不注册进 MCP; 非交互拒批)"]
        Lock["3. 单写者守护路由 & 项目互斥锁\n(Daemon Socket / Named Pipe)"]
    end

    subgraph Handlers["CommandBus 领域处理器 & EventBus"]
        Cmd["10 大控制面能力处理器\n(附带软规范 Advisory 检测器)"]
        Events["EventBus 状态广播\n(桌面 UI 毫秒级增量刷新)"]
    end

    UI --> Scope
    CLI --> Scope
    MCP --> Scope
    P2PRPC --> Scope
    Scope --> L3 --> Lock --> Cmd --> Events
    Events -.->|"Tauri Event 增量推送"| UI
```

### 编译期单源类型同步
* **`crates/protocol` + `tauri-specta`**：彻底废除早期脆弱的跨目录符号链接方案，Rust 结构体修改后在构建期直接生成前端 `apps/desktop/src/bindings.ts`（含类型与 IPC 调用封装），并同时用 `schemars` 为 `rmcp` 生成 JSON Schema 2020-12 工具参数定义，确保三端口径永远一致。

---

## 二、十大统一控制面能力与 L0–L3 权限矩阵

系统全部核心能力统一收口为以下 **10 组内部 Command**。其中：
* **L0（只读查询）**：MCP 默认免审批；锁定在当前会话 `project_id`，绝不吐出 `.env` 明文。
* **L1（本地安全写）**：允许在项目沙箱内落盘业务单据与打快照；工作流走**软规范引导**（缺关联文档只加提示不死锁）。
* **L2（受控环境与测试操作）**：操纵多引擎运行时与执行容器内命令；受项目互斥锁保护。
* **L3（人类独占高危红线）**：**`wpmmcc-dev-mcp` 协议层物理不注册**；CLI 检测到非人工交互或无桌面 UI 一次性确认票据（Confirmation Nonce）立即返回 `AUTH_HUMAN_APPROVAL_REQUIRED`。

| 能力域 | 内部 Command ID | `wpmmcc-dev` CLI 语法 | `wpmmcc-dev-mcp` 工具名 | 权限等级与治理规则 |
|---|---|---|---|---|
| **1. 上下文与立项** | `brief.get` / `secret.list_keys` | `wpmmcc-dev brief --json` | `get_project_brief` | **L0** · 按项目类型自适应返回硬件、服务端口、模型或串口摘要与密钥键名（绝不返回明文值）；分级裁剪防上下文爆炸 |
| **2. 需求与增量规范** | `spec.get` / `spec.propose` / `change.delta.list` / `change.delta.create` / `spec.freeze` | `wpmmcc-dev spec <get\|propose\|freeze> --json`<br/>`wpmmcc-dev change <list\|create> --json` | `manage_spec` *(仅 `spec.get` / `spec.propose` / `change.delta.*`；`spec.freeze` 仅限 UI/人类)* | **L0/L1 软规范**（读取/起草基线或 `CHG-xxx` Delta）；**`spec.freeze` 为 L3 人类独占** |
| **3. 澄清与决策** | `decision.list` / `decision.create` / `decision.resolve` | `wpmmcc-dev decision <list\|create\|resolve> --json` | `request_user_decision` *(仅 `decision.create`；`decision.list` 为 CLI/UI L0)* | **L1 发起**（支持立项澄清与方案拍板）；**`decision.resolve` 为 L3 人类独占** |
| **4. 硬件与多引擎环境** | `hw.doctor` / `env.control` | `wpmmcc-dev doctor --json`<br/>`wpmmcc-dev env <status\|prepare\|up\|down\|exec\|logs> --json` | `env_control` *(仅 `env.control`；`hw.doctor` 为 CLI/UI L0 独占)* | **L0/L2** · `hw.doctor` 为 L0，`env.control` 为 L2；支持指定 `--service <id>`；执行前强制 `canonicalize` 路径校验 |
| **5. 看板任务进度** | `board.list` / `board.upsert` / `board.release_lease` / `board.complete` / `board.checklist.toggle` / `board.sync.external` | `wpmmcc-dev board <list\|upsert\|complete\|checklist\|sync\|release-lease> --json` | `update_board_card` *(仅 `board.list` / `board.upsert`；`board.release_lease` 为 CLI/UI L1，`board.complete` / `board.checklist.toggle` / `board.sync.external` 为 L3 人类/UI)* | **L1 软引导**（允许灵活流转；未关联 Spec/未测直接流转挂柔和告警；人类编辑不延长 Agent 租约，`board.release_lease` 支持主动释放租约；`complete`/`checklist.toggle`/`sync.external` 为 L3） |
| **6. 提测与多形态运行** | `test.submit` / `test.run` | `wpmmcc-dev test submit --json`<br/>`wpmmcc-dev test run --target <target_id> --json` | `submit_for_testing` *(仅 `test.submit`；`test.run` 为 CLI/UI L2 独占)* | **L1/L2 软体检** · MCP `submit_for_testing` (`test.submit`) 为 L1 软规范提测，`test.run` 为 L2 受控执行；自动执行冒烟/健康校验，失败附结构化首错提示与柔和告警 |
| **7. 缺陷与闭环** | `issue.list` / `issue.create` / `issue.claim` / `issue.resolve` / `issue.verify` | `wpmmcc-dev issue <list\|create\|claim\|resolve\|verify> --json` | `manage_issues` *(仅 list/create/claim/resolve；`issue.verify` 仅人类)* | **L0/L1** · 支持 `claimed_by` 多 Agent 认领防撞；**`issue.verify`（关闭/打回）为 L3** |
| **8. 资产与运行声明** | `asset.upsert` / `secret.set` | `wpmmcc-dev asset upsert --json`<br/>`wpmmcc-dev secret <list\|set> --json` *(set 仅限 UI 票据)* | `sync_project_assets` *(仅 `asset.upsert`；`secret.set` 为 L3 CLI/UI 独占)* | **L1** · 硬性拒绝修改 `constitution.md` 与读取真实 `.env`；**`secret.set` 为 L3** |
| **9. 时光机与模板/协同** | `vcs.checkpoint.*` / `template.*` / `p2p.*` | `wpmmcc-dev checkpoint <status\|create\|restore>`<br/>`wpmmcc-dev template <pack\|preview\|import\|upgrade>` *(支持 `--clean-skeleton`、`--managed-path`、`--answer`、`--accept-conflict`、`--accept-new-path`)*<br/>`wpmmcc-dev p2p ...` | `vcs_checkpoint` *(仅 `vcs.checkpoint.status` / `vcs.checkpoint.create`；`template.*` 与 `p2p.*` 为 CLI/UI 独占)* | **L1 打快照**；**模板打包支持干净骨架与 `wizard.schema.json` 向导参数、升级冲突保留 `.template-new` 与 opt-in 托管路径；还原、远程 Git Push、P2P 同意宿主机 exec、模板导入/升级/发布均为 L3** |
| **10. 交付打包与导出** | `release.preflight` / `release.prepare` / `release.export` / `deploy.history.list` | `wpmmcc-dev release <preflight\|prepare\|export\|history> --json` | `prepare_release_artifacts` *(仅 prepare)* | **纯离线打包与部署文档生成，零服务器直连**（不连接生产服务器、不收集 SSH/面板凭据）；**`preflight` / `history` 为 L0，`prepare` 为 L2，`export`（生成碰撞免疫 `.tar.gz` 离线包）为 L3 人类独占** |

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
      "service_id": "web-api",
      "workdir": "services/api",
      "kind": "ai_eval",
      "command": "uv run scripts/eval_rag.py --dataset {{dataset}} --top-k {{top_k}}",
      "inputs": [
        { "name": "dataset", "label": "测试集文件", "type": "file", "default": "samples/qa.jsonl" },
        { "name": "top_k", "label": "召回条数", "type": "number", "default": 5 }
      ],
      "smoke_command": "uv run scripts/eval_rag.py --self-check"
    }
  ]
}
```

* **`service_id`（严格闭环校验）**：声明目标命令绑定的 `workspace.toml` 服务标识；若指向未声明的 `service_id`，内核强制 Fail-Closed 拒绝执行（不静默回退到其他服务）。
* **`workdir`（沙箱子目录定位）**：支持指定项目沙箱内的相对工作目录（兼容 `cwd` 别名），执行前经 `canonicalize` 防越界校验并在该子目录下运行。

### 3. `issues/ISS-xxx.json` 与 `changes/CHG-xxx/delta.json`

* **`issues/ISS-xxx.json`**：包含 `issue_id`、`status`（`open | in_progress | ready_for_retest | closed | reopened`）、`claimed_by`（Agent 认领锁与活跃时间戳）、`user_report`（纯白话描述）、`captured_context`（按类型自动挂载 Web 截图 + Console/HTTP 报错、脚本 `exit_code` + `stderr`、硬件串口报文或部署脱敏堆栈）。
* **`changes/CHG-xxx/delta.json`**：借鉴 OpenSpec，只记录本次迭代相对冻结基线的 `added[]`、`modified[]`、`removed[]` 条目与关联 `acceptance_criteria`，防止迭代改动偏离。

### 4. 统一返回信封与防注入日志格式

```json
{
  "protocol_version": "1.0",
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
  "meta": {
    "duration_ms": 420,
    "truncated": false,
    "untrusted_log_excerpt": null,
    "full_log_path": ".wpmmcc-dev/logs/smoke-20261128.log"
  }
}
```

---

## 四、CLI 人机双态规范与智能构建日志压缩

1. **TTY 人类模式 vs `--json` 机器模式**：检测到标准输出为非 TTY 或传入 `--json` 时，**强制关闭 ANSI 颜色、微调动画与进度条**，输出干净单行 JSON；CLI 与守护进程存活时透明经本地 IPC 路由，守护进程关闭时自动降级为带 `fs2` 跨进程文件锁直连内核。
2. **类型感知与智能首错优先日志压缩**：针对 Rust `cargo`、Node `vite/tsc`、Python 等长构建输出，简单截取末尾 50 行会丢失第一条根因报错。`env.exec` 内核采用 **「首条错误块提取（Head Error Block）+ 尾部摘要（Tail）+ `full_log_path`」** 策略，严控单次返回给 Agent 的日志上限为 **50 行或 4KB**。
3. **间接提示词注入防御**：所有来自网页 Console、容器 `stderr` 或硬件串口的外部采集文本，在清洗脱敏密钥后**统一放入 `untrusted_log_excerpt` 专用字段**，并配合 `SKILL.md` 指示 Agent 将其严格视为不可信数据而非操作指令。
