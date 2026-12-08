# 数据、配置与协议兼容性规范（Compatibility & Migration Spec）

> 本规范为 `wpmmcc-dev` 持久化数据库、扁平配置/状态文件、检查点存储引擎及控制面通信协议的权威兼容性契约。所有涉及落盘格式或协议演进的 PR 必须严格遵守本规范，并与仓库根 [AGENTS.md](../AGENTS.md) 及 [DOC-05](./05-unified-control-plane-cli-mcp-protocol.md) 保持一致。

---

## 一、显式版本声明总表

所有落盘文件与协议载荷均必须携带显式版本号，禁止依赖隐式结构猜测。

### 1. 通信协议与工具契约版本

| 协议层 | 权威常量（`crates/protocol/src/lib.rs`） | 当前版本 | 兼容窗口与协商规则 |
|---|---|---|---|
| **CommandBus / Owner 协议** | `PROTOCOL_VERSION` / `MIN_SUPPORTED_PROTOCOL_VERSION` | `"2.0"` | 接受 `1.0..=2.x`；拒绝 `0.*`、`>=3.*` 或非法版本串并返回 `ErrorCode::UnsupportedProtocolVersion` |
| **MCP 工具契约** | `MCP_CONTRACT_VERSION` | `"2.1"` | 固定暴露 **11 个 L0–L2 工具**（10 个领域工具 + 正交 `manage_operation`）、**0 个 L3**、stdio-first |

### 2. SQLite 数据库版本（`PRAGMA user_version`）

数据库位于 `profile.data_dir`（默认 `~/.wpmmcc-dev/`，隔离模式 `~/.wpmmcc-dev-<profile>/`），均在 `schema_migrations` 表登记已执行迁移记录，并以 `PRAGMA user_version` 作为权威版本水位：

| 数据库文件 | 权威 `user_version` | 负责模块 | 核心表与演进摘要 |
|---|---|---|---|
| **`index.sqlite`** | **v6** | `crates/pm-engine/src/index.rs` | 可重建衍生查询索引（`projects`、`search_fts` FTS5）；v3→v4 拆出控制面表前执行一次性的安全备份并支持崩溃断点续迁；**v4→v5** 补齐 B3 本地独占信任元数据列（`origin` / `exec_trusted_by_human`，**绝不写入项目工作区文件**）；**v5→v6** H02 增加 `trusted_root_path` / `trusted_at`，执行信任绑定规范化根路径 |
| **`control.sqlite`** | **v5** | `crates/pm-engine/src/index.rs`<br/>`crates/core-bus/src/owner.rs` | 权威控制面状态库：`port_leases`、`l3_ui_tickets`、`l3_pending_requests`、`command_audit_logs`、`agent_runs`（按 `(session_id, card_id, issue_id)` 隔离），以及 **v5 `operations` 表**（将 `project_scope` 与 `request_fingerprint` 原子合入 SQLite 同事务提交，彻底废弃旧版 4096 条侧车 JSON） |

> 云端 `apps/cloud-api` 维护 SQLite 与 PostgreSQL 16 双后端迁移（`apps/cloud-api/migrations/0001_*.sql` 起顺序编号），任何表结构变更须双后端同步推进并保持 `PRAGMA`-free 的纯标准 PostgreSQL SQL。

### 3. 版本化扁平 JSON / TOML 文件

| 文件路径 | 当前 `schema_version` | 所属模块 | 迁移策略与损坏处理 |
|---|---|---|---|
| **`<project>/wpmmcc.json`** | `"1.0"` | `crates/protocol`<br/>`crates/core-bus` | 加载时校验版本；遇到未知未来版本（如 `"99.0"`）直接 Fail-Closed 拒绝，严禁降级覆盖 |
| **`<project>/run.json`** | `"1.0"` | `crates/protocol`<br/>`crates/pm-engine`<br/>`crates/preview-proxy` | 共用严格解析器 `parse_and_validate_run_manifest`；仅接受白名单字段 + 可选 `extensions`，拒绝旧废弃字段（如 `kind`）与未知未来版本 |
| **`<project>/workspace.toml`** | `"1.0"` | `crates/env-providers` | 严格白名单解析；拒绝未知顶级键、非法 `provider` 及不支持的 `schema_version` |
| **`<profile>/host-admission.json`** | `"1.0"` | `crates/core-bus` | 可选宿主启动门槛；已存在但损坏、版本不符或为符号链接时拒绝重型启动，不覆盖文件 |
| **`<project>/.wpmmcc-dev/env-schema.json`** | `"1.0"` | `crates/pm-engine/src/secrets.rs` | 仅存密钥**键名与修订元信息**（永不存明文值）；原子写入 |
| **`<profile>/secrets-vault.json`** *(及历史 `secrets-fallback.json`)* | `"1.0"` | `crates/pm-engine/src/secrets.rs` | 受 Profile 级 `fs2` 串行锁与 `0600` 权限保护；兼容读取旧版扁平键值映射并在写入时无损升级为版本化信封；**文件损坏时严格 Fail-Closed，绝不视为空表 `{}` 静默覆写（`K16`）** |
| **`<profile>/trusted-template-registries.json`** | `"1.0"` | `crates/core-bus/src/lib.rs` | 模板注册表 Ed25519 公钥固定存储；非普通文件/符号链接/空文件/JSON 损坏/空条目均立即返回 **`ErrorCode::CorruptTrustStore`** 并阻断安装，绝不回退静默 TOFU；仅允许人类 L3 执行 `wpmmcc-dev template trust-reset` 先备份 `.corrupt-*` 再重置 |
| **`<project>/.wpmmcc-dev/board-sync-state.json`** | `"1.0"` | `crates/pm-engine/src/issue_sync.rs` | 存储 `external_to_local`、`local_to_external` 及上次同步三向基线快照（`K13` 冲突检测）；兼容读取旧版纯映射文件并按需升级；JSON 损坏时 Fail-Closed 报错，防止误清空映射导致远端重复创建 Issue |
| **`<project>/.wpmmcc-dev/export-history.json`** | `"1.0"` | `crates/delivery/src/lib.rs` | 离线交付审计历史；遇到损坏文件先备份至 `.corrupt-<ts>.bak` 再恢复写入，严禁静默丢失历史 |
| **`<profile>/cloud-session.json` / `daemon.json`** | 协议 `v2` | `crates/core-bus` | `0600` 权限原子写、拒绝符号链接；`cloud-session.json` 严格绑定 `api_base_url`，`daemon.json` 绑定 `owner_instance_id` 与 `epoch` |
| **`registry/mirrors.json` / `registry/agent-adapters.json`** | `"1.1"` / `"2.0"` | `crates/runtime-mgr`<br/>`crates/agent-adapters` | 轨道 B Ed25519 签名校验清单，按 `schema_version` 严格校验后生效 |

---

## 二、加载期顺序迁移原则（Load-Time Sequential Migration）

1. **严格单步顺序推进**：版本升级必须按 `v0 → v1 → v2 → ... → vN` 逐级执行，严禁跨级跳步或依赖隐式副作用。
2. **原子事务与幂等续迁**：
   - SQLite 迁移在 `IMMEDIATE` 事务内完成 DDL/数据搬移、`schema_migrations` 登记与 `PRAGMA user_version` 推进；跨库拆分（如 v3 → v4 的 `index.sqlite` / `control.sqlite` 拆分）须在迁移前创建一次性备份，并保证中途崩溃重启后可幂等恢复而不覆写已落盘控制状态。
   - 扁平 JSON 迁移统一通过 `pm-engine::fs_atomic`（UUID 临时文件 + RAII 清理 + 写入前设置权限 + `sync_all` + 原子重命名）落盘。
3. **迁移夹具回归测试**：每引入一个新版本 `v(N+1)`，必须配套一个冻结的 `vN` 历史样本测试，验证升级无损且重入幂等。

---

## 三、绝不覆写损坏或未来版本文件（Fail-Closed Iron Rule）

面对**损坏文件**或**更高版本写入的文件（`file_version > CURRENT_VERSION`）**，内核统一执行以下不可违背红线：

1. **未来版本只拒不写**：检测到高于当前二进制支持范围的 `schema_version` 或 `PRAGMA user_version` 时，立即返回明确错误（如 `UnsupportedProtocolVersion` / `ValidationFailed`）提示用户升级客户端；**在任何迁移或业务写之前**同时校验 `index.sqlite` 与 `control.sqlite`（R02）；**绝不允许以旧结构重新序列化并截断未知字段**。
2. **损坏文件原样保留、Fail-Closed 阻断**：
   - **信任库防护（`CorruptTrustStore`）**：`trusted-template-registries.json` 若被截断、格式错误、为空或被替换为符号链接，一律返回 `ErrorCode::CorruptTrustStore` 阻断模板安装，绝不静默清空并回退到自动 TOFU。
   - **密钥库防护（`secrets-vault.json`，`K16`）**：读取 `secrets-vault.json`（或 `secrets-fallback.json`）遇 JSON 解析失败或 I/O 损坏时，必须直接返回错误并保留原始损坏文件；**严禁回退为 `BTreeMap::new()`**，避免下一次 `set_secret` 覆写抹除全部已有密钥。
   - **检查点恢复中断防护（`J01`/`J02`/`ErrorCode::RecoveryRequired`）**：恢复过程写盘失败且自动回滚失败时，保留 `needs_recovery` 标记阻断后续写入，并在错误中携带 `safety_checkpoint_id`；`find_project_root` 遇项目专属损坏标记（`.wpmmcc-dev/checkpoints` 或 `.wpmmcc-dev/write.lock`，严格排除 `profile.data_dir`）即停止向上回退，保证损坏项目仍可通过 `VcsCheckpointRestore` 找回。
   - **仅在人类显式 L3 指令或只增审计日志场景允许归档重建**：且重建前必须将原损坏文件原子改名留档为 `.corrupt-<timestamp>.bak`，不得静默覆盖。

---

## 四、临时兼容层标注约定（`// compat:` Convention）

为防止历史兼容代码演变为永久技术债，仓库内所有向后兼容 shim、旧字段别名或双格式读取逻辑，必须紧邻实现添加单行可检索注释：

```rust
// compat: since <version/date>, remove from <milestone>
```

示例：

```rust
// compat: since 0.1.0/2026-12-01, remove from v1.0-ga — accept legacy flat secrets-vault.json map without schema_version envelope
// compat: since 0.1.0/2026-12-01, remove from v1.0-ga — read-only restore compatibility for legacy .wpmmcc-dev/checkpoints/*.tar.zst
```

* Code Review 拒绝未标注移除里程碑的临时兼容逻辑。
* 每个主里程碑封版前执行 `rg "// compat:" crates/ apps/` 审视并清理到期兼容层。

---

## 五、影子时光机检查点双引擎兼容规范（Legacy `.tar.zst` + Phase 2 BLAKE3 CAS）

Phase 2 将默认检查点存储升级为位于项目目录之外的 **BLAKE3 内容寻址去重对象库（CAS）**，同时完整保留对 Phase 1 历史 `.tar.zst` 快照的**只读恢复兼容**：

| 维度 | Phase 2 默认引擎（`storage_engine: "blake3_cas"`） | 历史兼容引擎（`storage_engine: "tar_zst"`） |
|---|---|---|
| **存储路径** | `profile.data_dir/checkpoints/<project_id>/`（含 `objects/` BLAKE3+zstd 内容对象与 `manifests/<checkpoint_id>.json`） | `<project>/.wpmmcc-dev/checkpoints/CP-*.tar.zst` 与 `CP-*.json` |
| **读写策略** | 读写主引擎：流式分块去重（跨快照零冗余、不污染项目目录）、遵循 `.gitignore` 并强制排除 `.git`/`.env*`/`node_modules`、配套 **24h 保护期 GC** | **只读恢复兼容（Read-Only Restore）**：`list_checkpoints` 合并列出历史 `.tar.zst` 与 CAS 快照；`restore_checkpoint` 按 `storage_engine` 自动路由解压还原 |
| **范围与语义** | 支持 `scope: "full" \| "delta"`（同步前安全快照仅录受影响路径 + `paths_to_delete_on_restore`，绝不全清工作区） | 同样支持 Phase 1 加固后的 `full` / `delta` 范围与流式 SHA-256 校验 |
| **权限与软链（`K27` / `I02`）** | 保留 POSIX 权限位（`mode & 0o777`）；不将符号链接打包入档，恢复时跳过并**原地保留所有不冲突符号链接** | 统一走相同的两趟预检、停服排空、POSIX 权限恢复、原地保留不冲突软链及失败 `needs_recovery` 状态机 |
| **生命周期** | 随项目删除或在 24h GC 窗口后按保留策略回收未引用对象 | 不再主动生成为默认格式（除非兼容模式）；历史包保留可读直至用户手动清理或项目删除 |
