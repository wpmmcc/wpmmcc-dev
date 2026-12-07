# 02 项目管理全生命周期与工程治理

## 1 定位与边界

`wpmmcc-dev` 将每一个工作目录托管为自包含、防误覆、可恢复的标准化工程单元：既保留开发者原有源码的完全所有权，又提供本地索引搜索、只读安全基线、增量影子快照、并行开发工作树（Worktree）、OS 钥匙串密钥代持与点对点/云端共享协同能力。所有项目治理元数据统一隔离在项目目录 `.wpmmcc-dev/`、`standards/`、`specs/` 等约定目录内，绝不向外部模板导出包、P2P 同步包或远程交付包泄漏明文 `.env` 密钥或 Git 私密历史。

---

## 2 架构与代码位置

| 模块 / 文件 | 核心职责 |
|---|---|
| [../../crates/pm-engine/src/lib.rs](../../crates/pm-engine/src/lib.rs) | 项目骨架生成模板、`is_workspace_excluded`、`is_secret_env_filename`、安全目录探测与沙箱路径校验 |
| [../../crates/pm-engine/src/github_scan.rs](../../crates/pm-engine/src/github_scan.rs) | GitHub/本地仓库浅扫描（`soft_scan_public_git`）、框架/Compose 检测及幂等缺失治理文件补全（`ensure_missing_governance_files`） |
| [../../crates/pm-engine/src/index.rs](../../crates/pm-engine/src/index.rs) | SQLite `index.sqlite` 项目表 + FTS5 全文搜索、环境实例与端口租约管理 |
| [../../crates/pm-engine/src/checkpoint.rs](../../crates/pm-engine/src/checkpoint.rs) & [checkpoint_cas.rs](../../crates/pm-engine/src/checkpoint_cas.rs) | 影子时光机：完整/增量快照、恢复冲突预检、CAS 内容寻址存储与恢复异常恢复标记 (`needs-recovery`) |
| [../../crates/pm-engine/src/worktree.rs](../../crates/pm-engine/src/worktree.rs) | 按看板卡片创建隔离 Git 工作树（`.wpmmcc-dev/worktrees/<card_id>`）与专属端口基址分配 |
| [../../crates/pm-engine/src/secrets.rs](../../crates/pm-engine/src/secrets.rs) | `SecretBackend`（OS Keyring 优先，受显式环境变量控制的隔离文件兜底），统一托管项目 `.env` 密钥、账号 Token 与远程凭据 |
| [../../crates/pm-engine/src/watcher.rs](../../crates/pm-engine/src/watcher.rs) | 引用计数型自写入抑制（`EchoSuppressor`）与治理文件外部修改监听 |
| [../../crates/pm-engine/src/orphan_volumes.rs](../../crates/pm-engine/src/orphan_volumes.rs) | 孤儿 Docker 数据卷识别与显式人工清理 |
| [../../crates/pm-engine/src/fs_atomic.rs](../../crates/pm-engine/src/fs_atomic.rs) & [lock.rs](../../crates/pm-engine/src/lock.rs) | 原子临时文件写入、符号链接策略及项目写锁 `ProjectWriteLock` |
| [../../crates/p2p-sync/src/](../../crates/p2p-sync/src/lib.rs) | Ed25519 设备身份、`sync_bundle`（`.syncignore` + LF 归一化）、ChaCha20-Poly1305 E2EE、`DirectSync` LAN/STUN 直连与 Live Assist |
| 桌面端对应视图与组件 | [HomeView.tsx](../../apps/desktop/src/views/HomeView.tsx)、[OverviewTab.tsx](../../apps/desktop/src/components/OverviewTab.tsx)、[WorkspaceSafetyTab.tsx](../../apps/desktop/src/components/WorkspaceSafetyTab.tsx)、[CloudCollabTab.tsx](../../apps/desktop/src/components/CloudCollabTab.tsx)、[workspaceSafetyController.ts](../../apps/desktop/src/controllers/workspaceSafetyController.ts) |

---

## 3 功能清单

### 3.1 项目初始化、索引与工作区安全

| 功能 | 命令 ID | 权限级 | 入口（桌面 · CLI · MCP） |
|---|---|---|---|
| 标准项目初始化 | `project.init` | `L2ControlledEnv` | 桌面 (`NewProjectWizard`) · CLI (`init`) · 无 MCP |
| 智能容器规则装配并初始化 | `project.smart_init` | `L2ControlledEnv` | 桌面 (`NewProjectWizard`) · CLI (`init --archetype/...`) · 无 MCP |
| GitHub/本地仓库软扫描与治理补全 | `github.soft_scan` | `L2ControlledEnv` | 桌面 · CLI (`github soft-scan`) · 无 MCP |
| 列出本地已索引项目 | `project.list` | `L0Read` | 桌面 (`HomeView`) · CLI (`projects list`) · 无 MCP |
| SQLite FTS5 搜索项目 | `project.search` | `L0Read` | 桌面 · CLI (`projects search`) · 无 MCP |
| 重建项目工作区索引 | `project.reindex` | `L1LocalSoftWrite` | 桌面 · CLI (`projects reindex`) · 无 MCP |
| 删除受管项目目录 | `project.delete` | `L3HumanOnly` | 桌面 · CLI（需票据） · 无 MCP |
| 获取/配置 Git 远端仓库 | `project.git_remote.get` / `set` | `L0Read` / `L3HumanOnly` | 桌面 (`WorkspaceSafetyTab`) · CLI · 无 MCP |
| 列出/清理孤儿数据卷 | `project.orphan_volumes.list` / `clear` | `L0Read` / `L3HumanOnly` | 桌面 · CLI · 无 MCP |

### 3.2 检查点、Worktree 与密钥管理

| 功能 | 命令 ID | 权限级 | 入口（桌面 · CLI · MCP） |
|---|---|---|---|
| 查询影子检查点状态/创建检查点 | `vcs.checkpoint.status` / `create` | `L0Read` / `L1LocalSoftWrite` | 桌面 · CLI · MCP (`vcs_checkpoint`) |
| 恢复冲突预检 / 执行检查点回滚 | `vcs.checkpoint.restore_preview` / `restore` | `L0Read` / `L3HumanOnly` | 桌面 · CLI（需票据） · 无 MCP |
| 列出并行 Git Worktree | `worktree.list` | `L0Read` | 桌面 · CLI (`worktree list`) · 无 MCP |
| 创建 / 清理卡片专属 Worktree | `worktree.create` / `remove` | `L3HumanOnly` | 桌面 · CLI（需票据） · 无 MCP |
| 列出环境密钥名与就绪状态（绝不返回明文） | `secret.list_keys` | `L0Read` | 桌面 · CLI (`secret list`) · MCP (`get_project_brief`) |
| 写入项目环境密钥至 OS Keyring Vault | `secret.set` | `L3HumanOnly` | 桌面 (`WorkspaceSafetyTab`) · CLI（需票据） · 无 MCP |

### 3.3 P2P 增量协同、Live Assist 与云共享

| 功能 | 命令 ID | 权限级 | 入口（桌面 · CLI · MCP） |
|---|---|---|---|
| 本机设备身份 / 增量包环境核验 | `p2p.identity` / `p2p.env_check` | `L0Read` | 桌面 (`CloudCollabTab`) · CLI (`p2p ...`) · 无 MCP |
| 打包 / 差异比对 / 应用本地 `.syncpkg` | `p2p.sync.pack` / `diff` / `apply` | `L1` / `L0` / `L3HumanOnly` | 桌面 · CLI (`p2p pack/diff/apply`) · 无 MCP |
| 提交 / 审批好友实时协作协助请求 | `p2p.assist.propose` / `approve` | `L2` / `L3HumanOnly` | 桌面 · CLI · 无 MCP |
| 查询中继收件箱 / 加密推送 / 加密拉取 | `p2p.sync.inbox` / `p2p.net.push` / `p2p.net.pull` | `L0` / `L2` / `L3HumanOnly` | 桌面 · CLI (`p2p push/pull/sync-inbox`) · 无 MCP |
| 云账号会话 / PKCE 换码 / 登录 / 登出 | `cloud.session.status` / `auth.exchange` / `login` / `logout` | `L0Read` / 3×`L3HumanOnly` | 桌面 · CLI (`cloud ...`) · 无 MCP |
| 共享项目列表 / 邀请 / 邀请收件箱 / 响应 | `cloud.shared_projects.list` / `invite` / `invitation.*` | `L0` / `L3` / `L0` / `L3` | 桌面 · CLI (`cloud ...`) · 无 MCP |

---

## 4 业务流

```mermaid
flowchart LR
    Init["创建项目\n(init / smart_init / github.soft_scan / 模板实例化)"] --> Guard{"非空目录检查\n(overwrite=true 先自动建快照)"}
    Guard --> Layout["生成标准治理骨架与 .wpmmcc-dev/"]
    Layout --> Index["写入 index.sqlite & FTS5 全文索引"]
    Index --> Dev["日常开发\n(Keyring 密钥 + Worktree 并行 + 检查点保护)"]
    Dev --> Collab["可选协作分支\nP2P .syncpkg (E2EE) / 共享项目邀请 / 活体模板"]
    Dev --> Restore["异常回退\nvcs.checkpoint.restore_preview -> L3 restore"]
```

---

## 5 数据与存储

由 `write_initialized_project_files`（[crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs)）创建的标准项目目录布局如下：

| 路径 | 角色与属性 |
|---|---|
| `wpmmcc.json` | 项目核心元数据（`project_id`、`slug`、`profile`、`mode`、`spec_frozen`、`code_baseline`），受保护避免 Agent 越权改写 |
| `workspace.toml` & `run.json` | 多引擎服务拓扑声明与运行目标配置（支持 `sync_project_assets` 更新 `run.json`） |
| `.env.prod.example` | 无真实凭据的生产环境变量样例模板 |
| `standards/constitution.md` | 项目级工程与安全红线（人类维护，对 Agent 严格只读） |
| `specs/charter.md`、`specs/`、`changes/` | 项目章程、冻结规格书与 OpenSpec 变更增量目录 |
| `board/`、`issues/`、`decisions/`、`knowledge/`、`docs/` | 看板卡片、人工缺陷单、澄清决策卡、经验知识库与项目文档目录 |
| `AGENTS.md`、`.agents/skills/wpmmcc-workflow/SKILL.md` | 自动生成面向外部 AI Agent 的工作规范与工作流技能说明书 |
| `.wpmmcc-dev/{checkpoints,logs,artifacts,remote-plan.json}` | 内部运行期目录；`is_workspace_excluded` 强制将其从快照、模板包及同步包中排除，`github.soft_scan` 会确保写入 `.gitignore` |

---

## 6 安全与权限

- **防误覆初始化机制**：当目标目录非空且未传入 `overwrite = true` 时直接拒绝；即使传入 `overwrite = true`，也会先调用 `create_checkpoint` 创建回滚锚点再覆写。
- **隔离排外清单**：`is_workspace_excluded` 自动屏蔽 `.wpmmcc-dev`、`.git`、`node_modules`、`target`、`.venv`/`venv`、`releases`、各主流 Agent 本地配置（如 `.cursor/mcp.json`、`.codex/config.toml` 等）以及除 `.example`/`.sample` 外的全部 `.env*` 密钥文件。
- **恢复与信任防线**：检查点恢复前先提供冲突差异清单（`preview_restore_conflicts`）；恢复异常时自动标记 `needs-recovery`；恢复完成后同步清理已失效的 P2P 基线（`invalidate_sync_baselines_after_restore`）。
- **密钥隔离策略**：`SecretBackend` 优先使用宿主机 OS Keyring（仅 CI/无头或显式 `WPMMCC_SECRET_BACKEND=file` 时回退加密限制权限本地库），对 Agent `secret.list_keys` 仅暴露键名与配置布尔值。

---

## 7 测试与验证

| 测试位置 | 测试内容 | 实测状态（2026-12-07） |
|---|---|---|
| `crates/pm-engine` 单测 & 集成测试 | 检查点/CAS 恢复、并发写入抑制、`worktree` 端口隔离、Vault 不泄漏项目目录、FTS5 搜索防注入、`github_scan` 治理补全、孤儿卷与包上限拦截 | `wpmmcc-pm-engine`: **85 + 1 passed** |
| `crates/p2p-sync` 单测 | Ed25519 身份、ChaCha20-Poly1305 E2EE、`.syncignore` 与 `.env` 屏蔽、增量同步与冲突保留 | `wpmmcc-p2p-sync`: **29 passed** |
| `crates/core-bus` 单测 | 沙箱越界与只读红线拦截、`l3_ui_tickets` 单次绑定、P2P 恢复基线失效联动 | 含在 **93 passed** 中 |
| 桌面前端测试 (`apps/desktop/tests`) | `workspaceSafetyTab.test.mjs`（16 项，覆盖密钥隔离、L3 队列、并发切换竞态与 `ConfirmL3Modal`） | **16 passed** |
| E2E 脚本 | `scripts/verify-git-import-e2e.py`、`scripts/verify-template-object-restore-e2e.py`、`scripts/run-product-qa-collab-deep.py` | 见 [11-test-matrix.md](./11-test-matrix.md) |

---

## 8 相关文档

- 上位需求与协同文档：[../01-business-architecture-and-commercialization.md](../01-business-architecture-and-commercialization.md)、[../08-p2p-collaboration-cloud-and-billing.md](../08-p2p-collaboration-cloud-and-billing.md)
- 项目架构设计参考：[../architecture/05-project-centric-management-and-vcs.md](../architecture/05-project-centric-management-and-vcs.md)、[../architecture/08-business-flow-access-github-soft-bootstrap.md](../architecture/08-business-flow-access-github-soft-bootstrap.md)
- 下一篇阅读：[03-requirements-and-spec.md](./03-requirements-and-spec.md)
