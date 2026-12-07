# 09 远程服务器部署控制面与 Secret Broker

## 1 定位与边界

**状态分层（2026-12，对公文案必须遵守）**

| 层级 | 含义 | 当前范围 |
|---|---|---|
| **已实现最小切片** | 可按 Secret-Broker 规则做发布候选验收的主路径 | Direct SSH Compose · OS Keyring 凭据 · L0 `remote probe` · L3 `deploy`/`rollback` · 脱敏日志 · 离线 `.tar.gz` 永久保留 · MCP **0** `remote.*` L3 |
| **实验** | 代码/Mock 可达，**不得**写成对公默认能力 | 部分面板连接器（Mock/白名单探测）· 原生 WinSW/launchd 路径加深 · Staging 租约 UI |
| **未对公开放** | 无生产联调或未纳入免费桌面承诺 | 真实公网 VPS / 商业面板生产实例 · 完整多机 DAG · Swarm / K3s · 全量 W12/W13 面板矩阵（见 [ARCH-18](../architecture/18-remote-deployment-broker-and-plan.md)） |

远程部署为公开免费桌面的**可选演示**，不挡 [ARCH-19](../architecture/19-public-release-execution-plan.md) 免费桌面终点；付费/协作见 [ARCH-21](../architecture/21-paid-collab-separate-signoff.md)。

`wpmmcc-dev` 在远程部署中扮演**配置决策台、权限网关与密钥代持中间层（Secret Broker）**：

- **零明文私钥/Token 暴露架构**：所有 SSH 私钥、密码短语、主机指纹与面板 API Token 仅在宿主机 OS Keyring / `SecretBackend` 中加密托管；磁盘上的目标台账（`remote-targets.json`）与项目部署方案（`.wpmmcc-dev/remote-plan.json`）只保存索引引用（`ssh_key_ref` / `api_token_ref`），Agent 与外部 CLI **永远读取不到真实凭证明文**。
- **人类与 Agent 分工协同**：用户或 AI Agent 可通过 `remote.plan.propose`（`L1LocalSoftWrite`）提交方案变更草案并查看可视化差异（`remote.plan.diff`），最终落盘（`remote.plan.apply`）由人类 L3 审批拍板；Staging 可由人类授予限时免密租约以便高频迭代，Production 严格锁定逐次一次性票据审批。
- **单机容器、裸金属原生守护、主流面板与多机编排并重**：覆盖单机 Docker、Linux `systemd` / macOS `launchd` / Windows `WinSW` + `Caddy` 自动 HTTPS、8 家轻量服务器面板 REST API（纯 `reqwest` + `rustls`，零 GPL 源码嵌入）以及多机拆分与集群上线——其中**仅上表「已实现最小切片」可对公默认承诺**，其余标实验或未开放。
- **验证边界声明**：当前代码基线已完成本地实时 Mock HTTP/面板服务（1Panel v2 / 宝塔白名单分类等）、SSH 客户端协议单测及 Staging/Production 租约隔离 E2E 闭环验证；**尚未在真实公网 VPS、生产域名 TLS 或各商业面板真实生产实例上做公网联调**（= 未对公开放）。
- **规则锁定**：上位规则已按 Q26–Q29 锁定 Secret-Broker；发行门禁见 ARCH-19 G0。

---

## 2 架构与代码位置

| 模块 / 文件 | 核心职责 |
|---|---|
| [../../crates/remote-deploy/src/lib.rs](../../crates/remote-deploy/src/lib.rs) | 远程编排总入口：`probe_plan`、`diff_plan`、`deploy_plan`（含健康检查超时自动回滚 `HEALTHCHECK_TIMEOUT_ROLLED_BACK`）、`fetch_service_logs`、`rollback_plan` |
| [../../crates/remote-deploy/src/broker.rs](../../crates/remote-deploy/src/broker.rs) | Secret Broker：`store_target_secrets`、`load_target_auth`、`purge_target_secrets` 及全程输出脱敏过滤器（`scrub_remote_output`） |
| [../../crates/remote-deploy/src/config.rs](../../crates/remote-deploy/src/config.rs) | `remote-targets.json` 与 `.wpmmcc-dev/remote-plan.json` 存储、标识符/域/策略白名单校验、方案 Diff、提案草案（`remote-plan-deltas/`）与应用逻辑 |
| [../../crates/remote-deploy/src/topology.rs](../../crates/remote-deploy/src/topology.rs) | Kahn 拓扑 DAG 波次计算（`build_deployment_waves`，拦截环状依赖）、`preferred_node_interconnect_addr` Mesh 内网优先解析、`resolve_binding_cross_node_env` 与拓扑安全告警 |
| [../../crates/remote-deploy/src/ssh.rs](../../crates/remote-deploy/src/ssh.rs) & [drivers/ssh_container.rs](../../crates/remote-deploy/src/drivers/ssh_container.rs) & [drivers/ssh_native.rs](../../crates/remote-deploy/src/drivers/ssh_native.rs) | SSH/SFTP 会话抽象、主机指纹校验（`host_key_sha256`）、`shell_single_quote` 防注入及直接 SSH 容器/原生部署驱动 |
| [../../crates/remote-deploy/src/supervisors/mod.rs](../../crates/remote-deploy/src/supervisors/mod.rs) | 裸金属 OS 原生守护配置渲染器：`render_systemd_service`、`render_launchd_plist`、`render_winsw_xml` 与 `render_caddyfile` |
| [../../crates/remote-deploy/src/drivers/panels.rs](../../crates/remote-deploy/src/drivers/panels.rs) | 8 款服务器面板 REST 连接器：`sign_1panel_headers`、`sign_baota_token`、宝塔 IP 白名单识别（`PanelIpWhitelistBlocked`）与统一探针/发布/回滚 |
| [../../crates/remote-deploy/src/drivers/cluster.rs](../../crates/remote-deploy/src/drivers/cluster.rs) | 4 类集群辅助渲染：`fanout_lb_pool`（Caddy LB）、`docker_swarm`（Overlay Stack）、`panel_cluster`、`k3s_gitops`（K3s Deployment + Service YAML） |
| [../../crates/core-bus/src/lib.rs](../../crates/core-bus/src/lib.rs) | 分发 13 个 `remote.*` 指令，强制执行 Staging 租约与 Production 逐次票据双轨鉴权 |
| 桌面端组件 | [RemoteDeployPanel.tsx](../../apps/desktop/src/components/RemoteDeployPanel.tsx) & [DeliveryTab.tsx](../../apps/desktop/src/components/DeliveryTab.tsx) |

---

## 3 功能清单

### 3.1 13 个 `remote.*` 控制面指令矩阵

| 功能 | 命令 ID | 权限级 | 入口与约束 |
|---|---|---|---|
| **节点与目标库存档** | `remote.target.list` | `L0Read` | 桌面 / CLI；只返回脱敏摘要（`RemoteTargetSummaryDto`） |
| | `remote.target.upsert` / `remote.target.remove` | `L3HumanOnly` | 桌面 (`RemoteDeployPanel`) / 凭票 CLI；凭据直入 Keyring |
| **方案查看与修订** | `remote.plan.get` / `remote.plan.diff` | `L0Read` | 桌面 / CLI；展示当前激活方案、修订号及提案改动 Diff |
| | `remote.plan.propose` | `L1LocalSoftWrite` | CLI / Agent 均可提交；写入草案队列，带 `expected_revision` 防并发覆盖 |
| | `remote.plan.apply` | `L3HumanOnly` | 桌面审批或 `--ui-ticket` 应用生效方案 |
| **探测、发布、日志与回滚** | `remote.probe` | `L0Read` | 只读巡检 DAG 拓扑所有目标节点连通性、硬件/架构兼容性及 Mesh 告警 |
| | `remote.logs` | `L0Read` | 拉取目标服务日志（输出经 `scrub_remote_output` 实时脱敏） |
| | `remote.deploy` | `L3HumanOnly`（Staging 租约免密） | 打包干净产物 -> 按 DAG 分波次下发 -> 健康检查失败可触发自动回滚 |
| | `remote.rollback` | `L3HumanOnly`（Staging 租约免密） | 定向按服务或整套方案回滚至上一版本（默认保留数据卷与远端实环境变量） |
| **Staging 临时租约管理** | `remote.lease.grant` | `L3HumanOnly` (`SURFACES_UI_ONLY`) | **仅限桌面 UI 签发**，CLI 禁止触发；TTL `5..=1440` 分钟，Production 严禁授予 |
| | `remote.lease.revoke` | `L3HumanOnly` | 随时提前吊销 Staging 租约，立即恢复 Fail-Closed 拦截 |

### 3.2 5 种部署策略、9 种连接驱动与 4 类集群模式

| 维度 | 枚举值（源码常量） | 技术实现细节 |
|---|---|---|
| **5 部署策略** (`VALID_STRATEGIES`) | `direct_ssh_container`<br/>`direct_ssh_native`<br/>`panel_connector`<br/>`multi_split`<br/>`multi_cluster` | 单机容器直连 / 单机裸金属原生进程（systemd+Caddy等） / 托管面板 API 发布 / 多机按服务拆分绑定 / 多节点集群副本部署 |
| **9 连接类型** (`VALID_CONNECTION_KINDS`) | `ssh` + 8 面板：<br/>`panel_1panel_v2` · `panel_bt_aapanel` · `panel_coolify_v4` · `panel_dokploy` · `panel_komodo` · `panel_portainer` · `panel_caddy_admin` · `panel_casaos` | 全部基于自研 Rust SSH 客户端或 MIT/Apache 兼容 HTTP 客户端外接，零 GPL 代码污染 |
| **4 集群模式** (`cluster.rs`) | `fanout_lb_pool` · `docker_swarm` · `panel_cluster` · `k3s_gitops` | 支持 Caddy 负载均衡池、Swarm `start-first` 自动回滚栈、面板集群透传及标准 K3s YAML |
| **4 裸金属原生管理** (`supervisors/mod.rs`) | `systemd` (Linux) · `launchd` (macOS) · `WinSW` (Windows) · `Caddy` (反代/HTTPS) | 自动注入环境变量、工作目录与日志重定向配置，不依赖 Docker 运行轻量后端 |

---

## 4 业务流

### 4.1 零明文 Secret Broker 与 Staging/Production 双轨授权流

```mermaid
sequenceDiagram
    participant Human as 人类用户 (桌面端)
    participant Agent as Agent / CLI
    participant Bus as Owner CommandBus
    participant Vault as SecretBackend (OS Keyring)
    participant Target as 目标节点 (SSH / 面板 API)

    Human->>Bus: 1. L3 remote.target.upsert (登记主机与密钥/Token)
    Bus->>Vault: 存储真实私钥/Token (仅写 ref 到 remote-targets.json)
    Agent->>Bus: 2. L1 remote.plan.propose (提交方案修改草案)
    Human->>Bus: 3. L3 remote.plan.apply (审核 Diff 后激活方案)
    alt Staging 方案且已授予限时租约
        Human->>Bus: L3 remote.lease.grant (UI-only, TTL 5~1440m)
        Agent->>Bus: remote.deploy (无需 --ui-ticket)
        Bus->>Vault: broker::load_target_auth 后台取密签名
        Bus->>Target: 执行分波次发布并返回 scrub 脱敏结果
    else Production 方案
        Agent->>Bus: remote.deploy (无 --ui-ticket)
        Bus-->>Agent: 拦截 AUTH_HUMAN_APPROVAL_REQUIRED
        Human->>Bus: 桌面审核 -> 签发一次性 --ui-ticket 放行执行
    end
```

### 4.2 多机依赖 DAG 分波发布、内网解析与自动回滚流

```mermaid
flowchart LR
    Plan["加载激活 RemotePlanProfileDto"] --> DAG["topology::build_deployment_waves\nKahn 拓扑排序 + 环路检测"]
    DAG --> Bundle["delivery::prepare_release_bundle_with_docker\n生成纯净配置与产物树"]
    Bundle --> WaveLoop["按 Wave 0..N 顺序遍历各服务节点"]
    WaveLoop --> Mesh["解析上游端点与密钥分片:\npreferred_node_interconnect_addr\n优先 mesh_ip -> LAN -> 公网"]
    Mesh --> Apply["drivers::select_driver 执行节点部署\n保持 preserve_volumes & preserve_remote_env"]
    Apply --> Health{"目标节点健康探测通过?"}
    Health -->|"是"| Record["登记 service_endpoints\n继续下一波次"]
    Health -->|"否"| AutoRB["触发自动回滚 rollback()\n返回 HEALTHCHECK_TIMEOUT_ROLLED_BACK"]
```

---

## 5 数据与存储

- **`<profile>/remote-targets.json`**（`RemoteTargetsStore`）：全局服务器目标台账。包含 `target_id`、`display_name`、`env_tier`（`staging` / `production`）、`connection_kind`、`host`、`mesh_ip`、`port`、`capabilities`/`labels` 以及纯索引化的 `StoredSshConfig` / `StoredPanelConfig`。
- **`<project>/.wpmmcc-dev/remote-plan.json`**（`StoredRemotePlan`）：项目级部署方案文件，包含单调递增 `revision`、`active_profile` 与多套 `RemotePlanProfileDto`（策略、绑定关系 `bindings[]`、依赖声明 `depends_on[]`、互联模式 `interconnect = "tailscale_mesh_preferred"`、`tls_mode = "caddy_auto"` 与可选 `cluster_spec`）。
- **`<project>/.wpmmcc-dev/remote-plan-deltas/`**：存放尚未被人类审阅应用的 `StoredPlanProposal` 提案卡片及差异预览行。
- **`control.sqlite` 中的 Staging 租约表**：`RemoteStagingLeaseRecord` 存储 `lease_id`（`rlease_*`）、绑定 `target_profile`、锁定 `target_ids_json`、限定允许指令列表 `["remote.deploy", "remote.rollback"]` 及 `expires_at_ms` / `revoked_at_ms`。

---

## 6 安全与权限

- **Staging 与 Production 严格物理解耦**：`handle_remote_staging_lease_grant` 除要求桌面 UI 直发（拦截所有 CLI 来源的授予请求）与校验 `env_tier != "production"` 外，还会遍历计划绑定的每一个目标节点确保全部 `target.env_tier == "staging"`，防止“借壳 Staging 方案夹带 Production 节点”。
- **输出全程秘密擦除**：无论是正常状态报告、日志拉取（`fetch_service_logs`），还是执行报错、HTTP 401/403 面板返回体，全部强制流经 `scrub_remote_output` 替换掉已知 SSH 密码短语与面板 API Token。
- **宝塔面板 IP 白名单明确诊断**：在调用 `panel_bt_aapanel` 时若响应含“白名单”/“whitelist”，驱动层将其精确归类为 `RemoteDeployError::PanelIpWhitelistBlocked` 并给出加白提示，避免笼统报认证失败误导运维。
- **跨节点公网暴露防呆与最小权限分片**：`topology::inspect_topology_warnings` 在跨节点互联解析出公网 IP 时主动发出告警；`resolve_binding_cross_node_env` 仅向各节点注入该服务实际声明所需环境变量，不把整库密钥广播到所有节点。

---

## 7 测试与验证

| 验证层级 | 测试来源 / 脚本 | 覆盖内容（2026-12-07 实测基线） |
|---|---|---|
| **Rust 单元测试** | `cargo test -p wpmmcc-remote-deploy -p wpmmcc-core-bus` | **remote-deploy 8 · core-bus 93**，全量通过；验证 Kahn DAG 环拦截、`mesh_ip` 优先路由、Staging 租约签发/超时/撤销与 Production 双重阻止、`1panel` MD5 与 `baota` 双 MD5 签名、宝塔白名单分类及 Swarm/K3s/Caddy LB 配置渲染 |
| **实时 Mock 代理与 Agent E2E** | [../../scripts/run-remote-agent-broker-e2e.py](../../scripts/run-remote-agent-broker-e2e.py) | **7/7 通过**（2026-12-07 实测）：覆盖桌面 Bridge 写凭据至 Keyring、Agent 提案 + 人工应用、Mock 1Panel v2 探测、Staging 租约免密部署/脱敏日志、Production 阻断租约与宝塔白名单、吊销租约即时恢复 Fail-Closed 拦截 |

---

## 8 相关文档

- 上位专题架构设计：[../architecture/18-remote-deployment-broker-and-plan.md](../architecture/18-remote-deployment-broker-and-plan.md)
- Agent 工具对接与权限体系：[./07-agent-integration.md](./07-agent-integration.md)
- 前置打包与产物准备：[./08-packaging-and-delivery.md](./08-packaging-and-delivery.md) · 全流程串联：[./10-end-to-end-business-flows.md](./10-end-to-end-business-flows.md)
