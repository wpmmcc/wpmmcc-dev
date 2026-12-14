# 18 · 服务器远程部署控制面、多面板生态协同与 Agent 授权执行架构设计及实施计划

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `ARCH-18`（对应文件名 `18-remote-deployment-broker-and-plan.md`） |
| **版本状态** | `v1.1.0` · **规则已锁定（Q26–Q29）**；实现按公开发布最小切片验收（Direct SSH Compose 主路径 + Keyring；面板/多机标实验） |
| **上游依据** | [DOC-00](../00-project-charter-and-positioning.md)、[DOC-02](../02-technical-architecture-and-oss-compliance.md)、[DOC-03](../03-hardware-advisor-and-multi-engine-env.md)、[DOC-05](../05-unified-control-plane-cli-mcp-protocol.md)、[DOC-06](../06-agent-integration-skills-and-plugins.md)、[DOC-09](../09-delivery-packaging-and-external-triggers.md)、[架构 16](./16-unified-docker-and-smart-image-rules.md)、[架构 17](./17-installer-layout-collab-analysis-and-iteration-plan.md) |
| **预计涉及工程模块** | `crates/{protocol,recipe-parser,runtime-mgr,delivery,pm-engine,core-bus,app-cli,app-mcp,agent-adapters}/`, **新增 `crates/remote-deploy`**, `apps/desktop/src/{views,components,services,i18n.tsx}`, `apps/desktop/src-tauri/`, `scripts/`, `.github/workflows/` |

---

## 一、定位演进与核心设计原则

### 1.1 从「纯离线交付」演进到「配置控制面 × 密钥保险库 × Agent 受控执行」
在 `v1.0.0` 基线中，[DOC-09](../09-delivery-packaging-and-external-triggers.md) 锁定了“只做 5 项安全预检与纯离线 `.tar.gz` + `DEPLOY.md` 导出、不连生产服务器”。当真实进入高频业务交付时，小白与全栈团队面临两难：
1. 只给 `.tar.gz` 时，最后 100 米（连 VPS、装运行时、传包、改端口、配 HTTPS、多机拆分、对接 1Panel/宝塔/Coolify）仍然容易卡死；
2. 若让用户直接把 SSH 私钥、Root 密码、面板 API Key 交给外部 AI Agent（Claude Code / Cursor / Codex），极易因上下文泄密或幻觉命令造成生产删库事故。

本设计采用**「配置主权与密钥归本应用，执行与排障交互归 Agent」的 Secret-Brokered 控制面模型**：
* **本应用（`wpmmcc-dev`）负责**：配置管理（单机 / 原生 / 热门面板 / 多机拆分 / 多机集成）、密钥库管理（OS Keyring / Vault）、L0–L3 权限与人类授权审批、`mirror.compat.check` 跨架构/跨环境防错预检、以及在 Rust 内核内存中安全代持凭据发起通信。
* **用户负责**：选定部署方案与面板、录入 SSH/面板凭据至本地钥匙串、查看 Agent 提出的方案改动 Diff，并掌握**最终 L3 批准权**。
* **外部 Agent 工具负责**：先调用只读 CLI 做探针体检（`remote probe`），再发起部署请求触发人类授权并携 `--ui-ticket` 执行；上线后直接读取**经过 `redact_secrets` 脱敏**的执行摘要与远端日志与用户交互排障；如需修改部署架构，用户既可在桌面 GUI 手动改，也可授权 Agent 通过 `wpmmcc-dev remote plan ...` CLI 修改配置方案。

### 1.2 四条必须同时守住的工程红线

| 编号 | 原则 / 决策代号 | 刚性约束 |
|---|---|---|
| **Q26** | **离线打包底线永久保留** | 现有 `release.preflight` / `release.prepare` / `release.export`（碰撞免疫 `.tar.gz` + `DEPLOY.md` + `init-env.sh`）100% 保留，既是物理内网与离线场景兜底，也是远程部署的核心构建资产源 |
| **Q27** | **密钥零知识代理（Agent Zero-Knowledge Secrets）** | 所有 SSH 私钥、Passphrase、面板 API Token、云厂商网关凭据仅存入 `SecretBackend::OsKeyring`（遵循 `K18` Fail-Closed）。**外部 Agent 上下文、项目文件、MCP 响应及执行回显日志中严禁出现任何明文凭据**；Agent 不直接调用系统 `ssh`/`curl`，而是调用本应用 `wpmmcc-dev remote ...` CLI，由本应用内核在内存中瞬时解密凭据完成连接并经 `redact_secrets` 脱敏回传结果 |
| **Q28** | **三方开源合规零污染** | **严禁嵌入 GPL/AGPL 源码与 OpenSSL**。SSH/SFTP 内核限定使用纯 Rust crypto/`ring` 生态 `Apache-2.0` 的 `russh` + `russh-sftp`；热门面板（`1Panel` / `宝塔` / `Coolify` / `Dokploy` / `Komodo` / `Portainer` 等）仅通过 `reqwest` (`rustls`) 走外部 HTTP OpenAPI 或受控 SSH 命令对接；原生守护工具严格限制为目标机原生 `systemd`/`launchd`、`WinSW` *(MIT)* 与 `Caddy` *(Apache-2.0)*，集群工具规避 `Nomad` 等 BSL 组件 |
| **Q29** | **MCP 11 工具 0 L3 红线不变** | `wpmmcc-dev-mcp`（`MCP_CONTRACT_VERSION = "2.1"`）严格保持 **11 个 L0–L2 工具、0 个 L3 工具**。远程写操作、方案apply、部署执行均走 `CommandBus` + `wpmmcc-dev` CLI + 桌面 UI `L3PendingRequest` 审批队列；Agent 修改配置方案与执行生产部署均须人类签票（`staging` 支持显式限时限域租约，`production` 严格一令一票） |

---

## 二、总体分层架构与三方协同闭环

### 2.1 分层组件架构图

```mermaid
flowchart TB
    subgraph Surfaces["交互与代理入口层 (Zero Business Logic)"]
        GUI["桌面端 GUI (Tauri 2 + React)\n配置方案向导 · 拓扑画布 · 密钥保险库 · L3 Diff 审批台"]
        CLI["wpmmcc-dev CLI\n(`wpmmcc-dev remote ... --json`)\n供用户终端与外部 Agent 工具调用"]
        MCP["wpmmcc-dev-mcp (11 工具 / 0 L3)\n`get_project_brief` 透出脱敏拓扑摘要\n`manage_spec`/`decision` 协助提案与澄清"]
    end

    subgraph Control["crates/core-bus 统一治理控制面"]
        L3Gate["L0-L3 权限闸门\n· Prod 严格单次 --ui-ticket\n· Staging 可选限时限域租约\n· 拒绝 Agent 自签票"]
        Vault["SecretBackend Vault (OS Keyring)\nSSH 私钥 / 面板 Token 仅内存解密注入"]
        Redactor["redact_secrets 流式脱敏引擎\n清洗所有 SSH stdout/stderr & HTTP 响应"]
        Audit["index.sqlite 全量审计 + DeployHistory"]
    end

    subgraph Engine["crates/remote-deploy 编排与可插拔目标驱动引擎"]
        Planner["Topology & DAG Planner\n服务->节点绑定 · 跨机端点重写 · 分片 .env 合成 · mirror.compat.check 远端校验"]
        D1["DirectSshContainerDriver\n(`russh` + `russh-sftp` + Docker Compose)"]
        D2["DirectSshNativeDriver\n(`systemd`/`launchd`/`WinSW` + 原子软链 + `runtime-mgr` 镜像安装 + Caddy)"]
        D3["PanelConnectorDrivers\n(`1Panel v2` / `宝塔` / `Coolify` / `Dokploy` / `Komodo` / `Portainer` / `CasaOS`)"]
        D4["Cluster & Split Mesh Drivers\n(Docker Swarm / LB Fan-out / Tailscale-WireGuard / K3s 可选)"]
    end

    GUI --> L3Gate
    CLI --> L3Gate
    MCP --> L3Gate
    L3Gate --> Vault
    L3Gate --> Planner
    Planner --> D1 & D2 & D3 & D4
    D1 & D2 & D3 & D4 --> Redactor
    Redactor --> Surfaces
    L3Gate --> Audit
```

### 2.2 用户 × 本应用 × Agent 工具 三方标准工作流

```mermaid
sequenceDiagram
    actor User as 用户 (Desktop GUI)
    participant App as wpmmcc-dev (配置/密钥/权限中心)
    participant Agent as 外部 Agent (Claude Code / Cursor / Codex)
    participant Remote as 远端服务器 / 热门面板 / 多机节点

    Note over User,App: 阶段 A：用户初始化配置与密钥
    User->>App: 选择部署模式(容器/原生/面板/多机拆分/集群) + 添加服务器/面板 Token 存入 Keyring
    App-->>Agent: `AGENTS.md` / `get_project_brief` 注入脱敏部署方案概况与 CLI 用法

    Note over User,Remote: 阶段 B：由 Agent 主导前瞻预检与发起执行
    User->>Agent: “把当前项目按配置方案发布上去”
    Agent->>App: `wpmmcc-dev remote probe --json` (L0 免审批)
    App->>Remote: 内存解密凭据 -> 探测 OS/Arch/GPU/Docker/面板连通性/跨机 Mesh 端口
    App-->>Agent: 脱敏体检报告（如提示缺少 Docker 或架构匹配状态）
    Agent->>App: `wpmmcc-dev remote deploy --json` (命中 L3)
    App-->>Agent: 返回 `AUTH_HUMAN_APPROVAL_REQUIRED` 并入队 `l3req_xxx`
    App->>User: 桌面端弹窗渲染清晰计划书（目标机/面板/改动服务/DB 卷保护）
    User->>App: 点击授权，签发一次性 `--ui-ticket`（测试机可选签发限时租约）
    Agent->>App: `wpmmcc-dev remote deploy --ui-ticket <ticket> --json`
    App->>Remote: 按 DAG 分层上传产物/调面板 API/切换流量/健康探测
    App-->>Agent: 返回脱敏结果与访问地址（或语义化错因 + 最后 80 行脱敏日志）
    Agent-->>User: 白话汇报进度；若失败则依托 `remote logs` 与用户对话修错

    Note over User,Agent: 阶段 C：后续动态调整部署方案（两条路径）
    alt 路径 1：用户自己改
        User->>App: 在桌面端切换面板/修改服务绑定节点并保存
    else 路径 2：用户口头指示 Agent 改，经 CLI 授权生效
        User->>Agent: “把 Ollama 拆去 2 号 Mac 机原生跑，主站换用 1Panel”
        Agent->>App: `wpmmcc-dev remote plan propose` (L1) -> `remote plan apply` (L3)
        App->>User: 桌面弹窗展示人话对比 Diff（原方案 -> 新方案）
        User->>App: 点击批准 -> Agent 通过 CLI 落盘新方案，随后按新方案部署
    end
```

---

## 三、核心数据契约与安全存储设计（Zero-Plaintext）

### 3.1 机器级共享目标库：`~/.wpmmcc-dev[-<profile>]/remote-targets.json`
遵循 [架构 10](./10-review-config-template-and-relationship.md)「项目为主治理维度、机器/账号凭据共享引用」原则，服务器主机与面板节点放在应用级档案，**绝不写入项目源码目录**，`.tplpkg` 打包天然不携带任何服务器 IP 或凭据。

```json
{
  "schema_version": "1.0",
  "targets": [
    {
      "target_id": "prod-hk-web",
      "display_name": "香港公网入口 (1Panel v2)",
      "env_tier": "production",
      "connection_kind": "panel_1panel_v2",
      "host": "203.0.113.10",
      "mesh_ip": "100.64.0.10",
      "port": 443,
      "os": "linux",
      "arch": "amd64",
      "capabilities": ["docker", "compose_v2", "openresty", "caddy"],
      "ssh_fallback": {
        "enabled": true,
        "port": 22,
        "username": "deploy",
        "host_key_sha256": "SHA256:AbCdEf...",
        "ssh_key_ref": "keyring:wpmmcc.remote.prod-hk-web.ssh_privkey",
        "passphrase_ref": "keyring:wpmmcc.remote.prod-hk-web.ssh_pass"
      },
      "panel_config": {
        "api_base": "https://panel.example.com:8443",
        "tls_insecure": false,
        "api_token_ref": "keyring:wpmmcc.remote.prod-hk-web.panel_token",
        "extra": {
          "endpoint_id": "1"
        }
      },
      "labels": ["gateway", "cn-edge"]
    }
  ]
}
```
* **Host Key 钉扎防中间人**：所有 SSH 节点强制记录 `host_key_sha256`（首次连接实行 TOFU —— 由人类在桌面端核对指纹确认后固化写入，后续变更立即阻断并报错 `REMOTE_HOST_KEY_MISMATCH`）。

### 3.2 项目级部署方案与拓扑文件：`<project>/.wpmmcc-dev/remote-plan.json`
记录项目如何映射到远端目标与运行规则（**完全不含真实 IP 以外的密钥值**；可选忽略进 Git `.gitignore` 或供团队共享拓扑模板）：

```json
{
  "schema_version": "1.0",
  "revision": 3,
  "active_profile": "prod-split",
  "profiles": {
    "staging-single": {
      "env_tier": "staging",
      "strategy": "direct_ssh_native",
      "domain": "staging.example.com",
      "tls_mode": "caddy_auto",
      "preserve_volumes": true,
      "preserve_remote_env": true,
      "mirror_preset_override": "china_mainland",
      "bindings": [
        {
          "service_id": "api",
          "target_id": "stg-sgp-1",
          "runtime_mode": "native_systemd",
          "public_route": "/",
          "depends_on": []
        }
      ],
      "cluster_spec": null
    },
    "prod-split": {
      "env_tier": "production",
      "strategy": "multi_split",
      "domain": "ai.example.com",
      "tls_mode": "caddy_auto",
      "preserve_volumes": true,
      "preserve_remote_env": true,
      "interconnect": "tailscale_mesh_preferred",
      "bindings": [
        {
          "service_id": "postgres",
          "target_id": "prod-db-node",
          "runtime_mode": "container_compose",
          "expose_policy": "private_mesh_only"
        },
        {
          "service_id": "ollama",
          "target_id": "office-mac-studio",
          "runtime_mode": "native_launchd",
          "expose_policy": "private_mesh_only"
        },
        {
          "service_id": "web_api",
          "target_id": "prod-hk-web",
          "runtime_mode": "panel_managed",
          "panel_driver": "1panel_v2",
          "public_route": "/",
          "depends_on": ["postgres", "ollama"],
          "cross_node_env_map": {
            "DATABASE_URL": "postgres://${REMOTE_USER}:${PG_PASS}@{{endpoint:postgres}}/app",
            "OLLAMA_HOST": "http://{{endpoint:ollama}}"
          }
        }
      ]
    }
  }
}
```
* **乐观并发锁与防碰撞**：`revision` 严格校验（`VersionConflict` 防用户与 Agent 并发改写互相覆盖）；`remote_plan_deltas/` 存放 Agent 通过 `L1` 提交的未批变更草案（`RDELTA-xxx.json`）。

---

## 四、可插拔目标驱动体系详细设计（`crates/remote-deploy`）

所有驱动统一实现同一个异步 Trait，隔离于零业务逻辑的控制面之下：

```rust
#[async_trait]
pub trait RemoteTargetDriver: Send + Sync {
    fn driver_id(&self) -> &'static str;
    async fn probe_readonly(&self, ctx: &DriverContext) -> Result<RemoteNodeProbe, RemoteDeployError>;
    async fn prepare_runtime(&self, ctx: &DriverContext, plan: &NodeDeploySlice) -> Result<StepOutcome, RemoteDeployError>;
    async fn stage_artifacts(&self, ctx: &DriverContext, bundle: &NodeArtifactBundle) -> Result<StepOutcome, RemoteDeployError>;
    async fn apply_deploy(&self, ctx: &DriverContext, spec: &NodeDeploySlice) -> Result<DeployApplyResult, RemoteDeployError>;
    async fn verify_health(&self, ctx: &DriverContext, spec: &NodeDeploySlice) -> Result<HealthVerification, RemoteDeployError>;
    async fn fetch_logs_redacted(&self, ctx: &DriverContext, spec: &NodeDeploySlice, tail: u32) -> Result<Vec<String>, RemoteDeployError>;
    async fn rollback(&self, ctx: &DriverContext, to_release: &str) -> Result<DeployApplyResult, RemoteDeployError>;
}
```

### 4.1 Direct SSH 容器部署（`DirectSshContainerDriver`）
* **传输底座**：`russh` + `russh-sftp`（`Apache-2.0` + `ring`，绝不引入 OpenSSL）。
* **远端镜像源与兼容联动**：
  * 部署前自动联动 [smart_resolver.rs](file:///Users/macos/wpmmcc-dev/crates/runtime-mgr/src/smart_resolver.rs) 中的 `analyze_mirror_compatibility` 检查：**若本地是 Mac `arm64` 而远端是 Linux `amd64`**，自动引导执行 `docker buildx --platform linux/amd64` 打包推送或 SFTP 上传源码配合远端 Docker Build 构建（带 `APT_MIRROR`、`NPM_CONFIG_REGISTRY`、`PIP_INDEX_URL`、`TORCH_CUDA_INDEX_URL` 构建参数）；
  * 依据目标机区域策略自动检查/写入 `/etc/docker/daemon.json` 镜像加速器提示，确保国内云服务器拉 `postgres` / `redis` / `nginx` 不卡死。
* **防覆盖铁律**：远端首次运行若无 `.env` 自动调用 `init-env.sh` 创建 `0600` 密钥模板；**增量升级时严格跳过覆盖既有 `.env` 与挂载持久化数据卷**，并记录上一个可工作的镜像 Digest 以便 `verify_health` 失败时自动/手动一键切回上一版本。

### 4.2 轻量原生非容器部署（`DirectSshNativeDriver`）
针对 macOS Apple Silicon 推理节点、Windows Server、硬件/串口工控机以及 `512MB–1GB` 内存极简 VPS，完全绕开 Docker 开销：
1. **隔离目录树**：全部产物与运行时严格落在 `/opt/wpmmcc/apps/<slug>/`（或 Windows `%ProgramData%\wpmmcc\apps\<slug>\`）下 `releases/<version>/`、`shared/{.env, data, logs}/`、`runtimes/` 与原子软链 `current`。
2. **受管运行时镜像按需安装**：若远端缺少指定运行时，复用 `runtime-mgr` 同款 `smart_resolver` 解析目标 OS/Arch 对应的带 **64 位 SHA256 校验** 安装包（如 Node.js `v20` + `npmmirror`、`uv` + 清华/阿里云 PyPI、`Go` 静态编译、单二进制 Rust 产物），隔离安装至 `apps/<slug>/runtimes/`，零全局污染。
3. **跨 OS 原生服务监管适配**：
   * **Linux (`systemd`)**：渲染 `/etc/systemd/system/wpmmcc-<slug>-<svc>.service`（设置非特权用户、`WorkingDirectory`、`EnvironmentFile=.../shared/.env`、`Restart=always`、`NoNewPrivileges=yes`、`ProtectSystem=full`），日志通过 `journalctl -u ... -n <tail> --no-pager` 实时读取。
   * **macOS (`launchd`)**：渲染 `~/Library/LaunchAgents/dev.wpmmcc.<slug>.<svc>.plist`，天然利用宿主机 Metal GPU 跑 `Ollama`/`MLX`/`PyTorch MPS`。
   * **Windows (`WinSW`)**：同步经 SHA256 验证的开源 **WinSW** *(MIT)* 到服务目录并生成声明 XML（含按大小自动轮转日志与失败重启策略），注册标准 Windows Service。
4. **统一边缘网关与 TLS**：如绑定域名，使用单二进制 **Caddy** *(Apache-2.0)*（支持自动申请 Let's Encrypt/ZeroSSL TLS 证书），每次发版后执行零中断 `caddy reload`。

### 4.3 热门面板生态协同连接器（`PanelConnectorDrivers`）
所有面板均使用统一 REST Client，**不向远端植入自定义 Daemon，不嵌入 GPL 源码**：

| Driver ID | 覆盖面板 | API 协议与鉴权实现细节 | 支持动作映射与关键兼容处理 |
|---|---|---|---|
| `panel_1panel_v2` | **1Panel v2** *(国内主力)* | `reqwest` 请求面板地址；每次生成 `1Panel-Timestamp` 与 `HMAC-SHA256` / Token 头 `1Panel-Token` | 上传交付包至 `/opt/1panel/apps/<ns>` → 调用 Compose 编排创建/更新 API → 读取容器状态/日志 → 若启用域名则绑定 OpenResty 网站/反代与 ACME 证书 |
| `panel_bt_aapanel` | **宝塔面板 / aaPanel** | OpenAPI 标准参数签名：`time` + `request_token = md5(time + md5(api_key))` | 优先通过 Docker Compose 模块 API/SFTP 创建并启动 `compose.prod.yml`；针对传统 PHP/Python/Node 非容器项目可按需调用站点/项目管理模块。**特殊错误识别**：捕获宝塔 IP 白名单拦截响应转为 `PANEL_IP_WHITELIST_BLOCKED` 并提示用户本机公网出口 IP |
| `panel_coolify_v4` | **Coolify v4+** | `/api/v1` + `Authorization: Bearer <token>` | 通过 API 创建/更新 Docker Compose Service（填入 `compose` 内容与 `.env` 变量）→ 调用 `POST /api/v1/deploy` 触发构建/上线 → 轮询 Deployment Status 与读取日志 |
| `panel_dokploy` | **Dokploy** | REST API + `x-api-key: <token>` | 同步 Compose/Application 定义及 Traefik 域名路由配置 → 调用 Deploy 接口并可对接其原生 Docker Swarm 副本数控制 |
| `panel_komodo` | **Komodo (Core+Periphery)** | Core HTTP RPC（`/read` / `/write` / `/execute`） | 查询 `ListServers`/`GetStack`（L0）→ `WriteStack` 更新编排与环境变量（L3）→ `RunBuild`/`DeployStack`（L3）→ `GetLog` 脱敏排障。天然兼容位于公司内网/NAT 后主动外联 Core 的 Periphery 节点 |
| `panel_portainer` | **Portainer CE/BE** | REST API + `X-API-Key: ptr_...` | 查询 `/api/endpoints`（L0）→ 调用 `POST/PUT /api/stacks/...?endpointId=<id>` 发布 Compose 栈与环境变量 → 支持 Swarm & Edge Agent 设备 |
| `panel_caddy_casaos` *(扩展)* | **Caddy Admin / CasaOS** | 本地/隧道 `:2019` JSON API；CasaOS OpenAPI | 轻量单机网关与家庭 NAS/边缘盒场景一键上架 Docker Compose 应用 |

### 4.4 多机「服务拆分部署」（Topology Split & Cross-Node DAG）
解决同一项目下不同服务按算力/网络/安全诉求拆到多台不同主机（乃至“容器 + 原生混跑”）的完整工程方案：

1. **拓扑校验与无环排序（Kahn DAG）**：
   * 校验 `bindings` 是否覆盖全项目启用服务且 `depends_on` 无环（成环直接拦截并报 `TOPOLOGY_CYCLE_DETECTED`）；
   * 分出部署波次 Layer 0（无依赖底层有状态服务：`postgres` / `redis` / `minio` / `ollama`）→ Layer 1（核心应用/Worker：`api`）→ Layer 2（公网网关/静态入口：`web` / `caddy`）。
2. **跨机可路由地址解析与私网加密保护**：
   * 按优先级自动选择依赖服务的可达终点：
     `显式 mesh_ip (Tailscale/WireGuard 100.x/10.x) > 同 VPC 内网 private_ip > 受保护的 SSH Tunnel / Caddy mTLS 内网反代地址`；
   * 若检测上游服务绑定了 `expose_policy: "private_mesh_only"` 却没有可用的私网/Mesh/隧道通道（必须走裸公网 IP），**预检强制拦截或弹窗红色告警**，禁止将 `5432`/`6379`/`11434` 明文裸奔到公网。
3. **跨机变量替换与最小权限 `.env` 分片**：
   * 解析 `{{endpoint:<service_id>}}` 占位符，将 Layer 0 真实监听 IP:Port 自动注入 Layer 1 节点的环境变量；
   * 遵循**最小权限分包原则**：每台服务器只收到绑定在其上的服务所需的环境变量（GPU 机器收不到网关 TLS Key 与数据库管理密码，数据库机收不到业务支付密钥）。
4. **顺序启停与失败隔离**：
   * 先对 Layer 0 下发部署与 `/health` / TCP 探针，**全部绿灯通过才渲染并下发 Layer 1**；若中间层发布失败，只回滚当前层受影响节点，不动底层有状态数据库节点。

### 4.5 多服务器「集成部署」（Cluster & Consolidated Pools）
根据规模与运维复杂度，集成集群在 `cluster_spec` 下收束为 4 种干净模式：
1. **无集群多机 LB 扇出模式（`fanout_lb_pool`，首选轻量默认）**：
   * 无状态 `web`/`api` 同时绑定 `[node-1, node-2, ...]`；
   * 执行滚动批次发布（先推 `node-1` 等待 `/health` 就绪 → 通过后再推 `node-2`），前置网关（Caddy LB / 1Panel OpenResty Upstream / 云厂商 SLB API）自动摘除发布中节点，零分布式一致性脑裂风险。
2. **Docker Swarm 原生集群模式（`docker_swarm`）**：
   * 若尚未初始化，在人类 L3 授权后执行 `docker swarm init` 与 `join` 组建 Manager + Worker；
   * 基于现有的 `compose.prod.yml` 自动叠加 Swarm `deploy`（`replicas`、`update_config.order: start-first`、`rollback_config`）与加密 Overlay 网络，单条 `docker stack deploy` 下发全集群并自带跨机 Rolling Rollback。
3. **委托面板集群（`panel_cluster`）**：
   * 依托 **Dokploy (Swarm)**、**Komodo (Multi-Server)**、**1Panel v2 多节点** 或 **Portainer** 自身管理的节点池，本应用只作“编排提交与版本追踪上游”。
4. **轻量 K3s 集群模式（`k3s_gitops`，三期可选）**：
   * 仅针对需要 HPA 自动扩缩容或 GPU Operator 的高阶用户：将 `compose` 翻译为标准 K8s Deployment/Service YAML 推送给 K3s 控制节点或 GitOps 仓，严格使用 Apache-2.0 组件。

---

## 五、CLI 命令族、`core-bus` 协议与 Agent 授权改配置细则

### 5.1 新增协议命令清单（`crates/protocol` 与 `crates/app-cli`）

所有远程写操作均标定为 **`SURFACES_UI_CLI`**（**MCP 0 暴露**）；`get_project_brief` 扩展只读可选字段 `remote_deploy_summary` 供 MCP 侧快速知晓部署配置。

| Command ID | CLI 命令 (`wpmmcc-dev ...`) | 权限级别 | 暴露面 | 核心职责与返回结构 |
|---|---|---|---|---|
| `remote.target.list` | `remote target list --json` | `L0Read` | UI / CLI | 列出全局已登记服务器/面板节点（含掩码地址与 Keyring 键在位状态，零明文） |
| `remote.target.upsert` | `remote target upsert --file ...` | `L3HumanOnly` | UI / CLI | 注册或修改主机/面板节点元数据（私钥与 Token 须经专门表单或 `secret.set` 写入 Vault） |
| `remote.target.remove` | `remote target remove --target <id>` | `L3HumanOnly` | UI / CLI | 删除目标节点引用（可选清理 Keyring 对应键） |
| `remote.plan.get` | `remote plan show [--profile <p>] --json` | `L0Read` | UI / CLI | 读取当前项目活跃部署方案、服务拓扑图与最近一次远端发布摘要 |
| `remote.plan.propose` | `remote plan propose --file <delta.json> --json` | `L1LocalSoftWrite` | UI / CLI | **Agent/用户起草配置修改提案**：校验拓扑无环与引用有效性，存入待审队列并生成结构化人话 Diff |
| `remote.plan.apply` | `remote plan apply --proposal <id> --ui-ticket <t>` | `L3HumanOnly` | UI / CLI | **人类授权 Agent 通过 CLI 落盘新部署配置**（校验 `revision` 防冲突，写后触发 EventBus 刷新桌面 UI） |
| `remote.probe` | `remote probe [--profile <p>] --json` | `L0Read` | UI / CLI | **L0 只读远端探针**：测 SSH 指纹/面板 API 连通性、OS/Arch/GPU/磁盘、是否装有 Docker/Caddy/Tailscale，**并联动本地 `mirror.compat.check` 标出跨架构构建警告** |
| `remote.deploy` | `remote deploy [--profile <p>] [--dry-run] [--ui-ticket <t>]` | `L3HumanOnly` *(dry-run 为 L0)* | UI / CLI | 执行单机/面板/多机拆分/集群部署（按 DAG 分层 + 健康门禁；测试失败默认保留现场或按策略自动回滚） |
| `remote.rollback` | `remote rollback --profile <p> [--to <ver>] --ui-ticket <t>` | `L3HumanOnly` | UI / CLI | 原子回退至上一已验证成功版本（容器切回上个镜像 Digest / 原生切换 `current` 软链） |
| `remote.logs` | `remote logs --service <id> [--tail 80] --json` | `L0Read` | UI / CLI | 拉取指定节点/服务或面板容器的近期日志，**强制经 `redact_secrets` 脱敏后再返回 Agent 排查 Bug** |
| `remote.lease.grant` | *(仅桌面 GUI 交互操作)* | `L3HumanOnly` | **UI Only** | 为非生产 `staging` 目标签发限时限域租约令牌（见 5.2），支持一键吊销 |

### 5.2 生产严守一令一票 vs 测试环境限时作用域租约
* **`env_tier == "production"`（默认锁死）**：
  * `remote.deploy`、`remote.rollback`、`remote.plan.apply`、`remote.target.upsert` 一律执行现有 `verify_and_consume_l3_ticket`（HMAC-SHA256 绑定 `command_id` + `project_scope` + `params_sha256`，一次性原子消费）。
* **`env_tier == "staging"`（按需启用短租约）**：
  * 用户在桌面端排查测试环境时，可显式签发一枚 **Staging 作用域租约**（存储于 `index.sqlite` 的 `remote_staging_leases` 表）：
    * 强制约束：`env_tier` 必须为 `staging`；有效期上限 `<= 60 min`（默认 `30 min`）；
    * 仅限白名单命令：`remote.deploy`、`remote.rollback`、`remote.logs`、`remote.probe`；
    * **永久拒绝**：修改 `remote-plan` / `remote-target`、触及任何 `production` 节点、操作 OS Keyring Vault；
    * 桌面端顶栏常驻醒目条显示剩余倒计时与**「立即吊销租约」**按钮。

### 5.3 结构化远端错误码（助力外部 Agent 自动诊断）
在 [protocol/src/lib.rs](file:///Users/macos/wpmmcc-dev/crates/protocol/src/lib.rs) 扩展清晰的 `ErrorCode` 或稳定错误前缀规范，使 CLI JSON 返回能直接被 Agent 理解并转化为人类可读提示或自动修正建议：
* `REMOTE_HOST_KEY_MISMATCH`（远端 SSH 指纹发生变化，防中间人攻击）
* `REMOTE_AUTH_FAILED`（SSH 私钥被拒或 Keyring 未就绪 `KeyringUnavailable`）
* `REMOTE_ARCH_MISMATCH`（本地与目标机 OS/Arch 不一致且未开启 `buildx`/交叉编译）
* `REMOTE_DOCKER_MISSING`（容器模式目标机未装 Docker，可提示切换到原生模式或 L3 安装 Docker）
* `PANEL_IP_WHITELIST_BLOCKED`（宝塔等面板拦截了当前出口 IP，附带引导在面板加白名单）
* `PANEL_API_UNAUTHORIZED`（1Panel/Coolify/Dokploy/Komodo/Portainer Token 过期或权限不足）
* `TOPOLOGY_DEPENDENCY_CYCLE` / `CROSS_NODE_PRIVATE_LINK_MISSING`（拆分拓扑成环，或跨云 DB 服务未启用 Mesh/隧道加密直连）
* `UPSTREAM_DEPENDENCY_UNHEALTHY` / `HEALTHCHECK_TIMEOUT_ROLLED_BACK`（附带脱敏日志尾段让 Agent 定位报错根因）

---

## 六、分波次全量任务实现计划（Waves W10–W13）

本计划直接接续 [架构 17](./17-installer-layout-collab-analysis-and-iteration-plan.md) 的 `W6–W9`，共划分 **4 个研发波次、24 个具体可执行任务**。每个波次均可独立编译验收并产出完整测试证据。

### 波次总览路线图

| 波次 | 主题 | 核心目标与交付里程碑 | 前置依赖 |
|---|---|---|---|
| **W10** | **协议基座、目标与拓扑配置模型、`russh` 与秘密代理底座** | 落盘 `remote-targets.json` + `remote-plan.json` 规范、OS Keyring 扩展、协议命令、Staging 租约闸门与纯 Rust SSH/SFTP 驱动；完成“桌面配方案 + 录密钥 + Agent L0 探测/L3 持票 CLI 改配置”闭环 | `W9` / 当前主干 |
| **W11** | **双引擎单机远程执行：Direct 容器驱动 + Direct 原生非容器驱动** | 打通 SSH+Docker Compose 自动部署（联动 `mirrors.json` + `mirror.compat.check`）与 SSH 原生非容器部署（原子软链、`systemd`/`launchd`/`WinSW`、`runtime-mgr`、`Caddy` 自动 TLS）+ 秒级回滚 | `W10` |
| **W12** | **热门面板生态连接器全适配（6+1 热门面板）** | 上线 `1Panel v2`、`宝塔/aaPanel`、`Coolify v4`、`Dokploy`、`Komodo`、`Portainer`（及 `Caddy Admin / CasaOS` 可选）统一 HTTP REST/SFTP 连接器与 Mock 集成测试套件 | `W10`、`W11` |
| **W13** | **多机「服务拆分」与「集成集群」+ UI 拓扑工作台 + 全链路 E2E** | 上线跨机 DAG 拆分部署（跨机端点重写、分片 `.env`、Tailscale/WireGuard/SSH 隧道检测）、多机 Swarm/Fan-out 集群、桌面端拓扑 UI / 提案 Diff 审批卡、`SKILL.md` 更新及全套 CI/E2E 验收 | `W11`、`W12` |

---

### 波次 W10：协议基座、密钥代理与配置/授权工作流（6 项任务）

| Task ID | 任务名称 | 核心代码/文件修改范围 | 验收标准与测试要点 |
|---|---|---|---|
| **W10-01** | **开源合规前置与新 Crate 骨架搭建** | `Cargo.toml`, 新建 `crates/remote-deploy/Cargo.toml` 及 `src/{lib,types,error}.rs`; `scripts/generate-third-party-licenses.py` | 引入 `russh` + `russh-sftp` (`Apache-2.0` + `ring`)；运行 `generate-third-party-licenses.py` 验证工作区 **0 OpenSSL / 0 GPL** 增量依赖，`cargo clippy` 0 警告 |
| **W10-02** | **协议契约扩展与 MCP 红线锁定** | `crates/protocol/src/lib.rs`, `apps/desktop/src-tauri/src/lib.rs`, `apps/desktop/src/services/bridge.ts` | 新增 `RemoteTarget*`、`RemotePlan*`、`RemoteProbeReport`、`RemoteDeployReport` DTO 与 `remote.*` 命令描述符；`ALL_COMMAND_DESCRIPTORS` 保持 MCP 仅 11 工具、0 L3 暴露；`PURE_READ_REQUEST_COMMANDS` 与 `bindings.ts` 严格同步 |
| **W10-03** | **目标清册与无密钥部署方案 Schema (`remote-targets` & `remote-plan`)** | `crates/remote-deploy/src/config.rs`, `crates/pm-engine/src/fs_atomic.rs` | 实现 `remote-targets.json` 与 `<proj>/.wpmmcc-dev/remote-plan.json` 读写校验、`revision` 乐观并发锁、沙箱/symlink 越界校验；单测覆盖跨项目/打包过滤（`.tplpkg pack` 永不含 `remote-plan.json` 与 target 资产） |
| **W10-04** | **Vault 远程凭据扩展与脱敏执行上下文** | `crates/pm-engine/src/secrets.rs`, `crates/remote-deploy/src/broker.rs`, `crates/env-providers/src/lib.rs` | `SecretBackend` 支持按 `target_id` 管理 SSH 私钥/口令/面板 Token（`K18` Fail-Closed 不降级明文）；构造瞬时解密的 `DriverAuthContext`（`Drop` 清零），`redact_secrets` 增量过滤常见私钥头（`BEGIN OPENSSH PRIVATE KEY`）与面板 Token 头 |
| **W10-05** | **`core-bus` L3 方案提案/审批与 Staging 限时租约** | `crates/pm-engine/src/index.rs`, `crates/core-bus/src/lib.rs` | 实现 `remote.plan.propose` (L1 草案 + 人话 Diff 生成)、`remote.plan.apply` (L3)；SQLite 新增 `remote_staging_leases` 表与 UI 签发/急停逻辑，单测验证 Agent 不可自签票且 `prod` 无法使用 staging 租约 |
| **W10-06** | **CLI `wpmmcc-dev remote` 命令族 & `AGENTS.md` / Brief 摘要接入** | `crates/app-cli/src/main.rs`, `crates/app-mcp/src/main.rs`, `crates/agent-adapters/src/lib.rs` | CLI 完成 `remote target / plan / probe / deploy / rollback / logs` 解析与 `--json` 输出；MCP `get_project_brief` 增加脱敏 `remote_deploy_summary`；`agent-adapters` 更新 `AGENTS.md` 与 `SKILL.md` 指引 Agent 走 `remote` CLI 执行而非自行拼接凭据 |

---

### 波次 W11：Direct SSH 容器驱动与轻量原生非容器驱动（6 项任务）

| Task ID | 任务名称 | 核心代码/文件修改范围 | 验收标准与测试要点 |
|---|---|---|---|
| **W11-01** | **`russh` / SFTP 安全传输核心与 HostKey 指纹钉扎** | `crates/remote-deploy/src/ssh.rs` | 封装免壳执行器（固定工作目录、超时控制、流式字节上限 `MAX_REMOTE_LOG_BYTES`、`redact_secrets` 实时清洗）；实现 TOFU 与指纹比对，`host_key_sha256` 不匹配报错 `REMOTE_HOST_KEY_MISMATCH`；含进程内 Mock SSH/SFTP 测试 |
| **W11-02** | **远端只读 L0 探针 (`remote probe`) 与兼容性联动** | `crates/remote-deploy/src/probe.rs`, `crates/runtime-mgr/src/smart_resolver.rs` | 通过一次轻探针采集远端 OS、Arch、CPU/RAM/磁盘、NVIDIA/Metal GPU、Docker/Compose 状态、`systemd`/Caddy 就绪度及占用端口；直接联动 `analyze_mirror_compatibility` 输出跨平台构筑/镜像建议 |
| **W11-03** | **Direct SSH 容器驱动 (`DirectSshContainerDriver`)** | `crates/remote-deploy/src/drivers/ssh_container.rs`, `crates/delivery/src/lib.rs` | 复用 `delivery` 产物通过 SFTP 安全投递并按预设加速构建/拉起；保证不覆盖远端现有 `.env` 与挂载卷；支持多架构 `docker buildx` 打包镜像流式传输（可选推私有仓或 `docker save\|load`）与健康校验失败回滚 |
| **W11-04** | **Direct SSH 原生非容器驱动 (`DirectSshNativeDriver`)** | `crates/remote-deploy/src/drivers/ssh_native.rs`, `crates/runtime-mgr/src/lib.rs` | 实现 `releases/<ver>/ + shared/ + current` 原子目录发版；自动复用 `smart_resolver` 为目标架构拉取带 SHA256 校验的 `node`/`uv`/`go`/`caddy` 到隔离 `runtimes/`；支持 Go/Rust 产物、Python `uv venv` 与 Node 生产包切换；验证 1 秒软链回滚 |
| **W11-05** | **跨 OS 原生服务监管生成器 + Caddy 自动 HTTPS** | `crates/remote-deploy/src/supervisors/{systemd,launchd,winsw,caddy}.rs` | 输出带硬化约束的 Linux `.service`、macOS `.plist` 与 Windows **WinSW** *(MIT)* XML；输出 Caddyfile 配置（多站点路由 / HTTPS / 优雅热重载）并接入远端日志统一脱敏拉取（`journalctl` / plist log / WinSW rolling log） |
| **W11-06** | **Mock SSH 集成与异常回滚演练测试** | `crates/remote-deploy/tests/ssh_drivers_e2e.rs` | 覆盖：正常发版、健康检查失败自动切回前版、`.env` 与 `shared/data` 升级不被覆盖、伪造 HostKey 拦截、日志中含测试数据库密码被 100% 脱敏掩盖 |

---

### 波次 W12：热门管理面板生态连接器全适配（6 项任务）

| Task ID | 任务名称 | 核心代码/文件修改范围 | 验收标准与测试要点 |
|---|---|---|---|
| **W12-01** | **`1Panel v2` 连接器适配器** | `crates/remote-deploy/src/drivers/panel_1panel.rs` | 实现 `1Panel-Token` / `1Panel-Timestamp` HMAC 认证；支持编排探测（L0）、SFTP/文件包落位 + 创建/更新 Compose 编排、联动 OpenResty 反代域名与容器日志查询；通过 Mock 1Panel REST Server 验证全流程 |
| **W12-02** | **`宝塔 / aaPanel` 连接器适配器** | `crates/remote-deploy/src/drivers/panel_baota.rs` | 实现 `time` + `request_token` 双 MD5 签名请求；支持 Compose 项目 API / SFTP 目录部署；精准识别未加白名单响应并返回 `PANEL_IP_WHITELIST_BLOCKED` 人类引导信息；通过 Mock 宝塔 API 验证 |
| **W12-03** | **`Coolify v4` & `Dokploy` 连接器适配器** | `crates/remote-deploy/src/drivers/panel_{coolify,dokploy}.rs` | Coolify 实现 `/api/v1` Bearer Token 对接创建 Compose/触发 `/api/v1/deploy` 与日志获取；Dokploy 实现 `x-api-key` 对接 Stack/Application 与 Traefik 域名参数；均通过 Mock HTTP 协议校验 |
| **W12-04** | **`Komodo` & `Portainer` 连接器适配器** | `crates/remote-deploy/src/drivers/panel_{komodo,portainer}.rs` | Komodo 对接 `/read`/`/write`/`/execute` 管理 Stack 与 Periphery 节点列表；Portainer 对接 `X-API-Key` + `/api/endpoints` + `/api/stacks`（支持 Standalone & Swarm）；重点验证跨 NAT/Edge 节点场景识别 |
| **W12-05** | **轻量网关与边缘 NAS 补充驱动 (`Caddy Admin` / `CasaOS`)** | `crates/remote-deploy/src/drivers/panel_light_edge.rs` | 支持 SSH 隧道安全调用 Caddy `:2019` Admin API 热更新反代域名；支持 CasaOS Docker Compose 应用导入，补齐个人家庭服务器与边缘盒子生态 |
| **W12-06** | **6+ 面板协议兼容性、脱敏与错误语义化联调测试** | `crates/remote-deploy/tests/panel_connectors_e2e.rs`, `scripts/run-external-api-mock-e2e.py` | 把 6+ 面板的签权、401/403 IP 白名单拦截、Timeout 与脱敏断言纳入 `run-external-api-mock-e2e.py` 外部 Mock 回归流水线 |

---

### 波次 W13：多机服务拆分、集群集成、桌面 UI 工作台与全链路验收（6 项任务）

| Task ID | 任务名称 | 核心代码/文件修改范围 | 验收标准与测试要点 |
|---|---|---|---|
| **W13-01** | **多机服务拆分 DAG 拓扑编排与端点编译引擎** | `crates/remote-deploy/src/topology.rs` | 支持把 `workspace.toml` 多服务拆绑至不同主机（允许同项目容器+原生混合编排）；实现无环 DAG 校验、依赖排序、自动解析 `{{endpoint:<svc>}}` 为目标私网/Mesh IP 并按节点拆分最小化 `.env` 密钥清单 |
| **W13-02** | **跨云/跨内网加密链路检测与打通引导** | `crates/remote-deploy/src/mesh.rs` | 探针自动识别 Tailscale / WireGuard 接口 IP（`100.64.0.0/10` / `wg*`）；当跨公网传敏感 DB/AI 端口且无 Mesh 时自动切换加密 SSH 端口转发隧道 / Caddy mTLS，或弹出阻断防护建议 |
| **W13-03** | **多服务器集成集群驱动 (`Fan-out LB` / `Swarm` / `K3s 可选`)** | `crates/remote-deploy/src/drivers/cluster.rs` | 实现无集群多节点并行滚动摘挂部署与 Docker Swarm `docker stack deploy` + Overlay 网络编排（兼容 Dokploy/Portainer 多机），以及 K3s YAML 轻量下发支持；单测验证分批滚动中断与跨节点回滚 |
| **W13-04** | **桌面端 GUI 配置中心、拓扑画布、Agent 提案 Diff 审批卡与租约控件** | `apps/desktop/src/components/{DeliveryTab,RemoteDeployPanel,ConfirmL3Modal}.tsx`, `apps/desktop/src/i18n.tsx` | 新增：主机/面板凭据管理页（写入 Vault）、单机/面板/多机拆分向导页、L0 探针体检红绿灯、Agent CLI 改方案的人话前后对比 Diff 审批卡、Staging 限时租约开关与一键急停；**严格通过 ZH/EN i18n 1:1 校验与 AST 零硬编码中文校验** |
| **W13-05** | **外部 AI Agent 全对话式远程部署联合 E2E 实测** | `scripts/run-remote-agent-broker-e2e.py` | 启动真实 `wpmmcc-cloud-api`/Mock SSH/Mock 1Panel/Dokploy：模拟人类在 UI 录好密钥与拓扑 → Agent CLI 调 `remote probe`（0 明文密钥）→ Agent 触发 `remote deploy` 入 L3 队列 → 人类 UI 签发 `--ui-ticket` → 完成多机拆分部署 → 人类授权 Agent 通过 CLI 修改 `remote plan apply` 并再次部署验证 |
| **W13-06** | **合规审计门禁与六平台 CI 流水线收口** | `scripts/public-beta-go-nogo.py`, `.github/workflows/`, `docs/README.md`, `docs/09-*.md` | 更新 Go/No-Go 静态门禁（核验新增 `remote.*` L3 命令 **0** 个渗入 MCP、全链路脱敏断言、zero OpenSSL/GPL）；在 Linux/macOS/Windows Runner 验证打包、WinSW/systemd/launchd 生成器与交叉构建链路 |

---

## 七、风险控制与首期落地边界建议

1. **避免过早把 K8s 拉进默认路径**：首期优先死磕 **Direct SSH（容器 + 原生双轨）**、**6 大热门面板 API** 与 **多机拆分 + Swarm/Fan-out Pool**，即可覆盖 95% 以上个人/中小工作室/AI 算力拆分需求；K3s 作为 `W13` 进阶可选项。
2. **明确交互主导权**：「简单单机/一两台面板机」用户在 GUI 选一次即可；「复杂多机拆分 / 排障调优 / 换面板」尽量交给**用户跟外部 Agent 对话，由 Agent 生成草案并通过本应用带 L3 人类审批的 CLI 去改配置和重部署**——这样既让小白零心智负担，又把最危险的密钥和最终签字权死死握在本应用与用户手里。
