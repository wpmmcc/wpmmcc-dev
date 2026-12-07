# 06 容器编排、隔离运行时与智能镜像调度

## 1 定位与边界

本域负责为不同硬件条件、网络区域和技术栈的开发者提供**“不污染宿主机、无 `:latest` 漂移、可预算限流、跨镜像源智能解析”**的本地环境运行时与容器编排能力：

- **统一声明配方 (`workspace.toml`)**：通过 `recipe-parser` 标准化解析 9 大运行时/编排 Provider 家族，容器技术底座收敛为**标准 Docker + Compose v2**（Podman 仅保留历史遗留栈清扫逻辑，休眠 `podman` CLI 不会阻塞 Docker 清理）。
- **智能容器规则引擎（`smart_container`）**：将 25 种业务场景预设、源码目录扫描结果、宿主机 `hw-advisor` 硬件探测与 36 个预选零 `:latest` 能力积木合成为安全可运行的 `workspace.toml` 与 `deploy/docker-compose.yml`。
- **隔离私有运行时与全球智能镜像（`runtime-mgr`）**：内置 15 个全球/国内镜像提供方、6 套区域预设、7 层镜像能力与 9 工具目录（7 托管归档共 39 平台 SHA-256 条目 + 2 系统包引导工具），支持 2 秒并发测速、EWMA 熔断器、HTTP Range 断点续传与全链路 SHA-256 强制校验。
- **浏览器抓错预览代理（`preview-proxy`）**：为本地开发预览提供透明反向代理，注入轻量遥测探针实时回传控制台/网络报错给项目看板和 Agent。

---

## 2 架构与代码位置

| 模块 / 文件 | 核心职责 |
|---|---|
| [../../crates/recipe-parser/src/lib.rs](../../crates/recipe-parser/src/lib.rs) | 解析 `workspace.toml` 与 `run.json`；`normalize_provider_name` 归一化 9 类 Provider 家族及其别名并拦截越界相对路径 |
| [../../crates/env-providers/src/lib.rs](../../crates/env-providers/src/lib.rs) | 实现多 Provider 统一服务生命周期（`status`/`prepare`/`up`/`down`/`exec`/`logs`）与本机运行态聚合 |
| [../../crates/env-providers/src/compose_isolation.rs](../../crates/env-providers/src/compose_isolation.rs) | Compose 配置大小（`MAX_CONFIG_BYTES = 8 MiB`）与沙盒挂载/网络边界校验（`validate_docker_config`） |
| [../../crates/env-providers/src/compose_residency.rs](../../crates/env-providers/src/compose_residency.rs) | 可选宿主机 Docker 常驻内存/CPU 预算管理器（`~/.wpmmcc-host/docker-residency.json` 跨多 Owner 进程文件锁协同） |
| [../../crates/env-providers/src/compose_cleanup.rs](../../crates/env-providers/src/compose_cleanup.rs) & [../../crates/pm-engine/src/orphan_volumes.rs](../../crates/pm-engine/src/orphan_volumes.rs) | 基于引擎标签 `com.docker.compose.project=wpmmcc-<project_id>` 的真实容器/数据卷清扫，不依赖易变的本地 YAML 文件；孤儿卷扫描清理 |
| [../../crates/pm-engine/src/smart_container.rs](../../crates/pm-engine/src/smart_container.rs) | 智能容器规则引擎：25 种 `archetype_id` 预设、硬件感知（`SmartHostContext::supports_local_ollama`）、配方与 `docker-compose.yml` 合成 |
| [../../crates/runtime-mgr/src/lib.rs](../../crates/runtime-mgr/src/lib.rs) & [smart_resolver.rs](../../crates/runtime-mgr/src/smart_resolver.rs) & [signed_registry.rs](../../crates/runtime-mgr/src/signed_registry.rs) | 私有运行时托管安装、2 秒镜像赛马、EWMA 熔断、HTTP `206` 断点续传 + SHA-256 强制校验、Zip-Slip 离线导入、智能镜像跨源/CUDA/GGUF 解析与 Track-B 签名注册表同步 |
| [../../crates/hw-advisor/src/](../../crates/hw-advisor/src/) | 磁盘/虚拟化/GPU VRAM/Docker VM 预算（`recommended_docker_vm_quota`）与 5 灯就绪探测 |
| [../../crates/preview-proxy/src/lib.rs](../../crates/preview-proxy/src/lib.rs) | 本地反向代理、`window.__wpmmccProbe`（`/__wpmmcc/telemetry`）、WebSocket 握手透传与租约保活 |
| [../../registry/capability-catalog.json](../../registry/capability-catalog.json) & [../../registry/mirrors.json](../../registry/mirrors.json) | 36 能力积木清单与全球 15 镜像站/6 预设/7 层配置单源（SSOT） |
| 桌面端视图 | [EnvironmentView.tsx](../../apps/desktop/src/views/EnvironmentView.tsx)、[ComposeRuntime.tsx](../../apps/desktop/src/views/ComposeRuntime.tsx)、[MachineView.tsx](../../apps/desktop/src/views/MachineView.tsx)、[SetupHealthBanner.tsx](../../apps/desktop/src/components/SetupHealthBanner.tsx)、[capabilityCompat.ts](../../apps/desktop/src/utils/capabilityCompat.ts) |

---

## 3 功能清单

### 3.1 `workspace.toml` 9 大 Provider 家族（`normalize_provider_name`）

| 规范 Provider ID | 支持别名 | 典型场景 |
|---|---|---|
| `mise` | `local-process`, `native` | Node / Rust / Go / Python 本地受管运行时或原生进程 |
| `uv` | — | Python 虚拟环境与 `uv` 极速包管理 |
| `podman-compose` | `podman-compose`, `docker-compose`, `compose` | 标准容器多服务编排（底座统一执行 Docker Compose v2） |
| `caddy` | — | 本地 HTTPS / HTTP 静态托管与反向代理 |
| `ollama` | — | 本机大模型推理服务及中文模型别名映射 |
| `flutter` | `fvm` | Flutter 跨端移动与桌面编译运行 |
| `gradle-android` | `gradle`, `android` | Android Gradle 构建与设备调试 |
| `platformio` | `pio`, `embedded-hw` | ESP32 / STM32 等嵌入式固件编译烧录 |
| `arduino-cli` | `arduino` | Arduino 硬件草图编译上传 |

### 3.2 环境、容器、硬件、运行时与镜像指令全表

| 领域 | 命令 ID | 权限级 | 核心能力 |
|---|---|---|---|
| **硬件与就绪度** | `hw.setup_check` | `L0Read` | 返回 5 盏首屏状态灯：`disk`、`virtualization`、`docker`、`mirrors`、`agents` |
| | `hw.doctor` / `hw.serial.list` / `hw.serial.read` | `L0Read` | CPU/内存/GPU/磁盘深度体检；硬件串口设备枚举与读取 |
| | `hw.docker.assist` / `hw.storage.migrate` / `hw.wsl.assist` | `L3HumanOnly` | 辅助安装/启停 Docker、迁移虚拟化存储、配置 WSL2 镜像模式 |
| **服务编排控制** | `env.control` | `L2ControlledEnv` | MCP `env_control` 入口，支持 `status`、`prepare`、`up`、`down`、`exec`、`logs` |
| | `env.services.running` / `env.services.stop_all` | `L0Read` / `L2ControlledEnv` | 查看跨项目在跑实例及一键停止宿主机托管服务 |
| | `project.orphan_volumes.list` / `clear` | `L0Read` / `L3HumanOnly` | 识别并人工确认清理已删除项目遗留的孤立容器卷 |
| **智能容器合成** | `container.capabilities.list` | `L0Read` | 列出 36 个零 `:latest` 能力积木及其资源预算与摘要 |
| | `container.rules.synthesize` | `L0Read` | 输入业务画像/场景/源码/硬件，合成 `workspace.toml` 与 Compose 方案 |
| | `container.images.list` / `container.images.prune` | `L0Read` / `L3HumanOnly` | 列举当前本机镜像缓存与安全裁剪悬空镜像 |
| **托管运行时与镜像** | `runtime.catalog.list` / `runtime.install` | `L0Read` / `L3HumanOnly` | 查询 9 工具目录并从最速健康镜像下载安装至 profile 私有目录 |
| | `runtime.mirror_race` / `mirror.route.status` | `L0Read` | 2 秒并发镜像测速、查看各层候选池及熔断健康 telemetry |
| | `mirror.preset.get` / `mirror.preset.set` | `L0Read` / `L1LocalSoftWrite` | 获取或持久化区域预设（`auto`、`china_mainland`、`ap_east`、`eu_west`、`na_global`、`global`） |
| | `mirror.resolve` / `mirror.compat.check` | `L0Read` | 动态解析精确版本/CUDA/GGUF/OS 镜像资源；检测跨镜像源与硬件/配置冲突 |
| | `registry.sync_official` / `registry.refresh` | `L1LocalSoftWrite` / `L3HumanOnly` | 从官方刷新（并验签）Track-B 注册表覆盖文件 |

### 3.3 智能容器规则与全球镜像资源资产规模

- **36 能力积木（`registry/capability-catalog.json`）**：覆盖 `runtime.*`（8）、`db.*`/`cache.*`/`search.*`/`storage.*`（8）、`mq.*`/`gateway.*`/`workflow.*`（3）、`vector.*`/`ai.*`（5）、`iot.*`（4）、`baas.*`（3）、`bi.*`（2）、`browser.playwright`/`media.ffmpeg`/`game.realtime`（3）。
- **25 业务场景预设（`smart_container.rs`）**：`web.fullstack`、`web.cms`、`web.static`、`web.admin`、`web.java`、`monorepo.saas`、`monorepo.commerce`、`monorepo.observability`、`script.automation`、`script.etl`、`script.crawler`、`script.media`、`ai.rag`、`ai.agent`、`ai.workflow`、`ai.local-inference`、`app.tauri`、`app.mobile`、`app.windows-native`、`app.apple-native`、`hardware.iot-cloud`、`hardware.firmware`、`hardware.edge-gateway`、`data.bi`、`game.web-multiplayer`。
- **15 镜像提供方与 7 层配置（`registry/mirrors.json`）**：`tuna`、`aliyun`、`ustc`、`nju`、`tencent`、`huaweicloud`、`npmmirror`、`rsproxy`、`modelscope`、`hf_mirror`、`gh_proxy`、`espressif`、`golang_cn`、`daocloud`、`1ms`；分层覆盖 `binaries`、`containers`、`package_managers`、`pytorch_wheels`、`models`、`ollama_cn_aliases`、`package_manager_candidates`。

---

## 4 业务流

### 4.1 宿主就绪检测、镜像赛马与受管运行时断点安装流

```mermaid
flowchart LR
    Boot["应用启动 / 环境准备"] --> Probe["L0 hw.setup_check\n5 灯状态探测"]
    Probe -->|"mirrors/runtime 缺失"| Race["2s 并发镜像赛马 + EWMA 排序\n绕过 cooldown_until_unix 熔断节点"]
    Race --> Resolve["smart_resolver 动态版本/CUDA 解析\n提取 SHA-256 与镜像候选"]
    Resolve --> Download["带校验分段下载 (.part)\nHTTP 206 续传 / HTTP 416 重置"]
    Download --> Verify{"SHA-256 严格匹配?"}
    Verify -->|"否"| Abort["销毁损坏 .part\n切换熔断备用源重试或报错"]
    Verify -->|"是"| Unpack["Zip-Slip 防护解包至\nprofile 私有 bin 目录"]
```

### 4.2 服务启停、常驻资源准入与预览遥测流

```mermaid
sequenceDiagram
    participant User as 用户 / Agent
    participant Bus as CommandBus
    participant Res as compose_residency
    participant Docker as Docker Engine / Provider
    participant Proxy as PreviewProxyServer

    User->>Bus: L2 env.control (action="up")
    Bus->>Res: 读取 ~/.wpmmcc-host/docker-residency.json 预算
    Res-->>Bus: 校验通过 (超预算则拦截或按政策排队)
    Bus->>Docker: docker compose -p wpmmcc-{project_id} up -d
    Docker-->>Bus: 容器就绪 / 健康检查通过
    Bus->>Proxy: 挂载反向代理并注入 window.__wpmmccProbe
    Proxy-->>User: 返回本地代理预览 URL (最高 16 MiB HTML)
    Note over Proxy: 浏览器发生 JS/HTTP 异常时\nsendBeacon -> /__wpmmcc/telemetry (上限 100 条)
```

---

## 5 数据与存储

- **`<project>/workspace.toml`**：服务编排入口声明文件，由 `recipe-parser` 严格校验相对工作目录、环境变量引用及健康检查路径。
- **`~/.wpmmcc-host/docker-residency.json`**：可选全局宿主常驻容量声明（`schema_version: "1.0"`, `memory_mib`, `cpu_millis`），文件上限 `4096` 字节，由各 Profile Owner 进程协同读取与锁保护。
- **`<profile>/bin/` 与镜像健康状态**：受管二进制工具安装在 Profile 隔离目录下（7 个 `managed_archive` 工具：`mise`、`uv`、`pixi`、`caddy`、`docker`、`docker-compose`、`colima`；外加 `podman`、`ollama` 2 个系统包引导安装条目），不修改系统 `/usr/local/bin`；镜像端点 EWMA 延时与熔断冷却时间戳持久化供各子系统复用。
- **Preview Proxy 内存环形遥测池**：最多保留 `MAX_TELEMETRY_EVENTS = 100` 条记录，HTTP 代理上限与连接超时常量：`MAX_HTML_PROXY_BYTES = 16 MiB`、`MAX_WS_HANDSHAKE_BYTES = 32 KiB`、`UPSTREAM_CONNECT_TIMEOUT = 10s`、`UPSTREAM_RESPONSE_HEADER_TIMEOUT = 20s`。

---

## 6 安全与权限

- **严禁 `:latest` 浮动镜像**：`parse_and_validate_capability_catalog` 强制要求 `capability-catalog.json` 中所有镜像具备明确版本号 tag 且预算为正数；配置了 `verified_digest` 的条目必须符合 64 位 `sha256:` 格式。
- **无校验拒载与 Zip-Slip 防线**：`runtime-mgr` 下载层在缺少预期 SHA-256 时拒绝盲下载；HTTP 416 或完整下载后校验失败立刻销毁 `.part` 残留，防止投毒覆盖；离线 `.tar.gz`/`.zip` 导入与 `.tplpkg` 一样逐条清理越权路径与符号链接。
- **YAML 体积与孤儿资源防护**：`compose_isolation.rs` 强制 `docker-compose` 相关配置文件不超过 `MAX_CONFIG_BYTES = 8 MiB`；`compose_cleanup.rs` 完全按容器引擎标签 `com.docker.compose.project=wpmmcc-<project_id>` 定向定位资源，避免用户手动编辑或删改 YAML 后造成误删宿主机无关容器。
- **Track-B 注册表签名验证**：远程动态拉取更新 `mirrors.json`、`capability-catalog.json` 或 `agent-adapters.json` 必须通过 `signed_registry.rs` 签名与摘要全量原子校验，部分篡改整批拒绝。

---

## 7 测试与验证

| 验证层级 | 测试来源 / 脚本 | 覆盖内容（2026-12-07 实测基线） |
|---|---|---|
| **Rust 单元测试** | `cargo test -p wpmmcc-env-providers -p wpmmcc-runtime-mgr -p wpmmcc-hw-advisor -p wpmmcc-recipe-parser -p wpmmcc-preview-proxy` | **env-providers 67 · runtime-mgr 33 · hw-advisor 10 · recipe-parser 4 · preview-proxy 19**，全量通过；覆盖 HTTP 206 续传/416 重置、EWMA 熔断、CUDA/GGUF 解析、Residency 预算并发、Compose 清理与 Preview Probe |
| **全形态真实容器矩阵** | [../../scripts/verify-all-profile-containers.py](../../scripts/verify-all-profile-containers.py)<br/>[../../scripts/verify-ollama-live-e2e.py](../../scripts/verify-ollama-live-e2e.py) | 覆盖 Redis / Mosquitto / PostgreSQL / Qdrant / WordPress + MariaDB / Ollama 双项目隔离拉起 |
| **资源预算与并发隔离** | [../../scripts/verify-compose-resources-e2e.py](../../scripts/verify-compose-resources-e2e.py)<br/>[../../scripts/verify-compose-running-services.py](../../scripts/verify-compose-running-services.py)<br/>[../../scripts/verify-docker-residency-e2e.py](../../scripts/verify-docker-residency-e2e.py)<br/>[../../scripts/verify-host-admission-e2e.py](../../scripts/verify-host-admission-e2e.py)<br/>[../../scripts/verify-mixed-resources-e2e.py](../../scripts/verify-mixed-resources-e2e.py) | 双 Owner 并发共享 Residency 预算、cgroup v2 资源上限、混合负载准入、跨项目 `stop_all` 验证 |
| **预览与注册表审计** | [../../scripts/verify-game-preview-e2e.py](../../scripts/verify-game-preview-e2e.py)<br/>[../../scripts/check-registry-and-images.py](../../scripts/check-registry-and-images.py) | 真实本地游戏运行穿过 Preview Proxy 抓错链路；36 能力积木与 15 镜像站静态/活跃摘要校验 |

---

## 8 相关文档

- 上游架构决策：[../architecture/16-unified-docker-and-smart-image-rules.md](../architecture/16-unified-docker-and-smart-image-rules.md) · [配置解析台 03](../architecture/03-recipe-parser-platform-service.md)
- 模板联动生成配方：[./05-templates.md](./05-templates.md)
- 离线打包导出与远端部署：[./08-packaging-and-delivery.md](./08-packaging-and-delivery.md) · [./09-remote-server-deployment.md](./09-remote-server-deployment.md)
