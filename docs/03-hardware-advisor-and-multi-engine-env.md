# 文档 03：本机硬件系统协助与多引擎环境组合编排规范

| 文档属性 | 内容 |
|---|---|
| **文档编号** | `DOC-03`（对应文件名 `03-hardware-advisor-and-multi-engine-env.md`） |
| **版本状态** | `v1.0.0` · 正式立项基线 |
| **上游依赖文档** | [02-technical-architecture-and-oss-compliance.md](./02-technical-architecture-and-oss-compliance.md) |
| **下游关联文档** | [04-template-standard-and-acl-ecosystem.md](./04-template-standard-and-acl-ecosystem.md), [05-unified-control-plane-cli-mcp-protocol.md](./05-unified-control-plane-cli-mcp-protocol.md), [07-ui-ux-and-domain-adaptive-interaction.md](./07-ui-ux-and-domain-adaptive-interaction.md), [09-delivery-packaging-and-external-triggers.md](./09-delivery-packaging-and-external-triggers.md), [10-qa-sre-dogfooding-and-roadmap.md](./10-qa-sre-dogfooding-and-roadmap.md) |
| **对应工程模块** | `crates/hw-advisor`, `crates/runtime-mgr`, `crates/env-providers`, `registry/mirrors.json` |

---

## 一、本机硬件与操作系统协助模块（`hw-advisor`）

小白项目跑不起来，超过一半的原因出在**本机硬件资源不足、C 盘空间耗尽或系统环境配置缺陷**。`hw-advisor` 作为免费核心能力在本地直接运行，成为项目初始化前的“第 0 道护航”。

### 1. 纯 Rust 跨六平台探测栈（全部 MIT / Apache-2.0）

| 探测维度 | 采用 Crate / 技术方案 | 采集指标与解决的痛点 |
|---|---|---|
| **CPU / 内存 / 磁盘** | `sysinfo` (MIT) | 架构（x64/ARM64）、物理核数、总内存与实时可用内存、各盘符剩余容量（重点预警 Windows C 盘剩余 `< 20GB`） |
| **多厂商 GPU 与显存** | `hwscan` / `gfxinfo` + `wgpu` + `nvml-wrapper` | 分级探测：NVIDIA 独立显卡显存与 CUDA 计算能力（含 WSL2 `/usr/lib/wsl/lib/libnvidia-ml.so.1` 与 `/dev/dxg`）、Apple Silicon 统一内存与 Metal 工作集、AMD/Intel 集显 |
| **系统虚拟化与底层依赖** | 平台原生只读探针 | Win：BIOS 虚拟化开关、WSL2 与 VirtualMachinePlatform 状态、`.wslconfig` 内存上限；Mac：Xcode CLT / Rosetta 2；Linux：`cgroups v2`、`/dev/kvm`、用户是否在 `dialout`/`plugdev` 串口组 |
| **网络与冲突服务** | 本地端口绑定测试 + 系统代理读取 | 80/443 与常用数据库端口占用反查；Clash / v2rayN / Surge 等系统代理与 TUN 网卡识别 |
| **硬件串口识别（三期）** | `serialport` (MPL-2.0 隔离) + USB VID/PID 表 | 自动识别 CH340 / CP2102 / FTDI / ESP32 JTAG 串口芯片及缺失驱动提示 |

### 2. 对小白直接可见的 4 项硬件/系统协助能力
1. **模板-硬件实时匹配红绿灯**：用户在模板库选型时，系统自动比对模板的 `hardware_requirements` 与本机实测配置，给出明确提示（例如：`16GB 内存无独显 → 7B Q4 本地模型流畅 / 32B 模型内存不足建议改走云端 API`）。
2. **一键存储空间搬家（拯救 Windows C 盘）**：图形化向导支持将 `~/.wpmmcc-dev/runtimes/`、容器引擎虚拟磁盘（Colima/WSL2 Docker 等）、Ollama 模型权重目录与项目工作区迁移/重定向到 `D:\` 或外置高速 SSD，自动维护符号/配置挂载，告别 C 盘爆红。
3. **VM / WSL2 资源智能调优**：根据本机总内存自动推荐并安全更新 `.wslconfig` 或 Colima/Docker VM 配额（例如 16GB 机限制容器 VM 上限 6GB），避免开两个容器就把电脑卡死。
4. **白话系统缺陷修复引导**：检测到缺失 WSL2、未开虚拟化或 Linux 缺少串口权限时，把终端晦涩报错翻译为“1 句白话原因 + 一键提权执行或 3 步图文向导”。

---

## 二、多引擎环境组合编排器（`EnvironmentProvider`）

彻底放弃旧原型“仅靠 DDEV + DevContainer 两选一”的局限，新内核抽象出统一的 **`EnvironmentProvider`** Rust Trait，按项目目标在同一个项目内**自由组合多个运行时与容器服务**：

```rust
#[async_trait]
pub trait EnvironmentProvider: Send + Sync {
    fn id(&self) -> &'static str; // e.g. "podman-compose", "mise", "uv", "pixi", "caddy", "ollama"
    async fn detect(&self, ctx: &EnvContext) -> Result<ProviderStatus, CoreError>;
    async fn provision(&self, spec: &ServiceSpec, mirror: &MirrorPolicy) -> Result<(), CoreError>;
    async fn up(&self, spec: &ServiceSpec) -> Result<ServiceEndpoint, CoreError>;
    async fn down(&self, spec: &ServiceSpec) -> Result<(), CoreError>;
    async fn exec(&self, spec: &ServiceSpec, cmd: &ExecRequest) -> Result<ExecResult, CoreError>;
    async fn health(&self, spec: &ServiceSpec) -> Result<HealthReport, CoreError>;
}
```

> **[2026-12-05 架构演进对齐 · Q20–Q22]**：容器引擎已从早期“Podman 默认 + Docker 备选 / `bollard` 直连”的双后端草案，正式收敛为 **单一标准 Docker Engine (`docker compose v2`)**（macOS 默认开源 Colima+Lima、Windows 默认 WSL2+开源 Docker CE、Linux 默认 Docker CE；继续复用已装 Docker Desktop/OrbStack 但不捆绑闭源本体；`recipe-parser` 保留 `"podman-compose"` 兼容解析）；本地与发布预算/隔离/L-C 门禁均统一对齐 Docker。详见 [16-unified-docker-and-smart-image-rules.md](./architecture/16-unified-docker-and-smart-image-rules.md)。

### 引擎选型分工规则
* **本机轻量开发优先（零虚拟化开销）**：Node / Go / Rust / PHP / Java 常规项目优先由 **Mise (MIT)** + **Caddy (Apache-2.0)** + **mkcert** 直接在本机隔离目录毫秒级拉起；Python 常规项目走 **uv**（`Pixi` 已入镜像清单，待 `recipe-parser` 开放服务引擎）。
* **强隔离与中间件（容器化）**：MySQL、PostgreSQL、Redis、Qdrant、Playwright Linux 无头浏览器、或需要完整 Linux 环境一致性的服务统一走 **标准 Docker Engine + `docker compose v2`**（兼容开源 Colima / WSL2 Docker CE / 用户既有 Docker Desktop / OrbStack；历史配方 `"podman-compose"` 自动映射到同一引擎执行）。
* **本地大模型必须走宿主机原生算力**：**Ollama (MIT)** 直接调用宿主机 Metal (macOS) / CUDA (Win/Linux)，绝不强塞进 Linux 容器损耗性能。

---

## 三、`workspace.toml` 多服务复合环境配方协议

为了同时覆盖单服务项目与类似本项目自身的复杂多服务项目（Monorepo），环境声明统一采用支持 **`[[services]]`** 组合的 `workspace.toml`：

```toml
schema_version = "1.0"
profile = "monorepo" # web | script | ai-llm | app | hardware | monorepo

[hardware_requirements]
min_ram_gb = 16
recommended_disk_gb = 20
gpu_preference = "optional" # none | optional | required

[network]
domain_suffix = "localhost"
https_enabled = true

[[services]]
id = "web-api"
label = "后端 API 服务"
provider = "mise"
workdir = "apps/api"
start_cmd = "cargo run"
port_var = "API_PORT"
health_url = "http://127.0.0.1:${API_PORT}/health"

[services.runtimes]
rust = "1.83"
node = "22"

[[services]]
id = "postgres"
label = "业务数据库"
provider = "podman-compose"
compose_file = "infra/compose.dev.yml"
service_name = "postgres"
internal_port = 5432

[[services]]
id = "local-llm"
label = "本地推理引擎"
provider = "ollama"
models = ["qwen2.5:7b-instruct-q4_K_M", "bge-m3"]
optional = true

[[services]]
id = "edge-proxy"
label = "本地 HTTPS 网关"
provider = "caddy"
routes = [
  { host = "shop.localhost", upstream_service = "web-api" }
]
```

---

## 四、多项目 5 层物理隔离与宿主机零侵入共存

同一台电脑同时开 3 个项目时，内核强制守住 5 层隔离边界：

1. **目录与产物隔离**：每个项目独占目录，日志/截图/临时文件严格写入 `.wpmmcc-dev/artifacts/` 与 `.wpmmcc-dev/logs/`；所有读写强制 `fs::canonicalize()` 防目录穿越与软链接逃逸。
2. **容器网络和数据隔离**：使用不同的 Compose 项目名和各自默认网络；清理严格按引擎的 `com.docker.compose.project` 标签过滤，**严禁执行全局 `docker/podman prune`**。Docker 启动前校验 Compose 展开的全部 profile；只接受本项目默认命名的本地卷、桥接网络及项目目录内的绑定路径，拒绝外部资源、显式容器名、其他容器的卷与宿主命名空间。配置无法解析时不启动；检查不修改已运行容器，也不阻止停服。Podman 的委派后端尚未接入同等的模型检查。固定宿主端口仍由引擎处理冲突；项目配方不是沙箱。
3. **高位动态端口租约**：SQLite 维护 `port_leases`（`18100–18999` 高位段），分配前用 `TcpListener::bind` 实时探活，自动避让宿主机已有 Nginx / IIS / LocalWP 占用的 80/443。
4. **浏览器存储隔离**：非子域名降级预览时，为每个项目配置独立的 Tauri Child WebView `data_directory`，彻底避免同为 `127.0.0.1` 不同端口导致 Cookie 串号。
5. **宿主启动门槛**：默认在运行 Compose 或 Ollama 前检查宿主内存，可用内存低于 2048 MiB 时返回告警。人在当前 Profile 数据目录写入 `host-admission.json`，例如 `{"schema_version":"1.0","min_available_memory_mib":4096}`，即可选择严格模式：内存不足、无法测量或同一 Owner 正在执行另一个重型启动时拒绝启动。它不影响停服，不会自动停止别的项目，也不是 Docker/Podman VM 配额、CPU 上限或自动伸缩。
   - 若希望同一系统用户下的所有 Profile 共享门槛，在用户目录创建私有的 `.wpmmcc-host` 目录，把同格式的配置写为 `~/.wpmmcc-host/admission.json`。每次重型 `env up` 使用共享配置和 Profile 配置中较高的内存阈值。同一时间只允许一个重型启动，竞争者收到可重试的 `RESOURCE_BUSY`；此前已就绪的项目继续运行。错误格式、无权读取或非普通文件会阻止重型启动。
   - 配置由用户管理，不放入项目或模板。启停配置前请等当前启动结束；不要删除或替换用来协调进程的 `heavy-start.lock`。此门槛只覆盖同一用户目录、通过 Owner 的 Compose/Ollama `env up`，不限制直接启动的引擎、不同系统用户、`prepare` 或已运行实例的资源总量。
6. **Docker 常驻预算（可选）**：在私有的 `~/.wpmmcc-host/docker-residency.json` 配置 `{"schema_version":"1.0","memory_mib":976,"cpu_millis":1750}`，数值仅是示例，默认不启用。`1000 cpu_millis` 等于一核。配置作用于同一用户各 Profile 的 Owner，按实际本机 Docker 引擎 ID 分开核算。
   - 启动前先读取引擎中 `wpmmcc-` Compose 容器的实际内存硬上限和 CPU 配额，再保守计算配方中所有服务（包括依赖和未启用的 Compose profile）的限额与副本数。目标已存在的同名服务按实际和声明的较大值记账，不重复相加。配方须提供镜像与正数 `mem_limit`、`cpus` 或等价 `deploy.resources.limits`，不支持内联构建。已有未配置硬限额的容器会阻止新启动。超预算或同一引擎启动锁被占用时返回可重试的 `RESOURCE_BUSY`，不会自动停止已有项目。
   - 通过 Owner 停服并移除容器后，下次启动重新读取实际用量，不删除宿主配置或命名卷。仍存在的停止容器保守计入。配置失效、引擎用量不可确认，不会阻止停服。启动超时或 Owner 中断后，如该引擎留下 `.pending` 标记，确认对应 Compose 进程已结束、检查容器残留后才能由用户清掉标记；不要替换 `.lock` 文件，也不要在启停期间修改策略。
   - 这是 Linux 容器模式的本机 Docker 预算，不是宿主资源保底、磁盘上限、Podman/Ollama 限额或自动伸缩。不计非 `wpmmcc-` 容器的用量，也不约束其他用户或绕开 Owner 的引擎调用。

需要 `PUBLIC_URL` 的 Compose 配方可用 `${PUBLIC_URL:?configure PUBLIC_URL}` 声明必填。Owner 启动有端口租约的服务时，若当前项目未显式提供该值，就以 `http://127.0.0.1:<端口>` 作为该次调用的本机预览地址；不把默认值存进密钥库或生产交付包。直接运行 Compose 或解包部署时由使用者填写访问地址。

---

## 五、私有化运行时托管与四层网络加速（`runtime-mgr`）

* **主包保持 ~15MB 极轻体积**：只在用户第一次新建或打开某个需要特定引擎的项目时，按需静默下载对应开源二进制（Mise、uv、Pixi、Caddy、mkcert、Arduino CLI 等）到 `~/.wpmmcc-dev/runtimes/<tool>/<version>/`。子进程派发时仅在内存将工具路径前置到 `PATH`，**绝不修改系统全局环境变量**。
* **重型系统底座向导式接入**：对 Colima / WSL2 开源 Docker / 已有 Docker 引擎 / Ollama 先扫描复用宿主机已有安装；确实缺失时走多源加速向导下载开源引擎或跳转官方指引并轮询验活（详见 [架构 16](./architecture/16-unified-docker-and-smart-image-rules.md)）。Ollama 只复用二进制，不复用后台服务：每个项目和任务工作树由 Owner 分配自己的回环端口、托管进程，以及 `.wpmmcc-dev/artifacts/ollama/<service>/models`。停服不删模型。默认最多加载一个模型、同模型单请求并发、空闲保留 60 秒；这些是 Ollama 的调度设置，不是宿主内存硬限制。
* **模型下载与诊断**：回环 API 可用不代表模型已下载或可推理。若 Ollama 因模型 CDN 重定向指向非公网地址而拒绝下载，不关闭其检查。导出的服务日志会遮蔽预签名 URL 的凭证、签名和安全令牌。
* **四层可热更镜像清单（`mirrors.json`）**：
  1. 开源二进制下载源（GitHub Releases / 国内对象存储与镜像站）；
  2. 容器镜像加速器（Docker Hub 国内源 `docker.m.daocloud.io` / `docker.1ms.run` / `docker.xuanyuan.me` / `mirror.ccs.tencentyun.com`，及非 Docker Hub 前缀代理 `prefix_mirrors_cn`：`ghcr.io` / `mcr.microsoft.com` / `lscr.io` / `quay.io` / `registry.k8s.io`，由 `runtime-mgr` 注入 Colima YAML / Docker `daemon-mirrors.json` / Podman `registries.conf`）；
  3. 包管理器源（自动注入 `NPM_CONFIG_REGISTRY`、`UV_INDEX_URL`、`UV_PYTHON_INSTALL_MIRROR`、`PIP_INDEX_URL`、`GOPROXY`、`MISE_NODE_MIRROR_URL`、`CARGO_REGISTRIES_CRATES_IO_*`、`RUSTUP_*`、`COMPOSER_MIRROR_URL`、`NUGET_MIRROR_URL`，及受管 `PIXI_HOME/config.toml`）；
  4. 大模型与权重源（自动注入 `HF_ENDPOINT`、`MODELSCOPE_MIRROR`，并支持 Ollama 本地复用）。
* **2.5 秒多层并发测速 + 安全校验**：候选源并发 HTTP HEAD（支持 OCI `/v2/` 401 正常鉴权探测与 `405 -> GET` 回退）按 `binaries` / `containers` / `package_managers` / `models` 四层独立反馈并输出 `layer_summary`；大文件强制 HTTP Range 断点续传与官方 SHA256 强校验（校验不符立即丢弃换源）；同时为企业内网或断网用户提供 **「导入本地离线运行时包」** 逃生门；交付生成的 Python/Node/Go/Rust Dockerfile 暴露零污染可选构建参数 `ARG`（默认未设置不改动海外构建）；自动向所有子进程注入 `NO_PROXY` 与小写 `no_proxy` 中的 `127.0.0.1,localhost,*.localhost,host.docker.internal`，防止代理软件劫持本地服务通信。

---

## 六、标准容器能力目录、Docker 双段引导与安装首检演进（2026-12-05）

1. **Docker 双段探测与开源安装引导（已落地，`hw.docker.assist` / [16](./architecture/16-unified-docker-and-smart-image-rules.md)）**：`hw-advisor` 区分 `ready` / `stopped_vm` / `missing_daemon` / `missing_cli` 四态，并按宿主机提供安全 VM CPU/内存配额、`daemon-mirrors.json` 国内镜像模板与开源优先引导（macOS Colima+Lima、Windows WSL2+Docker CE、Linux Docker CE；严格零捆绑闭源 Docker Desktop / OrbStack）。
2. **`registry/capability-catalog.json` 能力镜像目录（已落地）**：收录 35 个带明确版本标签（禁 `:latest`）、默认配额、健康检查、命名卷与密钥契约的能力积木，由 `runtime-mgr` 校验及支持 Track-B Ed25519 热刷新。
3. **安装首检、C 盘前置分流与缓存治理（W6–W7 迭代规划）**：首次安装启动前移 C 盘 `<20 GiB` 存储预警与 `hw.setup_check` 聚合体检，并在桌面本机环境新增 `container.images.list` / `container.images.prune` 缓存清理规范；详见 [17-installer-layout-collab-analysis-and-iteration-plan.md](./architecture/17-installer-layout-collab-analysis-and-iteration-plan.md)。
