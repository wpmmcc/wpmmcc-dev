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
2. **一键存储空间搬家（拯救 Windows C 盘）**：图形化向导支持将 `~/.wpmmcc-dev/runtimes/`、Podman 虚拟磁盘、Ollama 模型权重目录与项目工作区迁移/重定向到 `D:\` 或外置高速 SSD，自动维护符号/配置挂载，告别 C 盘爆红。
3. **VM / WSL2 资源智能调优**：根据本机总内存自动推荐并安全更新 `.wslconfig` 或 Podman Machine 配额（例如 16GB 机限制容器 VM 上限 6GB），避免开两个容器就把电脑卡死。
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

### 引擎选型分工规则
* **本机轻量开发优先（零虚拟化开销）**：Node / Go / Rust / PHP / Java 常规项目优先由 **Mise (MIT)** + **Caddy (Apache-2.0)** + **mkcert** 直接在本机隔离目录毫秒级拉起；Python 常规项目走 **uv**；含复杂 C++/CUDA/ffmpeg 依赖的数据/AI 项目走 **Pixi (BSD-3)**。
* **强隔离与中间件（容器化）**：MySQL、PostgreSQL、Redis、Qdrant、Playwright Linux 无头浏览器、或需要完整 Linux 环境一致性的服务走 **Podman (Apache-2.0)** + **`bollard`** 直连；若用户本机已安装 Docker / OrbStack / Colima，自动优先复用。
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
2. **容器网络隔离**：容器均带 `com.wpmmcc.project_id=<id>` 标签与独立网络，清理动作严格按标签过滤，**严禁执行全局 `docker/podman prune`**。
3. **高位动态端口租约**：SQLite 维护 `port_leases`（`18100–18999` 高位段），分配前用 `TcpListener::bind` 实时探活，自动避让宿主机已有 Nginx / IIS / LocalWP 占用的 80/443。
4. **浏览器存储隔离**：非子域名降级预览时，为每个项目配置独立的 Tauri Child WebView `data_directory`，彻底避免同为 `127.0.0.1` 不同端口导致 Cookie 串号。
5. **算力软上限与闲置休眠**：当检测到宿主机可用内存低于 `2GB` 或同时运行超过 3 个重容器项目时，界面弹出温和提示提供「暂停其他闲置项目并启动当前项目」。

---

## 五、私有化运行时托管与四层网络加速（`runtime-mgr`）

* **主包保持 ~15MB 极轻体积**：只在用户第一次新建或打开某个需要特定引擎的项目时，按需静默下载对应开源二进制（Mise、uv、Pixi、Caddy、mkcert、Arduino CLI 等）到 `~/.wpmmcc-dev/runtimes/<tool>/<version>/`。子进程派发时仅在内存将工具路径前置到 `PATH`，**绝不修改系统全局环境变量**。
* **重型系统底座向导式接入**：对 Podman Machine / WSL2 / Ollama 先扫描复用宿主机已有安装；确实缺失时走多源加速向导下载官方安装包并轮询验活。
* **四层可热更镜像清单（`mirrors.json`）**：
  1. 开源二进制下载源（GitHub Releases / 国内对象存储与镜像站）；
  2. 容器镜像加速器（自动生成 Podman `registries.conf` / 引导配置）；
  3. 包管理器源（自动注入 `NPM_CONFIG_REGISTRY`、`UV_INDEX_URL`、`GOPROXY`、`CARGO_REGISTRIES`、`PIP_INDEX_URL`）；
  4. 大模型与权重源（Ollama / ModelScope / HF-Mirror）。
* **2 秒并发测速 + 安全校验**：候选源并发 2 秒 HEAD 测速择优，大文件强制 HTTP Range 断点续传与官方 SHA256 强校验（校验不符立即丢弃换源）；同时为企业内网或断网用户提供 **「导入本地离线运行时包」** 逃生门；自动向所有子进程注入 `NO_PROXY=127.0.0.1,localhost,*.localhost,host.docker.internal`，防止代理软件劫持本地服务通信。
