# 16 · 统一 Docker 容器底座 · 能力镜像目录 · 智能容器规则设计

| 属性 | 内容 |
|---|---|
| **状态** | **产品共识已确认（2026-12-05）· 架构设计定稿** |
| **上游基线** | [DOC-02](../02-technical-architecture-and-oss-compliance.md)、[DOC-03](../03-hardware-advisor-and-multi-engine-env.md)、[01](./01-template-project-container-model.md)、[02](./02-template-config-distribution.md)、[03](./03-recipe-parser-platform-service.md)、[13](./13-github-smart-scan-matrix.md) |
| **核心结论** | ① 底层容器引擎收敛为 **统一标准 Docker Engine + Docker Compose v2**；② 无可用引擎时应用内协助安装（**默认开源友好方案**，支持用户切换其他 Docker 方案，绝不捆绑闭源商业包）；③ 抽离签名化的 **镜像能力目录**；④ 构建 **业务类型 + 代码扫描 + 硬件画像 → 智能镜像规则引擎**，一套规则同时服务于“创建项目”与“创建模板”。 |

---

## 0. 背景与要解决的现状问题

通过代码核实（`crates/env-providers`、`crates/recipe-parser`、`crates/pm-engine`、`crates/runtime-mgr`、`crates/delivery`），当前容器底座存在四类核心割裂：

1. **双引擎并存引发冲突与不对称**：
   - `resolve_compose_engine()` 在同时存在 `podman` 与 `docker` 时优先死锁 `podman` 且不探测 daemon 是否活跃，容易劫持本机运行中的 Colima/Docker Desktop；
   - `ComposeCleanup::plan` 删除项目时对 `PATH` 中的每个引擎均要求本机端点就绪，未初始化的闲置 `podman` CLI 会阻断 Docker 项目的删除；
   - `compose_isolation`、`compose_residency` 与发布级运行采证（`template_lc.rs`）当前仅对 `docker` 生效，Podman 路径跳过隔离与预算约束；
   - `mirrors.json` 容器加速仅渲染为 Podman `CONTAINERS_REGISTRIES_CONF`，Docker（Colima / Docker Desktop）未能受惠，且 `env prepare` 默认跳过 Compose 镜像预拉取，导致首次冷拉取大镜像占用 `compose up -d` 的 `240s` 硬超时。
2. **能力镜像散落，无法按需拼装**：45 个官方模板与 `delivery` 各自在 Rust 字符串中硬编码镜像、健康检查与资源限额，无法作为标准能力原子复用到空白建项、GitHub 导入和自定义模板制作中。
3. **探测与生成能力前后割裂**：`delivery::detect_deployment_plan` 已能在打包时智能识别框架和全栈拓扑，`hw-advisor` 已能采样 RAM/VRAM/GPU/串口，但**建项/配容器阶段未能提前消费这些信号**。
4. **业务扩展与跨 OS 边界缺少规则化表达**：随着业务线增多，需要系统性覆盖更多场景，同时对 Windows 上 iOS、macOS 上 Win32/WPF、无设备串口、低显存大模型等物理/内核限制给出诚实且一致的分层降级策略。

---

## 1. 统一底层容器底座：单主引擎协议 + 应用内安装

### 1.1 收敛原则：协议固定为标准 Docker，不重做配方兼容
- **唯一标准协议**：所有运行时编排、隔离检查、预算控制、L-C 运行验证与生产交付统一以 **Docker Engine API / CLI + Docker Compose v2** 为准。
- **向后兼容旧配方**：`crates/recipe-parser` 继续兼容解析 `"podman-compose"` / `"docker-compose"` / `"compose"` 三种 `provider` 字段，标准建议写作 `"compose"`，运行期统一走 Docker Compose 引擎路径，不再保留 `podman ps` 与 `docker compose ps` 两套分裂维护分支。
- **合规铁律（对齐 [DOC-02](../02-technical-architecture-and-oss-compliance.md)）**：严禁随应用安装包捆绑或内置 Docker Desktop、OrbStack 等闭源商业本体。

### 1.2 两段式 Docker 可用性探测
应用安装/启动及项目环境准备阶段，将探测拆为两步而非只查二进制文件存在：

1. **CLI 探测**：检测 `docker` 及 `docker compose version` 是否可用（优先查找 `runtime-mgr` 托管的 `bin_dir`，再回退系统 `PATH`）。
2. **Engine Daemon 连通性与状态探测**：执行带超时的本地端点安全检查（`unix:///` 或 `npipe:////./pipe/`）+ `docker info`：
   - **可用（READY）**：CLI 与守护进程均连通，直接复用；
   - **已安装但休眠（STOPPED_VM / STOPPED_DAEMON）**：例如检测到 Colima profile / Docker Desktop / WSL Docker 未拉起，提供**一键启动**按钮，不重复下载安装；
   - **未安装 / CLI 缺失（MISSING）**：触发「Docker 引擎初始化引导」。

### 1.3 应用内安装矩阵（默认开源友好 · 支持用户自选）
所有下载安装均经 `runtime-mgr` 进行多源测速与 SHA256 校验，涉及系统配置或虚拟机创建的操作统一走 **L3 人类确认弹窗**。

| **平台** | **CLI 静态层（应用全自动托管）** | **默认引擎底座（开源友好 · 零商业许可风险）** | **用户可选替代方案（仅合规检测接入，零捆绑/零代下）** |
|---|---|---|---|
| **macOS** (`arm64` / `x64`) | Apache-2.0 静态 `docker` CLI + `docker-compose` 插件直接落盘私有 `bin_dir` | **Colima + Lima**（MIT 开源）：自动按 `hw-advisor` 物理内存计算安全 VM 上限（如 16GB 宿主配 4~6GB，避免挤压桌面），支持 Apple Virtualization.framework / VZ | OrbStack、Docker Desktop、Rancher Desktop（遵循 [DOC-02](../02-technical-architecture-and-oss-compliance.md) 严禁内置/打包/代下载闭源本体，仅探测已安装实例或跳转官网后接入 `DOCKER_CONTEXT`） |
| **Windows** (`x64` / `arm64`) | Apache-2.0 静态 `docker.exe` + `docker-compose.exe` | **WSL2 + 开源 Docker Engine (`dockerd`)**：复用已有 `hw-advisor` WSL2 协助流程，在受管 WSL2 发行版内安装社区开源 `docker-ce` 并暴露本地安全命名管道/Unix 桥接，绕开 Docker Desktop 商业限制 | Docker Desktop for Windows、Rancher Desktop（仅探测复用或跳转官网引导，绝不内置/代下闭源安装包；启用 WSL2 backend 后自动接入） |
| **Linux** (`x64` / `arm64`) | 同上或复用发行版 `docker` + `docker-compose-plugin` | **原生 Docker Engine (`docker-ce` / Moby)** + Rootless 或受控 `docker` 组配置引导 | 兼容已有本地引擎（如高级用户自配 `podman.socket` 对接 `DOCKER_HOST`） |

### 1.4 必须同步落地的 5 项底层修复
1. **单引擎确定性选择与项目记录**：优先识别已配置且连通的 `DOCKER_HOST`/`DOCKER_CONTEXT` 或默认本地 Docker Socket，彻底取消“只看 `podman` 可执行文件就劫持 Docker”的逻辑。
2. **解除 `ComposeCleanup` 跨引擎互锁**：删除项目仅清理真正存在本项目容器/卷且端点健康的本机 Docker 实例，不再被未初始化的其他 CLI 阻断。
3. **打通 Docker 国内镜像加速**：将 `registry/mirrors.json` 的 `layers.containers`（`docker.m.daocloud.io`、`docker.1ms.run`、`docker.xuanyuan.me`、`mirror.ccs.tencentyun.com` 及非 Docker Hub 前缀映射 `prefix_mirrors_cn`）接入 Colima `~/.colima/default/colima.yaml`（安全备份 `.wpmmcc.bak` 后增量写入 `docker.registry-mirrors`）/ WSL2 & Linux Docker CE `--mirror Aliyun` 与 `daemon-mirrors.json` 预设引导及四层 `/v2/` 并发测速。
4. **拆解镜像拉取与容器启动超时**：`env prepare` 显式执行受控 `docker compose pull`（带流式拉取进度、取消句柄与断点续传/多镜回退），与 `compose up -d` 的 `240s` 启动阶段严格解耦。
5. **`NO_PROXY` 全覆盖**：保证 `127.0.0.1,localhost,*.localhost,host.docker.internal` 始终在代理豁免列表。

---

## 2. 标准化「镜像能力目录（Capability Image Catalog）」

将镜像定义从业务模板代码中彻底解耦，建立受 **Ed25519 签名通道（`signed_registry`）** 分发与校订的 **`registry/capability-catalog.json`**。模板与新建项目通过 **Capability ID** 引用基础设施或运行时能力，由底座渲染标准 Compose 片段。

### 2.1 目录条目统一元数据契约（Schema）
每个能力原子（Capability Atom）必须包含以下字段：

| 字段 | 说明 |
|---|---|
| `capability_id` | 全局唯一能力键，如 `db.postgres`、`vector.qdrant`、`iot.mqtt` |
| `category` | 分类：`runtime` / `data` / `middleware` / `ai` / `iot` / `app_backend` / `media_worker` / `bi_data` / `browser_auto` |
| `image` | **锁定具体版本的全限定小写镜像引用**（禁止使用 `:latest` 浮动 tag，如 `docker.io/library/postgres:16-alpine`） |
| `platforms` | 支持架构列表（`["linux/amd64", "linux/arm64"]`）；单架构镜像必须显式标注，供 M-series Mac / Win ARM64 预检告警 |
| `default_resources` | `{ mem_limit_mb, cpus, min_host_ram_mb, min_vram_mb? }` — 直接满足 `compose_residency` 预算强制要求 |
| `service_role` | `exposed_http`（需分配回环动态端口+反代预览）/ `internal_dep`（仅项目内网暴露，非必要不绑宿主端口）/ `ephemeral_worker`（脚本/任务型容器） |
| `ports` | `{ container_port, protocol, healthcheck: { kind, target, interval_s, retries, start_period_s } }` |
| `volumes` | 命名卷挂载规范（如 `pg_data:/var/lib/postgresql/data`，禁止绑定项目外路径，遵守 `compose_isolation`） |
| `secrets_contract` | 所需敏感变量及安全生成规则（如 `PG_PASS`、Laravel `base64:32B` Key 等，支持 DevLocal 自动托管 + `.env.prod.example` 导出） |
| `native_fallback` | 对可选能力注明宿主机原生替代或降级策略（例如 `ai.ollama` 在 `<6GB VRAM` 时建议转用云端 API） |

### 2.2 能力目录完整清单（覆盖现存 + 扩展业务底座）

| 分类 | 能力 ID | 代表基准镜像（固定 Tag） | 典型用途 |
|---|---|---|---|
| **Runtime 应用运行时** | `runtime.node` | `node:22-alpine` / `20-alpine` | React / Vue / Next.js / Express / NestJS / Astro（识别 `pnpm`/`yarn`/`bun`/`npm`） |
| | `runtime.python` | `python:3.12-slim` | FastAPI / Django / Flask / 数据脚本 / Agent 服务 |
| | `runtime.rust` | `rust:1.83-alpine` + `debian:bookworm-slim` | 高性能 API / CLI 服务多阶段构建 |
| | `runtime.go` | `golang:1.23-alpine` + `alpine:3.20` | 高并发网关 / 微服务 |
| | `runtime.php` | `php:8.3-fpm-alpine` / `wordpress:php8.3-apache` | WordPress / Laravel / CMS 站点 |
| | `runtime.dotnet` | `mcr.microsoft.com/dotnet/aspnet:8.0-alpine` | 跨平台 .NET Core Web/API 服务端（**明确不支持 Windows Win32/WPF**） |
| | `runtime.static` | `nginx:1.27-alpine` / `caddy:2-alpine` | 纯静态站、SPA 前端、WASM/H5 游戏构建产物托管 |
| **Data & Storage 数据层** | `db.postgres` | `postgres:16-alpine` | 通用首选关系库，内置 `pg_isready` |
| | `db.mariadb` / `db.mysql` | `mariadb:11` / `mysql:8.4` | WordPress / Drupal / BookStack / Ghost 兼容栈 |
| | `cache.redis` | `redis:7-alpine` / `redis/redis-stack-server:7.4.0-v1` | 缓存、队列、轻量向量索引 |
| | `db.surrealdb` / `search.*` | `surrealdb:v2.1.2` / `meilisearch:v1.12` / `typesense:27.1` | 多模型库、全文检索 |
| | `storage.minio` | `bitnamilegacy/minio:2024.12.18-debian-12-r1` | 本地 S3 兼容对象存储 |
| **Middleware & Edge** | `mq.rabbitmq` | `rabbitmq:3.13-management-alpine` | 异步消息队列 |
| | `gateway.caddy` | `caddy:2-alpine` | 统一反代网关与自动路由 |
| | `workflow.n8n` | `n8nio/n8n:1.72.1` | 自动化流程编排 |
| **AI / LLM & Agent** | `vector.qdrant` / `chromadb` / `weaviate` | `qdrant:v1.12.1` / `chroma:0.5.23` / `weaviate:1.27.6` | RAG 向量检索库 |
| | `ai.flowise` | `flowiseai/flowise:2.1.3` | 可视化 LLM 编排与工作流 |
| | `ai.ollama` | **宿主机原生 Ollama 优先**（对齐 DOC-03；仅高级 Linux CUDA 可选容器） | 本地推理节点（绝不强塞 macOS/Win Linux VM，受 RAM/VRAM 准入约束） |
| **IoT & 智能硬件云边** | `iot.mqtt` | `eclipse-mosquitto:2` | 物联网设备通信 Broker |
| | `iot.timeseries` | `influxdb:2.7` + `telegraf:1.32` | 传感器时序采集与存储 |
| | `iot.automation` | `nodered/node-red:4.0.5` / `homeassistant:2024.12.0` / `zigbee2mqtt:1.42.0` | 设备规则流与智能家居桥接 |
| | `iot.dashboard` | `grafana/grafana:11.3.1` / `grafana/loki:3.2.1` | 遥测与日志看板 |
| **BaaS & 业务加速** | `baas.pocketbase` / `supabase-lite` / `hasura` / `postgrest` | `pocketbase:0.22.27` / `kong:2.8.1` + `postgrest:v12.2.3` / `hasura:v2.42.0` | App/Web 即开即用后端 API + 认证 + 管理后台 |
| **扩展专业业务原子** | `bi.metabase` / `umami` | `metabase:v0.51.2` / `umami:postgresql-v2.15.1` | 数据分析、BI 仪表板、站点统计 |
| | `browser.playwright` | `mcr.microsoft.com/playwright:v1.49.0-noble` | 浏览器自动化、端到端爬虫、无头渲染截图 Worker |
| | `media.ffmpeg` | 基于 `python:3.12-slim` / `linuxserver/ffmpeg`（受控纯用户态） | 音视频转码/抽帧批处理 Worker（无独立 GPU 时注明软编码提示） |
| | `game.realtime` | `heroiclabs/nakama` 或 `node:22-alpine` + `redis:7-alpine` + `nginx:1.27-alpine` | Web/H5 联机房间后端、排行榜与静态小游戏托管 |

> **关键约束**：所有能力原子均不依赖特权模式（禁止 `privileged: true`）、不使用宿主机网络模式（`network_mode: host`），跨服务通信严格走 Compose 内部服务名 DNS。

---

## 3. 智能容器规则（＝ 智能镜像规则引擎）

### 3.1 业务类型扩展模型（平滑兼容已有 6 个 `ProjectProfile`）
为了既保留 [crates/protocol/src/lib.rs](file:///Users/macos/wpmmcc-dev/crates/protocol/src/lib.rs#L89-L110) 既有的 6 个顶层 `ProjectProfile`（零破坏现有 `.tplpkg` / MCP 契约 / UI 主导航），同时把业务规则扩充到最完整，采用 **“一级业务域 `profile` + 二级业务场景 `archetype` + 显式能力标签 `capabilities[]`”**：

| 一级 `ProjectProfile` | 扩展二级业务场景 (`archetype`) | 核心容器智能规则（从能力目录组合） | 宿主机原生 / 不可容器化部分（诚实边界） |
|---|---|---|---|
| **`web`** | `web.fullstack`（前后端一体）<br>`web.cms`（博客/文档/电商 CMS）<br>`web.static`（文档/官网/落地页）<br>`web.admin`（SaaS 管理后台） | • 识别 JS/Python/PHP/Go/Rust 自动选 `runtime.*`<br>• 需要持久化数据时注入 `db.postgres`/`mariadb` + `cache.redis`<br>• CMS 类自动生成 Caddy/Nginx 反代入口与首屏健康检查 | 无（全栈可 100% 容器化并无缝迁移至生产交付包） |
| **`monorepo`** | `monorepo.saas`（多应用 + 多服务）<br>`monorepo.commerce`（门户 + 订单 API + Worker）<br>`monorepo.observability`（含监控日志） | • 识别 `apps/*` 与 `services/*`，建立统一 Compose 内网<br>• 自动注入服务间内网地址（`DB_HOST=db`、`REDIS_URL=redis://cache:6379`）与 `depends_on: condition: service_healthy`<br>• `gateway.caddy` 统一暴露 `/api/*` 与 `/` 到单个动态回环端口 | 支持按单一子服务独立 `env up --service <id>` 启停 |
| **`script`** | `script.automation`（定时/批处理脚本）<br>`script.etl`（数据清洗与作业）<br>`script.crawler`（无头浏览器采集）<br>`script.media`（音视频/图像批处理） | • 设为 `ephemeral_worker`（**不强制占用宿主机监听端口**）<br>• ETL 自动挂 `db.postgres` / `storage.minio` / `mq.rabbitmq`<br>• Crawler 选用 `browser.playwright` 固定无头沙箱资源配额<br>• 媒体类选用 `media.ffmpeg` + 受控数据卷挂载 | `run.json` 暴露参数化执行入口 (`test run`)，避免无终端后台脚本假死 |
| **`ai-llm`** | `ai.rag`（知识库与向量检索）<br>`ai.agent`（MCP 工具服务 + 多模型路由）<br>`ai.workflow`（Dify/Flowise/n8n 编排）<br>`ai.local-inference`（本地私有模型） | • 向量库必选 `vector.qdrant`/`chromadb`/`weaviate`<br>• **联动 `hw-advisor` 硬件准入规则**：<br>  - `RAM >= 16GB` 且 `VRAM >= 6GB`（或 Apple Silicon 统一内存 ≥ 16GB）→ 允许推荐并挂入本地 Ollama (`qdrant2.5:3b/7b`)<br>  - 低配/无独显（如老旧 x86_64/8GB 机器）→ **自动禁用重型本地推理容器**，保留轻量编排+向量容器，切换为云端模型密钥占位 | macOS/Windows 本地 GPU 推理走宿主机原生 Ollama（不塞 Linux Docker，确保调用 Metal/CUDA）；仅在 Linux CUDA 环境允许容器化 GPU 节点 |
| **`app`** | `app.tauri`（桌面壳 + 后端 API/DB）<br>`app.mobile`（Flutter/RN 客户端 + BaaS）<br>`app.windows-native` / `app.apple-native` | • 容器层专精于 **Backend API + BaaS**（自动组合 `baas.pocketbase`/`supabase-lite` 或 `runtime.*` + `db.postgres`）<br>• 自动生成前后端调试代理配置 | **OS 硬边界诚实声明**：<br>• **Windows 下创建含 iOS/macOS 目标的 App**：仅容器+跨平台逻辑单测可用，本地编译/iOS 模拟器**直接不可用**（提示需 macOS 或 CI）<br>• **macOS 下创建 Win32/WPF/MSVC 原生桌面**：仅跨平台 .NET/Web 后端可容器化，Windows 原生 UI 无法在 Linux 容器运行 |
| **`hardware`** | `hardware.iot-cloud`（物联网云边遥测与看板）<br>`hardware.firmware`（嵌入式固件工程）<br>`hardware.edge-gateway`（智能家居/协议桥） | • 自动配齐标准遥测容器闭环：`iot.mqtt` (`mosquitto`) + `iot.timeseries` (`influxdb` + `telegraf`) + `iot.dashboard` (`grafana`)<br>• 可选挂 `iot.automation` (`node-red` / `homeassistant` / `zigbee2mqtt`) | • 固件编译/串口烧录/JTAG 调试（`platformio` / `arduino-cli` + `scan_serial_ports`）**坚持跑在宿主机原生层**（规避 Docker VM USB 透传陷阱）<br>• 无物理开发板时自动提供脚本级仿真发布数据注入 MQTT 测试闭环 |
| **`bi_data` / `game`** *(可扩展子域)* | `data.bi`（指标分析/看板仓）<br>`game.web-multiplayer`（H5/WebGL 小游戏与房间服） | • BI 自动组合 `db.postgres` + `bi.metabase` / `umami`<br>• 联机小游戏组合 `runtime.static` (WASM/Canvas 静态) + `game.realtime` (`node`/`nakama` + `cache.redis` 状态) | 3D 重度引擎（Unreal/Unity 桌面端构建）与原生 App 同理归属宿主机原生构建，容器只管联机服务与资源后端 |

### 3.2 四步规则合成管线（新建项目 & 制作模板共用）

无论是 **用户在向导新建项目**（选业务类型/空白/GitHub 仓），还是 **模板作者制作模板**，规则引擎统一运行同一套纯配置推导服务（放在 `crates/pm-engine`，基于 `crates/recipe-parser` 与 `crates/hw-advisor`）：

```text
输入 1: 业务类型 (profile + archetype)
输入 2: 源码探测 (github_scan + 原 delivery::detect_deployment_plan 前移复用)
输入 3: 宿主机画像 (OS / Arch / 物理内存 / GPU VRAM / Docker VM 配额余量 / 网络区域)
输入 4: 用户在向导勾选的能力积木 (如 [+Postgres] [+Redis] [+Qdrant])
                           │
                           ▼
             [SmartContainerRuleEngine::synthesize]
  ├─ Stage A (已有编排优先): 若源码已含 compose.yml → 解析并包裹项目隔离参数，不覆写用户现有拓扑；
  │                          若仅含 Dockerfile → 包裹为标准单服务 Compose。
  ├─ Stage B (按规则从能力目录拼装): 无现成 Compose 时，将检测到的语言运行时原子 + 业务必选/用户勾选的数据与中间件原子，合并为服务依赖图。
  ├─ Stage C (硬件与平台裁剪): 校对能力目录 `platforms` 与本机 Arch、校验总 `mem_limit` 是否超出 Docker VM 预算、对 AI/硬件触发原生/云端降级分支，并产出明确告知卡片 (`advisories[]`)。
  └─ Stage D (零冲突安全加固渲染): 输出合法 `workspace.toml` + `deploy/docker-compose.yml` + `.env.prod.example` + 对应 `run.json` 冒烟项。
```

### 3.3 强制写入的多项目零冲突与安全护栏
所有由智能规则引擎产出的配置，**出厂即满足**平台门禁校验（`compose_isolation`、`compose_residency` 与 `L-C`）：
1. **命名空间隔离**：Compose Project Name 严禁手写 `container_name`，统一由运行时注入 `-p wpmmcc-{env_project_id}`；
2. **回环动态端口契约**：所有对外端口映射强制写成 `127.0.0.1:${WPMMCC_PORT_<SVC>:-<默认建议端口>}:<容器端口>`，避免多项目或同机 Worktree 并行启动时端口碰撞；
3. **强制资源封顶**：每个服务自动填入来自能力目录的 `mem_limit` 与 `cpus`，让 `compose_residency.rs` 能精确累加所有在跑项目的常驻消耗，防止开第 3 个项目把整个 Docker VM 拖死；
4. **私有命名卷与密钥隔离**：全部持久化路径映射为 Compose 项目作用域命名卷（默认删项目保留卷 + 墓碑可追回），敏感参数一律用 `${VAR:?configure VAR}` 交由本地保险箱与 `.env` 注入，绝不落明文进模板包；
5. **创建即配好，但不擅自起容器**：规则只负责在创建项目/模板阶段生成并预检通过完整配置文件，仍严守 `创建 ≠ auto env up` 铁律；同时开发期（`env up`）与导出期（`delivery`）共用这套标准的 `deploy/docker-compose.yml`，消除两张皮。

---

## 4. 对现有工程与架构文档目录的衔接

| 模块 | 本方案落地改动范围 |
|---|---|
| `registry/` | 新增 `capability-catalog.json`（随现有 Ed25519 `signed_registry` 下发更新）；`mirrors.json` 补充 `docker` / `docker-compose` / `colima` 托管资产清单 |
| `crates/runtime-mgr` | 支持 Docker CLI/Compose 插件的 SHA256 托管安装 + Colima/WSL2 Docker CE 开源安装工作流（L3）+ Docker daemon 国内镜像加速设置 |
| `crates/hw-advisor` | 扩展 Docker Daemon 真实连通性探测（区分 CLI 缺失 / Daemon 休眠 / 就绪）与跨 OS 原生限制诊断 |
| `crates/env-providers` | 收敛为单一 Docker Compose 引擎路径；修复 `ComposeCleanup` 互锁；`env prepare` 拆分镜像 pull 进度并解除 `240s` 启动超时对拉取的误杀 |
| `crates/pm-engine` | 抽出语言框架探测逻辑与 `SmartContainerRuleEngine`，同时支撑「项目向导一键智能配置」与「作者创建模板智能生成」 |
| `crates/protocol` & UI | 向导增加「业务子场景选择 + 能力积木勾选 + 硬件/跨 OS 提示卡」；引擎向导页新增默认开源 Docker 安装及切换其他引擎入口 |

---

## 5. 与现行架构及既定文档的冲突核查（Alignment Audit）

### 5.1 与 `docs/architecture/00`–`15` 既定决策的关系：零结构冲突（仅做生成期增强）
1. **严格守住「模板架构不调整」（[00](./00-open-questions.md)、[02](./02-template-config-distribution.md)、[09](./09-iteration-plan.md)、[10](./10-review-config-template-and-relationship.md)）**：
   - `.tplpkg` 包结构（`template.json` + 可选 `wizard.schema.json` + `scaffold/**`）**零改动**；
   - `capability-catalog.json` 属于应用侧与 `mirrors.json` 同源同步的辅助资源（**绝不进 `.tplpkg`**），`SmartContainerRuleEngine` **只作建项/制模板时的辅助配置合成器（Synthesizer）**——落盘结果依然是标准的 `workspace.toml` + `deploy/docker-compose.yml` + `.env.prod.example`。
   - 现有 45 个官方模板、解析台 `recipe-parser`、活升级 `.template-lock.json` 与 L-A/L-B/L-C 验证门禁无需推翻重写。
2. **完全消除 [04](./04-template-publish-client-validation-gate.md) 与引导层的历史矛盾**：
   - 此前 `04` 与 `DOC-04 §1` 仅对 `engine=docker` 出具 L-C 采证、不支持 Podman，但底座文档却优先推荐安装 Podman。收敛为统一 Docker 主引擎后，开发态、测试预算（[15](./15-integrated-environment-acceptance.md)）、L-C 发布门禁与交付包彻底对齐。

### 5.2 对早期立项基线与整理文档的显式演进修订
以下旧基线条文与梳理文档中的历史口径已随本设计与决策 **Q20–Q22** 正式同步更新，并在对应原文档加注演进指针：

| 基线位置 | 原文表述 | 冲突/过时原因 | 本方案修订口径 |
|---|---|---|---|
| **DOC-00 D3 / DOC-01 §二 / DOC-02 §二·三 / DOC-03 §二·四·五 / DOC-04 §二 / DOC-10 §一·四 / DOC-11 §一 / [10](./10-review-config-template-and-relationship.md)** | 以 **Podman + `bollard`** 为默认容器引擎（无 Docker 装 Podman） | ① 实码 `env-providers` 使用外部 `compose` CLI 而非 `bollard`；② 双引擎并存导致盲选劫持、`ComposeCleanup` 互锁、`isolation/residency/L-C` 仅覆盖 Docker | 收敛为 **标准 Docker Engine + Docker Compose v2** 唯一主容器引擎（默认 macOS Colima / Win WSL2 Docker CE / Linux Docker CE）；`recipe-parser` 保留 `"podman-compose"` 配方别名向后兼容 |
| **DOC-02 §二 L84** | Docker Desktop、OrbStack **绝不捆绑、绝不内置**，仅限已安装探测复用 | 须防安装引导越界打包或静默下载闭源包 | 严格守线：仅开源 CLI + Colima / WSL2 Docker CE 由应用协助部署；闭源可选方案仅做探测适配与跳转官网链接 |
| **DOC-02 §三 / DOC-03 §二 (`Pixi`)** | 将 `Pixi` 列为与 `Mise` / `uv` 并列的现行 provider | 代码现状：`runtime-mgr` 目录有 `pixi`，但 `crates/recipe-parser` 目前仍拒绝 `pixi` 作为 service provider | 文档标注 `Pixi` 为待开放运行时；当前容器/脚本组合优先用 `uv` / `mise` / Docker 运行时原子 |
| **DOC-03 §二（放弃“DDEV + DevContainer 两选一”）** | 拒绝“仅靠 DDEV + DevContainer 两选一” | 澄清避免误解为“单引擎 = 退回纯容器一刀切” | **继续坚持 `EnvironmentProvider` 容器 + 宿主机原生双轨混编**（仅收敛“容器那一格”为单一 Docker 底座，Mise/uv/Ollama/串口烧录仍走原生） |

---

## 6. 同类参考产品对照与能力吸收（含 DDEV / Coolify / Portainer / CasaOS / Dev Containers / ServBay）

| 同类产品 | 核心机制 | 我们吸收了什么 | 我们的核心区别与不可替代定位 |
|---|---|---|---|
| **DDEV / Lando** | 固定 **Docker Engine + Docker Compose**（兼容 Colima / OrbStack / Docker Desktop / WSL2）；用户只需在精简配置里选项目类型与服务版本（如 DB 类型），内核自动生成完整 Compose 栈并配网关路由 | ① **彻底单引擎 Docker 化**的工程收敛经验；<br>② **“业务意图 + 能力配置 → 自动合成完整标准化 Compose”**的规则引擎思路 | ① DDEV 聚焦 PHP/Node Web 且靠共享 `ddev-router` 占 80/443；我们覆盖 **6+ 业务域（含 AI/IoT/桌面后端）** 且使用动态高位端口零侵入宿主机；<br>② DDEV 把命令全塞进容器，我们保留 **原生 GPU (Ollama) / 物理串口 / 本地运行时混编**；<br>③ 我们有 `docker-residency` 多项目预算、AI MCP 防火墙与离线生产交付包 |
| **Coolify / Dokploy / 1Panel / Portainer / CasaOS** | 配置化模板/Compose 分发，镜像走 registry；Coolify 扫仓库优先 Compose 再 Dockerfile，扫描失败不挡建项 | 完整吸收 **Coolify Smart Scan** 扫描矩阵（见 [13](./13-github-smart-scan-matrix.md)）与 **“配置归模板、镜像按需拉”** 的多项目栈隔离模型 | 对方是**线上运维/服务器面板**（管理远程机和生产域）；我们是**纯本机 AI 开发与协同工作台**，绝不连生产服务器、不收 SSH/API Token，只产出标准离线生产包供导入这些面板 |
| **VS Code Dev Containers** | 每个项目挂载 `.devcontainer.json` 把 IDE/CLI 工具塞入单容器开发 | 按目录声明隔离开发环境边界的理念 | 小白不需手写容器配置和学习容器内调试；结合 **L0–L3 Agent 治理**、**活模板升级 (`.template-lock.json`)** 与 **P2P 协作** |
| **ServBay / FlyEnv / LocalWP** | 本机原生多版本语言进程 + 一键启停面板，零 Docker 开销 | 极简项目状态灯与轻量化原生快速拉起（对应我们的 `Mise`/`uv`/`Caddy` 轨） | 纯原生工具缺少跨系统一致的 Linux 中间件强隔离与一键标准生产交付；我们是 **「原生轻服务 + 标准 Docker 容器」双轨统一编排** |
