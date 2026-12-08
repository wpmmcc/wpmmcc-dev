//! Smart Container Rule Engine & Capability Image Catalog synthesizer.
//!
//! Reads the curated `registry/capability-catalog.json` (plus signed overrides) and
//! combines:
//! 1. Business type (`ProjectProfile` + `archetype`)
//! 2. Source code framework scan (`scan_dir` / GitHub soft-scan)
//! 3. Host hardware profile (`hw-advisor`: OS, Arch, RAM, VRAM, Docker VM budget)
//! 4. User-selected capability blocks (`capabilities[]`)
//!
//! Produces `workspace.toml`, isolation/residency-compliant `deploy/docker-compose.yml`,
//! `.env.prod.example`, and `run.json` without changing the `.tplpkg` archive layout.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use wpmmcc_env_providers::toml;
use wpmmcc_hw_advisor::{probe_docker_engine_status, recommended_docker_vm_quota};
use wpmmcc_protocol::{
    ArchetypePresetDto, CapabilityAtom, ContainerRuleAdvisory, ContainerSynthesisInput,
    ContainerSynthesisPlan, HardwareReport, ProjectProfile,
};
use wpmmcc_runtime_mgr::CapabilityCatalogManifest;

use crate::{PmError, render_default_run_json, slugify_name};

/// Lightweight host snapshot fed into `SmartContainerRuleEngine` (derived from `HardwareReport`
/// or constructed synthetically for deterministic cross-OS unit tests).
#[derive(Debug, Clone)]
pub struct SmartHostContext {
    pub os: String,
    pub arch: String,
    pub ram_total_mb: u32,
    pub best_vram_mb: u32,
    pub unified_memory: bool,
    pub docker_vm_memory_mb: u32,
}

impl SmartHostContext {
    pub fn from_hardware_report(report: &HardwareReport) -> Self {
        let best_gpu = report.gpus.iter().max_by_key(|g| g.vram_mb);
        let best_vram_mb = best_gpu.map(|g| g.vram_mb).unwrap_or(0);
        let unified_memory = best_gpu.is_some_and(|g| g.unified_memory);
        let docker_vm_memory_mb = report
            .docker_status
            .as_ref()
            .map(|d| d.recommended_vm_memory_mb)
            .unwrap_or_else(|| recommended_docker_vm_quota(report.ram_total_mb, report.cpu_logical_cores).0);
        Self {
            os: report.os.clone(),
            arch: report.arch.clone(),
            ram_total_mb: report.ram_total_mb,
            best_vram_mb,
            unified_memory,
            docker_vm_memory_mb,
        }
    }

    /// Check if hardware supports running local quantized 3B-7B Ollama comfortably.
    pub fn supports_local_ollama(&self) -> bool {
        if self.ram_total_mb < 16_000 {
            return false;
        }
        if self.unified_memory && self.os == "macos" && self.arch == "aarch64" {
            return true;
        }
        self.best_vram_mb >= 6_144
    }

    pub fn oci_platform(&self) -> &'static str {
        match self.arch.as_str() {
            "aarch64" | "arm64" => "linux/arm64",
            _ => "linux/amd64",
        }
    }
}

/// Inspect a local workspace or template source directory cleanly for framework signals
/// and existing Compose/Dockerfile descriptors (bounded, symlink-safe).
#[derive(Debug, Clone, Default)]
pub struct SourceScanSignals {
    pub existing_compose_rel: Option<String>,
    pub existing_dockerfile_rel: Option<String>,
    pub detected_frameworks: Vec<String>,
    pub inferred_runtime_cap: Option<String>,
    pub inferred_extra_caps: Vec<String>,
    pub inferred_archetype: Option<String>,
}

pub fn scan_source_signals(root: &Path) -> Result<SourceScanSignals, PmError> {
    let canon_root = fs::canonicalize(root).map_err(|e| {
        PmError::InvalidParam(format!("无法访问扫描目录 `{}`: {e}", root.display()))
    })?;
    if !canon_root.is_dir() {
        return Err(PmError::InvalidParam("扫描目标必须是有效目录".into()));
    }
    let mut signals = SourceScanSignals::default();

    for rel in [
        "deploy/docker-compose.yml",
        "deploy/docker-compose.yaml",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ] {
        let p = canon_root.join(rel);
        if is_contained_regular_file(&canon_root, &p) {
            signals.existing_compose_rel = Some(rel.to_string());
            break;
        }
    }

    for rel in ["deploy/Dockerfile", "Dockerfile"] {
        let p = canon_root.join(rel);
        if is_contained_regular_file(&canon_root, &p) {
            signals.existing_dockerfile_rel = Some(rel.to_string());
            break;
        }
    }

    // Node.js / Frontend / Fullstack
    for sub in ["", "web", "apps/web", "apps/portal"] {
        let rel = if sub.is_empty() {
            "package.json".to_string()
        } else {
            format!("{sub}/package.json")
        };
        let pkg_path = canon_root.join(&rel);
        if is_contained_regular_file(&canon_root, &pkg_path)
            && let Ok(raw) = fs::read_to_string(&pkg_path)
        {
            signals.inferred_runtime_cap.get_or_insert_with(|| "runtime.node".to_string());
            let lower = raw.to_ascii_lowercase();
            if lower.contains("\"next\"") {
                push_unique(&mut signals.detected_frameworks, "Next.js");
            } else if lower.contains("\"astro\"") {
                push_unique(&mut signals.detected_frameworks, "Astro");
            } else if lower.contains("\"@nestjs/core\"") {
                push_unique(&mut signals.detected_frameworks, "NestJS");
            } else if lower.contains("\"express\"") {
                push_unique(&mut signals.detected_frameworks, "Express");
            } else if lower.contains("\"vite\"") || lower.contains("\"react\"") || lower.contains("\"vue\"") {
                push_unique(&mut signals.detected_frameworks, "Node.js / Frontend");
            } else {
                push_unique(&mut signals.detected_frameworks, "Node.js");
            }
            if lower.contains("playwright") {
                push_unique(&mut signals.inferred_extra_caps, "browser.playwright");
                push_unique(&mut signals.detected_frameworks, "Playwright");
            }
            if lower.contains("prisma") || lower.contains("pg\"") || lower.contains("drizzle") {
                push_unique(&mut signals.inferred_extra_caps, "db.postgres");
            }
            if lower.contains("redis") || lower.contains("ioredis") {
                push_unique(&mut signals.inferred_extra_caps, "cache.redis");
            }
        }
    }

    // Python / AI / API
    for sub in ["", "api", "services/api"] {
        for fname in ["pyproject.toml", "requirements.txt"] {
            let rel = if sub.is_empty() {
                fname.to_string()
            } else {
                format!("{sub}/{fname}")
            };
            let py_path = canon_root.join(&rel);
            if is_contained_regular_file(&canon_root, &py_path)
                && let Ok(raw) = fs::read_to_string(&py_path)
            {
                signals.inferred_runtime_cap.get_or_insert_with(|| "runtime.python".to_string());
                let lower = raw.to_ascii_lowercase();
                if lower.contains("fastapi") {
                    push_unique(&mut signals.detected_frameworks, "FastAPI");
                } else if lower.contains("django") {
                    push_unique(&mut signals.detected_frameworks, "Django");
                } else if lower.contains("flask") {
                    push_unique(&mut signals.detected_frameworks, "Flask");
                } else {
                    push_unique(&mut signals.detected_frameworks, "Python");
                }
                if lower.contains("qdrant") {
                    push_unique(&mut signals.inferred_extra_caps, "vector.qdrant");
                }
                if lower.contains("chromadb") {
                    push_unique(&mut signals.inferred_extra_caps, "vector.chromadb");
                }
                if lower.contains("playwright") {
                    push_unique(&mut signals.inferred_extra_caps, "browser.playwright");
                }
                if lower.contains("psycopg") || lower.contains("sqlalchemy") || lower.contains("asyncpg") {
                    push_unique(&mut signals.inferred_extra_caps, "db.postgres");
                }
                if lower.contains("redis") || lower.contains("celery") {
                    push_unique(&mut signals.inferred_extra_caps, "cache.redis");
                }
                if lower.contains("paho-mqtt") || lower.contains("aiomqtt") {
                    push_unique(&mut signals.inferred_extra_caps, "iot.mqtt");
                }
            }
        }
    }

    // Rust / Tauri
    if is_contained_regular_file(&canon_root, &canon_root.join("Cargo.toml"))
        && let Ok(raw) = fs::read_to_string(canon_root.join("Cargo.toml"))
    {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("tauri") || is_contained_regular_file(&canon_root, &canon_root.join("src-tauri/Cargo.toml")) {
            push_unique(&mut signals.detected_frameworks, "Tauri Desktop");
            signals.inferred_archetype.get_or_insert_with(|| "app.tauri".to_string());
        } else {
            push_unique(&mut signals.detected_frameworks, "Rust Cargo");
            signals.inferred_runtime_cap.get_or_insert_with(|| "runtime.rust".to_string());
        }
    }

    // Go
    if is_contained_regular_file(&canon_root, &canon_root.join("go.mod")) {
        push_unique(&mut signals.detected_frameworks, "Go Module");
        signals.inferred_runtime_cap.get_or_insert_with(|| "runtime.go".to_string());
    }

    // PHP / WordPress
    if is_contained_regular_file(&canon_root, &canon_root.join("composer.json"))
        || is_contained_regular_file(&canon_root, &canon_root.join("wp-config.php"))
    {
        push_unique(&mut signals.detected_frameworks, "PHP / CMS");
        signals.inferred_runtime_cap.get_or_insert_with(|| "runtime.php".to_string());
        push_unique(&mut signals.inferred_extra_caps, "db.mariadb");
    }

    // Flutter
    if is_contained_regular_file(&canon_root, &canon_root.join("pubspec.yaml")) {
        push_unique(&mut signals.detected_frameworks, "Flutter");
        signals.inferred_archetype.get_or_insert_with(|| "app.mobile".to_string());
    } else if is_contained_regular_file(&canon_root, &canon_root.join("pom.xml"))
        || is_contained_regular_file(&canon_root, &canon_root.join("build.gradle"))
        || is_contained_regular_file(&canon_root, &canon_root.join("build.gradle.kts"))
    {
        push_unique(&mut signals.detected_frameworks, "Java / Spring Boot");
        signals.inferred_runtime_cap.get_or_insert_with(|| "runtime.java".to_string());
    }

    // Embedded Hardware (PlatformIO)
    if is_contained_regular_file(&canon_root, &canon_root.join("platformio.ini")) {
        push_unique(&mut signals.detected_frameworks, "PlatformIO Firmware");
        signals.inferred_archetype.get_or_insert_with(|| "hardware.firmware".to_string());
    }

    // .NET Core
    if let Ok(entries) = fs::read_dir(&canon_root) {
        for entry in entries.flatten() {
            if entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("csproj"))
            {
                push_unique(&mut signals.detected_frameworks, ".NET 8");
                signals.inferred_runtime_cap.get_or_insert_with(|| "runtime.dotnet".to_string());
                break;
            }
        }
    }

    // Monorepo structure heuristic
    if (canon_root.join("apps/web").is_dir() || canon_root.join("apps/portal").is_dir())
        && canon_root.join("services/api").is_dir()
    {
        push_unique(&mut signals.detected_frameworks, "Monorepo Fullstack");
        signals.inferred_archetype.get_or_insert_with(|| "monorepo.saas".to_string());
    }

    // Static fallback
    if signals.detected_frameworks.is_empty()
        && (is_contained_regular_file(&canon_root, &canon_root.join("index.html"))
            || is_contained_regular_file(&canon_root, &canon_root.join("public/index.html")))
    {
        push_unique(&mut signals.detected_frameworks, "Static HTML");
        signals.inferred_runtime_cap.get_or_insert_with(|| "runtime.static".to_string());
        signals.inferred_archetype.get_or_insert_with(|| "web.static".to_string());
    }

    Ok(signals)
}

fn is_contained_regular_file(canon_root: &Path, candidate: &Path) -> bool {
    match fs::symlink_metadata(candidate) {
        Ok(meta) if meta.is_file() => fs::canonicalize(candidate).is_ok_and(|c| c.starts_with(canon_root)),
        _ => false,
    }
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !vec.iter().any(|existing| existing == item) {
        vec.push(item.to_string());
    }
}

/// Complete catalog of business sub-archetypes aligned with doc 16 §3.1.
pub fn list_archetype_presets() -> Vec<ArchetypePresetDto> {
    vec![
        ArchetypePresetDto {
            archetype_id: "web.fullstack".into(),
            profile: ProjectProfile::Web,
            display_name: "Web 前后端一体 (Fullstack)".into(),
            description: "前端与 API 搭配 PostgreSQL + Redis 容器栈，开发与交付共用标准 Compose。".into(),
            default_capabilities: vec!["db.postgres".into(), "cache.redis".into()],
            optional_capabilities: vec!["storage.minio".into(), "search.meilisearch".into(), "bi.umami".into()],
            supports_containers: true,
            host_native_note: Some("前端/API 源码可按需由宿主机 Mise/uv 调试，也可全程容器运行。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "web.cms".into(),
            profile: ProjectProfile::Web,
            display_name: "CMS / 内容站 / 独立电商".into(),
            description: "PHP 运行时 + MariaDB + Caddy 网关标准站点组合。".into(),
            default_capabilities: vec!["runtime.php".into(), "db.mariadb".into(), "gateway.caddy".into()],
            optional_capabilities: vec!["cache.redis".into(), "bi.umami".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "web.static".into(),
            profile: ProjectProfile::Web,
            display_name: "静态官网 / 文档 / 落地页".into(),
            description: "极轻量 Nginx 静态托管与可选轻量访问统计。".into(),
            default_capabilities: vec!["runtime.static".into()],
            optional_capabilities: vec!["bi.umami".into()],
            supports_containers: true,
            host_native_note: Some("纯静态站也支持零容器直接本地预览。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "web.admin".into(),
            profile: ProjectProfile::Web,
            display_name: "SaaS 管理后台 & BI".into(),
            description: "Node/API + Postgres + Redis + 可选 Metabase 报表。".into(),
            default_capabilities: vec!["runtime.node".into(), "db.postgres".into(), "cache.redis".into()],
            optional_capabilities: vec!["bi.metabase".into(), "storage.minio".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "web.java".into(),
            profile: ProjectProfile::Web,
            display_name: "Java / Spring Boot 企业后端".into(),
            description: "Eclipse Temurin JDK 21 + Postgres + Redis 标准服务栈。".into(),
            default_capabilities: vec!["runtime.java".into(), "db.postgres".into(), "cache.redis".into()],
            optional_capabilities: vec!["mq.rabbitmq".into(), "storage.minio".into()],
            supports_containers: true,
            host_native_note: Some("Maven / Gradle 构建自动注入阿里云镜像加速。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "monorepo.saas".into(),
            profile: ProjectProfile::Monorepo,
            display_name: "Monorepo SaaS 多服务仓".into(),
            description: "Web + API + Postgres + Redis + Caddy 内网统一路由网关。".into(),
            default_capabilities: vec!["db.postgres".into(), "cache.redis".into(), "gateway.caddy".into()],
            optional_capabilities: vec!["mq.rabbitmq".into(), "storage.minio".into(), "search.meilisearch".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "monorepo.commerce".into(),
            profile: ProjectProfile::Monorepo,
            display_name: "多端电商 / 订单微服务系统".into(),
            description: "Postgres + Redis + Meilisearch 检索引擎 + RabbitMQ 消息队列 + Caddy。".into(),
            default_capabilities: vec!["db.postgres".into(), "cache.redis".into(), "search.meilisearch".into(), "mq.rabbitmq".into()],
            optional_capabilities: vec!["storage.minio".into(), "gateway.caddy".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "monorepo.observability".into(),
            profile: ProjectProfile::Monorepo,
            display_name: "可观测多服务系统".into(),
            description: "多服务底座 + Grafana 监控看板与 Redis 状态总线。".into(),
            default_capabilities: vec!["db.postgres".into(), "cache.redis".into(), "iot.dashboard".into()],
            optional_capabilities: vec!["iot.timeseries".into(), "mq.rabbitmq".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "script.automation".into(),
            profile: ProjectProfile::Script,
            display_name: "自动化批处理脚本".into(),
            description: "默认宿主机 uv/Mise 轻量执行；需要时可勾选 Redis/Postgres 持久状态。".into(),
            default_capabilities: vec![],
            optional_capabilities: vec!["db.postgres".into(), "cache.redis".into(), "workflow.n8n".into()],
            supports_containers: false,
            host_native_note: Some("脚本项目默认免容器直接在 uv/Mise 隔离沙箱运行，按需挂载中间件容器。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "script.etl".into(),
            profile: ProjectProfile::Script,
            display_name: "数据清洗 / ETL 作业".into(),
            description: "Python 批处理结合 Postgres 与本地 MinIO 对象存储。".into(),
            default_capabilities: vec!["db.postgres".into(), "storage.minio".into()],
            optional_capabilities: vec!["mq.rabbitmq".into(), "bi.metabase".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "script.crawler".into(),
            profile: ProjectProfile::Script,
            display_name: "无头浏览器采集 / 自动化测试".into(),
            description: "Playwright 隔离无头浏览器 Worker + Postgres 结果落库。".into(),
            default_capabilities: vec!["browser.playwright".into(), "db.postgres".into()],
            optional_capabilities: vec!["cache.redis".into()],
            supports_containers: true,
            host_native_note: Some("无头浏览器 Worker 不占用宿主机监听端口，通过 run.json 触发。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "script.media".into(),
            profile: ProjectProfile::Script,
            display_name: "音视频转码与媒体处理".into(),
            description: "FFmpeg 沙箱 Worker + MinIO 素材存储。".into(),
            default_capabilities: vec!["media.ffmpeg".into(), "storage.minio".into()],
            optional_capabilities: vec!["cache.redis".into()],
            supports_containers: true,
            host_native_note: Some("容器中默认软编码；若需 macOS VideoToolbox 等硬件加速可切宿主机。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "ai.rag".into(),
            profile: ProjectProfile::AiLlm,
            display_name: "RAG 知识库与向量检索".into(),
            description: "Qdrant 向量库 + Redis 会话缓存 + 自适应本地 Ollama/云端模型策略。".into(),
            default_capabilities: vec!["vector.qdrant".into(), "cache.redis".into()],
            optional_capabilities: vec!["ai.ollama".into(), "db.postgres".into(), "storage.minio".into()],
            supports_containers: true,
            host_native_note: Some("Ollama 优先在宿主机原生 Metal/CUDA 运行，不塞入 Docker VM。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "ai.agent".into(),
            profile: ProjectProfile::AiLlm,
            display_name: "AI Agent 与多模型路由".into(),
            description: "Qdrant 记忆库 + Redis + 可选 n8n / Flowise 编排。".into(),
            default_capabilities: vec!["vector.qdrant".into(), "cache.redis".into()],
            optional_capabilities: vec!["workflow.n8n".into(), "ai.flowise".into(), "ai.ollama".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "ai.workflow".into(),
            profile: ProjectProfile::AiLlm,
            display_name: "可视化 LLM 工作流 (Flowise / n8n)".into(),
            description: "Flowise 可视化 LLM 编排 + Postgres 持久化。".into(),
            default_capabilities: vec!["ai.flowise".into(), "db.postgres".into()],
            optional_capabilities: vec!["workflow.n8n".into(), "vector.qdrant".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "ai.local-inference".into(),
            profile: ProjectProfile::AiLlm,
            display_name: "本地私有大模型推理".into(),
            description: "硬件达标时挂载宿主机原生 Ollama，不足 16GB/6GB 显存自动降级云端密钥占位。".into(),
            default_capabilities: vec!["ai.ollama".into(), "vector.qdrant".into()],
            optional_capabilities: vec!["cache.redis".into(), "db.postgres".into()],
            supports_containers: true,
            host_native_note: Some("受 hw-advisor 内存与显存门禁保护，避免低配机卡死。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "app.tauri".into(),
            profile: ProjectProfile::App,
            display_name: "桌面应用 (Tauri) + BaaS 后端".into(),
            description: "本地桌面壳编译 + PocketBase/Postgres 后端服务容器。".into(),
            default_capabilities: vec!["baas.pocketbase".into()],
            optional_capabilities: vec!["db.postgres".into(), "cache.redis".into()],
            supports_containers: true,
            host_native_note: Some("桌面壳编译仍在宿主机原生工具链完成，容器专责后端 BaaS。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "app.mobile".into(),
            profile: ProjectProfile::App,
            display_name: "跨端移动应用 (Flutter/RN) + 后端".into(),
            description: "PocketBase / Postgres / Redis 移动端配套云边后端。".into(),
            default_capabilities: vec!["baas.pocketbase".into(), "db.postgres".into()],
            optional_capabilities: vec!["cache.redis".into(), "storage.minio".into()],
            supports_containers: true,
            host_native_note: Some("Android/iOS 客户端编译依赖本机原生 SDK 与对应 OS 条件。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "app.windows-native".into(),
            profile: ProjectProfile::App,
            display_name: "Windows 原生桌面 (.NET/WinUI)".into(),
            description: "非 Windows 宿主仅允许容器后端与跨平台逻辑；Win32/WPF 界面受 OS 硬边界限制。".into(),
            default_capabilities: vec!["baas.pocketbase".into()],
            optional_capabilities: vec!["db.postgres".into(), "runtime.dotnet".into()],
            supports_containers: true,
            host_native_note: Some("诚实 OS 边界：Win32/WPF 原生 UI 必须在 Windows 真机编译运行。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "app.apple-native".into(),
            profile: ProjectProfile::App,
            display_name: "Apple 生态应用 (iOS / macOS)".into(),
            description: "非 macOS 宿主仅允许容器后端开发，Xcode/iOS 模拟器受 OS 硬边界限制。".into(),
            default_capabilities: vec!["baas.pocketbase".into()],
            optional_capabilities: vec!["db.postgres".into(), "cache.redis".into()],
            supports_containers: true,
            host_native_note: Some("诚实 OS 边界：iOS/macOS 原生构建必须依赖 macOS 与 Xcode。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "hardware.iot-cloud".into(),
            profile: ProjectProfile::Hardware,
            display_name: "智能硬件云边遥测平台".into(),
            description: "Mosquitto MQTT + InfluxDB 时序库 + Grafana 遥测看板完整闭环。".into(),
            default_capabilities: vec!["iot.mqtt".into(), "iot.timeseries".into(), "iot.dashboard".into()],
            optional_capabilities: vec!["iot.automation".into()],
            supports_containers: true,
            host_native_note: Some("即使无实体开发板，也可向 MQTT Broker 发送仿真遥测数据完成测试。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "hardware.firmware".into(),
            profile: ProjectProfile::Hardware,
            display_name: "嵌入式固件与串口联调".into(),
            description: "宿主机 PlatformIO/Arduino 原生串口烧录 + 可选 MQTT 遥测仿真栈。".into(),
            default_capabilities: vec!["iot.mqtt".into()],
            optional_capabilities: vec!["iot.timeseries".into(), "iot.dashboard".into()],
            supports_containers: true,
            host_native_note: Some("固件编译与 USB 串口烧录坚持走宿主机原生，避免 Docker USB 透传坑。".into()),
        },
        ArchetypePresetDto {
            archetype_id: "hardware.edge-gateway".into(),
            profile: ProjectProfile::Hardware,
            display_name: "智能家居与边缘规则网关".into(),
            description: "Mosquitto MQTT + Node-RED 规则引擎 + Grafana 监控面板。".into(),
            default_capabilities: vec!["iot.mqtt".into(), "iot.automation".into(), "iot.dashboard".into()],
            optional_capabilities: vec!["iot.timeseries".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "data.bi".into(),
            profile: ProjectProfile::Script,
            display_name: "商业智能 BI 与数据分析工坊".into(),
            description: "PostgreSQL + Metabase 可视化分析看板 + 可选 MinIO 数据湖。".into(),
            default_capabilities: vec!["db.postgres".into(), "bi.metabase".into()],
            optional_capabilities: vec!["bi.umami".into(), "storage.minio".into()],
            supports_containers: true,
            host_native_note: None,
        },
        ArchetypePresetDto {
            archetype_id: "game.web-multiplayer".into(),
            profile: ProjectProfile::Web,
            display_name: "H5 / WebGL 联机小游戏后端".into(),
            description: "Nginx 静态端托管 + Nakama 实时房间联机服 + Redis 状态缓存。".into(),
            default_capabilities: vec!["runtime.static".into(), "game.realtime".into(), "cache.redis".into()],
            optional_capabilities: vec!["db.postgres".into()],
            supports_containers: true,
            host_native_note: Some("重度 3D 客户端构建留在宿主机，容器专职前端静态托管与联机房间服务。".into()),
        },
    ]
}

fn default_archetype_for_profile(profile: ProjectProfile) -> &'static str {
    match profile {
        ProjectProfile::Web => "web.fullstack",
        ProjectProfile::Monorepo => "monorepo.saas",
        ProjectProfile::Script => "script.automation",
        ProjectProfile::AiLlm => "ai.rag",
        ProjectProfile::App => "app.tauri",
        ProjectProfile::Hardware => "hardware.iot-cloud",
    }
}

fn compose_service_slug(capability_id: &str) -> String {
    match capability_id {
        "runtime.node" => "web".into(),
        "runtime.python" => "api".into(),
        "runtime.rust" => "api".into(),
        "runtime.go" => "api".into(),
        "runtime.php" => "web".into(),
        "runtime.dotnet" => "api".into(),
        "runtime.static" => "static".into(),
        "db.postgres" => "db".into(),
        "db.mariadb" => "mariadb".into(),
        "db.mysql" => "mysql".into(),
        "db.surrealdb" => "surrealdb".into(),
        "cache.redis" => "redis".into(),
        "search.meilisearch" => "search".into(),
        "search.typesense" => "typesense".into(),
        "storage.minio" => "minio".into(),
        "mq.rabbitmq" => "rabbitmq".into(),
        "gateway.caddy" => "gateway".into(),
        "workflow.n8n" => "n8n".into(),
        "vector.qdrant" => "qdrant".into(),
        "vector.chromadb" => "chromadb".into(),
        "vector.weaviate" => "weaviate".into(),
        "ai.flowise" => "flowise".into(),
        "iot.mqtt" => "mqtt".into(),
        "iot.timeseries" => "influxdb".into(),
        "iot.automation" => "nodered".into(),
        "iot.dashboard" => "grafana".into(),
        "baas.pocketbase" => "pocketbase".into(),
        "baas.postgrest" => "postgrest".into(),
        "baas.hasura" => "hasura".into(),
        "bi.metabase" => "metabase".into(),
        "bi.umami" => "umami".into(),
        "browser.playwright" => "playwright".into(),
        "media.ffmpeg" => "ffmpeg".into(),
        "game.realtime" => "nakama".into(),
        other => slugify_name(other).replace('-', "_"),
    }
}

fn port_env_ident(service_slug: &str) -> String {
    service_slug
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect()
}

pub struct SmartContainerRuleEngine;

impl SmartContainerRuleEngine {
    /// Synthesize a complete, isolation- & residency-compliant configuration bundle using live host hardware.
    pub fn synthesize(
        input: &ContainerSynthesisInput,
        registry_dir: Option<&Path>,
    ) -> Result<ContainerSynthesisPlan, PmError> {
        let host_hw = wpmmcc_hw_advisor::collect_hardware_report();
        Self::synthesize_with_report(input, &host_hw, registry_dir)
    }

    /// Synthesize using a pre-collected / cached `HardwareReport` + optional `registry_dir` override.
    pub fn synthesize_with_report(
        input: &ContainerSynthesisInput,
        host_hw: &HardwareReport,
        registry_dir: Option<&Path>,
    ) -> Result<ContainerSynthesisPlan, PmError> {
        let catalog_override = registry_dir.map(|d| d.join("capability-catalog.json"));
        let catalog = wpmmcc_runtime_mgr::load_capability_catalog(catalog_override.as_deref())
            .map_err(|e| PmError::Storage(e.to_string()))?;
        let host = SmartHostContext::from_hardware_report(host_hw);
        let _ = probe_docker_engine_status(
            &host.os,
            &host.arch,
            host.ram_total_mb,
            host_hw.cpu_logical_cores,
            host_hw.wsl2_status.as_deref(),
            &[],
        );
        Self::synthesize_with_host(input, &host, &catalog)
    }

    /// Pure deterministic synthesis entrypoint (testable across synthetic OS / RAM / VRAM / Arch matrices).
    pub fn synthesize_with_host(
        input: &ContainerSynthesisInput,
        host: &SmartHostContext,
        catalog: &CapabilityCatalogManifest,
    ) -> Result<ContainerSynthesisPlan, PmError> {
        let project_name = input.project_name.trim();
        if project_name.is_empty() {
            return Err(PmError::InvalidParam("项目名称不能为空".into()));
        }
        let slug = slugify_name(project_name);

        let presets = list_archetype_presets();
        let requested_arch = input
            .archetype
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_archetype_for_profile(input.profile));

        // Scan local directory if supplied (Stage A)
        let scan = match input.scan_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) => scan_source_signals(Path::new(dir))?,
            None => SourceScanSignals::default(),
        };

        let archetype = if input.archetype.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            requested_arch.to_string()
        } else {
            scan.inferred_archetype
                .clone()
                .unwrap_or_else(|| requested_arch.to_string())
        };

        let preset = presets
            .iter()
            .find(|p| p.archetype_id == archetype)
            .cloned()
            .unwrap_or_else(|| {
                presets
                    .iter()
                    .find(|p| p.archetype_id == default_archetype_for_profile(input.profile))
                    .cloned()
                    .unwrap()
            });

        let mut advisories: Vec<ContainerRuleAdvisory> = Vec::new();
        let mut secrets_set: BTreeSet<String> = BTreeSet::new();
        secrets_set.insert("APP_PORT".into());

        // OS hard-boundary checks (Q22 honest boundaries)
        if archetype == "app.apple-native" && host.os != "macos" {
            advisories.push(ContainerRuleAdvisory {
                severity: "blocked_os".into(),
                code: "OS_BOUNDARY_APPLE_ON_NON_MACOS".into(),
                message: format!(
                    "当前宿主机为 {}：Apple 生态 iOS / Xcode / macOS 原生构建受操作系统限制不可在容器内执行；本配方仅装配服务端 API / BaaS 容器，客户端请在 macOS 或云端 CI 构建。",
                    host.os
                ),
            });
        }
        if archetype == "app.windows-native" && host.os != "windows" {
            advisories.push(ContainerRuleAdvisory {
                severity: "blocked_os".into(),
                code: "OS_BOUNDARY_WIN32_ON_NON_WINDOWS".into(),
                message: format!(
                    "当前宿主机为 {}：Windows Win32 / WPF / MSVC 原生桌面界面无法在 Linux 容器中运行；容器层仅装配跨平台服务端与 BaaS。",
                    host.os
                ),
            });
        }
        if archetype == "hardware.firmware" {
            advisories.push(ContainerRuleAdvisory {
                severity: "info".into(),
                code: "HARDWARE_NATIVE_SERIAL_AND_MQTT_SIM".into(),
                message: "固件编译与串口烧录将保留在宿主机原生工具链运行；无实体开发板时可直接向 Mosquitto MQTT 注入仿真遥测数据闭环验证。".into(),
            });
        }

        // Stage A wrap when user repo already brings a compose file (unless include_compose == Some(true) overrides to regenerate)
        if input.include_compose != Some(true)
            && let Some(ref existing_compose) = scan.existing_compose_rel
        {
            advisories.push(ContainerRuleAdvisory {
                severity: "info".into(),
                code: "EXISTING_COMPOSE_PRESERVED".into(),
                message: format!(
                    "检测到仓库已包含 Compose 文件 `{existing_compose}`，保留原有服务拓扑并通过标准 Docker Compose 引用接入隔离启动。"
                ),
            });
            let ws_toml = format!(
                "schema_version = \"1.0\"\nprofile = \"{}\"\n\n[[services]]\nid = \"stack\"\nlabel = \"Docker Compose 栈（引用已有编排）\"\nprovider = \"compose\"\nworkdir = \".\"\ncompose_file = {}\n",
                input.profile.as_str(),
                toml::Value::String(existing_compose.clone())
            );
            return Ok(ContainerSynthesisPlan {
                profile: input.profile,
                archetype,
                detected_frameworks: scan.detected_frameworks,
                selected_capabilities: input.capabilities.clone(),
                advisories,
                workspace_toml: ws_toml,
                compose_yml: None,
                compose_file_rel: Some(existing_compose.clone()),
                env_prod_example: "# 生产环境变量模板\nAPP_PORT=8080\n".to_string(),
                run_json: render_default_run_json(input.profile),
                estimated_memory_mb: 0,
                estimated_cpu_millis: 0,
                uses_containers: true,
            });
        }

        // Stage B: Assemble capability list
        let cap_index: BTreeMap<&str, &CapabilityAtom> = catalog
            .capabilities
            .iter()
            .map(|c| (c.capability_id.as_str(), c))
            .collect();

        let mut selected: Vec<String> = Vec::new();
        if !input.capabilities.is_empty() {
            for cid in &input.capabilities {
                let clean = cid.trim();
                if !clean.is_empty() {
                    if !cap_index.contains_key(clean) {
                        return Err(PmError::InvalidParam(format!(
                            "未知容器能力 ID `{clean}`（不在 registry/capability-catalog.json 目录内）"
                        )));
                    }
                    push_unique(&mut selected, clean);
                }
            }
        } else {
            for cid in &preset.default_capabilities {
                push_unique(&mut selected, cid);
            }
        }

        // Source-detected runtime & dependencies augmentation
        if let Some(ref pref) = input.runtime_preference {
            let p = pref.trim().to_ascii_lowercase();
            let runtime_cap = match p.as_str() {
                "node" => Some("runtime.node"),
                "python" => Some("runtime.python"),
                "rust" => Some("runtime.rust"),
                "go" => Some("runtime.go"),
                "php" => Some("runtime.php"),
                "dotnet" => Some("runtime.dotnet"),
                "static" => Some("runtime.static"),
                _ => None,
            };
            if let Some(rc) = runtime_cap {
                push_unique(&mut selected, rc);
            }
        } else if let Some(ref inferred_rt) = scan.inferred_runtime_cap
            && !selected.iter().any(|c| c.starts_with("runtime."))
        {
            push_unique(&mut selected, inferred_rt);
        }

        for extra in &scan.inferred_extra_caps {
            push_unique(&mut selected, extra);
        }

        if let Some(ref df) = scan.existing_dockerfile_rel {
            advisories.push(ContainerRuleAdvisory {
                severity: "info".into(),
                code: "DOCKERFILE_DETECTED".into(),
                message: format!("检测到 `{df}`，交付阶段将优先复用该 Dockerfile 构建生产镜像。"),
            });
        }

        // Dependency closure rules (e.g., Umami / PostgREST / Hasura / Flowise / n8n need SQL backend if none picked)
        let has_sql = selected
            .iter()
            .any(|c| matches!(c.as_str(), "db.postgres" | "db.mariadb" | "db.mysql"));
        if !has_sql
            && selected
                .iter()
                .any(|c| matches!(c.as_str(), "bi.umami" | "baas.postgrest" | "baas.hasura" | "bi.metabase"))
        {
            push_unique(&mut selected, "db.postgres");
        }

        // Stage C: Handle ai.ollama native priority & low-VRAM downgrade
        let mut include_native_ollama = false;
        let wants_ollama = selected.iter().any(|c| c == "ai.ollama");
        if wants_ollama {
            selected.retain(|c| c != "ai.ollama");
            if host.supports_local_ollama() {
                include_native_ollama = true;
                advisories.push(ContainerRuleAdvisory {
                    severity: "info".into(),
                    code: "OLLAMA_NATIVE_HOST_PRIORITY".into(),
                    message: "Ollama 优先挂载于宿主机原生 Metal/CUDA 运行时（不塞入 Docker Linux VM），已写入 native ollama 服务配置。".into(),
                });
            } else {
                secrets_set.insert("OPENAI_API_KEY".into());
                secrets_set.insert("LLM_API_BASE".into());
                advisories.push(ContainerRuleAdvisory {
                    severity: "warn".into(),
                    code: "AI_LOW_VRAM_CLOUD_FALLBACK".into(),
                    message: format!(
                        "本机硬件（RAM {:.1} GB / VRAM {:.1} GB）未达到本地 7B 大模型舒适门槛（需 ≥16GB 内存且 ≥6GB 显存或 Apple Silicon 16GB），已自动停用重型本地推理并改为云端模型 API 密钥占位。",
                        host.ram_total_mb as f64 / 1024.0,
                        host.best_vram_mb as f64 / 1024.0
                    ),
                });
            }
        }

        // Respect include_compose = Some(false) when user explicitly requests container-free native mode
        let allow_compose = input.include_compose.unwrap_or(!selected.is_empty());

        let mut container_atoms: Vec<&CapabilityAtom> = Vec::new();
        if allow_compose {
            for cid in &selected {
                if let Some(atom) = cap_index.get(cid.as_str()) {
                    container_atoms.push(*atom);
                }
            }
        }

        let host_oci_platform = host.oci_platform();
        let mut total_mem_mb: u32 = 0;
        let mut total_cpu_millis: u32 = 0;
        for atom in &container_atoms {
            total_mem_mb = total_mem_mb.saturating_add(atom.default_resources.mem_limit_mb);
            let cpu_m = parse_cpu_millis(&atom.default_resources.cpus).unwrap_or(500);
            total_cpu_millis = total_cpu_millis.saturating_add(cpu_m);

            if !atom.platforms.is_empty() && !atom.platforms.iter().any(|p| p == host_oci_platform) {
                advisories.push(ContainerRuleAdvisory {
                    severity: "warn".into(),
                    code: "ARCH_EMULATION_REQUIRED".into(),
                    message: format!(
                        "能力 `{}` 仅声明支持 [{}]，在当前 `{}` 架构将启用转译运行或较慢。",
                        atom.capability_id,
                        atom.platforms.join(", "),
                        host_oci_platform
                    ),
                });
            }
            if atom.capability_id == "runtime.dotnet" {
                advisories.push(ContainerRuleAdvisory {
                    severity: "info".into(),
                    code: "DOTNET_LINUX_SERVER_ONLY".into(),
                    message: "runtime.dotnet 容器仅提供跨平台 ASP.NET Core Linux 服务端，不包含 Windows Win32/WPF GUI。".into(),
                });
            }
            for sec in &atom.secrets_contract {
                secrets_set.insert(sec.clone());
            }
        }

        if total_mem_mb > 0 && total_mem_mb > host.docker_vm_memory_mb {
            advisories.push(ContainerRuleAdvisory {
                severity: "warn".into(),
                code: "DOCKER_VM_QUOTA_TIGHT".into(),
                message: format!(
                    "所选容器组合预估内存约 {total_mem_mb} MiB，超出当前建议 Docker VM 配额 {} MiB；建议分项启停或适当上调 Docker VM 内存上限。",
                    host.docker_vm_memory_mb
                ),
            });
        }

        // Stage D: Render isolation- & residency-compliant `deploy/docker-compose.yml` + `workspace.toml`
        let uses_containers = !container_atoms.is_empty();
        let compose_yml = if uses_containers {
            Some(render_synthesized_compose(&container_atoms))
        } else {
            None
        };
        let compose_file_rel = uses_containers.then(|| "deploy/docker-compose.yml".to_string());

        let workspace_toml = render_synthesized_workspace_toml(
            input.profile,
            &archetype,
            &slug,
            &container_atoms,
            include_native_ollama,
        );

        let mut env_lines = vec!["# 生产与容器环境变量模板（真实值请存入桌面端安全保险箱，勿提交明文）".to_string()];
        for key in &secrets_set {
            if key == "APP_PORT" {
                env_lines.push("APP_PORT=8080".to_string());
            } else {
                env_lines.push(format!("{key}=change_me_in_prod"));
            }
        }
        let env_prod_example = env_lines.join("\n") + "\n";
        let run_json = render_synthesized_run_json(input.profile, &archetype, &container_atoms);

        Ok(ContainerSynthesisPlan {
            profile: input.profile,
            archetype,
            detected_frameworks: scan.detected_frameworks,
            selected_capabilities: selected,
            advisories,
            workspace_toml,
            compose_yml,
            compose_file_rel,
            env_prod_example,
            run_json,
            estimated_memory_mb: total_mem_mb,
            estimated_cpu_millis: total_cpu_millis,
            uses_containers,
        })
    }
}

fn parse_cpu_millis(raw: &str) -> Option<u32> {
    let f = raw.trim().parse::<f64>().ok()?;
    if f <= 0.0 {
        return None;
    }
    Some((f * 1000.0).round() as u32)
}

fn render_synthesized_compose(atoms: &[&CapabilityAtom]) -> String {
    let mut out = String::from("# Auto-synthesized by wpmmcc-dev SmartContainerRuleEngine\nservices:\n");
    let mut top_volumes: BTreeSet<String> = BTreeSet::new();

    let has_postgres = atoms.iter().any(|a| a.capability_id == "db.postgres");
    let has_redis = atoms.iter().any(|a| a.capability_id == "cache.redis");
    let has_qdrant = atoms.iter().any(|a| a.capability_id == "vector.qdrant");
    let has_mqtt = atoms.iter().any(|a| a.capability_id == "iot.mqtt");
    let mut next_port_hint: u32 = 18400;

    // Track service slugs to avoid collision if two atoms share a slug prefix
    let mut used_slugs: BTreeSet<String> = BTreeSet::new();
    let mut service_slugs: Vec<(String, &CapabilityAtom)> = Vec::with_capacity(atoms.len());
    for atom in atoms {
        let mut base = compose_service_slug(&atom.capability_id);
        if !used_slugs.insert(base.clone()) {
            base = slugify_name(&atom.capability_id).replace('-', "_");
            used_slugs.insert(base.clone());
        }
        service_slugs.push((base, *atom));
    }

    for (svc_name, atom) in &service_slugs {
        out.push_str(&format!("  {svc_name}:\n"));
        // T03: when the capability catalog pins a verified digest, emit image@sha256:…
        let image_ref = atom
            .verified_digest
            .as_deref()
            .and_then(|d| wpmmcc_runtime_mgr::pin_oci_image_digest(&atom.image, d).ok())
            .unwrap_or_else(|| atom.image.clone());
        out.push_str(&format!("    image: {image_ref}\n"));
        out.push_str(&format!("    mem_limit: {}m\n", atom.default_resources.mem_limit_mb));
        out.push_str(&format!("    cpus: \"{}\"\n", atom.default_resources.cpus));

        if atom.service_role == "ephemeral_worker" {
            out.push_str("    command: [\"sh\", \"-c\", \"sleep infinity\"]\n");
        }

        if let Some(cport) = atom.container_port
            && (atom.service_role == "exposed_http" || atom.category == "app_backend" || atom.category == "iot")
        {
            let host_default = next_port_hint;
            next_port_hint += 1;
            let env_ident = port_env_ident(svc_name);
            out.push_str("    ports:\n");
            out.push_str(&format!(
                "      - \"127.0.0.1:${{WPMMCC_PORT_{env_ident}:-{host_default}}}:{cport}\"\n"
            ));
        }

        let mut envs: Vec<(String, String)> = Vec::new();
        match atom.capability_id.as_str() {
            "db.postgres" => {
                envs.push(("POSTGRES_PASSWORD".into(), "${PG_PASS:?configure PG_PASS}".into()));
                envs.push(("POSTGRES_DB".into(), "app".into()));
            }
            "db.mariadb" => {
                envs.push(("MARIADB_ROOT_PASSWORD".into(), "${DB_PASS:?configure DB_PASS}".into()));
                envs.push(("MARIADB_DATABASE".into(), "app".into()));
            }
            "db.mysql" => {
                envs.push(("MYSQL_ROOT_PASSWORD".into(), "${MYSQL_ROOT_PASSWORD:?configure MYSQL_ROOT_PASSWORD}".into()));
                envs.push(("MYSQL_DATABASE".into(), "app".into()));
            }
            "search.meilisearch" => {
                envs.push(("MEILI_MASTER_KEY".into(), "${MEILI_MASTER_KEY:?configure MEILI_MASTER_KEY}".into()));
            }
            "search.typesense" => {
                envs.push(("TYPESENSE_API_KEY".into(), "${TYPESENSE_API_KEY:?configure TYPESENSE_API_KEY}".into()));
                envs.push(("TYPESENSE_DATA_DIR".into(), "/data".into()));
            }
            "storage.minio" => {
                envs.push(("MINIO_ROOT_USER".into(), "minioadmin".into()));
                envs.push(("MINIO_ROOT_PASSWORD".into(), "${MINIO_ROOT_PASSWORD:?configure MINIO_ROOT_PASSWORD}".into()));
            }
            "mq.rabbitmq" => {
                envs.push(("RABBITMQ_DEFAULT_PASS".into(), "${RABBITMQ_DEFAULT_PASS:?configure RABBITMQ_DEFAULT_PASS}".into()));
            }
            "workflow.n8n" => {
                envs.push(("N8N_ENCRYPTION_KEY".into(), "${N8N_ENCRYPTION_KEY:?configure N8N_ENCRYPTION_KEY}".into()));
            }
            "ai.flowise" => {
                envs.push(("FLOWISE_PASSWORD".into(), "${FLOWISE_PASSWORD:?configure FLOWISE_PASSWORD}".into()));
            }
            "iot.timeseries" => {
                envs.push(("DOCKER_INFLUXDB_INIT_MODE".into(), "setup".into()));
                envs.push(("DOCKER_INFLUXDB_INIT_USERNAME".into(), "admin".into()));
                envs.push(("DOCKER_INFLUXDB_INIT_PASSWORD".into(), "${DOCKER_INFLUXDB_INIT_ADMIN_TOKEN:?configure DOCKER_INFLUXDB_INIT_ADMIN_TOKEN}".into()));
                envs.push(("DOCKER_INFLUXDB_INIT_ORG".into(), "wpmmcc".into()));
                envs.push(("DOCKER_INFLUXDB_INIT_BUCKET".into(), "telemetry".into()));
                envs.push(("DOCKER_INFLUXDB_INIT_ADMIN_TOKEN".into(), "${DOCKER_INFLUXDB_INIT_ADMIN_TOKEN:?configure DOCKER_INFLUXDB_INIT_ADMIN_TOKEN}".into()));
            }
            "iot.dashboard" => {
                envs.push(("GF_SECURITY_ADMIN_PASSWORD".into(), "${GF_SECURITY_ADMIN_PASSWORD:?configure GF_SECURITY_ADMIN_PASSWORD}".into()));
            }
            "baas.postgrest" => {
                envs.push(("PGRST_DB_URI".into(), "postgres://postgres:${PG_PASS:?configure PG_PASS}@db:5432/app".into()));
                envs.push(("PGRST_JWT_SECRET".into(), "${PGRST_JWT_SECRET:?configure PGRST_JWT_SECRET}".into()));
            }
            "baas.hasura" => {
                envs.push(("HASURA_GRAPHQL_DATABASE_URL".into(), "postgres://postgres:${PG_PASS:?configure PG_PASS}@db:5432/app".into()));
                envs.push(("HASURA_GRAPHQL_ADMIN_SECRET".into(), "${HASURA_GRAPHQL_ADMIN_SECRET:?configure HASURA_GRAPHQL_ADMIN_SECRET}".into()));
            }
            "bi.metabase" => {
                envs.push(("MB_ENCRYPTION_SECRET_KEY".into(), "${MB_ENCRYPTION_SECRET_KEY:?configure MB_ENCRYPTION_SECRET_KEY}".into()));
            }
            "bi.umami" => {
                envs.push(("DATABASE_URL".into(), "postgres://postgres:${PG_PASS:?configure PG_PASS}@db:5432/app".into()));
                envs.push(("APP_SECRET".into(), "${APP_SECRET:?configure APP_SECRET}".into()));
            }
            "game.realtime" => {
                envs.push(("NAKAMA_SESSION_KEY".into(), "${NAKAMA_SESSION_KEY:?configure NAKAMA_SESSION_KEY}".into()));
            }
            _ => {}
        }

        if atom.category == "runtime" || atom.category == "ai" {
            if has_postgres {
                envs.push(("DATABASE_URL".into(), "postgres://postgres:${PG_PASS:?configure PG_PASS}@db:5432/app".into()));
            }
            if has_redis {
                envs.push(("REDIS_URL".into(), "redis://redis:6379".into()));
            }
            if has_qdrant && atom.capability_id != "vector.qdrant" {
                envs.push(("QDRANT_URL".into(), "http://qdrant:6333".into()));
            }
            if has_mqtt {
                envs.push(("MQTT_BROKER_URL".into(), "mqtt://mqtt:1883".into()));
            }
        }

        if !envs.is_empty() {
            out.push_str("    environment:\n");
            for (k, v) in envs {
                out.push_str(&format!("      {k}: \"{v}\"\n"));
            }
        }

        if !atom.volumes.is_empty() {
            out.push_str("    volumes:\n");
            for v in &atom.volumes {
                out.push_str(&format!("      - {v}\n"));
                if let Some((vol_name, _)) = v.split_once(':') {
                    let clean = vol_name.trim();
                    if !clean.starts_with('.') && !clean.starts_with('/') {
                        top_volumes.insert(clean.to_string());
                    }
                }
            }
        }

        if let Some(ref hc) = atom.healthcheck {
            out.push_str("    healthcheck:\n");
            if hc.kind == "cmd" {
                out.push_str(&format!("      test: [\"CMD-SHELL\", \"{}\"]\n", hc.target.replace('"', "\\\"")));
            } else {
                let cport = atom.container_port.unwrap_or(80);
                let path = if hc.target.starts_with('/') {
                    hc.target.as_str()
                } else {
                    "/"
                };
                out.push_str(&format!(
                    "      test: [\"CMD-SHELL\", \"wget -qO- http://127.0.0.1:{cport}{path} >/dev/null 2>&1 || curl -fsS http://127.0.0.1:{cport}{path} >/dev/null 2>&1 || exit 1\"]\n"
                ));
            }
            out.push_str(&format!("      interval: {}s\n", hc.interval_s));
            out.push_str("      timeout: 5s\n");
            out.push_str(&format!("      retries: {}\n", hc.retries));
            out.push_str(&format!("      start_period: {}s\n", hc.start_period_s));
        }

        // Internal service dependencies
        let mut deps = Vec::new();
        if (atom.category == "runtime" || matches!(atom.capability_id.as_str(), "bi.umami" | "baas.postgrest" | "baas.hasura"))
            && has_postgres
        {
            deps.push("db");
        }
        if atom.category == "runtime" && has_redis {
            deps.push("redis");
        }
        if !deps.is_empty() {
            out.push_str("    depends_on:\n");
            for d in deps {
                out.push_str(&format!("      {d}:\n        condition: service_healthy\n"));
            }
        }
    }

    if !top_volumes.is_empty() {
        out.push_str("\nvolumes:\n");
        for v in top_volumes {
            out.push_str(&format!("  {v}: {{}}\n"));
        }
    }
    out
}

fn render_synthesized_workspace_toml(
    profile: ProjectProfile,
    archetype: &str,
    slug: &str,
    atoms: &[&CapabilityAtom],
    include_native_ollama: bool,
) -> String {
    let mut out = format!(
        "schema_version = \"1.0\"\nprofile = \"{}\"\n\n",
        profile.as_str()
    );

    let mut base_port = match profile {
        ProjectProfile::Web => 18310,
        ProjectProfile::AiLlm => 18320,
        ProjectProfile::Monorepo => 18330,
        ProjectProfile::App => 18340,
        ProjectProfile::Hardware => 18350,
        ProjectProfile::Script => 18360,
    };

    // Native toolchain slots tailored to archetype alongside Docker Compose services
    match profile {
        ProjectProfile::Web => {
            if !atoms.iter().any(|a| a.category == "runtime") {
                out.push_str(&format!(
                    "[[services]]\nid = \"web\"\nlabel = \"Web 应用开发服务\"\nprovider = \"mise\"\nworkdir = \".\"\nport = {base_port}\nhealth_url = \"http://127.0.0.1:{{{{port}}}}/{slug}\"\n\n"
                ));
                base_port += 1;
            }
        }
        ProjectProfile::Script => {
            if atoms.is_empty() {
                out.push_str("[[services]]\nid = \"worker\"\nlabel = \"Python 脚本运行时\"\nprovider = \"uv\"\nworkdir = \".\"\n\n");
            }
        }
        ProjectProfile::AiLlm => {
            if !atoms.iter().any(|a| a.capability_id == "runtime.python") {
                out.push_str(&format!(
                    "[[services]]\nid = \"ai-app\"\nlabel = \"AI 应用 Python 运行时\"\nprovider = \"uv\"\nworkdir = \".\"\nport = {base_port}\n\n"
                ));
                base_port += 1;
            }
            if include_native_ollama {
                out.push_str("[[services]]\nid = \"local-llm\"\nlabel = \"Ollama 宿主机原生大模型\"\nprovider = \"ollama\"\nworkdir = \".\"\nmodels = [\"qwen2.5:7b-instruct-q4_K_M\"]\noptional = true\n\n");
            }
        }
        ProjectProfile::Monorepo => {
            if !atoms.iter().any(|a| a.capability_id == "runtime.node") {
                out.push_str(&format!(
                    "[[services]]\nid = \"web\"\nlabel = \"前端应用 (Web)\"\nprovider = \"mise\"\nworkdir = \".\"\nport = {base_port}\n\n"
                ));
                base_port += 1;
            }
        }
        ProjectProfile::App => {
            if archetype == "app.mobile" {
                out.push_str("[[services]]\nid = \"mobile\"\nlabel = \"Flutter 移动客户端工具链\"\nprovider = \"flutter\"\nworkdir = \".\"\n\n");
            } else {
                out.push_str("[[services]]\nid = \"desktop\"\nlabel = \"客户端原生外壳开发环境\"\nprovider = \"mise\"\nworkdir = \".\"\noptional = true\n\n");
            }
        }
        ProjectProfile::Hardware => {
            out.push_str("[[services]]\nid = \"firmware\"\nlabel = \"PlatformIO 宿主机固件引擎\"\nprovider = \"platformio\"\nworkdir = \".\"\noptional = true\n\n");
        }
    }

    let mut compose_port = 18400;
    let mut used_ids: BTreeSet<String> = BTreeSet::new();
    for atom in atoms {
        let mut svc_id = compose_service_slug(&atom.capability_id);
        if !used_ids.insert(svc_id.clone()) {
            svc_id = slugify_name(&atom.capability_id).replace('-', "_");
            used_ids.insert(svc_id.clone());
        }
        out.push_str("[[services]]\n");
        out.push_str(&format!("id = \"{svc_id}\"\n"));
        out.push_str(&format!("label = \"{}\"\n", atom.display_name.replace('"', "\\\"")));
        out.push_str("provider = \"compose\"\n");
        out.push_str("workdir = \".\"\n");
        out.push_str("compose_file = \"deploy/docker-compose.yml\"\n");
        out.push_str(&format!("compose_service = \"{svc_id}\"\n"));
        if atom.container_port.is_some()
            && (atom.service_role == "exposed_http" || atom.category == "app_backend" || atom.category == "iot")
        {
            out.push_str(&format!("port = {compose_port}\n"));
            if atom.protocol == "http" {
                let target_path = atom
                    .healthcheck
                    .as_ref()
                    .filter(|h| h.kind == "http" && h.target.starts_with('/'))
                    .map(|h| h.target.as_str())
                    .unwrap_or("/");
                out.push_str(&format!("health_url = \"http://127.0.0.1:{{{{port}}}}{target_path}\"\n"));
            }
            compose_port += 1;
        }
        out.push('\n');
    }

    let _ = base_port;
    out
}

fn render_synthesized_run_json(
    _profile: ProjectProfile,
    archetype: &str,
    atoms: &[&CapabilityAtom],
) -> String {
    let mut targets = vec![serde_json::json!({
        "id": "smoke_demo",
        "label": "环境与容器规则快速自检",
        "description": format!("验证业务场景 `{archetype}` 所需运行时与基础配置"),
        "command": "echo wpmmcc-dev smart container check ok",
        "inputs": [],
        "smoke_command": "echo ok"
    })];

    if atoms.iter().any(|a| a.capability_id == "iot.mqtt") {
        targets.push(serde_json::json!({
            "id": "mqtt_sim_ping",
            "label": "MQTT 仿真遥测连通探测",
            "description": "无需实体硬件即可校验本地 Mosquitto Broker 连通性",
            "command": "echo mqtt broker port=$WPMMCC_PORT_MQTT",
            "inputs": [],
            "smoke_command": "echo mqtt_sim_ok"
        }));
    }

    serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": "1.0",
        "targets": targets
    }))
    .unwrap_or_default()
        + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_catalog() -> CapabilityCatalogManifest {
        wpmmcc_runtime_mgr::load_capability_catalog(None).expect("embedded catalog")
    }

    #[test]
    fn synthesizes_isolated_residency_compliant_compose_and_honest_os_boundaries() {
        let catalog = test_catalog();
        let low_win = SmartHostContext {
            os: "windows".into(),
            arch: "x86_64".into(),
            ram_total_mb: 8192,
            best_vram_mb: 0,
            unified_memory: false,
            docker_vm_memory_mb: 4096,
        };

        // 1. Low-spec Windows + Apple native app -> honest blocked_os advisory + BaaS compose
        let plan_ios_on_win = SmartContainerRuleEngine::synthesize_with_host(
            &ContainerSynthesisInput {
                project_name: "My iOS App".into(),
                profile: ProjectProfile::App,
                archetype: Some("app.apple-native".into()),
                capabilities: vec![],
                scan_dir: None,
                runtime_preference: None,
                include_compose: None,
            },
            &low_win,
            &catalog,
        )
        .unwrap();
        assert!(plan_ios_on_win
            .advisories
            .iter()
            .any(|a| a.severity == "blocked_os" && a.code == "OS_BOUNDARY_APPLE_ON_NON_MACOS"));
        assert!(plan_ios_on_win.uses_containers);
        let recipe = wpmmcc_env_providers::parse_and_validate_workspace_recipe(&plan_ios_on_win.workspace_toml).unwrap();
        assert!(recipe.services.iter().any(|s| s.provider == "compose" && s.compose_file.as_deref() == Some("deploy/docker-compose.yml")));

        // 2. Low-VRAM AI -> disables local Ollama & adds cloud API key placeholders
        let plan_ai_low = SmartContainerRuleEngine::synthesize_with_host(
            &ContainerSynthesisInput {
                project_name: "Local RAG".into(),
                profile: ProjectProfile::AiLlm,
                archetype: Some("ai.local-inference".into()),
                capabilities: vec![],
                scan_dir: None,
                runtime_preference: None,
                include_compose: None,
            },
            &low_win,
            &catalog,
        )
        .unwrap();
        assert!(plan_ai_low
            .advisories
            .iter()
            .any(|a| a.code == "AI_LOW_VRAM_CLOUD_FALLBACK"));
        assert!(plan_ai_low.env_prod_example.contains("OPENAI_API_KEY="));
        assert!(!plan_ai_low.workspace_toml.contains("provider = \"ollama\""));

        // 3. High-spec macOS ARM64 AI -> enables native Ollama, NEVER puts Ollama into Docker Linux VM!
        let m3_mac = SmartHostContext {
            os: "macos".into(),
            arch: "aarch64".into(),
            ram_total_mb: 32_768,
            best_vram_mb: 24_576,
            unified_memory: true,
            docker_vm_memory_mb: 8192,
        };
        let plan_ai_m3 = SmartContainerRuleEngine::synthesize_with_host(
            &ContainerSynthesisInput {
                project_name: "Mac RAG".into(),
                profile: ProjectProfile::AiLlm,
                archetype: Some("ai.local-inference".into()),
                capabilities: vec![],
                scan_dir: None,
                runtime_preference: None,
                include_compose: None,
            },
            &m3_mac,
            &catalog,
        )
        .unwrap();
        assert!(plan_ai_m3.workspace_toml.contains("provider = \"ollama\""));
        let compose = plan_ai_m3.compose_yml.as_deref().unwrap();
        assert!(!compose.contains("ollama/ollama"));
        assert!(!compose.contains("container_name"));
        assert!(!compose.contains("privileged:"));
        assert!(compose.contains("mem_limit:"));
        assert!(compose.contains("cpus:"));
        assert!(compose.contains("127.0.0.1:"));

        // 4. Hardware IoT + extended BI & Game presets generate valid workspace.toml recipes
        for (profile, arch_id) in [
            (ProjectProfile::Hardware, "hardware.iot-cloud"),
            (ProjectProfile::Script, "data.bi"),
            (ProjectProfile::Web, "game.web-multiplayer"),
            (ProjectProfile::Script, "script.crawler"),
        ] {
            let p = SmartContainerRuleEngine::synthesize_with_host(
                &ContainerSynthesisInput {
                    project_name: format!("Test {arch_id}"),
                    profile,
                    archetype: Some(arch_id.into()),
                    capabilities: vec![],
                    scan_dir: None,
                    runtime_preference: None,
                    include_compose: None,
                },
                &m3_mac,
                &catalog,
            )
            .unwrap();
            let parsed = wpmmcc_env_providers::parse_and_validate_workspace_recipe(&p.workspace_toml).unwrap();
            assert!(!parsed.services.is_empty(), "{arch_id} produced empty services");
        }
    }

    #[test]
    fn scans_source_dir_and_wraps_existing_compose_or_infers_python_fastapi() {
        let catalog = test_catalog();
        let host = SmartHostContext {
            os: "macos".into(),
            arch: "aarch64".into(),
            ram_total_mb: 16_384,
            best_vram_mb: 12_288,
            unified_memory: true,
            docker_vm_memory_mb: 6144,
        };
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-smart-scan-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("requirements.txt"),
            "fastapi==0.115.0\nuvicorn\nqdrant-client\nasyncpg\n",
        )
        .unwrap();

        let plan = SmartContainerRuleEngine::synthesize_with_host(
            &ContainerSynthesisInput {
                project_name: "Py API".into(),
                profile: ProjectProfile::AiLlm,
                archetype: Some("ai.rag".into()),
                capabilities: vec![],
                scan_dir: Some(dir.to_string_lossy().to_string()),
                runtime_preference: None,
                include_compose: None,
            },
            &host,
            &catalog,
        )
        .unwrap();
        assert!(plan.detected_frameworks.iter().any(|f| f == "FastAPI"));
        assert!(plan.selected_capabilities.iter().any(|c| c == "runtime.python"));
        assert!(plan.selected_capabilities.iter().any(|c| c == "vector.qdrant"));
        assert!(plan.selected_capabilities.iter().any(|c| c == "db.postgres"));

        // Existing compose wins over synthesis without clobbering user topology
        fs::write(dir.join("docker-compose.yml"), "services:\n  app:\n    image: alpine:3.20\n").unwrap();
        let existing_plan = SmartContainerRuleEngine::synthesize_with_host(
            &ContainerSynthesisInput {
                project_name: "Existing Stack".into(),
                profile: ProjectProfile::Web,
                archetype: None,
                capabilities: vec![],
                scan_dir: Some(dir.to_string_lossy().to_string()),
                runtime_preference: None,
                include_compose: None,
            },
            &host,
            &catalog,
        )
        .unwrap();
        assert_eq!(existing_plan.compose_file_rel.as_deref(), Some("docker-compose.yml"));
        assert!(existing_plan.compose_yml.is_none());
        assert!(existing_plan
            .advisories
            .iter()
            .any(|a| a.code == "EXISTING_COMPOSE_PRESERVED"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn scans_maven_pom_xml_and_selects_java_runtime_capability() {
        let catalog = test_catalog();
        let host = SmartHostContext {
            os: "macos".into(),
            arch: "aarch64".into(),
            ram_total_mb: 16_384,
            best_vram_mb: 0,
            unified_memory: true,
            docker_vm_memory_mb: 6144,
        };
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-smart-java-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("pom.xml"), "<project><artifactId>demo</artifactId></project>").unwrap();

        let plan = SmartContainerRuleEngine::synthesize_with_host(
            &ContainerSynthesisInput {
                project_name: "Java API".into(),
                profile: ProjectProfile::Web,
                archetype: Some("web.java".into()),
                capabilities: vec![],
                scan_dir: Some(dir.to_string_lossy().to_string()),
                runtime_preference: None,
                include_compose: None,
            },
            &host,
            &catalog,
        )
        .unwrap();
        assert!(plan.detected_frameworks.iter().any(|f| f == "Java / Spring Boot"));
        assert!(plan.selected_capabilities.iter().any(|c| c == "runtime.java"));
        let _ = fs::remove_dir_all(dir);
    }
}
