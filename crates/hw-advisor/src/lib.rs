//! Cross-platform hardware, GPU/VRAM, WSL2, disk capacity, proxy, and local environment probe (`hw-advisor`).

use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sysinfo::{Disks, System};
use wpmmcc_protocol::{
    DiskSummary, DockerAssistReport, DockerEngineStatus, GpuSummary, HardwareReport, ProxySummary,
    SetupCheckItem, SetupCheckReport, ToolPresence, WslAssistReport,
};

const HOST_TOOLS: &[&str] = &[
    "docker",
    "docker-compose",
    "colima",
    "mise",
    "uv",
    "pixi",
    "caddy",
    "ollama",
    "git",
    "podman",
];

const DEFAULT_CN_REGISTRY_MIRRORS: &[&str] = &[
    "https://docker.m.daocloud.io",
    "https://docker.1ms.run",
    "https://docker.xuanyuan.me",
    "https://mirror.ccs.tencentyun.com",
];

fn render_daemon_mirrors_inline_json(mirrors: &[&str]) -> String {
    serde_json::to_string(&serde_json::json!({
        "registry-mirrors": mirrors,
    }))
    .unwrap_or_else(|_| {
        "{\"registry-mirrors\":[\"https://docker.m.daocloud.io\",\"https://docker.1ms.run\",\"https://docker.xuanyuan.me\",\"https://mirror.ccs.tencentyun.com\"]}".to_string()
    })
}

/// Shell snippet that MERGES `registry-mirrors` into `/etc/docker/daemon.json`
/// (backup + preserve sibling keys such as `data-root`). Never `tee`-overwrites daemon.json.
fn render_daemon_json_merge_shell(mirrors_json: &str, restart_cmd: &str) -> String {
    // Compact JSON uses double quotes only; safe inside a single-quoted shell fragment.
    let patch = mirrors_json.replace('\'', r#"'"'"'"#);
    format!(
        "sudo mkdir -p /etc/docker; \
test -f /etc/docker/daemon.json && sudo cp /etc/docker/daemon.json /etc/docker/daemon.json.wpmmcc.bak || true; \
printf '%s\\n' '{patch}' > /tmp/wpmmcc-daemon-mirrors-patch.json; \
sudo python3 -c \"import json,pathlib; patch=json.loads(pathlib.Path('/tmp/wpmmcc-daemon-mirrors-patch.json').read_text()); p=pathlib.Path('/etc/docker/daemon.json'); data=json.loads(p.read_text()) if p.is_file() and p.stat().st_size else {{}}; data['registry-mirrors']=patch['registry-mirrors']; p.write_text(json.dumps(data,indent=2)+chr(10)); print('merged registry-mirrors; other keys preserved'); print(json.dumps(data.get('registry-mirrors'),indent=2))\"; \
{restart_cmd}"
    )
}

/// Atomically write `daemon-mirrors.json` when content differs. Surfaces I/O errors (no `let _ =`).
fn write_daemon_mirrors_file_atomic(path: &Path, mirrors: &[&str]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(&serde_json::json!({
        "registry-mirrors": mirrors,
    }))
    .map_err(|e| format!("序列化 daemon-mirrors.json 失败: {e}"))?
        + "\n";
    if path.is_file()
        && let Ok(existing) = std::fs::read_to_string(path)
        && existing == json
    {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建 {} 失败: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!(
        "json.tmp-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&tmp, json.as_bytes())
        .map_err(|e| format!("写入临时文件 {} 失败: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("原子替换 {} 失败: {e}", path.display())
    })?;
    Ok(())
}

/// Distro-package Docker Engine install (no `curl | bash`).
fn linux_docker_engine_install_commands() -> Vec<String> {
    vec![
        "sudo apt-get update".to_string(),
        "sudo apt-get install -y ca-certificates docker.io docker-compose-v2 || sudo dnf install -y docker docker-compose || sudo yum install -y docker docker-compose".to_string(),
        "sudo systemctl enable --now docker && sudo usermod -aG docker \"$USER\"".to_string(),
    ]
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn read_mirrors_from_runtimes_dir(runtimes_dir: Option<&Path>) -> Vec<String> {
    if let Some(d) = runtimes_dir
        && let Some(dynamic) = read_daemon_mirrors_file(&d.join("docker").join("daemon-mirrors.json"))
    {
        return dynamic;
    }
    DEFAULT_CN_REGISTRY_MIRRORS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

fn read_daemon_mirrors_file(path: &Path) -> Option<Vec<String>> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let arr = val.get("registry-mirrors")?.as_array()?;
    let list: Vec<String> = arr
        .iter()
        .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string))
        .collect();
    (!list.is_empty()).then_some(list)
}

/// Safely insert or update `docker.registry-mirrors` inside Colima YAML text while preserving
/// comments and sibling sections/keys.
pub fn upsert_colima_registry_mirrors_yaml(existing: &str, mirrors: &[&str]) -> String {
    let lines: Vec<&str> = existing.lines().collect();
    let mirror_entries = |indent: usize| -> Vec<String> {
        let key_pad = " ".repeat(indent);
        let item_pad = " ".repeat(indent + 2);
        let mut out = vec![format!("{key_pad}registry-mirrors:")];
        for m in mirrors {
            out.push(format!("{item_pad}- {m}"));
        }
        out
    };

    // Locate top-level `docker:` section (no leading spaces).
    let mut docker_idx: Option<usize> = None;
    let mut docker_inline_empty = false;
    for (i, line) in lines.iter().enumerate() {
        let trimmed_end = line.trim_end();
        if trimmed_end.starts_with('#') || trimmed_end.is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if trimmed_end == "docker:" {
                docker_idx = Some(i);
                break;
            }
            if trimmed_end == "docker: {}" {
                docker_idx = Some(i);
                docker_inline_empty = true;
                break;
            }
        }
    }

    let Some(d_start) = docker_idx else {
        let mut out: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();
        while out.last().is_some_and(|l| l.trim().is_empty()) {
            out.pop();
        }
        if !out.is_empty() {
            out.push(String::new());
        }
        out.push("# managed-by: wpmmcc-dev".to_string());
        out.push("docker:".to_string());
        out.extend(mirror_entries(2));
        return out.join("\n") + "\n";
    };

    if docker_inline_empty {
        let mut out: Vec<String> = Vec::with_capacity(lines.len() + mirrors.len() + 2);
        for (i, line) in lines.iter().enumerate() {
            if i == d_start {
                out.push("docker:".to_string());
                out.extend(mirror_entries(2));
            } else {
                out.push((*line).to_string());
            }
        }
        return out.join("\n") + "\n";
    }

    // Find extent of the top-level `docker:` block.
    let mut d_end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(d_start + 1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            d_end = i;
            break;
        }
    }

    // Determine child indentation (default 2 spaces).
    let child_indent = lines[d_start + 1..d_end]
        .iter()
        .find(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .map(|l| l.chars().take_while(|c| *c == ' ').count().max(2))
        .unwrap_or(2);

    // Search for existing `registry-mirrors:` inside [d_start + 1 .. d_end).
    let mut rm_start: Option<usize> = None;
    for (i, line) in lines.iter().enumerate().take(d_end).skip(d_start + 1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ').count();
        if indent == child_indent
            && (trimmed == "registry-mirrors:"
                || trimmed.starts_with("registry-mirrors: ["))
        {
            rm_start = Some(i);
            break;
        }
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + mirrors.len() + 2);
    if let Some(rm_idx) = rm_start {
        let mut rm_end = rm_idx + 1;
        while rm_end < d_end {
            let line = lines[rm_end];
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                rm_end += 1;
                continue;
            }
            let indent = line.chars().take_while(|c| *c == ' ').count();
            if indent <= child_indent && !trimmed.starts_with('-') {
                break;
            }
            rm_end += 1;
        }
        for line in &lines[..rm_idx] {
            out.push((*line).to_string());
        }
        out.extend(mirror_entries(child_indent));
        for line in &lines[rm_end..] {
            out.push((*line).to_string());
        }
    } else {
        for line in &lines[..=d_start] {
            out.push((*line).to_string());
        }
        out.extend(mirror_entries(child_indent));
        for line in &lines[d_start + 1..] {
            out.push((*line).to_string());
        }
    }

    out.join("\n") + "\n"
}

fn configure_colima_yaml_mirrors_in_home(
    home_dir: Option<&Path>,
    mirrors: &[&str],
) -> Result<Option<PathBuf>, String> {
    let Some(home) = home_dir else {
        return Ok(None);
    };
    let colima_yaml = home.join(".colima").join("default").join("colima.yaml");
    if !colima_yaml.is_file() {
        return Ok(None);
    }
    let existing = std::fs::read_to_string(&colima_yaml)
        .map_err(|e| format!("读取 {} 失败: {e}", colima_yaml.display()))?;
    let updated = upsert_colima_registry_mirrors_yaml(&existing, mirrors);
    if updated != existing {
        let backup = colima_yaml.with_file_name("colima.yaml.wpmmcc.bak");
        std::fs::write(&backup, existing.as_bytes())
            .map_err(|e| format!("备份 {} 失败: {e}", backup.display()))?;
        std::fs::write(&colima_yaml, updated.as_bytes())
            .map_err(|e| format!("写入 {} 失败: {e}", colima_yaml.display()))?;
    }
    Ok(Some(colima_yaml))
}

const CMD_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const CMD_PROBE_POLL: Duration = Duration::from_millis(15);
const WSL_INSTALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Collect a non-blocking snapshot of host CPU, RAM, GPUs, disks, proxies, WSL2, and installed engines.
pub fn collect_hardware_report() -> HardwareReport {
    collect_hardware_report_with_bins(&[])
}

/// Collect a hardware & toolchain snapshot, also probing `extra_bin_dirs` (e.g. `<profile>/bin`)
/// and `WPMMCC_BIN_DIR` so managed runtimes report `installed: true`.
pub fn collect_hardware_report_with_bins(extra_bin_dirs: &[PathBuf]) -> HardwareReport {
    let os = env::consts::OS.to_string();
    let arch = env::consts::ARCH.to_string();
    let os_version = System::long_os_version().unwrap_or_else(|_| os.clone());
    let hostname = System::host_name().unwrap_or_else(|_| "unknown-host".to_string());

    let (cpu_brand, cpu_physical_cores, cpu_logical_cores, ram_total_mb, ram_available_mb) =
        match System::new_all() {
            Ok(mut sys) => {
                sys.refresh_memory();
                sys.refresh_cpu_all();
                let brand = sys
                    .cpus()
                    .first()
                    .map(|c| c.brand().trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("{arch} CPU"));
                let phys = System::physical_core_count().unwrap_or(1) as u32;
                let logical = sys.cpus().len().max(1) as u32;
                let total_mb = (sys.total_memory() / (1024 * 1024)) as u32;
                let avail_mb = (sys.available_memory() / (1024 * 1024)) as u32;
                (brand, phys, logical, total_mb, avail_mb)
            }
            Err(_) => (format!("{arch} CPU"), 1, 1, 0, 0),
        };

    let mut disks = Vec::new();
    if let Ok(disks_info) = Disks::new_with_refreshed_list() {
        for disk in &disks_info {
            let total_gb = round2(disk.total_space() as f64 / 1_073_741_824.0);
            let available_gb = round2(disk.available_space() as f64 / 1_073_741_824.0);
            let mount_point = disk.mount_point().to_string_lossy().to_string();
            let low_space_warning = total_gb > 0.0 && available_gb < 20.0;
            disks.push(DiskSummary {
                name: disk.name().to_string_lossy().to_string(),
                mount_point,
                total_gb,
                available_gb,
                low_space_warning,
            });
        }
    }

    let mut tools_to_check: Vec<&str> = HOST_TOOLS.to_vec();
    if cfg!(target_os = "windows") {
        tools_to_check.push("wsl");
    }

    let tools: Vec<ToolPresence> = tools_to_check
        .into_iter()
        .map(|name| {
            let found = find_in_path_with_extra_bins(name, extra_bin_dirs);
            ToolPresence {
                name: name.to_string(),
                installed: found.is_some(),
                resolved_path: found.map(|p| p.to_string_lossy().to_string()),
            }
        })
        .collect();

    let proxy = ProxySummary {
        http_proxy: first_env(&["HTTP_PROXY", "http_proxy"]),
        https_proxy: first_env(&["HTTPS_PROXY", "https_proxy"]),
        no_proxy: first_env(&["NO_PROXY", "no_proxy"]),
    };

    let gpus = detect_gpus(&os, &arch, ram_total_mb);
    let wsl2_status = probe_wsl2_status(&os);
    let docker_status = Some(probe_docker_engine_status(
        &os,
        &arch,
        ram_total_mb,
        cpu_logical_cores,
        wsl2_status.as_deref(),
        extra_bin_dirs,
    ));
    let recommendations = build_recommendations_with_docker(
        &os,
        ram_total_mb,
        &gpus,
        wsl2_status.as_deref(),
        docker_status.as_ref(),
        &disks,
        &tools,
        &proxy,
    );

    HardwareReport {
        os,
        arch,
        os_version,
        hostname,
        cpu_brand,
        cpu_physical_cores,
        cpu_logical_cores,
        ram_total_mb,
        ram_available_mb,
        disks,
        tools,
        proxy,
        gpus,
        wsl2_status,
        docker_status,
        recommendations,
    }
}

/// Calculate safe container VM memory & CPU caps from physical host capacity.
pub fn recommended_docker_vm_quota(ram_total_mb: u32, cpu_logical_cores: u32) -> (u32, u32) {
    let mem_mb = if ram_total_mb >= 32_000 {
        8192
    } else if ram_total_mb >= 16_000 {
        6144
    } else if ram_total_mb >= 8_000 {
        4096
    } else {
        2048
    };
    let cpus = (cpu_logical_cores / 2).clamp(2, 6);
    (mem_mb, cpus)
}

/// Honest OS / architecture boundaries for containers vs native workloads (Q22).
pub fn native_os_boundaries(os: &str, arch: &str) -> Vec<String> {
    let mut bounds = Vec::new();
    match os {
        "macos" => {
            bounds.push("macOS 上无法在容器内构建或运行 Windows 原生桌面程序（Win32/WPF/MSVC）；仅跨平台 .NET Core 与后端服务可容器化。".to_string());
            if arch == "aarch64" {
                bounds.push("Apple Silicon (arm64)：仅提供 linux/amd64 的镜像需经 Rosetta/QEMU 转译，建议优先选用多架构镜像。".to_string());
            }
        }
        "windows" => {
            bounds.push("Windows 上无法在容器内编译或运行 Apple 生态目标（iOS/Xcode/macOS 原生桌面）；App 项目容器仅负责后端 API / BaaS。".to_string());
        }
        _ => {
            bounds.push("Linux 宿主仅直接运行 Linux 容器；Windows Win32/WPF 与 Apple iOS/macOS 原生桌面目标不支持在本机容器构建。".to_string());
        }
    }
    bounds
}

/// Two-stage Docker availability check:
/// Stage 1 probes CLI + Compose plugin/binary (`extra_bin_dirs`, `WPMMCC_BIN_DIR`, `PATH`).
/// Stage 2 probes active context/endpoint & live `docker info` (detecting sleeping VMs vs missing daemon).
pub fn probe_docker_engine_status(
    os: &str,
    arch: &str,
    ram_total_mb: u32,
    cpu_logical_cores: u32,
    wsl2_status: Option<&str>,
    extra_bin_dirs: &[PathBuf],
) -> DockerEngineStatus {
    let recommended_oss_plan = match os {
        "macos" => "colima_lima",
        "windows" => "wsl2_docker_ce",
        _ => "docker_ce",
    }
    .to_string();
    let (recommended_vm_memory_mb, recommended_vm_cpus) =
        recommended_docker_vm_quota(ram_total_mb, cpu_logical_cores);

    let docker_bin = find_in_path_with_extra_bins("docker", extra_bin_dirs);
    let compose_standalone = find_in_path_with_extra_bins("docker-compose", extra_bin_dirs);

    let mut detected_providers = Vec::new();
    if find_in_path_with_extra_bins("colima", extra_bin_dirs).is_some() {
        detected_providers.push("colima".to_string());
    }
    if find_in_path_with_extra_bins("limactl", extra_bin_dirs).is_some() {
        detected_providers.push("lima".to_string());
    }
    if os == "macos" {
        if Path::new("/Applications/OrbStack.app").exists() {
            detected_providers.push("orbstack".to_string());
        }
        if Path::new("/Applications/Docker.app").exists() {
            detected_providers.push("docker_desktop".to_string());
        }
        if Path::new("/Applications/Rancher Desktop.app").exists() {
            detected_providers.push("rancher_desktop".to_string());
        }
    } else if os == "windows" {
        let desktop_pf = env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .map(|p| p.join("Docker/Docker/Docker Desktop.exe"))
            .is_some_and(|p| p.exists());
        if desktop_pf {
            detected_providers.push("docker_desktop".to_string());
        }
        if wsl2_status == Some("ready") {
            detected_providers.push("wsl2".to_string());
        }
    } else if find_in_path_with_extra_bins("dockerd", extra_bin_dirs).is_some() {
        detected_providers.push("docker_ce".to_string());
    }

    let mut compose_available = false;
    let mut compose_path = None;
    let mut compose_version = None;
    let mut active_context = None;
    let mut endpoint = None;
    let mut server_version = None;
    let mut daemon_reachable = false;

    if let Some(ref dbin) = docker_bin {
        if let Some(raw_ver) = run_bin_with_timeout(dbin, &["compose", "version", "--short"], CMD_PROBE_TIMEOUT) {
            let v = String::from_utf8_lossy(&raw_ver).trim().to_string();
            if !v.is_empty() {
                compose_available = true;
                compose_path = Some(dbin.to_string_lossy().to_string());
                compose_version = Some(v);
            }
        }
        if !compose_available && let Some(ref cbin) = compose_standalone {
            compose_available = true;
            compose_path = Some(cbin.to_string_lossy().to_string());
            compose_version = run_bin_with_timeout(cbin, &["version", "--short"], CMD_PROBE_TIMEOUT)
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .filter(|s| !s.is_empty());
        }

        if let Some(raw_ctx) = run_bin_with_timeout(
            dbin,
            &["context", "inspect", "--format", "{{.Name}}|{{.Endpoints.docker.Host}}"],
            CMD_PROBE_TIMEOUT,
        ) {
            let s = String::from_utf8_lossy(&raw_ctx).trim().to_string();
            if let Some((ctx_name, ep)) = s.split_once('|') {
                if !ctx_name.trim().is_empty() {
                    active_context = Some(ctx_name.trim().to_string());
                }
                if !ep.trim().is_empty() {
                    endpoint = Some(ep.trim().to_string());
                }
            }
        }

        if let Some(raw_info) = run_bin_with_timeout(
            dbin,
            &["info", "--format", "{{.ServerVersion}}"],
            CMD_PROBE_TIMEOUT,
        ) {
            let ver = String::from_utf8_lossy(&raw_info).trim().to_string();
            if !ver.is_empty() {
                daemon_reachable = true;
                server_version = Some(ver);
            }
        }
    } else if let Some(ref cbin) = compose_standalone {
        compose_available = true;
        compose_path = Some(cbin.to_string_lossy().to_string());
    }

    let state = if docker_bin.is_none() {
        "missing_cli"
    } else if daemon_reachable {
        "ready"
    } else if detected_providers
        .iter()
        .any(|p| matches!(p.as_str(), "colima" | "orbstack" | "docker_desktop" | "rancher_desktop"))
    {
        "stopped_vm"
    } else {
        "missing_daemon"
    }
    .to_string();

    let summary = match state.as_str() {
        "ready" => format!(
            "Docker Engine 已就绪 (v{}{}) · 上下文 {}",
            server_version.as_deref().unwrap_or("unknown"),
            compose_version
                .as_deref()
                .map(|v| format!(", Compose {v}"))
                .unwrap_or_default(),
            active_context.as_deref().unwrap_or("default")
        ),
        "stopped_vm" => format!(
            "已检测到容器环境 ({}) 但当前处于休眠/未启动状态，可在界面一键启动后使用。",
            detected_providers.join(", ")
        ),
        "missing_daemon" => format!(
            "已安装 Docker CLI，但未检测到运行中的 Docker Daemon；推荐初始化开源底座（{recommended_oss_plan}，建议配额 {recommended_vm_memory_mb} MiB / {recommended_vm_cpus} vCPU）。"
        ),
        _ => format!(
            "本机尚未安装可用 Docker CLI 与引擎，可通过应用引导一键安装开源友好方案（{recommended_oss_plan}，建议配额 {recommended_vm_memory_mb} MiB / {recommended_vm_cpus} vCPU）或接入已有外部引擎。"
        ),
    };

    DockerEngineStatus {
        state,
        cli_available: docker_bin.is_some(),
        cli_path: docker_bin.map(|p| p.to_string_lossy().to_string()),
        compose_available,
        compose_path,
        compose_version,
        daemon_reachable,
        active_context,
        endpoint,
        server_version,
        detected_providers,
        recommended_oss_plan,
        recommended_vm_memory_mb,
        recommended_vm_cpus,
        cn_registry_mirrors: DEFAULT_CN_REGISTRY_MIRRORS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        native_os_boundaries: native_os_boundaries(os, arch),
        summary,
    }
}

/// Preview or execute L3-approved OSS Docker Engine setup, sleeping VM wake-up, mirror config,
/// or external closed-source provider URL guidance (zero closed-source bundling).
pub fn assist_docker_engine(
    execute: bool,
    action: &str,
    preset: &str,
    memory_mb: Option<u32>,
    cpus: Option<u32>,
    extra_bin_dirs: &[PathBuf],
    runtimes_dir: Option<&Path>,
) -> DockerAssistReport {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    assist_docker_engine_with_home(
        execute,
        action,
        preset,
        memory_mb,
        cpus,
        extra_bin_dirs,
        runtimes_dir,
        home.as_deref(),
    )
}

/// Home-isolated variant of [`assist_docker_engine`] used by tests and `CommandBus` so
/// Colima YAML auto-configuration scopes strictly to the active profile/home directory.
#[allow(clippy::too_many_arguments)]
pub fn assist_docker_engine_with_home(
    execute: bool,
    action: &str,
    preset: &str,
    memory_mb: Option<u32>,
    cpus: Option<u32>,
    extra_bin_dirs: &[PathBuf],
    runtimes_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> DockerAssistReport {
    let os = env::consts::OS.to_string();
    let arch = env::consts::ARCH.to_string();
    let probe = probe_docker_engine_status(&os, &arch, 16_384, 8, probe_wsl2_status(&os).as_deref(), extra_bin_dirs);
    let vm_mem_mb = memory_mb.unwrap_or(probe.recommended_vm_memory_mb).max(2048);
    let vm_mem_gb = vm_mem_mb.div_ceil(1024).max(2);
    let vm_cpus = cpus.unwrap_or(probe.recommended_vm_cpus).clamp(2, 8);
    let clean_action = action.trim().to_ascii_lowercase();
    let use_cn = matches!(preset.trim().to_ascii_lowercase().as_str(), "cn" | "china_mainland" | "auto");

    if clean_action == "external_guide" {
        let mut urls = vec!["https://www.docker.com/products/docker-desktop/".to_string()];
        if os == "macos" {
            urls.insert(0, "https://orbstack.dev/".to_string());
        }
        urls.push("https://rancherdesktop.io/".to_string());
        return DockerAssistReport {
            os,
            action: clean_action,
            plan_id: "external_docker_compatible".to_string(),
            executed: false,
            ok: true,
            commands_to_run: vec![],
            external_download_urls: urls,
            managed_tools_installed: vec![],
            mirror_config_path: None,
            summary: "依据开源合规策略，应用不内置或代下载 OrbStack / Docker Desktop 闭源安装包；您可通过下方官方链接自行安装后返回点击刷新即可自动接入 DOCKER_CONTEXT。".to_string(),
        };
    }

    if clean_action == "start_existing" {
        let mut cmds = Vec::new();
        let summary;
        if probe.daemon_reachable {
            return DockerAssistReport {
                os,
                action: clean_action,
                plan_id: probe.active_context.clone().unwrap_or_else(|| "docker".into()),
                executed: false,
                ok: true,
                commands_to_run: vec![],
                external_download_urls: vec![],
                managed_tools_installed: vec![],
                mirror_config_path: None,
                summary: probe.summary,
            };
        }
        if probe.detected_providers.iter().any(|p| p == "colima") {
            let vz_flag = if os == "macos" && arch == "aarch64" { " --vm-type vz" } else { "" };
            cmds.push(format!("colima start --cpu {vm_cpus} --memory {vm_mem_gb}{vz_flag}"));
        } else if os == "macos" && probe.detected_providers.iter().any(|p| p == "orbstack") {
            cmds.push("open -a OrbStack".to_string());
        } else if os == "macos" && probe.detected_providers.iter().any(|p| p == "docker_desktop") {
            cmds.push("open -a Docker".to_string());
        } else if os == "windows" {
            cmds.push("wsl -d Ubuntu -- sudo service docker start".to_string());
        } else {
            cmds.push("sudo systemctl start docker || systemctl --user start docker".to_string());
        }
        if !execute {
            return DockerAssistReport {
                os,
                action: clean_action,
                plan_id: probe.recommended_oss_plan,
                executed: false,
                ok: true,
                commands_to_run: cmds,
                external_download_urls: vec![],
                managed_tools_installed: vec![],
                mirror_config_path: None,
                summary: "预览模式：确认后将唤醒本机已安装的 Docker 兼容引擎。".to_string(),
            };
        }

        if probe.detected_providers.iter().any(|p| p == "colima")
            && let Some(colima_bin) = find_in_path_with_extra_bins("colima", extra_bin_dirs)
        {
            let mut args = vec![
                "start".to_string(),
                "--cpu".to_string(),
                vm_cpus.to_string(),
                "--memory".to_string(),
                vm_mem_gb.to_string(),
            ];
            if os == "macos" && arch == "aarch64" {
                args.push("--vm-type".to_string());
                args.push("vz".to_string());
            }
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_cmd_capture_with_timeout(
                colima_bin.to_string_lossy().as_ref(),
                &arg_refs,
                Duration::from_secs(120),
            );
            let ok = out.as_ref().is_ok_and(|r| r.success && !r.timed_out);
            summary = match out {
                Ok(res) => format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&res.stdout).trim(),
                    String::from_utf8_lossy(&res.stderr).trim()
                )
                .trim()
                .to_string(),
                Err(e) => format!("启动 Colima 失败: {e}"),
            };
            return DockerAssistReport {
                os,
                action: clean_action,
                plan_id: "colima_lima".to_string(),
                executed: true,
                ok,
                commands_to_run: cmds,
                external_download_urls: vec![],
                managed_tools_installed: vec![],
                mirror_config_path: None,
                summary,
            };
        }

        #[cfg(target_os = "macos")]
        if probe.detected_providers.iter().any(|p| p == "orbstack" || p == "docker_desktop") {
            let app_name = if probe.detected_providers.iter().any(|p| p == "orbstack") {
                "OrbStack"
            } else {
                "Docker"
            };
            let out = run_cmd_capture_with_timeout("open", &["-a", app_name], Duration::from_secs(15));
            let ok = out.as_ref().is_ok_and(|r| r.success);
            return DockerAssistReport {
                os,
                action: clean_action,
                plan_id: app_name.to_ascii_lowercase(),
                executed: true,
                ok,
                commands_to_run: cmds,
                external_download_urls: vec![],
                managed_tools_installed: vec![],
                mirror_config_path: None,
                summary: if ok {
                    format!("已触发唤醒 {app_name}，等待数秒后台守护进程就绪后请刷新检测。")
                } else {
                    format!("唤醒 {app_name} 失败，请手动打开应用后重试。")
                },
            };
        }

        return DockerAssistReport {
            os,
            action: clean_action,
            plan_id: probe.recommended_oss_plan,
            executed: true,
            ok: false,
            commands_to_run: cmds.clone(),
            external_download_urls: vec![],
            managed_tools_installed: vec![],
            mirror_config_path: None,
            summary: format!("请确认已授权并在本机执行：{}", cmds.join(" ; ")),
        };
    }

    if clean_action == "configure_mirrors" {
        let mirror_path = runtimes_dir.map(|d| d.join("docker").join("daemon-mirrors.json"));
        let dynamic_mirrors = read_mirrors_from_runtimes_dir(runtimes_dir);
        let mirror_refs: Vec<&str> = dynamic_mirrors.iter().map(String::as_str).collect();
        let inline_json = render_daemon_mirrors_inline_json(&mirror_refs);
        let cmds = match os.as_str() {
            "macos" => vec![
                "colima restart # 若已配置 ~/.colima/default/colima.yaml 中的 docker.registry-mirrors".to_string(),
            ],
            "windows" => vec![format!(
                "wsl -- bash -lc {}",
                shell_single_quote(&render_daemon_json_merge_shell(
                    &inline_json,
                    "sudo service docker restart",
                ))
            )],
            _ => vec![render_daemon_json_merge_shell(
                &inline_json,
                "sudo systemctl restart docker",
            )],
        };
        let mut write_err: Option<String> = None;
        if execute
            && let Some(ref p) = mirror_path
            && let Err(e) = write_daemon_mirrors_file_atomic(p, &mirror_refs)
        {
            write_err = Some(e);
        }
        let colima_updated = if execute && os == "macos" && write_err.is_none() {
            match configure_colima_yaml_mirrors_in_home(home_dir, &mirror_refs) {
                Ok(path) => path,
                Err(e) => {
                    write_err = Some(e);
                    None
                }
            }
        } else {
            None
        };
        let ok = write_err.is_none();
        let summary = if let Some(err) = write_err {
            format!("配置镜像加速失败: {err}")
        } else if execute {
            if let Some(colima_path) = colima_updated {
                format!(
                    "已写入 daemon-mirrors.json 并安全更新 {}（原配置已备份为 colima.yaml.wpmmcc.bak），请执行 `colima restart` 使镜像加速生效。",
                    colima_path.display()
                )
            } else {
                "已生成并刷新受管 Docker 国内镜像加速模板 daemon-mirrors.json；Linux/WSL 请按合并脚本只更新 registry-mirrors（保留 data-root 等键）。".to_string()
            }
        } else {
            "预览模式：将生成 daemon-mirrors.json，并给出合并写入 /etc/docker/daemon.json（仅 registry-mirrors）或 Colima YAML 的安全指引。".to_string()
        };
        return DockerAssistReport {
            os,
            action: clean_action,
            plan_id: probe.recommended_oss_plan,
            executed: execute,
            ok,
            commands_to_run: cmds,
            external_download_urls: vec![],
            managed_tools_installed: vec![],
            mirror_config_path: mirror_path.map(|p| p.to_string_lossy().to_string()),
            summary,
        };
    }

    // Default: "oss_default" open-source friendly Docker Engine install / bootstrap plan.
    let mut cmds = Vec::new();
    let oss_mirrors = read_mirrors_from_runtimes_dir(runtimes_dir);
    let oss_mirror_refs: Vec<&str> = oss_mirrors.iter().map(String::as_str).collect();
    let inline_json = render_daemon_mirrors_inline_json(&oss_mirror_refs);
    let mut colima_note = String::new();
    match os.as_str() {
        "macos" => {
            if find_in_path_with_extra_bins("limactl", extra_bin_dirs).is_none() {
                cmds.push("brew install lima".to_string());
            }
            let vz_flag = if arch == "aarch64" { " --vm-type vz" } else { "" };
            let mirror_hint = if use_cn { " # 已配置 domestic registry-mirrors 加速" } else { "" };
            cmds.push(format!("colima start --cpu {vm_cpus} --memory {vm_mem_gb}{vz_flag}{mirror_hint}"));
            if execute
                && use_cn
                && let Ok(Some(colima_path)) =
                    configure_colima_yaml_mirrors_in_home(home_dir, &oss_mirror_refs)
            {
                colima_note = format!(
                    "（已自动将国内加速写入 {} 并保留 .wpmmcc.bak 备份）",
                    colima_path.display()
                );
            }
        }
        "windows" => {
            cmds.push("wsl --install -d Ubuntu --no-launch".to_string());
            cmds.push("wsl -d Ubuntu -- sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2".to_string());
            if use_cn {
                cmds.push(format!(
                    "wsl -d Ubuntu -- bash -lc {}",
                    shell_single_quote(&render_daemon_json_merge_shell(
                        &inline_json,
                        "sudo service docker restart",
                    ))
                ));
            }
        }
        _ => {
            cmds.extend(linux_docker_engine_install_commands());
            if use_cn {
                cmds.push(render_daemon_json_merge_shell(
                    &inline_json,
                    "sudo systemctl restart docker",
                ));
            }
        }
    }

    DockerAssistReport {
        os,
        action: "oss_default".to_string(),
        plan_id: probe.recommended_oss_plan,
        executed: execute,
        ok: true,
        commands_to_run: cmds,
        external_download_urls: vec![],
        managed_tools_installed: vec![],
        mirror_config_path: runtimes_dir.map(|d| d.join("docker/daemon-mirrors.json").to_string_lossy().to_string()),
        summary: if execute {
            format!(
                "开源 Docker CLI/Compose 组件已校验安装规划，请按主机权限指引启动本地开源容器底座（macOS Colima+Lima / Windows WSL2 Docker CE / Linux Docker CE）{colima_note}。"
            )
        } else {
            format!(
                "预览开源友好安装方案（macOS Colima+Lima / Windows WSL2 Docker CE / Linux Docker CE · 推荐容器配额 {vm_mem_mb} MiB / {vm_cpus} vCPU）。"
            )
        },
    }
}

/// Inspect GPU / unified compute devices across macOS, Windows, and Linux.
pub fn detect_gpus(os: &str, arch: &str, ram_total_mb: u32) -> Vec<GpuSummary> {
    if os == "macos" {
        if let Some(raw) = run_cmd_stdout("system_profiler", &["SPDisplaysDataType", "-json"]) {
            let parsed = parse_macos_displays_json(&raw, ram_total_mb);
            if !parsed.is_empty() {
                return parsed;
            }
        }
        if arch == "aarch64" {
            return vec![GpuSummary {
                vendor: "apple".to_string(),
                name: "Apple Silicon Unified GPU".to_string(),
                vram_mb: ((ram_total_mb as u64 * 3) / 4).max(4096) as u32,
                unified_memory: true,
            }];
        }
        return vec![];
    }

    if let Some(nvidia_raw) = run_cmd_stdout(
        "nvidia-smi",
        &["--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
    ) {
        let parsed = parse_nvidia_smi_output(&nvidia_raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }

    if os == "windows"
        && let Some(ps_raw) = run_cmd_stdout(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name",
            ],
        )
    {
        return ps_raw
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|name| GpuSummary {
                vendor: classify_gpu_vendor(name),
                name: name.to_string(),
                vram_mb: 0,
                unified_memory: false,
            })
            .collect();
    }

    if os == "linux"
        && let Ok(entries) = std::fs::read_dir("/sys/class/drm")
    {
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if !fname.starts_with("card") || fname.contains('-') {
                continue;
            }
            let vendor_path = entry.path().join("device/vendor");
            if let Ok(hex) = std::fs::read_to_string(vendor_path) {
                let code = hex.trim().to_ascii_lowercase();
                let vendor = match code.as_str() {
                    "0x10de" => "nvidia",
                    "0x1002" => "amd",
                    "0x8086" => "intel",
                    _ => "unknown",
                };
                out.push(GpuSummary {
                    vendor: vendor.to_string(),
                    name: format!("{fname} ({code})"),
                    vram_mb: 0,
                    unified_memory: vendor == "intel",
                });
            }
        }
        return out;
    }

    vec![]
}

/// Parse CSV lines emitted by `nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits`.
pub fn parse_nvidia_smi_output(raw: &str) -> Vec<GpuSummary> {
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let (name, mem) = trimmed.rsplit_once(',')?;
            let vram_mb = mem.trim().parse::<u32>().unwrap_or(0);
            Some(GpuSummary {
                vendor: "nvidia".to_string(),
                name: name.trim().to_string(),
                vram_mb,
                unified_memory: false,
            })
        })
        .collect()
}

/// Parse JSON output from macOS `system_profiler SPDisplaysDataType -json`.
pub fn parse_macos_displays_json(raw: &str, ram_total_mb: u32) -> Vec<GpuSummary> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return vec![];
    };
    let Some(items) = val.get("SPDisplaysDataType").and_then(|v| v.as_array()) else {
        return vec![];
    };

    let mut out = Vec::new();
    for item in items {
        let name = item
            .get("sppci_model")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown Mac GPU")
            .to_string();
        let vendor = item
            .get("spdisplays_vendor")
            .and_then(|v| v.as_str())
            .map(classify_gpu_vendor)
            .unwrap_or_else(|| classify_gpu_vendor(&name));
        let is_apple_unified = vendor == "apple";

        let explicit_vram = item
            .get("spdisplays_vram")
            .or_else(|| item.get("spdisplays_vram_shared"))
            .and_then(|v| v.as_str())
            .and_then(parse_vram_string_mb);

        let vram_mb = explicit_vram.unwrap_or_else(|| {
            if is_apple_unified {
                ((ram_total_mb as u64 * 3) / 4).max(4096) as u32
            } else {
                0
            }
        });

        out.push(GpuSummary {
            vendor,
            name,
            vram_mb,
            unified_memory: is_apple_unified,
        });
    }
    out
}

/// Probe Windows WSL2 readiness; returns `None` on macOS/Linux.
pub fn probe_wsl2_status(os: &str) -> Option<String> {
    if os != "windows" {
        return None;
    }
    let Some(wsl_bin) = find_in_path("wsl") else {
        return Some("missing".to_string());
    };
    if run_bin_with_timeout(&wsl_bin, &["--status"], CMD_PROBE_TIMEOUT).is_some() {
        Some("ready".to_string())
    } else {
        Some("needs_update".to_string())
    }
}

/// Inspect WSL2 status or run `wsl --install --no-launch` on Windows when authorized (L3).
pub fn assist_wsl2(execute: bool) -> WslAssistReport {
    let os = env::consts::OS.to_string();
    if os != "windows" {
        return WslAssistReport {
            os,
            wsl_status: "not_required".to_string(),
            command_to_run: String::new(),
            executed: false,
            output_summary: "当前宿主系统为 macOS/Linux，无需 WSL2，可直接使用 Docker Engine / Mise / uv。".to_string(),
        };
    }

    let status = probe_wsl2_status("windows").unwrap_or_else(|| "missing".to_string());
    let command_to_run = "wsl --install --no-launch".to_string();
    if !execute {
        return WslAssistReport {
            os,
            wsl_status: status,
            command_to_run,
            executed: false,
            output_summary: "预览模式：确认授权后将运行 `wsl --install --no-launch` 初始化 WSL2 虚拟化基础环境。".to_string(),
        };
    }

    match run_cmd_capture_with_timeout("wsl", &["--install", "--no-launch"], WSL_INSTALL_TIMEOUT) {
        Ok(out) if out.timed_out => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let partial = format!("{}\n{}", stdout.trim(), stderr.trim()).trim().to_string();
            let detail = if partial.is_empty() {
                format!(
                    "wsl --install --no-launch 执行超时 ({}s)，已终止等待；请在管理员终端检查 WSL2 安装进度。",
                    WSL_INSTALL_TIMEOUT.as_secs()
                )
            } else {
                format!(
                    "wsl --install --no-launch 执行超时 ({}s)，已终止等待。已捕获输出：\n{partial}",
                    WSL_INSTALL_TIMEOUT.as_secs()
                )
            };
            WslAssistReport {
                os,
                wsl_status: "install_timed_out".to_string(),
                command_to_run,
                executed: true,
                output_summary: detail,
            }
        }
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            WslAssistReport {
                os,
                wsl_status: if out.success {
                    "install_initiated".to_string()
                } else {
                    "install_failed".to_string()
                },
                command_to_run,
                executed: true,
                output_summary: format!("{}\n{}", stdout.trim(), stderr.trim()).trim().to_string(),
            }
        }
        Err(err) => WslAssistReport {
            os,
            wsl_status: "missing".to_string(),
            command_to_run,
            executed: true,
            output_summary: format!("调用 wsl.exe 失败: {err}"),
        },
    }
}

pub const LOW_RUNTIME_DISK_THRESHOLD_MB: u64 = 20 * 1024;

pub fn disk_free_mb_for_path(path: &Path) -> u64 {
    let probe = path.ancestors().find(|p| p.exists()).unwrap_or(path);
    let canonical = std::fs::canonicalize(probe).unwrap_or_else(|_| probe.to_path_buf());
    let Ok(disks) = Disks::new_with_refreshed_list() else {
        return 0;
    };
    let mut best_len = 0usize;
    let mut best_avail = 0u64;
    let mut matched = false;
    for disk in &disks {
        let mount = disk.mount_point();
        let mount_canon = std::fs::canonicalize(mount).unwrap_or_else(|_| mount.to_path_buf());
        if canonical.starts_with(mount) || canonical.starts_with(&mount_canon) {
            let len = mount.as_os_str().len().max(mount_canon.as_os_str().len());
            if !matched || len >= best_len {
                matched = true;
                best_len = len;
                best_avail = disk.available_space() / (1024 * 1024);
            }
        }
    }
    best_avail
}

pub fn collect_setup_check_from_hardware(
    hw: &HardwareReport,
    runtimes_dir: &Path,
    storage_override_configured: bool,
    daemon_mirrors_path: Option<&Path>,
    installed_agents: Vec<String>,
) -> SetupCheckReport {
    let runtimes_disk_free_mb = disk_free_mb_for_path(runtimes_dir);
    let disk_low_warning =
        runtimes_disk_free_mb > 0 && runtimes_disk_free_mb < LOW_RUNTIME_DISK_THRESHOLD_MB;

    let docker_status = hw.docker_status.clone().unwrap_or_else(|| {
        probe_docker_engine_status(
            &hw.os,
            &hw.arch,
            hw.ram_total_mb,
            hw.cpu_logical_cores,
            hw.wsl2_status.as_deref(),
            &[],
        )
    });

    let daemon_mirrors_configured = daemon_mirrors_path.is_some();

    let disk_item = if runtimes_disk_free_mb == 0 {
        SetupCheckItem {
            id: "disk".to_string(),
            label: "存储空间".to_string(),
            status: "warn".to_string(),
            summary: format!(
                "无法识别 {} 所在分区可用空间，请确认磁盘配额充足（建议 >= 20 GiB）",
                runtimes_dir.display()
            ),
            target_action: Some("machine:hardware".to_string()),
        }
    } else if disk_low_warning {
        SetupCheckItem {
            id: "disk".to_string(),
            label: "存储空间".to_string(),
            status: "warn".to_string(),
            summary: format!(
                "运行时目录剩余 {:.1} GiB（低于 20 GiB 警戒线），建议迁移至大容量分区",
                runtimes_disk_free_mb as f64 / 1024.0
            ),
            target_action: Some("machine:hardware".to_string()),
        }
    } else {
        SetupCheckItem {
            id: "disk".to_string(),
            label: "存储空间".to_string(),
            status: "pass".to_string(),
            summary: format!(
                "运行时目录剩余 {:.1} GiB（充足）",
                runtimes_disk_free_mb as f64 / 1024.0
            ),
            target_action: Some("machine:hardware".to_string()),
        }
    };

    let virt_item = if hw.os == "windows" {
        if hw.wsl2_status.as_deref() == Some("ready") {
            SetupCheckItem {
                id: "virtualization".to_string(),
                label: "虚拟化".to_string(),
                status: "pass".to_string(),
                summary: "Windows WSL2 与硬件虚拟化已就绪".to_string(),
                target_action: Some("machine:hardware".to_string()),
            }
        } else {
            SetupCheckItem {
                id: "virtualization".to_string(),
                label: "虚拟化".to_string(),
                status: "warn".to_string(),
                summary: format!(
                    "WSL2 状态：{}，运行 Linux 容器前建议先完成 WSL2 向导",
                    hw.wsl2_status.as_deref().unwrap_or("needs_setup")
                ),
                target_action: Some("machine:hardware".to_string()),
            }
        }
    } else if hw.os == "macos" {
        SetupCheckItem {
            id: "virtualization".to_string(),
            label: "虚拟化".to_string(),
            status: "pass".to_string(),
            summary: format!("macOS ({}) Virtualization.framework 支持本地容器引擎", hw.arch),
            target_action: Some("machine:hardware".to_string()),
        }
    } else {
        SetupCheckItem {
            id: "virtualization".to_string(),
            label: "虚拟化".to_string(),
            status: "pass".to_string(),
            summary: format!("{} Linux 原生命名空间隔离可用", hw.arch),
            target_action: Some("machine:hardware".to_string()),
        }
    };

    let docker_item = if docker_status.daemon_reachable && docker_status.compose_available {
        SetupCheckItem {
            id: "docker".to_string(),
            label: "Docker 引擎".to_string(),
            status: "pass".to_string(),
            summary: docker_status.summary.clone(),
            target_action: Some("machine:docker".to_string()),
        }
    } else if docker_status.daemon_reachable {
        SetupCheckItem {
            id: "docker".to_string(),
            label: "Docker 引擎".to_string(),
            status: "warn".to_string(),
            summary: "Docker 守护进程已启动，但缺少 Compose v2 插件，建议一键补齐".to_string(),
            target_action: Some("machine:docker".to_string()),
        }
    } else if docker_status.cli_available {
        SetupCheckItem {
            id: "docker".to_string(),
            label: "Docker 引擎".to_string(),
            status: "warn".to_string(),
            summary: docker_status.summary.clone(),
            target_action: Some("machine:docker".to_string()),
        }
    } else {
        SetupCheckItem {
            id: "docker".to_string(),
            label: "Docker 引擎".to_string(),
            status: "fail".to_string(),
            summary: docker_status.summary.clone(),
            target_action: Some("machine:docker".to_string()),
        }
    };

    let mirrors_item = if daemon_mirrors_configured {
        SetupCheckItem {
            id: "mirrors".to_string(),
            label: "镜像源".to_string(),
            status: "pass".to_string(),
            summary: "已写入本机开源镜像加速配置（可点击测速验证连通性）".to_string(),
            target_action: Some("machine:docker".to_string()),
        }
    } else {
        SetupCheckItem {
            id: "mirrors".to_string(),
            label: "镜像源".to_string(),
            status: "warn".to_string(),
            summary: "尚未配置容器镜像加速源，可在「容器引擎」标签一键写入国内开源源".to_string(),
            target_action: Some("machine:docker".to_string()),
        }
    };

    let agents_item = if !installed_agents.is_empty() {
        SetupCheckItem {
            id: "agents".to_string(),
            label: "Agent 工具".to_string(),
            status: "pass".to_string(),
            summary: format!(
                "已就绪 {} 个 AI 编程 Agent（{}）",
                installed_agents.len(),
                installed_agents.join(" / ")
            ),
            target_action: Some("agents".to_string()),
        }
    } else {
        SetupCheckItem {
            id: "agents".to_string(),
            label: "Agent 工具".to_string(),
            status: "warn".to_string(),
            summary: "暂未检测到本地 AI 编程 Agent，可在「Agent 管理」绑定".to_string(),
            target_action: Some("agents".to_string()),
        }
    };

    let checks = vec![disk_item, virt_item, docker_item, mirrors_item, agents_item];
    let overall_status = if checks.iter().all(|c| c.status == "pass") {
        "ready"
    } else {
        "needs_attention"
    }
    .to_string();

    SetupCheckReport {
        overall_status,
        runtimes_dir: runtimes_dir.to_string_lossy().to_string(),
        runtimes_disk_free_mb,
        disk_low_warning,
        storage_override_configured,
        wsl2_status: hw.wsl2_status.clone(),
        docker_status,
        daemon_mirrors_configured,
        daemon_mirrors_path: daemon_mirrors_path.map(|p| p.to_string_lossy().to_string()),
        mirror_probe_checked: false,
        mirror_reachable: None,
        mirror_best_url: None,
        installed_agents,
        checks,
    }
}

pub fn collect_setup_check_base(
    runtimes_dir: &Path,
    storage_override_configured: bool,
    extra_bin_dirs: &[PathBuf],
    daemon_mirrors_path: Option<&Path>,
    installed_agents: Vec<String>,
) -> SetupCheckReport {
    let hw = collect_hardware_report_with_bins(extra_bin_dirs);
    collect_setup_check_from_hardware(
        &hw,
        runtimes_dir,
        storage_override_configured,
        daemon_mirrors_path,
        installed_agents,
    )
}

pub fn build_recommendations(
    os: &str,
    ram_total_mb: u32,
    gpus: &[GpuSummary],
    wsl2_status: Option<&str>,
    disks: &[DiskSummary],
    tools: &[ToolPresence],
    proxy: &ProxySummary,
) -> Vec<String> {
    build_recommendations_with_docker(
        os,
        ram_total_mb,
        gpus,
        wsl2_status,
        None,
        disks,
        tools,
        proxy,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_recommendations_with_docker(
    os: &str,
    ram_total_mb: u32,
    gpus: &[GpuSummary],
    wsl2_status: Option<&str>,
    docker_status: Option<&DockerEngineStatus>,
    disks: &[DiskSummary],
    tools: &[ToolPresence],
    proxy: &ProxySummary,
) -> Vec<String> {
    let mut recs = Vec::new();

    if ram_total_mb >= 32_000 {
        recs.push("内存充足 (>=32GB)：本地 AI/LLM 可流畅运行 14B-32B Q4 模型并同时开启多容器服务。".to_string());
    } else if ram_total_mb >= 16_000 {
        recs.push("内存适中 (16GB+)：推荐本地运行 7B Q4 模型；多容器并行建议保持不超过 2-3 个项目。".to_string());
    } else {
        recs.push("内存偏紧 (<16GB)：AI 项目建议优先使用云端模型 API，本地开发优先选用 Mise/uv 轻量原生环境。".to_string());
    }

    if let Some(best_gpu) = gpus.iter().max_by_key(|g| g.vram_mb) {
        if best_gpu.vram_mb >= 16_384 {
            recs.push(format!(
                "检测到高显存 GPU（{} · {:.1} GB）：适合本地量化推理 14B~32B 模型或微调实验。",
                best_gpu.name,
                best_gpu.vram_mb as f64 / 1024.0
            ));
        } else if best_gpu.vram_mb >= 6_144 {
            recs.push(format!(
                "检测到中等显存 GPU（{} · {:.1} GB）：适合本地运行 3B~8B Q4 模型（Ollama / llama.cpp）。",
                best_gpu.name,
                best_gpu.vram_mb as f64 / 1024.0
            ));
        } else if best_gpu.vram_mb > 0 {
            recs.push(format!(
                "GPU 显存较小（{} · {:.1} GB）：推荐优先使用云端 API 模型，本地仅运行 1B~3B 轻量嵌入式模型。",
                best_gpu.name,
                best_gpu.vram_mb as f64 / 1024.0
            ));
        }
    } else {
        recs.push("未检测到独立 GPU/大显存加速器：AI 类项目推荐配置云端推理密钥（由本地密钥库保管）。".to_string());
    }

    if disks.iter().any(|d| {
        d.low_space_warning && (d.mount_point == "/" || d.mount_point.eq_ignore_ascii_case("C:\\"))
    }) {
        recs.push("系统主盘可用空间低于 20GB：建议在概览页使用「存储搬家」将运行时与模型缓存迁移至大容量分区。".to_string());
    }

    let has_docker_cli = docker_status
        .map(|d| d.cli_available)
        .unwrap_or_else(|| tools.iter().any(|t| t.name == "docker" && t.installed));
    let daemon_ready = docker_status.is_some_and(|d| d.daemon_reachable);
    if !has_docker_cli {
        let plan_label = match os {
            "macos" => "Colima + Lima",
            "windows" => "WSL2 + 开源 Docker CE",
            _ => "Docker Engine",
        };
        recs.push(format!(
            "未检测到标准 Docker CLI：纯轻量 Web/Python 脚本可用 Mise/uv 免容器启动；需要数据库/向量库/IoT 服务时，可一键安装开源 {plan_label}。"
        ));
    } else if !daemon_ready && let Some(ds) = docker_status {
        recs.push(ds.summary.clone());
    }

    if os == "windows" && wsl2_status != Some("ready") {
        recs.push("Windows 未检测到完整就绪的 WSL2：运行 Linux 容器前可使用「WSL2 一键协助」启用基础虚拟化环境。".to_string());
    }

    if (proxy.http_proxy.is_some() || proxy.https_proxy.is_some())
        && proxy.no_proxy.as_deref().unwrap_or("").is_empty()
    {
        recs.push("检测到系统代理但未配置 NO_PROXY：本平台启动本地服务时将自动注入本地回环豁免，避免本地预览被代理劫持。".to_string());
    }

    recs
}

fn parse_vram_string_mb(s: &str) -> Option<u32> {
    let lower = s.trim().to_ascii_lowercase();
    let num_part: String = lower
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let num = num_part.parse::<f64>().ok()?;
    if lower.contains("gb") {
        Some((num * 1024.0).round() as u32)
    } else if lower.contains("mb") {
        Some(num.round() as u32)
    } else {
        None
    }
}

fn classify_gpu_vendor(raw: &str) -> String {
    let l = raw.to_ascii_lowercase();
    if l.contains("apple") || l.contains("sppci_vendor_apple") {
        "apple".to_string()
    } else if l.contains("nvidia") {
        "nvidia".to_string()
    } else if l.contains("amd") || l.contains("radeon") {
        "amd".to_string()
    } else if l.contains("intel") {
        "intel".to_string()
    } else {
        "unknown".to_string()
    }
}

struct TimedCommandOutput {
    timed_out: bool,
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_cmd_capture_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<TimedCommandOutput, std::io::Error> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (tx_out, rx_out) = std::sync::mpsc::channel();
    let (tx_err, rx_err) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf);
        }
        let _ = tx_out.send(buf);
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf);
        }
        let _ = tx_err.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let success = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                std::thread::sleep(CMD_PROBE_POLL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };

    let stdout = rx_out
        .recv_timeout(Duration::from_millis(200))
        .unwrap_or_default();
    let stderr = rx_err
        .recv_timeout(Duration::from_millis(200))
        .unwrap_or_default();

    Ok(TimedCommandOutput {
        timed_out,
        success,
        stdout,
        stderr,
    })
}

fn run_bin_with_timeout(bin: &Path, args: &[&str], timeout: Duration) -> Option<Vec<u8>> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let stdout_pipe = child.stdout.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(CMD_PROBE_POLL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };

    let bytes = rx.recv_timeout(Duration::from_millis(200)).unwrap_or_default();
    status.success().then_some(bytes)
}

fn run_cmd_stdout_with_timeout(bin: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let found = find_in_path(bin)?;
    let bytes = run_bin_with_timeout(&found, args, timeout)?;
    let s = String::from_utf8_lossy(&bytes).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn run_cmd_stdout(bin: &str, args: &[&str]) -> Option<String> {
    run_cmd_stdout_with_timeout(bin, args, CMD_PROBE_TIMEOUT)
}

fn first_env(keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| env::var(k).ok())
        .filter(|v| !v.trim().is_empty())
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    find_in_path_with_extra_bins(bin, &[])
}

fn find_in_path_with_extra_bins(bin: &str, extra_bin_dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in extra_bin_dirs {
        if !dir.as_os_str().is_empty()
            && let Some(found) = check_executable_in_dir(dir, bin)
        {
            return Some(found);
        }
    }
    if let Some(wpmmcc_bin) = env::var_os("WPMMCC_BIN_DIR")
        && !wpmmcc_bin.is_empty()
    {
        for dir in env::split_paths(&wpmmcc_bin) {
            if let Some(found) = check_executable_in_dir(&dir, bin) {
                return Some(found);
            }
        }
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if let Some(found) = check_executable_in_dir(&dir, bin) {
            return Some(found);
        }
    }
    None
}

fn check_executable_in_dir(dir: &Path, bin: &str) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        for ext in ["exe", "cmd", "bat"] {
            let candidate = dir.join(format!("{bin}.{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        use std::os::unix::fs::PermissionsExt;
        let candidate = dir.join(bin);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111 != 0)
        {
            return Some(candidate);
        }
        None
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_non_empty_host_hardware_report() {
        let report = collect_hardware_report();
        assert!(!report.os.is_empty());
        assert!(!report.arch.is_empty());
        assert!(report.cpu_logical_cores >= 1);
        assert!(report.ram_total_mb > 0);
        assert!(!report.recommendations.is_empty());
        assert!(report.tools.iter().any(|t| t.name == "docker"));
        assert!(report.tools.iter().any(|t| t.name == "podman"));
        assert!(report.docker_status.is_some());
    }

    #[test]
    fn recommended_docker_vm_quota_and_oss_boundaries_behave_honestly() {
        assert_eq!(recommended_docker_vm_quota(16_384, 8), (6144, 4));
        assert_eq!(recommended_docker_vm_quota(8_192, 4), (4096, 2));
        let mac_bounds = native_os_boundaries("macos", "aarch64");
        assert!(mac_bounds.iter().any(|b| b.contains("Win32")));
        assert!(mac_bounds.iter().any(|b| b.contains("Rosetta")));
        let win_bounds = native_os_boundaries("windows", "x86_64");
        assert!(win_bounds.iter().any(|b| b.contains("iOS")));
        let ext = assist_docker_engine(false, "external_guide", "auto", None, None, &[], None);
        assert!(ext.external_download_urls.iter().any(|u| u.contains("docker.com")));
    }

    #[test]
    fn parses_nvidia_smi_and_macos_displays_accurately() {
        let nv = parse_nvidia_smi_output("NVIDIA GeForce RTX 4090, 24564\n");
        assert_eq!(nv.len(), 1);
        assert_eq!(nv[0].vendor, "nvidia");
        assert_eq!(nv[0].vram_mb, 24564);
        assert!(!nv[0].unified_memory);

        let mac_json = r#"{
            "SPDisplaysDataType": [
                {
                    "sppci_model": "Apple M3 Max",
                    "spdisplays_vendor": "sppci_vendor_Apple"
                }
            ]
        }"#;
        let mac = parse_macos_displays_json(mac_json, 32768);
        assert_eq!(mac.len(), 1);
        assert_eq!(mac[0].vendor, "apple");
        assert!(mac[0].unified_memory);
        assert_eq!(mac[0].vram_mb, 24576);
    }

    #[test]
    fn recommends_wsl2_and_cloud_api_for_low_vram_windows() {
        let recs = build_recommendations(
            "windows",
            8192,
            &[],
            Some("missing"),
            &[],
            &[],
            &ProxySummary {
                http_proxy: None,
                https_proxy: None,
                no_proxy: None,
            },
        );
        assert!(recs.iter().any(|r| r.contains("WSL2")));
        assert!(recs.iter().any(|r| r.contains("云端推理密钥")));
    }

    #[test]
    fn e5_collect_hardware_report_with_bins_detects_managed_tools_and_times_out_hanging_cmds() {
        let dir = env::temp_dir().join(format!(
            "wpmmcc-hw-e5-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(target_os = "windows")]
        let stub_name = "pixi.exe";
        #[cfg(not(target_os = "windows"))]
        let stub_name = "pixi";
        let stub_path = dir.join(stub_name);
        std::fs::write(&stub_path, b"#!/bin/sh\necho pixi\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let report = collect_hardware_report_with_bins(std::slice::from_ref(&dir));
        let pixi = report
            .tools
            .iter()
            .find(|t| t.name == "pixi")
            .expect("pixi entry");
        assert!(pixi.installed, "managed pixi stub must report installed");
        assert_eq!(
            pixi.resolved_path.as_deref(),
            Some(stub_path.to_string_lossy().as_ref())
        );

        #[cfg(unix)]
        {
            let started = Instant::now();
            let out = run_cmd_stdout_with_timeout("sleep", &["10"], Duration::from_millis(200));
            let elapsed = started.elapsed();
            assert!(out.is_none(), "hanging command must return None on timeout");
            assert!(
                elapsed < Duration::from_millis(1200),
                "timeout should abort hanging command quickly, took {elapsed:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn n15_run_bin_with_timeout_does_not_block_on_lingering_grandchild_pipe() {
        let started = Instant::now();
        let out = run_bin_with_timeout(
            Path::new("/bin/sh"),
            &["-c", "sleep 2 & exit 0"],
            Duration::from_secs(3),
        );
        let elapsed = started.elapsed();
        assert!(out.is_some(), "exited-0 command should return Some");
        assert!(
            elapsed < Duration::from_millis(1000),
            "lingering grandchild keeping stdout open must not block run_bin_with_timeout: took {elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_executable_file_is_not_reported_as_installed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = env::temp_dir().join(format!(
            "wpmmcc-hw-noexec-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let stub_path = dir.join("pixi");
        std::fs::write(&stub_path, b"#!/bin/sh\necho pixi\n").unwrap();
        std::fs::set_permissions(&stub_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(
            check_executable_in_dir(&dir, "pixi").is_none(),
            "0o644 non-executable file MUST NOT be treated as an installed binary"
        );
        let report = collect_hardware_report_with_bins(std::slice::from_ref(&dir));
        let pixi = report.tools.iter().find(|t| t.name == "pixi").unwrap();
        assert_ne!(
            pixi.resolved_path.as_deref(),
            Some(stub_path.to_string_lossy().as_ref()),
            "report must not resolve to non-executable 0o644 stub"
        );

        std::fs::set_permissions(&stub_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            check_executable_in_dir(&dir, "pixi"),
            Some(stub_path.clone()),
            "0o755 executable file must be detected"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn run_cmd_capture_with_timeout_kills_hanging_command_and_captures_success() {
        let ok = run_cmd_capture_with_timeout("/bin/sh", &["-c", "echo hello-wsl"], Duration::from_secs(2))
            .unwrap();
        assert!(!ok.timed_out);
        assert!(ok.success);
        assert!(String::from_utf8_lossy(&ok.stdout).contains("hello-wsl"));

        let started = Instant::now();
        let timed = run_cmd_capture_with_timeout("sleep", &["10"], Duration::from_millis(180))
            .unwrap();
        let elapsed = started.elapsed();
        assert!(timed.timed_out, "hanging command must report timed_out=true");
        assert!(!timed.success);
        assert!(
            elapsed < Duration::from_millis(1200),
            "hanging command must be killed promptly, took {elapsed:?}"
        );
    }

    #[test]
    fn collect_setup_check_reports_five_gates_and_disk_free() {
        let dir = env::temp_dir().join(format!(
            "wpmmcc-hw-setup-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let report = collect_setup_check_base(
            &dir.join("nonexistent-runtimes"),
            false,
            &[],
            None,
            vec!["codex".to_string()],
        );
        assert_eq!(report.checks.len(), 5);
        let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["disk", "virtualization", "docker", "mirrors", "agents"]);
        assert!(report.runtimes_disk_free_mb > 0);
        assert!(!report.daemon_mirrors_configured);
        assert_eq!(report.installed_agents, vec!["codex".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mir_03_04_docker_assist_avoids_curl_bash_and_daemon_tee_overwrite() {
        let report = assist_docker_engine_with_home(
            false,
            "oss_default",
            "china_mainland",
            Some(4096),
            Some(2),
            &[],
            None,
            None,
        );
        let joined = report.commands_to_run.join("\n");
        assert!(
            !joined.contains("get.docker.com")
                && !joined.contains("| bash")
                && !joined.contains("| sh"),
            "MIR-03: must not recommend curl|bash install: {joined}"
        );
        assert!(
            !joined.contains("tee /etc/docker/daemon.json"),
            "MIR-03: must not tee-overwrite daemon.json: {joined}"
        );
        if report.os != "macos" {
            assert!(
                joined.contains("registry-mirrors") || joined.contains("apt-get install"),
                "expected distro install and/or merge script: {joined}"
            );
        }

        let mirrors = assist_docker_engine_with_home(
            false,
            "configure_mirrors",
            "china_mainland",
            None,
            None,
            &[],
            None,
            None,
        );
        let mjoined = mirrors.commands_to_run.join("\n");
        assert!(
            !mjoined.contains("tee /etc/docker/daemon.json"),
            "MIR-03 configure_mirrors must not tee-overwrite: {mjoined}"
        );
        assert!(
            !mjoined.contains("sudo cp <daemon-mirrors.json> /etc/docker/daemon.json"),
            "MIR-03 must not wholesale-copy over daemon.json: {mjoined}"
        );
    }

    #[test]
    fn mir_04_daemon_mirrors_atomic_write_updates_when_content_differs_and_surfaces_errors() {
        let tmp = env::temp_dir().join(format!(
            "wpmmcc-mir04-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let docker_dir = tmp.join("docker");
        std::fs::create_dir_all(&docker_dir).unwrap();
        let path = docker_dir.join("daemon-mirrors.json");

        write_daemon_mirrors_file_atomic(&path, &["https://a.example"]).unwrap();
        let first = std::fs::read_to_string(&path).unwrap();
        assert!(first.contains("https://a.example"));

        write_daemon_mirrors_file_atomic(&path, &["https://a.example"]).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);

        write_daemon_mirrors_file_atomic(&path, &["https://b.example"]).unwrap();
        let second = std::fs::read_to_string(&path).unwrap();
        assert!(second.contains("https://b.example"));
        assert!(!second.contains("https://a.example"));

        // Parent path that cannot be created as a directory → surfaced error (no swallow).
        #[cfg(unix)]
        {
            let blocker = tmp.join("blocker-file");
            std::fs::write(&blocker, b"x").unwrap();
            let bad = blocker.join("docker").join("daemon-mirrors.json");
            let err = write_daemon_mirrors_file_atomic(&bad, &["https://c.example"]).unwrap_err();
            assert!(err.contains("失败"), "unexpected: {err}");
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn colima_yaml_mirror_upsert_preserves_comments_and_sibling_keys_and_creates_backup() {
        // Case 1: Empty config without docker:
        let out_empty = upsert_colima_registry_mirrors_yaml("cpu: 4\nmemory: 8\n", DEFAULT_CN_REGISTRY_MIRRORS);
        assert!(out_empty.contains("cpu: 4"));
        assert!(out_empty.contains("docker:\n  registry-mirrors:\n    - https://docker.m.daocloud.io"));
        assert!(out_empty.contains("docker.1ms.run"));

        // Case 2: docker: {}
        let out_braces = upsert_colima_registry_mirrors_yaml("cpu: 2\ndocker: {}\nvmType: vz\n", DEFAULT_CN_REGISTRY_MIRRORS);
        assert!(out_braces.contains("docker:\n  registry-mirrors:"));
        assert!(out_braces.contains("vmType: vz"));

        // Case 3: Existing docker: with old registry-mirrors & sibling features
        let existing = "\
# Colima config
cpu: 4
docker:
  features:
    buildkit: true
  registry-mirrors:
    - https://old.example.com
  insecure-registries: []
memory: 8
";
        let out_replace = upsert_colima_registry_mirrors_yaml(existing, DEFAULT_CN_REGISTRY_MIRRORS);
        assert!(out_replace.contains("# Colima config"));
        assert!(out_replace.contains("buildkit: true"));
        assert!(out_replace.contains("insecure-registries: []"));
        assert!(out_replace.contains("memory: 8"));
        assert!(!out_replace.contains("https://old.example.com"));
        assert!(out_replace.contains("https://docker.m.daocloud.io"));

        // Case 4: File-backed backup + atomic write
        let tmp = env::temp_dir().join(format!(
            "wpmmcc-colima-yaml-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let colima_dir = tmp.join(".colima").join("default");
        std::fs::create_dir_all(&colima_dir).unwrap();
        let yaml_path = colima_dir.join("colima.yaml");
        std::fs::write(&yaml_path, existing).unwrap();
        let updated_path = configure_colima_yaml_mirrors_in_home(Some(&tmp), DEFAULT_CN_REGISTRY_MIRRORS)
            .unwrap()
            .expect("should update existing colima.yaml");
        assert_eq!(updated_path, yaml_path);
        assert_eq!(
            std::fs::read_to_string(colima_dir.join("colima.yaml.wpmmcc.bak")).unwrap(),
            existing
        );
        let new_body = std::fs::read_to_string(&yaml_path).unwrap();
        assert!(new_body.contains("https://docker.1ms.run"));
        assert!(!new_body.contains("https://old.example.com"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
