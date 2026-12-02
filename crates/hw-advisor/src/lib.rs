//! Cross-platform hardware, GPU/VRAM, WSL2, disk capacity, proxy, and local environment probe (`hw-advisor`).

use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sysinfo::{Disks, System};
use wpmmcc_protocol::{
    DiskSummary, GpuSummary, HardwareReport, ProxySummary, ToolPresence, WslAssistReport,
};

const HOST_TOOLS: &[&str] = &[
    "podman", "docker", "mise", "uv", "pixi", "caddy", "ollama", "git",
];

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
    let recommendations =
        build_recommendations(&os, ram_total_mb, &gpus, wsl2_status.as_deref(), &disks, &tools, &proxy);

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
        recommendations,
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
            output_summary: "当前宿主系统为 macOS/Linux，无需 WSL2，可直接使用 Mise/uv/Podman。".to_string(),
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

pub fn build_recommendations(
    os: &str,
    ram_total_mb: u32,
    gpus: &[GpuSummary],
    wsl2_status: Option<&str>,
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

    let has_container = tools
        .iter()
        .any(|t| (t.name == "podman" || t.name == "docker") && t.installed);
    if !has_container {
        recs.push("未检测到 Podman 或 Docker：纯轻量 Web/Python 脚本可直接使用 Mise/uv 免容器启动；如需数据库隔离，可在向导中一键托管开源 Podman。".to_string());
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
        assert!(report.tools.iter().any(|t| t.name == "podman"));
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
}
