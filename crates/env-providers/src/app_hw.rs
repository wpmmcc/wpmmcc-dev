//! Phase 3 App (`flutter`, `gradle-android`) and Hardware (`platformio`, `arduino-cli`)
//! environment providers, plus zero-C cross-platform serial port enumeration and bounded monitor.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use wpmmcc_protocol::SerialPortInfo;

use crate::process_mgr::ProcessManager;
use crate::{
    EnvContext, EnvError, EnvironmentProvider, ExecResult, ProviderStatus, ServiceHealth,
    ServiceSpec, detect_binary, http_or_ready_health, redact_secrets, run_shell_in_service,
    start_managed_provider, stop_managed_provider,
};

pub struct FlutterProvider {
    pub pm: Arc<ProcessManager>,
}

pub struct GradleAndroidProvider {
    pub pm: Arc<ProcessManager>,
}

pub struct PlatformIoProvider {
    pub pm: Arc<ProcessManager>,
}

pub struct ArduinoCliProvider {
    pub pm: Arc<ProcessManager>,
}

#[async_trait]
impl EnvironmentProvider for FlutterProvider {
    fn id(&self) -> &'static str {
        "flutter"
    }

    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        let fl = detect_binary("flutter", ctx);
        if fl.available {
            return fl;
        }
        detect_binary("fvm", ctx)
    }

    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        start_managed_provider(&self.pm, ctx, spec, "Flutter App service").await
    }

    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        stop_managed_provider(&self.pm, ctx, spec, "Flutter App service").await
    }

    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }

    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        http_or_ready_health(self.id(), ctx, spec).await
    }
}

#[async_trait]
impl EnvironmentProvider for GradleAndroidProvider {
    fn id(&self) -> &'static str {
        "gradle-android"
    }

    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        if ctx.project_root.join("gradlew").is_file()
            || ctx.project_root.join("gradlew.bat").is_file()
        {
            return ProviderStatus {
                provider_id: self.id().to_string(),
                available: true,
                detail: "project ./gradlew wrapper ready".to_string(),
            };
        }
        let gr = detect_binary("gradle", ctx);
        if gr.available {
            return gr;
        }
        detect_binary("adb", ctx)
    }

    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        start_managed_provider(&self.pm, ctx, spec, "Android Gradle service").await
    }

    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        stop_managed_provider(&self.pm, ctx, spec, "Android Gradle service").await
    }

    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }

    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        http_or_ready_health(self.id(), ctx, spec).await
    }
}

#[async_trait]
impl EnvironmentProvider for PlatformIoProvider {
    fn id(&self) -> &'static str {
        "platformio"
    }

    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        let pio = detect_binary("pio", ctx);
        if pio.available {
            return pio;
        }
        detect_binary("platformio", ctx)
    }

    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        start_managed_provider(&self.pm, ctx, spec, "PlatformIO firmware service").await
    }

    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        stop_managed_provider(&self.pm, ctx, spec, "PlatformIO firmware service").await
    }

    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }

    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        http_or_ready_health(self.id(), ctx, spec).await
    }
}

#[async_trait]
impl EnvironmentProvider for ArduinoCliProvider {
    fn id(&self) -> &'static str {
        "arduino-cli"
    }

    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        detect_binary("arduino-cli", ctx)
    }

    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        start_managed_provider(&self.pm, ctx, spec, "Arduino CLI service").await
    }

    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        stop_managed_provider(&self.pm, ctx, spec, "Arduino CLI service").await
    }

    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }

    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        http_or_ready_health(self.id(), ctx, spec).await
    }
}

/// Pure-Rust cross-platform serial/USB UART port enumeration without C/libudev native deps.
pub fn scan_serial_ports() -> Vec<SerialPortInfo> {
    #[cfg(unix)]
    {
        let mut ports = Vec::new();
        if let Ok(entries) = fs::read_dir("/dev") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let is_serial = name.starts_with("cu.")
                    || name.starts_with("tty.usb")
                    || name.starts_with("ttyUSB")
                    || name.starts_with("ttyACM")
                    || name.starts_with("ttyAMA");
                if !is_serial {
                    continue;
                }
                let kind = if name.contains("usb") || name.contains("USB") || name.contains("ACM") {
                    "usb_uart"
                } else {
                    "serial_device"
                };
                ports.push(SerialPortInfo {
                    port_name: format!("/dev/{name}"),
                    kind: kind.to_string(),
                    description: format!("Unix serial interface ({name})"),
                    available: true,
                });
            }
        }
        ports.sort_by(|a, b| a.port_name.cmp(&b.port_name));
        ports
    }

    #[cfg(windows)]
    {
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_SerialPort | Select-Object DeviceID,Description | ConvertTo-Json",
            ])
            .output();
        let Ok(out) = out else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
            return Vec::new();
        };
        let items: Vec<serde_json::Value> = match val {
            serde_json::Value::Array(arr) => arr,
            obj @ serde_json::Value::Object(_) => vec![obj],
            _ => vec![],
        };
        items
            .into_iter()
            .filter_map(|item| {
                let dev = item.get("DeviceID")?.as_str()?.to_string();
                let desc = item
                    .get("Description")
                    .and_then(|d| d.as_str())
                    .unwrap_or("Windows COM Port")
                    .to_string();
                Some(SerialPortInfo {
                    port_name: dev,
                    kind: "win32_com".to_string(),
                    description: desc,
                    available: true,
                })
            })
            .collect()
    }
}

/// Bounded read of recent redacted lines from a serial device or captured serial log file.
pub fn read_serial_tail(port_or_file: &str, max_lines: u32) -> Result<Vec<String>, EnvError> {
    let trimmed = port_or_file.trim();
    if trimmed.is_empty() {
        return Err(EnvError::Recipe("串口或日志文件路径不能为空".to_string()));
    }
    let path = Path::new(trimmed);
    if !path.exists() {
        return Err(EnvError::Recipe(format!("串口设备或日志文件不存在: {trimmed}")));
    }

    let limit = usize::try_from(max_lines.clamp(1, 200)).unwrap_or(50);
    let mut file = File::open(path)?;
    if let Ok(meta) = file.metadata()
        && meta.is_file()
        && meta.len() > 16_384
    {
        let _ = file.seek(SeekFrom::End(-16_384));
    }

    let mut buf = vec![0u8; 16_384];
    let n = file.read(&mut buf)?;
    buf.truncate(n);

    let text = redact_secrets(&String::from_utf8_lossy(&buf));
    let all_lines: Vec<String> = text.lines().map(ToString::to_string).collect();
    let start = all_lines.len().saturating_sub(limit);
    Ok(all_lines[start..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnvOrchestrator;

    #[test]
    fn orchestrator_resolves_app_and_hardware_providers_including_aliases() {
        let orch = EnvOrchestrator::default();
        assert_eq!(orch.try_resolve("flutter").unwrap().id(), "flutter");
        assert_eq!(orch.try_resolve("fvm").unwrap().id(), "flutter");
        assert_eq!(orch.try_resolve("gradle-android").unwrap().id(), "gradle-android");
        assert_eq!(orch.try_resolve("android").unwrap().id(), "gradle-android");
        assert_eq!(orch.try_resolve("platformio").unwrap().id(), "platformio");
        assert_eq!(orch.try_resolve("pio").unwrap().id(), "platformio");
        assert_eq!(orch.try_resolve("arduino-cli").unwrap().id(), "arduino-cli");
    }

    #[test]
    fn serial_scan_runs_cleanly_and_tail_reads_bounded_redacted_lines() {
        let _ports = scan_serial_ports();
        let file = std::env::temp_dir().join(format!(
            "wpmmcc-serial-{}.log",
            uuid::Uuid::new_v4().simple()
        ));
        let content = "[boot] ESP32 ready\n[wifi] token=sk-secretvalue123456\n[sensor] temp=24.6C\n";
        fs::write(&file, content).unwrap();

        let tail = read_serial_tail(file.to_string_lossy().as_ref(), 2).unwrap();
        assert_eq!(tail.len(), 2);
        assert!(!tail[0].contains("sk-secretvalue123456"));
        assert_eq!(tail[1], "[sensor] temp=24.6C");

        let _ = fs::remove_file(file);
    }
}
