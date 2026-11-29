//! Thin Tauri 2 adapter exposing async `CommandBus`, multi-service `PreviewProxyServer`,
//! native file dialogs, DeepLink auth parsing, daemon live sync, and echo-suppressed watcher.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex as StdMutex;

use specta_typescript::{Typescript, Unknown};
use tauri::{Emitter, Manager, RunEvent};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::UpdaterExt;
use tauri_specta::{Builder, collect_commands};
use tokio::sync::Mutex;
use wpmmcc_core_bus::{BusEvent, CallerContext, CommandBus, ProfileConfig, daemon::DaemonHandle};
use wpmmcc_env_providers::load_workspace_recipe;
use wpmmcc_pm_engine::watcher::ProjectWatcher;
use wpmmcc_preview_proxy::PreviewProxyServer;
use wpmmcc_protocol::{
    AdvisoryWarning, CommandEnvelope, CommandError, CommandRequest, HardwareReport,
    PreviewProxyInfo, PreviewTelemetryEvent, ProfileRuntimeInfo, ResponseMeta, RunTargetDef,
};

pub struct AppState {
    pub bus: CommandBus,
    pub profile_info: ProfileRuntimeInfo,
    pub preview: Mutex<BTreeMap<String, PreviewProxyServer>>,
    pub watcher: StdMutex<Option<ProjectWatcher>>,
    pub daemon: StdMutex<Option<DaemonHandle>>,
}

#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct DeeplinkAuthPayload {
    pub api_url: String,
    pub email: String,
    pub token: String,
}

#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct WorkspaceServiceBrief {
    pub id: String,
    pub label: String,
    pub provider: String,
    pub port: Option<u32>,
    pub health_url: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct UpdateCheckDto {
    pub current_version: String,
    pub update_available: bool,
    pub latest_version: Option<String>,
    pub endpoint_configured: bool,
    pub detail: String,
}

#[derive(serde::Serialize, specta::Type)]
#[serde(transparent)]
pub struct JsonPayload(#[specta(type = Unknown)] pub serde_json::Value);

/// Concrete non-generic envelope for `run_hardware_doctor` so `tauri-specta` emits exact TS types.
#[derive(serde::Serialize, specta::Type)]
pub struct HardwareDoctorResponse {
    pub protocol_version: String,
    pub ok: bool,
    pub command_id: String,
    pub project_id: Option<String>,
    pub advisory_warnings: Vec<AdvisoryWarning>,
    pub data: Option<HardwareReport>,
    pub error: Option<CommandError>,
    pub meta: ResponseMeta,
}

/// Concrete non-generic envelope for `dispatch_command` so `tauri-specta` emits exact TS types.
#[derive(serde::Serialize, specta::Type)]
pub struct DynamicCommandResponse {
    pub protocol_version: String,
    pub ok: bool,
    pub command_id: String,
    pub project_id: Option<String>,
    pub advisory_warnings: Vec<AdvisoryWarning>,
    pub data: Option<JsonPayload>,
    pub error: Option<CommandError>,
    pub meta: ResponseMeta,
}

#[tauri::command]
#[specta::specta]
fn get_profile_info(state: tauri::State<'_, AppState>) -> ProfileRuntimeInfo {
    state.profile_info.clone()
}

#[tauri::command]
#[specta::specta]
async fn run_hardware_doctor(state: tauri::State<'_, AppState>) -> Result<HardwareDoctorResponse, String> {
    let raw: CommandEnvelope<serde_json::Value> = state
        .bus
        .dispatch(&CallerContext::HumanUi, None, CommandRequest::HwDoctor)
        .await;
    let data = raw
        .data
        .and_then(|v| serde_json::from_value::<HardwareReport>(v).ok());
    Ok(HardwareDoctorResponse {
        protocol_version: raw.protocol_version,
        ok: raw.ok && data.is_some(),
        command_id: raw.command_id,
        project_id: raw.project_id,
        advisory_warnings: raw.advisory_warnings,
        data,
        error: raw.error,
        meta: raw.meta,
    })
}

#[tauri::command]
#[specta::specta]
async fn dispatch_command(
    state: tauri::State<'_, AppState>,
    project_dir: Option<String>,
    request: CommandRequest,
) -> Result<DynamicCommandResponse, String> {
    let path_opt = project_dir
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let raw = state
        .bus
        .dispatch(&CallerContext::HumanUi, path_opt.as_deref(), request)
        .await;
    Ok(DynamicCommandResponse {
        protocol_version: raw.protocol_version,
        ok: raw.ok,
        command_id: raw.command_id,
        project_id: raw.project_id,
        advisory_warnings: raw.advisory_warnings,
        data: raw.data.map(JsonPayload),
        error: raw.error,
        meta: raw.meta,
    })
}

#[tauri::command]
#[specta::specta]
fn list_run_targets(project_dir: String) -> Vec<RunTargetDef> {
    wpmmcc_preview_proxy::load_run_targets(&PathBuf::from(project_dir)).unwrap_or_default()
}

#[tauri::command]
#[specta::specta]
fn list_workspace_services(project_dir: String) -> Vec<WorkspaceServiceBrief> {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        return vec![];
    }
    let Ok(recipe) = load_workspace_recipe(Path::new(trimmed)) else {
        return vec![];
    };
    recipe
        .services
        .into_iter()
        .map(|s| WorkspaceServiceBrief {
            id: s.id,
            label: s.label,
            provider: s.provider,
            port: s.port,
            health_url: s.health_url,
        })
        .collect()
}

#[tauri::command]
#[specta::specta]
async fn pick_directory(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || {
        app.dialog()
            .file()
            .blocking_pick_folder()
            .and_then(|fp| fp.into_path().ok())
            .map(|p| p.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| format!("打开文件夹选择框失败: {e}"))?;
    Ok(picked)
}

#[tauri::command]
#[specta::specta]
fn parse_deeplink_auth(url: String) -> Option<DeeplinkAuthPayload> {
    let (api_url, email, token) = parse_deeplink_auth_url(&url)?;
    Some(DeeplinkAuthPayload {
        api_url,
        email,
        token,
    })
}

/// Pure-Rust parser supporting both `wpmmcc://auth/callback` and `wpmmcc-dev://auth/callback`.
pub fn parse_deeplink_auth_url(raw: &str) -> Option<(String, String, String)> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("wpmmcc://auth/callback")
        .or_else(|| trimmed.strip_prefix("wpmmcc-dev://auth/callback"))?;
    let query = rest.strip_prefix('?').or_else(|| rest.strip_prefix("/?"))?;
    let mut api_url = None;
    let mut email = None;
    let mut token = None;

    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        let key = percent_decode(k.trim());
        let val = percent_decode(v.trim());
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "api_url" => api_url = Some(val),
            "email" => email = Some(val),
            "token" => token = Some(val),
            _ => {}
        }
    }

    Some((
        api_url.unwrap_or_else(|| "http://127.0.0.1:8787".to_string()),
        email?,
        token?,
    ))
}

fn percent_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let (Some(h), Some(l)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2]))
        {
            bytes.push((h << 4) | l);
            i += 3;
            continue;
        }
        if raw[i] == b'+' {
            bytes.push(b' ');
        } else {
            bytes.push(raw[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[tauri::command]
#[specta::specta]
async fn start_preview_proxy(
    state: tauri::State<'_, AppState>,
    upstream_url: String,
) -> Result<PreviewProxyInfo, String> {
    start_service_preview_proxy(state, "default".to_string(), upstream_url).await
}

#[tauri::command]
#[specta::specta]
async fn stop_preview_proxy(state: tauri::State<'_, AppState>) -> Result<PreviewProxyInfo, String> {
    stop_service_preview_proxy(state, "default".to_string()).await
}

#[tauri::command]
#[specta::specta]
async fn get_preview_telemetry(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<PreviewTelemetryEvent>, String> {
    get_service_preview_telemetry(state, "default".to_string()).await
}

#[tauri::command]
#[specta::specta]
async fn start_service_preview_proxy(
    state: tauri::State<'_, AppState>,
    service_id: String,
    upstream_url: String,
) -> Result<PreviewProxyInfo, String> {
    let key = normalize_preview_key(&service_id);
    let mut guard = state.preview.lock().await;
    if let Some(prev) = guard.remove(&key) {
        prev.shutdown();
    }
    match PreviewProxyServer::start(upstream_url).await {
        Ok(srv) => {
            let info = srv.info();
            guard.insert(key, srv);
            Ok(info)
        }
        Err(_) => Ok(PreviewProxyInfo {
            running: false,
            proxy_url: None,
            upstream_url: None,
            telemetry_count: 0,
        }),
    }
}

#[tauri::command]
#[specta::specta]
async fn stop_service_preview_proxy(
    state: tauri::State<'_, AppState>,
    service_id: String,
) -> Result<PreviewProxyInfo, String> {
    let key = normalize_preview_key(&service_id);
    let mut guard = state.preview.lock().await;
    if let Some(prev) = guard.remove(&key) {
        prev.shutdown();
    }
    Ok(PreviewProxyInfo {
        running: false,
        proxy_url: None,
        upstream_url: None,
        telemetry_count: 0,
    })
}

#[tauri::command]
#[specta::specta]
async fn get_service_preview_telemetry(
    state: tauri::State<'_, AppState>,
    service_id: String,
) -> Result<Vec<PreviewTelemetryEvent>, String> {
    let key = normalize_preview_key(&service_id);
    let guard = state.preview.lock().await;
    Ok(guard
        .get(&key)
        .map(PreviewProxyServer::recent_events)
        .unwrap_or_default())
}

fn normalize_preview_key(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        "default".to_string()
    } else {
        t.to_string()
    }
}

#[tauri::command]
#[specta::specta]
async fn watch_project(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    project_dir: String,
) -> Result<bool, String> {
    let trimmed = project_dir.trim().to_string();
    let mut guard = state
        .watcher
        .lock()
        .map_err(|_| "文件监听锁状态异常".to_string())?;
    if trimmed.is_empty() {
        *guard = None;
        return Ok(false);
    }

    let root = Path::new(&trimmed);
    if !root.join("wpmmcc.json").is_file() {
        *guard = None;
        return Ok(false);
    }

    let suppressor = state.bus.echo_suppressor();
    let app_for_cb = app.clone();
    match ProjectWatcher::start(root, suppressor, move |rel_path| {
        let _ = app_for_cb.emit(
            "wpmmcc://bus-event",
            BusEvent {
                event: "fs.changed".to_string(),
                project_id: None,
                detail: rel_path,
            },
        );
    }) {
        Ok(w) => {
            *guard = Some(w);
            Ok(true)
        }
        Err(_) => {
            *guard = None;
            Ok(false)
        }
    }
}

fn create_specta_builder() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new().commands(collect_commands![
        get_profile_info,
        run_hardware_doctor,
        dispatch_command,
        list_run_targets,
        list_workspace_services,
        pick_directory,
        parse_deeplink_auth,
        start_preview_proxy,
        stop_preview_proxy,
        get_preview_telemetry,
        start_service_preview_proxy,
        stop_service_preview_proxy,
        get_service_preview_telemetry,
        watch_project,
        check_desktop_update
    ])
}

#[tauri::command]
#[specta::specta]
async fn check_desktop_update(app: tauri::AppHandle) -> UpdateCheckDto {
    let current_version = app.package_info().version.to_string();
    let Ok(updater) = app.updater() else {
        return UpdateCheckDto {
            current_version,
            update_available: false,
            latest_version: None,
            endpoint_configured: false,
            detail: "桌面端自动更新器未启用或签名公钥配置缺失。".to_string(),
        };
    };

    match tokio::time::timeout(std::time::Duration::from_secs(4), updater.check()).await {
        Ok(Ok(Some(update))) => UpdateCheckDto {
            current_version,
            update_available: true,
            latest_version: Some(update.version.clone()),
            endpoint_configured: true,
            detail: format!("发现可用更新 v{}（通过 Minisign 签名通道）。", update.version),
        },
        Ok(Ok(None)) => UpdateCheckDto {
            current_version,
            update_available: false,
            latest_version: None,
            endpoint_configured: true,
            detail: "当前已是最新版本。".to_string(),
        },
        Ok(Err(err)) => UpdateCheckDto {
            current_version,
            update_available: false,
            latest_version: None,
            endpoint_configured: true,
            detail: format!("离线或更新源暂不可达，已安全保留当前版本：{err}"),
        },
        Err(_) => UpdateCheckDto {
            current_version,
            update_available: false,
            latest_version: None,
            endpoint_configured: true,
            detail: "更新检查超时（4s），已安全保留当前版本。".to_string(),
        },
    }
}

/// Export TypeScript IPC client & types into `apps/desktop/src/bindings.ts`.
pub fn export_bindings_to(path: &std::path::Path) -> Result<(), String> {
    create_specta_builder()
        .export(Typescript::default(), path)
        .map_err(|e| format!("Failed to export TypeScript bindings: {e}"))
}

/// Non-GUI smoke verification used by CI installer lifecycle pipelines (`--smoke-test`).
pub fn run_smoke_test(profile: Option<&str>) -> i32 {
    let profile_cfg = ProfileConfig::resolve(profile);
    let bus = CommandBus::new(profile_cfg.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let env = rt.block_on(bus.dispatch(&CallerContext::HumanUi, None, CommandRequest::HwDoctor));
    println!(
        "{}",
        serde_json::json!({
            "ok": env.ok,
            "profile": profile_cfg.profile_name,
            "instance_id": profile_cfg.instance_id,
            "command_id": env.command_id,
            "data": env.data
        })
    );
    i32::from(!env.ok)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run(profile: Option<&str>) {
    let profile_cfg = ProfileConfig::resolve(profile);
    let _ = profile_cfg.ensure_dirs();
    let profile_info = profile_cfg.to_runtime_info();
    let bus = CommandBus::new(profile_cfg);

    let builder = create_specta_builder();

    #[cfg(debug_assertions)]
    {
        let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../src/bindings.ts");
        let _ = builder.export(Typescript::default(), out_path);
    }

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            for arg in args {
                if let Some((api_url, email, token)) = parse_deeplink_auth_url(&arg) {
                    let _ = app.emit(
                        "wpmmcc://deeplink-auth",
                        DeeplinkAuthPayload {
                            api_url,
                            email,
                            token,
                        },
                    );
                }
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .manage(AppState {
            bus,
            profile_info,
            preview: Mutex::new(BTreeMap::new()),
            watcher: StdMutex::new(None),
            daemon: StdMutex::new(None),
        })
        .invoke_handler(builder.invoke_handler())
        .setup(move |app| {
            builder.mount_events(app);
            let app_handle = app.handle().clone();
            let bus_for_task = app_handle.state::<AppState>().bus.clone();
            let mut rx = bus_for_task.subscribe();
            tauri::async_runtime::spawn(async move {
                if let Ok(handle) = bus_for_task.start_daemon()
                    && let Ok(mut guard) = app_handle.state::<AppState>().daemon.lock()
                {
                    *guard = Some(handle);
                }
                while let Ok(evt) = rx.recv().await {
                    let _ = app_handle.emit("wpmmcc://bus-event", &evt);
                }
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building wpmmcc-dev desktop application");

    app.run(|app_handle, event| {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let RunEvent::Opened { urls } = &event {
            for url in urls {
                if let Some((api_url, email, token)) = parse_deeplink_auth_url(url.as_str()) {
                    let _ = app_handle.emit(
                        "wpmmcc://deeplink-auth",
                        DeeplinkAuthPayload {
                            api_url,
                            email,
                            token,
                        },
                    );
                }
            }
        }
        if let RunEvent::Exit = event {
            if let Ok(mut guard) = app_handle.state::<AppState>().daemon.lock()
                && let Some(mut handle) = guard.take()
            {
                handle.shutdown();
            }
            let bus = app_handle.state::<AppState>().bus.clone();
            tauri::async_runtime::block_on(bus.shutdown_managed_services());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_ts_bindings() {
        let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../src/bindings.ts");
        export_bindings_to(&out_path).expect("export bindings.ts");
        assert!(out_path.is_file());
    }

    #[test]
    fn parses_valid_deeplink_auth_urls_and_rejects_malformed() {
        let valid = "wpmmcc://auth/callback?api_url=http%3A%2F%2F127.0.0.1%3A8787&email=dev%2B1%40example.com&token=wpt_abc123";
        let (api, mail, tok) = parse_deeplink_auth_url(valid).unwrap();
        assert_eq!(api, "http://127.0.0.1:8787");
        assert_eq!(mail, "dev+1@example.com");
        assert_eq!(tok, "wpt_abc123");

        let dev_scheme = "wpmmcc-dev://auth/callback?email=dev%40example.com&token=wpt_xyz";
        let (api2, mail2, tok2) = parse_deeplink_auth_url(dev_scheme).unwrap();
        assert_eq!(api2, "http://127.0.0.1:8787");
        assert_eq!(mail2, "dev@example.com");
        assert_eq!(tok2, "wpt_xyz");

        assert!(parse_deeplink_auth_url("https://example.com/auth").is_none());
        assert!(parse_deeplink_auth_url("wpmmcc://auth/callback?email=a@b.com").is_none());
    }

    #[test]
    fn updater_config_contains_valid_minisign_pubkey_and_endpoint() {
        let cfg_raw = include_str!("../tauri.conf.json");
        let cfg: serde_json::Value = serde_json::from_str(cfg_raw).unwrap();
        let pubkey = cfg["plugins"]["updater"]["pubkey"].as_str().unwrap();
        assert!(!pubkey.is_empty());
        let endpoints = cfg["plugins"]["updater"]["endpoints"].as_array().unwrap();
        assert!(!endpoints.is_empty());
        assert!(endpoints[0].as_str().unwrap().starts_with("https://"));
        assert_eq!(cfg["bundle"]["createUpdaterArtifacts"], true);
    }
}
