#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process;

fn main() {
    #[cfg(target_os = "linux")]
    if should_reexec_with_dmabuf_disabled() {
        reexec_without_dmabuf();
    }

    let args: Vec<String> = std::env::args().collect();
    let profile = parse_arg_value(&args, "--profile");
    let smoke_test = args.iter().any(|a| a == "--smoke-test");
    let ui_bridge = parse_arg_value(&args, "--ui-bridge");
    let ui_e2e_requested = parse_arg_value(&args, "--ui-e2e");

    // Fail closed: a release binary without `ui-e2e` used to ignore `--ui-e2e` and
    // open a normal GUI forever (native-window e2e hang / GAP-FLOW-02).
    #[cfg(not(any(test, debug_assertions, feature = "ui-e2e")))]
    if ui_e2e_requested.is_some() {
        eprintln!(
            "error: this wpmmcc-desktop build does not include the `ui-e2e` feature; \
             rebuild with `--features ui-e2e` (or use a debug build) to run --ui-e2e"
        );
        process::exit(2);
    }

    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    let ui_e2e = ui_e2e_requested;
    #[cfg(not(any(test, debug_assertions, feature = "ui-e2e")))]
    let ui_e2e: Option<String> = None;

    if smoke_test {
        let code = wpmmcc_desktop_lib::run_smoke_test(profile.as_deref());
        process::exit(code);
    }

    if let Some(listen_addr) = ui_bridge {
        let code = wpmmcc_desktop_lib::run_ui_bridge(profile.as_deref(), &listen_addr);
        process::exit(code);
    }

    wpmmcc_desktop_lib::run_with_options(profile.as_deref(), ui_e2e.as_deref());
}

fn parse_arg_value(args: &[String], flag: &str) -> Option<String> {
    for (idx, arg) in args.iter().enumerate() {
        if arg == flag {
            return args.get(idx + 1).cloned();
        }
        if let Some(val) = arg.strip_prefix(&format!("{flag}=")) {
            return Some(val.to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn should_reexec_with_dmabuf_disabled() -> bool {
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_some()
        || std::env::var_os("WPMMCC_WEBKIT_GUARD").is_some()
    {
        return false;
    }
    let is_wayland = std::env::var("XDG_SESSION_TYPE")
        .map(|v| v.eq_ignore_ascii_case("wayland"))
        .unwrap_or(false)
        || std::env::var_os("WAYLAND_DISPLAY").is_some();
    let has_nvidia = std::path::Path::new("/dev/nvidia0").exists()
        || std::path::Path::new("/proc/driver/nvidia/version").exists();
    is_wayland || has_nvidia
}

#[cfg(target_os = "linux")]
fn reexec_without_dmabuf() {
    if let Ok(exe) = std::env::current_exe() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if let Ok(status) = std::process::Command::new(exe)
            .args(args)
            .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
            .env("WPMMCC_WEBKIT_GUARD", "1")
            .status()
        {
            process::exit(status.code().unwrap_or(0));
        }
    }
}
