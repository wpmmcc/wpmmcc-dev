//! Native bare-metal OS service supervisor unit generators & Caddy reverse-proxy config (`ARCH-18` · W11-05).
//! Covers Linux `systemd`, macOS `launchd`, Windows `WinSW` (MIT), and `Caddy` (Apache-2.0) auto-HTTPS.

use std::collections::BTreeMap;

/// Specification for rendering an OS-native supervised background service.
#[derive(Debug, Clone)]
pub struct NativeServiceUnitSpec<'a> {
    pub unit_name: &'a str,
    pub display_name: &'a str,
    pub workdir: &'a str,
    pub executable: &'a str,
    pub args: &'a [&'a str],
    pub env_file_path: &'a str,
    pub log_dir: &'a str,
    pub extra_env: &'a BTreeMap<String, String>,
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render hardened Linux systemd unit file (`/etc/systemd/system/<unit_name>.service` or user unit).
pub fn render_systemd_service(spec: &NativeServiceUnitSpec<'_>) -> String {
    let mut env_lines = String::new();
    for (k, v) in spec.extra_env {
        let clean_v = v.replace(['\r', '\n'], "");
        env_lines.push_str(&format!("Environment=\"{k}={clean_v}\"\n"));
    }
    let arg_str = if spec.args.is_empty() {
        String::new()
    } else {
        format!(" {}", spec.args.join(" "))
    };
    format!(
        "[Unit]\n\
         Description=wpmmcc managed service: {desc}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory={wd}\n\
         ExecStart={exe}{arg_str}\n\
         EnvironmentFile=-{env_file}\n\
         {env_lines}\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=full\n\
         StandardOutput=journal\n\
         StandardError=journal\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        desc = spec.display_name,
        wd = spec.workdir,
        exe = spec.executable,
        env_file = spec.env_file_path,
    )
}

/// Render macOS `launchd` agent plist (`~/Library/LaunchAgents/<unit_name>.plist`).
/// Ideal for Apple Silicon Mac Studio / Mac mini running Metal-accelerated native AI inference.
pub fn render_launchd_plist(spec: &NativeServiceUnitSpec<'_>) -> String {
    let mut args_xml = format!("      <string>{}</string>\n", xml_escape(spec.executable));
    for a in spec.args {
        args_xml.push_str(&format!("      <string>{}</string>\n", xml_escape(a)));
    }
    let mut env_xml = String::new();
    if !spec.extra_env.is_empty() {
        env_xml.push_str("    <key>EnvironmentVariables</key>\n    <dict>\n");
        for (k, v) in spec.extra_env {
            env_xml.push_str(&format!(
                "      <key>{}</key>\n      <string>{}</string>\n",
                xml_escape(k),
                xml_escape(v)
            ));
        }
        env_xml.push_str("    </dict>\n");
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
             <key>Label</key>\n\
             <string>{label}</string>\n\
             <key>WorkingDirectory</key>\n\
             <string>{wd}</string>\n\
             <key>ProgramArguments</key>\n\
             <array>\n\
         {args_xml}\
             </array>\n\
         {env_xml}\
             <key>RunAtLoad</key>\n\
             <true/>\n\
             <key>KeepAlive</key>\n\
             <true/>\n\
             <key>StandardOutPath</key>\n\
             <string>{log_dir}/{label}.out.log</string>\n\
             <key>StandardErrorPath</key>\n\
             <string>{log_dir}/{label}.err.log</string>\n\
         </dict>\n\
         </plist>\n",
        label = xml_escape(spec.unit_name),
        wd = xml_escape(spec.workdir),
        log_dir = xml_escape(spec.log_dir),
    )
}

/// Render Windows WinSW (`MIT`) service descriptor XML (`<unit_name>.xml`) with rolling size logs.
pub fn render_winsw_xml(spec: &NativeServiceUnitSpec<'_>) -> String {
    let mut env_xml = String::new();
    for (k, v) in spec.extra_env {
        env_xml.push_str(&format!(
            "  <env name=\"{}\" value=\"{}\" />\n",
            xml_escape(k),
            xml_escape(v)
        ));
    }
    let joined_args = spec.args.join(" ");
    format!(
        "<service>\n\
         \x20 <id>{id}</id>\n\
         \x20 <name>{name}</name>\n\
         \x20 <description>wpmmcc-managed native runtime service</description>\n\
         \x20 <workingdirectory>{wd}</workingdirectory>\n\
         \x20 <executable>{exe}</executable>\n\
         \x20 <arguments>{args}</arguments>\n\
         {env_xml}\
         \x20 <logpath>{log_dir}</logpath>\n\
         \x20 <log mode=\"roll-by-size\">\n\
         \x20   <sizeThreshold>10240</sizeThreshold>\n\
         \x20   <keepFiles>8</keepFiles>\n\
         \x20 </log>\n\
         \x20 <onfailure action=\"restart\" delay=\"5 sec\" />\n\
         </service>\n",
        id = xml_escape(spec.unit_name),
        name = xml_escape(spec.display_name),
        wd = xml_escape(spec.workdir),
        exe = xml_escape(spec.executable),
        args = xml_escape(&joined_args),
        log_dir = xml_escape(spec.log_dir),
    )
}

/// Render Caddy (`Apache-2.0`) Caddyfile reverse proxy block with automatic HTTPS or multi-upstream LB.
pub fn render_caddyfile(
    domain: &str,
    tls_mode: &str,
    upstreams: &[String],
    health_path: &str,
) -> String {
    let clean_domain = domain.trim();
    let tls_directive = match tls_mode.trim().to_ascii_lowercase().as_str() {
        "local_internal" | "internal" => "    tls internal\n",
        "none" | "http_only" => "",
        _ => "", // Caddy handles Let's Encrypt/ZeroSSL automatically for real domain names
    };
    let site_addr = if tls_mode == "none" || tls_mode == "http_only" {
        format!("http://{clean_domain}")
    } else {
        clean_domain.to_string()
    };
    let targets = if upstreams.is_empty() {
        "127.0.0.1:8080".to_string()
    } else {
        upstreams.join(" ")
    };
    let lb_health = if upstreams.len() > 1 {
        format!("        lb_policy least_conn\n        health_uri {health_path}\n        health_interval 5s\n")
    } else {
        String::new()
    };
    format!(
        "{site_addr} {{\n\
         {tls_directive}\
             encode gzip zstd\n\
             reverse_proxy {targets} {{\n\
         {lb_health}\
                 header_up X-Real-IP {{remote_host}}\n\
                 header_up X-Forwarded-Proto {{scheme}}\n\
             }}\n\
         }}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_three_os_native_supervisors_and_caddy_lb() {
        let mut extra = BTreeMap::new();
        extra.insert("PORT".into(), "8080".into());
        let args = ["run", "--host", "127.0.0.1"];
        let spec = NativeServiceUnitSpec {
            unit_name: "wpmmcc-demo-api",
            display_name: "Demo API",
            workdir: "/opt/wpmmcc/apps/demo/current",
            executable: "/opt/wpmmcc/apps/demo/runtimes/bin/uv",
            args: &args,
            env_file_path: "/opt/wpmmcc/apps/demo/shared/.env",
            log_dir: "/opt/wpmmcc/apps/demo/shared/logs",
            extra_env: &extra,
        };

        let sd = render_systemd_service(&spec);
        assert!(sd.contains("NoNewPrivileges=yes"));
        assert!(sd.contains("ExecStart=/opt/wpmmcc/apps/demo/runtimes/bin/uv run --host 127.0.0.1"));

        let pl = render_launchd_plist(&spec);
        assert!(pl.contains("<string>wpmmcc-demo-api</string>"));
        assert!(pl.contains("<key>KeepAlive</key>"));

        let ws = render_winsw_xml(&spec);
        assert!(ws.contains("<id>wpmmcc-demo-api</id>"));
        assert!(ws.contains("roll-by-size"));

        let cf = render_caddyfile(
            "api.example.com",
            "caddy_auto",
            &["10.0.0.11:8080".into(), "10.0.0.12:8080".into()],
            "/health",
        );
        assert!(cf.contains("reverse_proxy 10.0.0.11:8080 10.0.0.12:8080"));
        assert!(cf.contains("health_uri /health"));
    }
}
