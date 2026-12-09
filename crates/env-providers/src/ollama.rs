use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;

use super::{
    EnvContext, EnvError, EnvironmentProvider, ExecResult, ProcessManager, ProviderStatus,
    ServiceHealth, ServiceSpec, detect_binary, quote_executable_for_shell, read_pid_record,
    run_shell_in_service, service_scoped_context, verify_pid_matches_record,
};

#[derive(Default)]
pub struct OllamaProvider {
    pub(crate) pm: Arc<ProcessManager>,
}

fn leased_port(ctx: &EnvContext, spec: &ServiceSpec) -> Result<u16, EnvError> {
    ctx.allocated_ports
        .get(&spec.id)
        .copied()
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0)
        .ok_or_else(|| EnvError::Unavailable("Ollama 需要此项目专用的端口租约".into()))
}

fn managed_listener(root: &Path, id: &str, port: u16) -> bool {
    read_pid_record(root, id)
        .is_some_and(|rec| rec.port == Some(u32::from(port)) && verify_pid_matches_record(&rec))
}

fn private_model_home(project: &Path, service: &str) -> Result<PathBuf, EnvError> {
    if service.is_empty()
        || !service
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(EnvError::Recipe("Ollama 服务 ID 不可用于本地目录".into()));
    }
    let mut path = fs::canonicalize(project)?;
    for component in [".wpmmcc-dev", "artifacts", "ollama", service] {
        path.push(component);
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
        if !fs::symlink_metadata(&path)?.file_type().is_dir() {
            return Err(EnvError::Unavailable(
                "Ollama 数据目录不能使用符号链接".into(),
            ));
        }
    }
    Ok(path)
}

fn isolated_context(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    port: u16,
) -> Result<EnvContext, EnvError> {
    let home = private_model_home(&ctx.project_root, &spec.id)?;
    let models = home.join("models");
    for path in [home.join(".ollama"), models.clone()] {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(EnvError::Unavailable(
                    "Ollama 数据目录不能使用符号链接".into(),
                ));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    let mut scoped = service_scoped_context(ctx, spec);
    scoped.scoped_env.extend([
        ("OLLAMA_HOST".into(), format!("127.0.0.1:{port}")),
        ("HOME".into(), home.to_string_lossy().into_owned()),
        ("USERPROFILE".into(), home.to_string_lossy().into_owned()),
        (
            "OLLAMA_MODELS".into(),
            models.to_string_lossy().into_owned(),
        ),
        ("OLLAMA_NO_CLOUD".into(), "1".into()),
        ("OLLAMA_MAX_LOADED_MODELS".into(), "1".into()),
        ("OLLAMA_NUM_PARALLEL".into(), "1".into()),
        ("OLLAMA_KEEP_ALIVE".into(), "60s".into()),
    ]);
    Ok(scoped)
}

async fn pull_single_ollama_model(
    client: &reqwest::Client,
    base: &str,
    candidate: &str,
) -> Result<(), EnvError> {
    let resp = client
        .post(format!("{base}/api/pull"))
        .timeout(Duration::from_secs(240))
        .json(&serde_json::json!({ "model": candidate, "stream": false }))
        .send()
        .await
        .map_err(|e| EnvError::Exec(format!("Ollama 拉取模型失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(EnvError::Exec(format!(
            "Ollama 拉取模型返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    let result: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| EnvError::Exec("无法确认 Ollama 模型拉取结果".into()))?;
    if result.get("status").and_then(|value| value.as_str()) != Some("success") {
        return Err(EnvError::Exec("Ollama 未确认模型拉取成功".into()));
    }
    Ok(())
}

fn local_client(timeout: Duration) -> Result<reqwest::Client, EnvError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| EnvError::Exec(e.to_string()))
}

#[async_trait]
impl EnvironmentProvider for OllamaProvider {
    fn id(&self) -> &'static str {
        "ollama"
    }

    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        detect_binary("ollama", ctx)
    }

    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        let port = leased_port(ctx, spec)?;
        let base = format!("http://127.0.0.1:{port}");
        let client = local_client(Duration::from_secs(30))?;
        let tags_url = format!("{base}/api/tags");
        if !managed_listener(&ctx.project_root, &spec.id, port) {
            TcpListener::bind(("127.0.0.1", port)).map_err(|err| {
                EnvError::Unavailable(format!(
                    "Ollama 无法绑定 127.0.0.1:{port}；不会接管现有服务：{err}"
                ))
            })?;
            let binary = self.detect(ctx).await;
            if !binary.available {
                return Err(EnvError::RuntimeMissing("未找到 Ollama 安装".into()));
            }
            if spec
                .start_cmd
                .as_deref()
                .is_some_and(|cmd| !matches!(cmd.trim(), "" | "ollama serve"))
            {
                return Err(EnvError::Recipe(
                    "Ollama provider 只接受 ollama serve，以确保端口和模型目录隔离".into(),
                ));
            }
            let env = isolated_context(ctx, spec, port)?;
            let quoted = quote_executable_for_shell(Path::new(&binary.detail), cfg!(windows));
            self.pm
                .spawn_service(
                    &env,
                    spec,
                    &format!("{quoted} serve"),
                    Some(u32::from(port)),
                )
                .await?;
        }
        let mut response = None;
        // Cold `ollama serve` / mock interpreters on macOS Intel runners can exceed 10s.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            if managed_listener(&ctx.project_root, &spec.id, port)
                && let Ok(resp) = client
                    .get(&tags_url)
                    .timeout(Duration::from_secs(1))
                    .send()
                    .await
            {
                response = Some(resp);
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let response = response.ok_or_else(|| {
            let pid_alive = managed_listener(&ctx.project_root, &spec.id, port);
            let log_excerpt = super::process_mgr::read_service_logs(&ctx.project_root, &spec.id)
                .excerpt
                .trim()
                .to_string();
            let detail = if log_excerpt.is_empty() {
                format!("managed_listener={pid_alive}")
            } else {
                format!("managed_listener={pid_alive}; log={log_excerpt}")
            };
            EnvError::Unavailable(format!(
                "无法确认项目的 Ollama 进程已在 {base} 就绪 ({detail})"
            ))
        })?;
        if !response.status().is_success() {
            return Err(EnvError::Exec(format!(
                "Ollama 模型列表返回 HTTP {}",
                response.status().as_u16()
            )));
        }
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| EnvError::Exec(format!("无法解析项目 Ollama 的模型列表: {e}")))?;
        let models = body
            .get("models")
            .and_then(|m| m.as_array())
            .ok_or_else(|| EnvError::Exec("Ollama 返回的模型列表不完整".into()))?;
        let mut available: std::collections::BTreeSet<String> = models
            .iter()
            .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(str::to_string))
            .collect();
        for model in spec
            .models
            .iter()
            .map(|m| m.trim())
            .filter(|m| !m.is_empty())
        {
            let canonical = if model.contains(':') {
                model.to_string()
            } else {
                format!("{model}:latest")
            };
            if available.contains(model) || available.contains(&canonical) {
                continue;
            }
            if !managed_listener(&ctx.project_root, &spec.id, port) {
                return Err(EnvError::Unavailable(
                    "项目的 Ollama 进程已退出，不会向其他服务发出拉取请求".into(),
                ));
            }
            let preset = ctx
                .scoped_env
                .get("WPMMCC_MIRROR_PRESET")
                .map(String::as_str)
                .unwrap_or("auto");
            let override_path = ctx
                .scoped_env
                .get("WPMMCC_MIRRORS_MANIFEST_PATH")
                .map(Path::new);
            let cn_alias =
                wpmmcc_runtime_mgr::smart_resolve_ollama_cn_pull_model(model, preset, override_path)
                    .await;

            if let Some(ref alias_ref) = cn_alias {
                if pull_single_ollama_model(&client, &base, alias_ref)
                    .await
                    .is_ok()
                {
                    let _ = client
                        .post(format!("{base}/api/copy"))
                        .timeout(Duration::from_secs(30))
                        .json(&serde_json::json!({
                            "source": alias_ref,
                            "destination": canonical,
                        }))
                        .send()
                        .await;
                } else {
                    pull_single_ollama_model(&client, &base, model).await?;
                }
            } else {
                pull_single_ollama_model(&client, &base, model).await?;
            }
            available.insert(canonical);
        }
        Ok(format!("项目 Ollama `{}` 就绪 ({base})", spec.id))
    }

    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        if self.pm.stop_service(&ctx.project_root, &spec.id).await? {
            Ok(format!("Ollama 托管进程 `{}` 已停止", spec.id))
        } else {
            Ok(format!("没有运行中的 Ollama 托管进程 `{}`", spec.id))
        }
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
        let port = leased_port(ctx, spec).ok();
        let (healthy, detail) = if let Some(port) = port
            && managed_listener(&ctx.project_root, &spec.id, port)
        {
            match local_client(Duration::from_millis(1500)) {
                Ok(client) => match client
                    .get(format!("http://127.0.0.1:{port}/api/tags"))
                    .send()
                    .await
                {
                    Ok(resp) => (
                        resp.status().is_success(),
                        format!("HTTP {}", resp.status().as_u16()),
                    ),
                    Err(_) => (false, "本项目的 Ollama API 尚未就绪".into()),
                },
                Err(err) => (false, err.to_string()),
            }
        } else {
            (false, "未找到此项目的 Ollama 托管进程".to_string())
        };
        ServiceHealth {
            service_id: spec.id.clone(),
            provider: self.id().to_string(),
            healthy,
            detail,
            port: port.map(u32::from),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn fixture() -> (ServiceSpec, PathBuf) {
        let root = std::env::temp_dir().join(format!("wpmmcc-ollama-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let recipe = crate::parse_and_validate_workspace_recipe(
            r#"schema_version = "1.0"
profile = "ai-llm"
[[services]]
id = "llm"
label = "Local model"
provider = "ollama"
models = ["fixture-model"]
"#,
        )
        .unwrap();
        (recipe.services.into_iter().next().unwrap(), root)
    }

    fn context(root: PathBuf, port: u16) -> EnvContext {
        EnvContext {
            project_id: root.file_name().unwrap().to_string_lossy().into_owned(),
            project_root: root,
            allocated_ports: BTreeMap::from([("llm".into(), u32::from(port))]),
            explicit_env_keys: BTreeSet::new(),
            scoped_env: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn does_not_adopt_an_unrelated_listener() {
        let (spec, root) = fixture();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let ctx = context(root.clone(), listener.local_addr().unwrap().port());
        let provider = OllamaProvider::default();
        assert!(!provider.health(&ctx, &spec).await.healthy);
        assert!(matches!(
            provider.up(&ctx, &spec).await,
            Err(EnvError::Unavailable(_))
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    async fn up_with_fresh_port_on_collision(
        provider: &OllamaProvider,
        spec: &ServiceSpec,
        ctx: &mut EnvContext,
    ) -> Result<String, EnvError> {
        for _ in 0..8 {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            ctx.allocated_ports.insert("llm".into(), u32::from(port));
            drop(listener);
            match provider.up(ctx, spec).await {
                Err(EnvError::Unavailable(message)) if message.contains("Address already in use") => {}
                result => return result,
            }
        }
        panic!("could not obtain a free Ollama test port after 8 attempts")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn project_model_servers_have_separate_ports_and_stores() {
        use std::os::unix::fs::PermissionsExt;

        let (spec, root) = fixture();
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        let executable = bin.join("ollama");
        fs::write(
            &executable,
            r#"#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, HTTPServer
import json, os, socketserver
from pathlib import Path
models = Path(os.environ["OLLAMA_MODELS"])
assert os.environ["OLLAMA_NO_CLOUD"] == "1"
assert os.environ["OLLAMA_MAX_LOADED_MODELS"] == "1"
models.mkdir(parents=True, exist_ok=True)
marker = models / "fixture"
class LocalHttpServer(HTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = self.server_address[0]
        self.server_port = self.server_address[1]
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply({"models": [{"name": marker.read_text()}] if marker.exists() else []})
    def do_POST(self):
        args = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        marker.write_text(args["model"] + ":latest")
        self.reply({"status": "success"})
    def reply(self, body):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())
    def log_message(self, format, *args):
        pass
host, _, port = os.environ["OLLAMA_HOST"].rpartition(":")
LocalHttpServer((host, int(port)), Handler).serve_forever()
"#,
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let mut envs = Vec::new();
        for name in ["a", "b"] {
            let path = root.join(name);
            fs::create_dir(&path).unwrap();
            let mut ctx = context(path, 0);
            let mut path: Vec<_> =
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
            path.insert(0, bin.clone());
            ctx.scoped_env.insert(
                "PATH".into(),
                std::env::join_paths(path)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
            ctx.scoped_env
                .insert("OLLAMA_HOST".into(), "127.0.0.1:11434".into());
            ctx.scoped_env.insert(
                "OLLAMA_MODELS".into(),
                root.join("shared").to_string_lossy().into_owned(),
            );
            envs.push(ctx);
        }
        let provider = OllamaProvider::default();
        let a = up_with_fresh_port_on_collision(&provider, &spec, &mut envs[0]).await;
        let b = up_with_fresh_port_on_collision(&provider, &spec, &mut envs[1]).await;
        let a_health = provider.health(&envs[0], &spec).await;
        let b_health = provider.health(&envs[1], &spec).await;
        provider.down(&envs[0], &spec).await.unwrap();
        let a_stopped = provider.health(&envs[0], &spec).await;
        let b_still_live = provider.health(&envs[1], &spec).await;
        provider.down(&envs[1], &spec).await.unwrap();
        a.unwrap();
        b.unwrap();
        assert!(a_health.healthy && b_health.healthy && !a_stopped.healthy && b_still_live.healthy);
        assert!(!root.join("shared").exists());
        for ctx in &envs {
            let marker = ctx
                .project_root
                .join(".wpmmcc-dev/artifacts/ollama/llm/models/fixture");
            assert_eq!(fs::read_to_string(marker).unwrap(), "fixture-model:latest");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn china_mainland_preset_rewrites_curated_ollama_pull_to_modelscope_and_aliases_canonical() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("wpmmcc-ollama-cn-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let recipe = crate::parse_and_validate_workspace_recipe(
            r#"schema_version = "1.0"
profile = "ai-llm"
[[services]]
id = "llm"
label = "Local Qwen CN"
provider = "ollama"
models = ["qwen2.5:7b-instruct-q4_K_M"]
"#,
        )
        .unwrap();
        let spec = recipe.services.into_iter().next().unwrap();

        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        let executable = bin.join("ollama");
        fs::write(
            &executable,
            r#"#!/usr/bin/env python3
from http.server import BaseHTTPRequestHandler, HTTPServer
import json, os, socketserver
from pathlib import Path
models_dir = Path(os.environ["OLLAMA_MODELS"])
models_dir.mkdir(parents=True, exist_ok=True)
# Match project_model_servers fixture: reuse + explicit bind so macOS CI
# does not lose the probe TcpListener's TIME_WAIT race.
class LocalHttpServer(HTTPServer):
    allow_reuse_address = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = self.server_address[0]
        self.server_port = self.server_address[1]
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply({"models": []})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = json.loads(raw or b"{}")
        if self.path == "/api/pull":
            (models_dir / "pulled.txt").write_text(body["model"])
            self.reply({"status": "success"})
        elif self.path == "/api/copy":
            (models_dir / "copied.json").write_text(json.dumps(body))
            self.reply({"status": "success"})
        else:
            self.send_response(404)
            self.end_headers()
    def reply(self, body):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())
    def log_message(self, format, *args):
        pass
host, _, port = os.environ["OLLAMA_HOST"].rpartition(":")
LocalHttpServer((host, int(port)), Handler).serve_forever()
"#,
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();

        let proj = root.join("proj");
        fs::create_dir(&proj).unwrap();
        let mut ctx = context(proj.clone(), 0);
        let mut path_list: Vec<_> =
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
        path_list.insert(0, bin.clone());
        ctx.scoped_env.insert(
            "PATH".into(),
            std::env::join_paths(path_list)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
        ctx.scoped_env
            .insert("WPMMCC_MIRROR_PRESET".into(), "china_mainland".into());

        let provider = OllamaProvider::default();
        up_with_fresh_port_on_collision(&provider, &spec, &mut ctx)
            .await
            .expect("china_mainland ollama mock should become ready");
        provider.down(&ctx, &spec).await.unwrap();

        let pulled = fs::read_to_string(
            proj.join(".wpmmcc-dev/artifacts/ollama/llm/models/pulled.txt"),
        )
        .unwrap();
        assert_eq!(pulled, "modelscope.cn/Qwen/Qwen2.5-7B-Instruct-GGUF:Q4_K_M");
        let copied: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(proj.join(".wpmmcc-dev/artifacts/ollama/llm/models/copied.json"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(copied["source"], "modelscope.cn/Qwen/Qwen2.5-7B-Instruct-GGUF:Q4_K_M");
        assert_eq!(copied["destination"], "qwen2.5:7b-instruct-q4_K_M");

        let _ = fs::remove_dir_all(root);
    }
}
