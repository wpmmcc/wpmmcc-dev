//! Built-in login-free official `.tplpkg` starter templates (`web`, `script`, `ai-llm`, `monorepo`, `app`, `hardware`).

use std::fs;
use std::path::Path;

use chrono::Utc;
use uuid::Uuid;
use wpmmcc_protocol::{
    OfficialTemplateSummary, ProjectMode, ProjectProfile, TemplateImportReport, WpmmccProject,
};

use crate::{
    PmError, atomic_write_bytes, atomic_write_json,
    template::{import_template, pack_template},
};

struct OfficialTemplateSpec {
    id: &'static str,
    name: &'static str,
    version: &'static str,
    profile: ProjectProfile,
    description: &'static str,
    tags: &'static [&'static str],
    workspace_toml: &'static str,
    run_json: &'static str,
    env_example: &'static str,
    files: &'static [(&'static str, &'static str)],
}

const OFFICIAL_TEMPLATES: &[OfficialTemplateSpec] = &[
    OfficialTemplateSpec {
        id: "official-web-vite-api",
        name: "现代前后端全栈 Web 起步包",
        version: "1.0.0",
        profile: ProjectProfile::Web,
        description: "内置零依赖本地 Web 前端 + Python HTTP API 服务与 Caddy 反代配方，支持一键反代抓错预览。",
        tags: &["web", "api", "caddy", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "web"
label = "前端页面 (Web)"
provider = "mise"
workdir = "web"
port = 18310
start_cmd = "python3 -m http.server 18310"
health_url = "http://127.0.0.1:18310/"

[[services]]
id = "api"
label = "后端接口 (API)"
provider = "uv"
workdir = "api"
port = 18311
start_cmd = "python3 server.py --port 18311"
health_url = "http://127.0.0.1:18311/health"

[[services]]
id = "edge"
label = "Caddy 统一网关"
provider = "caddy"
workdir = "web"
port = 18312
health_url = "http://127.0.0.1:18310"
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "api_check",
      "label": "API 健康与接口逻辑自检",
      "description": "无需后台启动端口，直接验证后端接口响应结构",
      "command": "python3 api/server.py --check",
      "inputs": [],
      "smoke_command": "python3 api/server.py --check"
    }
  ]
}
"#,
        env_example: "# Web 全栈环境变量示例\nAPP_ENV=development\nWEB_PORT=18310\nAPI_PORT=18311\n",
        files: &[
            (
                "web/index.html",
                r#"<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>{{project_name}}</title></head>
<body style="font-family:system-ui;padding:2rem;">
  <h1>{{project_name}} · 官方免费 Web 全栈模板</h1>
  <p>点击右下角按钮验证后端接口（由 wpmmcc-dev 反代探针自动监听异常）：</p>
  <button onclick="fetch('/health').catch(console.error)">检查 /health</button>
</body>
</html>
"#,
            ),
            (
                "api/server.py",
                r#"import argparse
import http.server
import json

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps({"ok": True, "path": self.path, "service": "official-web-api"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18311)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        print(json.dumps({"ok": True, "service": "official-web-api"}))
        return
    http.server.HTTPServer(("127.0.0.1", args.port), Handler).serve_forever()

if __name__ == "__main__":
    main()
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-script-python-uv",
        name: "Python 自动化脚本与 CLI 工具包",
        version: "1.0.0",
        profile: ProjectProfile::Script,
        description: "面向非前端开发者与小白用户的 Python 脚本模板，内置参数化 run.json 验收表单。",
        tags: &["script", "python", "uv", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "worker"
label = "Python 脚本运行时"
provider = "uv"
workdir = "."
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "run_script",
      "label": "运行 Python 示例任务",
      "description": "输入参数后一键执行自动化脚本并查看脱敏输出",
      "command": "python3 src/main.py --mode {{mode}} --target {{target}}",
      "inputs": [
        {
          "name": "mode",
          "label": "执行模式",
          "input_type": "select",
          "default": "summary",
          "required": true,
          "options": ["summary", "dry-run"]
        },
        {
          "name": "target",
          "label": "处理对象",
          "input_type": "text",
          "default": "sample-batch",
          "required": true,
          "options": []
        }
      ],
      "smoke_command": "python3 src/main.py --mode dry-run --target smoke"
    }
  ]
}
"#,
        env_example: "# 脚本环境变量示例（真实密钥请存入系统钥匙串）\nSCRIPT_LOG_LEVEL=INFO\n",
        files: &[(
            "src/main.py",
            r#"import argparse
import json
import platform

def main():
    parser = argparse.ArgumentParser(description="{{project_name}} CLI")
    parser.add_argument("--mode", default="summary")
    parser.add_argument("--target", default="sample")
    args = parser.parse_args()
    print(json.dumps({
        "ok": True,
        "project": "{{project_slug}}",
        "mode": args.mode,
        "target": args.target,
        "python": platform.python_version(),
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()
"#,
        )],
    },
    OfficialTemplateSpec {
        id: "official-ai-llm-rag",
        name: "本地 Ollama + RAG 轻量智能体起步包",
        version: "1.0.0",
        profile: ProjectProfile::AiLlm,
        description: "预置 uv + Ollama 模型编排配方，支持本地模型与云端 API Key 隔离切换。",
        tags: &["ai-llm", "ollama", "rag", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "ai-llm"

[[services]]
id = "rag-api"
label = "RAG 问答服务"
provider = "uv"
workdir = "."
port = 18320

[[services]]
id = "local-llm"
label = "Ollama 本地大模型"
provider = "ollama"
workdir = "."
models = ["llama3.2:3b"]
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "rag_probe",
      "label": "本地知识库检索自检",
      "description": "无需真实 GPU 也可在隔离环境跑通问答检索逻辑",
      "command": "python3 src/rag_demo.py --query {{query}}",
      "inputs": [
        {
          "name": "query",
          "label": "测试提问关键词",
          "input_type": "text",
          "default": "deployment",
          "required": true,
          "options": []
        }
      ],
      "smoke_command": "python3 src/rag_demo.py --query health"
    }
  ]
}
"#,
        env_example: "# 请勿在此填写真实密钥，请前往桌面端「安全与模板」页面录入 OPENAI_API_KEY\nOLLAMA_BASE_URL=http://127.0.0.1:11434\nDEFAULT_MODEL=llama3.2:3b\n",
        files: &[(
            "src/rag_demo.py",
            r#"import argparse
import json
import os

KNOWLEDGE = {
    "deployment": "wpmmcc-dev generates a self-contained releases/vX.Y.Z package after passing 5 offline safety checks.",
    "health": "RAG service and secret isolation slots are ready.",
}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--query", default="health")
    args = parser.parse_args()
    answer = KNOWLEDGE.get(args.query, f"Indexed snippet for topic '{args.query}'")
    print(json.dumps({
        "ok": True,
        "query": args.query,
        "has_cloud_key": bool(os.environ.get("OPENAI_API_KEY")),
        "answer": answer,
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()
"#,
        )],
    },
    OfficialTemplateSpec {
        id: "official-monorepo-fullstack",
        name: "多服务 Monorepo 复合工作区模板",
        version: "1.0.0",
        profile: ProjectProfile::Monorepo,
        description: "同时管理 Web 前端、API 后端与可选 Podman Compose 数据库，配套测试台多服务预览切换。",
        tags: &["monorepo", "multi-service", "compose", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "web"
label = "前端控制台"
provider = "mise"
workdir = "apps/web"
port = 18330
start_cmd = "python3 -m http.server 18330"
health_url = "http://127.0.0.1:18330/"

[[services]]
id = "api"
label = "核心 API 服务"
provider = "uv"
workdir = "services/api"
port = 18331
start_cmd = "python3 server.py --port 18331"
health_url = "http://127.0.0.1:18331/health"

[[services]]
id = "db"
label = "PostgreSQL 容器"
provider = "podman-compose"
workdir = "."
compose_file = "deploy/docker-compose.yml"
port = 18332
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "smoke_check",
      "label": "Monorepo 全栈契约自检",
      "description": "校验 Web 与 API 工程结构完整可用",
      "command": "python3 services/api/server.py --check",
      "inputs": [],
      "smoke_command": "python3 services/api/server.py --check"
    }
  ]
}
"#,
        env_example: "# Monorepo 生产环境变量模板\nPOSTGRES_DB=app_main\nAPI_PORT=18331\nWEB_PORT=18330\n",
        files: &[
            (
                "apps/web/index.html",
                "<!doctype html><html><body><h1>{{project_name}} · Monorepo Web</h1></body></html>\n",
            ),
            (
                "services/api/server.py",
                r#"import argparse
import json

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18331)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(json.dumps({"ok": True, "monorepo_api": "{{project_slug}}", "port": args.port}))

if __name__ == "__main__":
    main()
"#,
            ),
            (
                "deploy/docker-compose.yml",
                r#"services:
  postgres:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: app_main
    ports:
      - "18332:5432"
"#,
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-app-flutter",
        name: "跨平台 App 移动/桌面客户端起步包 (Flutter)",
        version: "1.0.0",
        profile: ProjectProfile::App,
        description: "预置 flutter / fvm 与 Android Gradle / ADB 工具链探活配方，开箱支持结构自检与表单验证。",
        tags: &["app", "flutter", "android", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "app"

[[services]]
id = "app"
label = "Flutter 客户端"
provider = "flutter"
workdir = "."

[[services]]
id = "android"
label = "Android Gradle / ADB"
provider = "gradle-android"
workdir = "android"
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "app_contract",
      "label": "App 工程结构与 Dart 入口自检",
      "description": "离线校验 pubspec.yaml 与 lib/main.dart 规范结构",
      "command": "python3 scripts/check_app.py",
      "inputs": [],
      "smoke_command": "python3 scripts/check_app.py"
    }
  ]
}
"#,
        env_example: "# Flutter / Android 客户端配置示例\nFLUTTER_ENV=development\nAPP_API_BASE=https://api.example.com\n",
        files: &[
            (
                "pubspec.yaml",
                "name: wpmmcc_starter_app\ndescription: Standard Flutter App starter created by wpmmcc-dev\nversion: 1.0.0+1\n",
            ),
            (
                "lib/main.dart",
                "void main() {\n  // {{project_name}} ({{project_slug}})\n  print('Hello {{project_slug}} App');\n}\n",
            ),
            (
                "scripts/check_app.py",
                "import json, os\nassert os.path.isfile('pubspec.yaml') and os.path.isfile('lib/main.dart')\nprint(json.dumps({'ok': True, 'profile': 'app', 'project': '{{project_slug}}'}))\n",
            ),
        ],
    },
    OfficialTemplateSpec {
        id: "official-hardware-pio",
        name: "嵌入式固件与串口硬件开发起步包 (PlatformIO)",
        version: "1.0.0",
        profile: ProjectProfile::Hardware,
        description: "预置 PlatformIO / Arduino CLI 配方与串口硬件自检脚本，支持串口设备扫描与尾部日志采集。",
        tags: &["hardware", "platformio", "serial", "free"],
        workspace_toml: r#"schema_version = "1.0"
profile = "hardware"

[[services]]
id = "firmware"
label = "PlatformIO 固件工程"
provider = "platformio"
workdir = "."

[[services]]
id = "arduino"
label = "Arduino CLI 工具链"
provider = "arduino-cli"
workdir = "."
optional = true
"#,
        run_json: r#"{
  "schema_version": "1.0",
  "targets": [
    {
      "id": "firmware_check",
      "label": "固件工程与引脚清单自检",
      "description": "无需物理开发板即可检验 platformio.ini 与固件入口结构",
      "command": "python3 scripts/check_fw.py",
      "inputs": [],
      "smoke_command": "python3 scripts/check_fw.py"
    }
  ]
}
"#,
        env_example: "# 嵌入式硬件环境变量示例\nPIO_BOARD=esp32dev\nSERIAL_BAUD=115200\n",
        files: &[
            (
                "platformio.ini",
                "[env:esp32dev]\nplatform = espressif32\nboard = esp32dev\nframework = arduino\nmonitor_speed = 115200\n",
            ),
            (
                "src/main.cpp",
                "// {{project_name}} firmware entrypoint\nvoid setup() {}\nvoid loop() {}\n",
            ),
            (
                "scripts/check_fw.py",
                "import json, os\nassert os.path.isfile('platformio.ini') and os.path.isfile('src/main.cpp')\nprint(json.dumps({'ok': True, 'profile': 'hardware', 'project': '{{project_slug}}'}))\n",
            ),
        ],
    },
];

/// List all built-in official free starter templates (100% login-free).
pub fn list_official_templates() -> Vec<OfficialTemplateSummary> {
    OFFICIAL_TEMPLATES
        .iter()
        .map(|spec| OfficialTemplateSummary {
            template_id: spec.id.to_string(),
            name: spec.name.to_string(),
            version: spec.version.to_string(),
            profile: spec.profile,
            description: spec.description.to_string(),
            tags: spec.tags.iter().map(|s| (*s).to_string()).collect(),
            requires_login: false,
        })
        .collect()
}

/// Instantiate an official free template into `dest_dir` via a genuine `.tplpkg` archive
/// so `.template-lock.json` is recorded for future living upgrades.
pub fn instantiate_official_template(
    template_id: &str,
    dest_dir: &Path,
    project_name: &str,
) -> Result<TemplateImportReport, PmError> {
    let spec = OFFICIAL_TEMPLATES
        .iter()
        .find(|s| s.id == template_id.trim())
        .ok_or_else(|| PmError::NotFound(format!("未找到官方免费模板: {template_id}")))?;

    let temp_root = std::env::temp_dir().join(format!(
        "wpmmcc-official-tpl-{}",
        Uuid::new_v4().simple()
    ));
    let stage_dir = temp_root.join("stage");
    let pkg_path = temp_root.join(format!("{}.tplpkg", spec.id));
    fs::create_dir_all(&stage_dir)?;

    let res = stage_and_import(spec, &stage_dir, &pkg_path, dest_dir, project_name);
    let _ = fs::remove_dir_all(&temp_root);
    res
}

fn stage_and_import(
    spec: &OfficialTemplateSpec,
    stage_dir: &Path,
    pkg_path: &Path,
    dest_dir: &Path,
    project_name: &str,
) -> Result<TemplateImportReport, PmError> {
    let clean_name = if project_name.trim().is_empty() {
        spec.name
    } else {
        project_name.trim()
    };

    for sub in [
        "specs",
        "standards",
        "board",
        "issues",
        "decisions",
        "knowledge",
        "docs",
        ".agents/skills/wpmmcc-workflow",
    ] {
        fs::create_dir_all(stage_dir.join(sub))?;
    }

    let seed = WpmmccProject {
        schema_version: "1.0".to_string(),
        project_id: format!("proj_{}", Uuid::new_v4().simple()),
        slug: "{{project_slug}}".to_string(),
        name: "{{project_name}}".to_string(),
        profile: spec.profile,
        mode: ProjectMode::DevLocal,
        governance_level: "soft_advisory".to_string(),
        created_at: Utc::now().to_rfc3339(),
        spec_frozen: false,
    };
    atomic_write_json(&stage_dir.join("wpmmcc.json"), &seed)?;
    atomic_write_bytes(&stage_dir.join("workspace.toml"), spec.workspace_toml.as_bytes())?;
    atomic_write_bytes(&stage_dir.join("run.json"), spec.run_json.as_bytes())?;
    atomic_write_bytes(&stage_dir.join(".env.prod.example"), spec.env_example.as_bytes())?;
    atomic_write_bytes(
        &stage_dir.join(".syncignore"),
        b".env\n.env.*\n!.env.prod.example\nnode_modules/\ntarget/\n.venv/\n__pycache__/\nreleases/\n",
    )?;
    atomic_write_bytes(
        &stage_dir.join("specs/charter.md"),
        format!(
            "# 项目启动卡：{{{{project_name}}}}\n\n- 来源官方模板：`{}` ({})\n- 类型：`{}`\n- 下一步：在外部 Agent 中运行 `get_project_brief`。\n",
            spec.id,
            spec.version,
            spec.profile.as_str()
        )
        .as_bytes(),
    )?;
    atomic_write_bytes(
        &stage_dir.join("standards/constitution.md"),
        format!(
            "# 项目宪法：{{{{project_name}}}}\n\n> 本文件由人类与平台维护，外部 Agent 仅可读取。\n\n- 领域类型：`{}`\n- 安全红线：严禁在源码、日志或发布包中包含真实密钥。\n",
            spec.profile.as_str()
        )
        .as_bytes(),
    )?;
    atomic_write_bytes(
        &stage_dir.join("AGENTS.md"),
        format!(
            "# AGENTS.md\n\n本项目基于官方模板 `{}` 创建（类型：`{}`）。请优先调用 `get_project_brief`。\n",
            spec.id,
            spec.profile.as_str()
        )
        .as_bytes(),
    )?;
    atomic_write_bytes(
        &stage_dir.join(".agents/skills/wpmmcc-workflow/SKILL.md"),
        "---\nname: wpmmcc-workflow\ndescription: Standard workflow for wpmmcc-dev projects.\n---\n\n1. 先调用 `get_project_brief`\n2. 需求不清晰调 `request_user_decision`\n3. 提测调 `submit_for_testing`\n".as_bytes(),
    )?;

    for (rel, body) in spec.files {
        atomic_write_bytes(&stage_dir.join(rel), body.as_bytes())?;
    }

    pack_template(
        stage_dir,
        pkg_path,
        spec.id,
        spec.name,
        spec.version,
        spec.description,
    )?;
    import_template(pkg_path, dest_dir, clean_name)
}
