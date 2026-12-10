//! Local persistence engine for `wpmmcc-dev`:
//! - SQLite WAL + FTS5 reconstructible index and port lease registry
//! - Compressed `.tar.zst` shadow time-machine snapshots and safe restore
//! - `.tplpkg` living templates (pack, security preview, import, non-destructive upgrade)
//! - OS Keyring + isolated profile vault secret store
//! - Cross-process advisory locks and echo-suppressed file watcher

pub mod agent_ide_behavior;
pub mod checkpoint;
pub mod checkpoint_cas;
pub mod fs_atomic;
pub mod github_scan;
pub mod index;
pub mod associated_resources;
pub mod env_contrast;
pub mod managed_env;
pub mod orphan_volumes;
pub mod issue_sync;
pub mod lock;
pub mod demo_packages;
pub mod demo_run;
pub mod third_party_one_click;
pub mod official_templates;
pub mod secrets;
pub mod smart_container;
pub mod template;
pub mod watcher;
pub mod worktree;

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PmError {
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON 解析/序列化错误: {0}")]
    Json(#[from] serde_json::Error),
    #[error("SQLite 错误: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("参数无效: {0}")]
    InvalidParam(String),
    #[error("安全策略拦截: {0}")]
    SecurityBlocked(String),
    #[error("检测到疑似明文密钥或敏感凭据: {0}")]
    SecretDetected(String),
    #[error("压缩包校验或读写失败: {0}")]
    ArchiveError(String),
    #[error("未找到目标记录: {0}")]
    NotFound(String),
    #[error("项目写锁繁忙，请稍后重试: {0}")]
    LockBusy(String),
    #[error("本地存储读写或格式校验失败: {0}")]
    Storage(String),
    #[error("外部平台同步失败: {0}")]
    ExternalSync(String),
    #[error("外部命令执行失败: {0}")]
    CommandFailed(String),
    #[error("系统钥匙串不可用: {0}")]
    KeyringUnavailable(String),
    #[error("工作区处于待恢复状态: {0}")]
    RecoveryRequired(String),
}

/// Compute lowercase hex SHA-256 digest of a byte slice.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

/// Validate that a slug/ID string contains only `[A-Za-z0-9_-]`.
pub(crate) fn validate_safe_id(raw: &str, label: &str) -> Result<String, PmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(PmError::InvalidParam(format!(
            "{label} 仅允许字母、数字、连字符和下划线: {raw}"
        )));
    }
    Ok(trimmed.to_string())
}

/// Archive-strict relative path normalize for `.tplpkg` / template archive members (H04).
///
/// Rejects Windows reserved names (`AUX`, `aux.rs`, …), `:`, control characters, trailing
/// `.`/` `, and backslashes. Use [`normalize_workspace_rel_path`] for user-workspace traversal
/// (checkpoint / P2P / pack listing) so ordinary files like `src/aux.rs` or `Icon\r` do not fail.
///
/// Host `Path` separators are rebuilt via [`Component`] (Windows `\` → `/`) so packing still
/// works; a literal `\` **inside** a path segment is rejected by shared `archive_path::normalize`
/// (no silent rewrite of archive member names).
pub fn normalize_safe_rel_path(path: &Path) -> Result<String, PmError> {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PmError::SecurityBlocked(format!(
                    "拒绝路径越界片段: {}",
                    path.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(PmError::InvalidParam("相对路径不能为空".to_string()));
    }
    let unified = parts.join("/");
    match wpmmcc_protocol::archive_path::normalize(&unified) {
        Ok(n) => Ok(n.posix),
        Err(wpmmcc_protocol::archive_path::ArchivePathError::Empty) => {
            Err(PmError::InvalidParam("相对路径不能为空".to_string()))
        }
        Err(e) => Err(PmError::SecurityBlocked(format!(
            "{e}: {}",
            path.display()
        ))),
    }
}

/// Loose relative path normalize for workspace traversal (checkpoint, P2P sync, pack listing).
///
/// Only rejects absolute/prefix paths, `..`, and null bytes. Allows Windows-reserved-looking
/// names (`src/aux.rs`), colons, and control characters that can appear as normal workspace files.
pub fn normalize_workspace_rel_path(path: &Path) -> Result<String, PmError> {
    if path.is_absolute() {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝绝对路径: {}",
            path.display()
        )));
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains('\0') {
                    return Err(PmError::SecurityBlocked("路径包含非法空字节".to_string()));
                }
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PmError::SecurityBlocked(format!(
                    "拒绝路径越界片段: {}",
                    path.display()
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(PmError::InvalidParam("相对路径不能为空".to_string()));
    }
    Ok(parts.join("/"))
}

/// Canonical project slug generator.
pub fn slugify_name(name: &str) -> String {
    let s: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = s.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "wpmmcc-project".to_string()
    } else {
        trimmed
    }
}

/// Return `true` if `dir` exists and contains at least one entry (ignoring `.DS_Store`).
/// An existing **empty** directory (or one containing only `.DS_Store`) returns `Ok(false)`.
pub fn dir_has_entries(dir: &Path) -> std::io::Result<bool> {
    if !dir.exists() {
        return Ok(false);
    }
    if !dir.is_dir() {
        return Ok(true);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == ".DS_Store" {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// Render beginner-friendly structured Chinese `specs/charter.md`.
pub fn render_charter_md(
    project_name: &str,
    profile: wpmmcc_protocol::ProjectProfile,
    source_note: Option<&str>,
) -> String {
    let source_line = match source_note {
        Some(note) if !note.trim().is_empty() => format!("- 来源说明：{}\n", note.trim()),
        _ => String::new(),
    };
    format!(
        "# 项目启动卡：{project_name}\n\n\
         - 项目类型：`{}`\n\
         {source_line}\
         - 治理级别：软规范引导 + L3 人类安全红线\n\
         - 下一步：在外部 Agent 工具中先执行 `get_project_brief`，再开始需求澄清与开发。\n\n\
         ## 目标用户\n\
         - 主要使用人群：（请用 1~2 句白话描述谁会使用本项目，例如“内部运营同学 / 普通访客 / 我自己”）\n\
         - 典型使用场景：（描述用户打开本项目最常完成的一件事）\n\n\
         ## 核心功能清单\n\
         1. （核心功能 1：用大白话写清楚用户点什么、看到什么结果）\n\
         2. （核心功能 2：先聚焦最小可用闭环，首版建议不超过 3~5 项）\n\
         3. （核心功能 3：待补充）\n\n\
         ## 明确不做范围\n\
         - 暂不做复杂的权限多租户或超出首版目标的扩展模块，避免 AI 过度设计。\n\
         - 严禁未经人类确认擅自接入付费第三方服务或修改生产配置。\n\n\
         ## 白话验收标准\n\
         1. 本地预览或一键运行可正常打开，无白屏、无控制台报错。\n\
         2. 核心功能清单中的主流程可按步骤点通并看到预期结果。\n\
         3. 每次提测均附带 3~5 条非技术用户可逐条勾选验证的白话步骤。\n",
        profile.as_str()
    )
}

/// Render beginner-friendly structured Chinese `standards/constitution.md` (human-only read-only rules).
pub fn render_constitution_md(project_name: &str, profile: wpmmcc_protocol::ProjectProfile) -> String {
    format!(
        "# 项目宪法：{project_name}\n\n\
         > 本文件由人类与平台共同维护，外部 Agent 仅可读取，严禁自行修改。\n\n\
         - 项目类型：`{}`\n\n\
         ## 核心数据字段\n\
         - 所有持久化数据与接口字段需命名清晰、含义一致；新增或变更关键字段前先记录在规格书或变更提案中。\n\
         - 不随意删除或破坏已有业务数据文件与表结构；涉及破坏性变更前必须先创建影子快照 (`vcs_checkpoint`)。\n\n\
         ## 角色权限边界\n\
         - **外部 AI Agent（L0–L2）**：仅限在本项目沙箱内开发、更新看板至「待我测试」、认领并修复 Issue、提交变更提案。\n\
         - **人类用户（L3 独占）**：规格冻结、勾选验收步骤、确认卡片完成、关闭 Issue、设置密钥、恢复快照与生产导出仅限人类操作。\n\n\
         ## 页面与交互规范\n\
         - 面向用户的文案保持简洁白话，遇到错误给出可执行的下一步提示，不暴露底层堆栈。\n\
         - 每次提测 (`submit_for_testing`) 必须附带 3~5 条非技术用户看得懂的白话验收步骤。\n\n\
         ## 安全红线\n\
         - 严禁在源码、日志、模板包或发布交付物中硬编码任何真实 API Key、数据库密码、私钥或 `.env` 文件。\n\
         - 所有敏感凭据统一通过桌面端「安全与密钥」托管至 OS Keyring / 安全保险箱，仅通过环境变量在运行时注入。\n\
         - 严禁越出项目根目录读写外部文件或执行破坏性 Shell 指令。\n",
        profile.as_str()
    )
}

/// Render default `AGENTS.md` for initialized or minimal-template projects.
pub fn render_agents_md(
    project_name: &str,
    profile: wpmmcc_protocol::ProjectProfile,
    template_note: Option<&str>,
) -> String {
    let header_note = match template_note {
        Some(note) if !note.trim().is_empty() => format!("{note}（类型：`{}`）。", profile.as_str()),
        _ => format!("本项目由 **wpmmcc-dev** 托管（类型：`{}`）。", profile.as_str()),
    };
    format!(
        "# AGENTS.md · {project_name}\n\n\
         {header_note}\n\n\
         ## 会话必做规则\n\
         1. 起步先调用 `get_project_brief`（或 `wpmmcc-dev brief --json`）获取项目启动卡、项目宪法与待办上下文。\n\
         2. `standards/constitution.md`、`wpmmcc.json` 与 `.env*` 为人类只读红线，禁止改写或读取真实密钥。\n\
         3. 需求未冻结前可通过 `request_user_decision` 向用户发起白话选择题，再调用 `manage_spec` 起草规格书；规格冻结后变更请走 `propose_delta`。\n\
         4. 提测时请调用 `submit_for_testing` 并附带 3~5 条白话验收步骤，由用户在桌面端逐条勾选确认完成。\n\
         5. 若 `get_project_brief` 返回了 `remote_deploy_summary`，说明人类已在桌面端配置远程部署凭据（Vault 代持，零明文泄漏）；Agent 可调 `wpmmcc-dev remote probe`（L0）、`remote logs`（L0 脱敏）、`remote plan propose`（L1 提案），并在已获 Staging 限时租约或人类 `--ui-ticket` 时触发受控发布。\n"
    )
}

/// Render default `.agents/skills/wpmmcc-workflow/SKILL.md`.
pub fn render_default_skill_md() -> &'static str {
    "---\n\
     name: wpmmcc-workflow\n\
     description: Standard workflow for wpmmcc-dev projects.\n\
     ---\n\n\
     # wpmmcc-dev 标准协同工作流\n\n\
     1. 先调 `get_project_brief` 读取项目宪法与启动卡；\n\
     2. 需求模糊时调 `request_user_decision` 发起白话选择题；\n\
     3. 规格就绪调 `manage_spec`（冻结后改动请走 `propose_delta`）；\n\
     4. 提测调 `submit_for_testing` 并附带 3~5 条白话验收步骤；\n\
     5. 修复缺陷先 `claim` 再 `resolve`（调 `manage_issues`）。\n"
}

/// Render sensible default `workspace.toml` for a given `ProjectProfile` and `slug`.
pub fn render_default_workspace_toml(
    profile: wpmmcc_protocol::ProjectProfile,
    slug: &str,
) -> String {
    use wpmmcc_protocol::ProjectProfile;
    match profile {
        ProjectProfile::Web => format!(
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web 前端服务\"\nprovider = \"mise\"\nworkdir = \".\"\nport = 18310\nhealth_url = \"https://{slug}.localhost/health\"\n\n[[services]]\nid = \"api\"\nlabel = \"后端 API 服务\"\nprovider = \"uv\"\nworkdir = \".\"\nport = 18311\n\n[[services]]\nid = \"edge\"\nlabel = \"Caddy 反代网关\"\nprovider = \"caddy\"\nworkdir = \".\"\nport = 18312\noptional = true\n"
        ),
        ProjectProfile::Script => {
            "schema_version = \"1.0\"\nprofile = \"script\"\n\n[[services]]\nid = \"worker\"\nlabel = \"Python 脚本运行时\"\nprovider = \"uv\"\nworkdir = \".\"\n"
                .to_string()
        }
        ProjectProfile::AiLlm => {
            "schema_version = \"1.0\"\nprofile = \"ai-llm\"\n\n[[services]]\nid = \"ai-app\"\nlabel = \"AI 应用运行时\"\nprovider = \"uv\"\nworkdir = \".\"\nport = 18320\n\n[[services]]\nid = \"local-llm\"\nlabel = \"Ollama 本地模型\"\nprovider = \"ollama\"\nworkdir = \".\"\nmodels = [\"qwen2.5:7b-instruct-q4_K_M\"]\noptional = true\n"
                .to_string()
        }
        ProjectProfile::Monorepo => {
            "schema_version = \"1.0\"\nprofile = \"monorepo\"\n\n[[services]]\nid = \"web\"\nlabel = \"前端应用 (Web)\"\nprovider = \"mise\"\nworkdir = \".\"\nport = 18330\n\n[[services]]\nid = \"api\"\nlabel = \"核心 API 服务\"\nprovider = \"uv\"\nworkdir = \".\"\nport = 18331\n\n[[services]]\nid = \"db\"\nlabel = \"Podman 数据库容器\"\nprovider = \"podman-compose\"\nworkdir = \".\"\nport = 18332\noptional = true\n"
                .to_string()
        }
        ProjectProfile::App => {
            "schema_version = \"1.0\"\nprofile = \"app\"\n\n[[services]]\nid = \"app\"\nlabel = \"Flutter 客户端引擎\"\nprovider = \"flutter\"\nworkdir = \".\"\n\n[[services]]\nid = \"android\"\nlabel = \"Android Gradle / ADB\"\nprovider = \"gradle-android\"\nworkdir = \".\"\noptional = true\n"
                .to_string()
        }
        ProjectProfile::Hardware => {
            "schema_version = \"1.0\"\nprofile = \"hardware\"\n\n[[services]]\nid = \"firmware\"\nlabel = \"PlatformIO 固件引擎\"\nprovider = \"platformio\"\nworkdir = \".\"\n\n[[services]]\nid = \"arduino\"\nlabel = \"Arduino CLI 工具链\"\nprovider = \"arduino-cli\"\nworkdir = \".\"\noptional = true\n"
                .to_string()
        }
    }
}

/// Render sensible default `run.json` for a given `ProjectProfile`.
pub fn render_default_run_json(_profile: wpmmcc_protocol::ProjectProfile) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": "1.0",
        "targets": [
            {
                "id": "smoke_demo",
                "label": "示例占位自检（非真实业务测试）",
                "description": "无需输入参数即可直接验证环境执行能力",
                "command": "echo wpmmcc-dev smoke check ok",
                "inputs": [],
                "smoke_command": "echo ok"
            }
        ]
    }))
    .unwrap()
        + "\n"
}

/// Project-scoped Agent MCP / adapter config paths that must never enter `.tplpkg`
/// (machine-local paths and third-party tokens). Keep in sync with
/// `registry/agent-adapters.json` → `mcp.project_path` (+ plugin staging dirs).
/// Skills under `.agents/skills/**` remain packable.
pub fn is_agent_project_config_path(rel_posix: &str) -> bool {
    let key = wpmmcc_protocol::archive_path::collision_key_of(rel_posix)
        .unwrap_or_else(|_| rel_posix.trim_start_matches("./").to_ascii_lowercase());
    if key.is_empty() {
        return false;
    }
    // Entire plugin staging tree is host-local.
    if key == ".agents/plugins" || key.starts_with(".agents/plugins/") {
        return true;
    }
    const EXACT: &[&str] = &[
        ".mcp.json",
        "opencode.json",
        "opencode.jsonc",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".trae/mcp.json",
        ".codex/config.toml",
        ".factory/mcp.json",
        ".kimi-code/mcp.json",
        ".qoder/settings.json",
        ".cline/mcp.json",
        ".gemini/settings.json",
        ".codeium/windsurf/mcp_config.json",
    ];
    EXACT.iter().any(|p| key == *p)
}

/// Paths that indicate container image / OCI dumps (must not ship inside `.tplpkg`).
pub fn is_forbidden_container_blob_path(rel_posix: &str) -> bool {
    let norm = rel_posix.trim_start_matches("./");
    if norm.is_empty() {
        return false;
    }
    if norm == "oci-layout" || norm.ends_with("/oci-layout") {
        return true;
    }
    if norm.starts_with("blobs/sha256/") || norm.contains("/blobs/sha256/") {
        return true;
    }
    let lower = norm.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or("");
    file_name.ends_with(".docker.tar")
        || file_name.ends_with(".oci.tar")
        || file_name == "image.tar"
        || file_name.ends_with("-image.tar")
        || file_name == "docker-save.tar"
}

/// Return true if a relative POSIX workspace path should be excluded from snapshots and templates.
///
/// Build/cache dir segments (`target`, `releases`, `venv`, …) stay **case-sensitive** so a
/// project file tree named `Target/` / `Releases/` is not silently dropped. Only known
/// dangerous names (`.git`) are matched case-insensitively; `.env*` uses
/// [`is_secret_env_filename`].
///
/// Archive members under `scaffold/` are also checked as project-relative paths so
/// `scaffold/.mcp.json` / case variants hit the same agent-config exclusion as import
/// (PUB-01 / IMP-04 preview vs install alignment).
pub fn is_workspace_excluded(rel_posix: &str) -> bool {
    let norm = rel_posix.trim_start_matches("./");
    if norm.is_empty() {
        return false;
    }
    if workspace_path_is_excluded(norm) {
        return true;
    }
    if let Some(under_scaffold) = norm.strip_prefix("scaffold/") {
        return workspace_path_is_excluded(under_scaffold);
    }
    false
}

fn workspace_path_is_excluded(norm: &str) -> bool {
    if is_agent_project_config_path(norm) {
        return true;
    }
    let segments: Vec<&str> = norm.split('/').collect();
    for seg in &segments {
        if matches!(
            *seg,
            ".wpmmcc-dev"
                | "node_modules"
                | "target"
                | ".venv"
                | "venv"
                | "releases"
                | ".DS_Store"
        ) {
            return true;
        }
        // APFS/NTFS: `.GIT` collides with `.git` — fold only this dangerous name.
        if seg.eq_ignore_ascii_case(".git") {
            return true;
        }
    }
    let file_name = segments.last().copied().unwrap_or("");
    if matches!(
        file_name,
        "remote-plan.json" | "remote-targets.json" | "remote-plan-deltas"
    ) {
        return true;
    }
    is_secret_env_filename(file_name)
}

/// Identify actual `.env*` secret files while allowing non-secret templates such as `.env.prod.example`.
pub fn is_secret_env_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if lower.starts_with(".env.") {
        return !(lower.ends_with(".example") || lower.ends_with(".sample"));
    }
    false
}

/// Parse and strictly validate a sandbox-relative path string into clean path segments.
/// Rejects empty paths, leading slashes, Windows drive/prefix paths, `..`, `.`, and null bytes.
fn parse_strict_sandbox_components(rel: &str) -> Result<Vec<String>, PmError> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(PmError::SecurityBlocked(
            "沙箱相对路径不能为空或包含非法空字节".to_string(),
        ));
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝以根目录分隔符开头的路径: {rel}"
        )));
    }
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝包含 Windows 盘符前缀的路径: {rel}"
        )));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(PmError::SecurityBlocked(format!("拒绝绝对路径: {rel}")));
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::CurDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(PmError::SecurityBlocked(format!(
                "拒绝路径越界或非法片段: {rel}"
            )));
        }
    }

    let mut parts = Vec::new();
    for seg in rel.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PmError::SecurityBlocked(format!(
                "拒绝包含 `.`、`..` 或空片段的路径: {rel}"
            )));
        }
        parts.push(seg.to_string());
    }
    if parts.is_empty() {
        return Err(PmError::InvalidParam("相对路径不能为空".to_string()));
    }
    Ok(parts)
}

/// Resolve `rel` strictly inside `root` while rejecting ANY symlink on intermediate directories
/// or the final target (including dangling symlinks).
pub fn resolve_sandbox_path_no_symlink(root: &Path, rel: &str) -> Result<PathBuf, PmError> {
    let canonical_root = fs::canonicalize(root)?;
    if !canonical_root.is_dir() {
        return Err(PmError::InvalidParam(format!(
            "沙箱根目录不存在或不是目录: {}",
            root.display()
        )));
    }

    let parts = parse_strict_sandbox_components(rel)?;
    let mut cur = canonical_root.clone();
    let mut deepest_existing = canonical_root.clone();
    let total = parts.len();

    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == total;
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PmError::SecurityBlocked(format!(
                        "检测到符号链接逃逸风险，拒绝访问路径 `{rel}`"
                    )));
                }
                if !is_last && !meta.is_dir() {
                    return Err(PmError::SecurityBlocked(format!(
                        "路径 `{rel}` 的中间组件 `{part}` 不是目录"
                    )));
                }
                deepest_existing = cur.clone();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                for rest in &parts[idx + 1..] {
                    cur.push(rest);
                }
                break;
            }
            Err(err) => return Err(PmError::Io(err)),
        }
    }

    let canonical_ancestor = fs::canonicalize(&deepest_existing)?;
    if !canonical_ancestor.starts_with(&canonical_root) {
        return Err(PmError::SecurityBlocked(format!(
            "检测到路径逃逸出沙箱根目录: {rel}"
        )));
    }

    Ok(cur)
}

/// Safely create missing directories inside `root` one component at a time while checking every
/// component with `symlink_metadata` to prevent symlink traversal.
pub fn create_dir_in_sandbox(root: &Path, rel: &str) -> Result<PathBuf, PmError> {
    let canonical_root = fs::canonicalize(root)?;
    let target = resolve_sandbox_path_no_symlink(&canonical_root, rel)?;
    let parts = parse_strict_sandbox_components(rel)?;

    let mut cur = canonical_root.clone();
    for part in &parts {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PmError::SecurityBlocked(format!(
                        "目录创建被拦截：路径组件 `{part}` 为符号链接 ({rel})"
                    )));
                }
                if !meta.is_dir() {
                    return Err(PmError::SecurityBlocked(format!(
                        "目录创建被拦截：路径组件 `{part}` 不是目录 ({rel})"
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match fs::create_dir(&cur) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur)?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(PmError::SecurityBlocked(format!(
                                "目录创建并发检查失败：`{part}` 为非法文件或符号链接 ({rel})"
                            )));
                        }
                    }
                    Err(e) => return Err(PmError::Io(e)),
                }
            }
            Err(err) => return Err(PmError::Io(err)),
        }
    }

    let canonical_target = fs::canonicalize(&cur)?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(PmError::SecurityBlocked(format!(
            "目录路径逃逸出沙箱根目录: {rel}"
        )));
    }
    Ok(target)
}

/// Atomically write raw bytes strictly inside `root` at `rel`, creating missing parent directories
/// component-by-component with symlink checks and verifying parent + target before atomic rename.
/// Preserves the existing target file's POSIX mode when overwriting.
pub fn atomic_write_bytes_in_sandbox(
    root: &Path,
    rel: &str,
    bytes: &[u8],
) -> Result<PathBuf, PmError> {
    atomic_write_bytes_in_sandbox_with_mode(root, rel, bytes, None)
}

/// Atomically write raw bytes strictly inside `root` at `rel` with optional explicit POSIX mode (`& 0o777`).
/// When `mode` is `None`, inherits the existing file's POSIX mode if present.
pub fn atomic_write_bytes_in_sandbox_with_mode(
    root: &Path,
    rel: &str,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<PathBuf, PmError> {
    let mut cursor = std::io::Cursor::new(bytes);
    atomic_write_reader_in_sandbox_with_mode(root, rel, &mut cursor, mode)
}

/// Atomically stream bytes from `reader` strictly inside `root` at `rel` with optional POSIX mode (`& 0o777`).
pub fn atomic_write_reader_in_sandbox_with_mode<R: Read>(
    root: &Path,
    rel: &str,
    reader: &mut R,
    mode: Option<u32>,
) -> Result<PathBuf, PmError> {
    let canonical_root = fs::canonicalize(root)?;
    let target = resolve_sandbox_path_no_symlink(&canonical_root, rel)?;
    let parts = parse_strict_sandbox_components(rel)?;

    if parts.len() > 1 {
        let parent_rel = parts[..parts.len() - 1].join("/");
        create_dir_in_sandbox(&canonical_root, &parent_rel)?;
    }

    // Re-verify full path after parent creation and before touching the target.
    let verified_target = resolve_sandbox_path_no_symlink(&canonical_root, rel)?;
    if let Ok(meta) = fs::symlink_metadata(&verified_target) {
        if meta.file_type().is_symlink() {
            return Err(PmError::SecurityBlocked(format!(
                "拒绝向符号链接目标写入文件: {rel}"
            )));
        }
        if meta.is_dir() {
            return Err(PmError::SecurityBlocked(format!(
                "目标路径已存在且为目录，无法作为文件写入: {rel}"
            )));
        }
    }

    let parent = verified_target
        .parent()
        .ok_or_else(|| PmError::SecurityBlocked(format!("无法定位父目录: {rel}")))?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(PmError::SecurityBlocked(format!(
            "父目录不是沙箱内普通目录: {rel}"
        )));
    }
    let canonical_parent = fs::canonicalize(parent)?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(PmError::SecurityBlocked(format!(
            "父目录逃逸出沙箱根目录: {rel}"
        )));
    }

    let opts = fs_atomic::AtomicWriteOptions {
        mode: mode.map(|m| m & 0o777),
        inherit_existing_mode: true,
        symlink_policy: fs_atomic::SymlinkPolicy::RejectSymlink,
        sync_all: true,
    };
    fs_atomic::atomic_write_from_reader(&verified_target, reader, &opts)?;
    Ok(target)
}

/// Safely remove a regular file strictly inside `root` at `rel`, rejecting symlinks or escapes.
/// Returns `Ok(true)` if the file existed and was deleted, `Ok(false)` if it did not exist.
pub fn remove_file_in_sandbox(root: &Path, rel: &str) -> Result<bool, PmError> {
    let canonical_root = fs::canonicalize(root)?;
    let target = resolve_sandbox_path_no_symlink(&canonical_root, rel)?;

    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(PmError::Io(err)),
    };

    if meta.file_type().is_symlink() {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝删除符号链接目标: {rel}"
        )));
    }
    if !meta.is_file() {
        return Err(PmError::SecurityBlocked(format!(
            "拒绝删除非普通文件目标: {rel}"
        )));
    }

    let parent = target
        .parent()
        .ok_or_else(|| PmError::SecurityBlocked(format!("无法定位父目录: {rel}")))?;
    let canonical_parent = fs::canonicalize(parent)?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(PmError::SecurityBlocked(format!(
            "删除目标父目录逃逸出沙箱根目录: {rel}"
        )));
    }

    fs::remove_file(&target)?;
    Ok(true)
}

/// Atomically write raw bytes to `path` via sibling temp file + sync + rename with RAII cleanup.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), PmError> {
    fs_atomic::atomic_write_bytes_with_options(path, bytes, &fs_atomic::AtomicWriteOptions::default())
}

/// Atomically serialize JSON with pretty formatting.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), PmError> {
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    atomic_write_bytes(path, json.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use tempfile_helper::TempDirGuard;
    use uuid::Uuid;
    use wpmmcc_env_providers::redact_secrets;
    use wpmmcc_protocol::{
        BoardCard, BoardColumn, ChangeDeltaCard, IssueRecord, IssueStatus, ProjectMode,
        ProjectProfile, SpecDocument, WpmmccProject,
    };

    #[test]
    fn pack_excludes_project_scoped_agent_mcp_paths() {
        assert!(is_agent_project_config_path(".mcp.json"));
        assert!(is_agent_project_config_path(".cursor/mcp.json"));
        assert!(is_agent_project_config_path(".vscode/mcp.json"));
        assert!(is_agent_project_config_path(".codex/config.toml"));
        assert!(is_agent_project_config_path("opencode.jsonc"));
        assert!(is_agent_project_config_path(".agents/plugins/wpmmcc-dev/mcp_config.json"));
        assert!(is_workspace_excluded(".cursor/mcp.json"));
        // Secret-Broker remote plan/targets must never enter .tplpkg (G0).
        assert!(is_workspace_excluded(".wpmmcc-dev/remote-plan.json"));
        assert!(is_workspace_excluded("remote-targets.json"));
        assert!(is_workspace_excluded(".wpmmcc-dev/remote-plan-deltas/p1.json"));
        // Case-insensitive exclude only for `.git` (APFS/NTFS collision).
        assert!(is_workspace_excluded("scaffold/.GIT/config"));
        assert!(is_workspace_excluded(".Git/hooks/pre-commit"));
        // Archive `scaffold/` prefix must still hit agent-config exact names (preview == import).
        assert!(is_workspace_excluded("scaffold/.mcp.json"));
        assert!(is_workspace_excluded("scaffold/.MCP.JSON"));
        assert!(is_workspace_excluded("scaffold/.cursor/mcp.json"));
        assert!(is_agent_project_config_path(".MCP.JSON"));
        // Skills remain packable.
        assert!(!is_agent_project_config_path(
            ".agents/skills/wpmmcc-workflow/SKILL.md"
        ));
        assert!(!is_workspace_excluded(
            ".agents/skills/wpmmcc-workflow/SKILL.md"
        ));
        assert!(!is_workspace_excluded("scaffold/AGENTS.md"));
    }

    #[test]
    fn archive_normalize_rejects_literal_backslash() {
        // Archive member names are strings: literal `\` must be rejected (no silent rewrite).
        assert!(matches!(
            wpmmcc_protocol::archive_path::normalize("a\\b"),
            Err(wpmmcc_protocol::archive_path::ArchivePathError::Backslash)
        ));
        assert!(matches!(
            wpmmcc_protocol::archive_path::normalize("scaffold/a\\b"),
            Err(wpmmcc_protocol::archive_path::ArchivePathError::Backslash)
        ));
        // On Windows `Path::new("a\\b")` is two components (`a`,`b`), not a literal `\`.
        #[cfg(not(windows))]
        assert!(normalize_safe_rel_path(Path::new("a\\b")).is_err());
        #[cfg(windows)]
        assert_eq!(
            normalize_safe_rel_path(Path::new("a\\b")).unwrap(),
            "a/b"
        );
    }

    #[test]
    fn workspace_normalize_accepts_aux_colon_and_icon_cr() {
        assert_eq!(
            normalize_workspace_rel_path(Path::new("src/aux.rs")).unwrap(),
            "src/aux.rs"
        );
        // On Windows `Path::new("a:b.txt")` is a drive Prefix (not a Normal segment).
        #[cfg(not(windows))]
        assert_eq!(
            normalize_workspace_rel_path(Path::new("a:b.txt")).unwrap(),
            "a:b.txt"
        );
        assert_eq!(
            normalize_workspace_rel_path(Path::new("Icon\r")).unwrap(),
            "Icon\r"
        );
        assert!(normalize_workspace_rel_path(Path::new("../escape")).is_err());
        assert!(normalize_workspace_rel_path(Path::new("/abs")).is_err());
    }

    #[test]
    fn archive_normalize_rejects_windows_reserved_aux() {
        assert!(normalize_safe_rel_path(Path::new("src/aux.rs")).is_err());
        assert!(normalize_safe_rel_path(Path::new("AUX")).is_err());
        assert!(normalize_safe_rel_path(Path::new("scaffold/CON.txt")).is_err());
        assert!(normalize_safe_rel_path(Path::new("a:b.txt")).is_err());
    }

    #[test]
    fn workspace_exclude_case_sensitive_for_build_dirs() {
        assert!(is_workspace_excluded("target/debug"));
        assert!(!is_workspace_excluded("Target/debug"));
        assert!(is_workspace_excluded("releases/app"));
        assert!(!is_workspace_excluded("Releases/app"));
        assert!(is_workspace_excluded("venv/lib"));
        assert!(!is_workspace_excluded("Venv/lib"));
        assert!(is_workspace_excluded(".git/config"));
        assert!(is_workspace_excluded(".GIT/config"));
    }

    #[test]
    fn pack_forbids_container_blob_paths() {
        assert!(is_forbidden_container_blob_path("oci-layout"));
        assert!(is_forbidden_container_blob_path("foo/blobs/sha256/deadbeef"));
        assert!(is_forbidden_container_blob_path("exports/app.docker.tar"));
        assert!(is_forbidden_container_blob_path("image.tar"));
        assert!(!is_forbidden_container_blob_path("deploy/docker-compose.yml"));
        assert!(!is_forbidden_container_blob_path("README.md"));
    }

    mod tempfile_helper {
        use std::fs;
        use std::path::PathBuf;
        use uuid::Uuid;

        pub struct TempDirGuard(pub PathBuf);

        impl TempDirGuard {
            pub fn new(label: &str) -> Self {
                let p = std::env::temp_dir()
                    .join(format!("wpmmcc-pm-{label}-{}", Uuid::new_v4().simple()));
                fs::create_dir_all(&p).unwrap();
                Self(p)
            }
        }

        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    fn seed_sample_project(root: &Path, name: &str) -> WpmmccProject {
        let proj = WpmmccProject {
            schema_version: "1.0".to_string(),
            project_id: format!("proj_{}", Uuid::new_v4().simple()),
            slug: slugify_name(name),
            name: name.to_string(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".to_string(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: false,
            code_baseline: None,
        };
        for d in [
            "specs",
            "changes",
            "standards",
            "board",
            "issues",
            "decisions",
            "knowledge",
            "docs",
            ".agents/skills/wpmmcc-workflow",
            ".wpmmcc-dev/checkpoints",
            ".wpmmcc-dev/logs",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        atomic_write_json(&root.join("wpmmcc.json"), &proj).unwrap();
        atomic_write_bytes(
            &root.join("AGENTS.md"),
            b"# AGENTS for {{project_name}}\nRule v1\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join("workspace.toml"),
            b"schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join("run.json"),
            b"{\"schema_version\":\"1.0\",\"targets\":[]}\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join("standards/constitution.md"),
            b"# Constitution v1\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join(".env.prod.example"),
            b"APP_PORT=8080\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join(".agents/skills/wpmmcc-workflow/SKILL.md"),
            b"# Workflow\n",
        )
        .unwrap();
        atomic_write_bytes(
            &root.join("src/app.ts"),
            b"export const greeting = 'hello {{project_name}}';\n",
        )
        .unwrap();
        proj
    }

    #[test]
    fn sqlite_fts5_reindex_and_punctuation_safe_search() {
        let dir = TempDirGuard::new("fts5");
        let db_path = dir.0.join("index.sqlite");
        let proj_dir = dir.0.join("proj");
        fs::create_dir_all(&proj_dir).unwrap();
        let proj = seed_sample_project(&proj_dir, "FTS Search Demo");

        let spec = SpecDocument {
            title: "用户登录规格".to_string(),
            summary_plain: "支持 auth-token:v1 令牌与手机号验证".to_string(),
            acceptance_criteria: vec!["登录返回会话".to_string()],
            frozen: false,
            updated_at: Utc::now().to_rfc3339(),
        };
        atomic_write_json(&proj_dir.join("specs/baseline.json"), &spec).unwrap();

        let card = BoardCard {
            card_id: "TASK-101".to_string(),
            title: "实现支付回调签名".to_string(),
            column: BoardColumn::Doing,
            note: Some("对账接口幂等处理".to_string()),
            updated_by: "agent".to_string(),
            updated_at: Utc::now().to_rfc3339(),
            checklist: vec![],
            claimed_by: None,
            revision: 1,
            created_at: None,
            owner_session_id: None,
            lease_expires_at: None,
            baseline_commit: None,
            changed_files: vec![],
            unattributed_dirty_count: 0,
            attributed_files: vec![],
            heuristic_mtime_files: vec![],
            unattributed_dirty_files: vec![],
        };
        atomic_write_json(&proj_dir.join("board/TASK-101.json"), &card).unwrap();

        let issue = IssueRecord {
            issue_id: "ISS-901".to_string(),
            status: IssueStatus::Open,
            title: "Safari 样式错位".to_string(),
            description: "顶部导航折行".to_string(),
            fix_summary_plain: None,
            claimed_by: None,
            claimed_session_id: None,
            claimed_at: None,
            target_id: None,
            target_inputs: std::collections::BTreeMap::new(),
            page_url: None,
            expected_behavior: None,
            repro_steps: None,
            source_card_id: None,
            source_step: None,
            fix_baseline_commit: None,
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        };
        atomic_write_json(&proj_dir.join("issues/ISS-901.json"), &issue).unwrap();

        let delta = ChangeDeltaCard {
            change_id: "CHG-201".to_string(),
            title: "新增微信扫码".to_string(),
            summary_plain: "补充 auth-token:v1 扫码桥接".to_string(),
            impacted_specs: vec!["specs/baseline.json".to_string()],
            status: "proposed".to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        atomic_write_json(&proj_dir.join("changes/CHG-201/delta.json"), &delta).unwrap();

        let idx = index::LocalIndex::open(&db_path).unwrap();
        let indexed = idx.reindex_project_from_fs(&proj_dir).unwrap();
        assert_eq!(indexed.project_id, proj.project_id);
        assert!(indexed.exists_on_disk);

        let projects = idx.list_projects().unwrap();
        assert_eq!(projects.len(), 1);

        // Punctuation inside FTS5 query must never error
        let hits = idx
            .search(Some(&proj.project_id), "auth-token:v1", 10)
            .unwrap();
        assert!(hits.len() >= 2, "Expected spec + change hits, got {hits:?}");

        let card_hits = idx.search(None, "支付回调", 10).unwrap();
        assert!(card_hits.iter().any(|h| h.item_id == "TASK-101"));
    }

    #[test]
    fn port_leases_are_unique_idempotent_and_within_range() {
        let dir = TempDirGuard::new("ports");
        let idx = index::LocalIndex::open(&dir.0.join("index.sqlite")).unwrap();

        let p1 = idx.allocate_port("proj_a", "web").unwrap();
        assert!((18100..=18999).contains(&p1));

        // Idempotent for same (project, service)
        let p1_again = idx.allocate_port("proj_a", "web").unwrap();
        assert_eq!(p1, p1_again);

        // Distinct service or project gets another free port
        let p2 = idx.allocate_port("proj_a", "api").unwrap();
        let p3 = idx.allocate_port("proj_b", "web").unwrap();
        assert_ne!(p1, p2);
        assert_ne!(p2, p3);
        assert_ne!(p1, p3);

        let leases = idx.list_port_leases("proj_a").unwrap();
        assert_eq!(leases.len(), 2);
    }

    #[test]
    fn shadow_checkpoint_restore_recovers_files_and_preserves_env_and_metadata() {
        let dir = TempDirGuard::new("cp");
        let proj = &dir.0;
        seed_sample_project(proj, "Checkpoint Demo");
        atomic_write_bytes(&proj.join(".env"), b"LOCAL_SECRET=keep_me_intact\n").unwrap();

        let cp = checkpoint::create_checkpoint(proj, "Initial clean state").unwrap();
        assert!(cp.checkpoint_id.starts_with("CP-"));
        assert!(cp.file_count > 0);
        assert!(cp.sha256.is_some());

        // Mutate and add an extra file, plus delete src/app.ts
        fs::remove_file(proj.join("src/app.ts")).unwrap();
        atomic_write_bytes(&proj.join("extra_dirty.txt"), b"remove on restore").unwrap();
        atomic_write_bytes(&proj.join("AGENTS.md"), b"corrupted").unwrap();

        let report = checkpoint::restore_checkpoint(proj, &cp.checkpoint_id).unwrap();
        assert_eq!(report.restored_checkpoint_id, cp.checkpoint_id);
        assert!(report.safety_checkpoint_id.starts_with("CP-"));
        assert!(report.restored_files_count > 0);

        // Original files restored; dirty file gone; .env intact; safety checkpoint saved
        assert!(proj.join("src/app.ts").is_file());
        assert!(!proj.join("extra_dirty.txt").exists());
        assert!(
            fs::read_to_string(proj.join("AGENTS.md"))
                .unwrap()
                .contains("Rule v1")
        );
        assert_eq!(
            fs::read_to_string(proj.join(".env")).unwrap(),
            "LOCAL_SECRET=keep_me_intact\n"
        );
        let all_cps = checkpoint::list_checkpoints(proj);
        assert!(all_cps.len() >= 2);
    }

    #[test]
    fn template_pack_blocks_secrets_and_living_upgrade_preserves_user_code() {
        let dir = TempDirGuard::new("tpl");
        let tpl_src = dir.0.join("src_tpl");
        fs::create_dir_all(&tpl_src).unwrap();
        seed_sample_project(&tpl_src, "Template Source");

        // Inject a secret pattern into source code -> pack MUST fail
        atomic_write_bytes(
            &tpl_src.join("src/leak.ts"),
            b"export const k = 'sk-secretkey1234567890abcdef';\n",
        )
        .unwrap();
        let blocked_pkg = dir.0.join("blocked.tplpkg");
        let pack_err = template::pack_template(
            &tpl_src,
            &blocked_pkg,
            "web-starter",
            "Web Starter",
            "1.0.0",
            "Starter template",
        )
        .unwrap_err();
        assert!(matches!(pack_err, PmError::SecretDetected(_)));

        // Remove leak and pack v1
        fs::remove_file(tpl_src.join("src/leak.ts")).unwrap();
        let pkg_v1 = dir.0.join("starter-v1.tplpkg");
        let m1 = template::pack_template(
            &tpl_src,
            &pkg_v1,
            "web-starter",
            "Web Starter",
            "1.0.0",
            "Starter v1",
        )
        .unwrap();
        assert_eq!(m1.version, "1.0.0");

        let preview = template::preview_template(&pkg_v1).unwrap();
        assert!(preview.safe_to_import);
        assert!(preview.file_count >= 6);

        // Import v1 into customer workspace
        let dest = dir.0.join("customer_app");
        let import_rep = template::import_template(&pkg_v1, &dest, "My Customer Shop").unwrap();
        assert_eq!(import_rep.project.name, "My Customer Shop");
        assert!(dest.join(".template-lock.json").is_file());
        assert!(
            fs::read_to_string(dest.join("AGENTS.md"))
                .unwrap()
                .contains("My Customer Shop")
        );

        // Customer adds custom business code
        atomic_write_bytes(
            &dest.join("src/customer_logic.ts"),
            b"export const vipDiscount = 0.85;\n",
        )
        .unwrap();

        // Author updates template to v2 (updates AGENTS.md and scaffold/src/app.ts)
        atomic_write_bytes(
            &tpl_src.join("AGENTS.md"),
            b"# AGENTS for {{project_name}}\nRule v2 (upgraded)\n",
        )
        .unwrap();
        atomic_write_bytes(
            &tpl_src.join("src/app.ts"),
            b"// Template author changed non-managed src/app.ts in v2\n",
        )
        .unwrap();
        let pkg_v2 = dir.0.join("starter-v2.tplpkg");
        template::pack_template(
            &tpl_src,
            &pkg_v2,
            "web-starter",
            "Web Starter",
            "2.0.0",
            "Starter v2",
        )
        .unwrap();

        // Living upgrade MUST update managed AGENTS.md, create checkpoint, and preserve customer_logic.ts & non-managed src/app.ts!
        let upg = template::upgrade_template(&dest, &pkg_v2).unwrap();
        assert_eq!(upg.from_version, "1.0.0");
        assert_eq!(upg.to_version, "2.0.0");
        assert!(upg.updated_files.iter().any(|p| p == "AGENTS.md"));
        assert!(upg.preserved_user_files.iter().any(|p| p == "src/customer_logic.ts"));
        assert!(upg.preserved_user_files.iter().any(|p| p == "src/app.ts"));
        assert!(
            fs::read_to_string(dest.join("AGENTS.md"))
                .unwrap()
                .contains("Rule v2 (upgraded)")
        );
        assert_eq!(
            fs::read_to_string(dest.join("src/customer_logic.ts")).unwrap(),
            "export const vipDiscount = 0.85;\n"
        );
        // Verify redact_secrets sanity
        assert_ne!(redact_secrets("sk-1234567890abcdef"), "sk-1234567890abcdef");
    }

    #[test]
    fn secret_store_never_writes_values_into_project_dir_and_lists_keys_only() {
        let dir = TempDirGuard::new("secrets");
        let proj = dir.0.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let p = seed_sample_project(&proj, "Secrets Demo");

        let backend = secrets::SecretBackend::ProfileFileVault {
            vault_path: dir.0.join("isolated-vault.json"),
        };

        let secret_val = "super_secret_token_998877";
        let status = secrets::set_secret(
            &backend,
            &proj,
            &p.project_id,
            "dev",
            "OPENAI_API_KEY",
            secret_val,
        )
        .unwrap();
        assert!(status.configured);
        assert_eq!(status.revision, 1);

        // Verify project directory contains ZERO trace of raw secret value
        let schema_raw = fs::read_to_string(proj.join(".wpmmcc-dev/env-schema.json")).unwrap();
        assert!(!schema_raw.contains(secret_val));
        assert!(schema_raw.contains("OPENAI_API_KEY"));

        // L0 list returns key metadata without raw value
        let keys = secrets::list_secret_keys(&backend, &proj, &p.project_id, Some("dev")).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key, "OPENAI_API_KEY");
        assert!(keys[0].configured);

        // Internal runtime resolution succeeds
        let resolved = secrets::resolve_runtime_secrets(&backend, &proj, &p.project_id, "dev");
        assert_eq!(
            resolved.get("OPENAI_API_KEY").map(String::as_str),
            Some(secret_val)
        );
    }

    #[test]
    fn echo_suppressor_gates_recent_self_writes_and_write_lock_serializes() {
        let dir = TempDirGuard::new("watch-lock");
        let proj = dir.0.join("proj");
        fs::create_dir_all(proj.join("board")).unwrap();

        let _lock = lock::ProjectWriteLock::acquire(&proj).unwrap();

        let suppressor = watcher::EchoSuppressor::new();
        let file = proj.join("board/TASK-1.json");
        suppressor.mark_self_write(&file);
        assert!(suppressor.is_suppressed(&file, std::time::Duration::from_millis(500)));
        assert!(!suppressor.is_suppressed(
            &proj.join("issues/ISS-1.json"),
            std::time::Duration::from_millis(500)
        ));
    }

    #[test]
    fn official_templates_all_pack_import_and_support_living_upgrade() {
        use std::collections::HashMap;
        use walkdir::WalkDir;

        let dir = TempDirGuard::new("official-tpls");
        let list = official_templates::list_official_templates();
        assert_eq!(list.len(), 45);
        assert!(list.iter().all(|t| !t.requires_login));
        assert!(list.iter().all(|t| !t.category.trim().is_empty()));

        let mut counts: HashMap<String, usize> = HashMap::new();
        for tpl in &list {
            *counts.entry(tpl.profile.as_str().to_string()).or_default() += 1;
        }
        // Batch-1 + batch-2 (5 new runnable CMS/OSS stacks per profile)
        assert_eq!(counts.get("web").copied(), Some(10));
        assert_eq!(counts.get("script").copied(), Some(7));
        assert_eq!(counts.get("ai-llm").copied(), Some(7));
        assert_eq!(counts.get("monorepo").copied(), Some(7));
        assert_eq!(counts.get("app").copied(), Some(7));
        assert_eq!(counts.get("hardware").copied(), Some(7));

        let expected_ids = [
            "official-web-vite-api",
            "official-web-wordpress-cms",
            "official-web-headless-cms",
            "official-web-astro-docs",
            "official-web-admin-saas",
            "official-web-ghost-cms",
            "official-web-drupal-cms",
            "official-web-wikijs",
            "official-web-bookstack",
            "official-web-nocodb",
            "official-script-python-uv",
            "official-script-etl-batch",
            "official-script-minio-objects",
            "official-script-postgres-jobs",
            "official-script-rabbitmq-worker",
            "official-script-meilisearch-index",
            "official-script-n8n-workflows",
            "official-ai-llm-rag",
            "official-ai-mcp-agent",
            "official-ai-chromadb",
            "official-ai-weaviate",
            "official-ai-typesense",
            "official-ai-redis-stack",
            "official-ai-flowise",
            "official-monorepo-fullstack",
            "official-monorepo-cms-store",
            "official-monorepo-umami",
            "official-monorepo-listmonk",
            "official-monorepo-metabase",
            "official-monorepo-appsmith",
            "official-monorepo-grafana-loki",
            "official-app-flutter",
            "official-app-tauri-desktop",
            "official-app-pocketbase",
            "official-app-supabase-lite",
            "official-app-hasura",
            "official-app-postgrest",
            "official-app-surrealdb",
            "official-hardware-pio",
            "official-hardware-iot-telemetry",
            "official-hardware-nodered",
            "official-hardware-zigbee2mqtt",
            "official-hardware-influx-telegraf",
            "official-hardware-homeassistant",
            "official-hardware-mosquitto-grafana",
        ];
        for expected_id in expected_ids {
            assert!(
                list.iter().any(|t| t.template_id == expected_id),
                "missing official template {expected_id}"
            );
        }

        for tpl in &list {
            let dest = dir.0.join(&tpl.template_id);
            let rep = official_templates::instantiate_official_template(
                &tpl.template_id,
                &dest,
                "官方模板测试项目",
            )
            .unwrap();
            assert_eq!(rep.template_id, tpl.template_id);
            assert!(dest.join("wpmmcc.json").is_file());
            assert!(dest.join("workspace.toml").is_file());
            assert!(dest.join("run.json").is_file());
            assert!(dest.join(".env.prod.example").is_file());
            assert!(dest.join("AGENTS.md").is_file());
            assert!(dest.join(".template-lock.json").is_file());
            assert!(!dest.join(".env").exists());

            // Verify zero secret leakage across all generated files
            for entry in WalkDir::new(&dest).into_iter().filter_map(Result::ok) {
                if entry.file_type().is_file()
                    && let Ok(text) = fs::read_to_string(entry.path())
                {
                    let redacted = redact_secrets(&text);
                    if entry.file_name() == ".template-lock.json" {
                        // `.template-lock.json` legitimately records local `source_path`,
                        // whose user home prefix (e.g. Windows `C:\Users\...\AppData\Local\Temp`)
                        // is scrubbed to `~` by `redact_secrets`; assert zero secret tokens leaked.
                        assert!(
                            !redacted.contains("[REDACTED]"),
                            "secret pattern leaked in {} ({}): {redacted}",
                            entry.path().display(),
                            tpl.template_id
                        );
                    } else {
                        assert_eq!(
                            redacted,
                            text,
                            "secret pattern leaked in {} ({})",
                            entry.path().display(),
                            tpl.template_id
                        );
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn iss02_sandbox_blocks_parent_nested_target_and_delete_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = TempDirGuard::new("iss02-sandbox");
        let root = dir.0.join("workspace");
        let outside = dir.0.join("outside");
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let outside_victim = outside.join("victim.txt");
        fs::write(&outside_victim, "ORIGINAL_OUTSIDE").unwrap();

        // 1. Pre-existing parent symlink escaping sandbox: linked/marker.txt
        symlink(&outside, root.join("linked")).unwrap();
        assert!(matches!(
            resolve_sandbox_path_no_symlink(&root, "linked/marker.txt"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(matches!(
            atomic_write_bytes_in_sandbox(&root, "linked/marker.txt", b"pwned"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!outside.join("marker.txt").exists());

        // 2. Nested symlink: a/b/linked/file.txt
        symlink(&outside, root.join("a/b/linked")).unwrap();
        assert!(matches!(
            atomic_write_bytes_in_sandbox(&root, "a/b/linked/file.txt", b"pwned"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!outside.join("file.txt").exists());

        // 3. Symlinked target file (live and dangling)
        symlink(&outside_victim, root.join("sym_live.txt")).unwrap();
        symlink(outside.join("dangling_new.txt"), root.join("sym_dangling.txt")).unwrap();
        assert!(matches!(
            atomic_write_bytes_in_sandbox(&root, "sym_live.txt", b"overwrite"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(matches!(
            atomic_write_bytes_in_sandbox(&root, "sym_dangling.txt", b"create"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert_eq!(fs::read_to_string(&outside_victim).unwrap(), "ORIGINAL_OUTSIDE");
        assert!(!outside.join("dangling_new.txt").exists());

        // 4. Symlinked deletion target (direct symlink AND via symlinked parent)
        assert!(matches!(
            remove_file_in_sandbox(&root, "sym_live.txt"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(matches!(
            remove_file_in_sandbox(&root, "linked/victim.txt"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert_eq!(fs::read_to_string(&outside_victim).unwrap(), "ORIGINAL_OUTSIDE");

        // 5. Template import into directory containing symlink parent MUST fail without writing outside
        let tpl_src = dir.0.join("tpl-src");
        fs::create_dir_all(&tpl_src).unwrap();
        seed_sample_project(&tpl_src, "Symlink Tpl");
        atomic_write_bytes(&tpl_src.join("linked/marker.txt"), b"from-template").unwrap();
        let pkg = dir.0.join("sym.tplpkg");
        template::pack_template(&tpl_src, &pkg, "sym-tpl", "Sym Tpl", "1.0.0", "test").unwrap();

        let imp_dest = dir.0.join("imp-dest");
        fs::create_dir_all(&imp_dest).unwrap();
        symlink(&outside, imp_dest.join("linked")).unwrap();
        assert!(matches!(
            template::import_template(&pkg, &imp_dest, "Dest"),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!outside.join("marker.txt").exists());

        // 6. Checkpoint restore blocked when target path becomes a symlink
        let cp_proj = dir.0.join("cp-proj");
        fs::create_dir_all(&cp_proj).unwrap();
        seed_sample_project(&cp_proj, "CP Sym");
        atomic_write_bytes(&cp_proj.join("linked/marker.txt"), b"inside-safe").unwrap();
        let cp = checkpoint::create_checkpoint(&cp_proj, "before-sym").unwrap();
        fs::remove_dir_all(cp_proj.join("linked")).unwrap();
        symlink(&outside, cp_proj.join("linked")).unwrap();
        assert!(matches!(
            checkpoint::restore_checkpoint(&cp_proj, &cp.checkpoint_id),
            Err(PmError::SecurityBlocked(_))
        ));
        assert!(!outside.join("marker.txt").exists());
    }

    #[test]
    fn iss01_l3_tickets_sqlite_single_use_and_strict_binding() {
        let dir = TempDirGuard::new("l3-tickets");
        let idx = index::LocalIndex::open(&dir.0.join("index.sqlite")).unwrap();

        idx.insert_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_a", 1000, 5000)
            .unwrap();
        assert_eq!(idx.get_l3_ticket_expiry("l3t_1").unwrap(), Some(5000));

        // Wrong command / project / params / expired all fail without consuming!
        assert!(!idx.consume_l3_ticket("l3t_1", "secret.set", "/proj/a", "hash_a", 2000).unwrap());
        assert!(!idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/b", "hash_a", 2000).unwrap());
        assert!(!idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_b", 2000).unwrap());
        assert!(!idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_a", 5001).unwrap());

        // Valid consume succeeds ONCE
        assert!(idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_a", 2000).unwrap());
        // Replay MUST fail
        assert!(!idx.consume_l3_ticket("l3t_1", "spec.freeze", "/proj/a", "hash_a", 2001).unwrap());
    }

    #[test]
    fn iss21_allocate_port_with_hint_avoids_leased_and_live_bound_ports() {
        let dir = TempDirGuard::new("port-hints");
        let idx = index::LocalIndex::open(&dir.0.join("index.sqlite")).unwrap();

        // Bind a live TCP listener on a port in 18100..=18999
        let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = u32::from(live_listener.local_addr().unwrap().port());

        // Hinting a live-bound port must fall back to a free port in 18100..=18999
        let p_live_fallback = idx
            .allocate_port_with_hint("proj_live", "web", Some(live_port))
            .unwrap();
        assert_ne!(p_live_fallback, live_port);
        assert!((18100..=18999).contains(&p_live_fallback));

        // Hinting a free preferred port honors it for Project 1, then allocates a different port for Project 2
        let free_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pref = u32::from(free_probe.local_addr().unwrap().port());
        drop(free_probe);

        let p1 = idx
            .allocate_port_with_hint("proj_1", "db", Some(pref))
            .unwrap();
        assert_eq!(p1, pref);

        let p2 = idx
            .allocate_port_with_hint("proj_2", "db", Some(pref))
            .unwrap();
        assert_ne!(p2, pref);
        assert!((18100..=18999).contains(&p2));
    }

    #[test]
    fn sa08_upsert_and_reindex_replace_stale_root_path_without_unique_conflict() {
        let dir = TempDirGuard::new("sa08-root-unique");
        let proj_dir = dir.0.join("shared_dir");
        fs::create_dir_all(&proj_dir).unwrap();
        let idx = index::LocalIndex::open(&dir.0.join("index.sqlite")).unwrap();

        let p1 = seed_sample_project(&proj_dir, "First Init");
        idx.reindex_project_from_fs(&proj_dir).unwrap();
        assert_eq!(idx.list_projects().unwrap().len(), 1);

        // Re-initialize same directory with a brand-new project_id!
        let p2 = seed_sample_project(&proj_dir, "Second Init");
        assert_ne!(p1.project_id, p2.project_id);

        // Both upsert_project AND reindex_project_from_fs MUST succeed with ZERO UNIQUE constraint error!
        idx.upsert_project(&p2, &proj_dir).unwrap();
        let listed = idx.list_projects().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].project_id, p2.project_id);

        let p3 = seed_sample_project(&proj_dir, "Third Init");
        idx.reindex_project_from_fs(&proj_dir).unwrap();
        let listed2 = idx.list_projects().unwrap();
        assert_eq!(listed2.len(), 1);
        assert_eq!(listed2[0].project_id, p3.project_id);

        // Also check placeholder smoke_demo label
        let run_json = render_default_run_json(ProjectProfile::Web);
        assert!(run_json.contains("示例占位自检（非真实业务测试）"));
        assert!(run_json.contains("wpmmcc-dev smoke check ok"));
    }
}
