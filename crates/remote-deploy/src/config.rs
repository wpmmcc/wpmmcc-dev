//! Declarative zero-plaintext remote target inventory (`remote-targets.json`)
//! and per-project deployment plan & proposal storage (`remote-plan.json`).

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options};
use wpmmcc_pm_engine::secrets::SecretBackend;
use wpmmcc_pm_engine::{atomic_write_json, create_dir_in_sandbox, resolve_sandbox_path_no_symlink};
use wpmmcc_protocol::{
    RemoteDeployBriefSummary, RemotePlanProfileDto, RemotePlanProposalSummaryDto,
    RemotePlanReportDto, RemoteStagingLeaseDto, RemoteTargetPanelSummary, RemoteTargetSshSummary,
    RemoteTargetSummaryDto,
};

use crate::broker;
use crate::error::RemoteDeployError;

const REMOTE_TARGETS_REL: &str = "remote-targets.json";
const REMOTE_PLAN_REL: &str = ".wpmmcc-dev/remote-plan.json";
const REMOTE_DELTAS_DIR_REL: &str = ".wpmmcc-dev/remote-plan-deltas";

pub const VALID_CONNECTION_KINDS: &[&str] = &[
    "ssh",
    "panel_1panel_v2",
    "panel_bt_aapanel",
    "panel_coolify_v4",
    "panel_dokploy",
    "panel_komodo",
    "panel_portainer",
    "panel_caddy_admin",
    "panel_casaos",
];

pub const VALID_STRATEGIES: &[&str] = &[
    "direct_ssh_container",
    "direct_ssh_native",
    "panel_connector",
    "multi_split",
    "multi_cluster",
];

/// On-disk SSH metadata (stores only Keyring index reference strings, zero private keys).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSshConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub host_key_sha256: Option<String>,
    #[serde(default)]
    pub ssh_key_ref: Option<String>,
    #[serde(default)]
    pub passphrase_ref: Option<String>,
    #[serde(default)]
    pub password_ref: Option<String>,
}

/// On-disk panel API connector metadata (stores only Keyring index reference strings, zero tokens).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPanelConfig {
    pub api_base: String,
    #[serde(default)]
    pub tls_insecure: bool,
    #[serde(default)]
    pub endpoint_id: Option<String>,
    #[serde(default)]
    pub api_token_ref: Option<String>,
}

/// Persisted global target node / panel entry in `~/.wpmmcc-dev[-<profile>]/remote-targets.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRemoteTarget {
    pub target_id: String,
    pub display_name: String,
    pub env_tier: String,
    pub connection_kind: String,
    pub host: String,
    #[serde(default)]
    pub mesh_ip: Option<String>,
    pub port: u16,
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub ssh_config: Option<StoredSshConfig>,
    #[serde(default)]
    pub panel_config: Option<StoredPanelConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteTargetsStore {
    pub schema_version: String,
    #[serde(default)]
    pub targets: Vec<StoredRemoteTarget>,
}

impl Default for RemoteTargetsStore {
    fn default() -> Self {
        Self {
            schema_version: "1.0".to_string(),
            targets: Vec::new(),
        }
    }
}

/// Persisted `<project>/.wpmmcc-dev/remote-plan.json` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRemotePlan {
    pub schema_version: String,
    pub revision: u32,
    pub active_profile: String,
    #[serde(default)]
    pub profiles: Vec<RemotePlanProfileDto>,
}

impl Default for StoredRemotePlan {
    fn default() -> Self {
        Self {
            schema_version: "1.0".to_string(),
            revision: 1,
            active_profile: "default".to_string(),
            profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPlanProposal {
    pub proposal_id: String,
    pub proposed_by: String,
    pub created_at: String,
    pub base_revision: u32,
    pub summary_plain: String,
    pub diff_lines: Vec<String>,
    pub status: String,
    pub plan_profile: RemotePlanProfileDto,
}

fn default_true() -> bool {
    true
}

/// Validate identifier characters strictly (`[A-Za-z0-9_-]`, 1..=64 chars).
pub fn validate_identifier(raw: &str, label: &str) -> Result<String, RemoteDeployError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 64
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(RemoteDeployError::InvalidParam(format!(
            "{label} 非法（仅允许 1..=64 位 ASCII 字母/数字/连字符/下划线）: `{raw}`"
        )));
    }
    Ok(clean.to_string())
}

pub fn validate_env_tier(raw: &str) -> Result<String, RemoteDeployError> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "staging" | "production" => Ok(norm),
        "prod" => Ok("production".to_string()),
        _ => Err(RemoteDeployError::InvalidParam(format!(
            "env_tier 仅支持 `staging` 或 `production`，收到: `{raw}`"
        ))),
    }
}

pub fn validate_connection_kind(raw: &str) -> Result<String, RemoteDeployError> {
    let norm = raw.trim().to_ascii_lowercase();
    if VALID_CONNECTION_KINDS.contains(&norm.as_str()) {
        Ok(norm)
    } else {
        Err(RemoteDeployError::InvalidParam(format!(
            "不支持的远端连接类型 `{raw}`，可选: {}",
            VALID_CONNECTION_KINDS.join(", ")
        )))
    }
}

pub fn validate_strategy(raw: &str) -> Result<String, RemoteDeployError> {
    let norm = raw.trim().to_ascii_lowercase();
    if VALID_STRATEGIES.contains(&norm.as_str()) {
        Ok(norm)
    } else {
        Err(RemoteDeployError::InvalidParam(format!(
            "不支持的部署方案类型 `{raw}`，可选: {}",
            VALID_STRATEGIES.join(", ")
        )))
    }
}

pub fn validate_safe_host(raw: &str) -> Result<String, RemoteDeployError> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.contains(char::is_whitespace)
        || clean.contains([';', '|', '&', '$', '`', '\'', '"', '<', '>', '\\', '\0'])
    {
        return Err(RemoteDeployError::InvalidParam(format!(
            "远端主机地址包含非法字符: `{raw}`"
        )));
    }
    Ok(clean.to_string())
}

/// OpenSSH-style host-key pin (`SHA256:…`) as emitted by `russh` fingerprints.
///
/// T11 registration polish: credentials may only be stored alongside a validated pin.
pub fn validate_host_key_sha256(raw: &str) -> Result<String, RemoteDeployError> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err(RemoteDeployError::InvalidParam(
            "host_key_sha256 不能为空（SSH 凭据登记前须人工钉扎主机指纹）".into(),
        ));
    }
    let Some(b64) = clean.strip_prefix("SHA256:") else {
        return Err(RemoteDeployError::InvalidParam(format!(
            "host_key_sha256 须为 `SHA256:` 前缀的 OpenSSH 指纹，收到: `{clean}`"
        )));
    };
    if b64.is_empty()
        || !b64
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        || b64.len() > 128
    {
        return Err(RemoteDeployError::InvalidParam(format!(
            "host_key_sha256 指纹正文非法: `{clean}`"
        )));
    }
    Ok(clean.to_string())
}

/// Resolve the SSH host-key pin for registration.
///
/// Stub targets (no credential material in this upsert) may omit the pin so first-trust
/// probe can observe a fingerprint. Supplying password/privkey/passphrase requires a pin
/// from the request or an already-stored pin on the existing target.
pub fn resolve_ssh_host_key_for_registration(
    request_fp: Option<&str>,
    existing_fp: Option<&str>,
    stores_credential_material: bool,
) -> Result<Option<String>, RemoteDeployError> {
    if let Some(raw) = request_fp.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(validate_host_key_sha256(raw)?));
    }
    if let Some(raw) = existing_fp.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(validate_host_key_sha256(raw)?));
    }
    if stores_credential_material {
        return Err(RemoteDeployError::InvalidParam(
            "登记 SSH 口令/私钥前必须提供已核对的 host_key_sha256（拒绝未钉扎凭据入库）".into(),
        ));
    }
    Ok(None)
}

/// Object keys that must never appear as plaintext secret payloads in on-disk remote JSON.
const FORBIDDEN_PLAINTEXT_SECRET_KEYS: &[&str] = &[
    "ssh_password",
    "ssh_privkey",
    "ssh_passphrase",
    "panel_api_token",
    "private_key",
    "password",
];

fn key_is_forbidden_plaintext_secret(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    FORBIDDEN_PLAINTEXT_SECRET_KEYS
        .iter()
        .any(|k| lower == *k)
}

/// Fail-closed scan: refuse to persist remote inventory/plan JSON that embeds plaintext secrets.
///
/// Allows index refs (`password_ref`, `has_password`, `ssh_key_ref`, …) and vault URIs.
pub fn refuse_plaintext_secret_fields(
    value: &serde_json::Value,
    context: &str,
) -> Result<(), RemoteDeployError> {
    fn walk(node: &serde_json::Value, context: &str) -> Result<(), RemoteDeployError> {
        match node {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    if key_is_forbidden_plaintext_secret(key) {
                        return Err(RemoteDeployError::SecurityBlocked(format!(
                            "{context}: 禁止将明文密钥字段 `{key}` 写入项目/台账文件（仅允许 vault/keyring 引用）"
                        )));
                    }
                    walk(child, context)?;
                }
                Ok(())
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(item, context)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    walk(value, context)
}

pub fn targets_store_path(data_dir: &Path) -> PathBuf {
    data_dir.join(REMOTE_TARGETS_REL)
}

pub fn load_targets_store(data_dir: &Path) -> Result<RemoteTargetsStore, RemoteDeployError> {
    let path = targets_store_path(data_dir);
    if !path.exists() {
        return Ok(RemoteTargetsStore::default());
    }
    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() {
        return Err(RemoteDeployError::SecurityBlocked(format!(
            "拒绝读取符号链接型目标配置文件: {}",
            path.display()
        )));
    }
    let raw = fs::read_to_string(&path)?;
    let parsed: RemoteTargetsStore = serde_json::from_str(&raw)?;
    Ok(parsed)
}

pub fn save_targets_store(
    data_dir: &Path,
    store: &RemoteTargetsStore,
) -> Result<(), RemoteDeployError> {
    fs::create_dir_all(data_dir)?;
    let path = targets_store_path(data_dir);
    let value = serde_json::to_value(store)?;
    refuse_plaintext_secret_fields(&value, "remote-targets.json")?;
    let bytes = serde_json::to_vec_pretty(&value)?;
    let opts = AtomicWriteOptions {
        mode: Some(0o600),
        symlink_policy: SymlinkPolicy::RejectSymlink,
        ..Default::default()
    };
    atomic_write_bytes_with_options(&path, &bytes, &opts)?;
    Ok(())
}

/// Convert stored target definition into zero-plaintext `RemoteTargetSummaryDto` by checking Keyring availability.
pub fn summarize_target(
    target: &StoredRemoteTarget,
    secrets: &SecretBackend,
) -> Result<RemoteTargetSummaryDto, RemoteDeployError> {
    let ssh = if let Some(s) = &target.ssh_config {
        Some(RemoteTargetSshSummary {
            port: s.port,
            username: s.username.clone(),
            host_key_sha256: s.host_key_sha256.clone(),
            has_privkey: broker::has_remote_secret(secrets, &target.target_id, "ssh_privkey")?,
            has_passphrase: broker::has_remote_secret(secrets, &target.target_id, "ssh_passphrase")?,
            has_password: broker::has_remote_secret(secrets, &target.target_id, "ssh_password")?,
        })
    } else {
        None
    };

    let panel = if let Some(p) = &target.panel_config {
        Some(RemoteTargetPanelSummary {
            api_base: p.api_base.clone(),
            tls_insecure: p.tls_insecure,
            endpoint_id: p.endpoint_id.clone(),
            has_api_token: broker::has_remote_secret(secrets, &target.target_id, "panel_token")?,
        })
    } else {
        None
    };

    Ok(RemoteTargetSummaryDto {
        target_id: target.target_id.clone(),
        display_name: target.display_name.clone(),
        env_tier: target.env_tier.clone(),
        connection_kind: target.connection_kind.clone(),
        host: target.host.clone(),
        mesh_ip: target.mesh_ip.clone(),
        port: target.port,
        os: target.os.clone(),
        arch: target.arch.clone(),
        capabilities: target.capabilities.clone(),
        labels: target.labels.clone(),
        ssh,
        panel,
    })
}

pub fn load_remote_plan(project_root: &Path) -> Result<StoredRemotePlan, RemoteDeployError> {
    let path = resolve_sandbox_path_no_symlink(project_root, REMOTE_PLAN_REL)?;
    if !path.exists() {
        return Ok(StoredRemotePlan::default());
    }
    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() {
        return Err(RemoteDeployError::SecurityBlocked(
            "remote-plan.json 禁止为符号链接".to_string(),
        ));
    }
    let raw = fs::read_to_string(&path)?;
    let parsed: StoredRemotePlan = serde_json::from_str(&raw)?;
    Ok(parsed)
}

pub fn save_remote_plan(
    project_root: &Path,
    plan: &StoredRemotePlan,
) -> Result<(), RemoteDeployError> {
    let _ = create_dir_in_sandbox(project_root, ".wpmmcc-dev")?;
    let path = resolve_sandbox_path_no_symlink(project_root, REMOTE_PLAN_REL)?;
    let value = serde_json::to_value(plan)?;
    refuse_plaintext_secret_fields(&value, "remote-plan.json")?;
    atomic_write_json(&path, &value)?;
    Ok(())
}

pub fn validate_plan_profile(
    profile: &RemotePlanProfileDto,
    targets: &RemoteTargetsStore,
) -> Result<(), RemoteDeployError> {
    validate_identifier(&profile.profile_name, "profile_name")?;
    validate_env_tier(&profile.env_tier)?;
    validate_strategy(&profile.strategy)?;
    for b in &profile.bindings {
        validate_identifier(&b.service_id, "service_id")?;
        validate_identifier(&b.target_id, "target_id")?;
        if !targets.targets.iter().any(|t| t.target_id == b.target_id) {
            return Err(RemoteDeployError::NotFound(format!(
                "服务 `{}` 绑定的远端目标 `{}` 未在目标清册中登记",
                b.service_id, b.target_id
            )));
        }
    }
    // Validate DAG cycle-freeness eagerly
    crate::topology::build_deployment_waves(profile)?;
    Ok(())
}

/// Render human-readable line-by-line configuration diff when proposing or applying a remote plan edit.
pub fn compute_profile_diff_lines(
    old_prof: Option<&RemotePlanProfileDto>,
    new_prof: &RemotePlanProfileDto,
) -> Vec<String> {
    let mut lines = Vec::new();
    match old_prof {
        None => {
            lines.push(format!(
                "+ 新增方案 `{}` (层级: {}, 策略: {})",
                new_prof.profile_name, new_prof.env_tier, new_prof.strategy
            ));
            for b in &new_prof.bindings {
                lines.push(format!(
                    "+ 绑定服务 `{}` -> 目标 `{}` ({})",
                    b.service_id, b.target_id, b.runtime_mode
                ));
            }
        }
        Some(old) => {
            if old.env_tier != new_prof.env_tier {
                lines.push(format!("~ 环境层级: {} -> {}", old.env_tier, new_prof.env_tier));
            }
            if old.strategy != new_prof.strategy {
                lines.push(format!("~ 部署策略: {} -> {}", old.strategy, new_prof.strategy));
            }
            if old.domain != new_prof.domain {
                lines.push(format!(
                    "~ 绑定域名: {:?} -> {:?}",
                    old.domain, new_prof.domain
                ));
            }
            if old.preserve_volumes != new_prof.preserve_volumes {
                lines.push(format!(
                    "! 数据卷保护开关: {} -> {}",
                    old.preserve_volumes, new_prof.preserve_volumes
                ));
            }
            if old.preserve_remote_env != new_prof.preserve_remote_env {
                lines.push(format!(
                    "! 远端 .env 防覆盖: {} -> {}",
                    old.preserve_remote_env, new_prof.preserve_remote_env
                ));
            }
            for nb in &new_prof.bindings {
                match old.bindings.iter().find(|ob| ob.service_id == nb.service_id) {
                    None => lines.push(format!(
                        "+ 新增服务绑定 `{}` -> `{}` ({})",
                        nb.service_id, nb.target_id, nb.runtime_mode
                    )),
                    Some(ob) => {
                        if ob.target_id != nb.target_id || ob.runtime_mode != nb.runtime_mode || ob.panel_driver != nb.panel_driver {
                            lines.push(format!(
                                "~ 服务 `{}`: `{}/{}` ({:?}) -> `{}/{}` ({:?})",
                                nb.service_id,
                                ob.target_id,
                                ob.runtime_mode,
                                ob.panel_driver,
                                nb.target_id,
                                nb.runtime_mode,
                                nb.panel_driver
                            ));
                        }
                    }
                }
            }
            for ob in &old.bindings {
                if !new_prof.bindings.iter().any(|nb| nb.service_id == ob.service_id) {
                    lines.push(format!("- 移除服务绑定 `{}` (原在 `{}`)", ob.service_id, ob.target_id));
                }
            }
            if lines.is_empty() {
                lines.push("（配置属性微调或保持一致）".to_string());
            }
        }
    }
    lines
}

/// Submit an L1 configuration change proposal from Agent or user CLI without modifying active plan yet.
pub fn propose_plan_delta(
    project_root: &Path,
    targets: &RemoteTargetsStore,
    proposed_by: &str,
    expected_revision: Option<u32>,
    summary_plain: &str,
    plan_profile: RemotePlanProfileDto,
) -> Result<RemotePlanProposalSummaryDto, RemoteDeployError> {
    validate_plan_profile(&plan_profile, targets)?;
    let plan = load_remote_plan(project_root)?;
    if let Some(exp) = expected_revision
        && exp != plan.revision
    {
        return Err(RemoteDeployError::VersionConflict(format!(
            "期望方案 revision={exp}，当前实际为 {}",
            plan.revision
        )));
    }
    let old_prof = plan
        .profiles
        .iter()
        .find(|p| p.profile_name == plan_profile.profile_name);
    let diff_lines = compute_profile_diff_lines(old_prof, &plan_profile);
    let proposal_id = format!("rdelta_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let created_at = Utc::now().to_rfc3339();
    let stored = StoredPlanProposal {
        proposal_id: proposal_id.clone(),
        proposed_by: proposed_by.to_string(),
        created_at: created_at.clone(),
        base_revision: plan.revision,
        summary_plain: summary_plain.trim().to_string(),
        diff_lines: diff_lines.clone(),
        status: "pending".to_string(),
        plan_profile: plan_profile.clone(),
    };
    let _ = create_dir_in_sandbox(project_root, REMOTE_DELTAS_DIR_REL)?;
    let rel = format!("{REMOTE_DELTAS_DIR_REL}/{proposal_id}.json");
    let path = resolve_sandbox_path_no_symlink(project_root, &rel)?;
    let value = serde_json::to_value(&stored)?;
    refuse_plaintext_secret_fields(&value, "remote-plan-deltas")?;
    atomic_write_json(&path, &value)?;

    Ok(RemotePlanProposalSummaryDto {
        proposal_id,
        proposed_by: stored.proposed_by,
        created_at,
        base_revision: stored.base_revision,
        profile_name: plan_profile.profile_name,
        summary_plain: stored.summary_plain,
        diff_lines,
        status: "pending".to_string(),
    })
}

pub fn list_pending_proposals(project_root: &Path) -> Result<Vec<StoredPlanProposal>, RemoteDeployError> {
    let dir = resolve_sandbox_path_no_symlink(project_root, REMOTE_DELTAS_DIR_REL)?;
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if fs::symlink_metadata(&path)
            .ok()
            .is_some_and(|m| m.file_type().is_symlink())
        {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(p) = serde_json::from_str::<StoredPlanProposal>(&raw)
            && p.status == "pending"
        {
            out.push(p);
        }
    }
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(out)
}

/// Apply either an approved proposal (`proposal_id`) or a direct L3 `plan_profile` mutation.
pub fn apply_plan_change(
    project_root: &Path,
    targets: &RemoteTargetsStore,
    proposal_id: Option<&str>,
    expected_revision: Option<u32>,
    direct_profile: Option<RemotePlanProfileDto>,
    activate_profile: Option<&str>,
) -> Result<StoredRemotePlan, RemoteDeployError> {
    let mut plan = load_remote_plan(project_root)?;
    if let Some(exp) = expected_revision
        && exp != plan.revision
    {
        return Err(RemoteDeployError::VersionConflict(format!(
            "方案更新并发冲突：期望 revision={exp}，当前为 {}",
            plan.revision
        )));
    }

    let mut applied_proposal_path: Option<(PathBuf, StoredPlanProposal)> = None;
    let next_profile = if let Some(pid) = proposal_id.map(str::trim).filter(|s| !s.is_empty()) {
        let safe_pid = validate_identifier(pid, "proposal_id")?;
        let rel = format!("{REMOTE_DELTAS_DIR_REL}/{safe_pid}.json");
        let path = resolve_sandbox_path_no_symlink(project_root, &rel)?;
        if !path.is_file() {
            return Err(RemoteDeployError::NotFound(format!(
                "未找到待审部署提案 `{safe_pid}`"
            )));
        }
        let mut prop: StoredPlanProposal = serde_json::from_str(&fs::read_to_string(&path)?)?;
        if prop.status != "pending" {
            return Err(RemoteDeployError::InvalidParam(format!(
                "提案 `{safe_pid}` 状态为 `{}`，无法重复应用",
                prop.status
            )));
        }
        if prop.base_revision != plan.revision {
            return Err(RemoteDeployError::VersionConflict(format!(
                "提案 `{safe_pid}` 基于旧版本 rev={} 起草，当前已为 rev={}，请重新核对并提新草案",
                prop.base_revision, plan.revision
            )));
        }
        prop.status = "applied".to_string();
        let prof = prop.plan_profile.clone();
        applied_proposal_path = Some((path, prop));
        Some(prof)
    } else {
        direct_profile
    };

    if let Some(prof) = next_profile {
        validate_plan_profile(&prof, targets)?;
        if let Some(slot) = plan
            .profiles
            .iter_mut()
            .find(|p| p.profile_name == prof.profile_name)
        {
            *slot = prof.clone();
        } else {
            plan.profiles.push(prof.clone());
        }
        if let Some(act) = activate_profile.map(str::trim).filter(|s| !s.is_empty()) {
            plan.active_profile = act.to_string();
        } else if !plan.profiles.iter().any(|p| p.profile_name == plan.active_profile) {
            plan.active_profile = prof.profile_name.clone();
        }
    } else if let Some(act) = activate_profile.map(str::trim).filter(|s| !s.is_empty()) {
        if !plan.profiles.iter().any(|p| p.profile_name == act) {
            return Err(RemoteDeployError::NotFound(format!(
                "未找到部署方案 `{act}`"
            )));
        }
        plan.active_profile = act.to_string();
    } else {
        return Err(RemoteDeployError::InvalidParam(
            "apply 需要提供 `proposal_id`、`plan_profile` 或 `activate_profile` 之一".to_string(),
        ));
    }

    plan.revision = plan.revision.saturating_add(1);
    save_remote_plan(project_root, &plan)?;
    if let Some((path, prop)) = applied_proposal_path {
        atomic_write_json(&path, &prop)?;
    }
    Ok(plan)
}

pub fn build_plan_report(
    project_id: &str,
    project_root: &Path,
    active_lease: Option<RemoteStagingLeaseDto>,
) -> Result<RemotePlanReportDto, RemoteDeployError> {
    let plan = load_remote_plan(project_root)?;
    let pending = list_pending_proposals(project_root)?
        .into_iter()
        .map(|p| RemotePlanProposalSummaryDto {
            proposal_id: p.proposal_id,
            proposed_by: p.proposed_by,
            created_at: p.created_at,
            base_revision: p.base_revision,
            profile_name: p.plan_profile.profile_name,
            summary_plain: p.summary_plain,
            diff_lines: p.diff_lines,
            status: p.status,
        })
        .collect();
    Ok(RemotePlanReportDto {
        project_id: project_id.to_string(),
        revision: plan.revision,
        active_profile: plan.active_profile,
        profiles: plan.profiles,
        pending_proposals: pending,
        active_staging_lease: active_lease,
    })
}

pub fn build_brief_summary(
    project_root: &Path,
    data_dir: &Path,
    has_active_staging_lease: bool,
) -> Option<RemoteDeployBriefSummary> {
    let plan = load_remote_plan(project_root).ok()?;
    let active = plan
        .profiles
        .iter()
        .find(|p| p.profile_name == plan.active_profile)
        .or_else(|| plan.profiles.first())?;
    let targets_cnt = load_targets_store(data_dir)
        .map(|s| s.targets.len() as u32)
        .unwrap_or(0);
    let has_pending = list_pending_proposals(project_root)
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    Some(RemoteDeployBriefSummary {
        active_profile: active.profile_name.clone(),
        strategy: active.strategy.clone(),
        env_tier: active.env_tier.clone(),
        target_count: targets_cnt,
        binding_count: active.bindings.len() as u32,
        has_pending_proposal: has_pending,
        has_active_staging_lease,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wpmmcc_protocol::RemoteServiceBindingDto;

    #[test]
    fn proposal_diff_and_revision_optimistic_lock_work_without_plaintext_secrets() {
        let dir = std::env::temp_dir().join(format!("wpmmcc-rd-cfg-{}", Uuid::new_v4().simple()));
        let data_dir = dir.join("data");
        let proj_dir = dir.join("proj");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&proj_dir).unwrap();

        let store = RemoteTargetsStore {
            schema_version: "1.0".into(),
            targets: vec![StoredRemoteTarget {
                target_id: "stg-1".into(),
                display_name: "Staging 1".into(),
                env_tier: "staging".into(),
                connection_kind: "panel_1panel_v2".into(),
                host: "198.51.100.10".into(),
                mesh_ip: Some("100.64.0.10".into()),
                port: 8443,
                os: Some("linux".into()),
                arch: Some("amd64".into()),
                capabilities: vec!["docker".into()],
                labels: vec![],
                ssh_config: None,
                panel_config: Some(StoredPanelConfig {
                    api_base: "https://panel.stg.example.com".into(),
                    tls_insecure: false,
                    endpoint_id: None,
                    api_token_ref: Some("keyring:wpmmcc.remote.stg-1.panel_token".into()),
                }),
            }],
        };
        save_targets_store(&data_dir, &store).unwrap();
        let raw_targets = fs::read_to_string(targets_store_path(&data_dir)).unwrap();
        assert!(!raw_targets.contains("super-secret"));

        let prof = RemotePlanProfileDto {
            profile_name: "staging".into(),
            env_tier: "staging".into(),
            strategy: "panel_connector".into(),
            domain: Some("stg.example.com".into()),
            tls_mode: "caddy_auto".into(),
            preserve_volumes: true,
            preserve_remote_env: true,
            interconnect: "tailscale_mesh_preferred".into(),
            mirror_preset_override: None,
            bindings: vec![RemoteServiceBindingDto {
                service_id: "api".into(),
                target_id: "stg-1".into(),
                runtime_mode: "panel_managed".into(),
                panel_driver: Some("panel_1panel_v2".into()),
                domain: Some("stg.example.com".into()),
                public_route: Some("/".into()),
                tls_mode: Some("caddy_auto".into()),
                expose_policy: "public_tls".into(),
                depends_on: vec![],
                cross_node_env_map: Default::default(),
            }],
            cluster_spec: None,
        };

        let prop = propose_plan_delta(
            &proj_dir,
            &store,
            "agent_cli",
            Some(1),
            "使用 1Panel 部署到 Staging",
            prof.clone(),
        )
        .unwrap();
        assert_eq!(prop.status, "pending");
        assert!(!prop.diff_lines.is_empty());

        // Applying proposal advances revision to 2 and persists clean remote-plan.json
        let updated = apply_plan_change(
            &proj_dir,
            &store,
            Some(&prop.proposal_id),
            Some(1),
            None,
            None,
        )
        .unwrap();
        assert_eq!(updated.revision, 2);
        assert_eq!(updated.active_profile, "staging");

        // Re-applying stale proposal must reject cleanly
        let err = apply_plan_change(
            &proj_dir,
            &store,
            Some(&prop.proposal_id),
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, RemoteDeployError::InvalidParam(_)));

        let brief = build_brief_summary(&proj_dir, &data_dir, false).unwrap();
        assert_eq!(brief.strategy, "panel_connector");
        assert_eq!(brief.binding_count, 1);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn t11_host_key_required_when_storing_ssh_credentials() {
        let pin = "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8";
        assert_eq!(validate_host_key_sha256(pin).unwrap(), pin);
        assert!(validate_host_key_sha256("not-a-fingerprint").is_err());
        assert!(validate_host_key_sha256("").is_err());

        // Stub registration (no creds) may omit pin for first-trust observe.
        assert_eq!(
            resolve_ssh_host_key_for_registration(None, None, false).unwrap(),
            None
        );
        // Credential material without pin is refused.
        let err = resolve_ssh_host_key_for_registration(None, None, true).unwrap_err();
        assert!(matches!(err, RemoteDeployError::InvalidParam(_)));
        // Request pin wins; existing pin reused when request omits.
        assert_eq!(
            resolve_ssh_host_key_for_registration(Some(pin), None, true)
                .unwrap()
                .as_deref(),
            Some(pin)
        );
        assert_eq!(
            resolve_ssh_host_key_for_registration(None, Some(pin), true)
                .unwrap()
                .as_deref(),
            Some(pin)
        );
    }

    #[test]
    fn t11_refuse_plaintext_password_in_project_remote_files() {
        let dir = std::env::temp_dir().join(format!("wpmmcc-rd-t11-{}", Uuid::new_v4().simple()));
        let proj_dir = dir.join("proj");
        fs::create_dir_all(&proj_dir).unwrap();

        let clean = serde_json::json!({
            "schema_version": "1.0",
            "revision": 1,
            "active_profile": "default",
            "profiles": [],
            "password_ref": "vault://stg-1/ssh_password"
        });
        refuse_plaintext_secret_fields(&clean, "fixture").unwrap();

        let dirty = serde_json::json!({
            "schema_version": "1.0",
            "ssh_password": "should-never-persist"
        });
        let blocked = refuse_plaintext_secret_fields(&dirty, "remote-plan.json").unwrap_err();
        assert!(matches!(blocked, RemoteDeployError::SecurityBlocked(_)));

        // save_remote_plan path must also refuse if a Value somehow carries forbidden keys.
        // Typed StoredRemotePlan cannot embed them; exercise the scanner via raw write guard.
        let poisoned = serde_json::json!({
            "schema_version": "1.0",
            "revision": 1,
            "active_profile": "default",
            "profiles": [],
            "password": "plaintext-leak"
        });
        assert!(refuse_plaintext_secret_fields(&poisoned, "remote-plan.json").is_err());

        // Happy path: empty plan persists without secret keys.
        save_remote_plan(&proj_dir, &StoredRemotePlan::default()).unwrap();
        let on_disk = fs::read_to_string(proj_dir.join(".wpmmcc-dev/remote-plan.json")).unwrap();
        assert!(!on_disk.contains("ssh_password"));
        assert!(!on_disk.contains("\"password\""));

        let _ = fs::remove_dir_all(dir);
    }
}
