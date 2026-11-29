//! P2P Remote Live Assist requests & local L3 on-device approval queue (`DOC-08`).

use std::fs;
use std::path::Path;

use chrono::Utc;
use uuid::Uuid;
use wpmmcc_pm_engine::atomic_write_json;
use wpmmcc_protocol::{AssistApprovalRecord, AssistPermissionTier};

use crate::P2pError;

const ASSIST_REL_DIR: &str = ".wpmmcc-dev/assist";

/// Record a peer Live Assist request; blocks secret-exfiltrating commands in read-only mode
/// and enforces L3 human confirmation on `ControlledAssist`.
pub fn propose_assist(
    project_root: &Path,
    peer_node_id: &str,
    tier: AssistPermissionTier,
    summary_plain: &str,
    proposed_command: Option<String>,
) -> Result<AssistApprovalRecord, P2pError> {
    if peer_node_id.trim().is_empty() || summary_plain.trim().is_empty() {
        return Err(P2pError::InvalidParam(
            "协助方 NodeId 与白话说明均不能为空".to_string(),
        ));
    }
    if let Some(cmd) = proposed_command.as_deref() {
        let lower = cmd.to_ascii_lowercase();
        if lower.contains(".env")
            || lower.contains("secrets-vault")
            || lower.contains("keychain")
            || lower.contains("security find-")
        {
            return Err(P2pError::Security(
                "远程协助严禁读取宿主 `.env` 或钥匙串明文密钥".to_string(),
            ));
        }
        if tier == AssistPermissionTier::ReadOnlyDiag {
            return Err(P2pError::Security(
                "只读诊断级协助 (`read_only_diag`) 禁止请求执行宿主机命令".to_string(),
            ));
        }
    }

    let id = format!("AST-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let status = match tier {
        AssistPermissionTier::ControlledAssist => "pending_human_l3",
        AssistPermissionTier::ConfigAssist => "pending_review",
        AssistPermissionTier::ReadOnlyDiag => "diag_logged",
    };

    let rec = AssistApprovalRecord {
        request_id: id.clone(),
        peer_node_id: peer_node_id.trim().to_string(),
        tier,
        summary_plain: summary_plain.trim().to_string(),
        proposed_command: proposed_command.filter(|s| !s.trim().is_empty()),
        status: status.to_string(),
        created_at: Utc::now().to_rfc3339(),
    };

    let dir = project_root.join(ASSIST_REL_DIR);
    fs::create_dir_all(&dir)?;
    atomic_write_json(&dir.join(format!("{id}.json")), &rec)?;
    Ok(rec)
}

/// Approve or reject an incoming Live Assist proposal (MUST be gated by L3HumanOnly caller).
pub fn resolve_assist(
    project_root: &Path,
    request_id: &str,
    approved: bool,
) -> Result<AssistApprovalRecord, P2pError> {
    if request_id.trim().is_empty()
        || !request_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(P2pError::InvalidParam(format!(
            "非法协助请求 ID: {request_id}"
        )));
    }
    let path = project_root
        .join(ASSIST_REL_DIR)
        .join(format!("{request_id}.json"));
    let raw = fs::read_to_string(&path)
        .map_err(|_| P2pError::InvalidParam(format!("未找到协助请求 {request_id}")))?;
    let mut rec: AssistApprovalRecord = serde_json::from_str(&raw)?;
    rec.status = if approved {
        "approved_by_human".to_string()
    } else {
        "rejected_by_human".to_string()
    };
    atomic_write_json(&path, &rec)?;
    Ok(rec)
}

/// List recorded Live Assist requests newest-first.
pub fn list_assist_requests(project_root: &Path) -> Vec<AssistApprovalRecord> {
    let Ok(entries) = fs::read_dir(project_root.join(ASSIST_REL_DIR)) else {
        return vec![];
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json")
            && let Ok(raw) = fs::read_to_string(&p)
            && let Ok(rec) = serde_json::from_str::<AssistApprovalRecord>(&raw)
        {
            out.push(rec);
        }
    }
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    out
}
