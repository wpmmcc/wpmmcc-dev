//! Phase 3 bidirectional Kanban card / issue sync adapters for GitHub, Gitee, Forgejo, and Plane.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use wpmmcc_protocol::{BoardCard, BoardColumn, IssueSyncReport};

use crate::{PmError, atomic_write_json, lock::ProjectWriteLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalIssueProvider {
    GitHub,
    Gitee,
    Forgejo,
    Plane,
}

impl ExternalIssueProvider {
    pub fn parse(raw: &str) -> Result<Self, PmError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "github" => Ok(Self::GitHub),
            "gitee" => Ok(Self::Gitee),
            "forgejo" | "gitea" => Ok(Self::Forgejo),
            "plane" => Ok(Self::Plane),
            other => Err(PmError::InvalidParam(format!(
                "不支持的外部看板/Issue 同步平台 `{other}`（支持: github, gitee, forgejo, plane）"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::Gitee => "gitee",
            Self::Forgejo => "forgejo",
            Self::Plane => "plane",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncDirection {
    Pull,
    Push,
    Both,
}

impl SyncDirection {
    pub fn parse(raw: &str) -> Result<Self, PmError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pull" => Ok(Self::Pull),
            "push" => Ok(Self::Push),
            "both" | "" => Ok(Self::Both),
            other => Err(PmError::InvalidParam(format!(
                "无效的同步方向 `{other}`（支持: pull, push, both）"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pull => "pull",
            Self::Push => "push",
            Self::Both => "both",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SyncMappingState {
    #[serde(default)]
    external_to_local: BTreeMap<String, String>,
    #[serde(default)]
    local_to_external: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct RemoteIssueItem {
    ext_id: String,
    title: String,
    body: Option<String>,
    closed: bool,
}

fn validate_api_base(raw: &str) -> Result<String, PmError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(PmError::InvalidParam("同步平台 API 基础地址不能为空".to_string()));
    }
    if trimmed.starts_with("https://") {
        return Ok(trimmed.to_string());
    }
    if let Some(after) = trimmed.strip_prefix("http://") {
        let host = after.split('/').next().unwrap_or("");
        if host.starts_with("127.0.0.1") || host.starts_with("localhost") || host.starts_with("[::1]") {
            return Ok(trimmed.to_string());
        }
        return Err(PmError::SecurityBlocked(
            "除本机回环地址外，外部平台同步必须使用 https:// 传输".to_string(),
        ));
    }
    Err(PmError::InvalidParam(format!("无效的 API URL: {trimmed}")))
}

fn endpoint_url(provider: ExternalIssueProvider, api_base: &str, repo: &str) -> String {
    let clean_repo = repo.trim().trim_matches('/');
    match provider {
        ExternalIssueProvider::GitHub => format!("{api_base}/repos/{clean_repo}/issues"),
        ExternalIssueProvider::Gitee => format!("{api_base}/api/v5/repos/{clean_repo}/issues"),
        ExternalIssueProvider::Forgejo => format!("{api_base}/api/v1/repos/{clean_repo}/issues"),
        ExternalIssueProvider::Plane => format!("{api_base}/api/v1/workspaces/{clean_repo}/issues/"),
    }
}

fn apply_auth(
    req: reqwest::RequestBuilder,
    provider: ExternalIssueProvider,
    token: &str,
) -> reqwest::RequestBuilder {
    let req = req.header("User-Agent", "wpmmcc-dev/0.1");
    let tok = token.trim();
    if tok.is_empty() {
        return req;
    }
    match provider {
        ExternalIssueProvider::GitHub | ExternalIssueProvider::Gitee => req.bearer_auth(tok),
        ExternalIssueProvider::Forgejo => req.header("Authorization", format!("token {tok}")),
        ExternalIssueProvider::Plane => req.header("X-API-Key", tok),
    }
}

fn extract_remote_items(provider: ExternalIssueProvider, payload: serde_json::Value) -> Vec<RemoteIssueItem> {
    let arr = match provider {
        ExternalIssueProvider::Plane => payload
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .or_else(|| payload.as_array().cloned())
            .unwrap_or_default(),
        _ => payload.as_array().cloned().unwrap_or_default(),
    };

    arr.into_iter()
        .filter_map(|item| {
            // Skip GitHub/Forgejo PRs returned inside /issues endpoints
            if item.get("pull_request").is_some_and(|v| !v.is_null()) {
                return None;
            }
            let ext_id = item
                .get("number")
                .or_else(|| item.get("sequence_id"))
                .or_else(|| item.get("id"))
                .map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                })?;
            let title = item
                .get("title")
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())?
                .trim()
                .to_string();
            let body = item
                .get("body")
                .or_else(|| item.get("description_stripped"))
                .or_else(|| item.get("description"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let state = item
                .get("state")
                .and_then(|v| v.as_str())
                .unwrap_or("open")
                .to_ascii_lowercase();
            let closed = matches!(state.as_str(), "closed" | "completed" | "done");
            Some(RemoteIssueItem {
                ext_id,
                title,
                body,
                closed,
            })
        })
        .collect()
}

fn build_push_body(provider: ExternalIssueProvider, card: &BoardCard) -> serde_json::Value {
    let desc = card.note.clone().unwrap_or_default();
    match provider {
        ExternalIssueProvider::Plane => serde_json::json!({
            "name": card.title,
            "description": desc,
        }),
        _ => serde_json::json!({
            "title": card.title,
            "body": desc,
        }),
    }
}

/// Synchronize local `board/<card_id>.json` cards with GitHub, Gitee, Forgejo, or Plane idempotently.
pub async fn sync_external_board(
    project_root: &Path,
    provider_raw: &str,
    api_base_raw: &str,
    repo_or_workspace: &str,
    token: &str,
    direction_raw: &str,
) -> Result<IssueSyncReport, PmError> {
    let provider = ExternalIssueProvider::parse(provider_raw)?;
    let direction = SyncDirection::parse(direction_raw)?;
    let api_base = validate_api_base(api_base_raw)?;
    let clean_repo = repo_or_workspace.trim();
    if clean_repo.is_empty() {
        return Err(PmError::InvalidParam("仓库路径或工作区标识不能为空".to_string()));
    }

    let url = endpoint_url(provider, &api_base, clean_repo);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| PmError::ArchiveError(format!("初始化 HTTP 客户端失败: {e}")))?;

    let state_path = project_root.join(".wpmmcc-dev/board-sync-state.json");
    let board_dir = project_root.join("board");
    let mut state: SyncMappingState = fs::read_to_string(&state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let mut pulled_count = 0_u32;
    let mut updated_count = 0_u32;
    let mut pushed_count = 0_u32;
    let mut skipped_count = 0_u32;
    let scope_prefix = format!("{}:{clean_repo}:", provider.as_str());

    if matches!(direction, SyncDirection::Pull | SyncDirection::Both) {
        let resp = apply_auth(client.get(&url), provider, token)
            .send()
            .await
            .map_err(|e| PmError::ArchiveError(format!("拉取 {} Issue 失败: {e}", provider.as_str())))?;
        if !resp.status().is_success() {
            return Err(PmError::ArchiveError(format!(
                "平台 {} 返回 HTTP {}",
                provider.as_str(),
                resp.status().as_u16()
            )));
        }
        let payload: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| PmError::ArchiveError(format!("解析远端 Issue JSON 失败: {e}")))?;
        let items = extract_remote_items(provider, payload);

        let _lock = ProjectWriteLock::acquire(project_root)?;
        fs::create_dir_all(&board_dir)?;
        let now = Utc::now().to_rfc3339();

        for item in items {
            let map_key = format!("{scope_prefix}{}", item.ext_id);
            let card_id = state.external_to_local.get(&map_key).cloned().unwrap_or_else(|| {
                format!(
                    "SYNC-{}-{}",
                    provider.as_str().to_ascii_uppercase(),
                    item.ext_id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .take(16)
                        .collect::<String>()
                )
            });
            let card_path = board_dir.join(format!("{card_id}.json"));
            let existing: Option<BoardCard> = fs::read_to_string(&card_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok());
            let target_col = if item.closed {
                BoardColumn::Done
            } else {
                existing.as_ref().map(|c| c.column).unwrap_or(BoardColumn::Todo)
            };

            if let Some(prev) = existing {
                if prev.title == item.title && prev.note == item.body && prev.column == target_col {
                    skipped_count += 1;
                } else {
                    let updated = BoardCard {
                        title: item.title,
                        note: item.body,
                        column: target_col,
                        updated_by: format!("sync:{}", provider.as_str()),
                        updated_at: now.clone(),
                        revision: prev.revision.saturating_add(1).max(1),
                        ..prev
                    };
                    atomic_write_json(&card_path, &updated)?;
                    updated_count += 1;
                }
            } else {
                let card = BoardCard {
                    card_id: card_id.clone(),
                    title: item.title,
                    column: target_col,
                    note: item.body,
                    updated_by: format!("sync:{}", provider.as_str()),
                    updated_at: now.clone(),
                    checklist: vec![],
                    claimed_by: None,
                    revision: 1,
                    created_at: Some(now.clone()),
                    owner_session_id: None,
                    lease_expires_at: None,
                    baseline_commit: None,
                    changed_files: vec![],
                    unattributed_dirty_count: 0,
                    attributed_files: vec![],
                    heuristic_mtime_files: vec![],
                    unattributed_dirty_files: vec![],
                };
                atomic_write_json(&card_path, &card)?;
                pulled_count += 1;
            }
            state.external_to_local.insert(map_key.clone(), card_id.clone());
            state
                .local_to_external
                .insert(format!("{scope_prefix}{card_id}"), item.ext_id);
        }
        atomic_write_json(&state_path, &state)?;
    }

    if matches!(direction, SyncDirection::Push | SyncDirection::Both) {
        let mut local_cards: Vec<BoardCard> = Vec::new();
        if board_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&board_dir)
        {
            for entry in entries.flatten() {
                if entry.path().extension().is_some_and(|e| e == "json")
                    && let Ok(raw) = fs::read_to_string(entry.path())
                    && let Ok(card) = serde_json::from_str::<BoardCard>(&raw)
                {
                    local_cards.push(card);
                }
            }
        }
        local_cards.sort_by(|a, b| a.card_id.cmp(&b.card_id));

        for card in local_cards {
            let local_key = format!("{scope_prefix}{}", card.card_id);
            if state.local_to_external.contains_key(&local_key) {
                continue;
            }
            let body = build_push_body(provider, &card);
            let resp = apply_auth(client.post(&url), provider, token)
                .json(&body)
                .send()
                .await
                .map_err(|e| PmError::ArchiveError(format!("推送卡片到 {} 失败: {e}", provider.as_str())))?;
            if !resp.status().is_success() {
                return Err(PmError::ArchiveError(format!(
                    "推送 {} 返回 HTTP {}",
                    provider.as_str(),
                    resp.status().as_u16()
                )));
            }
            let created: serde_json::Value = resp.json().await.unwrap_or_default();
            if let Some(ext_id) = created
                .get("number")
                .or_else(|| created.get("sequence_id"))
                .or_else(|| created.get("id"))
                .map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
            {
                state
                    .external_to_local
                    .insert(format!("{scope_prefix}{ext_id}"), card.card_id.clone());
                state.local_to_external.insert(local_key, ext_id);
            }
            pushed_count += 1;
        }

        let _lock = ProjectWriteLock::acquire(project_root)?;
        atomic_write_json(&state_path, &state)?;
    }

    Ok(IssueSyncReport {
        provider: provider.as_str().to_string(),
        direction: direction.as_str().to_string(),
        pulled_count,
        updated_count,
        pushed_count,
        skipped_count,
        synced_at: Utc::now().to_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::HeaderMap, routing::get};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn syncs_github_gitee_forgejo_and_plane_idempotently() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-issue-sync-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("board")).unwrap();
        // Seed one local-only card to test pushing cleanly
        let local_card = BoardCard {
            card_id: "TASK-LOCAL-1".to_string(),
            title: "Local feature card".to_string(),
            column: BoardColumn::Todo,
            note: Some("From desktop".to_string()),
            updated_by: "human".to_string(),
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
        atomic_write_json(&dir.join("board/TASK-LOCAL-1.json"), &local_card).unwrap();

        let pushed_titles: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let pushed_clone = pushed_titles.clone();

        let app = Router::new()
            .route(
                "/repos/{owner}/{repo}/issues",
                get(|| async {
                    Json(serde_json::json!([
                        { "number": 42, "title": "GitHub remote bug", "body": "Fix CORS", "state": "open" }
                    ]))
                })
                .post({
                    let p = pushed_clone.clone();
                    move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                        let p = p.clone();
                        async move {
                            assert!(headers.get("Authorization").is_some());
                            p.lock()
                                .unwrap()
                                .push(body["title"].as_str().unwrap_or("").to_string());
                            Json(serde_json::json!({ "number": 99 }))
                        }
                    }
                }),
            )
            .route(
                "/api/v5/repos/{owner}/{repo}/issues",
                get(|| async {
                    Json(serde_json::json!([
                        { "number": "G1", "title": "Gitee task", "body": "CN mirror", "state": "closed" }
                    ]))
                }),
            )
            .route(
                "/api/v1/repos/{owner}/{repo}/issues",
                get(|| async {
                    Json(serde_json::json!([
                        { "number": 7, "title": "Forgejo task", "body": null, "state": "open" }
                    ]))
                }),
            )
            .route(
                "/api/v1/workspaces/{ws}/issues/",
                get(|| async {
                    Json(serde_json::json!({
                        "results": [
                            { "id": "pl-1", "name": "Plane sprint item", "description_stripped": "UI spec", "state": "open" }
                        ]
                    }))
                }),
            )
            .with_state(pushed_titles.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. GitHub pull + push
        let rep1 = sync_external_board(&dir, "github", &base, "acme/web", "tok-gh", "both")
            .await
            .unwrap();
        assert_eq!(rep1.pulled_count, 1);
        assert_eq!(rep1.pushed_count, 1);
        assert!(dir.join("board/SYNC-GITHUB-42.json").is_file());

        // 2. Idempotent second GitHub sync skips unchanged and does NOT re-push
        let rep2 = sync_external_board(&dir, "github", &base, "acme/web", "tok-gh", "both")
            .await
            .unwrap();
        assert_eq!(rep2.pulled_count, 0);
        assert_eq!(rep2.pushed_count, 0);
        assert_eq!(rep2.skipped_count, 1);
        assert_eq!(pushed_titles.lock().unwrap().len(), 1);

        // 3. Gitee, Forgejo, Plane pull
        let gitee = sync_external_board(&dir, "gitee", &base, "acme/web", "tok-gt", "pull")
            .await
            .unwrap();
        assert_eq!(gitee.pulled_count, 1);
        let fj = sync_external_board(&dir, "forgejo", &base, "acme/web", "tok-fj", "pull")
            .await
            .unwrap();
        assert_eq!(fj.pulled_count, 1);
        let pl = sync_external_board(&dir, "plane", &base, "team-ws", "tok-pl", "pull")
            .await
            .unwrap();
        assert_eq!(pl.pulled_count, 1);
        assert!(dir.join("board/SYNC-PLANE-pl-1.json").is_file());

        srv.abort();
        let _ = fs::remove_dir_all(dir);
    }
}
