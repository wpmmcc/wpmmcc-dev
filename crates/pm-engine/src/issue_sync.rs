//! Phase 3 bidirectional Kanban card / issue sync adapters for GitHub, Gitee, Forgejo, and Plane.
//! Hardened with per-item mapping persistence (`K11`), strict JSON/ID parsing (`K12`),
//! three-way snapshot conflict detection & PATCH updates (`K13`), and bounded pagination (`K14`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use wpmmcc_protocol::{BoardCard, BoardColumn, IssueSyncReport};

use crate::{PmError, atomic_write_json, lock::ProjectWriteLock};

const MAX_SYNC_PAGES: usize = 20;
const SYNC_PER_PAGE: usize = 100;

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

/// Last-known synchronized state for a mapped local card <-> external issue pair (`K13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LastSyncedSnapshot {
    title: String,
    #[serde(default)]
    note: Option<String>,
    column: BoardColumn,
    remote_state: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SyncMappingState {
    #[serde(default)]
    external_to_local: BTreeMap<String, String>,
    #[serde(default)]
    local_to_external: BTreeMap<String, String>,
    #[serde(default)]
    snapshots: BTreeMap<String, LastSyncedSnapshot>,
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
        return Err(PmError::InvalidParam(
            "同步平台 API 基础地址不能为空".to_string(),
        ));
    }
    if trimmed.starts_with("https://") {
        return Ok(trimmed.to_string());
    }
    if let Some(after) = trimmed.strip_prefix("http://") {
        let host = after.split('/').next().unwrap_or("");
        if host.starts_with("127.0.0.1")
            || host.starts_with("localhost")
            || host.starts_with("[::1]")
        {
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
        ExternalIssueProvider::Plane => {
            format!("{api_base}/api/v1/workspaces/{clean_repo}/issues/")
        }
    }
}

fn item_endpoint_url(
    provider: ExternalIssueProvider,
    api_base: &str,
    repo: &str,
    ext_id: &str,
) -> String {
    let clean_repo = repo.trim().trim_matches('/');
    let clean_ext = ext_id.trim().trim_matches('/');
    match provider {
        ExternalIssueProvider::GitHub => {
            format!("{api_base}/repos/{clean_repo}/issues/{clean_ext}")
        }
        ExternalIssueProvider::Gitee => {
            format!("{api_base}/api/v5/repos/{clean_repo}/issues/{clean_ext}")
        }
        ExternalIssueProvider::Forgejo => {
            format!("{api_base}/api/v1/repos/{clean_repo}/issues/{clean_ext}")
        }
        ExternalIssueProvider::Plane => {
            format!("{api_base}/api/v1/workspaces/{clean_repo}/issues/{clean_ext}/")
        }
    }
}

fn initial_pull_url(provider: ExternalIssueProvider, base_endpoint: &str) -> String {
    match provider {
        ExternalIssueProvider::GitHub
        | ExternalIssueProvider::Gitee
        | ExternalIssueProvider::Forgejo => {
            format!("{base_endpoint}?state=all&per_page={SYNC_PER_PAGE}&page=1")
        }
        ExternalIssueProvider::Plane => format!("{base_endpoint}?per_page={SYNC_PER_PAGE}"),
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

/// Strictly extract a non-null, non-empty external issue identifier from `"number"`, `"sequence_id"`, or `"id"` (`K12`).
/// Explicit JSON `null` in an earlier key does NOT block fallback to later keys and is NEVER stringified to `"null"`.
fn extract_non_empty_ext_id(obj: &serde_json::Value) -> Option<String> {
    for key in ["number", "sequence_id", "id"] {
        let Some(val) = obj.get(key) else {
            continue;
        };
        match val {
            serde_json::Value::Null => continue,
            serde_json::Value::String(s) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("null") {
                    return Some(trimmed.to_string());
                }
            }
            serde_json::Value::Number(n) => {
                return Some(n.to_string());
            }
            _ => continue,
        }
    }
    None
}

fn parse_link_next_url(headers: &HeaderMap, api_base: &str) -> Option<String> {
    let raw = headers.get("link")?.to_str().ok()?;
    for segment in raw.split(',') {
        let mut parts = segment.split(';');
        let Some(url_part) = parts.next().map(str::trim) else {
            continue;
        };
        let is_next = parts.any(|p| {
            let trimmed = p.trim();
            trimmed.eq_ignore_ascii_case("rel=\"next\"") || trimmed.eq_ignore_ascii_case("rel=next")
        });
        if is_next {
            let candidate = url_part
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .map(str::trim)?;
            if candidate.starts_with(api_base) {
                return Some(candidate.to_string());
            }
            if candidate.starts_with('/') {
                return Some(format!("{api_base}{candidate}"));
            }
        }
    }
    None
}

fn extract_remote_items(
    provider: ExternalIssueProvider,
    payload: &serde_json::Value,
) -> (usize, Vec<RemoteIssueItem>) {
    let arr = match provider {
        ExternalIssueProvider::Plane => payload
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .or_else(|| payload.as_array().cloned())
            .unwrap_or_default(),
        _ => payload.as_array().cloned().unwrap_or_default(),
    };
    let raw_count = arr.len();

    let items = arr
        .into_iter()
        .filter_map(|item| {
            // Skip GitHub/Forgejo PRs returned inside /issues endpoints
            if item.get("pull_request").is_some_and(|v| !v.is_null()) {
                return None;
            }
            let ext_id = extract_non_empty_ext_id(&item)?;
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
        .collect();

    (raw_count, items)
}

fn remote_state_for_column(col: BoardColumn) -> &'static str {
    if col == BoardColumn::Done {
        "closed"
    } else {
        "open"
    }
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

fn build_patch_body(
    provider: ExternalIssueProvider,
    card: &BoardCard,
    remote_state: &str,
) -> serde_json::Value {
    let desc = card.note.clone().unwrap_or_default();
    match provider {
        ExternalIssueProvider::Plane => serde_json::json!({
            "name": card.title,
            "description": desc,
            "state": remote_state,
        }),
        _ => serde_json::json!({
            "title": card.title,
            "body": desc,
            "state": remote_state,
        }),
    }
}

fn persist_sync_state(
    project_root: &Path,
    state_path: &Path,
    state: &SyncMappingState,
) -> Result<(), PmError> {
    let _lock = ProjectWriteLock::acquire(project_root)?;
    atomic_write_json(state_path, state)
}

async fn pull_all_remote_items(
    client: &reqwest::Client,
    provider: ExternalIssueProvider,
    api_base: &str,
    base_endpoint: &str,
    token: &str,
) -> Result<Vec<RemoteIssueItem>, PmError> {
    let mut all_items = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut next_url = Some(initial_pull_url(provider, base_endpoint));
    let mut page: usize = 1;

    while let Some(current_url) = next_url.take() {
        if page > MAX_SYNC_PAGES {
            break;
        }
        let resp = apply_auth(client.get(&current_url), provider, token)
            .send()
            .await
            .map_err(|e| {
                PmError::ExternalSync(format!("拉取 {} Issue 失败: {e}", provider.as_str()))
            })?;
        if !resp.status().is_success() {
            return Err(PmError::ExternalSync(format!(
                "平台 {} 返回 HTTP {}",
                provider.as_str(),
                resp.status().as_u16()
            )));
        }
        let headers = resp.headers().clone();
        let payload: serde_json::Value = resp.json().await.map_err(|e| {
            PmError::ExternalSync(format!("解析远端 {} Issue JSON 失败: {e}", provider.as_str()))
        })?;
        let (raw_count, page_items) = extract_remote_items(provider, &payload);
        for item in page_items {
            if seen_ids.insert(item.ext_id.clone()) {
                all_items.push(item);
            }
        }

        page += 1;
        if page > MAX_SYNC_PAGES {
            break;
        }

        next_url = match provider {
            ExternalIssueProvider::Plane => {
                let has_next = payload
                    .get("next_page_results")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let cursor = payload
                    .get("next_cursor")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if has_next {
                    cursor.map(|c| format!("{base_endpoint}?per_page={SYNC_PER_PAGE}&cursor={c}"))
                } else {
                    None
                }
            }
            ExternalIssueProvider::GitHub | ExternalIssueProvider::Forgejo => {
                if let Some(link_next) = parse_link_next_url(&headers, api_base) {
                    Some(link_next)
                } else if raw_count >= SYNC_PER_PAGE {
                    Some(format!(
                        "{base_endpoint}?state=all&per_page={SYNC_PER_PAGE}&page={page}"
                    ))
                } else {
                    None
                }
            }
            ExternalIssueProvider::Gitee => {
                if let Some(link_next) = parse_link_next_url(&headers, api_base) {
                    Some(link_next)
                } else if raw_count >= SYNC_PER_PAGE {
                    Some(format!(
                        "{base_endpoint}?state=all&per_page={SYNC_PER_PAGE}&page={page}"
                    ))
                } else {
                    None
                }
            }
        };
    }

    Ok(all_items)
}

/// Synchronize local `board/<card_id>.json` cards with GitHub, Gitee, Forgejo, or Plane idempotently
/// using three-way snapshot comparison, per-item persistence, PATCH updates, and bounded pagination.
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
        return Err(PmError::InvalidParam(
            "仓库路径或工作区标识不能为空".to_string(),
        ));
    }

    let url = endpoint_url(provider, &api_base, clean_repo);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| PmError::ExternalSync(format!("初始化 HTTP 客户端失败: {e}")))?;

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
    let mut conflict_count = 0_u32;
    let mut conflicts: Vec<String> = Vec::new();
    let mut conflicted_local_keys: BTreeSet<String> = BTreeSet::new();
    let scope_prefix = format!("{}:{clean_repo}:", provider.as_str());

    if matches!(direction, SyncDirection::Pull | SyncDirection::Both) {
        let items = pull_all_remote_items(&client, provider, &api_base, &url, token).await?;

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
            let local_key = format!("{scope_prefix}{card_id}");
            let card_path = board_dir.join(format!("{card_id}.json"));
            let existing: Option<BoardCard> = fs::read_to_string(&card_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok());
            let remote_state = if item.closed { "closed" } else { "open" };

            if let Some(prev) = existing {
                let local_remote_state = remote_state_for_column(prev.column);
                let already_equivalent = prev.title == item.title
                    && prev.note == item.body
                    && local_remote_state == remote_state;

                if already_equivalent {
                    skipped_count += 1;
                    state.snapshots.insert(
                        local_key.clone(),
                        LastSyncedSnapshot {
                            title: prev.title.clone(),
                            note: prev.note.clone(),
                            column: prev.column,
                            remote_state: remote_state.to_string(),
                        },
                    );
                } else if let Some(snap) = state.snapshots.get(&local_key).cloned() {
                    let local_changed = prev.title != snap.title
                        || prev.note != snap.note
                        || prev.column != snap.column;
                    let remote_changed = item.title != snap.title
                        || item.body != snap.note
                        || remote_state != snap.remote_state;

                    match (local_changed, remote_changed) {
                        (false, true) => {
                            // Remote-only changed -> fast-forward local card cleanly.
                            let target_col = if item.closed {
                                BoardColumn::Done
                            } else if prev.column == BoardColumn::Done {
                                BoardColumn::Todo
                            } else {
                                prev.column
                            };
                            let updated = BoardCard {
                                title: item.title.clone(),
                                note: item.body.clone(),
                                column: target_col,
                                updated_by: format!("sync:{}", provider.as_str()),
                                updated_at: now.clone(),
                                revision: prev.revision.saturating_add(1).max(1),
                                ..prev
                            };
                            atomic_write_json(&card_path, &updated)?;
                            state.snapshots.insert(
                                local_key.clone(),
                                LastSyncedSnapshot {
                                    title: updated.title,
                                    note: updated.note,
                                    column: updated.column,
                                    remote_state: remote_state.to_string(),
                                },
                            );
                            updated_count += 1;
                        }
                        (true, false) => {
                            // Local-only changed -> preserve local edits intact (do NOT overwrite!).
                            skipped_count += 1;
                        }
                        (true, true) => {
                            // Both sides edited differently -> skip overwrite & surface conflict (`K13`)!
                            conflict_count += 1;
                            conflicted_local_keys.insert(local_key.clone());
                            conflicts.push(format!(
                                "{card_id} (#{})：本地与远端均存在不同修改，已跳过覆盖以保留本地卡片",
                                item.ext_id
                            ));
                        }
                        (false, false) => {
                            skipped_count += 1;
                        }
                    }
                } else if prev.updated_by.starts_with("sync:") {
                    // Legacy synced card without snapshot yet -> update and establish baseline snapshot.
                    let target_col = if item.closed {
                        BoardColumn::Done
                    } else if prev.column == BoardColumn::Done {
                        BoardColumn::Todo
                    } else {
                        prev.column
                    };
                    let updated = BoardCard {
                        title: item.title.clone(),
                        note: item.body.clone(),
                        column: target_col,
                        updated_by: format!("sync:{}", provider.as_str()),
                        updated_at: now.clone(),
                        revision: prev.revision.saturating_add(1).max(1),
                        ..prev
                    };
                    atomic_write_json(&card_path, &updated)?;
                    state.snapshots.insert(
                        local_key.clone(),
                        LastSyncedSnapshot {
                            title: updated.title,
                            note: updated.note,
                            column: updated.column,
                            remote_state: remote_state.to_string(),
                        },
                    );
                    updated_count += 1;
                } else {
                    // Existing unbaselined human/agent card diverges from remote -> report conflict without clobbering.
                    conflict_count += 1;
                    conflicted_local_keys.insert(local_key.clone());
                    conflicts.push(format!(
                        "{card_id} (#{})：缺少上次同步基线且本地与远端内容不一致，已跳过覆盖",
                        item.ext_id
                    ));
                }
            } else {
                let target_col = if item.closed {
                    BoardColumn::Done
                } else {
                    BoardColumn::Todo
                };
                let card = BoardCard {
                    card_id: card_id.clone(),
                    title: item.title.clone(),
                    column: target_col,
                    note: item.body.clone(),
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
                state.snapshots.insert(
                    local_key.clone(),
                    LastSyncedSnapshot {
                        title: card.title,
                        note: card.note,
                        column: card.column,
                        remote_state: remote_state.to_string(),
                    },
                );
                pulled_count += 1;
            }
            state
                .external_to_local
                .insert(map_key, card_id.clone());
            state.local_to_external.insert(local_key, item.ext_id);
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
            if conflicted_local_keys.contains(&local_key) {
                continue;
            }

            if let Some(ext_id) = state.local_to_external.get(&local_key).cloned() {
                // Already mapped card: check against LastSyncedSnapshot and PATCH remote if local changed (`K13`).
                let desired_remote_state = remote_state_for_column(card.column);
                let needs_patch = match state.snapshots.get(&local_key) {
                    Some(snap) => {
                        card.title != snap.title
                            || card.note != snap.note
                            || desired_remote_state != snap.remote_state
                    }
                    None => false,
                };
                if !needs_patch {
                    continue;
                }
                let patch_url = item_endpoint_url(provider, &api_base, clean_repo, &ext_id);
                let patch_body = build_patch_body(provider, &card, desired_remote_state);
                let resp = apply_auth(client.patch(&patch_url), provider, token)
                    .json(&patch_body)
                    .send()
                    .await
                    .map_err(|e| {
                        PmError::ExternalSync(format!(
                            "更新 {} 远端 Issue #{ext_id} 失败: {e}",
                            provider.as_str()
                        ))
                    })?;
                if !resp.status().is_success() {
                    return Err(PmError::ExternalSync(format!(
                        "更新 {} Issue #{ext_id} 返回 HTTP {}",
                        provider.as_str(),
                        resp.status().as_u16()
                    )));
                }
                state.snapshots.insert(
                    local_key,
                    LastSyncedSnapshot {
                        title: card.title,
                        note: card.note,
                        column: card.column,
                        remote_state: desired_remote_state.to_string(),
                    },
                );
                // K11: Persist immediately under short lock (never held across HTTP).
                persist_sync_state(project_root, &state_path, &state)?;
                pushed_count += 1;
                continue;
            }

            // Unmapped local card -> POST to create remote issue.
            let body = build_push_body(provider, &card);
            let resp = apply_auth(client.post(&url), provider, token)
                .json(&body)
                .send()
                .await
                .map_err(|e| {
                    PmError::ExternalSync(format!("推送卡片到 {} 失败: {e}", provider.as_str()))
                })?;
            if !resp.status().is_success() {
                return Err(PmError::ExternalSync(format!(
                    "推送 {} 返回 HTTP {}",
                    provider.as_str(),
                    resp.status().as_u16()
                )));
            }
            // K12: Strict JSON parsing and strict non-null/non-empty external ID extraction.
            let created: serde_json::Value = resp.json().await.map_err(|e| {
                PmError::ExternalSync(format!(
                    "解析 {} 创建 Issue 响应 JSON 失败: {e}",
                    provider.as_str()
                ))
            })?;
            let ext_id = extract_non_empty_ext_id(&created).ok_or_else(|| {
                PmError::ExternalSync(format!(
                    "{} 创建 Issue 响应缺少有效的 number/sequence_id/id 字段",
                    provider.as_str()
                ))
            })?;

            let mut actual_remote_state = created
                .get("state")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "open" | "closed"))
                .unwrap_or_else(|| "open".to_string());

            state
                .external_to_local
                .insert(format!("{scope_prefix}{ext_id}"), card.card_id.clone());
            state
                .local_to_external
                .insert(local_key.clone(), ext_id.clone());
            state.snapshots.insert(
                local_key.clone(),
                LastSyncedSnapshot {
                    title: card.title.clone(),
                    note: card.note.clone(),
                    column: card.column,
                    remote_state: actual_remote_state.clone(),
                },
            );
            // K11: Persist mapping immediately after creation!
            persist_sync_state(project_root, &state_path, &state)?;

            // If newly pushed local card is already `Done` while provider created it `open`, close it remotely.
            if card.column == BoardColumn::Done && actual_remote_state != "closed" {
                let patch_url = item_endpoint_url(provider, &api_base, clean_repo, &ext_id);
                let patch_body = build_patch_body(provider, &card, "closed");
                let patch_resp = apply_auth(client.patch(&patch_url), provider, token)
                    .json(&patch_body)
                    .send()
                    .await
                    .map_err(|e| {
                        PmError::ExternalSync(format!(
                            "同步关闭 {} Issue #{ext_id} 失败: {e}",
                            provider.as_str()
                        ))
                    })?;
                if !patch_resp.status().is_success() {
                    return Err(PmError::ExternalSync(format!(
                        "同步关闭 {} Issue #{ext_id} 返回 HTTP {}",
                        provider.as_str(),
                        patch_resp.status().as_u16()
                    )));
                }
                actual_remote_state = "closed".to_string();
                state.snapshots.insert(
                    local_key,
                    LastSyncedSnapshot {
                        title: card.title,
                        note: card.note,
                        column: card.column,
                        remote_state: actual_remote_state,
                    },
                );
                persist_sync_state(project_root, &state_path, &state)?;
            }

            pushed_count += 1;
        }
    }

    Ok(IssueSyncReport {
        provider: provider.as_str().to_string(),
        direction: direction.as_str().to_string(),
        pulled_count,
        updated_count,
        pushed_count,
        skipped_count,
        synced_at: Utc::now().to_rfc3339(),
        conflict_count,
        conflicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path as AxumPath, Query};
    use axum::http::{HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::{Json, Router, http::HeaderMap, routing::get, routing::patch};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    fn sample_card(id: &str, title: &str, col: BoardColumn, note: Option<&str>) -> BoardCard {
        BoardCard {
            card_id: id.to_string(),
            title: title.to_string(),
            column: col,
            note: note.map(ToString::to_string),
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
        }
    }

    #[tokio::test]
    async fn syncs_github_gitee_forgejo_and_plane_idempotently() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-issue-sync-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("board")).unwrap();
        let local_card = sample_card(
            "TASK-LOCAL-1",
            "Local feature card",
            BoardColumn::Todo,
            Some("From desktop"),
        );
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

        let rep1 = sync_external_board(&dir, "github", &base, "acme/web", "tok-gh", "both")
            .await
            .unwrap();
        assert_eq!(rep1.pulled_count, 1);
        assert_eq!(rep1.pushed_count, 1);
        assert!(dir.join("board/SYNC-GITHUB-42.json").is_file());

        let rep2 = sync_external_board(&dir, "github", &base, "acme/web", "tok-gh", "both")
            .await
            .unwrap();
        assert_eq!(rep2.pulled_count, 0);
        assert_eq!(rep2.pushed_count, 0);
        assert_eq!(rep2.skipped_count, 1);
        assert_eq!(pushed_titles.lock().unwrap().len(), 1);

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

    #[tokio::test]
    async fn k11_mid_push_failure_persists_prior_mappings_preventing_duplicates() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-issue-k11-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("board")).unwrap();
        atomic_write_json(
            &dir.join("board/TASK-01.json"),
            &sample_card("TASK-01", "First Card", BoardColumn::Todo, None),
        )
        .unwrap();
        atomic_write_json(
            &dir.join("board/TASK-02.json"),
            &sample_card("TASK-02", "Second Card", BoardColumn::Todo, None),
        )
        .unwrap();

        let post_calls = Arc::new(AtomicUsize::new(0));
        let created_titles = Arc::new(Mutex::new(Vec::<String>::new()));

        let calls_ref = post_calls.clone();
        let titles_ref = created_titles.clone();
        let app = Router::new().route(
            "/repos/{owner}/{repo}/issues",
            axum::routing::post(move |Json(body): Json<serde_json::Value>| {
                let calls = calls_ref.clone();
                let titles = titles_ref.clone();
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    if n == 1 {
                        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": "boom"})));
                    }
                    let title = body["title"].as_str().unwrap_or("").to_string();
                    titles.lock().unwrap().push(title);
                    (StatusCode::CREATED, Json(serde_json::json!({ "number": 100 + n })))
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // First push fails on TASK-02 after TASK-01 succeeded
        let err = sync_external_board(&dir, "github", &base, "acme/app", "tok", "push")
            .await
            .unwrap_err();
        assert!(matches!(err, PmError::ExternalSync(_)), "got {err:?}");

        // Retry MUST NOT re-create TASK-01! Only TASK-02 is posted!
        let rep = sync_external_board(&dir, "github", &base, "acme/app", "tok", "push")
            .await
            .unwrap();
        assert_eq!(rep.pushed_count, 1);
        assert_eq!(
            *created_titles.lock().unwrap(),
            vec!["First Card".to_string(), "Second Card".to_string()]
        );

        srv.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn k12_rejects_malformed_json_and_null_ids_while_falling_back_past_null_number() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-issue-k12-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("board")).unwrap();
        atomic_write_json(
            &dir.join("board/TASK-1.json"),
            &sample_card("TASK-1", "Card 1", BoardColumn::Todo, None),
        )
        .unwrap();

        let mode = Arc::new(AtomicUsize::new(0));
        let mode_ref = mode.clone();
        let app = Router::new().route(
            "/repos/{owner}/{repo}/issues",
            axum::routing::post(move || {
                let m = mode_ref.load(Ordering::SeqCst);
                async move {
                    match m {
                        0 => (StatusCode::OK, "not-valid-json{").into_response(),
                        1 => (
                            StatusCode::OK,
                            Json(serde_json::json!({ "number": null, "id": "" })),
                        )
                            .into_response(),
                        _ => (
                            StatusCode::OK,
                            Json(serde_json::json!({ "number": null, "id": "fallback-id-7" })),
                        )
                            .into_response(),
                    }
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Malformed JSON -> ExternalSync error, mapping not saved
        let e1 = sync_external_board(&dir, "github", &base, "acme/app", "tok", "push")
            .await
            .unwrap_err();
        assert!(matches!(e1, PmError::ExternalSync(_)));

        // 2. Explicit null number + empty id -> ExternalSync error
        mode.store(1, Ordering::SeqCst);
        let e2 = sync_external_board(&dir, "github", &base, "acme/app", "tok", "push")
            .await
            .unwrap_err();
        assert!(matches!(e2, PmError::ExternalSync(_)));

        // 3. Explicit `"number": null` with valid `"id": "fallback-id-7"` falls back cleanly without `"null"`!
        mode.store(2, Ordering::SeqCst);
        let rep = sync_external_board(&dir, "github", &base, "acme/app", "tok", "push")
            .await
            .unwrap();
        assert_eq!(rep.pushed_count, 1);
        let state: SyncMappingState = serde_json::from_str(
            &fs::read_to_string(dir.join(".wpmmcc-dev/board-sync-state.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            state
                .local_to_external
                .get("github:acme/app:TASK-1")
                .map(String::as_str),
            Some("fallback-id-7")
        );

        srv.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn k13_three_way_sync_preserves_local_edits_reports_conflicts_and_patches_done() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-issue-k13-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("board")).unwrap();

        let remote_issue = Arc::new(Mutex::new(serde_json::json!({
            "number": 55,
            "title": "Initial Title",
            "body": "Initial Body",
            "state": "open"
        })));
        let patches = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));

        let r_get = remote_issue.clone();
        let r_patch = remote_issue.clone();
        let p_log = patches.clone();
        let app = Router::new()
            .route(
                "/repos/{owner}/{repo}/issues",
                get(move || {
                    let r = r_get.clone();
                    async move { Json(serde_json::json!([r.lock().unwrap().clone()])) }
                }),
            )
            .route(
                "/repos/{owner}/{repo}/issues/{num}",
                patch(
                    move |AxumPath((_o, _r, _num)): AxumPath<(String, String, String)>,
                          Json(body): Json<serde_json::Value>| {
                        let r = r_patch.clone();
                        let p = p_log.clone();
                        async move {
                            p.lock().unwrap().push(body.clone());
                            let mut cur = r.lock().unwrap();
                            if let Some(t) = body.get("title") {
                                cur["title"] = t.clone();
                            }
                            if let Some(b) = body.get("body") {
                                cur["body"] = b.clone();
                            }
                            if let Some(s) = body.get("state") {
                                cur["state"] = s.clone();
                            }
                            Json(cur.clone())
                        }
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Initial pull establishes snapshot
        let r1 = sync_external_board(&dir, "github", &base, "acme/k13", "tok", "pull")
            .await
            .unwrap();
        assert_eq!(r1.pulled_count, 1);
        let card_path = dir.join("board/SYNC-GITHUB-55.json");

        // 2. Local-only edit -> Pull MUST NOT overwrite local edit!
        let mut card: BoardCard = serde_json::from_str(&fs::read_to_string(&card_path).unwrap()).unwrap();
        card.title = "Local Edited Title".to_string();
        card.column = BoardColumn::Done;
        atomic_write_json(&card_path, &card).unwrap();

        let r2 = sync_external_board(&dir, "github", &base, "acme/k13", "tok", "pull")
            .await
            .unwrap();
        assert_eq!(r2.updated_count, 0);
        assert_eq!(r2.conflict_count, 0);
        let after_pull: BoardCard = serde_json::from_str(&fs::read_to_string(&card_path).unwrap()).unwrap();
        assert_eq!(after_pull.title, "Local Edited Title");
        assert_eq!(after_pull.column, BoardColumn::Done);

        // 3. Push MUST PATCH remote with new title + `"state": "closed"`!
        let r3 = sync_external_board(&dir, "github", &base, "acme/k13", "tok", "push")
            .await
            .unwrap();
        assert_eq!(r3.pushed_count, 1);
        {
            let recorded = patches.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0]["title"], "Local Edited Title");
            assert_eq!(recorded[0]["state"], "closed");
        }

        // 4. Both sides edit differently -> Pull skips overwrite and reports conflict!
        {
            let mut cur = remote_issue.lock().unwrap();
            cur["title"] = serde_json::json!("Remote Conflicting Title");
        }
        card.title = "Local Conflicting Title".to_string();
        atomic_write_json(&card_path, &card).unwrap();

        let r4 = sync_external_board(&dir, "github", &base, "acme/k13", "tok", "both")
            .await
            .unwrap();
        assert_eq!(r4.conflict_count, 1);
        assert_eq!(r4.conflicts.len(), 1);
        assert_eq!(r4.updated_count, 0);
        assert_eq!(r4.pushed_count, 0);
        let after_conflict: BoardCard =
            serde_json::from_str(&fs::read_to_string(&card_path).unwrap()).unwrap();
        assert_eq!(after_conflict.title, "Local Conflicting Title");

        srv.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn k14_pulls_state_all_and_follows_pagination_for_github_and_plane() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-issue-k14-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("board")).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let base_for_link = base.clone();

        let app = Router::new()
            .route(
                "/repos/{owner}/{repo}/issues",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let b = base_for_link.clone();
                    async move {
                        assert_eq!(q.get("state").map(String::as_str), Some("all"));
                        assert_eq!(q.get("per_page").map(String::as_str), Some("100"));
                        let page = q.get("page").map(String::as_str).unwrap_or("1");
                        let mut headers = HeaderMap::new();
                        if page == "1" {
                            let next = format!(
                                "<{b}/repos/acme/pag/issues?state=all&per_page=100&page=2>; rel=\"next\""
                            );
                            headers.insert("link", HeaderValue::from_str(&next).unwrap());
                            (
                                headers,
                                Json(serde_json::json!([
                                    { "number": 1, "title": "Page 1 Open", "state": "open" }
                                ])),
                            )
                        } else {
                            (
                                headers,
                                Json(serde_json::json!([
                                    { "number": 2, "title": "Page 2 Closed", "state": "closed" }
                                ])),
                            )
                        }
                    }
                }),
            )
            .route(
                "/api/v1/workspaces/{ws}/issues/",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    if q.get("cursor").map(String::as_str) == Some("cur_2") {
                        Json(serde_json::json!({
                            "next_page_results": false,
                            "next_cursor": null,
                            "results": [
                                { "id": "p2", "name": "Plane Page 2", "state": "closed" }
                            ]
                        }))
                    } else {
                        Json(serde_json::json!({
                            "next_page_results": true,
                            "next_cursor": "cur_2",
                            "results": [
                                { "id": "p1", "name": "Plane Page 1", "state": "open" }
                            ]
                        }))
                    }
                }),
            );

        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let gh = sync_external_board(&dir, "github", &base, "acme/pag", "tok", "pull")
            .await
            .unwrap();
        assert_eq!(gh.pulled_count, 2);
        let closed_card: BoardCard = serde_json::from_str(
            &fs::read_to_string(dir.join("board/SYNC-GITHUB-2.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(closed_card.column, BoardColumn::Done);

        let pl = sync_external_board(&dir, "plane", &base, "ws1", "tok", "pull")
            .await
            .unwrap();
        assert_eq!(pl.pulled_count, 2);
        assert!(dir.join("board/SYNC-PLANE-p1.json").is_file());
        assert!(dir.join("board/SYNC-PLANE-p2.json").is_file());

        srv.abort();
        let _ = fs::remove_dir_all(dir);
    }
}
