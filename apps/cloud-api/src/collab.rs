//! Shared projects (100 per paid member x 5 members max), P2P rendezvous directory, & Ed25519 RelayTickets.

use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::HeaderMap,
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ring::signature::KeyPair;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wpmmcc_p2p_sync::transport::RelayTicket;

use crate::{
    CloudError, CloudState, auth,
    db::{
        MAX_MEMBERS_PER_SHARED_PROJECT, MAX_RELAY_BPS, MAX_SHARED_PROJECTS_PER_USER,
        count_user_shared_projects, is_user_active_paid_member,
    },
};

#[derive(Debug, Deserialize)]
pub struct CreateSharedProjectReq {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct AddMemberReq {
    pub email_or_id: String,
}

#[derive(Debug, Deserialize)]
pub struct RendezvousReq {
    pub node_id: String,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct TicketReq {
    pub node_id: String,
}

#[derive(Debug, Serialize)]
pub struct PeerEntry {
    pub user_id: String,
    pub role: String,
    pub node_id: String,
    pub direct_addrs: Vec<String>,
    pub last_seen_at: Option<String>,
}

pub async fn create_shared_project(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<CreateSharedProjectReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(CloudError::BadRequest("共享项目名称不能为空".to_string()));
    }
    let proj_id = format!("shr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();

    let mut conn = state.db.conn.lock().expect("db lock");
    if !is_user_active_paid_member(&conn, &authed.user_id)? {
        return Err(CloudError::ForbiddenQuota(
            "共享项目协同为 $15/年 付费会员权益".to_string(),
        ));
    }
    let count = count_user_shared_projects(&conn, &authed.user_id)?;
    if count >= MAX_SHARED_PROJECTS_PER_USER {
        return Err(CloudError::ForbiddenQuota(format!(
            "已达到每个账号创建+加入最多 {MAX_SHARED_PROJECTS_PER_USER} 个共享项目上限"
        )));
    }

    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO shared_projects (id, owner_user_id, name, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![proj_id, authed.user_id, name, now],
    )?;
    tx.execute(
        "INSERT INTO shared_project_members (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at)
         VALUES (?1, ?2, 'owner', '', '[]', NULL)",
        params![proj_id, authed.user_id],
    )?;
    tx.commit()?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "name": name,
        "max_members": MAX_MEMBERS_PER_SHARED_PROJECT
    })))
}

pub async fn list_shared_projects(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    let conn = state.db.conn.lock().expect("db lock");
    let mut stmt = conn.prepare(
        "SELECT sp.id, sp.owner_user_id, sp.name, sp.created_at, spm.role
         FROM shared_projects sp
         JOIN shared_project_members spm ON spm.shared_project_id = sp.id
         WHERE spm.user_id = ?1
         ORDER BY sp.created_at DESC",
    )?;
    let rows = stmt.query_map(params![authed.user_id], |r| {
        Ok(serde_json::json!({
            "shared_project_id": r.get::<_, String>(0)?,
            "owner_user_id": r.get::<_, String>(1)?,
            "name": r.get::<_, String>(2)?,
            "created_at": r.get::<_, String>(3)?,
            "my_role": r.get::<_, String>(4)?
        }))
    })?;
    let mut projects = Vec::new();
    for r in rows {
        projects.push(r?);
    }
    Ok(Json(serde_json::json!({ "ok": true, "shared_projects": projects })))
}

pub async fn add_member(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
    Json(req): Json<AddMemberReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    let target = req.email_or_id.trim();

    let mut conn = state.db.conn.lock().expect("db lock");
    let owner: Option<String> = conn
        .query_row(
            "SELECT owner_user_id FROM shared_projects WHERE id = ?1",
            params![proj_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(owner_id) = owner else {
        return Err(CloudError::NotFound("共享项目不存在".to_string()));
    };
    if owner_id != authed.user_id {
        return Err(CloudError::Unauthorized("仅共享项目所有者可邀请成员".to_string()));
    }

    let target_uid: String = conn
        .query_row(
            "SELECT id FROM users WHERE email = ?1 OR id = ?2",
            params![target.to_ascii_lowercase(), target],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| CloudError::NotFound("被邀请用户未在官网注册".to_string()))?;

    if !is_user_active_paid_member(&conn, &target_uid)? {
        return Err(CloudError::ForbiddenQuota(
            "被邀请成员须为有效付费会员（$15/年）".to_string(),
        ));
    }

    let cur_members: i64 = conn.query_row(
        "SELECT COUNT(*) FROM shared_project_members WHERE shared_project_id = ?1",
        params![proj_id],
        |r| r.get(0),
    )?;
    if cur_members >= MAX_MEMBERS_PER_SHARED_PROJECT {
        return Err(CloudError::ForbiddenQuota(format!(
            "每个共享项目最多支持 {MAX_MEMBERS_PER_SHARED_PROJECT} 名成员"
        )));
    }

    let member_projects = count_user_shared_projects(&conn, &target_uid)?;
    if member_projects >= MAX_SHARED_PROJECTS_PER_USER {
        return Err(CloudError::ForbiddenQuota(format!(
            "对方已达最多 {MAX_SHARED_PROJECTS_PER_USER} 个共享项目上限"
        )));
    }

    let tx = conn.transaction()?;
    tx.execute(
        "INSERT OR IGNORE INTO shared_project_members (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at)
         VALUES (?1, ?2, 'collaborator', '', '[]', NULL)",
        params![proj_id, target_uid],
    )?;
    tx.commit()?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "member_user_id": target_uid
    })))
}

pub async fn rendezvous(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
    Json(req): Json<RendezvousReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    let addrs_json = serde_json::to_string(&req.direct_addrs)?;
    let now = Utc::now().to_rfc3339();

    let conn = state.db.conn.lock().expect("db lock");
    ensure_project_member(&conn, &proj_id, &authed.user_id)?;

    conn.execute(
        "UPDATE shared_project_members
         SET node_id = ?1, direct_addrs_json = ?2, last_seen_at = ?3
         WHERE shared_project_id = ?4 AND user_id = ?5",
        params![req.node_id.trim(), addrs_json, now, proj_id, authed.user_id],
    )?;

    let mut stmt = conn.prepare(
        "SELECT user_id, role, node_id, direct_addrs_json, last_seen_at
         FROM shared_project_members
         WHERE shared_project_id = ?1",
    )?;
    let rows = stmt.query_map(params![proj_id], |r| {
        let raw_addrs: String = r.get(3)?;
        let direct_addrs: Vec<String> = serde_json::from_str(&raw_addrs).unwrap_or_default();
        Ok(PeerEntry {
            user_id: r.get(0)?,
            role: r.get(1)?,
            node_id: r.get(2)?,
            direct_addrs,
            last_seen_at: r.get(4)?,
        })
    })?;
    let mut peers = Vec::new();
    for r in rows {
        peers.push(r?);
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "peers": peers
    })))
}

pub async fn issue_relay_ticket(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
    Json(req): Json<TicketReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    if req.node_id.trim().is_empty() {
        return Err(CloudError::BadRequest("node_id 不能为空".to_string()));
    }

    let remaining_bytes: u64 = {
        let conn = state.db.conn.lock().expect("db lock");
        if !is_user_active_paid_member(&conn, &authed.user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "仅有效付费会员可签发官方中转 RelayTicket".to_string(),
            ));
        }
        ensure_project_member(&conn, &proj_id, &authed.user_id)?;

        let (inc, top): (i64, i64) = conn
            .query_row(
                "SELECT included_remaining_bytes, topup_remaining_bytes FROM relay_quotas WHERE user_id = ?1",
                params![authed.user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0));
        let total = inc.max(0).saturating_add(top.max(0)) as u64;
        if total == 0 {
            return Err(CloudError::PaymentRequired(
                "中转流量包余量为 0，直连仍免费可用；如需中转请在官网加购 $3/1TB".to_string(),
            ));
        }
        total
    };

    let exp = (Utc::now() + Duration::minutes(10)).timestamp();
    let mut ticket = RelayTicket {
        ticket_id: format!("tkt_{}", Uuid::new_v4().simple()),
        user_id: authed.user_id,
        shared_project_id: proj_id,
        node_id: req.node_id.trim().to_string(),
        max_bps: MAX_RELAY_BPS,
        remaining_bytes,
        expires_at: exp,
        signature_b64: String::new(),
    };

    let sig = state
        .relay_signing_key
        .sign(ticket.canonical_signing_message().as_bytes());
    ticket.signature_b64 = B64.encode(sig.as_ref());

    Ok(Json(serde_json::json!({
        "ok": true,
        "ticket": ticket,
        "relay_pub_b64": B64.encode(state.relay_signing_key.public_key().as_ref())
    })))
}

fn ensure_project_member(
    conn: &rusqlite::Connection,
    proj_id: &str,
    user_id: &str,
) -> Result<(), CloudError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM shared_project_members WHERE shared_project_id = ?1 AND user_id = ?2",
            params![proj_id, user_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(CloudError::Unauthorized("当前账号不属于该共享项目".to_string()));
    }
    Ok(())
}
