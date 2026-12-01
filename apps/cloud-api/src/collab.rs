//! Shared projects (100 per paid member x 5 members max), P2P rendezvous directory, & Ed25519 RelayTickets.

use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::HeaderMap,
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::signature::KeyPair;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wpmmcc_p2p_sync::transport::{RELAY_TICKET_VERSION_V2, RelayTicket};

use crate::{
    CloudError, CloudState, auth,
    db::{
        DEFAULT_RELAY_ID, DEFAULT_RELAY_RESERVATION_BYTES, DEFAULT_RELAY_TICKET_TTL_SECS,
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
    #[serde(default)]
    pub public_key_b64: Option<String>,
    #[serde(default)]
    pub workspace_manifest_blake3: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TicketReq {
    pub node_id: String,
    #[serde(default)]
    pub relay_id: Option<String>,
    #[serde(default)]
    pub requested_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ReservedRelayTicketGrant {
    pub reservation_id: String,
    pub reserved_bytes: u64,
    pub remaining_bytes: u64,
    pub issued_used_bytes: u64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerEntry {
    pub user_id: String,
    pub role: String,
    pub node_id: String,
    pub direct_addrs: Vec<String>,
    pub public_key_b64: Option<String>,
    pub workspace_manifest_blake3: Option<String>,
    pub last_seen_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SharedProjectMemberItem {
    pub user_id: String,
    pub email: String,
    pub role: String,
    pub node_id: String,
    pub public_key_b64: Option<String>,
    pub workspace_manifest_blake3: Option<String>,
    pub last_seen_at: Option<String>,
}

pub async fn create_shared_project(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<CreateSharedProjectReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(CloudError::BadRequest("共享项目名称不能为空".to_string()));
    }
    let proj_id = format!("shr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        pg.create_shared_project(&authed.user_id, &proj_id, name, &now)
            .await?;
    } else {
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
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "name": name,
        "key_epoch": 1,
        "max_members": MAX_MEMBERS_PER_SHARED_PROJECT
    })))
}

pub async fn list_shared_projects(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;

    let projects = if let Some(pg) = &state.pg_store {
        pg.list_shared_projects(&authed.user_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT sp.id, sp.owner_user_id, sp.name, sp.created_at, spm.role, sp.key_epoch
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
                "my_role": r.get::<_, String>(4)?,
                "key_epoch": r.get::<_, i64>(5)?
            }))
        })?;
        let mut projects = Vec::new();
        for r in rows {
            projects.push(r?);
        }
        projects
    };

    Ok(Json(serde_json::json!({ "ok": true, "shared_projects": projects })))
}

pub async fn add_member(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
    Json(req): Json<AddMemberReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let target = req.email_or_id.trim();

    let target_uid = if let Some(pg) = &state.pg_store {
        pg.add_project_member(&authed.user_id, &proj_id, target)
            .await?
    } else {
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
        target_uid
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "member_user_id": target_uid
    })))
}

pub async fn list_members(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;

    let (key_epoch, members) = if let Some(pg) = &state.pg_store {
        pg.list_project_members(&authed.user_id, &proj_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let key_epoch: Option<i64> = conn
            .query_row(
                "SELECT key_epoch FROM shared_projects WHERE id = ?1",
                params![proj_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(key_epoch) = key_epoch else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        ensure_project_member(&conn, &proj_id, &authed.user_id)?;

        let mut stmt = conn.prepare(
            "SELECT spm.user_id, u.email, spm.role, spm.node_id, spm.public_key_b64, spm.workspace_manifest_blake3, spm.last_seen_at
             FROM shared_project_members spm
             JOIN users u ON u.id = spm.user_id
             WHERE spm.shared_project_id = ?1
               AND u.status = 'active'
             ORDER BY CASE WHEN spm.role = 'owner' THEN 0 ELSE 1 END, u.email ASC",
        )?;
        let rows = stmt.query_map(params![proj_id], |r| {
            Ok(SharedProjectMemberItem {
                user_id: r.get(0)?,
                email: r.get(1)?,
                role: r.get(2)?,
                node_id: r.get(3)?,
                public_key_b64: r.get(4)?,
                workspace_manifest_blake3: r.get(5)?,
                last_seen_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        (key_epoch, out)
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "key_epoch": key_epoch,
        "members": members
    })))
}

pub async fn remove_member(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((proj_id, target_user_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let target_uid = target_user_id.trim();
    if target_uid.is_empty() {
        return Err(CloudError::BadRequest("user_id 不能为空".to_string()));
    }

    let key_epoch = if let Some(pg) = &state.pg_store {
        pg.remove_project_member(&authed.user_id, &proj_id, target_uid)
            .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let owner: Option<String> = tx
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
            return Err(CloudError::Unauthorized("仅共享项目所有者可移除成员".to_string()));
        }
        if target_uid == owner_id {
            return Err(CloudError::BadRequest("共享项目所有者不能移除自己".to_string()));
        }
        let changed = tx.execute(
            "DELETE FROM shared_project_members WHERE shared_project_id = ?1 AND user_id = ?2",
            params![proj_id, target_uid],
        )?;
        if changed == 0 {
            return Err(CloudError::NotFound("目标成员不在该共享项目中".to_string()));
        }
        tx.execute(
            "UPDATE shared_projects SET key_epoch = key_epoch + 1 WHERE id = ?1",
            params![proj_id],
        )?;
        let new_epoch: i64 = tx.query_row(
            "SELECT key_epoch FROM shared_projects WHERE id = ?1",
            params![proj_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        new_epoch
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "removed_user_id": target_uid,
        "key_rotation_required": true,
        "key_epoch": key_epoch
    })))
}

pub async fn rendezvous(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
    Json(req): Json<RendezvousReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let addrs_json = serde_json::to_string(&req.direct_addrs)?;
    let pub_key = req
        .public_key_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let manifest_blake3 = req
        .workspace_manifest_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let now = Utc::now().to_rfc3339();

    let (key_epoch, peers) = if let Some(pg) = &state.pg_store {
        pg.rendezvous(
            &authed.user_id,
            &proj_id,
            req.node_id.trim(),
            &addrs_json,
            pub_key,
            manifest_blake3,
            &now,
        )
        .await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_project_member(&conn, &proj_id, &authed.user_id)?;

        conn.execute(
            "UPDATE shared_project_members
             SET node_id = ?1,
                 direct_addrs_json = ?2,
                 public_key_b64 = COALESCE(?3, public_key_b64),
                 workspace_manifest_blake3 = COALESCE(?4, workspace_manifest_blake3),
                 last_seen_at = ?5
             WHERE shared_project_id = ?6 AND user_id = ?7",
            params![
                req.node_id.trim(),
                addrs_json,
                pub_key,
                manifest_blake3,
                now,
                proj_id,
                authed.user_id
            ],
        )?;

        let key_epoch: i64 = conn
            .query_row(
                "SELECT key_epoch FROM shared_projects WHERE id = ?1",
                params![proj_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(1);

        let mut stmt = conn.prepare(
            "SELECT spm.user_id, spm.role, spm.node_id, spm.direct_addrs_json, spm.public_key_b64, spm.workspace_manifest_blake3, spm.last_seen_at
             FROM shared_project_members spm
             JOIN users u ON u.id = spm.user_id
             WHERE spm.shared_project_id = ?1
               AND u.status = 'active'",
        )?;
        let rows = stmt.query_map(params![proj_id], |r| {
            let raw_addrs: String = r.get(3)?;
            let direct_addrs: Vec<String> = serde_json::from_str(&raw_addrs).unwrap_or_default();
            Ok(PeerEntry {
                user_id: r.get(0)?,
                role: r.get(1)?,
                node_id: r.get(2)?,
                direct_addrs,
                public_key_b64: r.get(4)?,
                workspace_manifest_blake3: r.get(5)?,
                last_seen_at: r.get(6)?,
            })
        })?;
        let mut peers = Vec::new();
        for r in rows {
            peers.push(r?);
        }
        (key_epoch, peers)
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "key_epoch": key_epoch,
        "peers": peers
    })))
}

pub async fn issue_relay_ticket(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
    Json(req): Json<TicketReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let node_id = req.node_id.trim().to_string();
    if node_id.is_empty() {
        return Err(CloudError::BadRequest("node_id 不能为空".to_string()));
    }
    if req.requested_bytes == Some(0) {
        return Err(CloudError::BadRequest(
            "requested_bytes 必须大于 0".to_string(),
        ));
    }
    let relay_id = req
        .relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_RELAY_ID)
        .to_string();
    if relay_id.contains('|') || relay_id.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CloudError::BadRequest("relay_id 格式无效".to_string()));
    }

    let ttl_secs = DEFAULT_RELAY_TICKET_TTL_SECS;
    let grace_secs = state.reservation_reclaim_grace_secs;

    let grant = if let Some(pg) = &state.pg_store {
        pg.reserve_relay_ticket_quota(
            &authed.user_id,
            &proj_id,
            &relay_id,
            req.requested_bytes,
            ttl_secs,
            grace_secs,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !is_user_active_paid_member(&tx, &authed.user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "仅有效付费会员可签发官方中转 RelayTicket".to_string(),
            ));
        }
        ensure_project_member(&tx, &proj_id, &authed.user_id)?;

        let now = Utc::now();
        let now_unix = now.timestamp();
        let now_str = now.to_rfc3339();
        let reclaim_cutoff = now_unix.saturating_sub(grace_secs.max(0));

        tx.execute(
            "UPDATE relay_quota_reservations
             SET status = 'expired', updated_at = ?3
             WHERE user_id = ?1 AND status = 'active' AND expires_at <= ?2",
            params![authed.user_id, reclaim_cutoff, now_str],
        )?;
        tx.execute(
            "UPDATE relay_quota_reservations
             SET status = 'settled', updated_at = ?2
             WHERE user_id = ?1 AND status = 'active' AND consumed_bytes >= reserved_bytes",
            params![authed.user_id, now_str],
        )?;

        let (inc, top, used): (i64, i64, i64) = tx
            .query_row(
                "SELECT included_remaining_bytes, topup_remaining_bytes, total_used_bytes FROM relay_quotas WHERE user_id = ?1",
                params![authed.user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0));
        let q_db = inc.max(0).saturating_add(top.max(0)) as u64;
        if q_db == 0 {
            return Err(CloudError::PaymentRequired(
                "中转流量包余量为 0，直连仍免费可用；如需中转请在官网加购 $3/1TB".to_string(),
            ));
        }

        let active_locked_i64: i64 = tx.query_row(
            "SELECT COALESCE(SUM(MAX(0, reserved_bytes - consumed_bytes)), 0)
             FROM relay_quota_reservations
             WHERE user_id = ?1 AND status = 'active'",
            params![authed.user_id],
            |r| r.get(0),
        )?;
        let active_locked = active_locked_i64.max(0) as u64;
        let available = q_db.saturating_sub(active_locked);

        let (reservation_id, reserved_bytes, expires_at) =
            if let Some(req_bytes) = req.requested_bytes {
                if available == 0 {
                    return Err(CloudError::PaymentRequired(
                        "中转可用配额已全部分配至活跃中转节点预留，请先释放或等待现有预留结算"
                            .to_string(),
                    ));
                }
                let granted = req_bytes.min(available);
                let rsv_id = format!("rsv_{}", Uuid::new_v4().simple());
                let exp = now_unix.saturating_add(ttl_secs.max(1));
                tx.execute(
                    "INSERT INTO relay_quota_reservations
                     (reservation_id, user_id, relay_id, shared_project_id, reserved_bytes, consumed_bytes, status, expires_at, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 0, 'active', ?6, ?7, ?7)",
                    params![
                        rsv_id,
                        authed.user_id,
                        relay_id,
                        proj_id,
                        granted as i64,
                        exp,
                        now_str
                    ],
                )?;
                (rsv_id, granted, exp)
            } else {
                let existing: Option<(String, i64, i64)> = tx
                    .query_row(
                        "SELECT reservation_id, reserved_bytes, expires_at
                         FROM relay_quota_reservations
                         WHERE user_id = ?1 AND relay_id = ?2 AND status = 'active'
                           AND expires_at > ?3 AND reserved_bytes > consumed_bytes
                         ORDER BY expires_at DESC, created_at DESC
                         LIMIT 1",
                        params![authed.user_id, relay_id, now_unix],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;

                if let Some((rsv_id, rsv_bytes, exp)) = existing {
                    (rsv_id, rsv_bytes.max(0) as u64, exp)
                } else {
                    if available == 0 {
                        return Err(CloudError::PaymentRequired(
                            "中转可用配额已全部分配至活跃中转节点预留，请先释放或等待现有预留结算"
                                .to_string(),
                        ));
                    }
                    let granted = available.min(DEFAULT_RELAY_RESERVATION_BYTES);
                    let rsv_id = format!("rsv_{}", Uuid::new_v4().simple());
                    let exp = now_unix.saturating_add(ttl_secs.max(1));
                    tx.execute(
                        "INSERT INTO relay_quota_reservations
                         (reservation_id, user_id, relay_id, shared_project_id, reserved_bytes, consumed_bytes, status, expires_at, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, 0, 'active', ?6, ?7, ?7)",
                        params![
                            rsv_id,
                            authed.user_id,
                            relay_id,
                            proj_id,
                            granted as i64,
                            exp,
                            now_str
                        ],
                    )?;
                    (rsv_id, granted, exp)
                }
            };

        tx.commit()?;
        ReservedRelayTicketGrant {
            reservation_id,
            reserved_bytes,
            remaining_bytes: q_db,
            issued_used_bytes: used.max(0) as u64,
            expires_at,
        }
    };

    let mut ticket = RelayTicket {
        version: RELAY_TICKET_VERSION_V2,
        ticket_id: format!("tkt_{}", Uuid::new_v4().simple()),
        reservation_id: grant.reservation_id,
        relay_id,
        user_id: authed.user_id,
        shared_project_id: proj_id,
        node_id,
        max_bps: MAX_RELAY_BPS,
        reserved_bytes: grant.reserved_bytes,
        remaining_bytes: grant.remaining_bytes,
        issued_used_bytes: grant.issued_used_bytes,
        expires_at: grant.expires_at,
        signature_b64: String::new(),
    };

    let sig = state
        .relay_signing_key
        .sign(ticket.canonical_signing_message().as_bytes());
    ticket.signature_b64 = B64.encode(sig.as_ref());

    state.metrics.inc_relay_tickets_issued();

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
            "SELECT 1
             FROM shared_project_members spm
             JOIN users u ON u.id = spm.user_id
             WHERE spm.shared_project_id = ?1
               AND spm.user_id = ?2
               AND u.status = 'active'",
            params![proj_id, user_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(CloudError::Unauthorized("当前账号不属于该共享项目".to_string()));
    }
    Ok(())
}
