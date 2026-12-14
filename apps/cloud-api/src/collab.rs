//! Shared projects (100 per paid member x 5 members max), P2P rendezvous directory, & Ed25519 RelayTickets.

use axum::{
    Json,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::HeaderMap,
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ring::signature::KeyPair;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wpmmcc_p2p_sync::transport::{RELAY_TICKET_VERSION_V2, RelayTicket};

use crate::{
    CloudError, CloudState, auth,
    db::{
        DEFAULT_RELAY_ID, DEFAULT_RELAY_RESERVATION_BYTES, DEFAULT_RELAY_TICKET_TTL_SECS,
        MAX_INVITATIONS_PER_INVITER_PER_HOUR, MAX_MEMBERS_PER_SHARED_PROJECT,
        MAX_PENDING_INVITATIONS_PER_INVITEE, MAX_PENDING_INVITATIONS_PER_PROJECT,
        MAX_RELAY_BPS, MAX_RELAY_RESERVATION_BYTES, MAX_SHARED_PROJECTS_PER_ORG,
        MAX_SHARED_PROJECTS_PER_USER, count_user_shared_projects, is_user_active_paid_member,
    },
    orgs::{assert_org_member_sqlite, org_project_quota_ok},
    security::check_and_record_window_sqlite,
    storage::sha256_hex,
    verify_hmac_b64,
};

#[derive(Debug, Deserialize)]
pub struct CreateSharedProjectReq {
    pub name: String,
    /// When set, project belongs to the organization (preferred commercial path).
    #[serde(default)]
    pub org_id: Option<String>,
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

#[derive(Debug, Deserialize)]
pub struct RelayReservationClaimReq {
    pub reservation_id: String,
    pub relay_id: String,
    pub instance_id: String,
    #[serde(default)]
    pub ledger_id: Option<String>,
    #[serde(default)]
    pub fencing_epoch: Option<i64>,
    #[serde(default)]
    pub user_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RelayReservationClaimResult {
    pub reservation_id: String,
    pub relay_id: String,
    pub claimed_instance_id: String,
    pub claimed_ledger_id: Option<String>,
    pub claimed_fencing_epoch: Option<i64>,
    pub reserved_bytes: u64,
    pub consumed_bytes: u64,
    pub already_claimed_by_self: bool,
    pub reclaimed: bool,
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

#[derive(Debug, Deserialize)]
pub struct CreateInvitationReq {
    pub email_or_id: String,
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AcceptInvitationReq {
    #[serde(default)]
    pub invite_token: Option<String>,
    #[serde(default)]
    pub invitation_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TransferOwnershipReq {
    pub new_owner_user_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SharedProjectInvitationItem {
    pub invitation_id: String,
    pub shared_project_id: String,
    pub project_name: String,
    pub inviter_user_id: String,
    pub inviter_email: String,
    pub invitee_user_id: String,
    pub invitee_email: String,
    pub status: String,
    pub expires_at: String,
    pub created_at: String,
    pub responded_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreatedInvitationResult {
    pub created: bool,
    pub shared_project_id: String,
}

#[derive(Debug, Clone)]
pub struct DeclineInvitationResult {
    pub invitation_id: String,
    pub shared_project_id: String,
}

#[derive(Debug, Clone)]
pub struct AcceptInvitationResult {
    pub invitation_id: String,
    pub shared_project_id: String,
    pub member_user_id: String,
    pub key_epoch: i64,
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
    let org_id = req
        .org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(pg) = &state.pg_store {
        if let Some(ref oid) = org_id {
            pg.create_shared_project_in_org(&authed.user_id, &proj_id, name, oid, &now)
                .await?;
        } else {
            pg.create_shared_project(&authed.user_id, &proj_id, name, &now)
                .await?;
        }
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        if !is_user_active_paid_member(&conn, &authed.user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "共享项目协同为付费席位权益（$15/年/人）".to_string(),
            ));
        }
        if let Some(ref oid) = org_id {
            assert_org_member_sqlite(&conn, oid, &authed.user_id)?;
            org_project_quota_ok(&conn, oid)?;
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO shared_projects (id, owner_user_id, name, org_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![proj_id, authed.user_id, name, oid, now],
            )?;
            tx.execute(
                "INSERT INTO shared_project_members (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at)
                 VALUES (?1, ?2, 'owner', '', '[]', NULL)",
                params![proj_id, authed.user_id],
            )?;
            tx.commit()?;
        } else {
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
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "name": name,
        "org_id": org_id,
        "key_epoch": 1,
        "max_members": if org_id.is_some() {
            MAX_SHARED_PROJECTS_PER_ORG
        } else {
            MAX_MEMBERS_PER_SHARED_PROJECT
        }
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
            "SELECT sp.id, sp.owner_user_id, sp.name, sp.created_at, spm.role, sp.key_epoch, sp.org_id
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
                "key_epoch": r.get::<_, i64>(5)?,
                "org_id": r.get::<_, Option<String>>(6)?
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

/// K29: Direct member addition is permanently deprecated (`410 Gone`).
/// Callers MUST send an invitation via `POST /v1/shared-projects/{id}/invitations` and wait for invitee consent.
pub async fn add_member(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(_proj_id): AxumPath<String>,
    Json(_req): Json<AddMemberReq>,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = auth::authenticate_required(&state, &headers).await?;
    Err::<Json<serde_json::Value>, CloudError>(CloudError::DirectAddDeprecated(
        "直接添加共享项目成员接口已下线，请改用 POST /v1/shared-projects/{id}/invitations 发送协作邀请并由对方同意"
            .to_string(),
    ))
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

const INVITE_HOURLY_WINDOW_MS: i64 = 3_600_000;
const OPAQUE_INVITATION_MESSAGE: &str = "如果该邮箱满足协作条件，邀请已发送至对方收件箱。";

pub async fn create_invitation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
    Json(req): Json<CreateInvitationReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let target = req.email_or_id.trim();
    if target.is_empty() {
        return Err(CloudError::BadRequest("email_or_id 不能为空".to_string()));
    }
    let hours = req.expires_in_hours.unwrap_or(72).clamp(1, 720);
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let exp_str = (now + Duration::hours(hours)).to_rfc3339();
    let inv_id = format!("inv_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let raw_token = format!("spi_{}", Uuid::new_v4().simple());
    let token_hash = sha256_hex(raw_token.as_bytes());
    let rate_key = format!("invite_hour:{}", authed.user_id);

    // K29: Enforce per-inviter hourly rate limit BEFORE target lookup so probing cannot bypass limits.
    let rate_res = if let Some(pg) = &state.pg_store {
        pg.check_and_record_rate_limit(
            &rate_key,
            MAX_INVITATIONS_PER_INVITER_PER_HOUR,
            INVITE_HOURLY_WINDOW_MS,
        )
        .await?
    } else {
        check_and_record_window_sqlite(
            &state.db,
            &rate_key,
            MAX_INVITATIONS_PER_INVITER_PER_HOUR,
            INVITE_HOURLY_WINDOW_MS,
        )?
    };
    if let Err(retry_secs) = rate_res {
        return Err(CloudError::TooManyRequests(format!(
            "发送协作邀请过于频繁（上限 {MAX_INVITATIONS_PER_INVITER_PER_HOUR} 次/小时），请在 {retry_secs} 秒后重试"
        )));
    }

    let _res = if let Some(pg) = &state.pg_store {
        pg.create_project_invitation(
            &authed.user_id,
            &proj_id,
            target,
            &inv_id,
            &token_hash,
            &now_str,
            &exp_str,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
            return Err(CloudError::Unauthorized("仅共享项目所有者可发送协作邀请".to_string()));
        }

        let cur_members: i64 = tx.query_row(
            "SELECT COUNT(*) FROM shared_project_members WHERE shared_project_id = ?1",
            params![proj_id],
            |r| r.get(0),
        )?;
        if cur_members >= MAX_MEMBERS_PER_SHARED_PROJECT {
            return Err(CloudError::ForbiddenQuota(format!(
                "每个共享项目最多支持 {MAX_MEMBERS_PER_SHARED_PROJECT} 名成员"
            )));
        }

        tx.execute(
            "UPDATE shared_project_invitations
             SET status = 'expired'
             WHERE shared_project_id = ?1 AND status = 'pending' AND expires_at <= ?2",
            params![proj_id, now_str],
        )?;

        let proj_pending: i64 = tx.query_row(
            "SELECT COUNT(*) FROM shared_project_invitations
             WHERE shared_project_id = ?1 AND status = 'pending'",
            params![proj_id],
            |r| r.get(0),
        )?;
        if proj_pending >= MAX_PENDING_INVITATIONS_PER_PROJECT {
            return Err(CloudError::ForbiddenQuota(format!(
                "该项目待处理协作邀请已达上限（{MAX_PENDING_INVITATIONS_PER_PROJECT} 条），请先清理过期或冗余邀请"
            )));
        }

        // K29 Strict Anti-Enumeration:
        // Never leak whether target email/id exists, is active/suspended/banned, is a paid member,
        // is already a member, has a duplicate pending invite, or hit their personal pending cap.
        let target_row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT id, email, status FROM users WHERE email = ?1 OR id = ?2",
                params![target.to_ascii_lowercase(), target],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let mut created = false;
        if let Some((target_uid, target_email, target_status)) = target_row
            && target_status == "active"
            && target_uid != owner_id
            && is_user_active_paid_member(&tx, &target_uid)?
        {
            let already_member: bool = tx
                .query_row(
                    "SELECT 1 FROM shared_project_members WHERE shared_project_id = ?1 AND user_id = ?2",
                    params![proj_id, target_uid],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);

            let dup_pending: bool = tx
                .query_row(
                    "SELECT 1 FROM shared_project_invitations
                     WHERE shared_project_id = ?1 AND invitee_user_id = ?2 AND status = 'pending'",
                    params![proj_id, target_uid],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);

            let invitee_pending: i64 = tx.query_row(
                "SELECT COUNT(*) FROM shared_project_invitations
                 WHERE invitee_user_id = ?1 AND status = 'pending' AND expires_at > ?2",
                params![target_uid, now_str],
                |r| r.get(0),
            )?;

            let target_projects = count_user_shared_projects(&tx, &target_uid)?;

            if !already_member
                && !dup_pending
                && invitee_pending < MAX_PENDING_INVITATIONS_PER_INVITEE
                && target_projects < MAX_SHARED_PROJECTS_PER_USER
            {
                tx.execute(
                    "INSERT INTO shared_project_invitations
                     (id, shared_project_id, inviter_user_id, invitee_user_id, invitee_email, token_hash, status, expires_at, created_at, responded_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8, NULL)",
                    params![
                        inv_id,
                        proj_id,
                        authed.user_id,
                        target_uid,
                        target_email,
                        token_hash,
                        exp_str,
                        now_str
                    ],
                )?;
                created = true;
            }
        }
        tx.commit()?;

        CreatedInvitationResult {
            created,
            shared_project_id: proj_id.clone(),
        }
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "accepted": true,
        "status": "invitation_submitted",
        "shared_project_id": proj_id,
        "message": OPAQUE_INVITATION_MESSAGE
    })))
}

pub async fn list_project_invitations(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let now_str = Utc::now().to_rfc3339();

    let invitations = if let Some(pg) = &state.pg_store {
        pg.list_project_invitations(&authed.user_id, &proj_id)
            .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
            return Err(CloudError::Unauthorized("仅共享项目所有者可查看项目邀请列表".to_string()));
        }

        tx.execute(
            "UPDATE shared_project_invitations
             SET status = 'expired'
             WHERE shared_project_id = ?1 AND status = 'pending' AND expires_at <= ?2",
            params![proj_id, now_str],
        )?;

        let out = {
            let mut stmt = tx.prepare(
                "SELECT i.id, i.shared_project_id, sp.name, i.inviter_user_id, COALESCE(inv.email, ''),
                        i.invitee_user_id, i.invitee_email, i.status, i.expires_at, i.created_at, i.responded_at
                 FROM shared_project_invitations i
                 JOIN shared_projects sp ON sp.id = i.shared_project_id
                 LEFT JOIN users inv ON inv.id = i.inviter_user_id
                 WHERE i.shared_project_id = ?1
                 ORDER BY i.created_at DESC",
            )?;
            let rows = stmt.query_map(params![proj_id], |r| {
                Ok(SharedProjectInvitationItem {
                    invitation_id: r.get(0)?,
                    shared_project_id: r.get(1)?,
                    project_name: r.get(2)?,
                    inviter_user_id: r.get(3)?,
                    inviter_email: r.get(4)?,
                    invitee_user_id: r.get(5)?,
                    invitee_email: r.get(6)?,
                    status: r.get(7)?,
                    expires_at: r.get(8)?,
                    created_at: r.get(9)?,
                    responded_at: r.get(10)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;
        out
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "shared_project_id": proj_id,
        "invitations": invitations
    })))
}

pub async fn list_my_invitations(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let now_str = Utc::now().to_rfc3339();

    let invitations = if let Some(pg) = &state.pg_store {
        pg.list_user_invitations(&authed.user_id).await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE shared_project_invitations
             SET status = 'expired'
             WHERE invitee_user_id = ?1 AND status = 'pending' AND expires_at <= ?2",
            params![authed.user_id, now_str],
        )?;
        let out = {
            let mut stmt = tx.prepare(
                "SELECT i.id, i.shared_project_id, sp.name, i.inviter_user_id, COALESCE(inv.email, ''),
                        i.invitee_user_id, i.invitee_email, i.status, i.expires_at, i.created_at, i.responded_at
                 FROM shared_project_invitations i
                 JOIN shared_projects sp ON sp.id = i.shared_project_id
                 LEFT JOIN users inv ON inv.id = i.inviter_user_id
                 WHERE i.invitee_user_id = ?1
                 ORDER BY i.created_at DESC",
            )?;
            let rows = stmt.query_map(params![authed.user_id], |r| {
                Ok(SharedProjectInvitationItem {
                    invitation_id: r.get(0)?,
                    shared_project_id: r.get(1)?,
                    project_name: r.get(2)?,
                    inviter_user_id: r.get(3)?,
                    inviter_email: r.get(4)?,
                    invitee_user_id: r.get(5)?,
                    invitee_email: r.get(6)?,
                    status: r.get(7)?,
                    expires_at: r.get(8)?,
                    created_at: r.get(9)?,
                    responded_at: r.get(10)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;
        out
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "invitations": invitations
    })))
}

pub async fn revoke_invitation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((proj_id, invitation_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let inv_id = invitation_id.trim();
    if inv_id.is_empty() {
        return Err(CloudError::BadRequest("invitation_id 不能为空".to_string()));
    }
    let now_str = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        pg.revoke_project_invitation(&authed.user_id, &proj_id, inv_id)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
            return Err(CloudError::Unauthorized("仅共享项目所有者可撤回邀请".to_string()));
        }

        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT status, expires_at FROM shared_project_invitations
                 WHERE id = ?1 AND shared_project_id = ?2",
                params![inv_id, proj_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((status, expires_at)) = row else {
            return Err(CloudError::NotFound("协作邀请不存在".to_string()));
        };
        if status == "pending" && expires_at <= now_str {
            tx.execute(
                "UPDATE shared_project_invitations SET status = 'expired' WHERE id = ?1",
                params![inv_id],
            )?;
            tx.commit()?;
            return Err(CloudError::Conflict("该邀请已过期，无法撤回".to_string()));
        }
        if status != "pending" {
            return Err(CloudError::Conflict(format!(
                "邀请当前状态为 `{status}`，仅待处理邀请可撤回"
            )));
        }
        tx.execute(
            "UPDATE shared_project_invitations
             SET status = 'revoked', responded_at = ?2
             WHERE id = ?1 AND status = 'pending'",
            params![inv_id, now_str],
        )?;
        tx.commit()?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "invitation_id": inv_id,
        "shared_project_id": proj_id,
        "status": "revoked"
    })))
}

enum InvitationLookup<'a> {
    ById(&'a str),
    ByTokenHash(&'a str),
}

async fn accept_invitation_inner(
    state: &CloudState,
    user_id: &str,
    lookup: InvitationLookup<'_>,
) -> Result<AcceptInvitationResult, CloudError> {
    if let Some(pg) = &state.pg_store {
        return match lookup {
            InvitationLookup::ById(inv_id) => {
                pg.accept_project_invitation_by_id(user_id, inv_id).await
            }
            InvitationLookup::ByTokenHash(token_hash) => {
                pg.accept_project_invitation(user_id, token_hash).await
            }
        };
    }

    let now_str = Utc::now().to_rfc3339();
    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row: Option<(String, String, String, String, String)> = match lookup {
        InvitationLookup::ById(inv_id) => tx
            .query_row(
                "SELECT id, shared_project_id, invitee_user_id, status, expires_at
                 FROM shared_project_invitations
                 WHERE id = ?1",
                params![inv_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?,
        InvitationLookup::ByTokenHash(token_hash) => tx
            .query_row(
                "SELECT id, shared_project_id, invitee_user_id, status, expires_at
                 FROM shared_project_invitations
                 WHERE token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?,
    };
    let Some((inv_id, proj_id, invitee_uid, status, expires_at)) = row else {
        return Err(CloudError::NotFound("协作邀请不存在或令牌无效".to_string()));
    };
    if invitee_uid != user_id {
        return Err(CloudError::Unauthorized("该协作邀请不属于当前登录账号".to_string()));
    }
    if status == "accepted" {
        return Err(CloudError::Conflict("该协作邀请已被接受".to_string()));
    }
    if status == "declined" {
        return Err(CloudError::Conflict("该协作邀请已被拒绝".to_string()));
    }
    if status == "revoked" {
        return Err(CloudError::Conflict("该协作邀请已被项目所有者撤回".to_string()));
    }
    if status == "expired" || expires_at <= now_str {
        if status == "pending" {
            tx.execute(
                "UPDATE shared_project_invitations SET status = 'expired' WHERE id = ?1",
                params![inv_id],
            )?;
            tx.commit()?;
        }
        return Err(CloudError::BadRequest("协作邀请已过期".to_string()));
    }
    if !is_user_active_paid_member(&tx, user_id)? {
        return Err(CloudError::ForbiddenQuota(
            "接受协作邀请须为有效付费会员（$15/年）".to_string(),
        ));
    }

    let already_member: bool = tx
        .query_row(
            "SELECT 1 FROM shared_project_members WHERE shared_project_id = ?1 AND user_id = ?2",
            params![proj_id, user_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if already_member {
        return Err(CloudError::Conflict("您已经是该共享项目成员".to_string()));
    }

    let cur_members: i64 = tx.query_row(
        "SELECT COUNT(*) FROM shared_project_members WHERE shared_project_id = ?1",
        params![proj_id],
        |r| r.get(0),
    )?;
    if cur_members >= MAX_MEMBERS_PER_SHARED_PROJECT {
        return Err(CloudError::ForbiddenQuota(format!(
            "每个共享项目最多支持 {MAX_MEMBERS_PER_SHARED_PROJECT} 名成员"
        )));
    }

    let member_projects = count_user_shared_projects(&tx, user_id)?;
    if member_projects >= MAX_SHARED_PROJECTS_PER_USER {
        return Err(CloudError::ForbiddenQuota(format!(
            "已达每个账号最多 {MAX_SHARED_PROJECTS_PER_USER} 个共享项目上限"
        )));
    }

    let updated = tx.execute(
        "UPDATE shared_project_invitations
         SET status = 'accepted', responded_at = ?2
         WHERE id = ?1 AND status = 'pending'",
        params![inv_id, now_str],
    )?;
    if updated != 1 {
        return Err(CloudError::Conflict("协作邀请状态已变更，请刷新重试".to_string()));
    }
    tx.execute(
        "INSERT OR IGNORE INTO shared_project_members
         (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at)
         VALUES (?1, ?2, 'collaborator', '', '[]', NULL)",
        params![proj_id, user_id],
    )?;
    let key_epoch: i64 = tx.query_row(
        "SELECT key_epoch FROM shared_projects WHERE id = ?1",
        params![proj_id],
        |r| r.get(0),
    )?;
    tx.commit()?;

    Ok(AcceptInvitationResult {
        invitation_id: inv_id,
        shared_project_id: proj_id,
        member_user_id: user_id.to_string(),
        key_epoch,
    })
}

pub async fn accept_invitation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<AcceptInvitationReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let accepted = if let Some(inv_id) = req
        .invitation_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        accept_invitation_inner(&state, &authed.user_id, InvitationLookup::ById(inv_id)).await?
    } else if let Some(token) = req
        .invite_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let token_hash = sha256_hex(token.as_bytes());
        accept_invitation_inner(
            &state,
            &authed.user_id,
            InvitationLookup::ByTokenHash(&token_hash),
        )
        .await?
    } else {
        return Err(CloudError::BadRequest(
            "invitation_id 或 invite_token 不能同时为空".to_string(),
        ));
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "invitation_id": accepted.invitation_id,
        "shared_project_id": accepted.shared_project_id,
        "member_user_id": accepted.member_user_id,
        "role": "collaborator",
        "key_epoch": accepted.key_epoch
    })))
}

pub async fn accept_invitation_by_id(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(invitation_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let inv_id = invitation_id.trim();
    if inv_id.is_empty() {
        return Err(CloudError::BadRequest("invitation_id 不能为空".to_string()));
    }
    let accepted =
        accept_invitation_inner(&state, &authed.user_id, InvitationLookup::ById(inv_id)).await?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "invitation_id": accepted.invitation_id,
        "shared_project_id": accepted.shared_project_id,
        "member_user_id": accepted.member_user_id,
        "role": "collaborator",
        "key_epoch": accepted.key_epoch
    })))
}

/// K29: Let an invited user explicitly decline a pending shared project invitation (`status = 'declined'`).
pub async fn decline_invitation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(invitation_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let inv_id = invitation_id.trim();
    if inv_id.is_empty() {
        return Err(CloudError::BadRequest("invitation_id 不能为空".to_string()));
    }

    let declined = if let Some(pg) = &state.pg_store {
        pg.decline_project_invitation(&authed.user_id, inv_id)
            .await?
    } else {
        let now_str = Utc::now().to_rfc3339();
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String, String)> = tx
            .query_row(
                "SELECT shared_project_id, invitee_user_id, status, expires_at
                 FROM shared_project_invitations
                 WHERE id = ?1",
                params![inv_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((proj_id, invitee_uid, status, expires_at)) = row else {
            return Err(CloudError::NotFound("协作邀请不存在".to_string()));
        };
        if invitee_uid != authed.user_id {
            return Err(CloudError::Unauthorized("该协作邀请不属于当前登录账号".to_string()));
        }
        if status == "pending" && expires_at <= now_str {
            tx.execute(
                "UPDATE shared_project_invitations SET status = 'expired' WHERE id = ?1",
                params![inv_id],
            )?;
            tx.commit()?;
            return Err(CloudError::BadRequest("协作邀请已过期".to_string()));
        }
        if status != "pending" {
            return Err(CloudError::Conflict(format!(
                "邀请当前状态为 `{status}`，仅待处理邀请可拒绝"
            )));
        }
        let updated = tx.execute(
            "UPDATE shared_project_invitations
             SET status = 'declined', responded_at = ?2
             WHERE id = ?1 AND status = 'pending'",
            params![inv_id, now_str],
        )?;
        if updated != 1 {
            return Err(CloudError::Conflict("协作邀请状态已变更，请刷新重试".to_string()));
        }
        tx.commit()?;
        DeclineInvitationResult {
            invitation_id: inv_id.to_string(),
            shared_project_id: proj_id,
        }
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "invitation_id": declined.invitation_id,
        "shared_project_id": declined.shared_project_id,
        "status": "declined"
    })))
}

pub async fn leave_shared_project(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;

    let key_epoch = if let Some(pg) = &state.pg_store {
        pg.leave_shared_project(&authed.user_id, &proj_id).await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        if owner_id == authed.user_id {
            return Err(CloudError::BadRequest(
                "项目所有者退出前须先转移所有权".to_string(),
            ));
        }
        let changed = tx.execute(
            "DELETE FROM shared_project_members
             WHERE shared_project_id = ?1 AND user_id = ?2 AND role != 'owner'",
            params![proj_id, authed.user_id],
        )?;
        if changed == 0 {
            return Err(CloudError::Unauthorized("当前账号不属于该共享项目".to_string()));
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
        "left_user_id": authed.user_id,
        "key_rotation_required": true,
        "key_epoch": key_epoch
    })))
}

pub async fn transfer_ownership(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(proj_id): AxumPath<String>,
    Json(req): Json<TransferOwnershipReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let new_owner_uid = req.new_owner_user_id.trim();
    if new_owner_uid.is_empty() {
        return Err(CloudError::BadRequest(
            "new_owner_user_id 不能为空".to_string(),
        ));
    }

    let key_epoch = if let Some(pg) = &state.pg_store {
        pg.transfer_project_ownership(&authed.user_id, &proj_id, new_owner_uid)
            .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
            return Err(CloudError::Unauthorized("仅共享项目所有者可转移所有权".to_string()));
        }
        if new_owner_uid == authed.user_id {
            return Err(CloudError::BadRequest("不能将所有权转移给自己".to_string()));
        }
        let is_active_member: bool = tx
            .query_row(
                "SELECT 1
                 FROM shared_project_members spm
                 JOIN users u ON u.id = spm.user_id
                 WHERE spm.shared_project_id = ?1
                   AND spm.user_id = ?2
                   AND u.status = 'active'",
                params![proj_id, new_owner_uid],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !is_active_member {
            return Err(CloudError::NotFound("目标成员不在该共享项目中".to_string()));
        }
        if !is_user_active_paid_member(&tx, new_owner_uid)? {
            return Err(CloudError::ForbiddenQuota(
                "新项目所有者须为有效付费会员（$15/年）".to_string(),
            ));
        }

        tx.execute(
            "UPDATE shared_projects SET owner_user_id = ?2, key_epoch = key_epoch + 1 WHERE id = ?1",
            params![proj_id, new_owner_uid],
        )?;
        tx.execute(
            "UPDATE shared_project_members SET role = 'collaborator'
             WHERE shared_project_id = ?1 AND user_id = ?2",
            params![proj_id, owner_id],
        )?;
        tx.execute(
            "UPDATE shared_project_members SET role = 'owner'
             WHERE shared_project_id = ?1 AND user_id = ?2",
            params![proj_id, new_owner_uid],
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
        "previous_owner_user_id": authed.user_id,
        "new_owner_user_id": new_owner_uid,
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
        let now = Utc::now();
        // K01: Refresh active annual-cycle included quota window before checking eligibility & quota.
        let has_grants: i64 = tx.query_row(
            "SELECT COUNT(*) FROM membership_grants WHERE user_id = ?1",
            params![authed.user_id],
            |r| r.get(0),
        )?;
        if has_grants > 0 {
            crate::billing::recompute_sqlite_membership_from_grants(&tx, &authed.user_id, now)?;
        }
        if !is_user_active_paid_member(&tx, &authed.user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "仅有效付费会员可签发官方中转 RelayTicket".to_string(),
            ));
        }
        ensure_project_member(&tx, &proj_id, &authed.user_id)?;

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
                let granted = req_bytes
                    .min(MAX_RELAY_RESERVATION_BYTES)
                    .min(available);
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

/// R-11 + N-02: Atomically bind an active `relay_quota_reservations` row to a Relay instance and
/// persistent `(ledger_id, fencing_epoch)` pair before the Relay is allowed to meter or forward bytes.
/// - Same `claimed_ledger_id` with `fencing_epoch >= claimed_fencing_epoch` cleanly reclaims across
///   persistent Relay restarts and fences off stale older boots (`fencing_epoch < claimed_fencing_epoch` -> `409`).
/// - Any distinct Relay (`ledger_id` mismatch or different ephemeral `instance_id`) is rejected with `409 Conflict`.
pub async fn claim_relay_reservation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let sig = headers
        .get("X-Relay-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 X-Relay-Signature 签名".to_string()))?;
    if !verify_hmac_b64(&state.internal_hmac_secret, &body, sig) {
        return Err(CloudError::Unauthorized(
            "中转预留认领请求 HMAC 验签失败".to_string(),
        ));
    }

    let req: RelayReservationClaimReq = serde_json::from_slice(&body)?;
    let rsv_id = req.reservation_id.trim();
    let relay_id = req.relay_id.trim();
    let instance_id = req.instance_id.trim();
    let req_ledger_id = req
        .ledger_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let req_fencing_epoch = req.fencing_epoch;
    let expected_user_id = req
        .user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if rsv_id.is_empty() || relay_id.is_empty() || instance_id.is_empty() {
        return Err(CloudError::BadRequest(
            "reservation_id、relay_id 和 instance_id 均不能为空".to_string(),
        ));
    }
    if instance_id
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CloudError::BadRequest("instance_id 格式无效".to_string()));
    }
    if let Some(lid) = req_ledger_id
        && lid.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CloudError::BadRequest("ledger_id 格式无效".to_string()));
    }
    if let Some(epoch) = req_fencing_epoch
        && epoch < 1
    {
        return Err(CloudError::BadRequest(
            "fencing_epoch 必须为正整数".to_string(),
        ));
    }
    let effective_epoch = match (req_ledger_id, req_fencing_epoch) {
        (Some(_), Some(ep)) => Some(ep),
        (Some(_), None) => Some(1),
        (None, ep) => ep,
    };

    let claimed = if let Some(pg) = &state.pg_store {
        pg.claim_relay_reservation(
            rsv_id,
            relay_id,
            instance_id,
            req_ledger_id,
            effective_epoch,
            expected_user_id,
        )
        .await?
    } else {
        struct ReservationClaimRow {
            user_id: String,
            relay_id: String,
            reserved_bytes: i64,
            consumed_bytes: i64,
            status: String,
            expires_at: i64,
            claimed_instance_id: Option<String>,
            claimed_ledger_id: Option<String>,
            claimed_fencing_epoch: Option<i64>,
        }
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<ReservationClaimRow> = tx
            .query_row(
                "SELECT user_id, relay_id, reserved_bytes, consumed_bytes, status, expires_at,
                        claimed_instance_id, claimed_ledger_id, claimed_fencing_epoch
                 FROM relay_quota_reservations
                 WHERE reservation_id = ?1",
                params![rsv_id],
                |r| {
                    Ok(ReservationClaimRow {
                        user_id: r.get(0)?,
                        relay_id: r.get(1)?,
                        reserved_bytes: r.get(2)?,
                        consumed_bytes: r.get(3)?,
                        status: r.get(4)?,
                        expires_at: r.get(5)?,
                        claimed_instance_id: r.get(6)?,
                        claimed_ledger_id: r.get(7)?,
                        claimed_fencing_epoch: r.get(8)?,
                    })
                },
            )
            .optional()?;
        let Some(ReservationClaimRow {
            user_id: row_user_id,
            relay_id: row_relay_id,
            reserved_bytes,
            consumed_bytes,
            status,
            expires_at,
            claimed_instance_id,
            claimed_ledger_id,
            claimed_fencing_epoch,
        }) = row
        else {
            return Err(CloudError::NotFound("中转流量预留不存在".to_string()));
        };

        if let Some(uid) = expected_user_id
            && uid != row_user_id
        {
            return Err(CloudError::Unauthorized(
                "中转流量预留与票据用户不匹配".to_string(),
            ));
        }
        if row_relay_id != relay_id {
            return Err(CloudError::Conflict(format!(
                "中转流量预留 `{rsv_id}` 目标节点 `{row_relay_id}` 与请求 `{relay_id}` 不匹配"
            )));
        }

        let now = Utc::now();
        let now_unix = now.timestamp();
        let now_str = now.to_rfc3339();
        if status != "active" || now_unix > expires_at {
            return Err(CloudError::PaymentRequired(
                "中转流量预留已结算、释放或过期，请重新向云端申请票据".to_string(),
            ));
        }
        if consumed_bytes >= reserved_bytes {
            return Err(CloudError::PaymentRequired(
                "中转流量预留配额已耗尽，请重新向云端申请票据".to_string(),
            ));
        }

        let existing_instance = claimed_instance_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let existing_ledger = claimed_ledger_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let existing_epoch = claimed_fencing_epoch.unwrap_or(0);

        let (already_claimed_by_self, reclaimed, final_ledger, final_epoch) =
            match existing_instance {
                None => {
                    let changed = tx.execute(
                        "UPDATE relay_quota_reservations
                         SET claimed_instance_id = ?2,
                             claimed_ledger_id = ?3,
                             claimed_fencing_epoch = ?4,
                             claimed_at = ?5,
                             updated_at = ?5
                         WHERE reservation_id = ?1
                           AND status = 'active'
                           AND (claimed_instance_id IS NULL OR claimed_instance_id = '')",
                        params![rsv_id, instance_id, req_ledger_id, effective_epoch, now_str],
                    )?;
                    if changed != 1 {
                        return Err(CloudError::Conflict(format!(
                            "中转流量预留 `{rsv_id}` 认领竞争失败，已被其他中转实例认领"
                        )));
                    }
                    (false, false, req_ledger_id.map(ToString::to_string), effective_epoch)
                }
                Some(owner_inst) if owner_inst == instance_id => {
                    if let (Some(ex_ldg), Some(req_ldg)) = (existing_ledger, req_ledger_id)
                        && ex_ldg != req_ldg
                    {
                        return Err(CloudError::Conflict(format!(
                            "中转流量预留 `{rsv_id}` 已绑定其他持久化账本 `{ex_ldg}`"
                        )));
                    }
                    if let Some(req_ep) = effective_epoch
                        && req_ep < existing_epoch
                    {
                        return Err(CloudError::Conflict(format!(
                            "中转流量预留 `{rsv_id}` 已被更新纪元 (epoch {existing_epoch} > {req_ep}) 接管，拒绝过期实例认领"
                        )));
                    }
                    let bumped_epoch = match (claimed_fencing_epoch, effective_epoch) {
                        (Some(ex), Some(req_ep)) => Some(ex.max(req_ep)),
                        (None, Some(req_ep)) => Some(req_ep),
                        (ex, None) => ex,
                    };
                    let final_ldg = existing_ledger.or(req_ledger_id).map(ToString::to_string);
                    if final_ldg.as_deref() != existing_ledger
                        || bumped_epoch != claimed_fencing_epoch
                    {
                        tx.execute(
                            "UPDATE relay_quota_reservations
                             SET claimed_ledger_id = ?2,
                                 claimed_fencing_epoch = ?3,
                                 updated_at = ?4
                             WHERE reservation_id = ?1 AND status = 'active'",
                            params![rsv_id, final_ldg, bumped_epoch, now_str],
                        )?;
                    }
                    (true, false, final_ldg, bumped_epoch)
                }
                Some(_) => {
                    if let (Some(ex_ldg), Some(req_ldg), Some(req_ep)) =
                        (existing_ledger, req_ledger_id, effective_epoch)
                        && ex_ldg == req_ldg
                    {
                        if req_ep < existing_epoch {
                            return Err(CloudError::Conflict(format!(
                                "中转流量预留 `{rsv_id}` 已被更新纪元 (epoch {existing_epoch} > {req_ep}) 接管，拒绝过期重启实例认领"
                            )));
                        }
                        tx.execute(
                            "UPDATE relay_quota_reservations
                             SET claimed_instance_id = ?2,
                                 claimed_fencing_epoch = ?3,
                                 claimed_at = ?4,
                                 updated_at = ?4
                             WHERE reservation_id = ?1 AND status = 'active'",
                            params![rsv_id, instance_id, req_ep, now_str],
                        )?;
                        (true, true, Some(ex_ldg.to_string()), Some(req_ep))
                    } else {
                        return Err(CloudError::Conflict(format!(
                            "中转流量预留 `{rsv_id}` 已被其他中转实例认领，禁止跨实例重复消费"
                        )));
                    }
                }
            };

        tx.commit()?;
        RelayReservationClaimResult {
            reservation_id: rsv_id.to_string(),
            relay_id: row_relay_id,
            claimed_instance_id: instance_id.to_string(),
            claimed_ledger_id: final_ledger,
            claimed_fencing_epoch: final_epoch,
            reserved_bytes: reserved_bytes.max(0) as u64,
            consumed_bytes: consumed_bytes.max(0) as u64,
            already_claimed_by_self,
            reclaimed,
        }
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "reservation_id": claimed.reservation_id,
        "relay_id": claimed.relay_id,
        "claimed_instance_id": claimed.claimed_instance_id,
        "claimed_ledger_id": claimed.claimed_ledger_id,
        "claimed_fencing_epoch": claimed.claimed_fencing_epoch,
        "reserved_bytes": claimed.reserved_bytes,
        "consumed_bytes": claimed.consumed_bytes,
        "already_claimed_by_self": claimed.already_claimed_by_self,
        "reclaimed": claimed.reclaimed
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
