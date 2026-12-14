//! Organizations: $0 shared containers gated by paid seats ($15/year/person).
//! Covers members/invites, org-scoped shared projects hooks, org skills (distribute-only),
//! env bindings (phase 2), staging remote targets + P2P expose tickets (phase 3).

use axum::{
    Json,
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CloudError, CloudState, auth,
    db::{
        MAX_INVITATIONS_PER_INVITER_PER_HOUR, MAX_PENDING_INVITATIONS_PER_INVITEE,
        MAX_SHARED_PROJECTS_PER_ORG, is_user_active_paid_member,
    },
    security::check_and_record_window_sqlite,
    storage::sha256_hex,
};

const MAX_PENDING_ORG_INVITES: i64 = 50;
const DEFAULT_INVITE_HOURS: i64 = 72;
const DEFAULT_P2P_EXPOSE_HOURS: i64 = 2;

fn require_seat(conn: &rusqlite::Connection, user_id: &str) -> Result<(), CloudError> {
    if !is_user_active_paid_member(conn, user_id)? {
        return Err(CloudError::ForbiddenQuota(
            "创建或加入组织需要有效付费席位（$15/年/人）".to_string(),
        ));
    }
    Ok(())
}

fn org_member_role(
    conn: &rusqlite::Connection,
    org_id: &str,
    user_id: &str,
) -> Result<Option<String>, CloudError> {
    let role: Option<String> = conn
        .query_row(
            "SELECT role FROM org_members WHERE org_id = ?1 AND user_id = ?2",
            params![org_id, user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(role)
}

fn ensure_org_member(
    conn: &rusqlite::Connection,
    org_id: &str,
    user_id: &str,
) -> Result<String, CloudError> {
    org_member_role(conn, org_id, user_id)?.ok_or_else(|| {
        CloudError::ForbiddenQuota("您不是该组织成员".to_string())
    })
}

fn ensure_org_admin(
    conn: &rusqlite::Connection,
    org_id: &str,
    user_id: &str,
) -> Result<String, CloudError> {
    let role = ensure_org_member(conn, org_id, user_id)?;
    if !matches!(role.as_str(), "owner" | "admin") {
        return Err(CloudError::ForbiddenQuota(
            "需要组织 owner 或 admin 权限".to_string(),
        ));
    }
    Ok(role)
}

fn slugify(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        format!("org-{}", &Uuid::new_v4().simple().to_string()[..8])
    } else {
        trimmed.chars().take(48).collect()
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateOrgReq {
    pub name: String,
    #[serde(default)]
    pub slug: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OrgInviteReq {
    pub email_or_id: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AcceptOrgInviteReq {
    #[serde(default)]
    pub invitation_id: Option<String>,
    #[serde(default)]
    pub invite_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PublishOrgSkillReq {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub version: String,
    /// Base64 or raw UTF-8 skill package body (SKILL.md + manifest).
    pub package_b64: String,
    #[serde(default)]
    pub signature_b64: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateEnvBindingReq {
    pub name: String,
    pub env_type: String,
    #[serde(default)]
    pub connection_hint: String,
    #[serde(default)]
    pub keyring_key_names: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateRemoteTargetReq {
    pub name: String,
    #[serde(default)]
    pub host_hint: String,
    #[serde(default)]
    pub broker_endpoint: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateP2pExposeReq {
    pub shared_project_id: String,
    pub service_name: String,
    #[serde(default)]
    pub expires_in_hours: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct OrgItem {
    pub org_id: String,
    pub slug: String,
    pub name: String,
    pub owner_user_id: String,
    pub my_role: String,
    pub created_at: String,
    pub member_count: i64,
}

pub async fn create_organization(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<CreateOrgReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(CloudError::BadRequest("组织名称不能为空".to_string()));
    }
    let slug = req
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(slugify)
        .unwrap_or_else(|| slugify(name));
    let org_id = format!("org_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        pg.create_organization(&authed.user_id, &org_id, &slug, name, &now)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        require_seat(&conn, &authed.user_id)?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO organizations (id, slug, name, owner_user_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![org_id, slug, name, authed.user_id, now],
        )?;
        tx.execute(
            "INSERT INTO org_members (org_id, user_id, role, joined_at)
             VALUES (?1, ?2, 'owner', ?3)",
            params![org_id, authed.user_id, now],
        )?;
        tx.commit()?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "org_id": org_id,
        "slug": slug,
        "name": name,
        "my_role": "owner"
    })))
}

pub async fn list_organizations(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let orgs = if let Some(pg) = &state.pg_store {
        pg.list_organizations(&authed.user_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT o.id, o.slug, o.name, o.owner_user_id, om.role, o.created_at,
                    (SELECT COUNT(*) FROM org_members m WHERE m.org_id = o.id)
             FROM organizations o
             JOIN org_members om ON om.org_id = o.id
             WHERE om.user_id = ?1
             ORDER BY o.created_at DESC",
        )?;
        let rows = stmt.query_map(params![authed.user_id], |r| {
            Ok(OrgItem {
                org_id: r.get(0)?,
                slug: r.get(1)?,
                name: r.get(2)?,
                owner_user_id: r.get(3)?,
                my_role: r.get(4)?,
                created_at: r.get(5)?,
                member_count: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    Ok(Json(serde_json::json!({ "ok": true, "organizations": orgs })))
}

pub async fn list_org_members(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let members = if let Some(pg) = &state.pg_store {
        pg.list_org_members(&authed.user_id, &org_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_member(&conn, &org_id, &authed.user_id)?;
        let mut stmt = conn.prepare(
            "SELECT om.user_id, u.email, om.role, om.joined_at
             FROM org_members om
             JOIN users u ON u.id = om.user_id
             WHERE om.org_id = ?1 AND u.status = 'active'
             ORDER BY CASE om.role
               WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'member' THEN 2 ELSE 3 END,
               u.email ASC",
        )?;
        let rows = stmt.query_map(params![org_id], |r| {
            Ok(serde_json::json!({
                "user_id": r.get::<_, String>(0)?,
                "email": r.get::<_, String>(1)?,
                "role": r.get::<_, String>(2)?,
                "joined_at": r.get::<_, String>(3)?
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "org_id": org_id,
        "members": members
    })))
}

pub async fn create_org_invitation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
    Json(req): Json<OrgInviteReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let target = req.email_or_id.trim();
    if target.is_empty() {
        return Err(CloudError::BadRequest("email_or_id 不能为空".to_string()));
    }
    let role = req.role.as_deref().unwrap_or("member").trim();
    if !matches!(role, "admin" | "member" | "guest") {
        return Err(CloudError::BadRequest(
            "role 仅支持 admin / member / guest".to_string(),
        ));
    }
    let hours = req.expires_in_hours.unwrap_or(DEFAULT_INVITE_HOURS).clamp(1, 168);
    let now = Utc::now();
    let expires_at = (now + Duration::hours(hours)).to_rfc3339();
    let created_at = now.to_rfc3339();
    let inv_id = format!("oinv_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let raw_token = Uuid::new_v4().simple().to_string();
    let token_hash = sha256_hex(raw_token.as_bytes());

    if let Some(pg) = &state.pg_store {
        let result = pg
            .create_org_invitation(
                &authed.user_id,
                &org_id,
                target,
                role,
                &inv_id,
                &token_hash,
                &expires_at,
                &created_at,
            )
            .await?;
        return Ok(Json(serde_json::json!({
            "ok": true,
            "created": result.created,
            "invitation_id": inv_id,
            "org_id": org_id,
            "invite_token": if result.created { Some(raw_token) } else { None },
            "message": result.message
        })));
    }

    {
        let conn = state.db.conn.lock().expect("db lock");
        require_seat(&conn, &authed.user_id)?;
        ensure_org_admin(&conn, &org_id, &authed.user_id)?;
    }
    let rate_res = check_and_record_window_sqlite(
        &state.db,
        &format!("org_invite:{}", authed.user_id),
        MAX_INVITATIONS_PER_INVITER_PER_HOUR,
        3_600_000,
    )?;
    if let Err(retry_secs) = rate_res {
        return Err(CloudError::TooManyRequests(format!(
            "发送组织邀请过于频繁，请在 {retry_secs} 秒后重试"
        )));
    }

    let conn = state.db.conn.lock().expect("db lock");
    ensure_org_admin(&conn, &org_id, &authed.user_id)?;

    let invitee: Option<(String, String, String)> = conn
        .query_row(
            "SELECT id, email, status FROM users
             WHERE id = ?1 OR lower(email) = lower(?1)",
            params![target],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    // Anti-enumeration: same soft message for missing / unpaid / disabled.
    let soft = "若该邮箱已注册并持有有效席位，将收到组织邀请".to_string();
    let Some((invitee_id, invitee_email, status)) = invitee else {
        return Ok(Json(serde_json::json!({
            "ok": true,
            "created": false,
            "invitation_id": inv_id,
            "org_id": org_id,
            "message": soft
        })));
    };
    if status != "active" || !is_user_active_paid_member(&conn, &invitee_id)? {
        return Ok(Json(serde_json::json!({
            "ok": true,
            "created": false,
            "invitation_id": inv_id,
            "org_id": org_id,
            "message": soft
        })));
    }
    if org_member_role(&conn, &org_id, &invitee_id)?.is_some() {
        return Err(CloudError::BadRequest("对方已是组织成员".to_string()));
    }
    let pending_org: i64 = conn.query_row(
        "SELECT COUNT(*) FROM org_invitations WHERE org_id = ?1 AND status = 'pending'",
        params![org_id],
        |r| r.get(0),
    )?;
    if pending_org >= MAX_PENDING_ORG_INVITES {
        return Err(CloudError::ForbiddenQuota(
            "该组织待处理邀请已达上限".to_string(),
        ));
    }
    let pending_user: i64 = conn.query_row(
        "SELECT COUNT(*) FROM org_invitations WHERE invitee_user_id = ?1 AND status = 'pending'",
        params![invitee_id],
        |r| r.get(0),
    )?;
    if pending_user >= MAX_PENDING_INVITATIONS_PER_INVITEE {
        return Err(CloudError::ForbiddenQuota(
            "对方待处理邀请过多".to_string(),
        ));
    }

    conn.execute(
        "INSERT INTO org_invitations
         (id, org_id, inviter_user_id, invitee_user_id, invitee_email, role, token_hash, status, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9)",
        params![
            inv_id,
            org_id,
            authed.user_id,
            invitee_id,
            invitee_email,
            role,
            token_hash,
            expires_at,
            created_at
        ],
    )?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "created": true,
        "invitation_id": inv_id,
        "org_id": org_id,
        "invite_token": raw_token,
        "invitee_email": invitee_email,
        "role": role,
        "expires_at": expires_at
    })))
}

pub async fn list_my_org_invitations(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let invitations = if let Some(pg) = &state.pg_store {
        pg.list_my_org_invitations(&authed.user_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let now = Utc::now().to_rfc3339();
        let mut stmt = conn.prepare(
            "SELECT i.id, i.org_id, o.name, i.inviter_user_id, u.email, i.role, i.status, i.expires_at, i.created_at
             FROM org_invitations i
             JOIN organizations o ON o.id = i.org_id
             JOIN users u ON u.id = i.inviter_user_id
             WHERE i.invitee_user_id = ?1 AND i.status = 'pending' AND i.expires_at > ?2
             ORDER BY i.created_at DESC",
        )?;
        let rows = stmt.query_map(params![authed.user_id, now], |r| {
            Ok(serde_json::json!({
                "invitation_id": r.get::<_, String>(0)?,
                "org_id": r.get::<_, String>(1)?,
                "org_name": r.get::<_, String>(2)?,
                "inviter_user_id": r.get::<_, String>(3)?,
                "inviter_email": r.get::<_, String>(4)?,
                "role": r.get::<_, String>(5)?,
                "status": r.get::<_, String>(6)?,
                "expires_at": r.get::<_, String>(7)?,
                "created_at": r.get::<_, String>(8)?
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    Ok(Json(serde_json::json!({ "ok": true, "invitations": invitations })))
}

pub async fn accept_org_invitation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<AcceptOrgInviteReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        let result = pg
            .accept_org_invitation(
                &authed.user_id,
                req.invitation_id.as_deref(),
                req.invite_token.as_deref(),
                &now,
            )
            .await?;
        return Ok(Json(serde_json::json!({
            "ok": true,
            "org_id": result.org_id,
            "invitation_id": result.invitation_id,
            "role": result.role
        })));
    }

    let mut conn = state.db.conn.lock().expect("db lock");
    require_seat(&conn, &authed.user_id)?;

    let inv: Option<(String, String, String, String)> = if let Some(token) = req.invite_token.as_deref()
    {
        let th = sha256_hex(token.as_bytes());
        conn.query_row(
            "SELECT id, org_id, invitee_user_id, role FROM org_invitations
             WHERE token_hash = ?1 AND status = 'pending' AND expires_at > ?2",
            params![th, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
    } else if let Some(id) = req.invitation_id.as_deref() {
        conn.query_row(
            "SELECT id, org_id, invitee_user_id, role FROM org_invitations
             WHERE id = ?1 AND status = 'pending' AND expires_at > ?2",
            params![id, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
    } else {
        return Err(CloudError::BadRequest(
            "需要 invitation_id 或 invite_token".to_string(),
        ));
    };

    let Some((inv_id, org_id, invitee_id, role)) = inv else {
        return Err(CloudError::NotFound("邀请不存在或已失效".to_string()));
    };
    if invitee_id != authed.user_id {
        return Err(CloudError::ForbiddenQuota("只能接受发给自己的邀请".to_string()));
    }

    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE org_invitations SET status = 'accepted', responded_at = ?1 WHERE id = ?2",
        params![now, inv_id],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO org_members (org_id, user_id, role, joined_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![org_id, authed.user_id, role, now],
    )?;
    tx.commit()?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "org_id": org_id,
        "invitation_id": inv_id,
        "role": role
    })))
}

pub async fn decline_org_invitation(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(invitation_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let now = Utc::now().to_rfc3339();
    if let Some(pg) = &state.pg_store {
        pg.decline_org_invitation(&authed.user_id, &invitation_id, &now)
            .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let invitee: Option<String> = conn
            .query_row(
                "SELECT invitee_user_id FROM org_invitations WHERE id = ?1 AND status = 'pending'",
                params![invitation_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(invitee) = invitee else {
            return Err(CloudError::NotFound("邀请不存在或已处理".to_string()));
        };
        if invitee != authed.user_id {
            return Err(CloudError::ForbiddenQuota("只能拒绝发给自己的邀请".to_string()));
        }
        conn.execute(
            "UPDATE org_invitations SET status = 'declined', responded_at = ?1 WHERE id = ?2",
            params![now, invitation_id],
        )?;
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "invitation_id": invitation_id,
        "status": "declined"
    })))
}

pub async fn leave_organization(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    if let Some(pg) = &state.pg_store {
        pg.leave_organization(&authed.user_id, &org_id).await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let role = ensure_org_member(&conn, &org_id, &authed.user_id)?;
        if role == "owner" {
            return Err(CloudError::BadRequest(
                "owner 不能直接离开，请先转让组织所有权".to_string(),
            ));
        }
        conn.execute(
            "DELETE FROM org_members WHERE org_id = ?1 AND user_id = ?2",
            params![org_id, authed.user_id],
        )?;
    }
    Ok(Json(serde_json::json!({ "ok": true, "org_id": org_id, "left": true })))
}

// --- Org skills (distribute-only) ---

pub async fn list_org_skills(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let skills = if let Some(pg) = &state.pg_store {
        pg.list_org_skills(&authed.user_id, &org_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_member(&conn, &org_id, &authed.user_id)?;
        let mut stmt = conn.prepare(
            "SELECT id, slug, name, description, version, package_sha256, signature_b64, publisher_user_id, created_at
             FROM org_skills WHERE org_id = ?1 AND status = 'active'
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![org_id], |r| {
            Ok(serde_json::json!({
                "skill_id": r.get::<_, String>(0)?,
                "slug": r.get::<_, String>(1)?,
                "name": r.get::<_, String>(2)?,
                "description": r.get::<_, String>(3)?,
                "version": r.get::<_, String>(4)?,
                "package_sha256": r.get::<_, String>(5)?,
                "signature_b64": r.get::<_, String>(6)?,
                "publisher_user_id": r.get::<_, String>(7)?,
                "created_at": r.get::<_, String>(8)?
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    Ok(Json(serde_json::json!({ "ok": true, "org_id": org_id, "skills": skills })))
}

pub async fn publish_org_skill(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
    Json(req): Json<PublishOrgSkillReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let slug = req.slug.trim();
    let name = req.name.trim();
    let version = req.version.trim();
    if slug.is_empty() || name.is_empty() || version.is_empty() {
        return Err(CloudError::BadRequest(
            "slug / name / version 不能为空".to_string(),
        ));
    }
    let raw = if let Ok(bytes) = B64.decode(req.package_b64.trim()) {
        bytes
    } else {
        req.package_b64.as_bytes().to_vec()
    };
    if raw.is_empty() || raw.len() > 2 * 1024 * 1024 {
        return Err(CloudError::BadRequest(
            "Skill 包须非空且 ≤ 2MB".to_string(),
        ));
    }
    let sha = sha256_hex(&raw);
    let skill_id = format!("oskill_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();
    let rel_path = format!("org-skills/{org_id}/{skill_id}.skillpkg");

    if let Some(pg) = &state.pg_store {
        pg.publish_org_skill(
            &authed.user_id,
            &org_id,
            &skill_id,
            slug,
            name,
            &req.description,
            version,
            &sha,
            &req.signature_b64,
            &rel_path,
            &now,
            &raw,
        )
        .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_admin(&conn, &org_id, &authed.user_id)?;
        let store_dir = state.storage_dir.join("org-skills").join(&org_id);
        std::fs::create_dir_all(&store_dir)?;
        let abs = store_dir.join(format!("{skill_id}.skillpkg"));
        std::fs::write(&abs, &raw)?;
        conn.execute(
            "INSERT INTO org_skills
             (id, org_id, slug, name, description, version, package_sha256, signature_b64, file_path, publisher_user_id, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'active', ?11)",
            params![
                skill_id,
                org_id,
                slug,
                name,
                req.description,
                version,
                sha,
                req.signature_b64,
                abs.to_string_lossy().to_string(),
                authed.user_id,
                now
            ],
        )?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "skill_id": skill_id,
        "org_id": org_id,
        "slug": slug,
        "version": version,
        "package_sha256": sha
    })))
}

pub async fn download_org_skill(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((org_id, skill_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let (bytes, sha) = if let Some(pg) = &state.pg_store {
        pg.download_org_skill(&authed.user_id, &org_id, &skill_id)
            .await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_member(&conn, &org_id, &authed.user_id)?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT file_path, package_sha256 FROM org_skills
                 WHERE id = ?1 AND org_id = ?2 AND status = 'active'",
                params![skill_id, org_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((path, sha)) = row else {
            return Err(CloudError::NotFound("组织 Skill 不存在".to_string()));
        };
        let bytes = std::fs::read(&path).map_err(|e| {
            CloudError::Internal(format!("读取 Skill 包失败: {e}"))
        })?;
        (bytes, sha)
    };
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        Bytes::from(bytes),
    )
        .into_response();
    if let Ok(v) = header::HeaderValue::from_str(&sha) {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("x-package-sha256"), v);
    }
    Ok(response)
}

// --- Phase 2: env bindings ---

pub async fn list_env_bindings(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let bindings = if let Some(pg) = &state.pg_store {
        pg.list_org_env_bindings(&authed.user_id, &org_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_member(&conn, &org_id, &authed.user_id)?;
        let mut stmt = conn.prepare(
            "SELECT id, name, env_type, connection_hint, keyring_key_names_json, created_by, created_at
             FROM org_env_bindings WHERE org_id = ?1 ORDER BY name ASC",
        )?;
        let rows = stmt.query_map(params![org_id], |r| {
            let keys_json: String = r.get(4)?;
            let keys: serde_json::Value =
                serde_json::from_str(&keys_json).unwrap_or_else(|_| serde_json::json!([]));
            Ok(serde_json::json!({
                "binding_id": r.get::<_, String>(0)?,
                "name": r.get::<_, String>(1)?,
                "env_type": r.get::<_, String>(2)?,
                "connection_hint": r.get::<_, String>(3)?,
                "keyring_key_names": keys,
                "created_by": r.get::<_, String>(5)?,
                "created_at": r.get::<_, String>(6)?
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    Ok(Json(serde_json::json!({ "ok": true, "org_id": org_id, "env_bindings": bindings })))
}

pub async fn create_env_binding(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
    Json(req): Json<CreateEnvBindingReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let name = req.name.trim();
    let env_type = req.env_type.trim();
    if name.is_empty() {
        return Err(CloudError::BadRequest("name 不能为空".to_string()));
    }
    if !matches!(env_type, "postgres" | "redis" | "http" | "other") {
        return Err(CloudError::BadRequest(
            "env_type 仅支持 postgres/redis/http/other".to_string(),
        ));
    }
    let id = format!("oenv_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();
    let keys_json = serde_json::to_string(&req.keyring_key_names).unwrap_or_else(|_| "[]".into());

    if let Some(pg) = &state.pg_store {
        pg.create_org_env_binding(
            &authed.user_id,
            &org_id,
            &id,
            name,
            env_type,
            &req.connection_hint,
            &keys_json,
            &now,
        )
        .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_admin(&conn, &org_id, &authed.user_id)?;
        conn.execute(
            "INSERT INTO org_env_bindings
             (id, org_id, name, env_type, connection_hint, keyring_key_names_json, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                org_id,
                name,
                env_type,
                req.connection_hint,
                keys_json,
                authed.user_id,
                now
            ],
        )?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "binding_id": id,
        "org_id": org_id,
        "name": name,
        "env_type": env_type
    })))
}

// --- Phase 3: staging targets + P2P expose ---

pub async fn list_remote_targets(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let targets = if let Some(pg) = &state.pg_store {
        pg.list_org_remote_targets(&authed.user_id, &org_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_member(&conn, &org_id, &authed.user_id)?;
        let mut stmt = conn.prepare(
            "SELECT id, name, host_hint, broker_endpoint, notes, created_by, created_at
             FROM org_remote_targets WHERE org_id = ?1 ORDER BY name ASC",
        )?;
        let rows = stmt.query_map(params![org_id], |r| {
            Ok(serde_json::json!({
                "target_id": r.get::<_, String>(0)?,
                "name": r.get::<_, String>(1)?,
                "host_hint": r.get::<_, String>(2)?,
                "broker_endpoint": r.get::<_, String>(3)?,
                "notes": r.get::<_, String>(4)?,
                "created_by": r.get::<_, String>(5)?,
                "created_at": r.get::<_, String>(6)?
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    Ok(Json(serde_json::json!({ "ok": true, "org_id": org_id, "remote_targets": targets })))
}

pub async fn create_remote_target(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
    Json(req): Json<CreateRemoteTargetReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(CloudError::BadRequest("name 不能为空".to_string()));
    }
    let id = format!("ort_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        pg.create_org_remote_target(
            &authed.user_id,
            &org_id,
            &id,
            name,
            &req.host_hint,
            &req.broker_endpoint,
            &req.notes,
            &now,
        )
        .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_admin(&conn, &org_id, &authed.user_id)?;
        conn.execute(
            "INSERT INTO org_remote_targets
             (id, org_id, name, host_hint, broker_endpoint, notes, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                org_id,
                name,
                req.host_hint,
                req.broker_endpoint,
                req.notes,
                authed.user_id,
                now
            ],
        )?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "target_id": id,
        "org_id": org_id,
        "name": name
    })))
}

pub async fn create_p2p_expose_ticket(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
    Json(req): Json<CreateP2pExposeReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let service = req.service_name.trim();
    let proj = req.shared_project_id.trim();
    if service.is_empty() || proj.is_empty() {
        return Err(CloudError::BadRequest(
            "service_name 与 shared_project_id 不能为空".to_string(),
        ));
    }
    let hours = req
        .expires_in_hours
        .unwrap_or(DEFAULT_P2P_EXPOSE_HOURS)
        .clamp(1, 24);
    let now = Utc::now();
    let expires_at = (now + Duration::hours(hours)).to_rfc3339();
    let created_at = now.to_rfc3339();
    let id = format!("opex_{}", &Uuid::new_v4().simple().to_string()[..12]);

    if let Some(pg) = &state.pg_store {
        pg.create_org_p2p_expose(
            &authed.user_id,
            &org_id,
            proj,
            service,
            &id,
            &expires_at,
            &created_at,
        )
        .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_member(&conn, &org_id, &authed.user_id)?;
        let belongs: Option<String> = conn
            .query_row(
                "SELECT id FROM shared_projects WHERE id = ?1 AND org_id = ?2",
                params![proj, org_id],
                |r| r.get(0),
            )
            .optional()?;
        if belongs.is_none() {
            return Err(CloudError::BadRequest(
                "共享项目不属于该组织".to_string(),
            ));
        }
        let is_member: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM shared_project_members WHERE shared_project_id = ?1 AND user_id = ?2",
                params![proj, authed.user_id],
                |r| r.get(0),
            )
            .optional()?;
        if is_member.is_none() {
            return Err(CloudError::ForbiddenQuota(
                "须为共享项目成员才能暴露服务".to_string(),
            ));
        }
        conn.execute(
            "INSERT INTO org_p2p_expose_tickets
             (id, org_id, shared_project_id, service_name, created_by, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![id, org_id, proj, service, authed.user_id, expires_at, created_at],
        )?;
    }

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ok": true,
            "expose_ticket_id": id,
            "org_id": org_id,
            "shared_project_id": proj,
            "service_name": service,
            "expires_at": expires_at,
            "note": "临时端口映射票据；禁止通用代理；到期自动失效"
        })),
    ))
}

pub async fn revoke_p2p_expose_ticket(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((org_id, ticket_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let now = Utc::now().to_rfc3339();
    if let Some(pg) = &state.pg_store {
        pg.revoke_org_p2p_expose(&authed.user_id, &org_id, &ticket_id, &now)
            .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_org_admin(&conn, &org_id, &authed.user_id)?;
        let n = conn.execute(
            "UPDATE org_p2p_expose_tickets SET revoked_at = ?1
             WHERE id = ?2 AND org_id = ?3 AND revoked_at IS NULL",
            params![now, ticket_id, org_id],
        )?;
        if n == 0 {
            return Err(CloudError::NotFound("暴露票据不存在或已撤销".to_string()));
        }
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "expose_ticket_id": ticket_id,
        "revoked": true
    })))
}

/// Helper used by collab create: count org shared projects.
pub fn count_org_shared_projects(
    conn: &rusqlite::Connection,
    org_id: &str,
) -> Result<i64, CloudError> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM shared_projects WHERE org_id = ?1",
        params![org_id],
        |r| r.get(0),
    )?;
    Ok(n)
}

pub fn assert_org_member_sqlite(
    conn: &rusqlite::Connection,
    org_id: &str,
    user_id: &str,
) -> Result<(), CloudError> {
    ensure_org_member(conn, org_id, user_id).map(|_| ())
}

pub fn org_project_quota_ok(
    conn: &rusqlite::Connection,
    org_id: &str,
) -> Result<(), CloudError> {
    let n = count_org_shared_projects(conn, org_id)?;
    if n >= MAX_SHARED_PROJECTS_PER_ORG {
        return Err(CloudError::ForbiddenQuota(format!(
            "组织共享项目已达上限 {MAX_SHARED_PROJECTS_PER_ORG}"
        )));
    }
    Ok(())
}
