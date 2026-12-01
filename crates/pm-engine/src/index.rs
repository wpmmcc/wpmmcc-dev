//! Reconstructible SQLite WAL + FTS5 local index and port lease manager.

use std::collections::BTreeSet;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use wpmmcc_protocol::{
    AuditLogEntry, BoardCard, ChangeDeltaCard, DecisionCard, IndexedProject, IssueRecord,
    PortLease, ProjectMode, ProjectProfile, SearchHit, SpecDocument, WpmmccProject,
};

use crate::PmError;

const PORT_RANGE_START: u16 = 18100;
const PORT_RANGE_END: u16 = 18999;

/// Queued CLI L3 command awaiting out-of-band human approval in the desktop UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L3PendingRequest {
    pub request_id: String,
    pub command_id: String,
    pub project_dir: Option<String>,
    pub project_scope: String,
    pub params_sha256: String,
    pub request_json: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub status: String,
}

/// Thread-safe handle to the profile-scoped SQLite index (`index.sqlite`).
#[derive(Clone)]
pub struct LocalIndex {
    conn: Arc<Mutex<Connection>>,
}

struct FtsItem {
    kind: &'static str,
    item_id: String,
    title: String,
    body: String,
}

impl LocalIndex {
    /// Open (or initialize) a WAL+FTS5 SQLite database at `db_path`.
    pub fn open(db_path: &Path) -> Result<Self, PmError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an isolated in-memory WAL/FTS5 SQLite database (fallback for restricted environments).
    pub fn open_in_memory() -> Result<Self, PmError> {
        let conn = Connection::open_in_memory()?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Insert or update a project's metadata row without wiping FTS rows.
    pub fn upsert_project(&self, project: &WpmmccProject, root: &Path) -> Result<(), PmError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let root_str = canonical_or_raw(root);
        let now = Utc::now().to_rfc3339();
        let mode_str = mode_to_str(project.mode);
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM assets_fts
             WHERE project_id IN (
                 SELECT project_id FROM projects WHERE root_path = ?1 AND project_id != ?2
             )",
            params![root_str, project.project_id],
        )?;
        tx.execute(
            "DELETE FROM port_leases
             WHERE project_id IN (
                 SELECT project_id FROM projects WHERE root_path = ?1 AND project_id != ?2
             )",
            params![root_str, project.project_id],
        )?;
        tx.execute(
            "DELETE FROM projects WHERE root_path = ?1 AND project_id != ?2",
            params![root_str, project.project_id],
        )?;
        tx.execute(
            "INSERT INTO projects (project_id, slug, name, profile, mode, root_path, spec_frozen, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(project_id) DO UPDATE SET
               slug = excluded.slug,
               name = excluded.name,
               profile = excluded.profile,
               mode = excluded.mode,
               root_path = excluded.root_path,
               spec_frozen = excluded.spec_frozen,
               updated_at = excluded.updated_at",
            params![
                project.project_id,
                project.slug,
                project.name,
                project.profile.as_str(),
                mode_str,
                root_str,
                i32::from(project.spec_frozen),
                project.created_at,
                now
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Remove a project and its leases / FTS entries from the local index.
    pub fn remove_project(&self, project_id: &str) -> Result<(), PmError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM assets_fts WHERE project_id = ?1",
            params![project_id],
        )?;
        tx.execute(
            "DELETE FROM port_leases WHERE project_id = ?1",
            params![project_id],
        )?;
        tx.execute(
            "DELETE FROM projects WHERE project_id = ?1",
            params![project_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// List all indexed projects ordered by recent update timestamp.
    pub fn list_projects(&self) -> Result<Vec<IndexedProject>, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT project_id, slug, name, profile, mode, root_path, spec_frozen, updated_at
             FROM projects
             ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let root_path: String = row.get(5)?;
            let profile_raw: String = row.get(3)?;
            let mode_raw: String = row.get(4)?;
            let frozen_int: i32 = row.get(6)?;
            Ok(IndexedProject {
                project_id: row.get(0)?,
                slug: row.get(1)?,
                name: row.get(2)?,
                profile: parse_profile(&profile_raw),
                mode: parse_mode(&mode_raw),
                exists_on_disk: Path::new(&root_path).join("wpmmcc.json").is_file(),
                root_path,
                spec_frozen: frozen_int != 0,
                updated_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Rebuild a project's index and FTS5 documents completely from filesystem truth.
    pub fn reindex_project_from_fs(&self, root: &Path) -> Result<IndexedProject, PmError> {
        let proj_path = root.join("wpmmcc.json");
        let raw = fs::read_to_string(&proj_path).map_err(|e| {
            PmError::NotFound(format!("无法读取项目文件 {}: {e}", proj_path.display()))
        })?;
        let project: WpmmccProject = serde_json::from_str(&raw)?;
        let items = collect_fts_items(root);
        let root_str = canonical_or_raw(root);
        let now = Utc::now().to_rfc3339();
        let mode_str = mode_to_str(project.mode);

        {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM assets_fts
                 WHERE project_id IN (
                     SELECT project_id FROM projects WHERE root_path = ?1 AND project_id != ?2
                 )",
                params![root_str, project.project_id],
            )?;
            tx.execute(
                "DELETE FROM port_leases
                 WHERE project_id IN (
                     SELECT project_id FROM projects WHERE root_path = ?1 AND project_id != ?2
                 )",
                params![root_str, project.project_id],
            )?;
            tx.execute(
                "DELETE FROM projects WHERE root_path = ?1 AND project_id != ?2",
                params![root_str, project.project_id],
            )?;
            tx.execute(
                "INSERT INTO projects (project_id, slug, name, profile, mode, root_path, spec_frozen, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(project_id) DO UPDATE SET
                   slug = excluded.slug,
                   name = excluded.name,
                   profile = excluded.profile,
                   mode = excluded.mode,
                   root_path = excluded.root_path,
                   spec_frozen = excluded.spec_frozen,
                   updated_at = excluded.updated_at",
                params![
                    project.project_id,
                    project.slug,
                    project.name,
                    project.profile.as_str(),
                    mode_str,
                    root_str,
                    i32::from(project.spec_frozen),
                    project.created_at,
                    now
                ],
            )?;
            tx.execute(
                "DELETE FROM assets_fts WHERE project_id = ?1",
                params![project.project_id],
            )?;
            for item in items {
                tx.execute(
                    "INSERT INTO assets_fts (project_id, kind, item_id, title, body) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![project.project_id, item.kind, item.item_id, item.title, item.body],
                )?;
            }
            tx.commit()?;
        }

        Ok(IndexedProject {
            project_id: project.project_id,
            slug: project.slug,
            name: project.name,
            profile: project.profile,
            mode: project.mode,
            root_path: root_str,
            spec_frozen: project.spec_frozen,
            exists_on_disk: true,
            updated_at: now,
        })
    }

    /// Execute a punctuation- and CJK-safe FTS5 search across one or all indexed projects.
    pub fn search(
        &self,
        project_id: Option<&str>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchHit>, PmError> {
        let tokens: Vec<String> = query
            .split_whitespace()
            .map(|part| part.replace('"', "").trim().to_string())
            .filter(|part| !part.is_empty())
            .collect();
        if tokens.is_empty() {
            return Ok(vec![]);
        }

        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let cap = limit.clamp(1, 100) as i64;
        let all_trigram_ready = tokens.iter().all(|t| t.chars().count() >= 3);

        if all_trigram_ready {
            let fts_query = tokens
                .iter()
                .map(|part| format!("\"{part}\""))
                .collect::<Vec<_>>()
                .join(" ");
            let mut out = Vec::new();
            if let Some(pid) = project_id {
                let mut stmt = conn.prepare(
                    "SELECT project_id, kind, item_id, title, snippet(assets_fts, 4, '[', ']', '...', 16)
                     FROM assets_fts
                     WHERE assets_fts MATCH ?1 AND project_id = ?2
                     ORDER BY bm25(assets_fts)
                     LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![fts_query, pid, cap], map_search_row)?;
                for r in rows {
                    out.push(r?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT project_id, kind, item_id, title, snippet(assets_fts, 4, '[', ']', '...', 16)
                     FROM assets_fts
                     WHERE assets_fts MATCH ?1
                     ORDER BY bm25(assets_fts)
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![fts_query, cap], map_search_row)?;
                for r in rows {
                    out.push(r?);
                }
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }

        // Fallback LIKE search supports 1-2 character CJK/ASCII terms cleanly.
        let escaped = query
            .trim()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{escaped}%");
        let mut out = Vec::new();
        if let Some(pid) = project_id {
            let mut stmt = conn.prepare(
                "SELECT project_id, kind, item_id, title, body
                 FROM assets_fts
                 WHERE project_id = ?1
                   AND (title LIKE ?2 ESCAPE '\\' OR body LIKE ?2 ESCAPE '\\' OR item_id LIKE ?2 ESCAPE '\\')
                 LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![pid, pattern, cap], map_fallback_search_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT project_id, kind, item_id, title, body
                 FROM assets_fts
                 WHERE title LIKE ?1 ESCAPE '\\' OR body LIKE ?1 ESCAPE '\\' OR item_id LIKE ?1 ESCAPE '\\'
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![pattern, cap], map_fallback_search_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// Allocate (or return an existing) collision-free loopback port in `18100..=18999`.
    pub fn allocate_port(&self, project_id: &str, service_id: &str) -> Result<u32, PmError> {
        self.allocate_port_with_hint(project_id, service_id, None)
    }

    /// Allocate (or return an existing) collision-free loopback port, honoring `preferred_port`
    /// only if no other lease holds it in SQLite AND `127.0.0.1:<port>` is not currently bound.
    pub fn allocate_port_with_hint(
        &self,
        project_id: &str,
        service_id: &str,
        preferred_port: Option<u32>,
    ) -> Result<u32, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;

        let existing: Option<u32> = conn
            .query_row(
                "SELECT port FROM port_leases WHERE project_id = ?1 AND service_id = ?2",
                params![project_id, service_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(port) = existing {
            return Ok(port);
        }

        let mut stmt = conn.prepare("SELECT port FROM port_leases")?;
        let used: BTreeSet<u16> = stmt
            .query_map([], |r| r.get::<_, u32>(0))?
            .filter_map(Result::ok)
            .filter_map(|p| u16::try_from(p).ok())
            .collect();

        if let Some(pref) = preferred_port
            && let Ok(pref_u16) = u16::try_from(pref)
            && pref_u16 >= 1024
            && !used.contains(&pref_u16)
            && TcpListener::bind(("127.0.0.1", pref_u16)).is_ok()
        {
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO port_leases (project_id, service_id, port, updated_at) VALUES (?1, ?2, ?3, ?4)",
                params![project_id, service_id, u32::from(pref_u16), now],
            )?;
            return Ok(u32::from(pref_u16));
        }

        for candidate in PORT_RANGE_START..=PORT_RANGE_END {
            if used.contains(&candidate) {
                continue;
            }
            if TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
                let now = Utc::now().to_rfc3339();
                conn.execute(
                    "INSERT INTO port_leases (project_id, service_id, port, updated_at) VALUES (?1, ?2, ?3, ?4)",
                    params![project_id, service_id, u32::from(candidate), now],
                )?;
                return Ok(u32::from(candidate));
            }
        }

        Err(PmError::LockBusy(format!(
            "本地端口池 {PORT_RANGE_START}-{PORT_RANGE_END} 已耗尽"
        )))
    }

    /// Look up an existing port lease for `(project_id, service_id)` without allocating a new one.
    pub fn find_port_lease(
        &self,
        project_id: &str,
        service_id: &str,
    ) -> Result<Option<u32>, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let existing: Option<u32> = conn
            .query_row(
                "SELECT port FROM port_leases WHERE project_id = ?1 AND service_id = ?2",
                params![project_id, service_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(existing)
    }

    /// Release all port leases held under `project_id` (or worktree lease namespace).
    pub fn release_port_leases(&self, project_id: &str) -> Result<usize, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let changed = conn.execute(
            "DELETE FROM port_leases WHERE project_id = ?1",
            params![project_id],
        )?;
        Ok(changed)
    }

    /// Release a single port lease `(project_id, service_id)`.
    pub fn release_port_lease(&self, project_id: &str, service_id: &str) -> Result<usize, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let changed = conn.execute(
            "DELETE FROM port_leases WHERE project_id = ?1 AND service_id = ?2",
            params![project_id, service_id],
        )?;
        Ok(changed)
    }

    /// Persist a newly issued single-use L3 UI approval ticket.
    pub fn insert_l3_ticket(
        &self,
        ticket_id: &str,
        command_id: &str,
        project_scope: &str,
        params_sha256: &str,
        issued_at_ms: i64,
        expires_at_ms: i64,
    ) -> Result<(), PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        conn.execute(
            "INSERT INTO l3_ui_tickets (ticket_id, command_id, project_scope, params_sha256, issued_at_ms, expires_at_ms, consumed_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![
                ticket_id,
                command_id,
                project_scope,
                params_sha256,
                issued_at_ms,
                expires_at_ms
            ],
        )?;
        Ok(())
    }

    /// Look up `expires_at_ms` for an issued L3 UI ticket (used to reconstruct HMAC input).
    pub fn get_l3_ticket_expiry(&self, ticket_id: &str) -> Result<Option<i64>, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let exp: Option<i64> = conn
            .query_row(
                "SELECT expires_at_ms FROM l3_ui_tickets WHERE ticket_id = ?1",
                params![ticket_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exp)
    }

    /// Atomically consume a single-use L3 UI approval ticket iff unconsumed, unexpired, and bound
    /// to exact `(command_id, project_scope, params_sha256)`.
    pub fn consume_l3_ticket(
        &self,
        ticket_id: &str,
        command_id: &str,
        project_scope: &str,
        params_sha256: &str,
        now_ms: i64,
    ) -> Result<bool, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let changed = conn.execute(
            "UPDATE l3_ui_tickets
             SET consumed_at_ms = ?1
             WHERE ticket_id = ?2
               AND command_id = ?3
               AND project_scope = ?4
               AND params_sha256 = ?5
               AND consumed_at_ms IS NULL
               AND expires_at_ms >= ?1",
            params![now_ms, ticket_id, command_id, project_scope, params_sha256],
        )?;
        Ok(changed == 1)
    }

    /// Record a pending CLI L3 approval request for out-of-band Desktop UI review.
    pub fn insert_pending_l3_request(&self, req: &L3PendingRequest) -> Result<(), PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let status = if req.status.trim().is_empty() {
            "pending"
        } else {
            req.status.as_str()
        };
        conn.execute(
            "INSERT INTO l3_pending_requests (
                request_id, command_id, project_dir, project_scope, params_sha256,
                request_json, created_at_ms, expires_at_ms, status
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                req.request_id,
                req.command_id,
                req.project_dir,
                req.project_scope,
                req.params_sha256,
                req.request_json,
                req.created_at_ms,
                req.expires_at_ms,
                status
            ],
        )?;
        Ok(())
    }

    /// List unexpired pending CLI L3 approval requests ordered newest-first.
    pub fn list_pending_l3_requests(&self, now_ms: i64) -> Result<Vec<L3PendingRequest>, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT request_id, command_id, project_dir, project_scope, params_sha256,
                    request_json, created_at_ms, expires_at_ms, status
             FROM l3_pending_requests
             WHERE status = 'pending' AND expires_at_ms >= ?1
             ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map(params![now_ms], |r| {
            Ok(L3PendingRequest {
                request_id: r.get(0)?,
                command_id: r.get(1)?,
                project_dir: r.get(2)?,
                project_scope: r.get(3)?,
                params_sha256: r.get(4)?,
                request_json: r.get(5)?,
                created_at_ms: r.get(6)?,
                expires_at_ms: r.get(7)?,
                status: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Atomically transition an unexpired pending L3 request from `'pending'` to `'approved'`.
    /// Returns `Ok(None)` if missing, expired, or already approved/consumed.
    pub fn consume_pending_l3_request(
        &self,
        request_id: &str,
        now_ms: i64,
    ) -> Result<Option<L3PendingRequest>, PmError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE l3_pending_requests
             SET status = 'approved'
             WHERE request_id = ?1
               AND status = 'pending'
               AND expires_at_ms >= ?2",
            params![request_id, now_ms],
        )?;
        if changed != 1 {
            return Ok(None);
        }
        let item: Option<L3PendingRequest> = tx
            .query_row(
                "SELECT request_id, command_id, project_dir, project_scope, params_sha256,
                        request_json, created_at_ms, expires_at_ms, status
                 FROM l3_pending_requests
                 WHERE request_id = ?1",
                params![request_id],
                |r| {
                    Ok(L3PendingRequest {
                        request_id: r.get(0)?,
                        command_id: r.get(1)?,
                        project_dir: r.get(2)?,
                        project_scope: r.get(3)?,
                        params_sha256: r.get(4)?,
                        request_json: r.get(5)?,
                        created_at_ms: r.get(6)?,
                        expires_at_ms: r.get(7)?,
                        status: r.get(8)?,
                    })
                },
            )
            .optional()?;
        tx.commit()?;
        Ok(item)
    }

    /// List all port leases recorded for a project.
    pub fn list_port_leases(&self, project_id: &str) -> Result<Vec<PortLease>, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT project_id, service_id, port, updated_at
             FROM port_leases
             WHERE project_id = ?1
             ORDER BY service_id ASC",
        )?;
        let rows = stmt.query_map(params![project_id], |r| {
            Ok(PortLease {
                project_id: r.get(0)?,
                service_id: r.get(1)?,
                port: r.get(2)?,
                updated_at: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Return the current SQLite `PRAGMA user_version` schema revision.
    pub fn schema_version(&self) -> Result<i32, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        Ok(ver)
    }

    /// Persist a command execution audit log row while retaining at most the latest 5,000 rows.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit_log(
        &self,
        caller_kind: &str,
        caller_id: &str,
        command_id: &str,
        permission_level: &str,
        project_scope: &str,
        ok: bool,
        error_code: Option<&str>,
        detail_summary: &str,
        duration_ms: u32,
    ) -> Result<(), PmError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let tx = conn.transaction()?;
        let timestamp_ms = Utc::now().timestamp_millis();
        tx.execute(
            "INSERT INTO command_audit_logs (
                 timestamp_ms, caller_kind, caller_id, command_id, permission_level,
                 project_scope, ok, error_code, detail_summary, duration_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                timestamp_ms,
                caller_kind,
                caller_id,
                command_id,
                permission_level,
                project_scope,
                i32::from(ok),
                error_code,
                detail_summary,
                i64::from(duration_ms),
            ],
        )?;
        tx.execute(
            "DELETE FROM command_audit_logs
             WHERE id <= (
                 SELECT id FROM command_audit_logs
                 ORDER BY id DESC
                 LIMIT 1 OFFSET 5000
             )",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Query persisted command execution audit logs ordered newest-first.
    pub fn list_audit_logs(
        &self,
        project_scope: Option<&str>,
        limit: u32,
    ) -> Result<Vec<AuditLogEntry>, PmError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let cap = i64::from(limit.clamp(1, 500));
        let mut out = Vec::new();
        if let Some(scope) = project_scope.map(str::trim).filter(|s| !s.is_empty()) {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp_ms, caller_kind, caller_id, command_id, permission_level,
                        project_scope, ok, error_code, detail_summary, duration_ms
                 FROM command_audit_logs
                 WHERE project_scope = ?1
                 ORDER BY timestamp_ms DESC, id DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![scope, cap], map_audit_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp_ms, caller_kind, caller_id, command_id, permission_level,
                        project_scope, ok, error_code, detail_summary, duration_ms
                 FROM command_audit_logs
                 ORDER BY timestamp_ms DESC, id DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![cap], map_audit_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }
}

fn init_schema(conn: &Connection) -> Result<(), PmError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA foreign_keys = ON;
        ",
    )?;

    let mut version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;

    if version < 1 {
        conn.execute_batch(
            "
            BEGIN;
            CREATE TABLE IF NOT EXISTS projects (
                project_id TEXT PRIMARY KEY,
                slug TEXT NOT NULL,
                name TEXT NOT NULL,
                profile TEXT NOT NULL,
                mode TEXT NOT NULL,
                root_path TEXT NOT NULL UNIQUE,
                spec_frozen INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS port_leases (
                project_id TEXT NOT NULL,
                service_id TEXT NOT NULL,
                port INTEGER NOT NULL UNIQUE,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (project_id, service_id)
            );

            CREATE TABLE IF NOT EXISTS l3_ui_tickets (
                ticket_id TEXT PRIMARY KEY,
                command_id TEXT NOT NULL,
                project_scope TEXT NOT NULL,
                params_sha256 TEXT NOT NULL,
                issued_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                consumed_at_ms INTEGER
            );

            CREATE TABLE IF NOT EXISTS l3_pending_requests (
                request_id TEXT PRIMARY KEY,
                command_id TEXT NOT NULL,
                project_dir TEXT,
                project_scope TEXT NOT NULL,
                params_sha256 TEXT NOT NULL,
                request_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
            );

            CREATE VIRTUAL TABLE IF NOT EXISTS assets_fts USING fts5(
                project_id UNINDEXED,
                kind,
                item_id,
                title,
                body,
                tokenize='trigram'
            );

            PRAGMA user_version = 1;
            COMMIT;
            ",
        )?;
        version = 1;
    }

    if version < 2 {
        conn.execute_batch(
            "
            BEGIN;
            CREATE TABLE IF NOT EXISTS command_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ms INTEGER NOT NULL,
                caller_kind TEXT NOT NULL,
                caller_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                permission_level TEXT NOT NULL,
                project_scope TEXT NOT NULL,
                ok INTEGER NOT NULL,
                error_code TEXT,
                detail_summary TEXT NOT NULL,
                duration_ms INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_cmd_audit_ts
                ON command_audit_logs (timestamp_ms DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_cmd_audit_proj
                ON command_audit_logs (project_scope, timestamp_ms DESC, id DESC);

            PRAGMA user_version = 2;
            COMMIT;
            ",
        )?;
        version = 2;
    }

    if version < 3 {
        let mut has_duration_ms = false;
        {
            let mut stmt = conn.prepare("PRAGMA table_info(command_audit_logs)")?;
            let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for col in cols {
                if col? == "duration_ms" {
                    has_duration_ms = true;
                    break;
                }
            }
        }
        if !has_duration_ms {
            conn.execute(
                "ALTER TABLE command_audit_logs ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        conn.execute_batch("PRAGMA user_version = 3;")?;
    }

    Ok(())
}

fn map_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLogEntry> {
    let ok_int: i32 = row.get(7)?;
    let dur_i64: i64 = row.get(10)?;
    Ok(AuditLogEntry {
        id: row.get(0)?,
        timestamp_ms: row.get(1)?,
        caller_kind: row.get(2)?,
        caller_id: row.get(3)?,
        command_id: row.get(4)?,
        permission_level: row.get(5)?,
        project_scope: row.get(6)?,
        ok: ok_int != 0,
        error_code: row.get(8)?,
        detail_summary: row.get(9)?,
        duration_ms: u32::try_from(dur_i64.max(0)).unwrap_or(u32::MAX),
    })
}

fn map_search_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SearchHit> {
    Ok(SearchHit {
        project_id: row.get(0)?,
        kind: row.get(1)?,
        item_id: row.get(2)?,
        title: row.get(3)?,
        snippet: row.get(4)?,
    })
}

fn map_fallback_search_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SearchHit> {
    let body: String = row.get(4)?;
    let snippet: String = body.chars().take(100).collect();
    Ok(SearchHit {
        project_id: row.get(0)?,
        kind: row.get(1)?,
        item_id: row.get(2)?,
        title: row.get(3)?,
        snippet,
    })
}

fn collect_fts_items(root: &Path) -> Vec<FtsItem> {
    let mut items = Vec::new();

    if let Some(spec) = read_json_opt::<SpecDocument>(&root.join("specs/baseline.json")) {
        let body = format!(
            "{}\n{}",
            spec.summary_plain,
            spec.acceptance_criteria.join("\n")
        );
        items.push(FtsItem {
            kind: "spec",
            item_id: "baseline".to_string(),
            title: spec.title,
            body,
        });
    }

    for card in read_dir_json::<BoardCard>(&root.join("board")) {
        let steps = card
            .checklist
            .iter()
            .map(|c| format!("{} {}", c.action, c.expected))
            .collect::<Vec<_>>()
            .join("\n");
        let body = format!("{}\n{}", card.note.unwrap_or_default(), steps);
        items.push(FtsItem {
            kind: "board",
            item_id: card.card_id,
            title: card.title,
            body,
        });
    }

    for iss in read_dir_json::<IssueRecord>(&root.join("issues")) {
        let body = format!(
            "{}\n{}",
            iss.description,
            iss.fix_summary_plain.unwrap_or_default()
        );
        items.push(FtsItem {
            kind: "issue",
            item_id: iss.issue_id,
            title: iss.title,
            body,
        });
    }

    for dec in read_dir_json::<DecisionCard>(&root.join("decisions")) {
        let opts = dec
            .options
            .iter()
            .map(|o| format!("{} {}", o.label, o.tradeoff.as_deref().unwrap_or("")))
            .collect::<Vec<_>>()
            .join("\n");
        items.push(FtsItem {
            kind: "decision",
            item_id: dec.decision_id,
            title: dec.question_plain,
            body: format!("{}\n{opts}", dec.context_plain),
        });
    }

    if let Ok(entries) = fs::read_dir(root.join("changes")) {
        for entry in entries.flatten() {
            let delta_path = entry.path().join("delta.json");
            if let Some(delta) = read_json_opt::<ChangeDeltaCard>(&delta_path) {
                items.push(FtsItem {
                    kind: "change",
                    item_id: delta.change_id,
                    title: delta.title,
                    body: format!(
                        "{}\n{}",
                        delta.summary_plain,
                        delta.impacted_specs.join(", ")
                    ),
                });
            }
        }
    }

    collect_markdown_items(&root.join("knowledge"), "knowledge", &mut items);
    collect_markdown_items(&root.join("docs"), "doc", &mut items);
    collect_markdown_items(&root.join("specs"), "spec_doc", &mut items);

    items
}

fn collect_markdown_items(dir: &Path, kind: &'static str, out: &mut Vec<FtsItem>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("md")
            && let Ok(body) = fs::read_to_string(&p)
        {
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("doc")
                .to_string();
            let title = body
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(|l| l.trim().trim_start_matches('#').trim().to_string())
                .unwrap_or_else(|| stem.clone());
            out.push(FtsItem {
                kind,
                item_id: stem,
                title,
                body,
            });
        }
    }
}

fn read_json_opt<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_dir_json<T: for<'de> Deserialize<'de>>(dir: &Path) -> Vec<T> {
    let Ok(entries) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("json")
            && let Some(item) = read_json_opt::<T>(&p)
        {
            out.push(item);
        }
    }
    out
}

fn canonical_or_raw(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_string()
}

fn parse_profile(s: &str) -> ProjectProfile {
    match s {
        "script" => ProjectProfile::Script,
        "ai-llm" => ProjectProfile::AiLlm,
        "app" => ProjectProfile::App,
        "hardware" => ProjectProfile::Hardware,
        "monorepo" => ProjectProfile::Monorepo,
        _ => ProjectProfile::Web,
    }
}

fn mode_to_str(mode: ProjectMode) -> &'static str {
    match mode {
        ProjectMode::DevLocal => "DEV_LOCAL",
        ProjectMode::ContentLocal => "CONTENT_LOCAL",
        ProjectMode::DeployProd => "DEPLOY_PROD",
    }
}

fn parse_mode(s: &str) -> ProjectMode {
    match s {
        "CONTENT_LOCAL" => ProjectMode::ContentLocal,
        "DEPLOY_PROD" => ProjectMode::DeployProd,
        _ => ProjectMode::DevLocal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct Guard(PathBuf);
    impl Guard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("wpmmcc-idx-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn v0_sqlite_migrates_to_v2_without_data_loss_and_persists_audit_logs() {
        let g = Guard::new("mig-v0-v2");
        let db_path = g.0.join("legacy-index.sqlite");

        // Simulate a legacy v0 SQLite database (user_version == 0) with existing projects & port_leases rows
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE projects (
                    project_id TEXT PRIMARY KEY,
                    slug TEXT NOT NULL,
                    name TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    root_path TEXT NOT NULL UNIQUE,
                    spec_frozen INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE port_leases (
                    project_id TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    port INTEGER NOT NULL UNIQUE,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (project_id, service_id)
                );
                INSERT INTO projects (project_id, slug, name, profile, mode, root_path, spec_frozen, created_at, updated_at)
                VALUES ('proj_legacy', 'legacy-shop', 'Legacy Shop', 'web', 'DEV_LOCAL', '/tmp/legacy-shop', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
                INSERT INTO port_leases (project_id, service_id, port, updated_at)
                VALUES ('proj_legacy', 'web', 18345, '2026-01-01T00:00:00Z');
                ",
            )
            .unwrap();
            let v0: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert_eq!(v0, 0);
        }

        // Opening via LocalIndex::open must cleanly run forward migrations 0 -> 1 -> 2 -> 3 preserving all rows
        let idx = LocalIndex::open(&db_path).unwrap();
        assert_eq!(idx.schema_version().unwrap(), 3);

        let projects = idx.list_projects().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project_id, "proj_legacy");
        assert_eq!(projects[0].name, "Legacy Shop");
        assert!(projects[0].spec_frozen);

        let leases = idx.list_port_leases("proj_legacy").unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].port, 18345);

        // Persist & list audit logs (both scoped and global) with duration_ms telemetry
        idx.record_audit_log(
            "agent_mcp",
            "proj_legacy",
            "env.control",
            "l2_controlled_env",
            "proj_legacy",
            false,
            Some("AUTH_HUMAN_APPROVAL_REQUIRED"),
            "blocked rm -rf",
            42,
        )
        .unwrap();
        idx.record_audit_log(
            "human_ui",
            "desktop-ui",
            "board.complete",
            "l3_human_only",
            "proj_other",
            true,
            None,
            "card_id=TASK-1",
            125,
        )
        .unwrap();

        let scoped = idx.list_audit_logs(Some("proj_legacy"), 10).unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].command_id, "env.control");
        assert!(!scoped[0].ok);
        assert_eq!(scoped[0].duration_ms, 42);
        assert_eq!(
            scoped[0].error_code.as_deref(),
            Some("AUTH_HUMAN_APPROVAL_REQUIRED")
        );

        let all = idx.list_audit_logs(None, 10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].command_id, "board.complete");
        assert!(all[0].ok);
        assert_eq!(all[0].duration_ms, 125);

        // Re-opening is idempotent at schema_version == 3
        let reopened = LocalIndex::open(&db_path).unwrap();
        assert_eq!(reopened.schema_version().unwrap(), 3);
        assert_eq!(reopened.list_audit_logs(None, 10).unwrap().len(), 2);
    }

    #[test]
    fn v2_sqlite_without_duration_ms_migrates_idempotently_to_v3() {
        let g = Guard::new("mig-v2-v3");
        let db_path = g.0.join("v2-index.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE projects (
                    project_id TEXT PRIMARY KEY,
                    slug TEXT NOT NULL,
                    name TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    root_path TEXT NOT NULL UNIQUE,
                    spec_frozen INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE port_leases (
                    project_id TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    port INTEGER NOT NULL UNIQUE,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (project_id, service_id)
                );
                CREATE TABLE l3_ui_tickets (
                    ticket_id TEXT PRIMARY KEY,
                    command_id TEXT NOT NULL,
                    project_scope TEXT NOT NULL,
                    params_sha256 TEXT NOT NULL,
                    issued_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    consumed_at_ms INTEGER
                );
                CREATE TABLE l3_pending_requests (
                    request_id TEXT PRIMARY KEY,
                    command_id TEXT NOT NULL,
                    project_dir TEXT,
                    project_scope TEXT NOT NULL,
                    params_sha256 TEXT NOT NULL,
                    request_json TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending'
                );
                CREATE TABLE command_audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_ms INTEGER NOT NULL,
                    caller_kind TEXT NOT NULL,
                    caller_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    permission_level TEXT NOT NULL,
                    project_scope TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    error_code TEXT,
                    detail_summary TEXT NOT NULL
                );
                INSERT INTO command_audit_logs (
                    timestamp_ms, caller_kind, caller_id, command_id, permission_level,
                    project_scope, ok, error_code, detail_summary
                ) VALUES (1700000000000, 'human_ui', 'desktop-ui', 'spec.freeze', 'l3_human_only', 'proj_v2', 1, NULL, 'legacy row');
                PRAGMA user_version = 2;
                ",
            )
            .unwrap();
        }

        let idx = LocalIndex::open(&db_path).unwrap();
        assert_eq!(idx.schema_version().unwrap(), 3);
        let logs = idx.list_audit_logs(Some("proj_v2"), 10).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].duration_ms, 0);
        assert_eq!(logs[0].detail_summary, "legacy row");

        idx.record_audit_log(
            "human_ui",
            "desktop-ui",
            "board.complete",
            "l3_human_only",
            "proj_v2",
            true,
            None,
            "new row",
            77,
        )
        .unwrap();
        let logs2 = idx.list_audit_logs(Some("proj_v2"), 10).unwrap();
        assert_eq!(logs2.len(), 2);
        assert_eq!(logs2[0].duration_ms, 77);
    }
}
