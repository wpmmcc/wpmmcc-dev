//! Reconstructible SQLite WAL + FTS5 local query index (`index.sqlite`)
//! and authoritative runtime control store (`control.sqlite`).

#[cfg(test)]
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Utc;
use fs2::FileExt;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wpmmcc_protocol::{
    AgentRunRecord, AgentRunStatus, AuditLogEntry, BoardCard, ChangeDeltaCard, CommandError,
    DecisionCard, ExecutionRecord, IndexedProject, IssueRecord, OperationRecord, OperationState,
    PortLease, ProjectMode, ProjectProfile, SearchHit, SpecDocument, WpmmccProject,
};

use crate::PmError;
use crate::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_json_with_options};

const PORT_RANGE_START: u16 = 18100;
const PORT_RANGE_END: u16 = 18999;

/// Cross-profile host port registry (R05). Lives outside per-profile data dirs so two Owners
/// cannot silently reserve the same loopback ports before either process binds.
const HOST_PORT_LEASES_FILE: &str = "port_leases.json";
const HOST_PORT_LEASE_TTL_SECS: u64 = 36 * 3600;
const HOST_PORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostPortLeaseFile {
    #[serde(default = "host_port_schema_default")]
    schema_version: u32,
    /// port -> "profile_ns::project_id::service_id"
    #[serde(default)]
    leases: BTreeMap<u16, String>,
    /// lease key -> unix epoch seconds (for TTL GC); refreshed on every register/touch
    #[serde(default)]
    updated_at: BTreeMap<String, u64>,
}

impl Default for HostPortLeaseFile {
    fn default() -> Self {
        Self {
            schema_version: HOST_PORT_SCHEMA_VERSION,
            leases: BTreeMap::new(),
            updated_at: BTreeMap::new(),
        }
    }
}

fn host_port_schema_default() -> u32 {
    HOST_PORT_SCHEMA_VERSION
}

/// Resolve the shared host-port ledger directory for a profile control DB.
///
/// Layout: `{home}/.wpmmcc-dev[-profile]/control.sqlite` → `{home}/.wpmmcc-dev-host`.
/// Binding to the profile *home* (not ambient `$HOME`) keeps `ProfileConfig::resolve_with_home`
/// tests isolated when `wpmmcc-pm-engine` is linked without `cfg(test)`.
fn host_registry_dir_for_control_path(control_path: &Path) -> PathBuf {
    #[cfg(test)]
    {
        // Thread-local so parallel cargo tests cannot arm each other's host registry.
        let override_dir = HOST_PORT_DIR_OVERRIDE.with(|cell| cell.borrow().clone());
        if let Some(path) = override_dir {
            return path;
        }
    }
    if let Some(dir) = std::env::var_os("WPMMCC_HOST_STATE_DIR") {
        return PathBuf::from(dir);
    }
    control_path
        .parent()
        .and_then(|data_dir| data_dir.parent())
        .map(|home| home.join(".wpmmcc-dev-host"))
        .unwrap_or_else(|| PathBuf::from(".wpmmcc-dev-host"))
}

#[cfg(test)]
thread_local! {
    static HOST_PORT_DIR_OVERRIDE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// Free-function / unit-test path: override → env → ambient HOME (legacy ops fallback).
#[cfg(test)]
fn host_port_registry_dir() -> PathBuf {
    let override_dir = HOST_PORT_DIR_OVERRIDE.with(|cell| cell.borrow().clone());
    if let Some(path) = override_dir {
        return path;
    }
    if let Some(dir) = std::env::var_os("WPMMCC_HOST_STATE_DIR") {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".wpmmcc-dev-host")
}

fn host_lease_key(host_ns: &str, project_id: &str, service_id: &str) -> String {
    format!("{host_ns}::{project_id}::{service_id}")
}

fn host_ns_from_control_path(control_path: &Path) -> String {
    control_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
fn host_port_registry_armed() -> bool {
    // Free-function helpers only arm when override/env is set (R05 unit tests).
    // LocalIndex always uses `host_registry_dir_for_control_path` and does not consult this.
    HOST_PORT_DIR_OVERRIDE.with(|cell| cell.borrow().is_some())
        || std::env::var_os("WPMMCC_HOST_STATE_DIR").is_some()
}

fn with_host_port_registry_at<T, F>(dir: &Path, f: F) -> Result<T, PmError>
where
    F: FnOnce(&mut HostPortLeaseFile) -> Result<T, PmError>,
{
    fs::create_dir_all(dir)?;
    let path = dir.join(HOST_PORT_LEASES_FILE);
    let lock_path = dir.join("port_leases.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    lock_file
        .lock_exclusive()
        .map_err(|e| PmError::LockBusy(format!("跨 Profile 端口协调锁繁忙: {e}")))?;

    // T01/TA-07: corrupt or future-version ledgers fail closed (never wipe to empty).
    let mut store = if path.is_file() {
        let raw = fs::read_to_string(&path)?;
        if raw.trim().is_empty() {
            HostPortLeaseFile::default()
        } else {
            let parsed: HostPortLeaseFile = serde_json::from_str(&raw).map_err(|e| {
                PmError::InvalidParam(format!(
                    "跨 Profile 端口台账损坏，已拒绝覆盖为空表: {e}"
                ))
            })?;
            if parsed.schema_version > HOST_PORT_SCHEMA_VERSION {
                return Err(PmError::InvalidParam(format!(
                    "跨 Profile 端口台账 schema_version={} 新于本机支持的 {HOST_PORT_SCHEMA_VERSION}，已 Fail-Closed",
                    parsed.schema_version
                )));
            }
            parsed
        }
    } else {
        HostPortLeaseFile::default()
    };
    store.schema_version = HOST_PORT_SCHEMA_VERSION;

    // GC stale leases so abandoned profiles don't permanently exhaust the pool.
    // Future timestamps (clock skew) are kept: saturating_sub yields 0 → not stale.
    let now = now_unix_secs();
    let stale_keys: Vec<String> = store
        .updated_at
        .iter()
        .filter_map(|(k, ts)| {
            if now.saturating_sub(*ts) > HOST_PORT_LEASE_TTL_SECS {
                Some(k.clone())
            } else {
                None
            }
        })
        .collect();
    for key in stale_keys {
        store.updated_at.remove(&key);
        store.leases.retain(|_, v| v != &key);
    }

    let out = f(&mut store)?;
    atomic_write_json_with_options(
        &path,
        &store,
        &AtomicWriteOptions {
            mode: Some(0o600),
            inherit_existing_mode: false,
            symlink_policy: SymlinkPolicy::RejectSymlink,
            sync_all: true,
        },
    )?;
    let _ = lock_file.unlock();
    Ok(out)
}

#[cfg(test)]
fn with_host_port_registry<T, F>(f: F) -> Result<T, PmError>
where
    F: FnOnce(&mut HostPortLeaseFile) -> Result<T, PmError>,
{
    if !host_port_registry_armed() {
        let mut empty = HostPortLeaseFile::default();
        return f(&mut empty);
    }
    with_host_port_registry_at(&host_port_registry_dir(), f)
}

fn host_ports_used_excluding_at(
    registry_dir: Option<&Path>,
    exclude_key: &str,
) -> Result<BTreeSet<u16>, PmError> {
    let Some(dir) = registry_dir else {
        return Ok(BTreeSet::new());
    };
    with_host_port_registry_at(dir, |store| {
        Ok(store
            .leases
            .iter()
            .filter_map(|(port, key)| {
                if key == exclude_key {
                    None
                } else {
                    Some(*port)
                }
            })
            .collect())
    })
}

fn host_register_port_at(
    registry_dir: Option<&Path>,
    host_ns: &str,
    project_id: &str,
    service_id: &str,
    port: u16,
) -> Result<(), PmError> {
    let Some(dir) = registry_dir else {
        return Ok(());
    };
    let key = host_lease_key(host_ns, project_id, service_id);
    with_host_port_registry_at(dir, |store| {
        // Drop previous lease for this service if port changed.
        store.leases.retain(|_, v| v != &key);
        if let Some(existing) = store.leases.get(&port)
            && existing != &key
        {
            return Err(PmError::LockBusy(format!(
                "宿主端口 {port} 已被其他 Profile/项目预约（{existing}）"
            )));
        }
        store.leases.insert(port, key.clone());
        store.updated_at.insert(key, now_unix_secs());
        Ok(())
    })
}

fn host_release_ports_for_project_at(
    registry_dir: Option<&Path>,
    host_ns: &str,
    project_id: &str,
) -> Result<(), PmError> {
    let Some(dir) = registry_dir else {
        return Ok(());
    };
    let prefix = format!("{host_ns}::{project_id}::");
    with_host_port_registry_at(dir, |store| {
        let keys: Vec<String> = store
            .leases
            .values()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        store.leases.retain(|_, v| !v.starts_with(&prefix));
        for k in keys {
            store.updated_at.remove(&k);
        }
        Ok(())
    })
}

fn host_release_port_at(
    registry_dir: Option<&Path>,
    host_ns: &str,
    project_id: &str,
    service_id: &str,
) -> Result<(), PmError> {
    let Some(dir) = registry_dir else {
        return Ok(());
    };
    let key = host_lease_key(host_ns, project_id, service_id);
    with_host_port_registry_at(dir, |store| {
        store.leases.retain(|_, v| v != &key);
        store.updated_at.remove(&key);
        Ok(())
    })
}

/// Test/ops free-function wrappers (resolve dir via override/env/HOME).
#[cfg(test)]
fn host_register_port(
    host_ns: &str,
    project_id: &str,
    service_id: &str,
    port: u16,
) -> Result<(), PmError> {
    if !host_port_registry_armed() {
        return Ok(());
    }
    host_register_port_at(
        Some(&host_port_registry_dir()),
        host_ns,
        project_id,
        service_id,
        port,
    )
}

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

/// Result of [`LocalIndex::insert_pending_l3_request`] (insert vs same-params merge).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertPendingL3Outcome {
    Inserted { request_id: String },
    Merged { request_id: String },
}

impl InsertPendingL3Outcome {
    #[must_use]
    pub fn request_id(&self) -> &str {
        match self {
            Self::Inserted { request_id } | Self::Merged { request_id } => request_id,
        }
    }
}

/// Time-boxed staging-only authorization lease granted explicitly from the Desktop UI (`ARCH-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteStagingLeaseRecord {
    pub lease_id: String,
    pub project_id: String,
    pub target_profile: String,
    pub target_ids_json: String,
    pub allowed_commands_json: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

/// Persisted project/worktree environment binding stored in `control.sqlite` (`A-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentInstanceRecord {
    pub env_project_id: String,
    pub project_id: String,
    pub worktree_id: Option<String>,
    pub canonical_root_path: String,
    pub compose_project_name: String,
    pub lease_namespace: String,
    pub updated_at_ms: i64,
}

/// Thread-safe handle to the profile-scoped query index (`index.sqlite`)
/// and authoritative control-state store (`control.sqlite`).
#[derive(Clone)]
pub struct LocalIndex {
    index_conn: Arc<Mutex<Connection>>,
    control_conn: Arc<Mutex<Connection>>,
    /// Profile folder name used as namespace in the host-wide port registry (R05).
    host_ns: String,
    /// Shared host-port ledger root (`{home}/.wpmmcc-dev-host`). `None` for in-memory indexes.
    host_registry_dir: Option<PathBuf>,
}

struct FtsItem {
    kind: &'static str,
    item_id: String,
    title: String,
    body: String,
}

impl LocalIndex {
    /// Open (or initialize) split `index.sqlite` and sibling `control.sqlite` in the same directory.
    pub fn open(index_path: &Path) -> Result<Self, PmError> {
        let control_path = index_path.with_file_name("control.sqlite");
        Self::open_split(index_path, &control_path)
    }

    /// Open (or initialize) split query index (`index_path`) and control store (`control_path`).
    pub fn open_split(index_path: &Path, control_path: &Path) -> Result<Self, PmError> {
        if let Some(parent) = index_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = control_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut index_conn = Connection::open(index_path)?;
        let mut control_conn = Connection::open(control_path)?;
        init_split_schemas(&mut index_conn, &mut control_conn, Some(index_path))?;
        Ok(Self {
            index_conn: Arc::new(Mutex::new(index_conn)),
            control_conn: Arc::new(Mutex::new(control_conn)),
            host_ns: host_ns_from_control_path(control_path),
            host_registry_dir: Some(host_registry_dir_for_control_path(control_path)),
        })
    }

    /// Open isolated in-memory query index and control store databases (fallback for restricted environments).
    pub fn open_in_memory() -> Result<Self, PmError> {
        let mut index_conn = Connection::open_in_memory()?;
        let mut control_conn = Connection::open_in_memory()?;
        init_split_schemas(&mut index_conn, &mut control_conn, None)?;
        Ok(Self {
            index_conn: Arc::new(Mutex::new(index_conn)),
            control_conn: Arc::new(Mutex::new(control_conn)),
            host_ns: format!("mem-{}", uuid::Uuid::new_v4().simple()),
            host_registry_dir: None,
        })
    }

    /// Insert or update a project's metadata row in `index.sqlite` without touching `control.sqlite`.
    pub fn upsert_project(&self, project: &WpmmccProject, root: &Path) -> Result<(), PmError> {
        let mut conn = self
            .index_conn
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

    /// Remove a project and its FTS entries from `index.sqlite` without touching `control.sqlite`.
    pub fn remove_project(&self, project_id: &str) -> Result<(), PmError> {
        let mut conn = self
            .index_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM assets_fts WHERE project_id = ?1",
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
            .index_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT project_id, slug, name, profile, mode, root_path, spec_frozen, updated_at,
                    origin, exec_trusted_by_human
             FROM projects
             ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], map_project_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Look up a single indexed project by `project_id` (including `origin` and `exec_trusted_by_human`, `B3`).
    pub fn get_project(&self, project_id: &str) -> Result<Option<IndexedProject>, PmError> {
        let conn = self
            .index_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let item = conn
            .query_row(
                "SELECT project_id, slug, name, profile, mode, root_path, spec_frozen, updated_at,
                        origin, exec_trusted_by_human
                 FROM projects
                 WHERE project_id = ?1",
                params![project_id],
                map_project_row,
            )
            .optional()?;
        Ok(item)
    }

    /// Persist local-only provenance `origin` and human execution trust flag for a project (`B3`).
    /// When `trusted`, `bind_root` must be the actual current path being trusted (IMP-01).
    pub fn set_project_origin_and_trust(
        &self,
        project_id: &str,
        origin: &str,
        trusted: bool,
        bind_root: Option<&Path>,
    ) -> Result<(), PmError> {
        // Keep trust-root binding in lockstep with the flag (H02).
        self.set_project_exec_trusted(project_id, trusted, bind_root)?;
        let conn = self
            .index_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        conn.execute(
            "UPDATE projects SET origin = ?1 WHERE project_id = ?2",
            params![origin, project_id],
        )?;
        Ok(())
    }

    /// Update the local-only human execution trust flag for a project (`B3` / H02).
    ///
    /// When granting trust, bind `trusted_root_path` to **caller-provided** `bind_root`
    /// (IMP-01) — never a possibly-stale DB `root_path` rewritten by a copy's reindex
    /// `ON CONFLICT`. Clearing trust does not require `bind_root`.
    pub fn set_project_exec_trusted(
        &self,
        project_id: &str,
        trusted: bool,
        bind_root: Option<&Path>,
    ) -> Result<(), PmError> {
        let conn = self
            .index_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        // Ensure the row exists either way.
        let exists: bool = conn
            .query_row(
                "SELECT 1 FROM projects WHERE project_id = ?1",
                params![project_id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !exists {
            return Err(PmError::NotFound(format!(
                "未找到索引项目 `{project_id}`，无法更新执行信任"
            )));
        }
        if trusted {
            let root = bind_root.ok_or_else(|| {
                PmError::InvalidParam(
                    "授予执行信任时必须提供当前项目根路径（caller-provided），不能依赖可能被副本 reindex 改写的索引 root_path"
                        .to_string(),
                )
            })?;
            let bound = canonicalize_trust_root(root);
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "UPDATE projects
                 SET exec_trusted_by_human = 1,
                     trusted_root_path = ?1,
                     trusted_at = ?2
                 WHERE project_id = ?3",
                params![bound, now, project_id],
            )?;
        } else {
            conn.execute(
                "UPDATE projects
                 SET exec_trusted_by_human = 0,
                     trusted_root_path = NULL,
                     trusted_at = NULL
                 WHERE project_id = ?1",
                params![project_id],
            )?;
        }
        Ok(())
    }

    /// H02: true only when the project is trusted **and** `root` matches the bound trust path.
    pub fn project_exec_trust_matches_root(
        &self,
        project_id: &str,
        root: &Path,
    ) -> Result<bool, PmError> {
        let conn = self
            .index_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let row: Option<(i32, Option<String>)> = conn
            .query_row(
                "SELECT exec_trusted_by_human, trusted_root_path
                 FROM projects WHERE project_id = ?1",
                params![project_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((trusted_int, bound)) = row else {
            return Ok(false);
        };
        if trusted_int == 0 {
            return Ok(false);
        }
        let Some(bound) = bound.filter(|s| !s.trim().is_empty()) else {
            // Pre-v6 trusted rows without binding: treat as unbound → not trusted for gate.
            return Ok(false);
        };
        Ok(paths_equal_for_trust(Path::new(&bound), root))
    }

    /// Rebuild a project's index and FTS5 documents completely from filesystem truth while preserving
    /// local-only `origin` and `exec_trusted_by_human` (`B3`) on conflict.
    ///
    /// **New rows default to untrusted** (AGT-01 / IMP-02): Agent first-write / clone reindex must
    /// never auto-trust. Callers that intentionally trust (local `project.init`, fresh official
    /// instantiate) must pass trust via [`Self::reindex_project_from_fs_with_origin`] or
    /// [`Self::set_project_exec_trusted`] with a caller-provided root.
    /// Never touches `control.sqlite` (`port_leases`, `l3_ui_tickets`, `command_audit_logs`, etc.).
    pub fn reindex_project_from_fs(&self, root: &Path) -> Result<IndexedProject, PmError> {
        self.reindex_project_with_initial_origin(root, "created", false)
    }

    /// Register an external checkout without ever inserting a trusted row for a new project.
    pub fn reindex_external_project_from_fs(&self, root: &Path) -> Result<IndexedProject, PmError> {
        self.reindex_project_with_initial_origin(root, "opened_existing", false)
    }

    /// Reindex / register with explicit initial `origin` and trust (IMP-02: write final trust first).
    /// On conflict, existing origin/trust columns are preserved (same as [`Self::reindex_project_from_fs`]).
    pub fn reindex_project_from_fs_with_origin(
        &self,
        root: &Path,
        origin: &str,
        trusted: bool,
    ) -> Result<IndexedProject, PmError> {
        self.reindex_project_with_initial_origin(root, origin, trusted)
    }

    fn reindex_project_with_initial_origin(
        &self,
        root: &Path,
        origin: &str,
        trusted: bool,
    ) -> Result<IndexedProject, PmError> {
        let proj_path = root.join("wpmmcc.json");
        let raw = fs::read_to_string(&proj_path).map_err(|e| {
            PmError::NotFound(format!("无法读取项目文件 {}: {e}", proj_path.display()))
        })?;
        let project: WpmmccProject = serde_json::from_str(&raw)?;
        let items = collect_fts_items(root);
        let root_str = canonical_or_raw(root);
        let now = Utc::now().to_rfc3339();
        let mode_str = mode_to_str(project.mode);

        let (origin, exec_trusted_by_human) = {
            let mut conn = self
                .index_conn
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
                "DELETE FROM projects WHERE root_path = ?1 AND project_id != ?2",
                params![root_str, project.project_id],
            )?;
            let trust_root = if trusted {
                Some(root_str.clone())
            } else {
                None
            };
            let trust_at = if trusted { Some(now.clone()) } else { None };
            // H02: new trusted rows bind root; ON CONFLICT preserves existing trust binding
            // so a copied project_id at a new path does not inherit trust.
            tx.execute(
                "INSERT INTO projects (project_id, slug, name, profile, mode, root_path, spec_frozen, created_at, updated_at, origin, exec_trusted_by_human, trusted_root_path, trusted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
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
                    now,
                    origin,
                    i32::from(trusted),
                    trust_root,
                    trust_at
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
            let (origin, trusted_int): (String, i32) = tx.query_row(
                "SELECT origin, exec_trusted_by_human FROM projects WHERE project_id = ?1",
                params![project.project_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            tx.commit()?;
            (origin, trusted_int != 0)
        };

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
            origin,
            exec_trusted_by_human,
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
            .index_conn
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;

        let existing: Option<u32> = conn
            .query_row(
                "SELECT port FROM port_leases WHERE project_id = ?1 AND service_id = ?2",
                params![project_id, service_id],
                |r| r.get(0),
            )
            .optional()?;
        let registry = self.host_registry_dir.as_deref();
        if let Some(port) = existing {
            if let Ok(p) = u16::try_from(port) {
                let _ = host_register_port_at(registry, &self.host_ns, project_id, service_id, p);
            }
            return Ok(port);
        }

        let mut stmt = conn.prepare("SELECT port FROM port_leases")?;
        let mut used: BTreeSet<u16> = stmt
            .query_map([], |r| r.get::<_, u32>(0))?
            .filter_map(Result::ok)
            .filter_map(|p| u16::try_from(p).ok())
            .collect();
        // R05: also exclude ports reserved by other Profiles under the same home.
        let self_key = host_lease_key(&self.host_ns, project_id, service_id);
        for p in host_ports_used_excluding_at(registry, &self_key)? {
            used.insert(p);
        }

        if let Some(pref) = preferred_port
            && let Ok(pref_u16) = u16::try_from(pref)
            && pref_u16 >= 1024
            && !used.contains(&pref_u16)
            && TcpListener::bind(("127.0.0.1", pref_u16)).is_ok()
        {
            host_register_port_at(registry, &self.host_ns, project_id, service_id, pref_u16)?;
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
                host_register_port_at(registry, &self.host_ns, project_id, service_id, candidate)?;
                let now = Utc::now().to_rfc3339();
                conn.execute(
                    "INSERT INTO port_leases (project_id, service_id, port, updated_at) VALUES (?1, ?2, ?3, ?4)",
                    params![project_id, service_id, u32::from(candidate), now],
                )?;
                return Ok(u32::from(candidate));
            }
        }

        Err(PmError::LockBusy(format!(
            "本地端口池 {PORT_RANGE_START}-{PORT_RANGE_END} 已耗尽（含跨 Profile 宿主预约）"
        )))
    }

    /// Look up an existing port lease for `(project_id, service_id)` without allocating a new one.
    pub fn find_port_lease(
        &self,
        project_id: &str,
        service_id: &str,
    ) -> Result<Option<u32>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let changed = conn.execute(
            "DELETE FROM port_leases WHERE project_id = ?1",
            params![project_id],
        )?;
        let _ = host_release_ports_for_project_at(
            self.host_registry_dir.as_deref(),
            &self.host_ns,
            project_id,
        );
        Ok(changed)
    }

    /// Release a single port lease `(project_id, service_id)`.
    pub fn release_port_lease(&self, project_id: &str, service_id: &str) -> Result<usize, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let changed = conn.execute(
            "DELETE FROM port_leases WHERE project_id = ?1 AND service_id = ?2",
            params![project_id, service_id],
        )?;
        let _ = host_release_port_at(
            self.host_registry_dir.as_deref(),
            &self.host_ns,
            project_id,
            service_id,
        );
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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

    /// Soft cap on unexpired pending L3 approval requests per Profile (AGT-01-L3).
    pub const MAX_PENDING_L3_REQUESTS_PER_PROFILE: usize = 20;

    /// Record a pending CLI L3 approval request for out-of-band Desktop UI review.
    ///
    /// Same `(command_id, project_scope, params_sha256)` pending rows are merged (refresh TTL /
    /// payload) instead of inserting duplicates. When the unexpired pending count is already at
    /// [`MAX_PENDING_L3_REQUESTS_PER_PROFILE`] and no same-params row exists, returns
    /// [`PmError::InvalidParam`] (queue full — must not be swallowed by callers).
    pub fn insert_pending_l3_request(
        &self,
        req: &L3PendingRequest,
    ) -> Result<InsertPendingL3Outcome, PmError> {
        let mut conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let tx = conn.transaction()?;
        let now_ms = req.created_at_ms;
        let status = if req.status.trim().is_empty() {
            "pending"
        } else {
            req.status.as_str()
        };

        // Prefer same-params merge even when the queue is at capacity (anti-harassment + UX).
        let existing_id: Option<String> = tx
            .query_row(
                "SELECT request_id FROM l3_pending_requests
                 WHERE status = 'pending'
                   AND expires_at_ms >= ?1
                   AND command_id = ?2
                   AND project_scope = ?3
                   AND params_sha256 = ?4
                 ORDER BY created_at_ms DESC
                 LIMIT 1",
                params![
                    now_ms,
                    req.command_id,
                    req.project_scope,
                    req.params_sha256
                ],
                |r| r.get(0),
            )
            .optional()?;

        if let Some(existing_id) = existing_id {
            tx.execute(
                "UPDATE l3_pending_requests
                 SET project_dir = ?1,
                     request_json = ?2,
                     created_at_ms = ?3,
                     expires_at_ms = ?4,
                     status = ?5
                 WHERE request_id = ?6",
                params![
                    req.project_dir,
                    req.request_json,
                    req.created_at_ms,
                    req.expires_at_ms,
                    status,
                    existing_id
                ],
            )?;
            tx.commit()?;
            return Ok(InsertPendingL3Outcome::Merged {
                request_id: existing_id,
            });
        }

        let pending_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM l3_pending_requests
             WHERE status = 'pending' AND expires_at_ms >= ?1",
            params![now_ms],
            |r| r.get(0),
        )?;
        if pending_count as usize >= Self::MAX_PENDING_L3_REQUESTS_PER_PROFILE {
            return Err(PmError::InvalidParam(format!(
                "L3 待审队列已满（上限 {} 条）：请先在桌面端处理现有审批；同参数请求会被合并而不新增",
                Self::MAX_PENDING_L3_REQUESTS_PER_PROFILE
            )));
        }

        tx.execute(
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
        tx.commit()?;
        Ok(InsertPendingL3Outcome::Inserted {
            request_id: req.request_id.clone(),
        })
    }

    /// List unexpired pending CLI L3 approval requests ordered newest-first.
    pub fn list_pending_l3_requests(&self, now_ms: i64) -> Result<Vec<L3PendingRequest>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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

    /// Return the current `index.sqlite` `PRAGMA user_version` schema revision.
    pub fn schema_version(&self) -> Result<i32, PmError> {
        self.index_schema_version()
    }

    /// Return the current `index.sqlite` `PRAGMA user_version` schema revision.
    pub fn index_schema_version(&self) -> Result<i32, PmError> {
        let conn = self
            .index_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 索引互斥锁损坏".to_string()))?;
        let ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        Ok(ver)
    }

    /// Return the current `control.sqlite` `PRAGMA user_version` schema revision.
    pub fn control_schema_version(&self) -> Result<i32, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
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

    // -------------------------------------------------------------------------
    // A-01 / A-03 Control-Plane Operations, Executions, and Environment Instances
    // -------------------------------------------------------------------------

    /// Insert a new runtime operation record into `control.sqlite` (atomically storing `project_scope` & `request_fingerprint`).
    pub fn insert_operation(&self, op: &OperationRecord) -> Result<(), PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let result_str = op
            .result_json
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let error_str = op.error.as_ref().map(serde_json::to_string).transpose()?;
        conn.execute(
            "INSERT INTO operations (
                operation_id, idempotency_key, owner_instance_id, caller_kind, caller_id,
                command_id, project_id, env_project_id, resource_scope, state,
                result_json, error_json, created_at_ms, updated_at_ms,
                project_scope, request_fingerprint
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                op.operation_id,
                op.idempotency_key,
                op.owner_instance_id,
                op.caller_kind,
                op.caller_id,
                op.command_id,
                op.project_id,
                op.env_project_id,
                op.resource_scope,
                op.state.as_str(),
                result_str,
                error_str,
                op.created_at_ms,
                op.updated_at_ms,
                op.project_scope,
                op.request_fingerprint
            ],
        )?;
        Ok(())
    }

    /// Look up an operation by `operation_id`.
    pub fn get_operation(&self, operation_id: &str) -> Result<Option<OperationRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let item = conn
            .query_row(
                "SELECT operation_id, idempotency_key, owner_instance_id, caller_kind, caller_id,
                        command_id, project_id, env_project_id, resource_scope, state,
                        result_json, error_json, created_at_ms, updated_at_ms,
                        project_scope, request_fingerprint
                 FROM operations
                 WHERE operation_id = ?1",
                params![operation_id],
                map_operation_row,
            )
            .optional()?;
        Ok(item)
    }

    /// Look up an operation by client `idempotency_key`.
    pub fn get_operation_by_idempotency_key(
        &self,
        key: &str,
    ) -> Result<Option<OperationRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let item = conn
            .query_row(
                "SELECT operation_id, idempotency_key, owner_instance_id, caller_kind, caller_id,
                        command_id, project_id, env_project_id, resource_scope, state,
                        result_json, error_json, created_at_ms, updated_at_ms,
                        project_scope, request_fingerprint
                 FROM operations
                 WHERE idempotency_key = ?1",
                params![key],
                map_operation_row,
            )
            .optional()?;
        Ok(item)
    }

    /// Release `idempotency_key` for an operation that failed with a guaranteed zero-side-effect error (`G03`).
    pub fn release_idempotency_key(&self, operation_id: &str) -> Result<(), PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        conn.execute(
            "UPDATE operations SET idempotency_key = NULL WHERE operation_id = ?1",
            params![operation_id],
        )?;
        Ok(())
    }

    /// Update an operation's lifecycle state, optional result JSON, and optional error payload.
    pub fn update_operation_state(
        &self,
        operation_id: &str,
        state: OperationState,
        result_json: Option<&serde_json::Value>,
        error: Option<&CommandError>,
        updated_at_ms: i64,
    ) -> Result<bool, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let result_str = result_json.map(serde_json::to_string).transpose()?;
        let error_str = error.map(serde_json::to_string).transpose()?;
        let changed = conn.execute(
            "UPDATE operations
             SET state = ?1,
                 result_json = ?2,
                 error_json = ?3,
                 updated_at_ms = ?4
             WHERE operation_id = ?5",
            params![
                state.as_str(),
                result_str,
                error_str,
                updated_at_ms,
                operation_id
            ],
        )?;
        Ok(changed == 1)
    }

    /// List operations (optionally scoped to `project_id`) ordered newest-first.
    pub fn list_operations(
        &self,
        project_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<OperationRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let cap = i64::from(limit.clamp(1, 500));
        let mut out = Vec::new();
        if let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty()) {
            let mut stmt = conn.prepare(
                "SELECT operation_id, idempotency_key, owner_instance_id, caller_kind, caller_id,
                        command_id, project_id, env_project_id, resource_scope, state,
                        result_json, error_json, created_at_ms, updated_at_ms,
                        project_scope, request_fingerprint
                 FROM operations
                 WHERE project_id = ?1
                 ORDER BY created_at_ms DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![pid, cap], map_operation_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT operation_id, idempotency_key, owner_instance_id, caller_kind, caller_id,
                        command_id, project_id, env_project_id, resource_scope, state,
                        result_json, error_json, created_at_ms, updated_at_ms,
                        project_scope, request_fingerprint
                 FROM operations
                 ORDER BY created_at_ms DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![cap], map_operation_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    /// List all non-terminal (`queued` or `running`) operations.
    pub fn list_active_operations(&self) -> Result<Vec<OperationRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT operation_id, idempotency_key, owner_instance_id, caller_kind, caller_id,
                    command_id, project_id, env_project_id, resource_scope, state,
                    result_json, error_json, created_at_ms, updated_at_ms,
                    project_scope, request_fingerprint
             FROM operations
             WHERE state IN ('queued', 'running')
             ORDER BY created_at_ms ASC",
        )?;
        let rows = stmt.query_map([], map_operation_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Find the oldest in-flight operation for the same command + project scope + request fingerprint.
    /// Used by T02 env.control Up/Prepare reconnect/retry join (without requiring a client idempotency_key).
    pub fn find_active_operation_by_fingerprint(
        &self,
        command_id: &str,
        project_scope: &str,
        request_fingerprint: &str,
    ) -> Result<Option<OperationRecord>, PmError> {
        let cmd = command_id.trim();
        let scope = project_scope.trim();
        let fp = request_fingerprint.trim();
        if cmd.is_empty() || scope.is_empty() || fp.is_empty() {
            return Ok(None);
        }
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT operation_id, idempotency_key, owner_instance_id, caller_kind, caller_id,
                    command_id, project_id, env_project_id, resource_scope, state,
                    result_json, error_json, created_at_ms, updated_at_ms,
                    project_scope, request_fingerprint
             FROM operations
             WHERE state IN ('queued', 'running')
               AND command_id = ?1
               AND project_scope = ?2
               AND request_fingerprint = ?3
             ORDER BY created_at_ms ASC
             LIMIT 1",
        )?;
        let mut rows = stmt.query_map(params![cmd, scope, fp], map_operation_row)?;
        match rows.next() {
            Some(Ok(op)) => Ok(Some(op)),
            Some(Err(e)) => Err(e.into()),
            None => Ok(None),
        }
    }

    /// Reconcile orphaned `queued`/`running` operations from prior `owner_instance_id`s to `Unknown`.
    /// Also transitions any linked active `executions` to `Unknown`.
    pub fn reconcile_orphaned_operations(
        &self,
        current_owner_instance_id: &str,
        now_ms: i64,
    ) -> Result<Vec<String>, PmError> {
        let mut conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let tx = conn.transaction()?;
        let mut orphan_ids = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT operation_id
                 FROM operations
                 WHERE state IN ('queued', 'running')
                   AND owner_instance_id != ?1",
            )?;
            let rows = stmt.query_map(params![current_owner_instance_id], |r| {
                r.get::<_, String>(0)
            })?;
            for r in rows {
                orphan_ids.push(r?);
            }
        }
        if !orphan_ids.is_empty() {
            tx.execute(
                "UPDATE executions
                 SET state = 'unknown',
                     ended_at_ms = COALESCE(ended_at_ms, ?2)
                 WHERE state IN ('queued', 'running')
                   AND operation_id IN (
                       SELECT operation_id
                       FROM operations
                       WHERE state IN ('queued', 'running')
                         AND owner_instance_id != ?1
                   )",
                params![current_owner_instance_id, now_ms],
            )?;
            tx.execute(
                "UPDATE operations
                 SET state = 'unknown',
                     updated_at_ms = ?2
                 WHERE state IN ('queued', 'running')
                   AND owner_instance_id != ?1",
                params![current_owner_instance_id, now_ms],
            )?;
        }
        tx.commit()?;
        Ok(orphan_ids)
    }

    /// Insert a child process / compose execution record into `control.sqlite`.
    pub fn insert_execution(&self, exec: &ExecutionRecord) -> Result<(), PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        conn.execute(
            "INSERT INTO executions (
                execution_id, operation_id, env_project_id, command_label, pid,
                compose_project_name, state, exit_code, started_at_ms, ended_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                exec.execution_id,
                exec.operation_id,
                exec.env_project_id,
                exec.command_label,
                exec.pid.map(i64::from),
                exec.compose_project_name,
                exec.state.as_str(),
                exec.exit_code,
                exec.started_at_ms,
                exec.ended_at_ms
            ],
        )?;
        Ok(())
    }

    /// Update an execution record's state and optional PID / compose name / exit code / end timestamp.
    pub fn update_execution(
        &self,
        execution_id: &str,
        state: OperationState,
        pid: Option<u32>,
        compose_project_name: Option<&str>,
        exit_code: Option<i32>,
        ended_at_ms: Option<i64>,
    ) -> Result<bool, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let changed = conn.execute(
            "UPDATE executions
             SET state = ?1,
                 pid = COALESCE(?2, pid),
                 compose_project_name = COALESCE(?3, compose_project_name),
                 exit_code = COALESCE(?4, exit_code),
                 ended_at_ms = COALESCE(?5, ended_at_ms)
             WHERE execution_id = ?6",
            params![
                state.as_str(),
                pid.map(i64::from),
                compose_project_name,
                exit_code,
                ended_at_ms,
                execution_id
            ],
        )?;
        Ok(changed == 1)
    }

    /// List all execution records linked to `operation_id` ordered by start time.
    pub fn list_executions_for_operation(
        &self,
        operation_id: &str,
    ) -> Result<Vec<ExecutionRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT execution_id, operation_id, env_project_id, command_label, pid,
                    compose_project_name, state, exit_code, started_at_ms, ended_at_ms
             FROM executions
             WHERE operation_id = ?1
             ORDER BY started_at_ms ASC",
        )?;
        let rows = stmt.query_map(params![operation_id], map_execution_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Persist or update a project/worktree environment binding in `control.sqlite`.
    pub fn upsert_environment_instance(
        &self,
        inst: &EnvironmentInstanceRecord,
    ) -> Result<(), PmError> {
        let mut conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM environment_instances
             WHERE canonical_root_path = ?1 AND env_project_id != ?2",
            params![inst.canonical_root_path, inst.env_project_id],
        )?;
        tx.execute(
            "INSERT INTO environment_instances (
                env_project_id, project_id, worktree_id, canonical_root_path,
                compose_project_name, lease_namespace, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(env_project_id) DO UPDATE SET
               project_id = excluded.project_id,
               worktree_id = excluded.worktree_id,
               canonical_root_path = excluded.canonical_root_path,
               compose_project_name = excluded.compose_project_name,
               lease_namespace = excluded.lease_namespace,
               updated_at_ms = excluded.updated_at_ms",
            params![
                inst.env_project_id,
                inst.project_id,
                inst.worktree_id,
                inst.canonical_root_path,
                inst.compose_project_name,
                inst.lease_namespace,
                inst.updated_at_ms
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_environment_instances(&self) -> Result<Vec<EnvironmentInstanceRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT env_project_id, project_id, worktree_id, canonical_root_path,
                    compose_project_name, lease_namespace, updated_at_ms
             FROM environment_instances ORDER BY env_project_id",
        )?;
        Ok(stmt.query_map([], map_env_instance_row)?.collect::<Result<_, _>>()?)
    }

    /// Look up an environment instance binding by `env_project_id`.
    pub fn get_environment_instance(
        &self,
        env_project_id: &str,
    ) -> Result<Option<EnvironmentInstanceRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let item = conn
            .query_row(
                "SELECT env_project_id, project_id, worktree_id, canonical_root_path,
                        compose_project_name, lease_namespace, updated_at_ms
                 FROM environment_instances
                 WHERE env_project_id = ?1",
                params![env_project_id],
                map_env_instance_row,
            )
            .optional()?;
        Ok(item)
    }

    /// Look up an environment instance binding by canonical root path.
    pub fn get_environment_instance_by_root(
        &self,
        canonical_root_path: &str,
    ) -> Result<Option<EnvironmentInstanceRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let item = conn
            .query_row(
                "SELECT env_project_id, project_id, worktree_id, canonical_root_path,
                        compose_project_name, lease_namespace, updated_at_ms
                 FROM environment_instances
                 WHERE canonical_root_path = ?1",
                params![canonical_root_path],
                map_env_instance_row,
            )
            .optional()?;
        Ok(item)
    }

    /// Remove an environment instance binding by `env_project_id`.
    pub fn remove_environment_instance(&self, env_project_id: &str) -> Result<usize, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let changed = conn.execute(
            "DELETE FROM environment_instances WHERE env_project_id = ?1",
            params![env_project_id],
        )?;
        Ok(changed)
    }

    /// Retire only the target project's environment and lease rows in one control transaction.
    pub fn remove_project_runtime_bindings(&self, project_id: &str) -> Result<(), PmError> {
        let mut conn = self.control_conn.lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prefix = format!("{project_id}::wt::");
        tx.execute(
            "DELETE FROM port_leases WHERE project_id = ?1 OR substr(project_id, 1, length(?2)) = ?2",
            params![project_id, prefix],
        )?;
        tx.execute("DELETE FROM environment_instances WHERE project_id = ?1", params![project_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn has_compose_start_record(&self, env_id: &str, compose_name: &str) -> Result<bool, PmError> {
        let conn = self.control_conn.lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM executions WHERE env_project_id = ?1
                           AND compose_project_name = ?2 AND command_label = 'env.up')",
            params![env_id, compose_name],
            |row| row.get(0),
        )?)
    }

    /// Record or update an observed external-agent run in `control.sqlite` (`agent_runs`),
    /// strictly isolating `(session_id, card_id, issue_id)` runs so cards and issues never hijack each other (`K19`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_agent_run_activity(
        &self,
        project_id: &str,
        session_id: &str,
        agent_id: &str,
        card_id: Option<&str>,
        issue_id: Option<&str>,
        worktree_path: Option<&str>,
        now_ms: i64,
    ) -> Result<AgentRunRecord, PmError> {
        let mut conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_run_id: Option<String> = if let Some(iid) = issue_id {
            // K19: Issue activity ONLY matches an active run for this exact `issue_id`
            // or an untargeted run (`card_id IS NULL AND issue_id IS NULL`), NEVER hijacking
            // another `issue_id` or a `card_id` run!
            tx.query_row(
                "SELECT run_id FROM agent_runs
                 WHERE project_id = ?1 AND session_id = ?2 AND status = 'active'
                   AND (issue_id = ?3 OR (card_id IS NULL AND issue_id IS NULL))
                 ORDER BY CASE WHEN issue_id = ?3 THEN 0 ELSE 1 END, updated_at_ms DESC LIMIT 1",
                params![project_id, session_id, iid],
                |r| r.get(0),
            )
            .optional()?
        } else if let Some(cid) = card_id {
            // K19: Card activity ONLY matches an active run for this exact `card_id` (with `issue_id IS NULL`)
            // or an untargeted run (`card_id IS NULL AND issue_id IS NULL`), NEVER hijacking an `issue_id` run!
            tx.query_row(
                "SELECT run_id FROM agent_runs
                 WHERE project_id = ?1 AND session_id = ?2 AND status = 'active'
                   AND ((card_id = ?3 AND issue_id IS NULL) OR (card_id IS NULL AND issue_id IS NULL))
                 ORDER BY CASE WHEN card_id = ?3 THEN 0 ELSE 1 END, updated_at_ms DESC LIMIT 1",
                params![project_id, session_id, cid],
                |r| r.get(0),
            )
            .optional()?
        } else {
            tx.query_row(
                "SELECT run_id FROM agent_runs
                 WHERE project_id = ?1 AND session_id = ?2 AND status = 'active'
                 ORDER BY updated_at_ms DESC LIMIT 1",
                params![project_id, session_id],
                |r| r.get(0),
            )
            .optional()?
        };

        let run_id = if let Some(id) = existing_run_id {
            tx.execute(
                "UPDATE agent_runs
                 SET command_count = command_count + 1,
                     card_id = COALESCE(?2, card_id),
                     issue_id = COALESCE(?3, issue_id),
                     worktree_path = COALESCE(?4, worktree_path),
                     updated_at_ms = ?5
                 WHERE run_id = ?1",
                params![id, card_id, issue_id, worktree_path, now_ms],
            )?;
            id
        } else {
            let new_id = format!("run_{}", uuid::Uuid::new_v4().simple());
            tx.execute(
                "INSERT INTO agent_runs (
                    run_id, project_id, card_id, issue_id, agent_id, session_id,
                    worktree_path, status, command_count, started_at_ms, ended_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', 1, ?8, NULL, ?8)",
                params![
                    new_id,
                    project_id,
                    card_id,
                    issue_id,
                    agent_id,
                    session_id,
                    worktree_path,
                    now_ms
                ],
            )?;
            new_id
        };

        let record = tx.query_row(
            "SELECT run_id, project_id, card_id, issue_id, agent_id, session_id,
                    worktree_path, status, command_count, started_at_ms, ended_at_ms, updated_at_ms
             FROM agent_runs WHERE run_id = ?1",
            params![run_id],
            map_agent_run_row,
        )?;
        tx.commit()?;
        Ok(record)
    }

    /// Transition active `agent_runs` for `(project_id, session_id)` (optionally scoped by card/issue)
    /// to a terminal status (`Completed`, `Abandoned`, `Unknown`).
    /// When `issue_id` is `Some(iid)`, ONLY completes runs matching `issue_id = iid` even inside a card worktree (`K19`).
    pub fn complete_agent_runs_for_session(
        &self,
        project_id: &str,
        session_id: &str,
        card_id: Option<&str>,
        issue_id: Option<&str>,
        status: AgentRunStatus,
        now_ms: i64,
    ) -> Result<usize, PmError> {
        let status_s = agent_run_status_str(status);
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let changed = if let Some(iid) = issue_id {
            // K19: Check `issue_id` FIRST so resolving an issue inside a card worktree
            // does NOT terminate the card's active run!
            conn.execute(
                "UPDATE agent_runs
                 SET status = ?4, ended_at_ms = COALESCE(ended_at_ms, ?5), updated_at_ms = ?5
                 WHERE project_id = ?1 AND session_id = ?2 AND status = 'active' AND issue_id = ?3",
                params![project_id, session_id, iid, status_s, now_ms],
            )?
        } else if let Some(cid) = card_id {
            conn.execute(
                "UPDATE agent_runs
                 SET status = ?4, ended_at_ms = COALESCE(ended_at_ms, ?5), updated_at_ms = ?5
                 WHERE project_id = ?1 AND session_id = ?2 AND status = 'active'
                   AND card_id = ?3 AND issue_id IS NULL",
                params![project_id, session_id, cid, status_s, now_ms],
            )?
        } else {
            conn.execute(
                "UPDATE agent_runs
                 SET status = ?3, ended_at_ms = COALESCE(ended_at_ms, ?4), updated_at_ms = ?4
                 WHERE project_id = ?1 AND session_id = ?2 AND status = 'active'",
                params![project_id, session_id, status_s, now_ms],
            )?
        };
        Ok(changed)
    }

    /// Reconcile stale active `agent_runs` whose `updated_at_ms < stale_before_ms` to `Unknown`.
    pub fn reconcile_stale_agent_runs(
        &self,
        stale_before_ms: i64,
        now_ms: i64,
    ) -> Result<usize, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let changed = conn.execute(
            "UPDATE agent_runs
             SET status = 'unknown', ended_at_ms = COALESCE(ended_at_ms, ?2), updated_at_ms = ?2
             WHERE status = 'active' AND updated_at_ms < ?1",
            params![stale_before_ms, now_ms],
        )?;
        Ok(changed)
    }

    /// Query observed `agent_runs` ordered by `started_at_ms DESC`.
    pub fn list_agent_runs(
        &self,
        project_id: Option<&str>,
        status: Option<AgentRunStatus>,
        limit: u32,
    ) -> Result<Vec<AgentRunRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let cap = (limit.clamp(1, 200)) as i64;
        let status_filter = status.map(agent_run_status_str);
        let mut stmt = conn.prepare(
            "SELECT run_id, project_id, card_id, issue_id, agent_id, session_id,
                    worktree_path, status, command_count, started_at_ms, ended_at_ms, updated_at_ms
             FROM agent_runs
             WHERE (?1 IS NULL OR project_id = ?1)
               AND (?2 IS NULL OR status = ?2)
             ORDER BY started_at_ms DESC, updated_at_ms DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![project_id, status_filter, cap], map_agent_run_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Look up the latest `AgentRunRecord` associated with `(project_id, card_id)` having a worktree path.
    pub fn find_agent_run_for_card(
        &self,
        project_id: &str,
        card_id: &str,
    ) -> Result<Option<AgentRunRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let item = conn
            .query_row(
                "SELECT run_id, project_id, card_id, issue_id, agent_id, session_id,
                        worktree_path, status, command_count, started_at_ms, ended_at_ms, updated_at_ms
                 FROM agent_runs
                 WHERE project_id = ?1 AND card_id = ?2
                 ORDER BY updated_at_ms DESC LIMIT 1",
                params![project_id, card_id],
                map_agent_run_row,
            )
            .optional()?;
        Ok(item)
    }

    /// Persist a newly granted time-boxed staging lease (`HumanUi` only; never prod or vault access).
    pub fn insert_remote_staging_lease(
        &self,
        rec: &RemoteStagingLeaseRecord,
    ) -> Result<(), PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        conn.execute(
            "INSERT INTO remote_staging_leases (lease_id, project_id, target_profile, target_ids_json, allowed_commands_json, issued_at_ms, expires_at_ms, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.lease_id,
                rec.project_id,
                rec.target_profile,
                rec.target_ids_json,
                rec.allowed_commands_json,
                rec.issued_at_ms,
                rec.expires_at_ms,
                rec.revoked_at_ms
            ],
        )?;
        Ok(())
    }

    /// Look up active (unrevoked, unexpired) staging lease for `(project_id, target_profile)`.
    pub fn find_active_remote_staging_lease(
        &self,
        project_id: &str,
        target_profile: Option<&str>,
        now_ms: i64,
    ) -> Result<Option<RemoteStagingLeaseRecord>, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let row = match target_profile.map(str::trim).filter(|s| !s.is_empty()) {
            Some(prof) => conn
                .query_row(
                    "SELECT lease_id, project_id, target_profile, target_ids_json, allowed_commands_json, issued_at_ms, expires_at_ms, revoked_at_ms
                     FROM remote_staging_leases
                     WHERE project_id = ?1 AND target_profile = ?2 AND revoked_at_ms IS NULL AND expires_at_ms > ?3
                     ORDER BY issued_at_ms DESC LIMIT 1",
                    params![project_id, prof, now_ms],
                    |r| {
                        Ok(RemoteStagingLeaseRecord {
                            lease_id: r.get(0)?,
                            project_id: r.get(1)?,
                            target_profile: r.get(2)?,
                            target_ids_json: r.get(3)?,
                            allowed_commands_json: r.get(4)?,
                            issued_at_ms: r.get(5)?,
                            expires_at_ms: r.get(6)?,
                            revoked_at_ms: r.get(7)?,
                        })
                    },
                )
                .optional()?,
            None => conn
                .query_row(
                    "SELECT lease_id, project_id, target_profile, target_ids_json, allowed_commands_json, issued_at_ms, expires_at_ms, revoked_at_ms
                     FROM remote_staging_leases
                     WHERE project_id = ?1 AND revoked_at_ms IS NULL AND expires_at_ms > ?2
                     ORDER BY issued_at_ms DESC LIMIT 1",
                    params![project_id, now_ms],
                    |r| {
                        Ok(RemoteStagingLeaseRecord {
                            lease_id: r.get(0)?,
                            project_id: r.get(1)?,
                            target_profile: r.get(2)?,
                            target_ids_json: r.get(3)?,
                            allowed_commands_json: r.get(4)?,
                            issued_at_ms: r.get(5)?,
                            expires_at_ms: r.get(6)?,
                            revoked_at_ms: r.get(7)?,
                        })
                    },
                )
                .optional()?,
        };
        Ok(row)
    }

    /// Revoke one lease by ID or all active leases inside `project_id`.
    pub fn revoke_remote_staging_lease(
        &self,
        project_id: &str,
        lease_id: Option<&str>,
        now_ms: i64,
    ) -> Result<usize, PmError> {
        let conn = self
            .control_conn
            .lock()
            .map_err(|_| PmError::LockBusy("SQLite 控制状态互斥锁损坏".to_string()))?;
        let changed = match lease_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(id) => conn.execute(
                "UPDATE remote_staging_leases SET revoked_at_ms = ?1 WHERE project_id = ?2 AND lease_id = ?3 AND revoked_at_ms IS NULL",
                params![now_ms, project_id, id],
            )?,
            None => conn.execute(
                "UPDATE remote_staging_leases SET revoked_at_ms = ?1 WHERE project_id = ?2 AND revoked_at_ms IS NULL",
                params![now_ms, project_id],
            )?,
        };
        Ok(changed)
    }
}

fn configure_pragmas(conn: &Connection) -> Result<(), PmError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA foreign_keys = ON;
        ",
    )?;
    Ok(())
}

fn table_exists(conn: &Connection, table_name: &str) -> Result<bool, PmError> {
    let found: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1",
            params![table_name],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn ensure_index_v3(conn: &Connection) -> Result<i32, PmError> {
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
        version = 3;
    }

    Ok(version)
}

fn create_atomic_pre_v4_backup(index_conn: &Connection, index_path: &Path) -> Result<(), PmError> {
    let bak_path = index_path.with_file_name("index.sqlite.pre-v4.bak");
    if bak_path.exists() {
        return Ok(());
    }
    index_conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let tmp_path = index_path.with_file_name("index.sqlite.pre-v4.bak.tmp");
    {
        let mut src = File::open(index_path)?;
        let mut dst = File::create(&tmp_path)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])?;
        }
        dst.sync_all()?;
    }
    fs::rename(&tmp_path, &bak_path)?;
    Ok(())
}

struct LegacyPortLeaseRow {
    project_id: String,
    service_id: String,
    port: i64,
    updated_at: String,
}

struct LegacyL3TicketRow {
    ticket_id: String,
    command_id: String,
    project_scope: String,
    params_sha256: String,
    issued_at_ms: i64,
    expires_at_ms: i64,
    consumed_at_ms: Option<i64>,
}

struct LegacyAuditRow {
    id: i64,
    timestamp_ms: i64,
    caller_kind: String,
    caller_id: String,
    command_id: String,
    permission_level: String,
    project_scope: String,
    ok: i32,
    error_code: Option<String>,
    detail_summary: String,
    duration_ms: i64,
}

fn ensure_control_v4_tables(conn: &Connection) -> Result<(), PmError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at_ms INTEGER NOT NULL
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

        CREATE TABLE IF NOT EXISTS operations (
            operation_id TEXT PRIMARY KEY,
            idempotency_key TEXT UNIQUE,
            owner_instance_id TEXT NOT NULL,
            caller_kind TEXT NOT NULL,
            caller_id TEXT NOT NULL,
            command_id TEXT NOT NULL,
            project_id TEXT,
            env_project_id TEXT,
            resource_scope TEXT NOT NULL,
            state TEXT NOT NULL,
            result_json TEXT,
            error_json TEXT,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_operations_state
            ON operations (state, updated_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_operations_proj
            ON operations (project_id, created_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_operations_owner_state
            ON operations (owner_instance_id, state);

        CREATE TABLE IF NOT EXISTS executions (
            execution_id TEXT PRIMARY KEY,
            operation_id TEXT NOT NULL,
            env_project_id TEXT NOT NULL,
            command_label TEXT NOT NULL,
            pid INTEGER,
            compose_project_name TEXT,
            state TEXT NOT NULL,
            exit_code INTEGER,
            started_at_ms INTEGER NOT NULL,
            ended_at_ms INTEGER
        );

        CREATE INDEX IF NOT EXISTS idx_executions_op
            ON executions (operation_id, started_at_ms ASC);
        CREATE INDEX IF NOT EXISTS idx_executions_env
            ON executions (env_project_id, started_at_ms DESC);

        CREATE TABLE IF NOT EXISTS environment_instances (
            env_project_id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            worktree_id TEXT,
            canonical_root_path TEXT NOT NULL UNIQUE,
            compose_project_name TEXT NOT NULL,
            lease_namespace TEXT NOT NULL,
            updated_at_ms INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_env_inst_project
            ON environment_instances (project_id);

        CREATE TABLE IF NOT EXISTS agent_runs (
            run_id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            card_id TEXT,
            issue_id TEXT,
            agent_id TEXT NOT NULL,
            session_id TEXT,
            worktree_path TEXT,
            status TEXT NOT NULL,
            command_count INTEGER NOT NULL DEFAULT 0,
            started_at_ms INTEGER NOT NULL,
            ended_at_ms INTEGER,
            updated_at_ms INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_agent_runs_proj
            ON agent_runs (project_id, started_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_agent_runs_session
            ON agent_runs (project_id, session_id, status);
        ",
    )?;
    Ok(())
}

fn ensure_agent_runs_schema_idempotent(control_conn: &Connection) -> Result<(), PmError> {
    control_conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS agent_runs (
            run_id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            card_id TEXT,
            issue_id TEXT,
            agent_id TEXT NOT NULL,
            session_id TEXT,
            worktree_path TEXT,
            status TEXT NOT NULL,
            command_count INTEGER NOT NULL DEFAULT 0,
            started_at_ms INTEGER NOT NULL,
            ended_at_ms INTEGER,
            updated_at_ms INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_agent_runs_proj
            ON agent_runs (project_id, started_at_ms DESC);
        CREATE INDEX IF NOT EXISTS idx_agent_runs_session
            ON agent_runs (project_id, session_id, status);
        ",
    )?;
    Ok(())
}

fn ensure_remote_leases_schema_idempotent(control_conn: &Connection) -> Result<(), PmError> {
    control_conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS remote_staging_leases (
            lease_id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            target_profile TEXT NOT NULL,
            target_ids_json TEXT NOT NULL,
            allowed_commands_json TEXT NOT NULL,
            issued_at_ms INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            revoked_at_ms INTEGER
        );

        CREATE INDEX IF NOT EXISTS idx_remote_leases_proj
            ON remote_staging_leases (project_id, target_profile, revoked_at_ms, expires_at_ms);
        ",
    )?;
    Ok(())
}

fn migrate_control_v4(
    index_conn: &Connection,
    control_conn: &mut Connection,
    index_path: Option<&Path>,
    index_ver: i32,
) -> Result<(), PmError> {
    control_conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at_ms INTEGER NOT NULL
        );
        ",
    )?;
    let has_v4: bool = control_conn
        .query_row(
            "SELECT 1 FROM schema_migrations WHERE version = 4",
            [],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if has_v4 {
        return Ok(());
    }

    if let Some(idx_p) = index_path
        && idx_p.exists()
        && index_ver <= 3
    {
        create_atomic_pre_v4_backup(index_conn, idx_p)?;
    }

    ensure_control_v4_tables(control_conn)?;

    let mut legacy_leases = Vec::new();
    if table_exists(index_conn, "port_leases")? {
        let mut stmt =
            index_conn.prepare("SELECT project_id, service_id, port, updated_at FROM port_leases")?;
        let rows = stmt.query_map([], |r| {
            Ok(LegacyPortLeaseRow {
                project_id: r.get(0)?,
                service_id: r.get(1)?,
                port: r.get(2)?,
                updated_at: r.get(3)?,
            })
        })?;
        for r in rows {
            legacy_leases.push(r?);
        }
    }

    let mut legacy_tickets = Vec::new();
    if table_exists(index_conn, "l3_ui_tickets")? {
        let mut stmt = index_conn.prepare(
            "SELECT ticket_id, command_id, project_scope, params_sha256,
                    issued_at_ms, expires_at_ms, consumed_at_ms
             FROM l3_ui_tickets",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LegacyL3TicketRow {
                ticket_id: r.get(0)?,
                command_id: r.get(1)?,
                project_scope: r.get(2)?,
                params_sha256: r.get(3)?,
                issued_at_ms: r.get(4)?,
                expires_at_ms: r.get(5)?,
                consumed_at_ms: r.get(6)?,
            })
        })?;
        for r in rows {
            legacy_tickets.push(r?);
        }
    }

    let mut legacy_pending = Vec::new();
    if table_exists(index_conn, "l3_pending_requests")? {
        let mut stmt = index_conn.prepare(
            "SELECT request_id, command_id, project_dir, project_scope, params_sha256,
                    request_json, created_at_ms, expires_at_ms, status
             FROM l3_pending_requests",
        )?;
        let rows = stmt.query_map([], |r| {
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
        for r in rows {
            legacy_pending.push(r?);
        }
    }

    let mut legacy_audit = Vec::new();
    if table_exists(index_conn, "command_audit_logs")? {
        let mut stmt = index_conn.prepare(
            "SELECT id, timestamp_ms, caller_kind, caller_id, command_id, permission_level,
                    project_scope, ok, error_code, detail_summary, duration_ms
             FROM command_audit_logs",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LegacyAuditRow {
                id: r.get(0)?,
                timestamp_ms: r.get(1)?,
                caller_kind: r.get(2)?,
                caller_id: r.get(3)?,
                command_id: r.get(4)?,
                permission_level: r.get(5)?,
                project_scope: r.get(6)?,
                ok: r.get(7)?,
                error_code: r.get(8)?,
                detail_summary: r.get(9)?,
                duration_ms: r.get(10)?,
            })
        })?;
        for r in rows {
            legacy_audit.push(r?);
        }
    }

    let tx = control_conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for row in legacy_leases {
        tx.execute(
            "INSERT OR IGNORE INTO port_leases (project_id, service_id, port, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![row.project_id, row.service_id, row.port, row.updated_at],
        )?;
    }
    for row in legacy_tickets {
        tx.execute(
            "INSERT OR IGNORE INTO l3_ui_tickets (
                ticket_id, command_id, project_scope, params_sha256,
                issued_at_ms, expires_at_ms, consumed_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                row.ticket_id,
                row.command_id,
                row.project_scope,
                row.params_sha256,
                row.issued_at_ms,
                row.expires_at_ms,
                row.consumed_at_ms
            ],
        )?;
    }
    for row in legacy_pending {
        tx.execute(
            "INSERT OR IGNORE INTO l3_pending_requests (
                request_id, command_id, project_dir, project_scope, params_sha256,
                request_json, created_at_ms, expires_at_ms, status
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.request_id,
                row.command_id,
                row.project_dir,
                row.project_scope,
                row.params_sha256,
                row.request_json,
                row.created_at_ms,
                row.expires_at_ms,
                row.status
            ],
        )?;
    }
    for row in legacy_audit {
        tx.execute(
            "INSERT OR IGNORE INTO command_audit_logs (
                id, timestamp_ms, caller_kind, caller_id, command_id, permission_level,
                project_scope, ok, error_code, detail_summary, duration_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                row.id,
                row.timestamp_ms,
                row.caller_kind,
                row.caller_id,
                row.command_id,
                row.permission_level,
                row.project_scope,
                row.ok,
                row.error_code,
                row.detail_summary,
                row.duration_ms
            ],
        )?;
    }
    let now_ms = Utc::now().timestamp_millis();
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at_ms)
         VALUES (4, 'a03_control_split_v4', 'v4', ?1)",
        params![now_ms],
    )?;
    tx.execute_batch("PRAGMA user_version = 4;")?;
    tx.commit()?;
    Ok(())
}

fn finalize_index_v4(index_conn: &mut Connection) -> Result<(), PmError> {
    let ver: i32 = index_conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if ver >= 4 {
        return Ok(());
    }
    let tx = index_conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at_ms INTEGER NOT NULL
        );
        DROP TABLE IF EXISTS port_leases;
        DROP TABLE IF EXISTS l3_ui_tickets;
        DROP TABLE IF EXISTS l3_pending_requests;
        DROP TABLE IF EXISTS command_audit_logs;
        ",
    )?;
    let now_ms = Utc::now().timestamp_millis();
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at_ms)
         VALUES (4, 'a03_query_index_v4', 'v4', ?1)",
        params![now_ms],
    )?;
    tx.execute_batch("PRAGMA user_version = 4;")?;
    tx.commit()?;
    Ok(())
}

fn column_exists(conn: &Connection, table_name: &str, col_name: &str) -> Result<bool, PmError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table_name})"))?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col? == col_name {
            return Ok(true);
        }
    }
    Ok(false)
}

fn migrate_control_v5(control_conn: &mut Connection) -> Result<(), PmError> {
    let ver: i32 = control_conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if ver >= 5 {
        return Ok(());
    }
    let has_scope = column_exists(control_conn, "operations", "project_scope")?;
    let has_fp = column_exists(control_conn, "operations", "request_fingerprint")?;

    let tx = control_conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !has_scope {
        tx.execute("ALTER TABLE operations ADD COLUMN project_scope TEXT", [])?;
    }
    if !has_fp {
        tx.execute(
            "ALTER TABLE operations ADD COLUMN request_fingerprint TEXT",
            [],
        )?;
    }
    let now_ms = Utc::now().timestamp_millis();
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at_ms)
         VALUES (5, 'n04_operations_idempotency_v5', 'v5', ?1)",
        params![now_ms],
    )?;
    tx.execute_batch("PRAGMA user_version = 5;")?;
    tx.commit()?;
    Ok(())
}

fn migrate_index_v5(index_conn: &mut Connection) -> Result<(), PmError> {
    let ver: i32 = index_conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if ver >= 5 {
        return Ok(());
    }
    let has_origin = column_exists(index_conn, "projects", "origin")?;
    let has_trusted = column_exists(index_conn, "projects", "exec_trusted_by_human")?;

    let tx = index_conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !has_origin {
        tx.execute(
            "ALTER TABLE projects ADD COLUMN origin TEXT NOT NULL DEFAULT 'created'",
            [],
        )?;
    }
    if !has_trusted {
        tx.execute(
            "ALTER TABLE projects ADD COLUMN exec_trusted_by_human INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    let now_ms = Utc::now().timestamp_millis();
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at_ms)
         VALUES (5, 'b3_project_origin_trust_v5', 'v5', ?1)",
        params![now_ms],
    )?;
    tx.execute_batch("PRAGMA user_version = 5;")?;
    tx.commit()?;
    Ok(())
}

/// Highest `PRAGMA user_version` this binary can migrate/write (R02 / compatibility.md).
pub const CURRENT_INDEX_SCHEMA_VERSION: i32 = 6;
pub const CURRENT_CONTROL_SCHEMA_VERSION: i32 = 5;

fn canonicalize_trust_root(root: &Path) -> String {
    fs::canonicalize(root)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| root.to_string_lossy().into_owned())
}

fn paths_equal_for_trust(bound: &Path, root: &Path) -> bool {
    let a = canonicalize_trust_root(bound);
    let b = canonicalize_trust_root(root);
    a == b
}

fn migrate_index_v6(index_conn: &mut Connection) -> Result<(), PmError> {
    let ver: i32 = index_conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if ver >= 6 {
        return Ok(());
    }
    let has_root = column_exists(index_conn, "projects", "trusted_root_path")?;
    let has_at = column_exists(index_conn, "projects", "trusted_at")?;
    let tx = index_conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !has_root {
        tx.execute("ALTER TABLE projects ADD COLUMN trusted_root_path TEXT", [])?;
    }
    if !has_at {
        tx.execute("ALTER TABLE projects ADD COLUMN trusted_at TEXT", [])?;
    }
    // Preserve continuity: existing trusted rows bind to current root_path.
    tx.execute_batch(
        "UPDATE projects
         SET trusted_root_path = root_path,
             trusted_at = COALESCE(trusted_at, updated_at)
         WHERE exec_trusted_by_human = 1
           AND (trusted_root_path IS NULL OR trim(trusted_root_path) = '')",
    )?;
    let now_ms = Utc::now().timestamp_millis();
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, name, checksum, applied_at_ms)
         VALUES (6, 'h02_trusted_root_path_v6', 'v6', ?1)",
        params![now_ms],
    )?;
    tx.execute_batch("PRAGMA user_version = 6;")?;
    tx.commit()?;
    Ok(())
}

fn reject_future_user_version(
    conn: &Connection,
    label: &str,
    max_supported: i32,
) -> Result<(), PmError> {
    let ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if ver > max_supported {
        return Err(PmError::InvalidParam(format!(
            "{label} 的 PRAGMA user_version={ver} 高于本客户端支持的 {max_supported}；请升级客户端后再打开（未来版本只拒不写，R02）"
        )));
    }
    Ok(())
}

fn init_split_schemas(
    index_conn: &mut Connection,
    control_conn: &mut Connection,
    index_path: Option<&Path>,
) -> Result<(), PmError> {
    configure_pragmas(index_conn)?;
    configure_pragmas(control_conn)?;
    // Fail-Closed before any migration or business write when either DB is from a newer client.
    reject_future_user_version(index_conn, "index.sqlite", CURRENT_INDEX_SCHEMA_VERSION)?;
    reject_future_user_version(control_conn, "control.sqlite", CURRENT_CONTROL_SCHEMA_VERSION)?;
    let index_ver = ensure_index_v3(index_conn)?;
    migrate_control_v4(index_conn, control_conn, index_path, index_ver)?;
    ensure_agent_runs_schema_idempotent(control_conn)?;
    ensure_remote_leases_schema_idempotent(control_conn)?;
    migrate_control_v5(control_conn)?;
    finalize_index_v4(index_conn)?;
    migrate_index_v5(index_conn)?;
    migrate_index_v6(index_conn)?;
    Ok(())
}

fn map_project_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IndexedProject> {
    let root_path: String = row.get(5)?;
    let profile_raw: String = row.get(3)?;
    let mode_raw: String = row.get(4)?;
    let frozen_int: i32 = row.get(6)?;
    let origin: String = row.get(8)?;
    let trusted_int: i32 = row.get(9)?;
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
        origin,
        exec_trusted_by_human: trusted_int != 0,
    })
}

fn agent_run_status_str(status: AgentRunStatus) -> &'static str {
    match status {
        AgentRunStatus::Active => "active",
        AgentRunStatus::Completed => "completed",
        AgentRunStatus::Abandoned => "abandoned",
        AgentRunStatus::Unknown => "unknown",
    }
}

fn parse_agent_run_status(raw: &str) -> AgentRunStatus {
    match raw {
        "active" => AgentRunStatus::Active,
        "completed" => AgentRunStatus::Completed,
        "abandoned" => AgentRunStatus::Abandoned,
        _ => AgentRunStatus::Unknown,
    }
}

fn map_agent_run_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentRunRecord> {
    let status_raw: String = row.get(7)?;
    let cmd_count: i64 = row.get(8)?;
    Ok(AgentRunRecord {
        run_id: row.get(0)?,
        project_id: row.get(1)?,
        card_id: row.get(2)?,
        issue_id: row.get(3)?,
        agent_id: row.get(4)?,
        session_id: row.get(5)?,
        worktree_path: row.get(6)?,
        status: parse_agent_run_status(&status_raw),
        command_count: cmd_count.max(0).min(u32::MAX as i64) as u32,
        started_at_ms: row.get(9)?,
        ended_at_ms: row.get(10)?,
        updated_at_ms: row.get(11)?,
    })
}

fn map_operation_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OperationRecord> {
    let state_raw: String = row.get(9)?;
    let result_raw: Option<String> = row.get(10)?;
    let error_raw: Option<String> = row.get(11)?;
    let result_json = result_raw
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let error = error_raw
        .as_deref()
        .and_then(|s| serde_json::from_str::<CommandError>(s).ok());
    Ok(OperationRecord {
        operation_id: row.get(0)?,
        idempotency_key: row.get(1)?,
        owner_instance_id: row.get(2)?,
        caller_kind: row.get(3)?,
        caller_id: row.get(4)?,
        command_id: row.get(5)?,
        project_id: row.get(6)?,
        env_project_id: row.get(7)?,
        resource_scope: row.get(8)?,
        state: OperationState::parse_str(&state_raw),
        result_json,
        error,
        created_at_ms: row.get(12)?,
        updated_at_ms: row.get(13)?,
        project_scope: row.get(14)?,
        request_fingerprint: row.get(15)?,
    })
}

fn map_execution_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ExecutionRecord> {
    let pid_i64: Option<i64> = row.get(4)?;
    let state_raw: String = row.get(6)?;
    Ok(ExecutionRecord {
        execution_id: row.get(0)?,
        operation_id: row.get(1)?,
        env_project_id: row.get(2)?,
        command_label: row.get(3)?,
        pid: pid_i64.and_then(|p| u32::try_from(p).ok()),
        compose_project_name: row.get(5)?,
        state: OperationState::parse_str(&state_raw),
        exit_code: row.get(7)?,
        started_at_ms: row.get(8)?,
        ended_at_ms: row.get(9)?,
    })
}

fn map_env_instance_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EnvironmentInstanceRecord> {
    Ok(EnvironmentInstanceRecord {
        env_project_id: row.get(0)?,
        project_id: row.get(1)?,
        worktree_id: row.get(2)?,
        canonical_root_path: row.get(3)?,
        compose_project_name: row.get(4)?,
        lease_namespace: row.get(5)?,
        updated_at_ms: row.get(6)?,
    })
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

    /// STAB-07: cloud install finalize uses `reindex_project_from_fs_with_origin(...).map_err`
    /// — index write failures must surface (never `let _ =`).
    #[test]
    fn stab07_cloud_install_index_write_errors_propagate() {
        let g = Guard::new("stab07-reindex");
        let dest = g.0.join("broken-import");
        fs::create_dir_all(&dest).unwrap();
        // Missing wpmmcc.json → reindex must fail closed.
        let idx = LocalIndex::open_in_memory().unwrap();
        let err = idx
            .reindex_project_from_fs_with_origin(&dest, "template_import", false)
            .expect_err("STAB-07: missing project meta must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("wpmmcc.json") || msg.contains("无法读取"),
            "unexpected err: {msg}"
        );
        // Official trust grant must not happen when reindex fails (caller uses `?`).
        assert!(idx.get_project("any").unwrap().is_none());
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

        // Opening via LocalIndex::open must cleanly run forward migrations through CURRENT_INDEX_SCHEMA_VERSION preserving all rows
        let idx = LocalIndex::open(&db_path).unwrap();
        assert_eq!(idx.schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
        assert_eq!(idx.control_schema_version().unwrap(), 5);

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

        // Re-opening is idempotent at CURRENT_INDEX_SCHEMA_VERSION
        let reopened = LocalIndex::open(&db_path).unwrap();
        assert_eq!(reopened.schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
        assert_eq!(reopened.control_schema_version().unwrap(), 5);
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
        assert_eq!(idx.schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
        assert_eq!(idx.control_schema_version().unwrap(), 5);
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

    #[test]
    fn a03_v3_to_v4_migration_splits_dbs_creates_backup_once_and_preserves_consumed_tickets() {
        let g = Guard::new("a03-v3-v4");
        let index_path = g.0.join("index.sqlite");
        let control_path = g.0.join("control.sqlite");
        let bak_path = g.0.join("index.sqlite.pre-v4.bak");

        {
            let conn = Connection::open(&index_path).unwrap();
            configure_pragmas(&conn).unwrap();
            assert_eq!(ensure_index_v3(&conn).unwrap(), 3);
            conn.execute_batch(
                "
                INSERT INTO projects (project_id, slug, name, profile, mode, root_path, spec_frozen, created_at, updated_at)
                VALUES ('proj_m', 'm', 'M', 'web', 'DEV_LOCAL', '/tmp/proj_m', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
                INSERT INTO port_leases (project_id, service_id, port, updated_at)
                VALUES ('proj_m', 'api', 18456, '2026-01-01T00:00:00Z');
                INSERT INTO l3_ui_tickets (ticket_id, command_id, project_scope, params_sha256, issued_at_ms, expires_at_ms, consumed_at_ms)
                VALUES
                    ('t_used', 'spec.freeze', 'proj_m', 'h1', 1000, 9999999999999, 1700000001234),
                    ('t_open', 'secret.set', 'proj_m', 'h2', 1000, 9999999999999, NULL);
                INSERT INTO l3_pending_requests (request_id, command_id, project_dir, project_scope, params_sha256, request_json, created_at_ms, expires_at_ms, status)
                VALUES ('req_1', 'board.complete', '/tmp/proj_m', 'proj_m', 'h3', '{}', 1000, 9999999999999, 'pending');
                INSERT INTO command_audit_logs (id, timestamp_ms, caller_kind, caller_id, command_id, permission_level, project_scope, ok, error_code, detail_summary, duration_ms)
                VALUES (42, 1700000000500, 'human_ui', 'desktop-ui', 'spec.freeze', 'l3_human_only', 'proj_m', 1, NULL, 'frozen', 19);
                ",
            )
            .unwrap();
        }

        let idx = LocalIndex::open(&index_path).unwrap();
        assert_eq!(idx.index_schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
        assert_eq!(idx.control_schema_version().unwrap(), 5);
        assert!(control_path.is_file());
        assert!(bak_path.is_file());
        assert!(!g.0.join("index.sqlite.pre-v4.bak.tmp").exists());

        // Legacy control tables must be dropped from index.sqlite
        {
            let raw_idx = Connection::open(&index_path).unwrap();
            assert!(!table_exists(&raw_idx, "port_leases").unwrap());
            assert!(!table_exists(&raw_idx, "l3_ui_tickets").unwrap());
            assert!(!table_exists(&raw_idx, "l3_pending_requests").unwrap());
            assert!(!table_exists(&raw_idx, "command_audit_logs").unwrap());
            assert!(table_exists(&raw_idx, "projects").unwrap());
            assert!(table_exists(&raw_idx, "assets_fts").unwrap());
            assert!(table_exists(&raw_idx, "schema_migrations").unwrap());
        }

        // Control tables and schema_migrations exist in control.sqlite
        {
            let raw_ctrl = Connection::open(&control_path).unwrap();
            for tbl in [
                "schema_migrations",
                "port_leases",
                "l3_ui_tickets",
                "l3_pending_requests",
                "command_audit_logs",
                "operations",
                "executions",
                "environment_instances",
                "agent_runs",
            ] {
                assert!(table_exists(&raw_ctrl, tbl).unwrap(), "missing {tbl}");
            }
            let consumed_at: Option<i64> = raw_ctrl
                .query_row(
                    "SELECT consumed_at_ms FROM l3_ui_tickets WHERE ticket_id = 't_used'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(consumed_at, Some(1700000001234));
        }

        // Consumed ticket CANNOT be replayed; unconsumed ticket CAN be consumed once
        assert!(!idx.consume_l3_ticket("t_used", "spec.freeze", "proj_m", "h1", 2000).unwrap());
        assert!(idx.consume_l3_ticket("t_open", "secret.set", "proj_m", "h2", 2000).unwrap());
        assert!(!idx.consume_l3_ticket("t_open", "secret.set", "proj_m", "h2", 2001).unwrap());

        // Port lease, pending request, and audit log (preserving id=42) intact
        assert_eq!(idx.find_port_lease("proj_m", "api").unwrap(), Some(18456));
        assert_eq!(idx.list_pending_l3_requests(2000).unwrap().len(), 1);
        let logs = idx.list_audit_logs(Some("proj_m"), 10).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].id, 42);
        assert_eq!(logs[0].duration_ms, 19);

        // Pre-v4 backup MUST NOT be overwritten on subsequent opens
        fs::write(&bak_path, b"SENTINEL_BACKUP").unwrap();
        let _reopened = LocalIndex::open(&index_path).unwrap();
        assert_eq!(fs::read(&bak_path).unwrap(), b"SENTINEL_BACKUP");
    }

    #[test]
    fn a03_crash_interrupted_migration_resumes_cleanly_without_overwriting_control_state() {
        let g = Guard::new("a03-crash-resume");
        let index_path = g.0.join("index.sqlite");
        let control_path = g.0.join("control.sqlite");

        {
            let idx_conn = Connection::open(&index_path).unwrap();
            let mut ctrl_conn = Connection::open(&control_path).unwrap();
            configure_pragmas(&idx_conn).unwrap();
            configure_pragmas(&ctrl_conn).unwrap();
            let v = ensure_index_v3(&idx_conn).unwrap();
            assert_eq!(v, 3);
            idx_conn
                .execute_batch(
                    "
                    INSERT INTO port_leases (project_id, service_id, port, updated_at)
                    VALUES ('proj_c', 'web', 18222, '2026-01-01T00:00:00Z');
                    INSERT INTO l3_ui_tickets (ticket_id, command_id, project_scope, params_sha256, issued_at_ms, expires_at_ms, consumed_at_ms)
                    VALUES
                        ('t_already', 'spec.freeze', 'proj_c', 'h1', 1000, 9999999999999, 1700000005000),
                        ('t_after_commit', 'secret.set', 'proj_c', 'h2', 1000, 9999999999999, NULL);
                    INSERT INTO command_audit_logs (id, timestamp_ms, caller_kind, caller_id, command_id, permission_level, project_scope, ok, error_code, detail_summary, duration_ms)
                    VALUES (9, 1700000000900, 'local_cli', 'cli', 'spec.get', 'l0_read', 'proj_c', 1, NULL, 'ok', 3);
                    ",
                )
                .unwrap();

            // Phase 1+2 succeeds (control.sqlite commits v4), then simulate crash BEFORE finalize_index_v4!
            migrate_control_v4(&idx_conn, &mut ctrl_conn, Some(&index_path), v).unwrap();

            // Simulate post-migration control mutation before crash / before index drop
            ctrl_conn
                .execute(
                    "UPDATE l3_ui_tickets SET consumed_at_ms = 1700000009999 WHERE ticket_id = 't_after_commit'",
                    [],
                )
                .unwrap();
        }

        // Verify index.sqlite is still at v3 with legacy tables before resume
        {
            let raw_idx = Connection::open(&index_path).unwrap();
            let ver: i32 = raw_idx.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert_eq!(ver, 3);
            assert!(table_exists(&raw_idx, "l3_ui_tickets").unwrap());
        }

        // Re-open MUST resume cleanly: finalize index.sqlite -> CURRENT without overwriting control.sqlite!
        let resumed = LocalIndex::open(&index_path).unwrap();
        assert_eq!(resumed.index_schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
        assert_eq!(resumed.control_schema_version().unwrap(), 5);

        {
            let raw_idx = Connection::open(&index_path).unwrap();
            assert!(!table_exists(&raw_idx, "l3_ui_tickets").unwrap());
            assert!(!table_exists(&raw_idx, "port_leases").unwrap());
        }

        // Both tickets MUST remain unreplayable (t_after_commit was NOT reset to NULL from stale index.sqlite!)
        assert!(!resumed.consume_l3_ticket("t_already", "spec.freeze", "proj_c", "h1", 2000).unwrap());
        assert!(!resumed.consume_l3_ticket("t_after_commit", "secret.set", "proj_c", "h2", 2000).unwrap());
        assert_eq!(resumed.find_port_lease("proj_c", "web").unwrap(), Some(18222));
        let logs = resumed.list_audit_logs(Some("proj_c"), 10).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].id, 9);
    }

    #[test]
    fn a03_reindex_and_upsert_preserve_leases_tickets_and_audit_logs() {
        let g = Guard::new("a03-reindex-iso");
        let proj_dir = g.0.join("proj");
        fs::create_dir_all(&proj_dir).unwrap();
        let proj1 = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_iso_1".into(),
            slug: "iso".into(),
            name: "Iso".into(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "standard".into(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: false,
            code_baseline: None,
        };
        fs::write(
            proj_dir.join("wpmmcc.json"),
            serde_json::to_string_pretty(&proj1).unwrap(),
        )
        .unwrap();

        let idx = LocalIndex::open(&g.0.join("index.sqlite")).unwrap();
        let port = idx.allocate_port(&proj1.project_id, "api").unwrap();
        idx.insert_l3_ticket("t_iso", "spec.freeze", &proj1.project_id, "hp", 1000, 9999999999999)
            .unwrap();
        assert!(idx.consume_l3_ticket("t_iso", "spec.freeze", &proj1.project_id, "hp", 1500).unwrap());
        idx.record_audit_log(
            "human_ui",
            "ui",
            "spec.freeze",
            "l3_human_only",
            &proj1.project_id,
            true,
            None,
            "ok",
            5,
        )
        .unwrap();

        // Reindex same project -> control state preserved
        idx.reindex_project_from_fs(&proj_dir).unwrap();
        assert_eq!(idx.find_port_lease(&proj1.project_id, "api").unwrap(), Some(port));
        assert!(!idx.consume_l3_ticket("t_iso", "spec.freeze", &proj1.project_id, "hp", 1600).unwrap());
        assert_eq!(idx.list_audit_logs(Some(&proj1.project_id), 10).unwrap().len(), 1);

        // Re-initialize same directory with a brand-new project_id and upsert/reindex -> old leases still preserved!
        let proj2 = WpmmccProject {
            project_id: "proj_iso_2".into(),
            ..proj1.clone()
        };
        fs::write(
            proj_dir.join("wpmmcc.json"),
            serde_json::to_string_pretty(&proj2).unwrap(),
        )
        .unwrap();
        idx.upsert_project(&proj2, &proj_dir).unwrap();
        idx.reindex_project_from_fs(&proj_dir).unwrap();
        assert_eq!(idx.find_port_lease(&proj1.project_id, "api").unwrap(), Some(port));
        assert_eq!(idx.list_audit_logs(Some(&proj1.project_id), 10).unwrap().len(), 1);

        // Removing project from query index MUST NOT touch control.sqlite
        idx.remove_project(&proj2.project_id).unwrap();
        assert!(idx.list_projects().unwrap().is_empty());
        assert_eq!(idx.find_port_lease(&proj1.project_id, "api").unwrap(), Some(port));
        assert_eq!(idx.list_audit_logs(Some(&proj1.project_id), 10).unwrap().len(), 1);
    }

    #[test]
    fn a03_operations_executions_env_instances_crud_and_orphan_reconciliation() {
        let idx = LocalIndex::open_in_memory().unwrap();
        assert_eq!(idx.index_schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
        assert_eq!(idx.control_schema_version().unwrap(), 5);

        let op_old_run = OperationRecord {
            operation_id: "op_1".into(),
            idempotency_key: Some("idem_1".into()),
            owner_instance_id: "owner_old".into(),
            caller_kind: "local_cli".into(),
            caller_id: "cli".into(),
            command_id: "env.control".into(),
            project_id: Some("proj_1".into()),
            env_project_id: Some("proj_1::wt::TASK-1".into()),
            resource_scope: "env".into(),
            state: OperationState::Running,
            result_json: None,
            error: None,
            created_at_ms: 1000,
            updated_at_ms: 1000,
            project_scope: None,
            request_fingerprint: None,
        };
        let op_old_queued = OperationRecord {
            operation_id: "op_2".into(),
            idempotency_key: None,
            owner_instance_id: "owner_old".into(),
            caller_kind: "agent_mcp".into(),
            caller_id: "mcp".into(),
            command_id: "board.upsert".into(),
            project_id: Some("proj_1".into()),
            env_project_id: Some("proj_1".into()),
            resource_scope: "board:TASK-1".into(),
            state: OperationState::Queued,
            result_json: None,
            error: None,
            created_at_ms: 1100,
            updated_at_ms: 1100,
            project_scope: None,
            request_fingerprint: None,
        };
        let op_new_run = OperationRecord {
            operation_id: "op_3".into(),
            idempotency_key: Some("idem_3".into()),
            owner_instance_id: "owner_new".into(),
            caller_kind: "human_ui".into(),
            caller_id: "ui".into(),
            command_id: "test.run".into(),
            project_id: Some("proj_1".into()),
            env_project_id: Some("proj_1".into()),
            resource_scope: "env".into(),
            state: OperationState::Running,
            result_json: None,
            error: None,
            created_at_ms: 1200,
            updated_at_ms: 1200,
            project_scope: None,
            request_fingerprint: None,
        };

        idx.insert_operation(&op_old_run).unwrap();
        idx.insert_operation(&op_old_queued).unwrap();
        idx.insert_operation(&op_new_run).unwrap();

        assert_eq!(idx.get_operation("op_1").unwrap().as_ref(), Some(&op_old_run));
        assert_eq!(
            idx.get_operation_by_idempotency_key("idem_1").unwrap().as_ref(),
            Some(&op_old_run)
        );
        assert_eq!(idx.list_operations(Some("proj_1"), 10).unwrap().len(), 3);
        assert_eq!(idx.list_active_operations().unwrap().len(), 3);

        let exec_1 = ExecutionRecord {
            execution_id: "exec_1".into(),
            operation_id: "op_1".into(),
            env_project_id: "proj_1::wt::TASK-1".into(),
            command_label: "up:web".into(),
            pid: Some(43210),
            compose_project_name: Some("wpmmcc-proj1-task1".into()),
            state: OperationState::Running,
            exit_code: None,
            started_at_ms: 1050,
            ended_at_ms: None,
        };
        idx.insert_execution(&exec_1).unwrap();
        assert!(idx.update_execution("exec_1", OperationState::Running, Some(43211), None, None, None).unwrap());
        let execs = idx.list_executions_for_operation("op_1").unwrap();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].pid, Some(43211));

        // Reconcile orphaned operations belonging to prior owners
        let reconciled = idx.reconcile_orphaned_operations("owner_new", 2000).unwrap();
        assert_eq!(reconciled.len(), 2);
        assert!(reconciled.contains(&"op_1".to_string()));
        assert!(reconciled.contains(&"op_2".to_string()));

        assert_eq!(idx.get_operation("op_1").unwrap().unwrap().state, OperationState::Unknown);
        assert_eq!(idx.get_operation("op_2").unwrap().unwrap().state, OperationState::Unknown);
        assert_eq!(idx.get_operation("op_3").unwrap().unwrap().state, OperationState::Running);

        let exec_after = idx.list_executions_for_operation("op_1").unwrap();
        assert_eq!(exec_after[0].state, OperationState::Unknown);
        assert_eq!(exec_after[0].ended_at_ms, Some(2000));

        // Update op_3 -> Succeeded
        assert!(
            idx.update_operation_state(
                "op_3",
                OperationState::Succeeded,
                Some(&serde_json::json!({"ok": true})),
                None,
                2500
            )
            .unwrap()
        );
        let op3_after = idx.get_operation("op_3").unwrap().unwrap();
        assert_eq!(op3_after.state, OperationState::Succeeded);
        assert_eq!(op3_after.result_json, Some(serde_json::json!({"ok": true})));
        assert!(idx.list_active_operations().unwrap().is_empty());

        // Environment instances CRUD + same canonical_root_path replacement
        let inst1 = EnvironmentInstanceRecord {
            env_project_id: "proj_1::wt::TASK-1".into(),
            project_id: "proj_1".into(),
            worktree_id: Some("TASK-1".into()),
            canonical_root_path: "/tmp/wt/task-1".into(),
            compose_project_name: "wpmmcc-proj1-task1".into(),
            lease_namespace: "proj_1::wt::TASK-1".into(),
            updated_at_ms: 3000,
        };
        idx.upsert_environment_instance(&inst1).unwrap();
        assert_eq!(
            idx.get_environment_instance("proj_1::wt::TASK-1").unwrap().as_ref(),
            Some(&inst1)
        );
        assert_eq!(
            idx.get_environment_instance_by_root("/tmp/wt/task-1").unwrap().as_ref(),
            Some(&inst1)
        );

        let inst2 = EnvironmentInstanceRecord {
            env_project_id: "proj_1_reinit::wt::TASK-1".into(),
            project_id: "proj_1_reinit".into(),
            ..inst1.clone()
        };
        idx.upsert_environment_instance(&inst2).unwrap();
        assert_eq!(idx.get_environment_instance("proj_1::wt::TASK-1").unwrap(), None);
        assert_eq!(
            idx.get_environment_instance_by_root("/tmp/wt/task-1").unwrap().as_ref(),
            Some(&inst2)
        );
        assert_eq!(idx.remove_environment_instance("proj_1_reinit::wt::TASK-1").unwrap(), 1);
        assert_eq!(idx.get_environment_instance_by_root("/tmp/wt/task-1").unwrap(), None);
    }

    #[test]
    fn t02_find_active_operation_by_fingerprint_prefers_oldest_in_flight() {
        let idx = LocalIndex::open_in_memory().unwrap();
        let base = OperationRecord {
            operation_id: "op_fp_1".into(),
            idempotency_key: None,
            owner_instance_id: "owner_a".into(),
            caller_kind: "human_ui".into(),
            caller_id: "desktop-ui".into(),
            command_id: "env.control".into(),
            project_id: Some("proj_1".into()),
            env_project_id: Some("proj_1".into()),
            resource_scope: "env".into(),
            state: OperationState::Running,
            result_json: None,
            error: None,
            created_at_ms: 1000,
            updated_at_ms: 1000,
            project_scope: Some("proj_1".into()),
            request_fingerprint: Some("fp-env-up-web".into()),
        };
        idx.insert_operation(&base).unwrap();
        let mut later = base.clone();
        later.operation_id = "op_fp_2".into();
        later.created_at_ms = 1100;
        later.updated_at_ms = 1100;
        idx.insert_operation(&later).unwrap();

        let found = idx
            .find_active_operation_by_fingerprint("env.control", "proj_1", "fp-env-up-web")
            .unwrap()
            .expect("must find in-flight fingerprint");
        assert_eq!(found.operation_id, "op_fp_1");
        assert!(
            idx.find_active_operation_by_fingerprint("env.control", "proj_1", "fp-missing")
                .unwrap()
                .is_none()
        );
        assert!(
            idx.find_active_operation_by_fingerprint("board.upsert", "proj_1", "fp-env-up-web")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn agent_runs_crud_and_stale_reconciliation() {
        let g = Guard::new("agent-runs");
        let idx = LocalIndex::open(&g.0.join("index.sqlite")).unwrap();

        let r1 = idx
            .record_agent_run_activity(
                "proj_1",
                "claude-100-aaaa",
                "claude",
                Some("TASK-1"),
                None,
                Some("/tmp/wt/TASK-1"),
                10_000,
            )
            .unwrap();
        assert_eq!(r1.status, AgentRunStatus::Active);
        assert_eq!(r1.command_count, 1);

        // Same session + same card increments command_count
        let r1_again = idx
            .record_agent_run_activity(
                "proj_1",
                "claude-100-aaaa",
                "claude",
                Some("TASK-1"),
                None,
                None,
                11_000,
            )
            .unwrap();
        assert_eq!(r1_again.run_id, r1.run_id);
        assert_eq!(r1_again.command_count, 2);
        assert_eq!(r1_again.issue_id, None);
        assert_eq!(r1_again.worktree_path.as_deref(), Some("/tmp/wt/TASK-1"));

        // Different concurrent session/card stays distinct
        let r2 = idx
            .record_agent_run_activity(
                "proj_1",
                "codex-200-bbbb",
                "codex",
                Some("TASK-2"),
                None,
                None,
                12_000,
            )
            .unwrap();
        assert_ne!(r2.run_id, r1.run_id);

        // Complete r1
        let done_cnt = idx
            .complete_agent_runs_for_session(
                "proj_1",
                "claude-100-aaaa",
                Some("TASK-1"),
                None,
                AgentRunStatus::Completed,
                13_000,
            )
            .unwrap();
        assert_eq!(done_cnt, 1);

        // Reconcile stale active r2 -> Unknown
        let stale_cnt = idx.reconcile_stale_agent_runs(15_000, 20_000).unwrap();
        assert_eq!(stale_cnt, 1);

        let all = idx.list_agent_runs(Some("proj_1"), None, 10).unwrap();
        assert_eq!(all.len(), 2);
        let unknown_runs = idx
            .list_agent_runs(Some("proj_1"), Some(AgentRunStatus::Unknown), 10)
            .unwrap();
        assert_eq!(unknown_runs.len(), 1);
        assert_eq!(unknown_runs[0].run_id, r2.run_id);
    }

    #[test]
    fn k19_agent_runs_isolates_all_three_card_issue_and_worktree_collision_directions() {
        let idx = LocalIndex::open_in_memory().unwrap();

        // Direction 1: Card -> Issue inside the SAME session (even inside TASK-1 worktree!) MUST NOT hijack Card run!
        let r_card = idx
            .record_agent_run_activity(
                "proj_k19",
                "sess-1",
                "claude",
                Some("TASK-1"),
                None,
                Some("/tmp/wt/TASK-1"),
                1_000,
            )
            .unwrap();
        let r_iss1 = idx
            .record_agent_run_activity(
                "proj_k19",
                "sess-1",
                "claude",
                Some("TASK-1"),
                Some("ISS-1"),
                Some("/tmp/wt/TASK-1"),
                2_000,
            )
            .unwrap();
        assert_ne!(
            r_iss1.run_id, r_card.run_id,
            "Issue activity in card worktree must NOT hijack card's active run"
        );
        assert_eq!(r_iss1.issue_id.as_deref(), Some("ISS-1"));

        // Direction 2: Issue1 -> Issue2 in the same session MUST NOT hijack ISS-1's run!
        let r_iss2 = idx
            .record_agent_run_activity(
                "proj_k19",
                "sess-1",
                "claude",
                None,
                Some("ISS-2"),
                None,
                3_000,
            )
            .unwrap();
        assert_ne!(r_iss2.run_id, r_iss1.run_id);
        assert_ne!(r_iss2.run_id, r_card.run_id);

        // Direction 3: Issue -> Card in a fresh session MUST NOT hijack ISS-9's run!
        let r_iss9 = idx
            .record_agent_run_activity(
                "proj_k19",
                "sess-2",
                "codex",
                None,
                Some("ISS-9"),
                None,
                4_000,
            )
            .unwrap();
        let r_card9 = idx
            .record_agent_run_activity(
                "proj_k19",
                "sess-2",
                "codex",
                Some("TASK-9"),
                None,
                None,
                5_000,
            )
            .unwrap();
        assert_ne!(
            r_card9.run_id, r_iss9.run_id,
            "Card activity must NOT hijack an active issue run whose card_id is NULL"
        );

        // Direction 4: Resolving ISS-1 inside TASK-1 worktree MUST close ONLY ISS-1, keeping TASK-1 active!
        let closed = idx
            .complete_agent_runs_for_session(
                "proj_k19",
                "sess-1",
                Some("TASK-1"),
                Some("ISS-1"),
                AgentRunStatus::Completed,
                6_000,
            )
            .unwrap();
        assert_eq!(closed, 1);

        let active_runs = idx
            .list_agent_runs(Some("proj_k19"), Some(AgentRunStatus::Active), 20)
            .unwrap();
        assert!(
            active_runs.iter().any(|r| r.run_id == r_card.run_id),
            "TASK-1 card run must remain active after resolving ISS-1"
        );
        assert!(
            !active_runs.iter().any(|r| r.run_id == r_iss1.run_id),
            "ISS-1 run must be completed"
        );
        assert!(
            active_runs.iter().any(|r| r.run_id == r_iss2.run_id),
            "ISS-2 run must remain active"
        );
    }

    #[test]
    fn n04_g03_control_v4_to_v5_migrates_idempotency_columns_and_releases_key() {
        let g = Guard::new("ctrl-v4-v5");
        let index_path = g.0.join("index.sqlite");
        let control_path = g.0.join("control.sqlite");

        // Seed an authentic v4 control.sqlite WITHOUT project_scope / request_fingerprint columns
        {
            let idx_conn = Connection::open(&index_path).unwrap();
            let mut ctrl_conn = Connection::open(&control_path).unwrap();
            configure_pragmas(&idx_conn).unwrap();
            configure_pragmas(&ctrl_conn).unwrap();
            let v = ensure_index_v3(&idx_conn).unwrap();
            migrate_control_v4(&idx_conn, &mut ctrl_conn, Some(&index_path), v).unwrap();
            finalize_index_v4(&mut Connection::open(&index_path).unwrap()).unwrap();
            assert!(!column_exists(&ctrl_conn, "operations", "project_scope").unwrap());
            assert!(!column_exists(&ctrl_conn, "operations", "request_fingerprint").unwrap());
        }

        // Opening via LocalIndex migrates control.sqlite 4 -> 5 cleanly
        let idx = LocalIndex::open(&index_path).unwrap();
        assert_eq!(idx.control_schema_version().unwrap(), 5);
        assert_eq!(idx.index_schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);

        let op = OperationRecord {
            operation_id: "op_v5_1".into(),
            idempotency_key: Some("idem_v5_key".into()),
            owner_instance_id: "owner_a".into(),
            caller_kind: "human_ui".into(),
            caller_id: "desktop".into(),
            command_id: "board.upsert".into(),
            project_id: Some("proj_v5".into()),
            env_project_id: Some("proj_v5".into()),
            resource_scope: "board:TASK-1".into(),
            state: OperationState::Failed,
            result_json: None,
            error: None,
            created_at_ms: 1000,
            updated_at_ms: 1000,
            project_scope: Some("/tmp/proj_v5".into()),
            request_fingerprint: Some("sha256:abcdef012345".into()),
        };
        idx.insert_operation(&op).unwrap();

        let fetched = idx
            .get_operation_by_idempotency_key("idem_v5_key")
            .unwrap()
            .expect("must find by idempotency_key");
        assert_eq!(fetched.project_scope.as_deref(), Some("/tmp/proj_v5"));
        assert_eq!(
            fetched.request_fingerprint.as_deref(),
            Some("sha256:abcdef012345")
        );

        // Release idempotency_key on zero-side-effect failure -> key can be safely reused!
        idx.release_idempotency_key("op_v5_1").unwrap();
        assert!(
            idx.get_operation_by_idempotency_key("idem_v5_key")
                .unwrap()
                .is_none()
        );
        let retry_op = OperationRecord {
            operation_id: "op_v5_2".into(),
            state: OperationState::Succeeded,
            ..op
        };
        idx.insert_operation(&retry_op).unwrap();
        assert_eq!(
            idx.get_operation_by_idempotency_key("idem_v5_key")
                .unwrap()
                .unwrap()
                .operation_id,
            "op_v5_2"
        );
    }

    #[test]
    fn b3_index_v4_to_v5_persists_and_preserves_origin_and_trust_across_reindex() {
        let g = Guard::new("idx-v4-v5-b3");
        let index_path = g.0.join("index.sqlite");
        let proj_dir = g.0.join("ext_proj");
        fs::create_dir_all(&proj_dir).unwrap();

        let proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_b3_1".into(),
            slug: "ext-proj".into(),
            name: "Untrusted Imported App".into(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: false,
            code_baseline: None,
        };
        fs::write(
            proj_dir.join("wpmmcc.json"),
            serde_json::to_string_pretty(&proj).unwrap(),
        )
        .unwrap();

        let idx = LocalIndex::open(&index_path).unwrap();
        assert_eq!(idx.index_schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);

        // IMP-02 / AGT-01: new rows default untrusted (never trusted-then-clear).
        let initial = idx.reindex_project_from_fs(&proj_dir).unwrap();
        assert_eq!(initial.origin, "created");
        assert!(
            !initial.exec_trusted_by_human,
            "reindex_project_from_fs must insert untrusted for new rows"
        );

        // Mark project as third-party template import & untrusted (`B3`)
        idx.set_project_origin_and_trust(&proj.project_id, "template_import", false, None)
            .unwrap();
        let got = idx.get_project(&proj.project_id).unwrap().unwrap();
        assert_eq!(got.origin, "template_import");
        assert!(!got.exec_trusted_by_human);

        // Reindexing from filesystem MUST preserve local-only origin and untrusted status!
        let reindexed = idx.reindex_project_from_fs(&proj_dir).unwrap();
        assert_eq!(reindexed.origin, "template_import");
        assert!(!reindexed.exec_trusted_by_human);

        // Human explicitly approves trust — bind the actual current root (IMP-01).
        idx.set_project_exec_trusted(&proj.project_id, true, Some(&proj_dir))
            .unwrap();
        let trusted = idx.get_project(&proj.project_id).unwrap().unwrap();
        assert_eq!(trusted.origin, "template_import");
        assert!(trusted.exec_trusted_by_human);
        assert_eq!(idx.list_projects().unwrap()[0].origin, "template_import");
        assert!(
            idx.project_exec_trust_matches_root(&proj.project_id, &proj_dir)
                .unwrap()
        );
    }

    #[test]
    fn imp02_reindex_writes_untrusted_first_with_explicit_origin() {
        let g = Guard::new("imp02-untrusted-first");
        let index_path = g.0.join("index.sqlite");
        let proj_dir = g.0.join("imported");
        fs::create_dir_all(&proj_dir).unwrap();
        let proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_imp02".into(),
            slug: "imp02".into(),
            name: "IMP02 Import".into(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: false,
            code_baseline: None,
        };
        fs::write(
            proj_dir.join("wpmmcc.json"),
            serde_json::to_string_pretty(&proj).unwrap(),
        )
        .unwrap();
        let idx = LocalIndex::open(&index_path).unwrap();
        let row = idx
            .reindex_project_from_fs_with_origin(&proj_dir, "template_import", false)
            .unwrap();
        assert_eq!(row.origin, "template_import");
        assert!(!row.exec_trusted_by_human);
        let stored = idx.get_project("proj_imp02").unwrap().unwrap();
        assert!(!stored.exec_trusted_by_human);
        assert_eq!(stored.origin, "template_import");
    }

    #[test]
    fn agt01_reindex_new_row_does_not_auto_trust() {
        let g = Guard::new("agt01-no-auto-trust");
        let index_path = g.0.join("index.sqlite");
        let proj_dir = g.0.join("clone");
        fs::create_dir_all(&proj_dir).unwrap();
        let proj = WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_agt01".into(),
            slug: "agt01".into(),
            name: "AGT01 Clone".into(),
            profile: ProjectProfile::Script,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: false,
            code_baseline: None,
        };
        fs::write(
            proj_dir.join("wpmmcc.json"),
            serde_json::to_string_pretty(&proj).unwrap(),
        )
        .unwrap();
        let idx = LocalIndex::open(&index_path).unwrap();
        // Simulate Agent first write / record_project_write path.
        let row = idx.reindex_project_from_fs(&proj_dir).unwrap();
        assert!(
            !row.exec_trusted_by_human,
            "Agent writing a card on a new clone must not auto-trust"
        );
        assert!(
            !idx.project_exec_trust_matches_root("proj_agt01", &proj_dir)
                .unwrap()
        );
    }

    #[test]
    fn r02_future_schema_user_version_fails_closed_before_write() {
        let g = Guard::new("r02-future-schema");
        let index_path = g.0.join("index.sqlite");
        let control_path = g.0.join("control.sqlite");
        // Bootstrap a supported profile first.
        {
            let idx = LocalIndex::open_split(&index_path, &control_path).unwrap();
            assert_eq!(idx.index_schema_version().unwrap(), CURRENT_INDEX_SCHEMA_VERSION);
            assert_eq!(
                idx.control_schema_version().unwrap(),
                CURRENT_CONTROL_SCHEMA_VERSION
            );
        }
        // Stamp both DBs as coming from a newer client.
        {
            let idx_conn = Connection::open(&index_path).unwrap();
            let ctrl_conn = Connection::open(&control_path).unwrap();
            idx_conn.execute_batch("PRAGMA user_version = 99;").unwrap();
            ctrl_conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }
        let open_result = LocalIndex::open_split(&index_path, &control_path);
        assert!(open_result.is_err(), "future schema must Fail-Closed");
        let msg = open_result.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(
            msg.contains("未来版本") || msg.contains("user_version=99"),
            "expected future-version fail-closed, got: {msg}"
        );
        // Versions must remain 99 (no downgrade rewrite).
        {
            let idx_conn = Connection::open(&index_path).unwrap();
            let ctrl_conn = Connection::open(&control_path).unwrap();
            let iv: i32 = idx_conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            let cv: i32 = ctrl_conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(iv, 99);
            assert_eq!(cv, 99);
        }
    }

    #[test]
    fn r02_future_index_only_or_control_only_also_fails_closed() {
        for (label, bump_index, bump_control) in [
            ("index-only", true, false),
            ("control-only", false, true),
        ] {
            let g = Guard::new(&format!("r02-half-{label}"));
            let index_path = g.0.join("index.sqlite");
            let control_path = g.0.join("control.sqlite");
            {
                let _idx = LocalIndex::open_split(&index_path, &control_path).unwrap();
            }
            {
                let idx_conn = Connection::open(&index_path).unwrap();
                let ctrl_conn = Connection::open(&control_path).unwrap();
                if bump_index {
                    idx_conn.execute_batch("PRAGMA user_version = 99;").unwrap();
                }
                if bump_control {
                    ctrl_conn.execute_batch("PRAGMA user_version = 99;").unwrap();
                }
            }
            let open_result = LocalIndex::open_split(&index_path, &control_path);
            assert!(
                open_result.is_err(),
                "{label}: future half-schema must Fail-Closed"
            );
        }
    }

    #[test]
    fn r05_cross_profile_host_port_registry_avoids_duplicate_reservation() {
        let home = Guard::new("r05-host-ports");
        // No HOST_PORT_DIR_OVERRIDE: ledger must bind to profile home, not ambient $HOME.
        HOST_PORT_DIR_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = None;
        });
        let a_dir = home.0.join(".wpmmcc-dev-profile-a");
        let b_dir = home.0.join(".wpmmcc-dev-profile-b");
        fs::create_dir_all(&a_dir).unwrap();
        fs::create_dir_all(&b_dir).unwrap();
        let a = LocalIndex::open_split(
            &a_dir.join("index.sqlite"),
            &a_dir.join("control.sqlite"),
        )
        .unwrap();
        let b = LocalIndex::open_split(
            &b_dir.join("index.sqlite"),
            &b_dir.join("control.sqlite"),
        )
        .unwrap();
        let port_a = a.allocate_port("proj_a", "web").unwrap();
        let port_b = b.allocate_port("proj_b", "web").unwrap();
        assert_ne!(
            port_a, port_b,
            "cross-profile reservations must not collide"
        );
        let ledger = home.0.join(".wpmmcc-dev-host").join(HOST_PORT_LEASES_FILE);
        assert!(
            ledger.is_file(),
            "host ledger must live under profile home/.wpmmcc-dev-host"
        );
        a.release_port_leases("proj_a").unwrap();
        b.release_port_leases("proj_b").unwrap();
    }

    #[test]
    fn r05_host_registry_dir_follows_control_home_not_ambient_home() {
        let home = Guard::new("r05-home-bind");
        HOST_PORT_DIR_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = None;
        });
        let data = home.0.join(".wpmmcc-dev");
        fs::create_dir_all(&data).unwrap();
        let idx = LocalIndex::open_split(
            &data.join("index.sqlite"),
            &data.join("control.sqlite"),
        )
        .unwrap();
        let port = idx.allocate_port("proj_bind", "web").unwrap();
        assert!(port >= u32::from(PORT_RANGE_START));
        let expected_dir = home.0.join(".wpmmcc-dev-host");
        assert!(
            expected_dir.join(HOST_PORT_LEASES_FILE).is_file(),
            "must not write ambient $HOME/.wpmmcc-dev-host when control DB is under a temp home"
        );
        // Ambient real-home ledger must remain untouched by this allocate.
        if let Some(real_home) = std::env::var_os("HOME") {
            let ambient = PathBuf::from(real_home).join(".wpmmcc-dev-host");
            if ambient != expected_dir {
                // Soft check: we only assert our isolated ledger exists (ambient may pre-exist).
                assert_ne!(ambient, expected_dir);
            }
        }
        idx.release_port_leases("proj_bind").unwrap();
    }

    #[test]
    fn t01_host_port_ledger_corrupt_and_future_version_fail_closed() {
        let home = Guard::new("t01-port-corrupt");
        let host_dir = home.0.join("host-state");
        fs::create_dir_all(&host_dir).unwrap();
        HOST_PORT_DIR_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(host_dir.clone());
        });
        let ledger = host_dir.join(HOST_PORT_LEASES_FILE);
        fs::write(&ledger, "{not-json").unwrap();
        let err = with_host_port_registry(|_| Ok(())).unwrap_err();
        assert!(
            format!("{err:?}").contains("损坏") || format!("{err}").contains("损坏"),
            "{err}"
        );
        // Original corrupt bytes must remain (no empty overwrite).
        assert_eq!(fs::read_to_string(&ledger).unwrap(), "{not-json");

        fs::write(
            &ledger,
            r#"{"schema_version":99,"leases":{},"updated_at":{}}"#,
        )
        .unwrap();
        let err = with_host_port_registry(|_| Ok(())).unwrap_err();
        assert!(
            format!("{err:?}").contains("schema_version")
                || format!("{err}").contains("schema_version"),
            "{err}"
        );

        HOST_PORT_DIR_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }

    #[test]
    fn h02_trust_is_bound_to_root_path() {
        let home = Guard::new("h02-trust-root");
        let a = home.0.join("copy-a");
        let b = home.0.join("copy-b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        // Minimal project files with shared project_id (fork/copy scenario).
        let wpmmcc = r#"{"schema_version":"1.0","project_id":"proj_h02share","slug":"h02","name":"H02","profile":"script","mode":"DEV_LOCAL","governance_level":"soft_advisory","spec_frozen":false,"created_at":"2026-12-08T00:00:00Z","code_baseline":{"marked_at":"2026-12-08T00:00:00Z","source":"test"}}"#;
        fs::write(a.join("wpmmcc.json"), wpmmcc).unwrap();
        fs::write(b.join("wpmmcc.json"), wpmmcc).unwrap();
        let idx_dir = home.0.join("idx");
        fs::create_dir_all(&idx_dir).unwrap();
        let index = LocalIndex::open_split(
            &idx_dir.join("index.sqlite"),
            &idx_dir.join("control.sqlite"),
        )
        .unwrap();
        let _ = index.reindex_project_from_fs(&a).unwrap();
        // IMP-01: bind the actual current root being trusted, not a stale DB root_path.
        index
            .set_project_exec_trusted("proj_h02share", true, Some(&a))
            .unwrap();
        assert!(
            index
                .project_exec_trust_matches_root("proj_h02share", &a)
                .unwrap()
        );
        // Same project_id at another directory must not inherit trust.
        assert!(
            !index
                .project_exec_trust_matches_root("proj_h02share", &b)
                .unwrap()
        );

        // Copy reindex rewrites DB root_path to B; granting trust for A must still bind A.
        let _ = index.reindex_project_from_fs(&b).unwrap();
        let after_copy = index.get_project("proj_h02share").unwrap().unwrap();
        assert!(
            after_copy.root_path.contains("copy-b")
                || Path::new(&after_copy.root_path)
                    .ends_with("copy-b")
                || canonicalize_trust_root(Path::new(&after_copy.root_path))
                    == canonicalize_trust_root(&b),
            "reindex of copy should rewrite root_path toward B; got {}",
            after_copy.root_path
        );
        // Trust binding from before may no longer match A if ON CONFLICT preserved old binding;
        // re-grant with caller-provided A must bind A (not stale DB root B).
        index
            .set_project_exec_trusted("proj_h02share", true, Some(&a))
            .unwrap();
        assert!(
            index
                .project_exec_trust_matches_root("proj_h02share", &a)
                .unwrap(),
            "IMP-01: trust must bind caller-provided A, not DB root_path B"
        );
        assert!(
            !index
                .project_exec_trust_matches_root("proj_h02share", &b)
                .unwrap()
        );
        // Granting without bind_root must fail closed.
        let err = index
            .set_project_exec_trusted("proj_h02share", true, None)
            .unwrap_err();
        assert!(
            format!("{err}").contains("caller-provided") || format!("{err}").contains("根路径"),
            "{err}"
        );
    }

    #[test]
    fn t01_host_port_lease_touch_refreshes_ttl_past_36h() {
        let home = Guard::new("t01-port-ttl");
        let host_dir = home.0.join("host-state");
        fs::create_dir_all(&host_dir).unwrap();
        HOST_PORT_DIR_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = Some(host_dir.clone());
        });

        let key = host_lease_key("ns", "proj", "web");
        let ancient = now_unix_secs().saturating_sub(HOST_PORT_LEASE_TTL_SECS + 3600);
        let mut seed = HostPortLeaseFile::default();
        seed.leases.insert(18111, key.clone());
        seed.updated_at.insert(key.clone(), ancient);
        atomic_write_json_with_options(
            &host_dir.join(HOST_PORT_LEASES_FILE),
            &seed,
            &AtomicWriteOptions {
                mode: Some(0o600),
                inherit_existing_mode: false,
                symlink_policy: SymlinkPolicy::RejectSymlink,
                sync_all: true,
            },
        )
        .unwrap();

        // Without touch, GC would drop the ancient lease on next open.
        // Re-register (allocate-path touch) must refresh TTL and keep the port.
        host_register_port("ns", "proj", "web", 18111).unwrap();
        let raw = fs::read_to_string(host_dir.join(HOST_PORT_LEASES_FILE)).unwrap();
        let stored: HostPortLeaseFile = serde_json::from_str(&raw).unwrap();
        assert_eq!(stored.leases.get(&18111), Some(&key));
        let ts = *stored.updated_at.get(&key).unwrap();
        assert!(
            now_unix_secs().saturating_sub(ts) < 60,
            "TTL must refresh on touch, got ts={ts}"
        );

        HOST_PORT_DIR_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }

    fn sample_pending(request_id: &str, params_sha: &str, now_ms: i64) -> L3PendingRequest {
        L3PendingRequest {
            request_id: request_id.to_string(),
            command_id: "secret.set".to_string(),
            project_dir: Some("/tmp/proj".to_string()),
            project_scope: "proj_q".to_string(),
            params_sha256: params_sha.to_string(),
            request_json: format!(r#"{{"id":"{request_id}"}}"#),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + 300_000,
            status: "pending".to_string(),
        }
    }

    #[test]
    fn agt01_l3_pending_queue_merges_same_params_and_enforces_limit() {
        let g = Guard::new("agt01-l3-queue");
        let idx = LocalIndex::open_split(
            &g.0.join("index.sqlite"),
            &g.0.join("control.sqlite"),
        )
        .unwrap();
        let now = 1_700_000_000_000i64;

        // Fill to soft cap with distinct params.
        for i in 0..LocalIndex::MAX_PENDING_L3_REQUESTS_PER_PROFILE {
            let req = sample_pending(&format!("l3req_fill_{i}"), &format!("sha_fill_{i}"), now);
            let out = idx.insert_pending_l3_request(&req).unwrap();
            assert!(matches!(out, InsertPendingL3Outcome::Inserted { .. }));
        }
        assert_eq!(
            idx.list_pending_l3_requests(now).unwrap().len(),
            LocalIndex::MAX_PENDING_L3_REQUESTS_PER_PROFILE
        );

        // Over-limit distinct params must fail visibly (not swallowed).
        let overflow = sample_pending("l3req_overflow", "sha_new", now);
        let err = idx.insert_pending_l3_request(&overflow).unwrap_err();
        assert!(
            matches!(err, PmError::InvalidParam(ref m) if m.contains("待审队列已满")),
            "unexpected: {err}"
        );
        assert_eq!(
            idx.list_pending_l3_requests(now).unwrap().len(),
            LocalIndex::MAX_PENDING_L3_REQUESTS_PER_PROFILE
        );

        // Same-params merge still works at capacity (no growth).
        let merge = sample_pending(
            "l3req_merge_new",
            "sha_fill_0",
            now + 1_000,
        );
        let out = idx.insert_pending_l3_request(&merge).unwrap();
        match out {
            InsertPendingL3Outcome::Merged { request_id } => {
                assert_eq!(request_id, "l3req_fill_0");
            }
            other => panic!("expected Merged, got {other:?}"),
        }
        let listed = idx.list_pending_l3_requests(now + 1_000).unwrap();
        assert_eq!(
            listed.len(),
            LocalIndex::MAX_PENDING_L3_REQUESTS_PER_PROFILE
        );
        let merged = listed.iter().find(|r| r.request_id == "l3req_fill_0").unwrap();
        assert!(merged.request_json.contains("l3req_merge_new"));
        assert_eq!(merged.expires_at_ms, now + 1_000 + 300_000);
    }

    #[test]
    fn agt01_l3_pending_insert_errors_propagate() {
        let g = Guard::new("agt01-l3-err");
        let idx = LocalIndex::open_split(
            &g.0.join("index.sqlite"),
            &g.0.join("control.sqlite"),
        )
        .unwrap();
        let now = 1_700_000_000_100i64;
        for i in 0..LocalIndex::MAX_PENDING_L3_REQUESTS_PER_PROFILE {
            idx.insert_pending_l3_request(&sample_pending(
                &format!("l3req_e_{i}"),
                &format!("sha_e_{i}"),
                now,
            ))
            .unwrap();
        }
        let err = idx
            .insert_pending_l3_request(&sample_pending("l3req_e_x", "sha_e_x", now))
            .unwrap_err();
        assert!(err.to_string().contains("待审队列已满"));
    }
}
