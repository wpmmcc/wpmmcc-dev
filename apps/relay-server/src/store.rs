//! WAL SQLite persistence for relay mailboxes (leased + ACKed), project-namespaced resumable
//! chunked E2EE transfers, and durable usage metering outbox.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;
use wpmmcc_p2p_sync::e2ee::SealedEnvelope;

use crate::RelayError;

/// A mailbox envelope with its unique identifier for lease + explicit ACK delivery.
#[derive(Debug, Clone)]
pub struct LeasedMailboxItem {
    pub envelope_id: String,
    pub envelope: SealedEnvelope,
}

/// Transfer metadata + per-chunk BLAKE3 digests for digest-verified resumption.
#[derive(Debug, Clone, Default)]
pub struct TransferStatus {
    pub bundle_blake3: Option<String>,
    pub total_chunks: Option<u32>,
    pub chunk_size: Option<u32>,
    pub received_chunks: Vec<u32>,
    pub chunk_digests: BTreeMap<u32, String>,
}

/// Durable pending usage outbox record persisted before flushing to `cloud-api`.
#[derive(Debug, Clone)]
pub struct UsageOutboxRow {
    pub event_id: String,
    pub user_id: String,
    pub shared_project_id: String,
    pub bytes_used: u64,
    pub created_at_ms: i64,
    pub attempts: u32,
    pub last_error: Option<String>,
}

#[derive(Clone)]
pub struct RelayStore {
    conn: Arc<Mutex<Connection>>,
}

impl RelayStore {
    pub fn open(db_path: &Path) -> Result<Self, RelayError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|e| RelayError::Internal(e.to_string()))?;
        }
        let conn = Connection::open(db_path).map_err(|e| RelayError::Internal(e.to_string()))?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self, RelayError> {
        let conn = Connection::open_in_memory().map_err(|e| RelayError::Internal(e.to_string()))?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Persist a new E2EE envelope into the recipient's mailbox and return its unique `envelope_id`.
    pub fn push_envelope(
        &self,
        shared_project_id: &str,
        recipient_node_id: &str,
        env: &SealedEnvelope,
    ) -> Result<String, RelayError> {
        let raw = serde_json::to_string(env).map_err(|e| RelayError::Internal(e.to_string()))?;
        let now = Utc::now().to_rfc3339();
        let envelope_id = format!("env_{}", Uuid::new_v4().simple());
        let conn = self.conn.lock().expect("relay store lock");
        conn.execute(
            "INSERT INTO relay_mailboxes (envelope_id, shared_project_id, recipient_node_id, envelope_json, created_at, lease_until_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![envelope_id, shared_project_id, recipient_node_id, raw, now],
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(envelope_id)
    }

    /// Peek currently unleased (or lease-expired) envelopes WITHOUT modifying or deleting any rows.
    pub fn peek_available_envelopes(
        &self,
        shared_project_id: &str,
        recipient_node_id: &str,
        now_ms: i64,
    ) -> Result<Vec<LeasedMailboxItem>, RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        let mut stmt = conn
            .prepare(
                "SELECT id, envelope_id, envelope_json FROM relay_mailboxes
                 WHERE shared_project_id = ?1 AND recipient_node_id = ?2 AND lease_until_ms <= ?3
                 ORDER BY id ASC",
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![shared_project_id, recipient_node_id, now_ms], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| RelayError::Internal(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (id, eid_opt, raw) = row.map_err(|e| RelayError::Internal(e.to_string()))?;
            let envelope_id = eid_opt.unwrap_or_else(|| format!("env_legacy_{id}"));
            if let Ok(envelope) = serde_json::from_str::<SealedEnvelope>(&raw) {
                out.push(LeasedMailboxItem {
                    envelope_id,
                    envelope,
                });
            }
        }
        Ok(out)
    }

    /// Atomically acquire a visibility lease on the specified envelopes after quota reservation succeeds.
    pub fn lease_envelopes(
        &self,
        shared_project_id: &str,
        recipient_node_id: &str,
        envelope_ids: &[String],
        now_ms: i64,
        lease_duration_ms: i64,
    ) -> Result<usize, RelayError> {
        if envelope_ids.is_empty() {
            return Ok(0);
        }
        let lease_until = now_ms.saturating_add(lease_duration_ms.max(1));
        let mut conn = self.conn.lock().expect("relay store lock");
        let tx = conn
            .transaction()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let mut leased = 0usize;
        for eid in envelope_ids {
            let changed = tx
                .execute(
                    "UPDATE relay_mailboxes
                     SET lease_until_ms = ?1
                     WHERE envelope_id = ?2
                       AND shared_project_id = ?3
                       AND recipient_node_id = ?4
                       AND lease_until_ms <= ?5",
                    params![lease_until, eid, shared_project_id, recipient_node_id, now_ms],
                )
                .map_err(|e| RelayError::Internal(e.to_string()))?;
            leased += changed;
        }
        tx.commit()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(leased)
    }

    /// Permanently delete explicitly acknowledged envelopes belonging to `(shared_project_id, recipient_node_id)`.
    pub fn ack_envelopes(
        &self,
        shared_project_id: &str,
        recipient_node_id: &str,
        envelope_ids: &[String],
    ) -> Result<usize, RelayError> {
        if envelope_ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.lock().expect("relay store lock");
        let tx = conn
            .transaction()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let mut deleted = 0usize;
        for eid in envelope_ids {
            let changed = tx
                .execute(
                    "DELETE FROM relay_mailboxes
                     WHERE envelope_id = ?1
                       AND shared_project_id = ?2
                       AND recipient_node_id = ?3",
                    params![eid, shared_project_id, recipient_node_id],
                )
                .map_err(|e| RelayError::Internal(e.to_string()))?;
            deleted += changed;
        }
        tx.commit()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(deleted)
    }

    /// Legacy destructive drain retained only for internal compatibility; prefer `peek_available_envelopes` + `lease_envelopes` + `ack_envelopes`.
    pub fn drain_envelopes(
        &self,
        shared_project_id: &str,
        recipient_node_id: &str,
    ) -> Result<Vec<SealedEnvelope>, RelayError> {
        let now_ms = Utc::now().timestamp_millis();
        let items = self.peek_available_envelopes(shared_project_id, recipient_node_id, now_ms)?;
        let ids: Vec<String> = items.iter().map(|i| i.envelope_id.clone()).collect();
        self.ack_envelopes(shared_project_id, recipient_node_id, &ids)?;
        Ok(items.into_iter().map(|i| i.envelope).collect())
    }

    /// Register or validate project-namespaced transfer metadata, returning `409 Conflict` if
    /// `(shared_project_id, transfer_id)` already exists with a different owner, bundle digest, or chunk count.
    pub fn ensure_or_register_transfer(
        &self,
        shared_project_id: &str,
        transfer_id: &str,
        owner_user_id: &str,
        bundle_blake3: Option<&str>,
        total_chunks: Option<u32>,
        chunk_size: Option<u32>,
    ) -> Result<(), RelayError> {
        let b3 = bundle_blake3.map(str::trim).unwrap_or("");
        let tc = total_chunks.unwrap_or(0);
        let cs = chunk_size.unwrap_or(0);
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.conn.lock().expect("relay store lock");

        let existing: Option<(String, String, i64, i64)> = conn
            .query_row(
                "SELECT owner_user_id, bundle_blake3, total_chunks, chunk_size
                 FROM relay_transfers
                 WHERE shared_project_id = ?1 AND transfer_id = ?2",
                params![shared_project_id, transfer_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| RelayError::Internal(e.to_string()))?;

        if let Some((ex_owner, ex_b3, ex_tc, _ex_cs)) = existing {
            if !ex_owner.is_empty() && !owner_user_id.is_empty() && ex_owner != owner_user_id {
                return Err(RelayError::Conflict(format!(
                    "transfer_id `{transfer_id}` 属于其他上传者，禁止覆盖"
                )));
            }
            if !b3.is_empty() && !ex_b3.is_empty() && !ex_b3.eq_ignore_ascii_case(b3) {
                return Err(RelayError::Conflict(format!(
                    "transfer_id `{transfer_id}` 已绑定不同的 bundle_blake3 ({ex_b3} != {b3})"
                )));
            }
            if tc > 0 && ex_tc > 0 && ex_tc != i64::from(tc) {
                return Err(RelayError::Conflict(format!(
                    "transfer_id `{transfer_id}` 已绑定不同的分片总数 ({ex_tc} != {tc})"
                )));
            }
            if (ex_b3.is_empty() && !b3.is_empty()) || (ex_tc == 0 && tc > 0) {
                let new_b3 = if ex_b3.is_empty() { b3 } else { &ex_b3 };
                let new_tc = if ex_tc == 0 { i64::from(tc) } else { ex_tc };
                conn.execute(
                    "UPDATE relay_transfers
                     SET bundle_blake3 = ?1, total_chunks = ?2
                     WHERE shared_project_id = ?3 AND transfer_id = ?4",
                    params![new_b3, new_tc, shared_project_id, transfer_id],
                )
                .map_err(|e| RelayError::Internal(e.to_string()))?;
            }
            return Ok(());
        }

        if !b3.is_empty() || tc > 0 || !owner_user_id.is_empty() {
            conn.execute(
                "INSERT INTO relay_transfers (shared_project_id, transfer_id, owner_user_id, bundle_blake3, total_chunks, chunk_size, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    shared_project_id,
                    transfer_id,
                    owner_user_id,
                    b3,
                    i64::from(tc),
                    i64::from(cs),
                    now_ms
                ],
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        }
        Ok(())
    }

    /// Check whether `(shared_project_id, transfer_id, chunk_index)` already exists with a different digest.
    pub fn check_chunk_conflict(
        &self,
        shared_project_id: &str,
        transfer_id: &str,
        chunk_index: u32,
        chunk_blake3: &str,
    ) -> Result<(), RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        let existing: Option<String> = conn
            .query_row(
                "SELECT chunk_blake3 FROM relay_chunks
                 WHERE shared_project_id = ?1 AND transfer_id = ?2 AND chunk_index = ?3",
                params![shared_project_id, transfer_id, i64::from(chunk_index)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RelayError::Internal(e.to_string()))?;

        if let Some(ex_hash) = existing
            && !ex_hash.eq_ignore_ascii_case(chunk_blake3)
        {
            return Err(RelayError::Conflict(format!(
                "分片 {transfer_id}/{chunk_index} 已存在且摘要冲突 ({ex_hash} != {chunk_blake3})"
            )));
        }
        Ok(())
    }

    /// Persist a project-namespaced chunk, rejecting overwrites with a conflicting digest.
    pub fn put_chunk_owned(
        &self,
        transfer_id: &str,
        chunk_index: u32,
        shared_project_id: &str,
        owner_user_id: &str,
        chunk_blake3: &str,
        data: &[u8],
    ) -> Result<(), RelayError> {
        let now_ms = Utc::now().timestamp_millis();
        let conn = self.conn.lock().expect("relay store lock");
        let existing: Option<String> = conn
            .query_row(
                "SELECT chunk_blake3 FROM relay_chunks
                 WHERE shared_project_id = ?1 AND transfer_id = ?2 AND chunk_index = ?3",
                params![shared_project_id, transfer_id, i64::from(chunk_index)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        if let Some(ex_hash) = existing {
            if !ex_hash.eq_ignore_ascii_case(chunk_blake3) {
                return Err(RelayError::Conflict(format!(
                    "分片 {transfer_id}/{chunk_index} 已存在且摘要冲突"
                )));
            }
            return Ok(());
        }

        conn.execute(
            "INSERT INTO relay_chunks (shared_project_id, transfer_id, chunk_index, chunk_blake3, data, owner_user_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                shared_project_id,
                transfer_id,
                i64::from(chunk_index),
                chunk_blake3,
                data,
                owner_user_id,
                now_ms
            ],
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Backwards-compatible chunk insertion helper.
    pub fn put_chunk(
        &self,
        transfer_id: &str,
        chunk_index: u32,
        shared_project_id: &str,
        chunk_blake3: &str,
        data: &[u8],
    ) -> Result<(), RelayError> {
        self.put_chunk_owned(
            transfer_id,
            chunk_index,
            shared_project_id,
            "",
            chunk_blake3,
            data,
        )
    }

    pub fn list_chunk_indices(
        &self,
        transfer_id: &str,
        shared_project_id: &str,
    ) -> Result<Vec<u32>, RelayError> {
        Ok(self
            .get_transfer_status(transfer_id, shared_project_id)?
            .received_chunks)
    }

    /// Fetch project-namespaced transfer metadata, received chunk indices, and per-chunk BLAKE3 digests.
    pub fn get_transfer_status(
        &self,
        transfer_id: &str,
        shared_project_id: &str,
    ) -> Result<TransferStatus, RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        let meta: Option<(String, i64, i64)> = conn
            .query_row(
                "SELECT bundle_blake3, total_chunks, chunk_size
                 FROM relay_transfers
                 WHERE shared_project_id = ?1 AND transfer_id = ?2",
                params![shared_project_id, transfer_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| RelayError::Internal(e.to_string()))?;

        let mut stmt = conn
            .prepare(
                "SELECT chunk_index, chunk_blake3 FROM relay_chunks
                 WHERE shared_project_id = ?1 AND transfer_id = ?2
                 ORDER BY chunk_index ASC",
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![shared_project_id, transfer_id], |r| {
                Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?))
            })
            .map_err(|e| RelayError::Internal(e.to_string()))?;

        let mut received_chunks = Vec::new();
        let mut chunk_digests = BTreeMap::new();
        for row in rows {
            let (idx, hash) = row.map_err(|e| RelayError::Internal(e.to_string()))?;
            received_chunks.push(idx);
            chunk_digests.insert(idx, hash);
        }

        let (bundle_blake3, total_chunks, chunk_size) = match meta {
            Some((b3, tc, cs)) => (
                if b3.is_empty() { None } else { Some(b3) },
                if tc > 0 { Some(tc as u32) } else { None },
                if cs > 0 { Some(cs as u32) } else { None },
            ),
            None => (None, None, None),
        };

        Ok(TransferStatus {
            bundle_blake3,
            total_chunks,
            chunk_size,
            received_chunks,
            chunk_digests,
        })
    }

    pub fn get_chunk(
        &self,
        transfer_id: &str,
        chunk_index: u32,
        shared_project_id: &str,
    ) -> Result<Option<(Vec<u8>, String)>, RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        conn.query_row(
            "SELECT data, chunk_blake3 FROM relay_chunks
             WHERE shared_project_id = ?1 AND transfer_id = ?2 AND chunk_index = ?3",
            params![shared_project_id, transfer_id, i64::from(chunk_index)],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| RelayError::Internal(e.to_string()))
    }

    /// Atomically enforce per-ticket quota (`relay_ticket_usage`) AND cumulative user ceiling
    /// (`max(settled_bytes, cloud_synced_used_bytes) + unsettled_outbox + bytes <= issued_used_bytes + ticket_remaining`),
    /// then persist both the durable outbox event and per-ticket usage inside a single SQLite transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn charge_ticket_and_insert_outbox(
        &self,
        event_id: &str,
        ticket_id: &str,
        user_id: &str,
        shared_project_id: &str,
        bytes: u64,
        ticket_remaining: u64,
        issued_used_bytes: u64,
        ticket_expires_at: i64,
        now_ms: i64,
    ) -> Result<(), RelayError> {
        let mut conn = self.conn.lock().expect("relay store lock");
        let tx = conn
            .transaction()
            .map_err(|e| RelayError::Internal(e.to_string()))?;

        let ticket_used: u64 = if ticket_id.is_empty() {
            0
        } else {
            tx.query_row(
                "SELECT used_bytes FROM relay_ticket_usage WHERE ticket_id = ?1",
                params![ticket_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| RelayError::Internal(e.to_string()))?
            .map(|v| v.max(0) as u64)
            .unwrap_or(0)
        };
        if !ticket_id.is_empty() && ticket_used.saturating_add(bytes) > ticket_remaining {
            return Err(RelayError::QuotaExhausted(
                "本次中转流量超出当前 RelayTicket 允许的剩余配额".to_string(),
            ));
        }

        let (settled_bytes, cloud_synced_used_bytes): (u64, u64) = tx
            .query_row(
                "SELECT settled_bytes, cloud_synced_used_bytes FROM relay_user_ledger WHERE user_id = ?1",
                params![user_id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|e| RelayError::Internal(e.to_string()))?
            .map(|(s, c)| (s.max(0) as u64, c.max(0) as u64))
            .unwrap_or((0, 0));

        let unsettled: u64 = tx
            .query_row(
                "SELECT COALESCE(SUM(bytes_used), 0) FROM relay_usage_outbox WHERE user_id = ?1",
                params![user_id],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?
            .max(0) as u64;

        let baseline_used = settled_bytes
            .max(cloud_synced_used_bytes)
            .max(issued_used_bytes);
        let effective_used = baseline_used.saturating_add(unsettled);
        let ticket_ceiling = issued_used_bytes.saturating_add(ticket_remaining);
        if effective_used.saturating_add(bytes) > ticket_ceiling {
            return Err(RelayError::QuotaExhausted(
                "本次中转流量超出当前账号可用中转配额上限（含已结算与待结算用量）".to_string(),
            ));
        }

        // R-04: Seed/advance durable user ledger from signed `issued_used_bytes` inside the same
        // transaction so a fresh Relay DB cannot allow multi-ticket over-quota before OR after outbox flush.
        // Only advance `settled_bytes` when `unsettled == 0` so in-flight outbox rows are never double-folded.
        let initial_settled = if unsettled == 0 {
            settled_bytes.max(issued_used_bytes)
        } else {
            settled_bytes
        };
        let next_cloud_synced = cloud_synced_used_bytes.max(issued_used_bytes);
        if initial_settled > 0 || next_cloud_synced > 0 {
            tx.execute(
                "INSERT INTO relay_user_ledger (user_id, settled_bytes, cloud_synced_used_bytes, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(user_id) DO UPDATE SET
                   settled_bytes = MAX(relay_user_ledger.settled_bytes, excluded.settled_bytes),
                   cloud_synced_used_bytes = MAX(relay_user_ledger.cloud_synced_used_bytes, excluded.cloud_synced_used_bytes),
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    user_id,
                    initial_settled as i64,
                    next_cloud_synced as i64,
                    now_ms
                ],
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        }

        if bytes > 0 {
            tx.execute(
                "INSERT INTO relay_usage_outbox (event_id, user_id, shared_project_id, bytes_used, created_at_ms, attempts, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL)",
                params![
                    event_id,
                    user_id,
                    shared_project_id,
                    bytes as i64,
                    now_ms
                ],
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;

            if !ticket_id.is_empty() {
                tx.execute(
                    "INSERT INTO relay_ticket_usage (ticket_id, user_id, used_bytes, expires_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(ticket_id) DO UPDATE SET
                       used_bytes = relay_ticket_usage.used_bytes + excluded.used_bytes,
                       expires_at = MAX(relay_ticket_usage.expires_at, excluded.expires_at)",
                    params![ticket_id, user_id, bytes as i64, ticket_expires_at],
                )
                .map_err(|e| RelayError::Internal(e.to_string()))?;
            }
        }

        tx.commit()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Persist a durable metered usage record into SQLite outbox before forwarding data.
    pub fn insert_usage_outbox(
        &self,
        event_id: &str,
        user_id: &str,
        shared_project_id: &str,
        bytes_used: u64,
        created_at_ms: i64,
    ) -> Result<(), RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        conn.execute(
            "INSERT INTO relay_usage_outbox (event_id, user_id, shared_project_id, bytes_used, created_at_ms, attempts, last_error)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL)",
            params![
                event_id,
                user_id,
                shared_project_id,
                bytes_used as i64,
                created_at_ms
            ],
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Return sum of unsettled usage bytes in durable outbox for `user_id`.
    pub fn unsettled_outbox_bytes_for_user(&self, user_id: &str) -> Result<u64, RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        let sum: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(bytes_used), 0) FROM relay_usage_outbox WHERE user_id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(sum.max(0) as u64)
    }

    /// Read all pending durable outbox rows WITHOUT deleting them (for idempotent flush retries).
    pub fn peek_usage_outbox(&self) -> Result<Vec<UsageOutboxRow>, RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        let mut stmt = conn
            .prepare(
                "SELECT event_id, user_id, shared_project_id, bytes_used, created_at_ms, attempts, last_error
                 FROM relay_usage_outbox
                 ORDER BY created_at_ms ASC, event_id ASC",
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(UsageOutboxRow {
                    event_id: r.get(0)?,
                    user_id: r.get(1)?,
                    shared_project_id: r.get(2)?,
                    bytes_used: r.get::<_, i64>(3)?.max(0) as u64,
                    created_at_ms: r.get(4)?,
                    attempts: r.get::<_, i64>(5)?.max(0) as u32,
                    last_error: r.get(6)?,
                })
            })
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| RelayError::Internal(e.to_string()))?);
        }
        Ok(out)
    }

    /// Atomically fold flushed outbox rows into `relay_user_ledger.settled_bytes`, update
    /// `cloud_synced_used_bytes` from optional `cloud-api` response balances, and delete the flushed
    /// `event_id`s from `relay_usage_outbox`.
    pub fn settle_usage_outbox_events(
        &self,
        event_ids: &[String],
        cloud_user_used: &HashMap<String, u64>,
    ) -> Result<usize, RelayError> {
        if event_ids.is_empty() && cloud_user_used.is_empty() {
            return Ok(0);
        }
        let now_ms = Utc::now().timestamp_millis();
        let mut conn = self.conn.lock().expect("relay store lock");
        let tx = conn
            .transaction()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let mut deleted = 0usize;
        let mut flushed_by_user: HashMap<String, u64> = HashMap::new();
        for id in event_ids {
            let row_info: Option<(String, i64)> = tx
                .query_row(
                    "SELECT user_id, bytes_used FROM relay_usage_outbox WHERE event_id = ?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| RelayError::Internal(e.to_string()))?;
            if let Some((uid, bytes_used)) = row_info {
                let changed = tx
                    .execute(
                        "DELETE FROM relay_usage_outbox WHERE event_id = ?1",
                        params![id],
                    )
                    .map_err(|e| RelayError::Internal(e.to_string()))?;
                if changed == 1 {
                    deleted += 1;
                    let entry = flushed_by_user.entry(uid).or_insert(0);
                    *entry = entry.saturating_add(bytes_used.max(0) as u64);
                }
            }
        }

        let mut all_users: BTreeSet<&str> = BTreeSet::new();
        for u in flushed_by_user.keys() {
            all_users.insert(u.as_str());
        }
        for u in cloud_user_used.keys() {
            all_users.insert(u.as_str());
        }

        for uid in all_users {
            let delta = flushed_by_user.get(uid).copied().unwrap_or(0);
            let cloud_used = cloud_user_used.get(uid).copied().unwrap_or(0);
            tx.execute(
                "INSERT INTO relay_user_ledger (user_id, settled_bytes, cloud_synced_used_bytes, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(user_id) DO UPDATE SET
                   settled_bytes = relay_user_ledger.settled_bytes + excluded.settled_bytes,
                   cloud_synced_used_bytes = MAX(relay_user_ledger.cloud_synced_used_bytes, excluded.cloud_synced_used_bytes),
                   updated_at_ms = excluded.updated_at_ms",
                params![uid, delta as i64, cloud_used as i64, now_ms],
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        }

        tx.commit()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(deleted)
    }

    /// Delete flushed outbox rows ONLY after `cloud-api` acknowledges `2xx`, atomically folding
    /// their bytes into `relay_user_ledger.settled_bytes`.
    pub fn delete_usage_outbox_events(&self, event_ids: &[String]) -> Result<usize, RelayError> {
        self.settle_usage_outbox_events(event_ids, &HashMap::new())
    }

    /// Increment retry attempts and store `last_error` on failed cloud flush without deleting rows.
    pub fn record_outbox_flush_failure(
        &self,
        event_ids: &[String],
        err_msg: &str,
    ) -> Result<(), RelayError> {
        if event_ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().expect("relay store lock");
        let tx = conn
            .transaction()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        for id in event_ids {
            tx.execute(
                "UPDATE relay_usage_outbox
                 SET attempts = attempts + 1, last_error = ?1
                 WHERE event_id = ?2",
                params![err_msg, id],
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Return `(total_unsettled_bytes, pending_row_count)` from `relay_usage_outbox`.
    pub fn outbox_stats(&self) -> Result<(u64, usize), RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        let (sum, cnt): (i64, i64) = conn
            .query_row(
                "SELECT COALESCE(SUM(bytes_used), 0), COUNT(*) FROM relay_usage_outbox",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok((sum.max(0) as u64, cnt.max(0) as usize))
    }

    pub fn stats_counts(&self) -> Result<(u64, u64), RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        let mailboxes: i64 = conn
            .query_row("SELECT COUNT(*) FROM relay_mailboxes", [], |r| r.get(0))
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let chunks: i64 = conn
            .query_row("SELECT COUNT(*) FROM relay_chunks", [], |r| r.get(0))
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok((mailboxes.max(0) as u64, chunks.max(0) as u64))
    }
}

fn table_has_column(conn: &Connection, table: &str, col: &str) -> Result<bool, RelayError> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| RelayError::Internal(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| RelayError::Internal(e.to_string()))?;
    for r in rows {
        if r.map_err(|e| RelayError::Internal(e.to_string()))? == col {
            return Ok(true);
        }
    }
    Ok(false)
}

fn init_schema(conn: &Connection) -> Result<(), RelayError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE IF NOT EXISTS relay_mailboxes (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            envelope_id       TEXT UNIQUE,
            shared_project_id TEXT NOT NULL,
            recipient_node_id TEXT NOT NULL,
            envelope_json     TEXT NOT NULL,
            created_at        TEXT NOT NULL,
            lease_until_ms    INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_relay_mb ON relay_mailboxes (shared_project_id, recipient_node_id);

        CREATE TABLE IF NOT EXISTS relay_transfers (
            shared_project_id TEXT NOT NULL,
            transfer_id       TEXT NOT NULL,
            owner_user_id     TEXT NOT NULL,
            bundle_blake3     TEXT NOT NULL,
            total_chunks      INTEGER NOT NULL,
            chunk_size        INTEGER NOT NULL,
            created_at_ms     INTEGER NOT NULL,
            PRIMARY KEY (shared_project_id, transfer_id)
        );

        CREATE TABLE IF NOT EXISTS relay_chunks (
            shared_project_id TEXT NOT NULL,
            transfer_id       TEXT NOT NULL,
            chunk_index       INTEGER NOT NULL,
            chunk_blake3      TEXT NOT NULL,
            data              BLOB NOT NULL,
            owner_user_id     TEXT NOT NULL DEFAULT '',
            created_at_ms     INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (shared_project_id, transfer_id, chunk_index)
        );

        CREATE TABLE IF NOT EXISTS relay_usage_outbox (
            event_id          TEXT PRIMARY KEY,
            user_id           TEXT NOT NULL,
            shared_project_id TEXT NOT NULL,
            bytes_used        INTEGER NOT NULL,
            created_at_ms     INTEGER NOT NULL,
            attempts          INTEGER NOT NULL DEFAULT 0,
            last_error        TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_relay_outbox_user ON relay_usage_outbox (user_id);

        CREATE TABLE IF NOT EXISTS relay_ticket_usage (
            ticket_id         TEXT PRIMARY KEY,
            user_id           TEXT NOT NULL,
            used_bytes        INTEGER NOT NULL DEFAULT 0,
            expires_at        INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS relay_user_ledger (
            user_id                 TEXT PRIMARY KEY,
            settled_bytes           INTEGER NOT NULL DEFAULT 0,
            cloud_synced_used_bytes INTEGER NOT NULL DEFAULT 0,
            updated_at_ms           INTEGER NOT NULL
        );
        ",
    )
    .map_err(|e| RelayError::Internal(e.to_string()))?;

    // Migrate legacy relay_mailboxes columns cleanly if opened against an older database.
    if !table_has_column(conn, "relay_mailboxes", "envelope_id")? {
        conn.execute(
            "ALTER TABLE relay_mailboxes ADD COLUMN envelope_id TEXT",
            [],
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
        conn.execute(
            "UPDATE relay_mailboxes SET envelope_id = 'env_mig_' || id WHERE envelope_id IS NULL",
            [],
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
    }
    if !table_has_column(conn, "relay_mailboxes", "lease_until_ms")? {
        conn.execute(
            "ALTER TABLE relay_mailboxes ADD COLUMN lease_until_ms INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
    }

    // Migrate legacy relay_chunks table (which had PRIMARY KEY (transfer_id, chunk_index)) to project-namespaced PK.
    if !table_has_column(conn, "relay_chunks", "owner_user_id")? {
        conn.execute_batch(
            "
            ALTER TABLE relay_chunks RENAME TO relay_chunks_legacy;
            CREATE TABLE relay_chunks (
                shared_project_id TEXT NOT NULL,
                transfer_id       TEXT NOT NULL,
                chunk_index       INTEGER NOT NULL,
                chunk_blake3      TEXT NOT NULL,
                data              BLOB NOT NULL,
                owner_user_id     TEXT NOT NULL DEFAULT '',
                created_at_ms     INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (shared_project_id, transfer_id, chunk_index)
            );
            INSERT OR IGNORE INTO relay_chunks (shared_project_id, transfer_id, chunk_index, chunk_blake3, data, owner_user_id, created_at_ms)
            SELECT shared_project_id, transfer_id, chunk_index, chunk_blake3, data, '', 0 FROM relay_chunks_legacy;
            DROP TABLE relay_chunks_legacy;
            ",
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r04_fresh_relay_blocks_multi_ticket_over_quota_before_and_after_outbox_flush() {
        let store = RelayStore::open_in_memory().unwrap();
        let issued_used_bytes: u64 = 1_099_511_625_728;
        let remaining: u64 = 2048;
        let exp: i64 = 2_000_000_000;
        let now_ms: i64 = 1_700_000_000_000;

        // Ticket A uploads 2000B on a brand-new Relay DB -> OK
        store
            .charge_ticket_and_insert_outbox(
                "ev_a_1",
                "tkt_a",
                "usr_fresh_r04",
                "shr_1",
                2000,
                remaining,
                issued_used_bytes,
                exp,
                now_ms,
            )
            .expect("Ticket A 2000B within 2048B remaining must succeed");

        // Ticket B (same issued_used_bytes + remaining) attempts 2000B BEFORE outbox flush -> QuotaExhausted!
        let err_before = store.charge_ticket_and_insert_outbox(
            "ev_b_before",
            "tkt_b",
            "usr_fresh_r04",
            "shr_1",
            2000,
            remaining,
            issued_used_bytes,
            exp,
            now_ms + 1,
        );
        assert!(
            matches!(err_before, Err(RelayError::QuotaExhausted(_))),
            "Ticket B 2000B before outbox flush must be rejected, got: {err_before:?}"
        );

        // Flush outbox (without cloud balance map, simulating delete_usage_outbox_events)
        let deleted = store
            .delete_usage_outbox_events(&["ev_a_1".to_string()])
            .unwrap();
        assert_eq!(deleted, 1);

        // Ticket B attempts 2000B AFTER outbox flush -> STILL QuotaExhausted!
        let err_after = store.charge_ticket_and_insert_outbox(
            "ev_b_after",
            "tkt_b",
            "usr_fresh_r04",
            "shr_1",
            2000,
            remaining,
            issued_used_bytes,
            exp,
            now_ms + 2,
        );
        assert!(
            matches!(err_after, Err(RelayError::QuotaExhausted(_))),
            "Ticket B 2000B after outbox flush must be rejected, got: {err_after:?}"
        );

        // Exact remaining 48B on Ticket B succeeds, and next 1B fails!
        store
            .charge_ticket_and_insert_outbox(
                "ev_b_exact",
                "tkt_b",
                "usr_fresh_r04",
                "shr_1",
                48,
                remaining,
                issued_used_bytes,
                exp,
                now_ms + 3,
            )
            .expect("exact remaining 48B must succeed");

        let err_extra = store.charge_ticket_and_insert_outbox(
            "ev_b_over1",
            "tkt_b",
            "usr_fresh_r04",
            "shr_1",
            1,
            remaining,
            issued_used_bytes,
            exp,
            now_ms + 4,
        );
        assert!(matches!(err_extra, Err(RelayError::QuotaExhausted(_))));
    }
}
