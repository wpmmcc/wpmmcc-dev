//! WAL SQLite persistence for relay mailboxes and resumable chunked E2EE transfers.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use wpmmcc_p2p_sync::e2ee::SealedEnvelope;

use crate::RelayError;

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

    pub fn push_envelope(
        &self,
        shared_project_id: &str,
        recipient_node_id: &str,
        env: &SealedEnvelope,
    ) -> Result<(), RelayError> {
        let raw = serde_json::to_string(env).map_err(|e| RelayError::Internal(e.to_string()))?;
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("relay store lock");
        conn.execute(
            "INSERT INTO relay_mailboxes (shared_project_id, recipient_node_id, envelope_json, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![shared_project_id, recipient_node_id, raw, now],
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(())
    }

    pub fn drain_envelopes(
        &self,
        shared_project_id: &str,
        recipient_node_id: &str,
    ) -> Result<Vec<SealedEnvelope>, RelayError> {
        let mut conn = self.conn.lock().expect("relay store lock");
        let tx = conn
            .transaction()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let mut ids: Vec<i64> = Vec::new();
        let mut out: Vec<SealedEnvelope> = Vec::new();

        {
            let mut stmt = tx
                .prepare(
                    "SELECT id, envelope_json FROM relay_mailboxes
                     WHERE shared_project_id = ?1 AND recipient_node_id = ?2
                     ORDER BY id ASC",
                )
                .map_err(|e| RelayError::Internal(e.to_string()))?;
            let rows = stmt
                .query_map(params![shared_project_id, recipient_node_id], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| RelayError::Internal(e.to_string()))?;
            for row in rows {
                let (id, raw) = row.map_err(|e| RelayError::Internal(e.to_string()))?;
                ids.push(id);
                if let Ok(env) = serde_json::from_str::<SealedEnvelope>(&raw) {
                    out.push(env);
                }
            }
        }

        for id in ids {
            tx.execute("DELETE FROM relay_mailboxes WHERE id = ?1", params![id])
                .map_err(|e| RelayError::Internal(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(out)
    }

    pub fn put_chunk(
        &self,
        transfer_id: &str,
        chunk_index: u32,
        shared_project_id: &str,
        chunk_blake3: &str,
        data: &[u8],
    ) -> Result<(), RelayError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("relay store lock");
        conn.execute(
            "INSERT INTO relay_chunks (transfer_id, chunk_index, shared_project_id, chunk_blake3, data, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(transfer_id, chunk_index) DO UPDATE SET
               chunk_blake3 = excluded.chunk_blake3,
               data = excluded.data,
               created_at = excluded.created_at",
            params![transfer_id, chunk_index as i64, shared_project_id, chunk_blake3, data, now],
        )
        .map_err(|e| RelayError::Internal(e.to_string()))?;
        Ok(())
    }

    pub fn list_chunk_indices(
        &self,
        transfer_id: &str,
        shared_project_id: &str,
    ) -> Result<Vec<u32>, RelayError> {
        let conn = self.conn.lock().expect("relay store lock");
        let mut stmt = conn
            .prepare(
                "SELECT chunk_index FROM relay_chunks
                 WHERE transfer_id = ?1 AND shared_project_id = ?2
                 ORDER BY chunk_index ASC",
            )
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![transfer_id, shared_project_id], |r| {
                Ok(r.get::<_, i64>(0)? as u32)
            })
            .map_err(|e| RelayError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RelayError::Internal(e.to_string()))?);
        }
        Ok(out)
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
             WHERE transfer_id = ?1 AND chunk_index = ?2 AND shared_project_id = ?3",
            params![transfer_id, chunk_index as i64, shared_project_id],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| RelayError::Internal(e.to_string()))
    }
}

fn init_schema(conn: &Connection) -> Result<(), RelayError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE IF NOT EXISTS relay_mailboxes (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            shared_project_id TEXT NOT NULL,
            recipient_node_id TEXT NOT NULL,
            envelope_json     TEXT NOT NULL,
            created_at        TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_relay_mb ON relay_mailboxes (shared_project_id, recipient_node_id);

        CREATE TABLE IF NOT EXISTS relay_chunks (
            transfer_id       TEXT NOT NULL,
            chunk_index       INTEGER NOT NULL,
            shared_project_id TEXT NOT NULL,
            chunk_blake3      TEXT NOT NULL,
            data              BLOB NOT NULL,
            created_at        TEXT NOT NULL,
            PRIMARY KEY (transfer_id, chunk_index)
        );
        ",
    )
    .map_err(|e| RelayError::Internal(e.to_string()))?;
    Ok(())
}
