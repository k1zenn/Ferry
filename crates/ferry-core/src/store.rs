use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use chrono::Utc;
use directories::UserDirs;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{b64_decode, b64_encode};
use crate::protocol::{FeedItemKind, TransferDirection, TransferStatus, TransportKind, FERRY_DEFAULT_TCP_PORT};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalIdentity {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDevice {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub master_key_b64: String,
    pub bt_address: Option<String>,
    pub paired_at_ms: i64,
}

impl PairedDevice {
    pub fn master_key(&self) -> Result<[u8; 32]> {
        let bytes = b64_decode(&self.master_key_b64)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid master key length"))?;
        Ok(arr)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedItem {
    pub id: String,
    pub peer_id: String,
    pub peer_name: String,
    pub direction: TransferDirection,
    pub kind: FeedItemKind,
    pub text: Option<String>,
    pub url: Option<String>,
    pub file_name: Option<String>,
    pub file_size: Option<u64>,
    pub mime_type: Option<String>,
    pub local_path: Option<String>,
    pub sha256: Option<String>,
    pub transport: TransportKind,
    pub status: TransferStatus,
    pub bytes_transferred: u64,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub save_dir: String,
    pub auto_copy_clipboard: bool,
    pub notify_on_receive: bool,
    pub bluetooth_only: bool,
    pub prefer_wifi_direct_fallback: bool,
    pub tcp_port: u16,
}

impl Default for AppSettings {
    fn default() -> Self {
        let default_downloads = UserDirs::new()
            .and_then(|u| u.download_dir().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Ferry");
        Self {
            save_dir: default_downloads.to_string_lossy().to_string(),
            auto_copy_clipboard: true,
            notify_on_receive: true,
            bluetooth_only: false,
            prefer_wifi_direct_fallback: true,
            tcp_port: FERRY_DEFAULT_TCP_PORT,
        }
    }
}

#[derive(Clone)]
pub struct FerryStore {
    conn: Arc<Mutex<Connection>>,
}

impl FerryStore {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create db dir: {}", parent.display()))?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("failed to open sqlite db: {}", db_path.display()))?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS identity (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                platform TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS paired_devices (
                device_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                platform TEXT NOT NULL,
                master_key_b64 TEXT NOT NULL,
                bt_address TEXT,
                paired_at_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS feed_items (
                id TEXT PRIMARY KEY,
                peer_id TEXT NOT NULL,
                peer_name TEXT NOT NULL,
                direction TEXT NOT NULL,
                kind TEXT NOT NULL,
                text TEXT,
                url TEXT,
                file_name TEXT,
                file_size INTEGER,
                mime_type TEXT,
                local_path TEXT,
                sha256 TEXT,
                transport TEXT NOT NULL,
                status TEXT NOT NULL,
                bytes_transferred INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_feed_created ON feed_items(created_at_ms ASC);
            CREATE TABLE IF NOT EXISTS kv_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn get_or_create_identity(&self, default_name: &str, platform: &str) -> Result<LocalIdentity> {
        let conn = self.conn.lock().unwrap();
        let existing = conn
            .query_row(
                "SELECT device_id, device_name, platform FROM identity WHERE id = 1",
                [],
                |row| {
                    Ok(LocalIdentity {
                        device_id: row.get(0)?,
                        device_name: row.get(1)?,
                        platform: row.get(2)?,
                    })
                },
            )
            .optional()?;

        if let Some(id) = existing {
            return Ok(id);
        }

        let created = LocalIdentity {
            device_id: Uuid::new_v4().to_string(),
            device_name: default_name.to_string(),
            platform: platform.to_string(),
        };
        conn.execute(
            "INSERT INTO identity (id, device_id, device_name, platform) VALUES (1, ?1, ?2, ?3)",
            params![created.device_id, created.device_name, created.platform],
        )?;
        Ok(created)
    }

    pub fn update_device_name(&self, new_name: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE identity SET device_name = ?1 WHERE id = 1",
            params![new_name],
        )?;
        Ok(())
    }

    pub fn save_paired_device(&self, dev: &PairedDevice) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO paired_devices (device_id, device_name, platform, master_key_b64, bt_address, paired_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(device_id) DO UPDATE SET
               device_name = excluded.device_name,
               platform = excluded.platform,
               master_key_b64 = excluded.master_key_b64,
               bt_address = COALESCE(excluded.bt_address, paired_devices.bt_address),
               paired_at_ms = excluded.paired_at_ms",
            params![
                dev.device_id,
                dev.device_name,
                dev.platform,
                dev.master_key_b64,
                dev.bt_address,
                dev.paired_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn save_paired_key(
        &self,
        device_id: &str,
        device_name: &str,
        platform: &str,
        master_key: &[u8; 32],
        bt_address: Option<String>,
    ) -> Result<PairedDevice> {
        let dev = PairedDevice {
            device_id: device_id.to_string(),
            device_name: device_name.to_string(),
            platform: platform.to_string(),
            master_key_b64: b64_encode(master_key),
            bt_address,
            paired_at_ms: Utc::now().timestamp_millis(),
        };
        self.save_paired_device(&dev)?;
        Ok(dev)
    }

    pub fn get_paired_device(&self, device_id: &str) -> Result<Option<PairedDevice>> {
        let conn = self.conn.lock().unwrap();
        let dev = conn
            .query_row(
                "SELECT device_id, device_name, platform, master_key_b64, bt_address, paired_at_ms
                 FROM paired_devices WHERE device_id = ?1",
                params![device_id],
                |row| {
                    Ok(PairedDevice {
                        device_id: row.get(0)?,
                        device_name: row.get(1)?,
                        platform: row.get(2)?,
                        master_key_b64: row.get(3)?,
                        bt_address: row.get(4)?,
                        paired_at_ms: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(dev)
    }

    pub fn list_paired_devices(&self) -> Result<Vec<PairedDevice>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT device_id, device_name, platform, master_key_b64, bt_address, paired_at_ms
             FROM paired_devices ORDER BY paired_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(PairedDevice {
                device_id: row.get(0)?,
                device_name: row.get(1)?,
                platform: row.get(2)?,
                master_key_b64: row.get(3)?,
                bt_address: row.get(4)?,
                paired_at_ms: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn remove_paired_device(&self, device_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM paired_devices WHERE device_id = ?1", params![device_id])?;
        Ok(())
    }

    pub fn upsert_feed_item(&self, item: &FeedItem) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO feed_items (
                id, peer_id, peer_name, direction, kind, text, url, file_name,
                file_size, mime_type, local_path, sha256, transport, status,
                bytes_transferred, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
             ON CONFLICT(id) DO UPDATE SET
                status = excluded.status,
                bytes_transferred = excluded.bytes_transferred,
                local_path = COALESCE(excluded.local_path, feed_items.local_path),
                sha256 = COALESCE(excluded.sha256, feed_items.sha256),
                transport = excluded.transport",
            params![
                item.id,
                item.peer_id,
                item.peer_name,
                serde_json::to_string(&item.direction)?,
                serde_json::to_string(&item.kind)?,
                item.text,
                item.url,
                item.file_name,
                item.file_size.map(|v| v as i64),
                item.mime_type,
                item.local_path,
                item.sha256,
                serde_json::to_string(&item.transport)?,
                serde_json::to_string(&item.status)?,
                item.bytes_transferred as i64,
                item.created_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn update_feed_progress(
        &self,
        item_id: &str,
        bytes_transferred: u64,
        status: TransferStatus,
        local_path: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE feed_items
             SET bytes_transferred = ?2,
                 status = ?3,
                 local_path = COALESCE(?4, local_path)
             WHERE id = ?1",
            params![
                item_id,
                bytes_transferred as i64,
                serde_json::to_string(&status)?,
                local_path,
            ],
        )?;
        Ok(())
    }

    pub fn list_feed_items(&self, limit: usize) -> Result<Vec<FeedItem>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, peer_id, peer_name, direction, kind, text, url, file_name,
                    file_size, mime_type, local_path, sha256, transport, status,
                    bytes_transferred, created_at_ms
             FROM feed_items
             ORDER BY created_at_ms DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let dir_s: String = row.get(3)?;
            let kind_s: String = row.get(4)?;
            let trans_s: String = row.get(12)?;
            let stat_s: String = row.get(13)?;
            let file_size: Option<i64> = row.get(8)?;
            let bytes_transferred: i64 = row.get(14)?;
            Ok(FeedItem {
                id: row.get(0)?,
                peer_id: row.get(1)?,
                peer_name: row.get(2)?,
                direction: serde_json::from_str(&dir_s).unwrap_or(TransferDirection::Incoming),
                kind: serde_json::from_str(&kind_s).unwrap_or(FeedItemKind::Text),
                text: row.get(5)?,
                url: row.get(6)?,
                file_name: row.get(7)?,
                file_size: file_size.map(|v| v.max(0) as u64),
                mime_type: row.get(9)?,
                local_path: row.get(10)?,
                sha256: row.get(11)?,
                transport: serde_json::from_str(&trans_s).unwrap_or(TransportKind::Lan),
                status: serde_json::from_str(&stat_s).unwrap_or(TransferStatus::Completed),
                bytes_transferred: bytes_transferred.max(0) as u64,
                created_at_ms: row.get(15)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn delete_feed_item(&self, item_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM feed_items WHERE id = ?1", params![item_id])?;
        Ok(())
    }

    pub fn clear_feed(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM feed_items", [])?;
        Ok(())
    }

    pub fn get_settings(&self) -> Result<AppSettings> {
        let conn = self.conn.lock().unwrap();
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM kv_settings WHERE key = 'app_settings'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match val {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => {
                let d = AppSettings::default();
                drop(conn);
                self.save_settings(&d)?;
                Ok(d)
            }
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(settings)?;
        conn.execute(
            "INSERT INTO kv_settings (key, value) VALUES ('app_settings', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json],
        )?;
        Ok(())
    }
}
