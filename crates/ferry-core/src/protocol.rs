use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const FERRY_MAGIC: [u8; 4] = *b"FRY1";
pub const FERRY_PROTOCOL_VERSION: u8 = 1;
pub const FERRY_RFCOMM_UUID: &str = "f3770001-f377-4000-8000-00805f9b34fb";
pub const FERRY_MDNS_SERVICE: &str = "_ferry._tcp.local.";
pub const FERRY_DEFAULT_TCP_PORT: u16 = 47379;
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
pub const BT_CHUNK_SIZE: usize = 32 * 1024;
pub const WIFI_CHUNK_SIZE: usize = 512 * 1024;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
    Control = 0x01,
    FileChunk = 0x02,
}

impl TryFrom<u8> for PacketKind {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(PacketKind::Control),
            0x02 => Ok(PacketKind::FileChunk),
            other => Err(anyhow::anyhow!("unknown packet kind: {other:#x}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    Bluetooth,
    Lan,
    WifiDirect,
    Web,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedItemKind {
    Text,
    Link,
    Image,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Pending,
    Transferring,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    PairRequest {
        device_id: String,
        device_name: String,
        platform: String,
        eph_pubkey_b64: String,
        nonce_b64: String,
    },
    PairChallenge {
        device_id: String,
        device_name: String,
        platform: String,
        eph_pubkey_b64: String,
        nonce_b64: String,
        salt_b64: String,
    },
    PairVerify {
        auth_tag_b64: String,
    },
    PairConfirm {
        auth_tag_b64: String,
        ok: bool,
        error: Option<String>,
    },
    Hello {
        device_id: String,
        device_name: String,
        platform: String,
        eph_pubkey_b64: String,
        nonce_b64: String,
        lan_addrs: Vec<String>,
        tcp_port: u16,
    },
    HelloAck {
        device_id: String,
        device_name: String,
        platform: String,
        eph_pubkey_b64: String,
        nonce_b64: String,
        auth_tag_b64: String,
        lan_addrs: Vec<String>,
        tcp_port: u16,
    },
    AuthConfirm {
        auth_tag_b64: String,
    },
    AuthReject {
        reason: String,
    },
    ChatItem {
        item_id: String,
        sender_id: String,
        sender_name: String,
        kind: FeedItemKind,
        text: Option<String>,
        url: Option<String>,
        created_at_ms: i64,
    },
    ChatAck {
        item_id: String,
    },
    FileOffer {
        item_id: String,
        file_id: String,
        file_name: String,
        file_size: u64,
        mime_type: String,
        sha256_hex: String,
        created_at_ms: i64,
    },
    FileAccept {
        file_id: String,
        resume_offset: u64,
    },
    FileComplete {
        file_id: String,
        sha256_hex: String,
    },
    FileAck {
        file_id: String,
        ok: bool,
        error: Option<String>,
    },
    TransportInfo {
        lan_addrs: Vec<String>,
        tcp_port: u16,
    },
    RequestWifiDirect {
        reason: String,
    },
    WifiDirectReady {
        ssid: String,
        passphrase: String,
        host_ip: String,
        port: u16,
    },
    WifiDirectError {
        reason: String,
    },
    WifiDirectStop,
    Ping {
        ts_ms: i64,
    },
    Pong {
        ts_ms: i64,
    },
}

#[derive(Debug, Clone)]
pub struct FileChunkFrame {
    pub file_id: Uuid,
    pub offset: u64,
    pub data: Vec<u8>,
}

impl FileChunkFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 8 + self.data.len());
        out.extend_from_slice(self.file_id.as_bytes());
        out.extend_from_slice(&self.offset.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(raw: &[u8]) -> anyhow::Result<Self> {
        if raw.len() < 24 {
            anyhow::bail!("file chunk too short: {} bytes", raw.len());
        }
        let file_id = Uuid::from_slice(&raw[..16])?;
        let offset = u64::from_be_bytes(raw[16..24].try_into()?);
        let data = raw[24..].to_vec();
        Ok(Self {
            file_id,
            offset,
            data,
        })
    }
}

pub fn detect_link(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !trimmed.contains(char::is_whitespace)
    {
        return Some(trimmed.to_string());
    }
    None
}

pub fn classify_mime(file_name: &str, provided_mime: Option<&str>) -> (String, FeedItemKind) {
    let mime = provided_mime
        .filter(|m| !m.is_empty() && *m != "application/octet-stream")
        .map(str::to_string)
        .unwrap_or_else(|| {
            mime_guess::from_path(file_name)
                .first_or_octet_stream()
                .essence_str()
                .to_string()
        });
    let kind = if mime.starts_with("image/") {
        FeedItemKind::Image
    } else {
        FeedItemKind::File
    };
    (mime, kind)
}
