use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use ferry_core::crypto::{generate_passphrase, generate_pin};
use ferry_core::{
    classify_mime, client_auth_handshake, client_pair_handshake, detect_link, server_handshake,
    ControlMessage, DecodedFrame, FeedItem, FeedItemKind, FerryStore, FileChunkFrame,
    FrameReader, FrameWriter, LocalIdentity, PairedDevice, ServerHandshakeOutcome,
    TransferDirection, TransferStatus, TransportKind, WIFI_CHUNK_SIZE,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex, RwLock};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::lan::{bind_tcp_listener, local_ipv4_addrs, start_mdns, DiscoveredLanPeer, MdnsHandle};
use crate::web::start_web_server;
use crate::wifi_direct::{start_wifi_direct_ap, WifiDirectAp, WifiDirectSessionInfo};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedPeerSnapshot {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub transport: TransportKind,
    pub addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingSnapshot {
    pub active: bool,
    pub pin: Option<String>,
    pub qr_payload: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub identity: LocalIdentity,
    pub tcp_port: u16,
    pub web_port: u16,
    pub web_token: String,
    pub lan_addrs: Vec<String>,
    pub wifi_direct: Option<WifiDirectSessionInfo>,
    pub wifi_direct_qr: Option<String>,
    pub connected_peers: Vec<ConnectedPeerSnapshot>,
    pub discovered_peers: Vec<DiscoveredLanPeer>,
    pub pairing: PairingSnapshot,
}

#[derive(Debug, Clone)]
pub enum EngineEvent {
    FeedUpdated,
    FeedItemAdded(FeedItem),
    FeedItemProgress(FeedItem),
    IncomingTextOrLink(FeedItem),
    IncomingFileSaved(FeedItem),
    PeersChanged,
    WifiDirectChanged(Option<WifiDirectSessionInfo>),
    PairingChanged(PairingSnapshot),
    StatusNote(String),
}

enum OutboundCmd {
    SendText {
        item_id: String,
        kind: FeedItemKind,
        text: Option<String>,
        url: Option<String>,
        created_at_ms: i64,
        reply: oneshot::Sender<Result<()>>,
    },
    SendFile {
        item_id: String,
        path: PathBuf,
        reply: oneshot::Sender<Result<()>>,
    },
}

struct ActivePeer {
    snapshot: ConnectedPeerSnapshot,
    cmd_tx: mpsc::Sender<OutboundCmd>,
}

struct IncomingFileState {
    item: FeedItem,
    temp_path: PathBuf,
    final_path: PathBuf,
    writer: BufWriter<tokio::fs::File>,
    hasher: Sha256,
    bytes_written: u64,
    last_emit: Instant,
}

#[derive(Clone)]
pub struct FerryEngine {
    pub store: FerryStore,
    pub identity: LocalIdentity,
    pub events_tx: broadcast::Sender<EngineEvent>,
    tcp_port: Arc<RwLock<u16>>,
    web_port: Arc<RwLock<u16>>,
    web_token: String,
    active_pin: Arc<RwLock<Option<String>>>,
    peers: Arc<RwLock<HashMap<String, ActivePeer>>>,
    discovered: Arc<RwLock<HashMap<String, DiscoveredLanPeer>>>,
    wifi_direct_ap: Arc<Mutex<Option<WifiDirectAp>>>,
    mdns_handle: Arc<Mutex<Option<MdnsHandle>>>,
}

impl FerryEngine {
    pub fn open(db_path: &Path, default_name: &str) -> Result<Self> {
        let store = FerryStore::open(db_path)?;
        let identity = store.get_or_create_identity(default_name, "windows")?;
        let (events_tx, _) = broadcast::channel(256);
        let web_token = generate_passphrase();

        Ok(Self {
            store,
            identity,
            events_tx,
            tcp_port: Arc::new(RwLock::new(0)),
            web_port: Arc::new(RwLock::new(0)),
            web_token,
            active_pin: Arc::new(RwLock::new(None)),
            peers: Arc::new(RwLock::new(HashMap::new())),
            discovered: Arc::new(RwLock::new(HashMap::new())),
            wifi_direct_ap: Arc::new(Mutex::new(None)),
            mdns_handle: Arc::new(Mutex::new(None)),
        })
    }

    pub async fn start(&self) -> Result<()> {
        let settings = self.store.get_settings()?;
        let (tcp_listener, tcp_port) = bind_tcp_listener(settings.tcp_port).await?;
        *self.tcp_port.write().await = tcp_port;
        info!("Ferry TCP listener bound on 0.0.0.0:{tcp_port}");

        // Start lightweight HTTP/WebSocket Mobile Web UI on preferred port + 1
        let preferred_web_port = tcp_port.saturating_add(1);
        let web_port = start_web_server(self.clone(), preferred_web_port).await?;
        *self.web_port.write().await = web_port;
        info!("Ferry Mobile Web UI listening on 0.0.0.0:{web_port}");

        // Start mDNS discovery & registration
        let (disc_tx, mut disc_rx) = mpsc::channel::<DiscoveredLanPeer>(32);
        match start_mdns(self.identity.clone(), tcp_port, disc_tx) {
            Ok(handle) => {
                *self.mdns_handle.lock().await = Some(handle);
            }
            Err(e) => {
                warn!("mDNS unavailable: {e}");
            }
        }

        // Accept incoming native FRY1 TCP connections
        let eng_accept = self.clone();
        tokio::spawn(async move {
            eng_accept.accept_loop(tcp_listener).await;
        });

        // Handle mDNS peer discoveries (auto-connect if already paired!)
        let eng_disc = self.clone();
        tokio::spawn(async move {
            while let Some(peer) = disc_rx.recv().await {
                eng_disc
                    .discovered
                    .write()
                    .await
                    .insert(peer.device_id.clone(), peer.clone());
                let _ = eng_disc.events_tx.send(EngineEvent::PeersChanged);

                if eng_disc
                    .store
                    .get_paired_device(&peer.device_id)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    let already = eng_disc.peers.read().await.contains_key(&peer.device_id);
                    if !already {
                        let eng_conn = eng_disc.clone();
                        tokio::spawn(async move {
                            for ip in &peer.addrs {
                                let addr = format!("{ip}:{}", peer.port);
                                if eng_conn.connect_lan(&addr, TransportKind::Lan).await.is_ok() {
                                    break;
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(())
    }

    pub async fn snapshot(&self) -> NetworkSnapshot {
        let tcp_port = *self.tcp_port.read().await;
        let web_port = *self.web_port.read().await;
        let lan_addrs = local_ipv4_addrs();
        let pin = self.active_pin.read().await.clone();
        let wifi_direct = self
            .wifi_direct_ap
            .lock()
            .await
            .as_ref()
            .map(|ap| ap.info.clone());
        let wifi_direct_qr = wifi_direct.as_ref().map(|i| i.wifi_qr_string());

        let qr_payload = pin.as_ref().map(|p| {
            let mut obj = serde_json::json!({
                "v": 1,
                "device_id": self.identity.device_id,
                "device_name": self.identity.device_name,
                "pin": p,
                "addrs": lan_addrs,
                "tcp_port": tcp_port,
                "web_port": web_port,
                "web_token": self.web_token,
            });
            if let Some(wd) = &wifi_direct {
                obj["wifi_direct"] = serde_json::to_value(wd).unwrap_or_default();
            }
            obj.to_string()
        });

        let connected_peers = self
            .peers
            .read()
            .await
            .values()
            .map(|p| p.snapshot.clone())
            .collect();
        let discovered_peers = self.discovered.read().await.values().cloned().collect();

        NetworkSnapshot {
            identity: self.identity.clone(),
            tcp_port,
            web_port,
            web_token: self.web_token.clone(),
            lan_addrs,
            wifi_direct,
            wifi_direct_qr,
            connected_peers,
            discovered_peers,
            pairing: PairingSnapshot {
                active: pin.is_some(),
                pin,
                qr_payload,
            },
        }
    }

    pub async fn open_pairing(&self) -> PairingSnapshot {
        let pin = generate_pin();
        *self.active_pin.write().await = Some(pin.clone());
        let snap = self.snapshot().await.pairing;
        let _ = self.events_tx.send(EngineEvent::PairingChanged(snap.clone()));
        snap
    }

    pub async fn close_pairing(&self) -> PairingSnapshot {
        *self.active_pin.write().await = None;
        let snap = self.snapshot().await.pairing;
        let _ = self.events_tx.send(EngineEvent::PairingChanged(snap.clone()));
        snap
    }

    pub async fn start_wifi_direct(&self) -> Result<WifiDirectSessionInfo> {
        {
            let guard = self.wifi_direct_ap.lock().await;
            if let Some(ap) = guard.as_ref() {
                return Ok(ap.info.clone());
            }
        }
        let tcp_port = *self.tcp_port.read().await;
        let ap = start_wifi_direct_ap(tcp_port).await?;
        let info = ap.info.clone();
        *self.wifi_direct_ap.lock().await = Some(ap);
        let _ = self
            .events_tx
            .send(EngineEvent::WifiDirectChanged(Some(info.clone())));
        let _ = self.events_tx.send(EngineEvent::StatusNote(format!(
            "Wi-Fi Direct ready: {}",
            info.ssid
        )));
        Ok(info)
    }

    pub async fn stop_wifi_direct(&self) {
        let mut guard = self.wifi_direct_ap.lock().await;
        *guard = None;
        let _ = self.events_tx.send(EngineEvent::WifiDirectChanged(None));
        let _ = self
            .events_tx
            .send(EngineEvent::StatusNote("Wi-Fi Direct stopped".into()));
    }

    pub fn web_token(&self) -> &str {
        &self.web_token
    }

    pub async fn web_url_candidates(&self) -> Vec<String> {
        let web_port = *self.web_port.read().await;
        let mut urls = Vec::new();
        if let Some(ap) = self.wifi_direct_ap.lock().await.as_ref() {
            urls.push(format!(
                "http://{}:{}/?token={}",
                ap.info.host_ip, web_port, self.web_token
            ));
        }
        for ip in local_ipv4_addrs() {
            if ip.starts_with("192.168.137.") {
                continue;
            }
            urls.push(format!("http://{ip}:{web_port}/?token={}", self.web_token));
        }
        urls
    }

    async fn accept_loop(&self, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, remote)) => {
                    let _ = stream.set_nodelay(true);
                    let eng = self.clone();
                    tokio::spawn(async move {
                        let is_wfd = match remote.ip() {
                            std::net::IpAddr::V4(v4) => {
                                v4.octets()[0] == 192
                                    && v4.octets()[1] == 168
                                    && v4.octets()[2] == 137
                            }
                            _ => false,
                        };
                        let transport = if is_wfd {
                            TransportKind::WifiDirect
                        } else {
                            TransportKind::Lan
                        };
                        if let Err(e) = eng.handle_incoming_stream(stream, remote, transport).await
                        {
                            debug!("incoming connection from {remote} ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    warn!("TCP accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    async fn handle_incoming_stream(
        &self,
        stream: TcpStream,
        remote: SocketAddr,
        transport: TransportKind,
    ) -> Result<()> {
        let (r, w) = stream.into_split();
        let active_pin = self.active_pin.read().await.clone();
        let tcp_port = *self.tcp_port.read().await;
        let outcome = server_handshake(
            r,
            w,
            &self.identity,
            &self.store,
            active_pin.as_deref(),
            local_ipv4_addrs(),
            tcp_port,
            None,
        )
        .await?;

        let ServerHandshakeOutcome::Connected {
            peer,
            reader,
            writer,
        } = outcome;

        if peer.just_paired {
            *self.active_pin.write().await = None;
            let snap = self.snapshot().await.pairing;
            let _ = self.events_tx.send(EngineEvent::PairingChanged(snap));
            let _ = self.events_tx.send(EngineEvent::StatusNote(format!(
                "Paired with {}",
                peer.device.device_name
            )));
        }

        self.run_peer_session(peer.device, transport, remote.to_string(), reader, writer)
            .await;
        Ok(())
    }

    pub async fn connect_lan(&self, addr: &str, transport: TransportKind) -> Result<()> {
        let paired = self.store.list_paired_devices()?;
        if paired.is_empty() {
            bail!("no paired devices yet (use pairing PIN/QR first)");
        }
        let stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
            .await
            .context("TCP connect timeout")??;
        let _ = stream.set_nodelay(true);
        let (r, w) = stream.into_split();
        let tcp_port = *self.tcp_port.read().await;
        let (peer, reader, writer) = client_auth_handshake(
            r,
            w,
            &self.identity,
            &paired,
            local_ipv4_addrs(),
            tcp_port,
        )
        .await?;

        let eng = self.clone();
        let addr_str = addr.to_string();
        tokio::spawn(async move {
            eng.run_peer_session(peer.device, transport, addr_str, reader, writer)
                .await;
        });
        Ok(())
    }

    pub async fn pair_lan(&self, addr: &str, pin: &str) -> Result<PairedDevice> {
        let stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(addr))
            .await
            .context("TCP connect timeout")??;
        let _ = stream.set_nodelay(true);
        let (r, w) = stream.into_split();
        let (peer, reader, writer) =
            client_pair_handshake(r, w, &self.identity, &self.store, pin, None).await?;

        let dev = peer.device.clone();
        let eng = self.clone();
        let addr_str = addr.to_string();
        tokio::spawn(async move {
            eng.run_peer_session(peer.device, TransportKind::Lan, addr_str, reader, writer)
                .await;
        });
        Ok(dev)
    }

    async fn run_peer_session<R, W>(
        &self,
        device: PairedDevice,
        transport: TransportKind,
        addr: String,
        mut reader: FrameReader<R>,
        mut writer: FrameWriter<W>,
    ) where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let device_id = device.device_id.clone();
        let device_name = device.device_name.clone();
        info!("Peer connected: {device_name} ({device_id}) via {transport:?} @ {addr}");

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<OutboundCmd>(64);
        let snapshot = ConnectedPeerSnapshot {
            device_id: device_id.clone(),
            device_name: device_name.clone(),
            platform: device.platform.clone(),
            transport,
            addr,
        };

        self.peers.write().await.insert(
            device_id.clone(),
            ActivePeer {
                snapshot,
                cmd_tx,
            },
        );
        let _ = self.events_tx.send(EngineEvent::PeersChanged);

        let pending_accepts: Arc<Mutex<HashMap<String, oneshot::Sender<u64>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_acks: Arc<Mutex<HashMap<String, oneshot::Sender<Result<()>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (internal_ctrl_tx, mut internal_ctrl_rx) = mpsc::channel::<ControlMessage>(32);

        // Writer task
        let eng_w = self.clone();
        let dev_id_w = device_id.clone();
        let dev_name_w = device_name.clone();
        let pending_accepts_w = pending_accepts.clone();
        let pending_acks_w = pending_acks.clone();
        let writer_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some(ctrl) = internal_ctrl_rx.recv() => {
                        if writer.send_control(&ctrl).await.is_err() {
                            break;
                        }
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        let Some(cmd) = maybe_cmd else { break; };
                        match cmd {
                            OutboundCmd::SendText { item_id, kind, text, url, created_at_ms, reply } => {
                                let res = writer.send_control(&ControlMessage::ChatItem {
                                    item_id,
                                    sender_id: eng_w.identity.device_id.clone(),
                                    sender_name: eng_w.identity.device_name.clone(),
                                    kind,
                                    text,
                                    url,
                                    created_at_ms,
                                }).await;
                                let _ = reply.send(res);
                            }
                            OutboundCmd::SendFile { item_id, path, reply } => {
                                let res = eng_w.stream_file_outbound(
                                    &mut writer,
                                    &dev_id_w,
                                    &dev_name_w,
                                    &item_id,
                                    &path,
                                    transport,
                                    &pending_accepts_w,
                                    &pending_acks_w,
                                ).await;
                                let _ = reply.send(res);
                            }
                        }
                    }
                }
            }
        });

        // Reader loop
        let mut incoming_files: HashMap<Uuid, IncomingFileState> = HashMap::new();
        loop {
            match reader.recv_frame().await {
                Ok(DecodedFrame::Control(msg)) => {
                    if let Err(e) = self
                        .handle_incoming_control(
                            msg,
                            &device,
                            transport,
                            &mut incoming_files,
                            &internal_ctrl_tx,
                            &pending_accepts,
                            &pending_acks,
                        )
                        .await
                    {
                        warn!("control handling error from {device_name}: {e}");
                    }
                }
                Ok(DecodedFrame::FileChunk(chunk)) => {
                    if let Some(state) = incoming_files.get_mut(&chunk.file_id) {
                        if let Err(e) = state.writer.write_all(&chunk.data).await {
                            warn!("disk write error for {}: {e}", state.final_path.display());
                            let _ = self.store.update_feed_progress(
                                &state.item.id,
                                state.bytes_written,
                                TransferStatus::Failed,
                                None,
                            );
                            incoming_files.remove(&chunk.file_id);
                            continue;
                        }
                        state.hasher.update(&chunk.data);
                        state.bytes_written += chunk.data.len() as u64;
                        state.item.bytes_transferred = state.bytes_written;
                        if state.last_emit.elapsed() >= Duration::from_millis(120) {
                            state.last_emit = Instant::now();
                            let _ = self.store.update_feed_progress(
                                &state.item.id,
                                state.bytes_written,
                                TransferStatus::Transferring,
                                None,
                            );
                            let _ = self
                                .events_tx
                                .send(EngineEvent::FeedItemProgress(state.item.clone()));
                        }
                    }
                }
                Err(e) => {
                    debug!("session read ended for {device_name}: {e}");
                    break;
                }
            }
        }

        // Cleanup incomplete transfers
        for (_, mut st) in incoming_files.drain() {
            let _ = st.writer.flush().await;
            let _ = tokio::fs::remove_file(&st.temp_path).await;
            let _ = self.store.update_feed_progress(
                &st.item.id,
                st.bytes_written,
                TransferStatus::Failed,
                None,
            );
            let _ = self.events_tx.send(EngineEvent::FeedUpdated);
        }

        writer_handle.abort();
        self.peers.write().await.remove(&device_id);
        let _ = self.events_tx.send(EngineEvent::PeersChanged);
        info!("Peer disconnected: {device_name}");
    }

    async fn handle_incoming_control(
        &self,
        msg: ControlMessage,
        device: &PairedDevice,
        transport: TransportKind,
        incoming_files: &mut HashMap<Uuid, IncomingFileState>,
        ctrl_tx: &mpsc::Sender<ControlMessage>,
        pending_accepts: &Arc<Mutex<HashMap<String, oneshot::Sender<u64>>>>,
        pending_acks: &Arc<Mutex<HashMap<String, oneshot::Sender<Result<()>>>>>,
    ) -> Result<()> {
        match msg {
            ControlMessage::ChatItem {
                item_id,
                sender_id: _,
                sender_name,
                kind,
                text,
                url,
                created_at_ms,
            } => {
                let item = FeedItem {
                    id: item_id.clone(),
                    peer_id: device.device_id.clone(),
                    peer_name: sender_name,
                    direction: TransferDirection::Incoming,
                    kind,
                    text,
                    url,
                    file_name: None,
                    file_size: None,
                    mime_type: None,
                    local_path: None,
                    sha256: None,
                    transport,
                    status: TransferStatus::Completed,
                    bytes_transferred: 0,
                    created_at_ms,
                };
                self.store.upsert_feed_item(&item)?;
                let _ = self.events_tx.send(EngineEvent::FeedItemAdded(item.clone()));
                let _ = self.events_tx.send(EngineEvent::IncomingTextOrLink(item));
                let _ = ctrl_tx.send(ControlMessage::ChatAck { item_id }).await;
            }
            ControlMessage::ChatAck { .. } => {}
            ControlMessage::FileOffer {
                item_id,
                file_id,
                file_name,
                file_size,
                mime_type,
                sha256_hex,
                created_at_ms,
            } => {
                let uuid = Uuid::parse_str(&file_id)?;
                let settings = self.store.get_settings()?;
                let save_dir = PathBuf::from(&settings.save_dir);
                tokio::fs::create_dir_all(&save_dir).await?;

                let safe_name = sanitize_file_name(&file_name);
                let final_path = unique_dest_path(&save_dir, &safe_name);
                let temp_path = save_dir.join(format!(".ferry-part-{file_id}"));
                let file = tokio::fs::File::create(&temp_path).await?;
                let writer = BufWriter::with_capacity(256 * 1024, file);
                let (detected_mime, kind) = classify_mime(&safe_name, Some(&mime_type));

                let item = FeedItem {
                    id: item_id,
                    peer_id: device.device_id.clone(),
                    peer_name: device.device_name.clone(),
                    direction: TransferDirection::Incoming,
                    kind,
                    text: None,
                    url: None,
                    file_name: Some(safe_name),
                    file_size: Some(file_size),
                    mime_type: Some(detected_mime),
                    local_path: Some(final_path.to_string_lossy().to_string()),
                    sha256: Some(sha256_hex),
                    transport,
                    status: TransferStatus::Transferring,
                    bytes_transferred: 0,
                    created_at_ms,
                };
                self.store.upsert_feed_item(&item)?;
                let _ = self.events_tx.send(EngineEvent::FeedItemAdded(item.clone()));

                incoming_files.insert(
                    uuid,
                    IncomingFileState {
                        item,
                        temp_path,
                        final_path,
                        writer,
                        hasher: Sha256::new(),
                        bytes_written: 0,
                        last_emit: Instant::now(),
                    },
                );

                let _ = ctrl_tx
                    .send(ControlMessage::FileAccept {
                        file_id,
                        resume_offset: 0,
                    })
                    .await;
            }
            ControlMessage::FileAccept {
                file_id,
                resume_offset,
            } => {
                if let Some(tx) = pending_accepts.lock().await.remove(&file_id) {
                    let _ = tx.send(resume_offset);
                }
            }
            ControlMessage::FileComplete {
                file_id,
                sha256_hex,
            } => {
                let uuid = Uuid::parse_str(&file_id)?;
                if let Some(mut st) = incoming_files.remove(&uuid) {
                    st.writer.flush().await?;
                    drop(st.writer);

                    let computed = hex::encode(st.hasher.finalize());
                    if !sha256_hex.is_empty() && computed != sha256_hex {
                        let _ = tokio::fs::remove_file(&st.temp_path).await;
                        st.item.status = TransferStatus::Failed;
                        self.store.update_feed_progress(
                            &st.item.id,
                            st.bytes_written,
                            TransferStatus::Failed,
                            None,
                        )?;
                        let _ = self.events_tx.send(EngineEvent::FeedUpdated);
                        let _ = ctrl_tx
                            .send(ControlMessage::FileAck {
                                file_id,
                                ok: false,
                                error: Some("SHA-256 verification mismatch".into()),
                            })
                            .await;
                    } else {
                        tokio::fs::rename(&st.temp_path, &st.final_path).await?;
                        st.item.status = TransferStatus::Completed;
                        st.item.bytes_transferred = st.bytes_written;
                        st.item.local_path = Some(st.final_path.to_string_lossy().to_string());
                        self.store.update_feed_progress(
                            &st.item.id,
                            st.bytes_written,
                            TransferStatus::Completed,
                            st.item.local_path.as_deref(),
                        )?;
                        let _ = self
                            .events_tx
                            .send(EngineEvent::FeedItemProgress(st.item.clone()));
                        let _ = self
                            .events_tx
                            .send(EngineEvent::IncomingFileSaved(st.item));
                        let _ = ctrl_tx
                            .send(ControlMessage::FileAck {
                                file_id,
                                ok: true,
                                error: None,
                            })
                            .await;
                    }
                }
            }
            ControlMessage::FileAck { file_id, ok, error } => {
                if let Some(tx) = pending_acks.lock().await.remove(&file_id) {
                    if ok {
                        let _ = tx.send(Ok(()));
                    } else {
                        let _ = tx.send(Err(anyhow!(
                            "{}",
                            error.unwrap_or_else(|| "peer rejected file".into())
                        )));
                    }
                }
            }
            ControlMessage::Ping { ts_ms } => {
                let _ = ctrl_tx.send(ControlMessage::Pong { ts_ms }).await;
            }
            _ => {}
        }
        Ok(())
    }

    async fn stream_file_outbound<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut FrameWriter<W>,
        peer_id: &str,
        peer_name: &str,
        item_id: &str,
        path: &Path,
        transport: TransportKind,
        pending_accepts: &Arc<Mutex<HashMap<String, oneshot::Sender<u64>>>>,
        pending_acks: &Arc<Mutex<HashMap<String, oneshot::Sender<Result<()>>>>>,
    ) -> Result<()> {
        let meta = tokio::fs::metadata(path).await?;
        let file_size = meta.len();
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let (mime_type, kind) = classify_mime(&file_name, None);
        let sha256_hex = hash_file_streaming(path).await?;
        let file_uuid = Uuid::new_v4();
        let file_id = file_uuid.to_string();
        let created_at_ms = Utc::now().timestamp_millis();

        let mut item = FeedItem {
            id: item_id.to_string(),
            peer_id: peer_id.to_string(),
            peer_name: peer_name.to_string(),
            direction: TransferDirection::Outgoing,
            kind,
            text: None,
            url: None,
            file_name: Some(file_name.clone()),
            file_size: Some(file_size),
            mime_type: Some(mime_type.clone()),
            local_path: Some(path.to_string_lossy().to_string()),
            sha256: Some(sha256_hex.clone()),
            transport,
            status: TransferStatus::Transferring,
            bytes_transferred: 0,
            created_at_ms,
        };
        self.store.upsert_feed_item(&item)?;
        let _ = self.events_tx.send(EngineEvent::FeedItemAdded(item.clone()));

        let (acc_tx, acc_rx) = oneshot::channel();
        pending_accepts.lock().await.insert(file_id.clone(), acc_tx);
        let (ack_tx, ack_rx) = oneshot::channel();
        pending_acks.lock().await.insert(file_id.clone(), ack_tx);

        writer
            .send_control(&ControlMessage::FileOffer {
                item_id: item_id.to_string(),
                file_id: file_id.clone(),
                file_name,
                file_size,
                mime_type,
                sha256_hex: sha256_hex.clone(),
                created_at_ms,
            })
            .await?;

        let _resume = tokio::time::timeout(Duration::from_secs(15), acc_rx)
            .await
            .context("timed out waiting for peer FileAccept")??;

        let file = tokio::fs::File::open(path).await?;
        let mut reader = BufReader::with_capacity(WIFI_CHUNK_SIZE, file);
        let mut buf = vec![0u8; WIFI_CHUNK_SIZE];
        let mut offset = 0u64;
        let mut last_emit = Instant::now();

        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            writer
                .send_file_chunk(&FileChunkFrame {
                    file_id: file_uuid,
                    offset,
                    data: buf[..n].to_vec(),
                })
                .await?;
            offset += n as u64;
            item.bytes_transferred = offset;
            if last_emit.elapsed() >= Duration::from_millis(120) {
                last_emit = Instant::now();
                let _ = self.store.update_feed_progress(
                    &item.id,
                    offset,
                    TransferStatus::Transferring,
                    None,
                );
                let _ = self.events_tx.send(EngineEvent::FeedItemProgress(item.clone()));
            }
        }

        writer
            .send_control(&ControlMessage::FileComplete {
                file_id,
                sha256_hex,
            })
            .await?;

        tokio::time::timeout(Duration::from_secs(30), ack_rx)
            .await
            .context("timed out waiting for peer FileAck")???;

        item.status = TransferStatus::Completed;
        item.bytes_transferred = offset;
        self.store.update_feed_progress(
            &item.id,
            offset,
            TransferStatus::Completed,
            None,
        )?;
        let _ = self.events_tx.send(EngineEvent::FeedItemProgress(item));
        Ok(())
    }

    pub async fn send_text(&self, text: String) -> Result<FeedItem> {
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            bail!("cannot send empty message");
        }
        let url = detect_link(&trimmed);
        let kind = if url.is_some() {
            FeedItemKind::Link
        } else {
            FeedItemKind::Text
        };
        let item_id = Uuid::new_v4().to_string();
        let created_at_ms = Utc::now().timestamp_millis();

        let peers = self.peers.read().await;
        if let Some(peer) = peers.values().next() {
            let (tx, rx) = oneshot::channel();
            peer.cmd_tx
                .send(OutboundCmd::SendText {
                    item_id: item_id.clone(),
                    kind,
                    text: Some(trimmed.clone()),
                    url: url.clone(),
                    created_at_ms,
                    reply: tx,
                })
                .await
                .map_err(|_| anyhow!("peer channel closed"))?;
            let peer_id = peer.snapshot.device_id.clone();
            let peer_name = peer.snapshot.device_name.clone();
            let transport = peer.snapshot.transport;
            drop(peers);

            rx.await??;
            let item = FeedItem {
                id: item_id,
                peer_id,
                peer_name,
                direction: TransferDirection::Outgoing,
                kind,
                text: Some(trimmed),
                url,
                file_name: None,
                file_size: None,
                mime_type: None,
                local_path: None,
                sha256: None,
                transport,
                status: TransferStatus::Completed,
                bytes_transferred: 0,
                created_at_ms,
            };
            self.store.upsert_feed_item(&item)?;
            let _ = self.events_tx.send(EngineEvent::FeedItemAdded(item.clone()));
            Ok(item)
        } else {
            // Even if no native peer is currently connected, save to local feed so Mobile Web UI sees it immediately!
            drop(peers);
            let item = FeedItem {
                id: item_id,
                peer_id: "web".to_string(),
                peer_name: self.identity.device_name.clone(),
                direction: TransferDirection::Outgoing,
                kind,
                text: Some(trimmed),
                url,
                file_name: None,
                file_size: None,
                mime_type: None,
                local_path: None,
                sha256: None,
                transport: TransportKind::Web,
                status: TransferStatus::Completed,
                bytes_transferred: 0,
                created_at_ms,
            };
            self.store.upsert_feed_item(&item)?;
            let _ = self.events_tx.send(EngineEvent::FeedItemAdded(item.clone()));
            Ok(item)
        }
    }

    pub async fn send_file(&self, path: PathBuf) -> Result<()> {
        if !path.is_file() {
            bail!("not a file: {}", path.display());
        }
        let item_id = Uuid::new_v4().to_string();

        let peers = self.peers.read().await;
        if let Some(peer) = peers.values().next() {
            let (tx, rx) = oneshot::channel();
            peer.cmd_tx
                .send(OutboundCmd::SendFile {
                    item_id,
                    path,
                    reply: tx,
                })
                .await
                .map_err(|_| anyhow!("peer channel closed"))?;
            drop(peers);
            rx.await??;
            return Ok(());
        }
        drop(peers);

        // No native peer socket connected -> publish to the feed so Mobile Web UI can download it at full speed!
        let meta = tokio::fs::metadata(&path).await?;
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let (mime_type, kind) = classify_mime(&file_name, None);
        let item = FeedItem {
            id: item_id,
            peer_id: "web".to_string(),
            peer_name: self.identity.device_name.clone(),
            direction: TransferDirection::Outgoing,
            kind,
            text: None,
            url: None,
            file_name: Some(file_name),
            file_size: Some(meta.len()),
            mime_type: Some(mime_type),
            local_path: Some(path.to_string_lossy().to_string()),
            sha256: None,
            transport: TransportKind::Web,
            status: TransferStatus::Completed,
            bytes_transferred: meta.len(),
            created_at_ms: Utc::now().timestamp_millis(),
        };
        self.store.upsert_feed_item(&item)?;
        let _ = self.events_tx.send(EngineEvent::FeedItemAdded(item));
        Ok(())
    }
}

async fn hash_file_streaming(path: &Path) -> Result<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 512 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sanitize_file_name(raw: &str) -> String {
    let name = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.bin");
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    if cleaned.trim().is_empty() {
        "file.bin".to_string()
    } else {
        cleaned
    }
}

pub fn unique_dest_path(dir: &Path, file_name: &str) -> PathBuf {
    let candidate = dir.join(file_name);
    if !candidate.exists() {
        return candidate;
    }
    let stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = Path::new(file_name)
        .extension()
        .and_then(|s| s.to_str());
    for i in 1..10_000 {
        let next = match ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let p = dir.join(next);
        if !p.exists() {
            return p;
        }
    }
    dir.join(format!("{}-{stem}", Uuid::new_v4()))
}
