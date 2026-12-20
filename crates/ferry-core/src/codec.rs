use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{
    b64_decode, b64_encode, compute_pair_tag, compute_session_auth_tag, derive_master_key,
    derive_pin_key, random_bytes, verify_tag_eq, EphemeralKeyPair, RxCipher, SessionCipher,
    TxCipher,
};
use crate::protocol::{
    ControlMessage, FileChunkFrame, PacketKind, FERRY_MAGIC, MAX_FRAME_SIZE,
};
use crate::store::{FerryStore, LocalIdentity, PairedDevice};

#[derive(Debug)]
pub enum DecodedFrame {
    Control(ControlMessage),
    FileChunk(FileChunkFrame),
}

pub async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: PacketKind,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > MAX_FRAME_SIZE {
        bail!("frame too large: {} bytes", payload.len());
    }
    let len = payload.len() as u32;
    let mut header = [0u8; 9];
    header[0..4].copy_from_slice(&FERRY_MAGIC);
    header[4] = kind as u8;
    header[5..9].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_raw_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(PacketKind, Vec<u8>)> {
    let mut header = [0u8; 9];
    reader.read_exact(&mut header).await?;
    if header[0..4] != FERRY_MAGIC {
        bail!("invalid ferry magic header: {:?}", &header[0..4]);
    }
    let kind = PacketKind::try_from(header[4])?;
    let len = u32::from_be_bytes(header[5..9].try_into()?) as usize;
    if len > MAX_FRAME_SIZE {
        bail!("incoming frame exceeds max size: {len} bytes");
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok((kind, payload))
}

pub struct FrameWriter<W> {
    inner: W,
    cipher: Option<TxCipher>,
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    pub fn plaintext(inner: W) -> Self {
        Self {
            inner,
            cipher: None,
        }
    }

    pub fn encrypted(inner: W, cipher: TxCipher) -> Self {
        Self {
            inner,
            cipher: Some(cipher),
        }
    }

    pub fn set_cipher(&mut self, cipher: TxCipher) {
        self.cipher = Some(cipher);
    }

    pub async fn send_control(&mut self, msg: &ControlMessage) -> Result<()> {
        let json = serde_json::to_vec(msg)?;
        let payload = match &mut self.cipher {
            Some(c) => c.encrypt(&json)?,
            None => json,
        };
        write_raw_frame(&mut self.inner, PacketKind::Control, &payload).await
    }

    pub async fn send_file_chunk(&mut self, chunk: &FileChunkFrame) -> Result<()> {
        let raw = chunk.encode();
        let payload = match &mut self.cipher {
            Some(c) => c.encrypt(&raw)?,
            None => raw,
        };
        write_raw_frame(&mut self.inner, PacketKind::FileChunk, &payload).await
    }
}

pub struct FrameReader<R> {
    inner: R,
    cipher: Option<RxCipher>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn plaintext(inner: R) -> Self {
        Self {
            inner,
            cipher: None,
        }
    }

    pub fn encrypted(inner: R, cipher: RxCipher) -> Self {
        Self {
            inner,
            cipher: Some(cipher),
        }
    }

    pub fn set_cipher(&mut self, cipher: RxCipher) {
        self.cipher = Some(cipher);
    }

    pub async fn recv_frame(&mut self) -> Result<DecodedFrame> {
        let (kind, raw) = read_raw_frame(&mut self.inner).await?;
        let plain = match &mut self.cipher {
            Some(c) => c.decrypt(&raw)?,
            None => raw,
        };
        match kind {
            PacketKind::Control => {
                let msg: ControlMessage =
                    serde_json::from_slice(&plain).context("invalid control JSON")?;
                Ok(DecodedFrame::Control(msg))
            }
            PacketKind::FileChunk => {
                let chunk = FileChunkFrame::decode(&plain)?;
                Ok(DecodedFrame::FileChunk(chunk))
            }
        }
    }

    pub async fn recv_control(&mut self) -> Result<ControlMessage> {
        match self.recv_frame().await? {
            DecodedFrame::Control(m) => Ok(m),
            DecodedFrame::FileChunk(_) => bail!("expected control frame, got file chunk"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectedPeer {
    pub device: PairedDevice,
    pub peer_lan_addrs: Vec<String>,
    pub peer_tcp_port: u16,
    pub just_paired: bool,
}

pub enum ServerHandshakeOutcome<R, W> {
    Connected {
        peer: ConnectedPeer,
        reader: FrameReader<R>,
        writer: FrameWriter<W>,
    },
}

pub async fn server_handshake<R, W>(
    reader_stream: R,
    writer_stream: W,
    identity: &LocalIdentity,
    store: &FerryStore,
    active_pin: Option<&str>,
    local_lan_addrs: Vec<String>,
    local_tcp_port: u16,
    peer_bt_addr: Option<String>,
) -> Result<ServerHandshakeOutcome<R, W>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = FrameReader::plaintext(reader_stream);
    let mut writer = FrameWriter::plaintext(writer_stream);

    let first = reader.recv_control().await?;
    match first {
        ControlMessage::PairRequest {
            device_id,
            device_name,
            platform,
            eph_pubkey_b64,
            nonce_b64,
        } => {
            let pin = active_pin.ok_or_else(|| anyhow!("pairing is not currently open"))?;
            let client_eph = b64_decode(&eph_pubkey_b64)?;
            let client_nonce = b64_decode(&nonce_b64)?;

            let server_kp = EphemeralKeyPair::generate();
            let server_eph = server_kp.public_sec1.clone();
            let server_nonce = random_bytes::<16>();
            let salt = random_bytes::<16>();

            writer
                .send_control(&ControlMessage::PairChallenge {
                    device_id: identity.device_id.clone(),
                    device_name: identity.device_name.clone(),
                    platform: identity.platform.clone(),
                    eph_pubkey_b64: server_kp.public_b64(),
                    nonce_b64: b64_encode(&server_nonce),
                    salt_b64: b64_encode(&salt),
                })
                .await?;

            let pin_key = derive_pin_key(pin, &salt)?;
            let ecdh_secret = server_kp.diffie_hellman(&client_eph)?;

            let verify_msg = reader.recv_control().await?;
            let client_tag = match verify_msg {
                ControlMessage::PairVerify { auth_tag_b64 } => b64_decode(&auth_tag_b64)?,
                other => bail!("expected PairVerify, got {other:?}"),
            };

            let expected_client_tag = compute_pair_tag(
                &pin_key,
                b"ferry-pair-client-v1",
                &client_eph,
                &server_eph,
                &client_nonce,
                &server_nonce,
            )?;

            if !verify_tag_eq(&client_tag, &expected_client_tag) {
                writer
                    .send_control(&ControlMessage::PairConfirm {
                        auth_tag_b64: String::new(),
                        ok: false,
                        error: Some("invalid pairing PIN".to_string()),
                    })
                    .await?;
                bail!("pairing PIN verification failed for {device_name}");
            }

            let server_tag = compute_pair_tag(
                &pin_key,
                b"ferry-pair-server-v1",
                &client_eph,
                &server_eph,
                &client_nonce,
                &server_nonce,
            )?;

            let master_key =
                derive_master_key(&ecdh_secret, &pin_key, &client_nonce, &server_nonce)?;

            writer
                .send_control(&ControlMessage::PairConfirm {
                    auth_tag_b64: b64_encode(&server_tag),
                    ok: true,
                    error: None,
                })
                .await?;

            let dev = store.save_paired_key(
                &device_id,
                &device_name,
                &platform,
                &master_key,
                peer_bt_addr,
            )?;

            let session = SessionCipher::derive(
                &ecdh_secret,
                &master_key,
                &client_nonce,
                &server_nonce,
                false,
            )?;
            let (tx, rx) = session.split();
            writer.set_cipher(tx);
            reader.set_cipher(rx);

            Ok(ServerHandshakeOutcome::Connected {
                peer: ConnectedPeer {
                    device: dev,
                    peer_lan_addrs: Vec::new(),
                    peer_tcp_port: 0,
                    just_paired: true,
                },
                reader,
                writer,
            })
        }
        ControlMessage::Hello {
            device_id,
            device_name,
            platform,
            eph_pubkey_b64,
            nonce_b64,
            lan_addrs,
            tcp_port,
        } => {
            let Some(mut paired) = store.get_paired_device(&device_id)? else {
                let _ = writer
                    .send_control(&ControlMessage::AuthReject {
                        reason: "device not paired".to_string(),
                    })
                    .await;
                bail!("rejected unpaired device {device_id} ({device_name})");
            };

            let master_key = paired.master_key()?;
            let client_eph = b64_decode(&eph_pubkey_b64)?;
            let client_nonce = b64_decode(&nonce_b64)?;

            let server_kp = EphemeralKeyPair::generate();
            let server_eph = server_kp.public_sec1.clone();
            let server_nonce = random_bytes::<16>();

            let server_tag = compute_session_auth_tag(
                &master_key,
                b"ferry-auth-server-v1",
                &client_eph,
                &server_eph,
                &client_nonce,
                &server_nonce,
            )?;

            writer
                .send_control(&ControlMessage::HelloAck {
                    device_id: identity.device_id.clone(),
                    device_name: identity.device_name.clone(),
                    platform: identity.platform.clone(),
                    eph_pubkey_b64: server_kp.public_b64(),
                    nonce_b64: b64_encode(&server_nonce),
                    auth_tag_b64: b64_encode(&server_tag),
                    lan_addrs: local_lan_addrs,
                    tcp_port: local_tcp_port,
                })
                .await?;

            let confirm = reader.recv_control().await?;
            let client_tag = match confirm {
                ControlMessage::AuthConfirm { auth_tag_b64 } => b64_decode(&auth_tag_b64)?,
                ControlMessage::AuthReject { reason } => bail!("peer rejected auth: {reason}"),
                other => bail!("expected AuthConfirm, got {other:?}"),
            };

            let expected_client_tag = compute_session_auth_tag(
                &master_key,
                b"ferry-auth-client-v1",
                &client_eph,
                &server_eph,
                &client_nonce,
                &server_nonce,
            )?;

            if !verify_tag_eq(&client_tag, &expected_client_tag) {
                bail!("session auth verification failed for {device_name}");
            }

            if paired.device_name != device_name || peer_bt_addr.is_some() {
                paired.device_name = device_name;
                paired.platform = platform;
                if peer_bt_addr.is_some() {
                    paired.bt_address = peer_bt_addr;
                }
                store.save_paired_device(&paired)?;
            }

            let ecdh_secret = server_kp.diffie_hellman(&client_eph)?;
            let session = SessionCipher::derive(
                &ecdh_secret,
                &master_key,
                &client_nonce,
                &server_nonce,
                false,
            )?;
            let (tx, rx) = session.split();
            writer.set_cipher(tx);
            reader.set_cipher(rx);

            Ok(ServerHandshakeOutcome::Connected {
                peer: ConnectedPeer {
                    device: paired,
                    peer_lan_addrs: lan_addrs,
                    peer_tcp_port: tcp_port,
                    just_paired: false,
                },
                reader,
                writer,
            })
        }
        other => bail!("unexpected initial handshake frame: {other:?}"),
    }
}

pub async fn client_pair_handshake<R, W>(
    reader_stream: R,
    writer_stream: W,
    identity: &LocalIdentity,
    store: &FerryStore,
    pin: &str,
    peer_bt_addr: Option<String>,
) -> Result<(ConnectedPeer, FrameReader<R>, FrameWriter<W>)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = FrameReader::plaintext(reader_stream);
    let mut writer = FrameWriter::plaintext(writer_stream);

    let client_kp = EphemeralKeyPair::generate();
    let client_eph = client_kp.public_sec1.clone();
    let client_nonce = random_bytes::<16>();

    writer
        .send_control(&ControlMessage::PairRequest {
            device_id: identity.device_id.clone(),
            device_name: identity.device_name.clone(),
            platform: identity.platform.clone(),
            eph_pubkey_b64: client_kp.public_b64(),
            nonce_b64: b64_encode(&client_nonce),
        })
        .await?;

    let challenge = reader.recv_control().await?;
    let (server_id, server_name, server_platform, server_eph, server_nonce, salt) = match challenge {
        ControlMessage::PairChallenge {
            device_id,
            device_name,
            platform,
            eph_pubkey_b64,
            nonce_b64,
            salt_b64,
        } => (
            device_id,
            device_name,
            platform,
            b64_decode(&eph_pubkey_b64)?,
            b64_decode(&nonce_b64)?,
            b64_decode(&salt_b64)?,
        ),
        other => bail!("expected PairChallenge, got {other:?}"),
    };

    let pin_key = derive_pin_key(pin, &salt)?;
    let ecdh_secret = client_kp.diffie_hellman(&server_eph)?;

    let client_tag = compute_pair_tag(
        &pin_key,
        b"ferry-pair-client-v1",
        &client_eph,
        &server_eph,
        &client_nonce,
        &server_nonce,
    )?;

    writer
        .send_control(&ControlMessage::PairVerify {
            auth_tag_b64: b64_encode(&client_tag),
        })
        .await?;

    let confirm = reader.recv_control().await?;
    match confirm {
        ControlMessage::PairConfirm {
            auth_tag_b64,
            ok,
            error,
        } => {
            if !ok {
                bail!(
                    "pairing rejected: {}",
                    error.unwrap_or_else(|| "unknown error".into())
                );
            }
            let server_tag = b64_decode(&auth_tag_b64)?;
            let expected_server_tag = compute_pair_tag(
                &pin_key,
                b"ferry-pair-server-v1",
                &client_eph,
                &server_eph,
                &client_nonce,
                &server_nonce,
            )?;
            if !verify_tag_eq(&server_tag, &expected_server_tag) {
                bail!("server PIN authentication tag mismatch");
            }
        }
        other => bail!("expected PairConfirm, got {other:?}"),
    }

    let master_key = derive_master_key(&ecdh_secret, &pin_key, &client_nonce, &server_nonce)?;
    let dev = store.save_paired_key(
        &server_id,
        &server_name,
        &server_platform,
        &master_key,
        peer_bt_addr,
    )?;

    let session = SessionCipher::derive(
        &ecdh_secret,
        &master_key,
        &client_nonce,
        &server_nonce,
        true,
    )?;
    let (tx, rx) = session.split();
    writer.set_cipher(tx);
    reader.set_cipher(rx);

    Ok((
        ConnectedPeer {
            device: dev,
            peer_lan_addrs: Vec::new(),
            peer_tcp_port: 0,
            just_paired: true,
        },
        reader,
        writer,
    ))
}

pub async fn client_auth_handshake<R, W>(
    reader_stream: R,
    writer_stream: W,
    identity: &LocalIdentity,
    paired_devices: &[PairedDevice],
    local_lan_addrs: Vec<String>,
    local_tcp_port: u16,
) -> Result<(ConnectedPeer, FrameReader<R>, FrameWriter<W>)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = FrameReader::plaintext(reader_stream);
    let mut writer = FrameWriter::plaintext(writer_stream);

    let client_kp = EphemeralKeyPair::generate();
    let client_eph = client_kp.public_sec1.clone();
    let client_nonce = random_bytes::<16>();

    writer
        .send_control(&ControlMessage::Hello {
            device_id: identity.device_id.clone(),
            device_name: identity.device_name.clone(),
            platform: identity.platform.clone(),
            eph_pubkey_b64: client_kp.public_b64(),
            nonce_b64: b64_encode(&client_nonce),
            lan_addrs: local_lan_addrs,
            tcp_port: local_tcp_port,
        })
        .await?;

    let ack = reader.recv_control().await?;
    let (
        server_id,
        _server_name,
        _server_platform,
        server_eph,
        server_nonce,
        server_tag,
        peer_lan_addrs,
        peer_tcp_port,
    ) = match ack {
        ControlMessage::HelloAck {
            device_id,
            device_name,
            platform,
            eph_pubkey_b64,
            nonce_b64,
            auth_tag_b64,
            lan_addrs,
            tcp_port,
        } => (
            device_id,
            device_name,
            platform,
            b64_decode(&eph_pubkey_b64)?,
            b64_decode(&nonce_b64)?,
            b64_decode(&auth_tag_b64)?,
            lan_addrs,
            tcp_port,
        ),
        ControlMessage::AuthReject { reason } => bail!("server rejected auth: {reason}"),
        other => bail!("expected HelloAck, got {other:?}"),
    };

    let paired = paired_devices
        .iter()
        .find(|d| d.device_id == server_id)
        .ok_or_else(|| anyhow!("peer {server_id} is not paired"))?
        .clone();

    let master_key = paired.master_key()?;
    let expected_server_tag = compute_session_auth_tag(
        &master_key,
        b"ferry-auth-server-v1",
        &client_eph,
        &server_eph,
        &client_nonce,
        &server_nonce,
    )?;

    if !verify_tag_eq(&server_tag, &expected_server_tag) {
        let _ = writer
            .send_control(&ControlMessage::AuthReject {
                reason: "server auth tag invalid".into(),
            })
            .await;
        bail!("server auth tag invalid");
    }

    let client_tag = compute_session_auth_tag(
        &master_key,
        b"ferry-auth-client-v1",
        &client_eph,
        &server_eph,
        &client_nonce,
        &server_nonce,
    )?;

    writer
        .send_control(&ControlMessage::AuthConfirm {
            auth_tag_b64: b64_encode(&client_tag),
        })
        .await?;

    let ecdh_secret = client_kp.diffie_hellman(&server_eph)?;
    let session = SessionCipher::derive(
        &ecdh_secret,
        &master_key,
        &client_nonce,
        &server_nonce,
        true,
    )?;
    let (tx, rx) = session.split();
    writer.set_cipher(tx);
    reader.set_cipher(rx);

    Ok((
        ConnectedPeer {
            device: paired,
            peer_lan_addrs,
            peer_tcp_port,
            just_paired: false,
        },
        reader,
        writer,
    ))
}
