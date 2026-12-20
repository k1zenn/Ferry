pub mod codec;
pub mod crypto;
pub mod protocol;
pub mod store;

pub use codec::{
    client_auth_handshake, client_pair_handshake, server_handshake, ConnectedPeer, DecodedFrame,
    FrameReader, FrameWriter, ServerHandshakeOutcome,
};
pub use protocol::{
    classify_mime, detect_link, ControlMessage, FeedItemKind, FileChunkFrame, PacketKind,
    TransferDirection, TransferStatus, TransportKind, BT_CHUNK_SIZE, FERRY_DEFAULT_TCP_PORT,
    FERRY_MAGIC, FERRY_MDNS_SERVICE, FERRY_PROTOCOL_VERSION, FERRY_RFCOMM_UUID, WIFI_CHUNK_SIZE,
};
pub use store::{AppSettings, FeedItem, FerryStore, LocalIdentity, PairedDevice};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn pairing_and_authenticated_session_roundtrip() {
        let store_pc = FerryStore::open_in_memory().unwrap();
        let store_phone = FerryStore::open_in_memory().unwrap();

        let id_pc = store_pc
            .get_or_create_identity("Windows-Laptop", "windows")
            .unwrap();
        let id_phone = store_phone
            .get_or_create_identity("Pixel-Phone", "android")
            .unwrap();

        let pin = "482910";

        // 1. Pair over an in-memory duplex stream
        let (pc_stream, phone_stream) = duplex(64 * 1024);
        let (pc_r, pc_w) = tokio::io::split(pc_stream);
        let (ph_r, ph_w) = tokio::io::split(phone_stream);

        let pc_store_clone = store_pc.clone();
        let pc_id_clone = id_pc.clone();
        let pc_task = tokio::spawn(async move {
            server_handshake(
                pc_r,
                pc_w,
                &pc_id_clone,
                &pc_store_clone,
                Some(pin),
                vec!["192.168.1.10".into()],
                47379,
                None,
            )
            .await
            .unwrap()
        });

        let (phone_peer, mut ph_reader, mut ph_writer) = client_pair_handshake(
            ph_r,
            ph_w,
            &id_phone,
            &store_phone,
            pin,
            None,
        )
        .await
        .unwrap();

        let ServerHandshakeOutcome::Connected {
            peer: pc_peer,
            reader: mut pc_reader,
            writer: mut pc_writer,
        } = pc_task.await.unwrap();

        assert!(pc_peer.just_paired);
        assert!(phone_peer.just_paired);
        assert_eq!(pc_peer.device.device_id, id_phone.device_id);
        assert_eq!(phone_peer.device.device_id, id_pc.device_id);

        // Exchange encrypted messages immediately post-pairing
        ph_writer
            .send_control(&ControlMessage::ChatItem {
                item_id: "item-1".into(),
                sender_id: id_phone.device_id.clone(),
                sender_name: id_phone.device_name.clone(),
                kind: FeedItemKind::Link,
                text: Some("https://rust-lang.org".into()),
                url: Some("https://rust-lang.org".into()),
                created_at_ms: 123456,
            })
            .await
            .unwrap();

        match pc_reader.recv_frame().await.unwrap() {
            DecodedFrame::Control(ControlMessage::ChatItem { url, .. }) => {
                assert_eq!(url.as_deref(), Some("https://rust-lang.org"));
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        // Send encrypted binary file chunk PC -> Phone
        let file_uuid = uuid::Uuid::new_v4();
        pc_writer
            .send_file_chunk(&FileChunkFrame {
                file_id: file_uuid,
                offset: 0,
                data: b"hello ferry binary chunk".to_vec(),
            })
            .await
            .unwrap();

        match ph_reader.recv_frame().await.unwrap() {
            DecodedFrame::FileChunk(chunk) => {
                assert_eq!(chunk.file_id, file_uuid);
                assert_eq!(chunk.data, b"hello ferry binary chunk");
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        // 2. Subsequent session authentication without PIN
        let (pc_stream2, phone_stream2) = duplex(64 * 1024);
        let (pc_r2, pc_w2) = tokio::io::split(pc_stream2);
        let (ph_r2, ph_w2) = tokio::io::split(phone_stream2);

        let pc_task2 = tokio::spawn(async move {
            server_handshake(
                pc_r2,
                pc_w2,
                &id_pc,
                &store_pc,
                None,
                vec!["192.168.1.10".into()],
                47379,
                None,
            )
            .await
            .unwrap()
        });

        let paired_list = store_phone.list_paired_devices().unwrap();
        let (peer2, _r2, mut w2) = client_auth_handshake(
            ph_r2,
            ph_w2,
            &id_phone,
            &paired_list,
            vec!["192.168.1.25".into()],
            47379,
        )
        .await
        .unwrap();

        let ServerHandshakeOutcome::Connected {
            peer: pc_peer2,
            reader: mut r2,
            writer: _w2_pc,
        } = pc_task2.await.unwrap();

        assert!(!peer2.just_paired);
        assert_eq!(pc_peer2.peer_lan_addrs, vec!["192.168.1.25"]);
        assert_eq!(peer2.peer_lan_addrs, vec!["192.168.1.10"]);

        w2.send_control(&ControlMessage::Ping { ts_ms: 999 })
            .await
            .unwrap();
        match r2.recv_control().await.unwrap() {
            ControlMessage::Ping { ts_ms } => assert_eq!(ts_ms, 999),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[tokio::test]
    async fn wrong_pin_is_rejected() {
        let store_pc = FerryStore::open_in_memory().unwrap();
        let store_phone = FerryStore::open_in_memory().unwrap();
        let id_pc = store_pc.get_or_create_identity("PC", "windows").unwrap();
        let id_phone = store_phone.get_or_create_identity("Phone", "android").unwrap();

        let (pc_stream, phone_stream) = duplex(16 * 1024);
        let (pc_r, pc_w) = tokio::io::split(pc_stream);
        let (ph_r, ph_w) = tokio::io::split(phone_stream);

        let pc_task = tokio::spawn(async move {
            server_handshake(
                pc_r,
                pc_w,
                &id_pc,
                &store_pc,
                Some("111111"),
                vec![],
                47379,
                None,
            )
            .await
        });

        let res = client_pair_handshake(ph_r, ph_w, &id_phone, &store_phone, "999999", None).await;
        assert!(res.is_err());
        assert!(pc_task.await.unwrap().is_err());
    }
}
