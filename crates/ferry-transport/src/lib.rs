pub mod engine;
pub mod lan;
pub mod web;
pub mod wifi_direct;

pub use engine::{
    ConnectedPeerSnapshot, EngineEvent, FerryEngine, NetworkSnapshot, PairingSnapshot,
};
pub use lan::DiscoveredLanPeer;
pub use wifi_direct::WifiDirectSessionInfo;

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_core::{FeedItemKind, TransferStatus};
    use tokio::time::Duration;

    #[tokio::test]
    async fn engine_tcp_pair_text_and_file_transfer() {
        let dir_a = std::env::temp_dir().join(format!("ferry-test-a-{}", uuid::Uuid::new_v4()));
        let dir_b = std::env::temp_dir().join(format!("ferry-test-b-{}", uuid::Uuid::new_v4()));
        let save_a = dir_a.join("downloads");
        std::fs::create_dir_all(&save_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let eng_a = FerryEngine::open(&dir_a.join("a.db"), "WinPC").unwrap();
        let mut settings_a = eng_a.store.get_settings().unwrap();
        settings_a.tcp_port = 0;
        settings_a.save_dir = save_a.to_string_lossy().to_string();
        eng_a.store.save_settings(&settings_a).unwrap();
        eng_a.start().await.unwrap();

        let eng_b = FerryEngine::open(&dir_b.join("b.db"), "AndroidPhone").unwrap();
        let mut settings_b = eng_b.store.get_settings().unwrap();
        settings_b.tcp_port = 0;
        eng_b.store.save_settings(&settings_b).unwrap();
        eng_b.start().await.unwrap();

        let snap_a = eng_a.snapshot().await;
        let pairing = eng_a.open_pairing().await;
        let pin = pairing.pin.unwrap();

        let addr_a = format!("127.0.0.1:{}", snap_a.tcp_port);
        eng_b.pair_lan(&addr_a, &pin).await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Send a link from B -> A
        eng_b
            .send_text("https://github.com/Martichou/rquickshare".to_string())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;

        let feed_a = eng_a.store.list_feed_items(10).unwrap();
        assert_eq!(feed_a.len(), 1);
        assert_eq!(feed_a[0].kind, FeedItemKind::Link);
        assert_eq!(
            feed_a[0].url.as_deref(),
            Some("https://github.com/Martichou/rquickshare")
        );

        // Send a 2.5 MB file from B -> A (multiple chunks!)
        let test_file = dir_b.join("sample.bin");
        let payload = vec![0xABu8; 2_500_000];
        std::fs::write(&test_file, &payload).unwrap();

        eng_b.send_file(test_file).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let feed_a2 = eng_a.store.list_feed_items(10).unwrap();
        assert_eq!(feed_a2.len(), 2);
        let received = &feed_a2[1];
        assert_eq!(received.status, TransferStatus::Completed);
        assert_eq!(received.bytes_transferred, 2_500_000);
        let saved_bytes = std::fs::read(received.local_path.as_ref().unwrap()).unwrap();
        assert_eq!(saved_bytes, payload);

        drop(eng_a);
        drop(eng_b);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn web_ui_rejects_bad_token_and_accepts_text() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!("ferry-web-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let eng = FerryEngine::open(&dir.join("w.db"), "WinPC").unwrap();
        let mut settings = eng.store.get_settings().unwrap();
        settings.tcp_port = 0;
        eng.store.save_settings(&settings).unwrap();
        eng.start().await.unwrap();

        let snap = eng.snapshot().await;
        let addr = format!("127.0.0.1:{}", snap.web_port);

        // 1. Unauthorized request -> 401
        let mut s1 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        s1.write_all(b"GET /api/feed?token=wrong HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).await.unwrap();
        assert!(resp1.starts_with("HTTP/1.1 401"));

        // 2. Authorized POST /api/text -> 200 and stored in FeedStore
        let body = r#"{"text":"https://crates.io"}"#;
        let req = format!(
            "POST /api/text?token={} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            snap.web_token,
            body.len(),
            body
        );
        let mut s2 = tokio::net::TcpStream::connect(&addr).await.unwrap();
        s2.write_all(req.as_bytes()).await.unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200"));

        let items = eng.store.list_feed_items(10).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, FeedItemKind::Link);
        assert_eq!(items[0].url.as_deref(), Some("https://crates.io"));

        drop(eng);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
