use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use axum::body::Body;
use axum::extract::{
    ws::{Message, WebSocket, WebSocketUpgrade},
    DefaultBodyLimit, Multipart, Path as AxumPath, Query, State,
};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Router;
use chrono::Utc;
use ferry_core::{
    classify_mime, detect_link, FeedItem, FeedItemKind, TransferDirection, TransferStatus,
    TransportKind,
};
use futures::stream;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::engine::{sanitize_file_name, unique_dest_path, EngineEvent, FerryEngine};

const INDEX_HTML: &str = include_str!("mobile_web.html");

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
struct TextPayload {
    text: String,
}

fn check_token(engine: &FerryEngine, q: &TokenQuery) -> Result<(), StatusCode> {
    if q.token.as_deref() == Some(engine.web_token()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

pub async fn start_web_server(engine: FerryEngine, preferred_port: u16) -> Result<u16> {
    let app = Router::new()
        .route("/", get(index_handler))
        .route("/api/feed", get(feed_handler))
        .route("/api/text", post(text_handler))
        .route("/api/upload", post(upload_handler))
        .route("/api/files/{id}", get(download_handler))
        .route("/ws", get(ws_handler))
        .layer(DefaultBodyLimit::disable())
        .with_state(engine);

    let listener = match TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], preferred_port))).await {
        Ok(l) => l,
        Err(_) => TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0))).await?,
    };
    let port = listener.local_addr()?.port();

    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::warn!("web server stopped: {e}");
        }
    });

    Ok(port)
}

async fn index_handler(
    State(engine): State<FerryEngine>,
    Query(q): Query<TokenQuery>,
) -> Result<Html<&'static str>, StatusCode> {
    check_token(&engine, &q)?;
    Ok(Html(INDEX_HTML))
}

async fn feed_handler(
    State(engine): State<FerryEngine>,
    Query(q): Query<TokenQuery>,
) -> Result<Json<Vec<FeedItem>>, StatusCode> {
    check_token(&engine, &q)?;
    let items = engine
        .store
        .list_feed_items(100)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(items))
}

async fn text_handler(
    State(engine): State<FerryEngine>,
    Query(q): Query<TokenQuery>,
    Json(payload): Json<TextPayload>,
) -> Result<Json<FeedItem>, StatusCode> {
    check_token(&engine, &q)?;
    let trimmed = payload.text.trim().to_string();
    if trimmed.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let url = detect_link(&trimmed);
    let kind = if url.is_some() {
        FeedItemKind::Link
    } else {
        FeedItemKind::Text
    };
    let item = FeedItem {
        id: Uuid::new_v4().to_string(),
        peer_id: "android-web".to_string(),
        peer_name: "Phone (Web)".to_string(),
        direction: TransferDirection::Incoming,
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
        created_at_ms: Utc::now().timestamp_millis(),
    };
    engine
        .store
        .upsert_feed_item(&item)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let _ = engine.events_tx.send(EngineEvent::FeedItemAdded(item.clone()));
    let _ = engine
        .events_tx
        .send(EngineEvent::IncomingTextOrLink(item.clone()));
    Ok(Json(item))
}

async fn upload_handler(
    State(engine): State<FerryEngine>,
    Query(q): Query<TokenQuery>,
    mut multipart: Multipart,
) -> Result<Json<Vec<FeedItem>>, StatusCode> {
    check_token(&engine, &q)?;
    let settings = engine
        .store
        .get_settings()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let save_dir = PathBuf::from(&settings.save_dir);
    tokio::fs::create_dir_all(&save_dir)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut saved_items = Vec::new();

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        let raw_name = field.file_name().unwrap_or("upload.bin").to_string();
        let safe_name = sanitize_file_name(&raw_name);
        let content_type = field.content_type().map(|s| s.to_string());
        let (mime_type, kind) = classify_mime(&safe_name, content_type.as_deref());

        let item_id = Uuid::new_v4().to_string();
        let final_path = unique_dest_path(&save_dir, &safe_name);
        let temp_path = save_dir.join(format!(".ferry-web-{item_id}"));

        let file = tokio::fs::File::create(&temp_path)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut writer = BufWriter::with_capacity(512 * 1024, file);
        let mut hasher = Sha256::new();
        let mut total_bytes = 0u64;

        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)?
        {
            writer
                .write_all(&chunk)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            hasher.update(&chunk);
            total_bytes += chunk.len() as u64;
        }
        writer
            .flush()
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        drop(writer);

        tokio::fs::rename(&temp_path, &final_path)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

        let sha = hex::encode(hasher.finalize());
        let item = FeedItem {
            id: item_id,
            peer_id: "android-web".to_string(),
            peer_name: "Phone (Web)".to_string(),
            direction: TransferDirection::Incoming,
            kind,
            text: None,
            url: None,
            file_name: Some(safe_name),
            file_size: Some(total_bytes),
            mime_type: Some(mime_type),
            local_path: Some(final_path.to_string_lossy().to_string()),
            sha256: Some(sha),
            transport: TransportKind::Web,
            status: TransferStatus::Completed,
            bytes_transferred: total_bytes,
            created_at_ms: Utc::now().timestamp_millis(),
        };
        engine
            .store
            .upsert_feed_item(&item)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let _ = engine.events_tx.send(EngineEvent::FeedItemAdded(item.clone()));
        let _ = engine
            .events_tx
            .send(EngineEvent::IncomingFileSaved(item.clone()));
        saved_items.push(item);
    }

    Ok(Json(saved_items))
}

async fn download_handler(
    State(engine): State<FerryEngine>,
    Query(q): Query<TokenQuery>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, StatusCode> {
    check_token(&engine, &q)?;
    let items = engine
        .store
        .list_feed_items(300)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let item = items
        .into_iter()
        .find(|i| i.id == id)
        .ok_or(StatusCode::NOT_FOUND)?;
    let path = item.local_path.ok_or(StatusCode::NOT_FOUND)?;
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let meta = file
        .metadata()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let stream = stream::unfold(file, |mut f| async move {
        let mut buf = vec![0u8; 256 * 1024];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, std::io::Error>(buf), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });

    let fname = item.file_name.unwrap_or_else(|| "file.bin".to_string());
    let mime = item
        .mime_type
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CONTENT_LENGTH, meta.len().to_string())
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", fname.replace('"', "_")),
        )
        .body(Body::from_stream(stream))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(resp)
}

async fn ws_handler(
    State(engine): State<FerryEngine>,
    Query(q): Query<TokenQuery>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, StatusCode> {
    check_token(&engine, &q)?;
    Ok(ws.on_upgrade(move |socket| handle_ws(engine, socket)))
}

async fn handle_ws(engine: FerryEngine, mut socket: WebSocket) {
    let mut rx = engine.events_tx.subscribe();
    while let Ok(ev) = rx.recv().await {
        let notify = matches!(
            ev,
            EngineEvent::FeedUpdated
                | EngineEvent::FeedItemAdded(_)
                | EngineEvent::FeedItemProgress(_)
        );
        if notify && socket.send(Message::Text("refresh".into())).await.is_err() {
            break;
        }
    }
}
