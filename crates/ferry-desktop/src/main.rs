#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arboard::Clipboard;
use chrono::{DateTime, Local};
use directories::ProjectDirs;
use eframe::egui;
use ferry_core::{
    FeedItem, FeedItemKind, TransferDirection, TransferStatus, TransportKind,
};
use ferry_transport::{EngineEvent, FerryEngine, NetworkSnapshot};
use qrcode::{EcLevel, QrCode};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};
use winrt_toast_reborn::{Toast, ToastManager};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActivePanel {
    Feed,
    Connect,
    Settings,
}

#[derive(Default)]
struct SharedUiState {
    feed: Vec<FeedItem>,
    snapshot: Option<NetworkSnapshot>,
    web_urls: Vec<String>,
    status_note: String,
    dirty: bool,
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ferry=info,ferry_transport=info".into()),
        )
        .init();

    let proj = ProjectDirs::from("dev", "ferry", "Ferry")
        .ok_or_else(|| anyhow::anyhow!("cannot determine app data directory"))?;
    let db_path = proj.data_local_dir().join("ferry.db");
    let host_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());

    let rt = Arc::new(tokio::runtime::Runtime::new()?);
    let engine = FerryEngine::open(&db_path, &host_name)?;
    rt.block_on(engine.start())?;

    let shared = Arc::new(Mutex::new(SharedUiState {
        feed: engine.store.list_feed_items(200).unwrap_or_default(),
        snapshot: Some(rt.block_on(engine.snapshot())),
        web_urls: rt.block_on(engine.web_url_candidates()),
        status_note: "Ready".into(),
        dirty: false,
    }));

    let quitting = Arc::new(AtomicBool::new(false));

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([520.0, 740.0])
            .with_min_inner_size([400.0, 520.0])
            .with_title("Ferry")
            .with_icon(make_egui_icon()),
        ..Default::default()
    };

    let rt_run = rt.clone();
    let eng_run = engine.clone();
    let shared_run = shared.clone();
    let quit_run = quitting.clone();

    eframe::run_native(
        "Ferry",
        native_options,
        Box::new(move |cc| {
            configure_theme(&cc.egui_ctx);
            let ctx_bg = cc.egui_ctx.clone();
            spawn_engine_event_watcher(
                &rt_run,
                eng_run.clone(),
                shared_run.clone(),
                ctx_bg.clone(),
            );
            let tray = setup_tray(
                &rt_run,
                eng_run.clone(),
                shared_run.clone(),
                ctx_bg,
                quit_run.clone(),
            );
            Ok(Box::new(FerryApp::new(
                rt_run,
                eng_run,
                shared_run,
                quit_run,
                tray,
            )))
        }),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))?;

    Ok(())
}

fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = egui::Color32::from_rgb(11, 20, 26);
    visuals.window_fill = egui::Color32::from_rgb(17, 27, 33);
    visuals.extreme_bg_color = egui::Color32::from_rgb(32, 44, 51);
    visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(24, 34, 41);
    visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(32, 44, 51);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(42, 57, 66);
    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(0, 168, 132);
    visuals.selection.bg_fill = egui::Color32::from_rgb(0, 168, 132);
    ctx.set_visuals(visuals);
}

fn spawn_engine_event_watcher(
    rt: &Arc<tokio::runtime::Runtime>,
    engine: FerryEngine,
    shared: Arc<Mutex<SharedUiState>>,
    ctx: egui::Context,
) {
    let mut rx = engine.events_tx.subscribe();
    let eng_refresh = engine.clone();
    let rt_refresh = rt.clone();

    rt.spawn(async move {
        let mut clipboard = Clipboard::new().ok();
        while let Ok(ev) = rx.recv().await {
            match &ev {
                EngineEvent::IncomingTextOrLink(item) => {
                    if let Ok(settings) = eng_refresh.store.get_settings() {
                        if settings.auto_copy_clipboard {
                            if let Some(txt) = item.url.as_ref().or(item.text.as_ref()) {
                                if let Some(cb) = clipboard.as_mut() {
                                    let _ = cb.set_text(txt.clone());
                                }
                            }
                        }
                        if settings.notify_on_receive {
                            let body = item
                                .url
                                .as_deref()
                                .or(item.text.as_deref())
                                .unwrap_or("New message");
                            show_toast("Ferry • Received & Copied", body);
                        }
                    }
                }
                EngineEvent::IncomingFileSaved(item) => {
                    if let Ok(settings) = eng_refresh.store.get_settings() {
                        if settings.notify_on_receive {
                            let fname = item.file_name.as_deref().unwrap_or("File");
                            show_toast("Ferry • File Saved", fname);
                        }
                    }
                }
                _ => {}
            }

            let feed = eng_refresh.store.list_feed_items(200).unwrap_or_default();
            let snapshot = eng_refresh.snapshot().await;
            let web_urls = eng_refresh.web_url_candidates().await;

            if let Ok(mut st) = shared.lock() {
                st.feed = feed;
                st.snapshot = Some(snapshot);
                st.web_urls = web_urls;
                if let EngineEvent::StatusNote(note) = ev {
                    st.status_note = note;
                }
                st.dirty = true;
            }
            let _ = &rt_refresh;
            ctx.request_repaint();
        }
    });
}

struct TrayHolder {
    _tray: TrayIcon,
}

fn setup_tray(
    rt: &Arc<tokio::runtime::Runtime>,
    engine: FerryEngine,
    shared: Arc<Mutex<SharedUiState>>,
    ctx: egui::Context,
    quitting: Arc<AtomicBool>,
) -> Option<TrayHolder> {
    let open_id = MenuId::new("open");
    let wfd_id = MenuId::new("wfd");
    let folder_id = MenuId::new("folder");
    let quit_id = MenuId::new("quit");

    let menu = Menu::new();
    let _ = menu.append(&MenuItem::with_id(open_id.clone(), "Open Ferry", true, None));
    let _ = menu.append(&MenuItem::with_id(
        wfd_id.clone(),
        "Toggle Wi-Fi Direct (College Mode)",
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        folder_id.clone(),
        "Open Downloads/Ferry",
        true,
        None,
    ));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id(quit_id.clone(), "Quit", true, None));

    let rgba = make_icon_rgba(32);
    let icon = Icon::from_rgba(rgba, 32, 32).ok()?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Ferry • Direct File & Link Transfer")
        .with_icon(icon)
        .build()
        .ok()?;

    let rt_bg = rt.clone();
    std::thread::Builder::new()
        .name("ferry-tray-events".into())
        .spawn(move || {
            let tray_rx = TrayIconEvent::receiver();
            let menu_rx = MenuEvent::receiver();
            loop {
                if quitting.load(Ordering::Relaxed) {
                    break;
                }
                while let Ok(ev) = tray_rx.try_recv() {
                    if matches!(
                        ev,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            ..
                        } | TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        }
                    ) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        ctx.request_repaint();
                    }
                }
                while let Ok(ev) = menu_rx.try_recv() {
                    if ev.id == open_id {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        ctx.request_repaint();
                    } else if ev.id == wfd_id {
                        let eng = engine.clone();
                        let sh = shared.clone();
                        let ctx_c = ctx.clone();
                        rt_bg.spawn(async move {
                            let snap = eng.snapshot().await;
                            if snap.wifi_direct.is_some() {
                                eng.stop_wifi_direct().await;
                            } else if let Err(e) = eng.start_wifi_direct().await {
                                if let Ok(mut st) = sh.lock() {
                                    st.status_note = format!("Wi-Fi Direct error: {e}");
                                }
                            }
                            let new_snap = eng.snapshot().await;
                            let urls = eng.web_url_candidates().await;
                            if let Ok(mut st) = sh.lock() {
                                st.snapshot = Some(new_snap);
                                st.web_urls = urls;
                            }
                            ctx_c.request_repaint();
                        });
                    } else if ev.id == folder_id {
                        if let Ok(settings) = engine.store.get_settings() {
                            let _ = std::fs::create_dir_all(&settings.save_dir);
                            let _ = open::that(settings.save_dir);
                        }
                    } else if ev.id == quit_id {
                        quitting.store(true, Ordering::Relaxed);
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        ctx.request_repaint();
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(80));
            }
        })
        .ok();

    Some(TrayHolder { _tray: tray })
}

fn show_toast(title: &str, body: &str) {
    let title = title.to_string();
    let body = body.to_string();
    std::thread::spawn(move || {
        let manager = ToastManager::new(ToastManager::POWERSHELL_AUM_ID);
        let mut toast = Toast::new();
        toast.text1(&title).text2(&body);
        let _ = manager.show(&toast);
    });
}

struct FerryApp {
    rt: Arc<tokio::runtime::Runtime>,
    engine: FerryEngine,
    shared: Arc<Mutex<SharedUiState>>,
    quitting: Arc<AtomicBool>,
    _tray: Option<TrayHolder>,
    panel: ActivePanel,
    compose_text: String,
    manual_ip: String,
    manual_pin: String,
    qr_cache: HashMap<String, egui::TextureHandle>,
    scroll_to_bottom: bool,
    last_feed_len: usize,
    clipboard: Option<Clipboard>,
}

impl FerryApp {
    fn new(
        rt: Arc<tokio::runtime::Runtime>,
        engine: FerryEngine,
        shared: Arc<Mutex<SharedUiState>>,
        quitting: Arc<AtomicBool>,
        tray: Option<TrayHolder>,
    ) -> Self {
        let initial_len = shared.lock().map(|s| s.feed.len()).unwrap_or(0);
        Self {
            rt,
            engine,
            shared,
            quitting,
            _tray: tray,
            panel: ActivePanel::Feed,
            compose_text: String::new(),
            manual_ip: String::new(),
            manual_pin: String::new(),
            qr_cache: HashMap::new(),
            scroll_to_bottom: true,
            last_feed_len: initial_len,
            clipboard: Clipboard::new().ok(),
        }
    }

    fn send_current_text(&mut self, ctx: &egui::Context) {
        let text = self.compose_text.trim().to_string();
        if text.is_empty() {
            return;
        }
        self.compose_text.clear();
        let eng = self.engine.clone();
        let sh = self.shared.clone();
        let ctx_c = ctx.clone();
        self.rt.spawn(async move {
            if let Err(e) = eng.send_text(text).await {
                if let Ok(mut st) = sh.lock() {
                    st.status_note = format!("Send failed: {e}");
                }
            }
            ctx_c.request_repaint();
        });
        self.scroll_to_bottom = true;
    }

    fn send_files(&mut self, paths: Vec<PathBuf>, ctx: &egui::Context) {
        if paths.is_empty() {
            return;
        }
        for path in paths {
            let eng = self.engine.clone();
            let sh = self.shared.clone();
            let ctx_c = ctx.clone();
            self.rt.spawn(async move {
                if let Err(e) = eng.send_file(path).await {
                    if let Ok(mut st) = sh.lock() {
                        st.status_note = format!("File send failed: {e}");
                    }
                }
                ctx_c.request_repaint();
            });
        }
        self.scroll_to_bottom = true;
    }

    fn qr_texture(&mut self, ctx: &egui::Context, payload: &str) -> Option<egui::TextureHandle> {
        if let Some(tex) = self.qr_cache.get(payload) {
            return Some(tex.clone());
        }
        let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::M).ok()?;
        let width = code.width();
        let scale = 6usize;
        let border = 2usize;
        let total = (width + border * 2) * scale;
        let mut pixels = vec![egui::Color32::WHITE; total * total];
        for y in 0..width {
            for x in 0..width {
                let dark = code[(x, y)] == qrcode::Color::Dark;
                let color = if dark {
                    egui::Color32::BLACK
                } else {
                    egui::Color32::WHITE
                };
                for sy in 0..scale {
                    for sx in 0..scale {
                        let px = (x + border) * scale + sx;
                        let py = (y + border) * scale + sy;
                        pixels[py * total + px] = color;
                    }
                }
            }
        }
        let image = egui::ColorImage::new([total, total], pixels);
        let tex = ctx.load_texture(
            format!("qr-{}", payload.len()),
            image,
            egui::TextureOptions::NEAREST,
        );
        self.qr_cache.insert(payload.to_string(), tex.clone());
        Some(tex)
    }

    fn toggle_wifi_direct(&mut self, ctx: &egui::Context, currently_on: bool) {
        let eng = self.engine.clone();
        let sh = self.shared.clone();
        let ctx_c = ctx.clone();
        self.rt.spawn(async move {
            if currently_on {
                eng.stop_wifi_direct().await;
            } else if let Err(e) = eng.start_wifi_direct().await {
                if let Ok(mut st) = sh.lock() {
                    st.status_note = format!("Wi-Fi Direct error: {e}");
                }
            }
            let snap = eng.snapshot().await;
            let urls = eng.web_url_candidates().await;
            if let Ok(mut st) = sh.lock() {
                st.snapshot = Some(snap);
                st.web_urls = urls;
            }
            ctx_c.request_repaint();
        });
    }
}

impl eframe::App for FerryApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Minimize to tray instead of exiting when user clicks [X]
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting.load(Ordering::Relaxed) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            return;
        }

        // Handle Drag & Drop files onto window
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| p.is_file())
                .collect()
        });
        if !dropped.is_empty() {
            self.send_files(dropped, &ctx);
        }

        let (feed, snapshot, web_urls, status_note) = {
            let mut st = self.shared.lock().unwrap();
            st.dirty = false;
            (
                st.feed.clone(),
                st.snapshot.clone(),
                st.web_urls.clone(),
                st.status_note.clone(),
            )
        };
        if feed.len() > self.last_feed_len {
            self.scroll_to_bottom = true;
            self.last_feed_len = feed.len();
        }

        let wfd_active = snapshot
            .as_ref()
            .and_then(|s| s.wifi_direct.as_ref())
            .is_some();
        let peer_count = snapshot
            .as_ref()
            .map(|s| s.connected_peers.len())
            .unwrap_or(0);

        // Top Bar
        egui::Panel::top("top_bar")
            .frame(
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(17, 27, 33))
                    .inner_margin(egui::Margin::symmetric(12, 10)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(
                        egui::RichText::new("Ferry")
                            .strong()
                            .color(egui::Color32::from_rgb(233, 237, 239)),
                    );

                    let badge_text = if wfd_active {
                        "Wi-Fi Direct Active"
                    } else if peer_count > 0 {
                        "Phone Connected"
                    } else {
                        "LAN Ready"
                    };
                    let badge_color = if wfd_active || peer_count > 0 {
                        egui::Color32::from_rgb(0, 168, 132)
                    } else {
                        egui::Color32::from_rgb(134, 150, 160)
                    };
                    ui.label(egui::RichText::new(format!("• {badge_text}")).color(badge_color).small());

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let settings_btn = ui.selectable_label(
                            self.panel == ActivePanel::Settings,
                            "Settings",
                        );
                        if settings_btn.clicked() {
                            self.panel = if self.panel == ActivePanel::Settings {
                                ActivePanel::Feed
                            } else {
                                ActivePanel::Settings
                            };
                        }

                        let conn_btn = ui.selectable_label(
                            self.panel == ActivePanel::Connect,
                            "Connect / QR",
                        );
                        if conn_btn.clicked() {
                            self.panel = if self.panel == ActivePanel::Connect {
                                ActivePanel::Feed
                            } else {
                                ActivePanel::Connect
                            };
                        }

                        let wfd_label = if wfd_active {
                            egui::RichText::new("Wi-Fi Direct ON")
                                .color(egui::Color32::from_rgb(11, 20, 26))
                                .strong()
                        } else {
                            egui::RichText::new("Wi-Fi Direct")
                        };
                        let wfd_btn = egui::Button::new(wfd_label).fill(if wfd_active {
                            egui::Color32::from_rgb(0, 168, 132)
                        } else {
                            egui::Color32::from_rgb(32, 44, 51)
                        });
                        if ui.add(wfd_btn).clicked() {
                            self.toggle_wifi_direct(&ctx, wfd_active);
                            if !wfd_active {
                                self.panel = ActivePanel::Connect;
                            }
                        }
                    });
                });
                if !status_note.is_empty() && status_note != "Ready" {
                    ui.label(
                        egui::RichText::new(&status_note)
                            .small()
                            .color(egui::Color32::from_rgb(134, 150, 160)),
                    );
                }
            });

        // Bottom Compose Bar (shown in Feed view)
        if self.panel == ActivePanel::Feed {
            egui::Panel::bottom("compose_bar")
                .frame(
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(17, 27, 33))
                        .inner_margin(egui::Margin::symmetric(10, 8)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("+ File").clicked() {
                            if let Some(files) = rfd::FileDialog::new().pick_files() {
                                self.send_files(files, &ctx);
                            }
                        }

                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.compose_text)
                                .hint_text("Type a message, paste link, or drag & drop files...")
                                .desired_width(ui.available_width() - 70.0),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            self.send_current_text(&ctx);
                            resp.request_focus();
                        }

                        let send_btn = egui::Button::new(
                            egui::RichText::new("Send")
                                .color(egui::Color32::from_rgb(11, 20, 26))
                                .strong(),
                        )
                        .fill(egui::Color32::from_rgb(0, 168, 132));
                        if ui.add(send_btn).clicked() {
                            self.send_current_text(&ctx);
                        }
                    });
                });
        }

        // Main Body
        egui::CentralPanel::default().show(ui, |ui| match self.panel {
            ActivePanel::Feed => {
                self.render_feed(ui, &feed);
            }
            ActivePanel::Connect => {
                self.render_connect(&ctx, ui, snapshot.as_ref(), &web_urls);
            }
            ActivePanel::Settings => {
                self.render_settings(ui);
            }
        });
    }
}

impl FerryApp {
    fn render_feed(&mut self, ui: &mut egui::Ui, feed: &[FeedItem]) {
        if feed.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(60.0);
                    ui.label(
                        egui::RichText::new("Nothing transferred yet")
                            .size(18.0)
                            .color(egui::Color32::from_rgb(233, 237, 239)),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(
                            "Drop files anywhere here, type a link below, or click 'Connect / QR' to open Ferry on your phone.\nOn blocked college Wi-Fi, click 'Wi-Fi Direct' for direct zero-internet speed.",
                        )
                        .color(egui::Color32::from_rgb(134, 150, 160)),
                    );
                });
            });
            return;
        }

        let scroll = egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true);
        scroll.show(ui, |ui| {
            ui.add_space(6.0);
            for item in feed {
                let is_out = item.direction == TransferDirection::Outgoing;
                let bubble_fill = if is_out {
                    egui::Color32::from_rgb(0, 92, 75)
                } else {
                    egui::Color32::from_rgb(32, 44, 51)
                };

                ui.horizontal(|ui| {
                    if is_out {
                        ui.add_space(ui.available_width() * 0.16);
                    }
                    egui::Frame::new()
                        .fill(bubble_fill)
                        .corner_radius(10.0)
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_max_width(ui.available_width() * 0.92);
                            match item.kind {
                                FeedItemKind::Link => {
                                    let url = item
                                        .url
                                        .as_deref()
                                        .or(item.text.as_deref())
                                        .unwrap_or("");
                                    if ui
                                        .add(
                                            egui::Label::new(
                                                egui::RichText::new(url)
                                                    .color(egui::Color32::from_rgb(83, 189, 235))
                                                    .underline(),
                                            )
                                            .sense(egui::Sense::click()),
                                        )
                                        .clicked()
                                    {
                                        let _ = open::that(url);
                                    }
                                }
                                FeedItemKind::Text => {
                                    if let Some(txt) = &item.text {
                                        ui.label(
                                            egui::RichText::new(txt)
                                                .color(egui::Color32::from_rgb(233, 237, 239)),
                                        );
                                    }
                                }
                                FeedItemKind::Image | FeedItemKind::File => {
                                    let fname = item.file_name.as_deref().unwrap_or("File");
                                    let size_str = fmt_bytes(item.file_size.unwrap_or(0));
                                    ui.label(
                                        egui::RichText::new(format!("{fname}  ({size_str})"))
                                            .strong()
                                            .color(egui::Color32::from_rgb(233, 237, 239)),
                                    );
                                    if item.status == TransferStatus::Transferring {
                                        let total = item.file_size.unwrap_or(1).max(1) as f32;
                                        let frac = (item.bytes_transferred as f32 / total).clamp(0.0, 1.0);
                                        ui.add(egui::ProgressBar::new(frac).show_percentage());
                                    } else if item.status == TransferStatus::Failed {
                                        ui.label(
                                            egui::RichText::new("Transfer failed")
                                                .small()
                                                .color(egui::Color32::from_rgb(241, 92, 109)),
                                        );
                                    }
                                }
                            }

                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let time_str = fmt_time(item.created_at_ms);
                                let tr = match item.transport {
                                    TransportKind::Lan => "LAN",
                                    TransportKind::WifiDirect => "Wi-Fi Direct",
                                    TransportKind::Web => "Web",
                                    TransportKind::Bluetooth => "BT",
                                };
                                let sender_lbl = if is_out { "PC" } else { &item.peer_name };
                                ui.label(
                                    egui::RichText::new(format!("{sender_lbl} • {time_str} • {tr}"))
                                        .small()
                                        .color(egui::Color32::from_rgb(165, 178, 187)),
                                );

                                if let Some(txt) = item.url.as_ref().or(item.text.as_ref()) {
                                    if ui.small_button("Copy").clicked() {
                                        if let Some(cb) = self.clipboard.as_mut() {
                                            let _ = cb.set_text(txt.clone());
                                        }
                                    }
                                }
                                if let Some(path) = &item.local_path {
                                    if item.status == TransferStatus::Completed {
                                        if ui.small_button("Open").clicked() {
                                            let _ = open::that(path);
                                        }
                                        if ui.small_button("Folder").clicked() {
                                            if let Some(parent) = std::path::Path::new(path).parent() {
                                                let _ = open::that(parent);
                                            }
                                        }
                                    }
                                }
                            });
                        });
                });
                ui.add_space(4.0);
            }
        });
        if self.scroll_to_bottom {
            self.scroll_to_bottom = false;
        }
    }

    fn render_connect(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        snapshot: Option<&NetworkSnapshot>,
        web_urls: &[String],
    ) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Connect Your Android Phone");
            ui.add_space(6.0);

            if let Some(snap) = snapshot {
                // Section 1: Wi-Fi Direct (College Wi-Fi bypass)
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(24, 34, 41))
                    .corner_radius(10.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new("1. College / Isolated Wi-Fi Bypass (Wi-Fi Direct)")
                                .strong(),
                        );
                        ui.label(
                            egui::RichText::new(
                                "Creates a direct Wi-Fi link straight to your laptop. Zero router, zero internet needed.",
                            )
                            .small()
                            .color(egui::Color32::from_rgb(134, 150, 160)),
                        );
                        ui.add_space(6.0);

                        if let Some(wfd) = &snap.wifi_direct {
                            if ui.button("Stop Wi-Fi Direct").clicked() {
                                self.toggle_wifi_direct(ctx, true);
                            }
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if let Some(qr_str) = &snap.wifi_direct_qr {
                                    if let Some(tex) = self.qr_texture(ctx, qr_str) {
                                        ui.image((tex.id(), egui::vec2(140.0, 140.0)));
                                    }
                                }
                                ui.vertical(|ui| {
                                    ui.label(format!("SSID: {}", wfd.ssid));
                                    ui.label(format!("Pass: {}", wfd.passphrase));
                                    ui.label(format!("Host: {}:{}", wfd.host_ip, wfd.port));
                                    ui.label(
                                        egui::RichText::new(
                                            "Scan with Android Camera to join directly, then scan Step 2 below.",
                                        )
                                        .small()
                                        .color(egui::Color32::from_rgb(0, 168, 132)),
                                    );
                                });
                            });
                        } else if ui.button("Start Wi-Fi Direct Hotspot").clicked() {
                            self.toggle_wifi_direct(ctx, false);
                        }
                    });

                ui.add_space(10.0);

                // Section 2: Instant Phone Web Feed (Zero APK needed)
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(24, 34, 41))
                    .corner_radius(10.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new("2. Instant Phone Feed (No App Install Required)")
                                .strong(),
                        );
                        ui.label(
                            egui::RichText::new(
                                "Scan this QR with your Android Camera / Chrome to open Ferry right away at full Wi-Fi speed:",
                            )
                            .small()
                            .color(egui::Color32::from_rgb(134, 150, 160)),
                        );
                        ui.add_space(6.0);
                        if let Some(primary_url) = web_urls.first() {
                            let url_owned = primary_url.clone();
                            ui.horizontal(|ui| {
                                if let Some(tex) = self.qr_texture(ctx, &url_owned) {
                                    ui.image((tex.id(), egui::vec2(150.0, 150.0)));
                                }
                                ui.vertical(|ui| {
                                    for u in web_urls {
                                        ui.label(egui::RichText::new(u).small());
                                        if ui.small_button("Copy URL").clicked() {
                                            if let Some(cb) = self.clipboard.as_mut() {
                                                let _ = cb.set_text(u.clone());
                                            }
                                        }
                                    }
                                });
                            });
                        } else {
                            ui.label("No active network interface detected yet.");
                        }
                    });

                ui.add_space(10.0);

                // Section 3: Native Android App Pairing
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(24, 34, 41))
                    .corner_radius(10.0)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new("3. Native Android Ferry App (Share Sheet)")
                                .strong(),
                        );
                        ui.add_space(4.0);
                        if snap.pairing.active {
                            if let Some(pin) = &snap.pairing.pin {
                                ui.label(
                                    egui::RichText::new(format!("Pairing PIN: {pin}"))
                                        .size(22.0)
                                        .strong()
                                        .color(egui::Color32::from_rgb(0, 168, 132)),
                                );
                            }
                            if let Some(qr) = &snap.pairing.qr_payload {
                                let qr_owned = qr.clone();
                                if let Some(tex) = self.qr_texture(ctx, &qr_owned) {
                                    ui.image((tex.id(), egui::vec2(150.0, 150.0)));
                                }
                            }
                            if ui.button("Close Pairing").clicked() {
                                let eng = self.engine.clone();
                                let sh = self.shared.clone();
                                let ctx_c = ctx.clone();
                                self.rt.spawn(async move {
                                    eng.close_pairing().await;
                                    let s = eng.snapshot().await;
                                    if let Ok(mut st) = sh.lock() {
                                        st.snapshot = Some(s);
                                    }
                                    ctx_c.request_repaint();
                                });
                            }
                        } else if ui.button("Generate Pairing PIN / QR").clicked() {
                            let eng = self.engine.clone();
                            let sh = self.shared.clone();
                            let ctx_c = ctx.clone();
                            self.rt.spawn(async move {
                                eng.open_pairing().await;
                                let s = eng.snapshot().await;
                                if let Ok(mut st) = sh.lock() {
                                    st.snapshot = Some(s);
                                }
                                ctx_c.request_repaint();
                            });
                        }

                        if !snap.connected_peers.is_empty() {
                            ui.add_space(6.0);
                            ui.label("Connected Native Peers:");
                            for p in &snap.connected_peers {
                                ui.label(format!(
                                    "• {} ({}) via {:?}",
                                    p.device_name, p.addr, p.transport
                                ));
                            }
                        }

                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label("Manual IP:Port");
                            ui.text_edit_singleline(&mut self.manual_ip);
                            ui.label("PIN");
                            ui.add(egui::TextEdit::singleline(&mut self.manual_pin).desired_width(64.0));
                            if ui.button("Pair").clicked() && !self.manual_ip.trim().is_empty() {
                                let addr = self.manual_ip.trim().to_string();
                                let pin = self.manual_pin.trim().to_string();
                                let eng = self.engine.clone();
                                let sh = self.shared.clone();
                                let ctx_c = ctx.clone();
                                self.rt.spawn(async move {
                                    let res = if pin.is_empty() {
                                        eng.connect_lan(&addr, TransportKind::Lan).await
                                    } else {
                                        eng.pair_lan(&addr, &pin).await.map(|_| ())
                                    };
                                    if let Err(e) = res {
                                        if let Ok(mut st) = sh.lock() {
                                            st.status_note = format!("Connect error: {e}");
                                        }
                                    }
                                    ctx_c.request_repaint();
                                });
                            }
                        });
                    });
            }
        });
    }

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        let Ok(mut settings) = self.engine.store.get_settings() else {
            ui.label("Failed to load settings");
            return;
        };
        let mut changed = false;

        ui.heading("Settings");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.label("Save incoming files to:");
            ui.label(egui::RichText::new(&settings.save_dir).strong());
        });
        ui.horizontal(|ui| {
            if ui.button("Change Folder").clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    settings.save_dir = dir.to_string_lossy().to_string();
                    changed = true;
                }
            }
            if ui.button("Open Folder").clicked() {
                let _ = std::fs::create_dir_all(&settings.save_dir);
                let _ = open::that(&settings.save_dir);
            }
        });

        ui.add_space(8.0);
        if ui
            .checkbox(
                &mut settings.auto_copy_clipboard,
                "Auto-copy incoming text & links to Windows clipboard",
            )
            .changed()
        {
            changed = true;
        }
        if ui
            .checkbox(
                &mut settings.notify_on_receive,
                "Show Windows toast notifications when files/links arrive",
            )
            .changed()
        {
            changed = true;
        }

        if changed {
            let _ = self.engine.store.save_settings(&settings);
        }

        ui.add_space(16.0);
        ui.separator();
        ui.add_space(8.0);
        if ui.button("Clear Feed History").clicked() {
            let _ = self.engine.store.clear_feed();
            if let Ok(mut st) = self.shared.lock() {
                st.feed.clear();
            }
        }
    }
}

fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut val = n as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{n} B")
    } else {
        format!("{val:.1} {}", UNITS[idx])
    }
}

fn fmt_time(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|dt| dt.with_timezone(&Local).format("%H:%M").to_string())
        .unwrap_or_else(|| "--:--".into())
}

fn make_icon_rgba(size: u32) -> Vec<u8> {
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let center = (size as f32 - 1.0) / 2.0;
    let radius = size as f32 * 0.46;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = ((y * size + x) * 4) as usize;
            if dist <= radius {
                // Draw clean teal circle with white double-arrow glyph
                let in_arrow = ((dy + 3.0).abs() < 2.2 && dx.abs() < 7.5)
                    || ((dy - 3.5).abs() < 2.2 && dx.abs() < 7.5)
                    || (dx > 3.0 && (dy + 3.0).abs() < (8.5 - dx))
                    || (dx < -3.0 && (dy - 3.5).abs() < (8.5 + dx));
                if in_arrow {
                    rgba[idx..idx + 4].copy_from_slice(&[255, 255, 255, 255]);
                } else {
                    rgba[idx..idx + 4].copy_from_slice(&[0, 168, 132, 255]);
                }
            }
        }
    }
    rgba
}

fn make_egui_icon() -> egui::IconData {
    egui::IconData {
        rgba: make_icon_rgba(32),
        width: 32,
        height: 32,
    }
}
