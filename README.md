# Ferry

Ultra-lightweight **Windows ↔ Android** direct file, link, and text transfer app written in Rust.
Designed as a fast, zero-cloud, zero-compression replacement for messaging yourself on WhatsApp—including on isolated college/public Wi-Fi.

## What's Inside

1. **WhatsApp-Style Unified Feed**
   - Send text snippets, clickable links, photos, and multi-GB files in a single feed.
   - Incoming text/links auto-copy to Windows clipboard; incoming files auto-save to `Downloads/Ferry` with native Windows notifications.
   - Drag & drop files straight onto the Windows app, or use **Share → Ferry** on Android.

2. **Minimum Resources, Maximum Speed**
   - **Windows (`crates/ferry-desktop`)**: Pure Rust native GUI (`eframe` OpenGL + Windows System Tray). No Electron, no Chromium/WebView2 bloat, ~0% idle CPU when closed to tray.
   - **Streaming I/O**: Files stream disk ↔ socket in 512 KB chunks with SHA-256 verification and P-256 ECDH + AES-256-GCM encryption—multi-GB files never spike RAM.
   - **Android (`android/`)**: Lightweight native Kotlin app with zero persistent background daemon draining battery/RAM.

3. **Works on College / Isolated Wi-Fi (Zero Cloud)**
   - **Auto-LAN (`mDNS` + TCP `47379`)** on normal Wi-Fi at full router speed.
   - **1-Click Wi-Fi Direct (`Windows.Devices.WiFiDirect`)** when campus Wi-Fi blocks peer-to-peer traffic—creates a direct virtual Wi-Fi link straight to your laptop with a QR code.
   - **Built-in Phone Web Feed (`port 47380`)**: Scan the QR code with your phone browser to send/receive immediately even before installing the Android APK.

## Project Structure

- `crates/ferry-core` — `FRY1` wire protocol, P-256 ECDH + HKDF-SHA256 + AES-256-GCM, SQLite feed & pairing store.
- `crates/ferry-transport` — LAN TCP + `mdns-sd`, Windows `WiFiDirectAdvertisementPublisher`, streaming transfer engine, and lightweight `axum` Mobile Web UI.
- `crates/ferry-desktop` — Pure Rust Windows GUI + System Tray + Windows Toast + Clipboard app.
- `android/` — Lightweight native Kotlin Android app with Android Share Sheet (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`), QR pairing, `NsdManager`, and `WifiNetworkSpecifier`.

## Running on Windows

```bash
cargo test --workspace
cargo run --release -p ferry-desktop
```

The release binary is built at `target/release/ferry.exe`.

### Quick Phone Use (Right Away, No Android Studio Needed)
1. Run `ferry.exe`.
2. Click **Connect / QR**.
3. If on college/public Wi-Fi with client isolation, click **Wi-Fi Direct** first and scan the Wi-Fi QR with your phone camera.
4. Scan the **Phone Feed QR** to open Ferry in your Android browser and transfer text, links, and files at full speed.

### Building the Native Android App (For `Share → Ferry`)
Open `android/` in Android Studio (Android 10+ / SDK 35) and run on your phone.
