use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiDirectSessionInfo {
    pub ssid: String,
    pub passphrase: String,
    pub host_ip: String,
    pub port: u16,
}

impl WifiDirectSessionInfo {
    pub fn wifi_qr_string(&self) -> String {
        fn esc(s: &str) -> String {
            s.replace('\\', "\\\\")
                .replace(';', "\\;")
                .replace(',', "\\,")
                .replace(':', "\\:")
        }
        format!("WIFI:T:WPA;S:{};P:{};;", esc(&self.ssid), esc(&self.passphrase))
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::time::Duration;
    use anyhow::Context;
    use ferry_core::crypto::{generate_passphrase, random_bytes};
    use tracing::info;
    use windows::core::HSTRING;
    use windows::Devices::WiFiDirect::{
        WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
        WiFiDirectAdvertisementPublisherStatus,
    };
    use windows::Security::Credentials::PasswordCredential;

    use crate::lan::find_wifi_direct_ipv4;

    pub struct WifiDirectAp {
        publisher: WiFiDirectAdvertisementPublisher,
        pub info: WifiDirectSessionInfo,
    }

    impl Drop for WifiDirectAp {
        fn drop(&mut self) {
            let _ = self.publisher.Stop();
        }
    }

    pub async fn start_wifi_direct_ap(tcp_port: u16) -> Result<WifiDirectAp> {
        let suffix = hex::encode(random_bytes::<2>()).to_uppercase();
        let ssid = format!("DIRECT-FRY-{suffix}");
        let passphrase = generate_passphrase();

        let ssid_clone = ssid.clone();
        let pass_clone = passphrase.clone();

        let publisher = tokio::task::spawn_blocking(move || -> Result<WiFiDirectAdvertisementPublisher> {
            let publisher = WiFiDirectAdvertisementPublisher::new()?;
            let adv = publisher.Advertisement()?;
            adv.SetListenStateDiscoverability(
                WiFiDirectAdvertisementListenStateDiscoverability::Normal,
            )?;
            adv.SetIsAutonomousGroupOwnerEnabled(true)?;

            let legacy = adv.LegacySettings()?;
            legacy.SetIsEnabled(true)?;
            legacy.SetSsid(&HSTRING::from(&ssid_clone))?;

            let cred = PasswordCredential::new()?;
            cred.SetPassword(&HSTRING::from(&pass_clone))?;
            legacy.SetPassphrase(&cred)?;

            publisher.Start().context("failed to start Wi-Fi Direct publisher")?;

            // Brief wait for publisher status to reach Started
            for _ in 0..20 {
                if let Ok(status) = publisher.Status() {
                    if status == WiFiDirectAdvertisementPublisherStatus::Started {
                        break;
                    }
                    if status == WiFiDirectAdvertisementPublisherStatus::Aborted {
                        anyhow::bail!("Windows aborted Wi-Fi Direct advertisement (check Wi-Fi adapter support)");
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(publisher)
        })
        .await??;

        // Wait up to 4 seconds for Windows Wi-Fi Direct virtual adapter IP (usually 192.168.137.1)
        let mut host_ip = None;
        for _ in 0..20 {
            if let Some(ip) = find_wifi_direct_ipv4() {
                host_ip = Some(ip);
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let host_ip = host_ip.unwrap_or_else(|| "192.168.137.1".to_string());

        info!("Wi-Fi Direct AP started: SSID={ssid} host={host_ip}:{tcp_port}");
        Ok(WifiDirectAp {
            publisher,
            info: WifiDirectSessionInfo {
                ssid,
                passphrase,
                host_ip,
                port: tcp_port,
            },
        })
    }
}

#[cfg(windows)]
pub use win::{start_wifi_direct_ap, WifiDirectAp};

#[cfg(not(windows))]
pub struct WifiDirectAp {
    pub info: WifiDirectSessionInfo,
}

#[cfg(not(windows))]
pub async fn start_wifi_direct_ap(_tcp_port: u16) -> Result<WifiDirectAp> {
    anyhow::bail!("Wi-Fi Direct AP is only supported on Windows")
}
