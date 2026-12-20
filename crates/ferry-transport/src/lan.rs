use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::Result;
use ferry_core::{LocalIdentity, FERRY_MDNS_SERVICE};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredLanPeer {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub addrs: Vec<String>,
    pub port: u16,
}

pub fn local_ipv4_addrs() -> Vec<String> {
    let Ok(ifaces) = get_if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut addrs = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let IpAddr::V4(v4) = iface.ip() {
            if is_usable_ipv4(v4) {
                addrs.push(v4.to_string());
            }
        }
    }
    addrs.sort();
    addrs.dedup();
    addrs
}

pub fn find_wifi_direct_ipv4() -> Option<String> {
    let ifaces = get_if_addrs::get_if_addrs().ok()?;
    for iface in &ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let IpAddr::V4(v4) = iface.ip() {
            let octets = v4.octets();
            if octets[0] == 192 && octets[1] == 168 && octets[2] == 137 {
                return Some(v4.to_string());
            }
            let lower = iface.name.to_lowercase();
            if (lower.contains("wi-fi direct") || lower.contains("local area connection*"))
                && is_usable_ipv4(v4)
            {
                return Some(v4.to_string());
            }
        }
    }
    None
}

fn is_usable_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !ip.is_loopback() && !ip.is_unspecified() && !(o[0] == 169 && o[1] == 254)
}

pub async fn bind_tcp_listener(preferred_port: u16) -> Result<(TcpListener, u16)> {
    let addr = SocketAddr::from(([0, 0, 0, 0], preferred_port));
    match TcpListener::bind(addr).await {
        Ok(l) => {
            let port = l.local_addr()?.port();
            Ok((l, port))
        }
        Err(_) => {
            let l = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            let port = l.local_addr()?.port();
            Ok((l, port))
        }
    }
}

pub struct MdnsHandle {
    daemon: ServiceDaemon,
}

impl Drop for MdnsHandle {
    fn drop(&mut self) {
        let _ = self.daemon.shutdown();
    }
}

pub fn start_mdns(
    identity: LocalIdentity,
    port: u16,
    discovered_tx: mpsc::Sender<DiscoveredLanPeer>,
) -> Result<MdnsHandle> {
    let daemon = ServiceDaemon::new()?;
    let instance_name = format!("Ferry-{}", &identity.device_id[..8.min(identity.device_id.len())]);
    let host_name = format!("{instance_name}.local.");

    let mut props = HashMap::new();
    props.insert("device_id".to_string(), identity.device_id.clone());
    props.insert("device_name".to_string(), identity.device_name.clone());
    props.insert("platform".to_string(), identity.platform.clone());
    props.insert("ver".to_string(), "1".to_string());

    let local_ips = local_ipv4_addrs();
    let ip_refs: Vec<&str> = local_ips.iter().map(|s| s.as_str()).collect();
    let info = ServiceInfo::new(
        FERRY_MDNS_SERVICE,
        &instance_name,
        &host_name,
        ip_refs.as_slice(),
        port,
        props,
    )?
    .enable_addr_auto();

    if let Err(e) = daemon.register(info) {
        warn!("mDNS register warning: {e}");
    } else {
        info!("mDNS registered {instance_name} on port {port}");
    }

    let receiver = daemon.browse(FERRY_MDNS_SERVICE)?;
    let own_id = identity.device_id;

    std::thread::Builder::new()
        .name("ferry-mdns-browse".into())
        .spawn(move || {
            while let Ok(event) = receiver.recv() {
                match event {
                    ServiceEvent::ServiceResolved(resolved) => {
                        let dev_id = resolved
                            .get_property_val_str("device_id")
                            .unwrap_or_default()
                            .to_string();
                        if dev_id.is_empty() || dev_id == own_id {
                            continue;
                        }
                        let dev_name = resolved
                            .get_property_val_str("device_name")
                            .unwrap_or("Ferry Device")
                            .to_string();
                        let platform = resolved
                            .get_property_val_str("platform")
                            .unwrap_or("unknown")
                            .to_string();
                        let addrs: Vec<String> = resolved
                            .get_addresses_v4()
                            .into_iter()
                            .map(|ip| ip.to_string())
                            .collect();
                        if addrs.is_empty() {
                            continue;
                        }
                        debug!("mDNS resolved peer {dev_name} ({dev_id}) at {addrs:?}:{}", resolved.get_port());
                        let _ = discovered_tx.blocking_send(DiscoveredLanPeer {
                            device_id: dev_id,
                            device_name: dev_name,
                            platform,
                            addrs,
                            port: resolved.get_port(),
                        });
                    }
                    _ => {}
                }
            }
        })?;

    Ok(MdnsHandle { daemon })
}
