//! Mobile lifecycle controls on [`ProxyHandle`]: network handoff, memory
//! pressure trimming, and host-owned TUN attachment.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
#[cfg(feature = "raw-ip-runtime")]
use zero_engine::EngineError;
use zero_platform_tokio::EgressInterface;

use super::ProxyHandle;
#[cfg(feature = "raw-ip-runtime")]
use crate::TunInterfaceOptions;

/// Result returned by [`ProxyHandle::trim_memory`] for host diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryTrimReport {
    pub dns_cache_entries_cleared: usize,
    pub dns_cache_enabled: bool,
    pub egress_generation: u64,
}

impl ProxyHandle {
    /// Notify the running proxy of a host physical network transition (e.g.
    /// Wi-Fi <-> Cellular on Android `ConnectivityManager.NetworkCallback` or
    /// iOS `NWPathMonitor`).
    ///
    /// Optionally updates the host-injected system DNS server list, flushes
    /// cached DNS entries that may belong to the previous carrier, and bumps
    /// Zero's egress generation so stale carriers are retired and rebuilt.
    pub async fn notify_network_change(
        &self,
        ipv4: Option<EgressInterface>,
        ipv6: Option<EgressInterface>,
        dns_servers: Option<Vec<IpAddr>>,
    ) -> u64 {
        if let Some(servers) = dns_servers {
            self.proxy
                .egress_interface
                .set_system_dns_override(Some(servers));
        }
        let _ = self.proxy.resolver.clear_cache().await;
        self.proxy
            .egress_interface
            .notify_network_change(ipv4, ipv6)
    }

    /// Set or clear only this instance's host DNS discovery override.
    pub async fn set_system_dns(&self, servers: Option<Vec<IpAddr>>) {
        self.proxy.egress_interface.set_system_dns_override(servers);
        let _ = self.proxy.resolver.clear_cache().await;
    }

    /// Reclaim non-essential cached memory in response to mobile OS pressure
    /// (`didReceiveMemoryWarning` on iOS, `onTrimMemory` on Android).
    pub async fn trim_memory(&self) -> MemoryTrimReport {
        let dns_cache_enabled = self.proxy.resolver.cache_enabled();
        let dns_cache_entries_cleared = self.proxy.resolver.clear_cache().await;
        MemoryTrimReport {
            dns_cache_entries_cleared,
            dns_cache_enabled,
            egress_generation: self.proxy.egress_interface.generation(),
        }
    }

    /// Start the TUN inbound over an in-process [`zero_tun::HostPacketDevice`]
    /// (iOS `NEPacketTunnelFlow` bridge or cross-platform FFI TUN).
    #[cfg(feature = "raw-ip-runtime")]
    pub async fn start_host_packet_tun(
        &self,
        device: zero_tun::HostPacketDevice,
        interface: TunInterfaceOptions<'_>,
        mtu: u16,
        tag: &str,
        dual_stack: bool,
        dns_hijack: bool,
    ) -> Result<(), EngineError> {
        self.proxy
            .start_host_packet_tun(device, interface, mtu, tag, dual_stack, dns_hijack)
            .await
    }

    /// Start the TUN inbound by adopting a host-owned native TUN descriptor
    /// (Android `VpnService` fd or iOS `utun` fd).
    #[cfg(all(
        feature = "raw-ip-runtime",
        any(target_os = "macos", target_os = "ios")
    ))]
    pub async fn start_adopted_tun(
        &self,
        fd: i32,
        interface: TunInterfaceOptions<'_>,
        mtu: u16,
        tag: &str,
        dual_stack: bool,
        dns_hijack: bool,
    ) -> Result<(), EngineError> {
        self.proxy
            .start_adopted_tun(fd, interface, mtu, tag, dual_stack, dns_hijack)
            .await
    }
}
