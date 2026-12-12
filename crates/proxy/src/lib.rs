#![recursion_limit = "256"]

mod adapters;
pub mod component;
mod groups;
mod inbound;
mod inventory;
mod logging;
mod protocol_registry;
mod register;
mod runtime;
mod transport;
mod validation;

#[cfg(all(any(test, feature = "test-support"), feature = "wireguard"))]
#[doc(hidden)]
pub use adapters::wireguard::inbound::test_support::WgCleanupFence;

pub use inbound::{TunInterfaceOptions, TunRuntimeOptions};
pub use inventory::ProtocolInventory;
pub use runtime::{
    ConfigApplyReconciler, ConfigReconcileResult, MemoryTrimReport, Proxy, ProxyCapabilitiesQuery,
    ProxyControlQuery, ProxyDiagnosticsQuery, ProxyHandle, ProxyHealthQuery, ProxyPreparation,
    RunningProxy,
};
pub use validation::{validate_config, validate_prepared_configuration};
pub use zero_platform_tokio::net_telemetry::recent_flows as recent_network_timings;
pub use zero_platform_tokio::{RawSocketDescriptor, SocketProtector};
pub use zero_traits::tun_telemetry as net_telemetry;

pub fn compiled_protocol_features() -> Vec<String> {
    register::compiled_protocol_features()
}

#[cfg(all(
    test,
    any(
        feature = "dns",
        feature = "vless",
        feature = "vmess",
        feature = "mieru",
        feature = "hysteria2"
    )
))]
mod dns_fixture;
#[cfg(test)]
mod socket_fixture;
#[cfg(all(test, feature = "wireguard"))]
#[path = "../tests/wireguard_traffic/peer.rs"]
mod wireguard_peer_fixture;

pub use runtime::{ProxyEndpointQuery, ProxyEndpointQueryError, ProxyEndpointQueryGuard};
