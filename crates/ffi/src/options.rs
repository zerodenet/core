//! JSON option models for mobile FFI startup, TUN attachment, and network handoff.

use std::net::IpAddr;

use serde::Deserialize;
use zero_config::RuntimeProfile;
use zero_platform_tokio::EgressInterface;
use zero_tun::{DEFAULT_BRIDGE_RX_CAPACITY, DEFAULT_BRIDGE_TX_CAPACITY};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ZeroTunMode {
    #[default]
    None,
    Fd,
    PacketBridge,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ZeroTunOptions {
    #[serde(default)]
    pub mode: ZeroTunMode,
    #[serde(default)]
    pub fd: Option<i32>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default = "default_tun_addr")]
    pub addr: String,
    #[serde(default = "default_tun_mask")]
    pub mask: String,
    #[serde(default)]
    pub secondary_addr: Option<String>,
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
    #[serde(default = "default_tun_tag")]
    pub tag: String,
    #[serde(default = "default_true")]
    pub dual_stack: bool,
    #[serde(default = "default_true")]
    pub dns_hijack: bool,
    #[serde(default = "default_rx_capacity")]
    pub rx_capacity: usize,
    #[serde(default = "default_tx_capacity")]
    pub tx_capacity: usize,
}

impl Default for ZeroTunOptions {
    fn default() -> Self {
        Self {
            mode: ZeroTunMode::None,
            fd: None,
            interface: None,
            addr: default_tun_addr(),
            mask: default_tun_mask(),
            secondary_addr: None,
            mtu: default_tun_mtu(),
            tag: default_tun_tag(),
            dual_stack: true,
            dns_hijack: true,
            rx_capacity: default_rx_capacity(),
            tx_capacity: default_tx_capacity(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ZeroStartOptions {
    #[serde(default)]
    pub config_json: Option<String>,
    #[serde(default)]
    pub config_path: Option<String>,
    #[serde(default)]
    pub profile: Option<RuntimeProfile>,
    #[serde(default)]
    pub worker_threads: Option<usize>,
    #[serde(default = "default_ready_timeout_ms")]
    pub ready_timeout_ms: u64,
    #[serde(default)]
    pub system_dns: Option<Vec<String>>,
    #[serde(default)]
    pub tun: Option<ZeroTunOptions>,
}

impl ZeroStartOptions {
    pub(crate) fn effective_worker_threads(&self, profile: Option<RuntimeProfile>) -> usize {
        if let Some(threads) = self.worker_threads {
            return threads.clamp(1, 32);
        }
        match profile.unwrap_or(RuntimeProfile::Default) {
            RuntimeProfile::MobileIos => 2,
            RuntimeProfile::Mobile => 2,
            RuntimeProfile::Default => 4,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ZeroInterfaceSpec {
    pub name: String,
    pub index: u32,
}

impl ZeroInterfaceSpec {
    pub(crate) fn into_egress(self) -> Result<EgressInterface, String> {
        EgressInterface::new(self.name, self.index).map_err(|err| err.to_string())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ZeroNetworkChangeOptions {
    #[serde(default)]
    pub ipv4_interface: Option<ZeroInterfaceSpec>,
    #[serde(default)]
    pub ipv6_interface: Option<ZeroInterfaceSpec>,
    #[serde(default)]
    pub dns_servers: Option<Vec<String>>,
}

pub(crate) fn parse_dns_servers(raw: &[String]) -> Result<Vec<IpAddr>, String> {
    raw.iter()
        .map(|item| {
            item.trim()
                .parse::<IpAddr>()
                .map_err(|err| format!("invalid DNS IP `{item}`: {err}"))
        })
        .collect()
}

fn default_tun_addr() -> String {
    "10.66.0.1/24".to_owned()
}

fn default_tun_mask() -> String {
    "255.255.255.0".to_owned()
}

fn default_tun_mtu() -> u16 {
    1400
}

fn default_tun_tag() -> String {
    "tun".to_owned()
}

fn default_true() -> bool {
    true
}

fn default_rx_capacity() -> usize {
    DEFAULT_BRIDGE_RX_CAPACITY
}

fn default_tx_capacity() -> usize {
    DEFAULT_BRIDGE_TX_CAPACITY
}

fn default_ready_timeout_ms() -> u64 {
    15_000
}
