//! Concrete protocol capability bridges for each compiled-in protocol.
pub(crate) mod inbound_work_budgets;
pub(crate) mod source_budgets;

#[cfg(feature = "anytls")]
pub(crate) mod anytls;
pub(crate) mod direct;
#[cfg(feature = "http")]
pub(crate) mod http;
#[cfg(feature = "hysteria2")]
pub(crate) mod hysteria2;
mod identity;
#[cfg(feature = "masque")]
pub(crate) mod masque;
pub(crate) mod metadata;
#[cfg(feature = "mieru")]
pub(crate) mod mieru;
#[cfg(feature = "mixed")]
pub(crate) mod mixed;
#[cfg(any(feature = "peer-raw-ip-runtime", test))]
pub(crate) mod mux_prefix;
pub(crate) mod node_dns;
pub(crate) mod security_budgets;
#[cfg(feature = "shadowsocks")]
pub(crate) mod shadowsocks;
#[cfg(feature = "shadowtls")]
pub(crate) mod shadowtls;
#[cfg(feature = "socks5")]
pub(crate) mod socks5;
#[cfg(feature = "tailscale")]
pub(crate) mod tailscale;
pub(crate) mod transparent;
#[cfg(feature = "trojan")]
pub(crate) mod trojan;
#[cfg(feature = "tuic")]
pub(crate) mod tuic;
#[cfg(feature = "vless")]
pub(crate) mod vless;
#[cfg(feature = "vmess")]
pub(crate) mod vmess;
#[cfg(feature = "wireguard")]
pub(crate) mod wireguard;

pub(crate) mod devices;

#[cfg(any(feature = "vmess", feature = "trojan"))]
pub(crate) mod browser;
