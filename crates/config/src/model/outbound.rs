mod browser;
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundConfig {
    pub tag: String,
    pub protocol: OutboundProtocolConfig,
    #[serde(default)]
    pub udp: UdpPolicyConfig,
    /// Socket dial constraints. Non-default constraints currently require Direct.
    #[serde(default, skip_serializing_if = "OutboundDialConfig::is_default")]
    pub dial: OutboundDialConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardPeerConfig {
    pub public_key: String,
    #[serde(default)]
    pub pre_shared_key: Option<WireguardSecret>,
    /// Omitted only for a peer attached to a listening endpoint. Protocol
    /// validation rejects an absent address for a standalone outbound.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub keepalive_secs: u16,
    #[serde(default)]
    pub reserved: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ReverseSniffingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default,
        rename = "destOverride",
        alias = "destinationOverride",
        alias = "destination_override"
    )]
    pub destination_override: Vec<String>,
    #[serde(default, rename = "domainsExcluded", alias = "domains_excluded")]
    pub domains_excluded: Vec<String>,
    #[serde(default, rename = "metadataOnly", alias = "metadata_only")]
    pub metadata_only: bool,
    #[serde(default, rename = "routeOnly", alias = "route_only")]
    pub route_only: bool,
}

impl OutboundConfig {
    pub fn tag(&self) -> &str {
        &self.tag
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum OutboundProtocolConfig {
    #[serde(rename = "direct")]
    Direct,
    #[serde(rename = "block")]
    Block,
    #[serde(rename = "socks5")]
    Socks5 {
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    #[serde(rename = "http")]
    Http {
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        headers: std::collections::BTreeMap<String, String>,
        #[serde(default)]
        tls: Option<Box<ClientTlsConfig>>,
    },
    #[serde(rename = "anytls")]
    Anytls {
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        idle_session_check_interval_secs: Option<u64>,
        #[serde(default)]
        idle_session_timeout_secs: Option<u64>,
        #[serde(default)]
        min_idle_session: Option<usize>,
        #[serde(default)]
        tls: Option<Box<ClientTlsConfig>>,
    },
    #[serde(rename = "tuic")]
    Tuic {
        server: String,
        port: u16,
        uuid: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        udp_relay_mode: Option<String>,
        #[serde(default)]
        zero_rtt_handshake: bool,
        #[serde(default)]
        heartbeat_secs: Option<u64>,
        #[serde(default)]
        gc_interval_secs: Option<u64>,
        #[serde(default)]
        gc_lifetime_secs: Option<u64>,
        #[serde(default)]
        max_idle_time_secs: Option<u64>,
        #[serde(default)]
        max_udp_relay_packet_size: Option<usize>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        server_name: Option<String>,
        #[serde(default)]
        disable_sni: bool,
        #[serde(default)]
        insecure: bool,
        #[serde(default)]
        client_fingerprint: Option<String>,
        #[serde(default)]
        ca_cert_path: Option<String>,
        #[serde(default)]
        tls_options: super::ClientTlsOptionsConfig,
    },
    #[serde(rename = "masque")]
    Masque {
        server: String,
        port: u16,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        #[serde(default)]
        udp_uri_template: Option<String>,
        #[serde(default)]
        ip_uri_template: Option<String>,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        zero_rtt_handshake: bool,
        #[serde(default)]
        max_idle_time_secs: Option<u64>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        server_name: Option<String>,
        #[serde(default)]
        disable_sni: bool,
        #[serde(default)]
        insecure: bool,
        #[serde(default)]
        client_fingerprint: Option<String>,
        #[serde(default)]
        ca_cert_path: Option<String>,
        #[serde(default)]
        tls_options: super::ClientTlsOptionsConfig,
    },
    #[serde(rename = "shadowtls")]
    Shadowtls {
        server: String,
        port: u16,
        #[serde(default = "default_shadowtls_version")]
        version: u8,
        password: String,
        sni: String,
        #[serde(default)]
        strict_mode: bool,
        #[serde(default)]
        client_fingerprint: Option<String>,
        #[serde(default)]
        insecure: bool,
        #[serde(default)]
        ca_cert_path: Option<String>,
    },
    #[serde(rename = "vless")]
    Vless {
        #[serde(default)]
        final_mask: Option<Box<super::FinalMaskConfig>>,
        #[serde(default)]
        hysteria: Option<Box<super::HysteriaTransportConfig>>,
        #[serde(default)]
        mkcp: Option<Box<super::MkcpConfig>>,
        /// Run an Rvs bridge whose accepted routes carry this virtual ingress tag.
        #[serde(default)]
        reverse_tag: Option<String>,
        /// Content sniffing policy applied only to routes accepted by this Rvs bridge.
        #[serde(default, alias = "sniffing")]
        reverse_sniffing: Option<Box<ReverseSniffingConfig>>,
        #[serde(default)]
        encryption: Option<String>,
        server: String,
        port: u16,
        id: String,
        #[serde(default)]
        flow: Option<String>,
        /// Number of transport connections kept ready before VLESS handshake.
        #[serde(default)]
        testpre: u32,
        /// Xray-compatible Vision padding tuple.
        #[serde(default)]
        testseed: Vec<u32>,
        #[serde(default)]
        mux_concurrency: Option<u32>,
        #[serde(default)]
        xudp_concurrency: Option<u32>,
        #[serde(default)]
        mux_idle_timeout_secs: Option<u64>,
        #[serde(default)]
        mux_response_backlog_frames: Option<u32>,
        #[serde(default)]
        mux_response_backlog_bytes: Option<u64>,
        #[serde(default)]
        tls: Option<Box<ClientTlsConfig>>,
        #[serde(default)]
        reality: Option<Box<RealityConfig>>,
        #[serde(default)]
        ws: Option<Box<WebSocketConfig>>,
        #[serde(default)]
        grpc: Option<Box<GrpcConfig>>,
        #[serde(default)]
        h2: Option<Box<H2Config>>,
        #[serde(default)]
        http_upgrade: Option<Box<HttpUpgradeConfig>>,
        #[serde(default)]
        split_http: Option<Box<SplitHttpConfig>>,
        #[serde(default)]
        quic: Option<Box<QuicConfig>>,
    },
    /// A portal reached through authenticated inbound Rvs workers. Its outbound
    /// tag is referenced by inbound users; it has no network dial endpoint.
    #[serde(rename = "vless_reverse")]
    VlessReverse,
    #[serde(rename = "hysteria2")]
    Hysteria2 {
        /// Upload rate for each carrier connection, in bytes per second.
        #[serde(default)]
        up_bps: Option<u64>,
        /// Download rate advertised to the peer, in bytes per second.
        #[serde(default)]
        down_bps: Option<u64>,
        #[serde(default)]
        transport: Box<super::Hysteria2TransportConfig>,
        server: String,
        #[serde(default)]
        server_name: Option<String>,
        port: u16,
        password: String,
        #[serde(default)]
        insecure: bool,
        #[serde(default)]
        client_fingerprint: Option<String>,
        #[serde(default)]
        ca_cert_path: Option<String>,
        #[serde(default)]
        tls_options: super::ClientTlsOptionsConfig,
    },
    #[serde(rename = "shadowsocks")]
    Shadowsocks {
        server: String,
        port: u16,
        #[serde(default)]
        password: String,
        #[serde(default = "default_ss_cipher")]
        cipher: String,
        #[serde(default)]
        replay_attack: shadowsocks::validation::ReplayPolicy,
        #[serde(default)]
        plugin: Option<shadowsocks::validation::PluginConfig>,
        #[serde(default)]
        state_limits: shadowsocks::validation::StateLimits,
    },
    #[serde(rename = "trojan")]
    Trojan {
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        insecure: bool,
        #[serde(default)]
        client_fingerprint: Option<String>,
        #[serde(default)]
        ws: Option<Box<WebSocketConfig>>,
        #[serde(default)]
        grpc: Option<Box<GrpcConfig>>,
        #[serde(default)]
        mux_concurrency: Option<u32>,
        #[serde(default)]
        mux_idle_timeout_secs: Option<u64>,
        #[serde(default)]
        mux_response_backlog_frames: Option<u32>,
        #[serde(default)]
        mux_response_backlog_bytes: Option<u64>,
    },
    #[serde(rename = "vmess")]
    Vmess {
        server: String,
        port: u16,
        id: String,
        #[serde(default = "default_vmess_cipher")]
        cipher: String,
        #[serde(default)]
        mux_concurrency: Option<u32>,
        #[serde(default)]
        mux_idle_timeout_secs: Option<u64>,
        #[serde(default)]
        mux_response_backlog_frames: Option<u32>,
        #[serde(default)]
        mux_response_backlog_bytes: Option<u64>,
        #[serde(default)]
        tls: Option<Box<ClientTlsConfig>>,
        #[serde(default)]
        ws: Option<Box<WebSocketConfig>>,
        #[serde(default)]
        grpc: Option<Box<GrpcConfig>>,
    },
    #[serde(rename = "mieru")]
    Mieru {
        #[serde(default)]
        transport: MieruTransport,
        #[serde(flatten)]
        options: mieru_config::MieruTransportOptions,
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        password: String,
    },
    #[serde(rename = "wireguard")]
    Wireguard {
        private_key: WireguardSecret,
        addresses: Vec<String>,
        #[serde(default = "default_wireguard_mtu")]
        mtu: u16,
        peers: Vec<WireguardPeerConfig>,
        /// Reuse this WireGuard inbound's UDP listener and authenticated peer
        /// sessions as a bidirectional endpoint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inbound_tag: Option<String>,
        /// Tag of an outbound with a persistent bidirectional UDP packet path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outer_udp_proxy: Option<String>,
    },
    #[serde(rename = "tailscale")]
    Tailscale {
        #[serde(default = "default_tailscale_control_url")]
        control_url: String,
        #[serde(default)]
        auth_key: Option<TailscaleSecret>,
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        state_path: Option<String>,
        #[serde(default)]
        ephemeral: bool,
        #[serde(default)]
        exit_node: Option<String>,
        #[serde(default)]
        exit_node_allow_lan_access: bool,
        #[serde(default)]
        accept_routes: bool,
        #[serde(default)]
        advertise_routes: Vec<String>,
        #[serde(default)]
        advertise_exit_node: bool,
        #[serde(default = "default_tailscale_accept_dns")]
        accept_dns: bool,
        #[serde(default = "default_tailscale_enable_portmap")]
        enable_portmap: bool,
        #[serde(default = "default_tailscale_mtu")]
        mtu: u16,
        #[serde(default)]
        udp_port: u16,
    },
}

impl OutboundProtocolConfig {
    pub fn protocol_name(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Block => "block",
            Self::Socks5 { .. } => "socks5",
            Self::Http { .. } => "http",
            Self::Anytls { .. } => "anytls",
            Self::Tuic { .. } => "tuic",
            Self::Masque { .. } => "masque",
            Self::Shadowtls { .. } => "shadowtls",
            Self::Vless { .. } | Self::VlessReverse => "vless",
            Self::Hysteria2 { .. } => "hysteria2",
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Trojan { .. } => "trojan",
            Self::Vmess { .. } => "vmess",
            Self::Mieru { .. } => "mieru",
            Self::Wireguard { .. } => "wireguard",
            Self::Tailscale { .. } => "tailscale",
        }
    }

    pub fn runtime_kind(&self) -> OutboundRuntimeKind {
        match self {
            Self::Direct => OutboundRuntimeKind::Direct,
            Self::Block => OutboundRuntimeKind::Block,
            _ => OutboundRuntimeKind::Proxy,
        }
    }

    pub fn endpoint(&self) -> Option<(&str, u16)> {
        match self {
            Self::Socks5 { server, port, .. }
            | Self::Http { server, port, .. }
            | Self::Anytls { server, port, .. }
            | Self::Tuic { server, port, .. }
            | Self::Masque { server, port, .. }
            | Self::Shadowtls { server, port, .. }
            | Self::Vless { server, port, .. }
            | Self::Hysteria2 { server, port, .. }
            | Self::Shadowsocks { server, port, .. }
            | Self::Trojan { server, port, .. }
            | Self::Vmess { server, port, .. }
            | Self::Mieru { server, port, .. } => Some((server, *port)),
            Self::Direct
            | Self::Block
            | Self::VlessReverse
            | Self::Wireguard { .. }
            | Self::Tailscale { .. } => None,
        }
    }

    /// Authentication contract declared by this outbound protocol.
    pub fn auth_requirement(&self) -> crate::auth::AuthRequirement {
        use crate::auth::AuthRequirement::*;
        match self {
            Self::Socks5 { .. } | Self::Http { .. } | Self::Mieru { .. } => UsernamePassword,
            Self::Hysteria2 { .. }
            | Self::Shadowsocks { .. }
            | Self::Trojan { .. }
            | Self::Anytls { .. }
            | Self::Shadowtls { .. } => PasswordOnly,
            Self::Direct | Self::Block | Self::VlessReverse => None,
            _ => Other,
        }
    }

    pub(super) fn normalize(&mut self) {
        match self {
            Self::Socks5 {
                username, password, ..
            }
            | Self::Http {
                username, password, ..
            } => {
                let resolved = crate::auth::resolve_username_password(
                    username.as_deref(),
                    password.as_deref(),
                );
                *username = resolved;
            }
            Self::Mieru {
                username, password, ..
            } => {
                let resolved = crate::auth::resolve_username_password(
                    username.as_deref(),
                    Some(password.as_str()),
                );
                *username = resolved;
            }
            Self::Vmess { cipher, .. } => {
                *cipher = normalize_vmess_cipher_name(cipher);
            }
            Self::Direct
            | Self::Block
            | Self::Anytls { .. }
            | Self::Tuic { .. }
            | Self::Masque { .. }
            | Self::Shadowtls { .. }
            | Self::Vless { .. }
            | Self::VlessReverse
            | Self::Hysteria2 { .. }
            | Self::Shadowsocks { .. }
            | Self::Trojan { .. }
            | Self::Wireguard { .. }
            | Self::Tailscale { .. } => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundRuntimeKind {
    Direct,
    Block,
    Proxy,
}

pub(super) fn normalize_vmess_cipher_name(cipher: &str) -> String {
    match cipher {
        "auto" => "aes-128-gcm".to_owned(),
        _ => cipher.to_owned(),
    }
}

fn default_vmess_cipher() -> String {
    "aes-128-gcm".to_owned()
}

const fn default_wireguard_mtu() -> u16 {
    ::wireguard::validation::DEFAULT_MTU
}

const fn default_shadowtls_version() -> u8 {
    ::shadowtls::validation::SUPPORTED_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmessUserConfig {
    pub id: String,
    #[serde(default = "default_vmess_cipher")]
    pub cipher: String,
    #[serde(default)]
    pub principal_key: Option<String>,
    #[serde(default)]
    pub up_bps: Option<u64>,
    #[serde(default)]
    pub down_bps: Option<u64>,
    #[serde(default)]
    pub device_limit: Option<u32>,
    #[serde(default)]
    pub quota_remaining_bytes: Option<u64>,
    #[serde(default)]
    pub policy_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundGroupConfig {
    pub tag: String,
    #[serde(flatten)]
    pub group: OutboundGroupKind,
}

impl OutboundGroupConfig {
    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn active_outbound(&self) -> Option<&str> {
        match &self.group {
            OutboundGroupKind::Selector {
                outbounds,
                selected,
                default,
            } => selected
                .as_deref()
                .or(default.as_deref())
                .or_else(|| outbounds.first().map(String::as_str)),
            OutboundGroupKind::Fallback { outbounds } => outbounds.first().map(String::as_str),
            OutboundGroupKind::UrlTest { outbounds, .. } => outbounds.first().map(String::as_str),
            OutboundGroupKind::Relay { proxies } => proxies.first().map(String::as_str),
            OutboundGroupKind::LoadBalance {
                outbounds, default, ..
            } => default
                .as_deref()
                .or_else(|| outbounds.first().map(String::as_str)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceStrategy {
    #[default]
    RoundRobin,
    Random,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum OutboundGroupKind {
    #[serde(rename = "selector")]
    Selector {
        outbounds: Vec<String>,
        #[serde(default)]
        default: Option<String>,
        #[serde(default)]
        selected: Option<String>,
    },
    #[serde(rename = "fallback")]
    Fallback { outbounds: Vec<String> },
    #[serde(rename = "url_test")]
    UrlTest {
        outbounds: Vec<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default = "default_urltest_interval_seconds")]
        interval_seconds: u64,
        /// Selection hysteresis in milliseconds. A healthy current member is
        /// kept unless another member is faster by more than this value.
        #[serde(default)]
        tolerance_ms: u64,
    },
    #[serde(rename = "relay")]
    Relay { proxies: Vec<String> },
    #[serde(rename = "load_balance")]
    LoadBalance {
        outbounds: Vec<String>,
        #[serde(default)]
        default: Option<String>,
        #[serde(default)]
        strategy: LoadBalanceStrategy,
    },
}

impl OutboundGroupKind {
    pub fn members(&self) -> &[String] {
        match self {
            Self::Selector { outbounds, .. }
            | Self::Fallback { outbounds }
            | Self::UrlTest { outbounds, .. }
            | Self::LoadBalance { outbounds, .. } => outbounds,
            Self::Relay { proxies } => proxies,
        }
    }
}

const fn default_urltest_interval_seconds() -> u64 {
    300
}
