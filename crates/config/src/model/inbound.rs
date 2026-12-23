use super::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundConfig {
    pub tag: String,
    pub listen: ListenConfig,
    pub protocol: InboundProtocolConfig,
    #[serde(default)]
    pub udp: UdpPolicyConfig,
    /// TCP idle timeout in seconds.  Kernel default is 300 (5 min).
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    /// Enable first-packet protocol and destination sniffing for accepted streams and datagrams.
    /// For CONNECT clients that wait for the outcome reply before sending payload,
    /// routing uses the request target once the sniff timeout expires.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sniff: bool,
    /// When sniffing recovers a domain (TLS SNI / HTTP Host / QUIC SNI), override
    /// the session target in addition to populating route evaluation metadata.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub sniff_override_destination: bool,
}

impl InboundConfig {
    /// Runtime-neutral transport label projected from this inbound's protocol
    /// and UDP settings (`"tcp"`, `"udp"`, or `"tcp+udp"`).
    ///
    /// Runtime consumers use this surface instead of matching on concrete
    /// [`InboundProtocolConfig`] variants.
    pub fn transport_label(&self) -> &'static str {
        match &self.protocol {
            InboundProtocolConfig::Hysteria2 { .. }
            | InboundProtocolConfig::Wireguard { .. }
            | InboundProtocolConfig::Tuic { .. }
            | InboundProtocolConfig::Masque { .. } => "udp",
            InboundProtocolConfig::Mieru { transport, .. } => match transport {
                MieruTransport::Tcp => "tcp",
                MieruTransport::Udp => "udp",
            },
            InboundProtocolConfig::Vless {
                quic,
                hysteria,
                mkcp,
                ..
            } if quic.is_some() || hysteria.is_some() || mkcp.is_some() => "udp",
            InboundProtocolConfig::Tproxy { network } => match network {
                TransparentNetwork::Both => "tcp+udp",
                TransparentNetwork::Tcp => "tcp",
                TransparentNetwork::Udp => "udp",
            },
            InboundProtocolConfig::Direct { .. }
            | InboundProtocolConfig::Shadowsocks { .. }
            | InboundProtocolConfig::Socks5 { .. }
            | InboundProtocolConfig::Mixed { .. } => {
                if self.udp.enabled {
                    "tcp+udp"
                } else {
                    "tcp"
                }
            }
            InboundProtocolConfig::HttpConnect
            | InboundProtocolConfig::Vless { .. }
            | InboundProtocolConfig::Trojan { .. }
            | InboundProtocolConfig::Vmess { .. }
            | InboundProtocolConfig::Redirect
            | InboundProtocolConfig::Anytls { .. }
            | InboundProtocolConfig::Shadowtls { .. } => "tcp",
        }
    }
}

const fn is_false(value: &bool) -> bool {
    !*value
}

const fn default_true() -> bool {
    true
}

const fn is_true(value: &bool) -> bool {
    *value
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    pub address: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardInboundPeerConfig {
    pub public_key: String,
    #[serde(default)]
    pub pre_shared_key: Option<WireguardSecret>,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub keepalive_secs: u16,
    #[serde(default)]
    pub reserved: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransparentNetwork {
    #[default]
    Both,
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum InboundProtocolConfig {
    #[serde(rename = "socks5")]
    Socks5 {
        #[serde(default)]
        users: Vec<Socks5UserConfig>,
    },
    #[serde(rename = "http")]
    HttpConnect,
    #[serde(rename = "mixed")]
    Mixed {
        #[serde(default)]
        socks5_users: Vec<Socks5UserConfig>,
    },
    #[serde(rename = "vless")]
    Vless {
        #[serde(default)]
        final_mask: Option<Box<super::FinalMaskConfig>>,
        #[serde(default)]
        hysteria: Option<Box<super::HysteriaTransportConfig>>,
        #[serde(default)]
        mkcp: Option<Box<super::MkcpConfig>>,
        #[serde(default)]
        decryption: Option<String>,
        users: Vec<VlessUserConfig>,
        #[serde(default)]
        mux_response_backlog_frames: Option<u32>,
        #[serde(default)]
        mux_response_backlog_bytes: Option<u64>,
        #[serde(default)]
        tls: Option<Box<TlsConfig>>,
        #[serde(default)]
        reality: Option<Box<InboundRealityConfig>>,
        #[serde(default)]
        ws: Option<Box<WebSocketConfig>>,
        #[serde(default)]
        grpc: Option<Box<GrpcConfig>>,
        #[serde(default)]
        h2: Option<Box<H2Config>>,
        #[serde(default)]
        http_upgrade: Option<Box<HttpUpgradeConfig>>,
        #[serde(default)]
        fallback: Option<Box<FallbackConfig>>,
        #[serde(default)]
        quic: Option<Box<QuicConfig>>,
        #[serde(default)]
        split_http: Option<Box<SplitHttpConfig>>,
    },
    #[serde(rename = "hysteria2")]
    Hysteria2 {
        #[serde(default)]
        transport: Box<super::Hysteria2TransportConfig>,
        #[serde(default)]
        masquerade: Box<super::Hysteria2MasqueradeConfig>,
        #[serde(default)]
        password: String,
        #[serde(default)]
        users: Vec<Hysteria2UserConfig>,
        #[serde(default)]
        cert_path: Option<String>,
        #[serde(default)]
        key_path: Option<String>,
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
    },
    #[serde(rename = "shadowsocks")]
    Shadowsocks {
        #[serde(default)]
        password: String,
        /// Static SIP023 server identity PSK for managed 2022 AES credentials.
        #[serde(default)]
        identity_password: Option<String>,
        #[serde(default)]
        users: Vec<ShadowsocksUserConfig>,
        #[serde(default = "default_ss_cipher")]
        cipher: String,
        #[serde(default)]
        replay_attack: shadowsocks::validation::ReplayPolicy,
        #[serde(default)]
        plugin: Option<shadowsocks::validation::PluginConfig>,
        #[serde(default)]
        state_limits: shadowsocks::validation::StateLimits,
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
    },
    #[serde(rename = "trojan")]
    Trojan {
        #[serde(default)]
        password: String,
        #[serde(default)]
        users: Vec<TrojanUserConfig>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        tls: Option<Box<TlsConfig>>,
        #[serde(default)]
        ws: Option<Box<WebSocketConfig>>,
        #[serde(default)]
        grpc: Option<Box<GrpcConfig>>,
        #[serde(default)]
        mux_response_backlog_frames: Option<u32>,
        #[serde(default)]
        mux_response_backlog_bytes: Option<u64>,
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
    },
    #[serde(rename = "vmess")]
    Vmess {
        users: Vec<VmessUserConfig>,
        #[serde(default)]
        mux_response_backlog_frames: Option<u32>,
        #[serde(default)]
        mux_response_backlog_bytes: Option<u64>,
        #[serde(default)]
        tls: Option<Box<TlsConfig>>,
        #[serde(default)]
        ws: Option<Box<WebSocketConfig>>,
        #[serde(default)]
        grpc: Option<Box<GrpcConfig>>,
    },
    #[serde(rename = "direct")]
    Direct {
        #[serde(default)]
        target: Option<String>,
        #[serde(default)]
        port: Option<u16>,
    },
    #[serde(rename = "tproxy")]
    Tproxy {
        #[serde(default)]
        network: TransparentNetwork,
    },
    #[serde(rename = "redirect")]
    Redirect,
    #[serde(rename = "mieru")]
    Mieru {
        users: Vec<MieruUserConfig>,
        #[serde(default)]
        transport: MieruTransport,
        #[serde(flatten)]
        options: mieru_config::MieruTransportOptions,
    },
    #[serde(rename = "wireguard")]
    Wireguard {
        private_key: WireguardSecret,
        /// Assigned interface addresses; omitted legacy listeners only forward.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        addresses: Vec<String>,
        #[serde(default = "default_wireguard_inbound_mtu")]
        mtu: u16,
        peers: Vec<WireguardInboundPeerConfig>,
    },
    #[serde(rename = "anytls")]
    Anytls {
        #[serde(default)]
        password: String,
        #[serde(default)]
        users: Vec<AnytlsUserConfig>,
        #[serde(default)]
        padding_scheme: Option<Vec<String>>,
        #[serde(default)]
        tls: Option<Box<TlsConfig>>,
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
    },
    #[serde(rename = "tuic")]
    Tuic {
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        password: String,
        #[serde(default)]
        users: Vec<TuicUserConfig>,
        #[serde(default)]
        cert_path: Option<String>,
        #[serde(default)]
        key_path: Option<String>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        zero_rtt_handshake: bool,
        #[serde(default)]
        auth_timeout_secs: Option<u64>,
        #[serde(default)]
        task_negotiation_timeout_secs: Option<u64>,
        #[serde(default)]
        max_idle_time_secs: Option<u64>,
        #[serde(default)]
        gc_interval_secs: Option<u64>,
        #[serde(default)]
        gc_lifetime_secs: Option<u64>,
        #[serde(default)]
        max_udp_relay_packet_size: Option<usize>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
    },
    #[serde(rename = "masque")]
    Masque {
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        auth_token: Option<String>,
        #[serde(default)]
        users: Vec<MasqueUserConfig>,
        #[serde(default)]
        allow_anonymous: bool,
        #[serde(default)]
        cidr_pool: Vec<String>,
        #[serde(default)]
        mtu: Option<u16>,
        #[serde(default)]
        cert_path: Option<String>,
        #[serde(default)]
        key_path: Option<String>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        zero_rtt_handshake: bool,
        #[serde(default)]
        max_idle_time_secs: Option<u64>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
    },
    #[serde(rename = "shadowtls")]
    Shadowtls {
        #[serde(default = "default_shadowtls_inbound_version")]
        version: u8,
        #[serde(default)]
        password: String,
        #[serde(default)]
        users: Vec<ShadowtlsUserConfig>,
        handshake: ShadowtlsHandshakeConfig,
        #[serde(default)]
        handshake_for_server_name: std::collections::BTreeMap<String, ShadowtlsHandshakeConfig>,
        detour_server: String,
        detour_port: u16,
        #[serde(default)]
        up_bps: Option<u64>,
        #[serde(default)]
        down_bps: Option<u64>,
    },
}

const fn default_wireguard_inbound_mtu() -> u16 {
    ::wireguard::validation::DEFAULT_MTU
}

const fn default_shadowtls_inbound_version() -> u8 {
    ::shadowtls::validation::SUPPORTED_VERSION
}

impl InboundProtocolConfig {
    pub fn protocol_name(&self) -> &'static str {
        match self {
            Self::Socks5 { .. } => "socks5",
            Self::HttpConnect => "http",
            Self::Mixed { .. } => "mixed",
            Self::Vless { .. } => "vless",
            Self::Hysteria2 { .. } => "hysteria2",
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Trojan { .. } => "trojan",
            Self::Vmess { .. } => "vmess",
            Self::Direct { .. } => "direct",
            Self::Tproxy { .. } => "tproxy",
            Self::Redirect => "redirect",
            Self::Mieru { .. } => "mieru",
            Self::Wireguard { .. } => "wireguard",
            Self::Anytls { .. } => "anytls",
            Self::Tuic { .. } => "tuic",
            Self::Masque { .. } => "masque",
            Self::Shadowtls { .. } => "shadowtls",
        }
    }

    pub fn tls_config(&self) -> Option<&TlsConfig> {
        match self {
            Self::Vless { tls, .. }
            | Self::Vmess { tls, .. }
            | Self::Anytls { tls, .. }
            | Self::Trojan { tls, .. } => tls.as_deref(),
            _ => None,
        }
    }

    /// Inbound defaults for session upload/download limits, in bytes per second.
    /// Protocol-authenticated per-user values take precedence. These defaults
    /// do not create an inbound-wide aggregate limiter: matching principal
    /// policies share a timeline, while anonymous sessions are independent.
    /// HY2 top-level rates describe transport bandwidth, not session defaults;
    /// its authenticated entries may still supply independent policy budgets.
    pub fn rate_limits(&self) -> (Option<u64>, Option<u64>) {
        match self {
            Self::Trojan {
                up_bps, down_bps, ..
            }
            | Self::Shadowsocks {
                up_bps, down_bps, ..
            }
            | Self::Anytls {
                up_bps, down_bps, ..
            }
            | Self::Tuic {
                up_bps, down_bps, ..
            }
            | Self::Masque {
                up_bps, down_bps, ..
            }
            | Self::Shadowtls {
                up_bps, down_bps, ..
            } => (*up_bps, *down_bps),
            _ => (None, None),
        }
    }

    /// Runtime-neutral principal policy facts declared by authenticated entries.
    ///
    /// Consumers such as the engine use this surface instead of matching on
    /// concrete protocol variants. Credentials without a complete policy identity
    /// are intentionally omitted because the runtime cannot associate them with
    /// a stable principal policy.
    pub fn principal_policy_revisions(&self) -> Vec<(&str, u64)> {
        match self {
            Self::Vless { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            Self::Vmess { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            Self::Trojan { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            Self::Shadowsocks { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            Self::Hysteria2 { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            Self::Anytls { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            Self::Tuic { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            Self::Masque { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            Self::Shadowtls { users, .. } => users
                .iter()
                .filter_map(|user| Some((user.principal_key.as_deref()?, user.policy_revision?)))
                .collect(),
            _ => Vec::new(),
        }
    }
}

pub(super) fn default_ss_cipher() -> String {
    "chacha20-ietf-poly1305".to_string()
}

impl InboundProtocolConfig {
    pub fn socks5_users(&self) -> &[Socks5UserConfig] {
        match self {
            Self::Socks5 { users } => users,
            Self::Mixed { socks5_users } => socks5_users,
            Self::HttpConnect
            | Self::Direct { .. }
            | Self::Tproxy { .. }
            | Self::Redirect
            | Self::Vless { .. }
            | Self::Hysteria2 { .. }
            | Self::Shadowsocks { .. }
            | Self::Trojan { .. }
            | Self::Vmess { .. }
            | Self::Mieru { .. }
            | Self::Wireguard { .. }
            | Self::Anytls { .. }
            | Self::Tuic { .. }
            | Self::Masque { .. }
            | Self::Shadowtls { .. } => &[],
        }
    }

    pub fn vless_users(&self) -> &[VlessUserConfig] {
        match self {
            Self::Vless { users, .. } => users,
            _ => &[],
        }
    }

    pub fn vless_tls(&self) -> Option<&TlsConfig> {
        match self {
            Self::Vless { tls, .. } => tls.as_deref(),
            _ => None,
        }
    }

    pub fn vless_reality(&self) -> Option<&InboundRealityConfig> {
        match self {
            Self::Vless { reality, .. } => reality.as_deref(),
            _ => None,
        }
    }

    pub fn vless_ws(&self) -> Option<&WebSocketConfig> {
        match self {
            Self::Vless { ws, .. } => ws.as_deref(),
            _ => None,
        }
    }

    pub fn vless_grpc(&self) -> Option<&GrpcConfig> {
        match self {
            Self::Vless { grpc, .. } => grpc.as_deref(),
            _ => None,
        }
    }

    pub fn vless_h2(&self) -> Option<&H2Config> {
        match self {
            Self::Vless { h2, .. } => h2.as_deref(),
            _ => None,
        }
    }

    pub fn vless_http_upgrade(&self) -> Option<&HttpUpgradeConfig> {
        match self {
            Self::Vless { http_upgrade, .. } => http_upgrade.as_deref(),
            _ => None,
        }
    }

    pub fn vless_split_http(&self) -> Option<&SplitHttpConfig> {
        match self {
            Self::Vless { split_http, .. } => split_http.as_deref(),
            _ => None,
        }
    }

    pub fn vless_fallback(&self) -> Option<&FallbackConfig> {
        match self {
            Self::Vless { fallback, .. } => fallback.as_deref(),
            _ => None,
        }
    }

    pub fn vless_quic(&self) -> Option<&QuicConfig> {
        match self {
            Self::Vless { quic, .. } => quic.as_deref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MieruUserConfig {
    #[serde(default)]
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub principal_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5UserConfig {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub principal_key: Option<String>,
    #[serde(default)]
    pub up_bps: Option<u64>,
    #[serde(default)]
    pub down_bps: Option<u64>,
}

impl InboundProtocolConfig {
    /// Authentication contract declared by this inbound protocol.
    pub fn auth_requirement(&self) -> crate::auth::AuthRequirement {
        use crate::auth::AuthRequirement::*;
        match self {
            Self::Socks5 { .. } | Self::Mixed { .. } | Self::Mieru { .. } => UsernamePassword,
            Self::Hysteria2 { .. }
            | Self::Shadowsocks { .. }
            | Self::Trojan { .. }
            | Self::Anytls { .. }
            | Self::Shadowtls { .. } => PasswordOnly,
            Self::HttpConnect | Self::Direct { .. } | Self::Tproxy { .. } | Self::Redirect => None,
            _ => Other,
        }
    }

    pub(super) fn normalize(&mut self) {
        match self {
            Self::Socks5 { users } => normalize_socks5_users(users),
            Self::Mixed { socks5_users } => normalize_socks5_users(socks5_users),
            Self::Mieru { users, .. } => {
                for user in users {
                    if let Some(name) = crate::auth::resolve_username_password(
                        Some(&user.username),
                        Some(&user.password),
                    ) {
                        user.username = name;
                    }
                }
            }
            Self::Vmess { users, .. } => {
                for user in users {
                    user.cipher = normalize_vmess_cipher_name(&user.cipher);
                }
            }
            Self::HttpConnect
            | Self::Vless { .. }
            | Self::Hysteria2 { .. }
            | Self::Shadowsocks { .. }
            | Self::Trojan { .. }
            | Self::Direct { .. }
            | Self::Tproxy { .. }
            | Self::Redirect
            | Self::Wireguard { .. }
            | Self::Anytls { .. }
            | Self::Tuic { .. }
            | Self::Masque { .. }
            | Self::Shadowtls { .. } => {}
        }
    }
}

fn normalize_socks5_users(users: &mut Vec<Socks5UserConfig>) {
    users.retain_mut(|user| {
        match crate::auth::resolve_username_password(Some(&user.username), Some(&user.password)) {
            Some(name) => {
                user.username = name;
                true
            }
            None => false,
        }
    });
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessUserConfig {
    pub id: String,
    /// Permit only Rvs requests and attach them to this configured virtual portal.
    #[serde(default)]
    pub reverse_tag: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    /// Xray-compatible Vision padding tuple for this authenticated user.
    #[serde(default)]
    pub testseed: Vec<u32>,
    #[serde(default)]
    pub principal_key: Option<String>,
    #[serde(default)]
    pub up_bps: Option<u64>,
    #[serde(default)]
    pub down_bps: Option<u64>,
    /// Maximum concurrent unique source IP addresses for this principal.
    /// The runtime enforces this across TCP, UDP, MUX, and QUIC carriers.
    #[serde(default)]
    pub device_limit: Option<u32>,
    #[serde(default)]
    pub quota_remaining_bytes: Option<u64>,
    /// Principal policy revision that owns `quota_remaining_bytes`.
    #[serde(default)]
    pub policy_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanUserConfig {
    pub password: String,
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
#[serde(deny_unknown_fields)]
pub struct ShadowsocksUserConfig {
    pub password: String,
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
#[serde(deny_unknown_fields)]
pub struct Hysteria2UserConfig {
    pub password: String,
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
#[serde(deny_unknown_fields)]
pub struct AnytlsUserConfig {
    pub password: String,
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
#[serde(deny_unknown_fields)]
pub struct TuicUserConfig {
    pub uuid: String,
    #[serde(default)]
    pub password: String,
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
#[serde(deny_unknown_fields)]
pub struct MasqueUserConfig {
    pub token: String,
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
#[serde(deny_unknown_fields)]
pub struct ShadowtlsUserConfig {
    pub password: String,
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
#[serde(deny_unknown_fields)]
pub struct ShadowtlsHandshakeConfig {
    pub server: String,
    pub port: u16,
}

/// Underlying carrier; business TCP and UDP work over either variant.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MieruTransport {
    #[default]
    Tcp,
    Udp,
}
