use zero_config::{InboundProtocolConfig, OutboundProtocolConfig, RuntimeConfig};
use zero_engine::{OutboundIdentity, ResolvedLeafOutbound};

pub(super) fn inbound_protocol_name(config: &InboundProtocolConfig) -> &'static str {
    match config {
        InboundProtocolConfig::Socks5 { .. } => "socks5",
        InboundProtocolConfig::HttpConnect
        | InboundProtocolConfig::HttpConnectAuthenticated { .. } => "http",
        InboundProtocolConfig::Mixed { .. } => "mixed",
        InboundProtocolConfig::Vless { .. } => "vless",
        InboundProtocolConfig::Hysteria2 { .. } => "hysteria2",
        InboundProtocolConfig::Shadowsocks { .. } => "shadowsocks",
        InboundProtocolConfig::Trojan { .. } => "trojan",
        InboundProtocolConfig::Vmess { .. } => "vmess",
        InboundProtocolConfig::Direct { .. } => "direct",
        InboundProtocolConfig::Tproxy { .. } => "tproxy",
        InboundProtocolConfig::Redirect => "redirect",
        InboundProtocolConfig::Mieru { .. } => "mieru",
        InboundProtocolConfig::Wireguard { .. } => "wireguard",
        InboundProtocolConfig::Anytls { .. } => "anytls",
        InboundProtocolConfig::Tuic { .. } => "tuic",
        InboundProtocolConfig::Masque { .. } => "masque",
        InboundProtocolConfig::Shadowtls { .. } => "shadowtls",
    }
}

pub(super) fn outbound_leaf_name(
    config: &RuntimeConfig,
    leaf: &ResolvedLeafOutbound<'_>,
) -> &'static str {
    match leaf {
        ResolvedLeafOutbound::Direct { .. } => "direct",
        ResolvedLeafOutbound::Block { .. } => "block",
        ResolvedLeafOutbound::Proxy { identity } => config.outbounds[identity.config_index()]
            .protocol
            .protocol_name(),
    }
}

pub(super) fn compiled_in_inbound_configs() -> Vec<InboundProtocolConfig> {
    let mut configs = vec![
        InboundProtocolConfig::Direct {
            target: None,
            port: None,
        },
        InboundProtocolConfig::Tproxy {
            network: Default::default(),
        },
        InboundProtocolConfig::Redirect,
    ];

    #[cfg(feature = "socks5")]
    configs.push(InboundProtocolConfig::Socks5 { users: Vec::new() });
    #[cfg(feature = "wireguard")]
    configs.push(InboundProtocolConfig::Wireguard {
        addresses: Vec::new(),
        private_key: serde_json::from_value(serde_json::Value::String("01".repeat(32))).unwrap(),
        mtu: 1_420,
        peers: vec![zero_config::WireguardInboundPeerConfig {
            public_key: "02".repeat(32),
            pre_shared_key: None,
            allowed_ips: vec!["10.0.0.2/32".to_owned()],
            keepalive_secs: 0,
            reserved: Vec::new(),
        }],
    });
    #[cfg(feature = "http")]
    configs.push(InboundProtocolConfig::HttpConnect);
    #[cfg(feature = "http")]
    configs.push(InboundProtocolConfig::HttpConnectAuthenticated {
        basic_token: zero_config::HttpProxyBasicToken("Y2xpZW50OnNlY3JldA==".into()),
    });
    #[cfg(feature = "mixed")]
    configs.push(InboundProtocolConfig::Mixed {
        socks5_users: Vec::new(),
    });
    #[cfg(feature = "vless")]
    configs.push(InboundProtocolConfig::Vless {
        mkcp: None,
        hysteria: None,
        final_mask: None,
        decryption: None,
        users: Vec::new(),
        mux_response_backlog_frames: None,
        mux_response_backlog_bytes: None,
        tls: None,
        reality: None,
        ws: None,
        grpc: None,
        h2: None,
        http_upgrade: None,
        fallback: None,
        quic: None,
        split_http: None,
    });
    #[cfg(feature = "hysteria2")]
    configs.push(InboundProtocolConfig::Hysteria2 {
        transport: Default::default(),
        masquerade: Default::default(),
        password: "password".to_string(),
        users: Vec::new(),
        cert_path: None,
        key_path: None,
        up_bps: None,
        down_bps: None,
    });
    #[cfg(feature = "shadowsocks")]
    configs.push(InboundProtocolConfig::Shadowsocks {
        state_limits: Default::default(),
        plugin: None,
        replay_attack: Default::default(),
        password: "password".to_string(),
        identity_password: None,
        users: Vec::new(),
        cipher: "chacha20-ietf-poly1305".to_string(),
        up_bps: None,
        down_bps: None,
    });
    #[cfg(feature = "trojan")]
    configs.push(InboundProtocolConfig::Trojan {
        password: "password".to_string(),
        users: Vec::new(),
        sni: None,
        mux_response_backlog_frames: None,
        mux_response_backlog_bytes: None,
        tls: None,
        ws: None,
        grpc: None,
        up_bps: None,
        down_bps: None,
    });
    #[cfg(feature = "vmess")]
    configs.push(InboundProtocolConfig::Vmess {
        users: Vec::new(),
        mux_response_backlog_frames: None,
        mux_response_backlog_bytes: None,
        tls: None,
        ws: None,
        grpc: None,
    });
    #[cfg(feature = "mieru")]
    configs.push(InboundProtocolConfig::Mieru {
        options: Default::default(),
        users: vec![zero_config::MieruUserConfig {
            username: "ipv6-fixture".into(),
            password: "ipv6-fixture-password".into(),
            principal_key: None,
        }],
        transport: Default::default(),
    });
    #[cfg(feature = "anytls")]
    configs.push(InboundProtocolConfig::Anytls {
        password: "password".to_string(),
        users: Vec::new(),
        padding_scheme: None,
        tls: None,
        up_bps: None,
        down_bps: None,
    });
    #[cfg(feature = "tuic")]
    configs.push(InboundProtocolConfig::Tuic {
        uuid: Some("00000000-0000-0000-0000-000000000001".to_string()),
        password: "password".to_string(),
        users: Vec::new(),
        cert_path: Some("cert.pem".to_string()),
        key_path: Some("key.pem".to_string()),
        congestion_control: None,
        zero_rtt_handshake: false,
        auth_timeout_secs: None,
        task_negotiation_timeout_secs: None,
        max_idle_time_secs: None,
        gc_interval_secs: None,
        gc_lifetime_secs: None,
        max_udp_relay_packet_size: None,
        alpn: Vec::new(),
        up_bps: None,
        down_bps: None,
    });
    #[cfg(feature = "masque")]
    configs.push(InboundProtocolConfig::Masque {
        mode: None,
        auth_token: Some("masque-fixture-token".to_string()),
        users: Vec::new(),
        allow_anonymous: false,
        cidr_pool: Vec::new(),
        mtu: None,
        cert_path: Some("cert.pem".to_string()),
        key_path: Some("key.pem".to_string()),
        congestion_control: None,
        zero_rtt_handshake: false,
        max_idle_time_secs: None,
        alpn: Vec::new(),
        up_bps: None,
        down_bps: None,
    });
    #[cfg(feature = "shadowtls")]
    configs.push(InboundProtocolConfig::Shadowtls {
        version: 3,
        password: "password".to_string(),
        users: Vec::new(),
        handshake: zero_config::ShadowtlsHandshakeConfig {
            server: "127.0.0.1".to_string(),
            port: 443,
        },
        handshake_for_server_name: Default::default(),
        detour_server: "127.0.0.1".to_string(),
        detour_port: 8388,
        up_bps: None,
        down_bps: None,
    });

    configs
}

fn config_with_outbound(tag: &str, protocol: OutboundProtocolConfig) -> RuntimeConfig {
    let mut config = RuntimeConfig::parse(
        r#"{
            "outbounds": [{
                "tag": "placeholder",
                "protocol": { "type": "direct" }
            }],
            "route": { "rules": [], "final": { "type": "direct" } }
        }"#,
    )
    .expect("minimal config");
    config.outbounds[0].tag = tag.to_owned();
    config.outbounds[0].protocol = protocol;
    config
}

fn proxy_leaf() -> ResolvedLeafOutbound<'static> {
    ResolvedLeafOutbound::Proxy {
        identity: OutboundIdentity::from_config_index(0),
    }
}

pub(super) fn compiled_in_outbound_leaves(
) -> Vec<(RuntimeConfig, ResolvedLeafOutbound<'static>, usize)> {
    let minimal = || {
        RuntimeConfig::parse(r#"{ "route": { "rules": [], "final": { "type": "direct" } } }"#)
            .expect("minimal config")
    };
    let mut leaves = vec![
        (
            minimal(),
            ResolvedLeafOutbound::Direct {
                tag: Some("direct"),
                dial_policy: Default::default(),
                dial_generation: 0,
            },
            1,
        ),
        (
            minimal(),
            ResolvedLeafOutbound::Block { tag: Some("block") },
            0,
        ),
    ];

    #[cfg(feature = "socks5")]
    leaves.push((
        config_with_outbound(
            "socks5",
            OutboundProtocolConfig::Socks5 {
                server: "127.0.0.1".to_owned(),
                port: 1080,
                username: None,
                password: None,
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "http")]
    leaves.push((
        config_with_outbound(
            "http",
            OutboundProtocolConfig::Http {
                server: "127.0.0.1".to_owned(),
                port: 8080,
                username: None,
                password: None,
                headers: Default::default(),
                tls: None,
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "vless")]
    leaves.push((
        config_with_outbound(
            "vless",
            OutboundProtocolConfig::Vless {
                mkcp: None,
                hysteria: None,
                final_mask: None,
                reverse_tag: None,
                reverse_sniffing: None,
                encryption: None,
                server: "127.0.0.1".to_owned(),
                port: 443,
                id: "00000000-0000-0000-0000-000000000000".to_owned(),
                flow: None,
                testpre: 0,
                testseed: Vec::new(),
                mux_concurrency: None,
                xudp_concurrency: None,
                mux_idle_timeout_secs: None,
                mux_response_backlog_frames: None,
                mux_response_backlog_bytes: None,
                tls: None,
                reality: None,
                ws: None,
                grpc: None,
                h2: None,
                http_upgrade: None,
                split_http: None,
                quic: None,
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "hysteria2")]
    leaves.push((
        config_with_outbound(
            "hysteria2",
            OutboundProtocolConfig::Hysteria2 {
                up_bps: None,
                down_bps: None,
                transport: Default::default(),
                server_name: None,
                server: "127.0.0.1".to_owned(),
                port: 443,
                password: "password".to_owned(),
                insecure: false,
                client_fingerprint: None,
                ca_cert_path: None,
                tls_options: Default::default(),
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "shadowsocks")]
    leaves.push((
        config_with_outbound(
            "shadowsocks",
            OutboundProtocolConfig::Shadowsocks {
                state_limits: Default::default(),
                plugin: None,
                replay_attack: Default::default(),
                server: "127.0.0.1".to_owned(),
                port: 8388,
                password: "password".to_owned(),
                cipher: "chacha20-ietf-poly1305".to_owned(),
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "trojan")]
    leaves.push((
        config_with_outbound(
            "trojan",
            OutboundProtocolConfig::Trojan {
                server: "127.0.0.1".to_owned(),
                port: 443,
                password: "password".to_owned(),
                sni: None,
                insecure: false,
                client_fingerprint: None,
                ws: None,
                grpc: None,
                mux_concurrency: None,
                mux_idle_timeout_secs: None,
                mux_response_backlog_frames: None,
                mux_response_backlog_bytes: None,
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "vmess")]
    leaves.push((
        config_with_outbound(
            "vmess",
            OutboundProtocolConfig::Vmess {
                server: "127.0.0.1".to_owned(),
                port: 443,
                id: "00000000-0000-0000-0000-000000000000".to_owned(),
                cipher: "aes-128-gcm".to_owned(),
                mux_concurrency: None,
                mux_idle_timeout_secs: None,
                mux_response_backlog_frames: None,
                mux_response_backlog_bytes: None,
                tls: None,
                ws: None,
                grpc: None,
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "mieru")]
    leaves.push((
        config_with_outbound(
            "mieru",
            OutboundProtocolConfig::Mieru {
                options: Default::default(),
                transport: Default::default(),
                server: "127.0.0.1".to_owned(),
                port: 8964,
                username: Some("password".to_owned()),
                password: "password".to_owned(),
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "wireguard")]
    leaves.push((
        config_with_outbound(
            "wireguard",
            OutboundProtocolConfig::Wireguard {
                private_key: serde_json::from_str(
                    "\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"",
                )
                .unwrap(),
                addresses: vec!["10.0.0.1/32".to_owned()],
                mtu: 1_420,
                inbound_tag: None,
                outer_udp_proxy: None,
                peers: vec![zero_config::WireguardPeerConfig {
                    public_key: "02".repeat(32),
                    pre_shared_key: None,
                    endpoint: "127.0.0.1:51820".to_owned(),
                    allowed_ips: vec!["10.0.0.2/32".to_owned()],
                    keepalive_secs: 0,
                    reserved: Vec::new(),
                }],
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "anytls")]
    leaves.push((
        config_with_outbound(
            "anytls",
            OutboundProtocolConfig::Anytls {
                server: "127.0.0.1".to_owned(),
                port: 8443,
                password: "password".to_owned(),
                idle_session_check_interval_secs: None,
                idle_session_timeout_secs: None,
                min_idle_session: None,
                tls: None,
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "tuic")]
    leaves.push((
        config_with_outbound(
            "tuic",
            OutboundProtocolConfig::Tuic {
                server: "127.0.0.1".to_owned(),
                port: 8443,
                uuid: "00000000-0000-0000-0000-000000000001".to_owned(),
                password: "password".to_owned(),
                congestion_control: None,
                udp_relay_mode: None,
                zero_rtt_handshake: false,
                heartbeat_secs: None,
                gc_interval_secs: None,
                gc_lifetime_secs: None,
                max_idle_time_secs: None,
                max_udp_relay_packet_size: None,
                alpn: Vec::new(),
                server_name: None,
                disable_sni: false,
                insecure: false,
                client_fingerprint: None,
                ca_cert_path: None,
                tls_options: Default::default(),
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "masque")]
    leaves.push((
        config_with_outbound(
            "masque",
            OutboundProtocolConfig::Masque {
                server: "127.0.0.1".to_owned(),
                port: 8443,
                mode: None,
                auth_token: Some("masque-fixture-token".to_owned()),
                udp_uri_template: None,
                ip_uri_template: None,
                mtu: None,
                congestion_control: None,
                zero_rtt_handshake: false,
                max_idle_time_secs: None,
                alpn: Vec::new(),
                server_name: None,
                disable_sni: false,
                insecure: false,
                client_fingerprint: None,
                ca_cert_path: None,
                tls_options: Default::default(),
            },
        ),
        proxy_leaf(),
        1,
    ));
    #[cfg(feature = "shadowtls")]
    leaves.push((
        config_with_outbound(
            "shadowtls",
            OutboundProtocolConfig::Shadowtls {
                server: "127.0.0.1".to_owned(),
                port: 8443,
                version: 3,
                password: "password".to_owned(),
                sni: "localhost".to_owned(),
                strict_mode: false,
                client_fingerprint: None,
                insecure: false,
                ca_cert_path: None,
            },
        ),
        proxy_leaf(),
        1,
    ));

    leaves
}
