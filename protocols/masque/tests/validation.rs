//! Unit tests for MASQUE protocol metadata and configuration validation.

use masque::metadata::{protocol_type, MasqueProtocol, PROTOCOL_NAME};
use masque::validation::{
    parse_cidr, parse_congestion_control, parse_mode, validate_alpn, validate_auth_token,
    validate_cidr_pool, validate_congestion_control, validate_max_idle_time, validate_mode,
    validate_mtu, validate_uri_template, CongestionControl, MasqueMode, DEFAULT_CONNECT_IP_POOL_V4,
    DEFAULT_CONNECT_IP_POOL_V6, DEFAULT_IP_URI_TEMPLATE, DEFAULT_UDP_URI_TEMPLATE,
};
use std::net::IpAddr;
use zero_traits::{ProtocolCapabilityLevel, ProtocolCapabilityState, ProtocolMetadata};

#[test]
fn metadata_descriptor_matches_rfc_9298_9484_h3() {
    assert_eq!(PROTOCOL_NAME, "masque");
    assert_eq!(protocol_type().as_str(), "masque");

    let desc = MasqueProtocol.descriptor();
    let supported = ProtocolCapabilityState::supported();
    assert_eq!(desc.protocol, "masque");
    assert_eq!(desc.feature, "masque");
    assert_eq!(desc.status, ProtocolCapabilityLevel::Supported);
    assert_eq!(desc.compatibility_baseline, "rfc_9298_9484_h3");
    assert_eq!(desc.transports, &["quic"]);
    assert_eq!(desc.inbound.tcp, supported);
    assert_eq!(desc.inbound.udp, supported);
    assert_eq!(desc.outbound.tcp, supported);
    assert_eq!(desc.outbound.udp, supported);
    assert_eq!(desc.mux, supported);
}

#[test]
fn mode_parsing_and_defaults() {
    assert_eq!(MasqueMode::default(), MasqueMode::Both);
    assert_eq!(parse_mode("connect-udp").unwrap(), MasqueMode::ConnectUdp);
    assert_eq!(parse_mode("connect_udp").unwrap(), MasqueMode::ConnectUdp);
    assert_eq!(parse_mode("UDP").unwrap(), MasqueMode::ConnectUdp);
    assert_eq!(parse_mode("connect-ip").unwrap(), MasqueMode::ConnectIp);
    assert_eq!(parse_mode("connect_ip").unwrap(), MasqueMode::ConnectIp);
    assert_eq!(parse_mode("both").unwrap(), MasqueMode::Both);
    assert!(validate_mode("both").is_ok());
    assert!(validate_mode("invalid").is_err());

    assert!(MasqueMode::ConnectUdp.supports_udp());
    assert!(!MasqueMode::ConnectUdp.supports_ip());
    assert!(!MasqueMode::ConnectIp.supports_udp());
    assert!(MasqueMode::ConnectIp.supports_ip());
    assert!(MasqueMode::Both.supports_udp());
    assert!(MasqueMode::Both.supports_ip());
}

#[test]
fn uri_template_validation() {
    assert!(validate_uri_template(DEFAULT_UDP_URI_TEMPLATE).is_ok());
    assert!(validate_uri_template(DEFAULT_IP_URI_TEMPLATE).is_ok());
    assert!(validate_uri_template("/masque{?target_host,target_port}").is_ok());
    assert!(validate_uri_template("/custom/{target_host:16}/{target_port}/").is_ok());

    assert!(validate_uri_template("").is_err());
    assert!(validate_uri_template("no-leading-slash/{target_host}").is_err());
    assert!(validate_uri_template("/bad/{}").is_err());
    assert!(validate_uri_template("/bad/{?}").is_err());
    assert!(validate_uri_template("/bad/{unclosed").is_err());
    assert!(validate_uri_template("/bad/extra}").is_err());
    assert!(validate_uri_template("/bad/{{nested}}").is_err());
    assert!(validate_uri_template("/bad/space here").is_err());
}

#[test]
fn cidr_pool_validation_and_containment() {
    let valid = vec![
        DEFAULT_CONNECT_IP_POOL_V4.to_owned(),
        DEFAULT_CONNECT_IP_POOL_V6.to_owned(),
    ];
    assert!(validate_cidr_pool(&valid).is_ok());
    assert!(validate_cidr_pool(&[]).is_err());
    assert!(validate_cidr_pool(&["not-a-cidr".into()]).is_err());
    assert!(validate_cidr_pool(&["10.0.0.0/0".into()]).is_err());
    assert!(validate_cidr_pool(&["10.0.0.0/33".into()]).is_err());
    assert!(validate_cidr_pool(&["fd00::/0".into()]).is_err());
    assert!(validate_cidr_pool(&["fd00::/129".into()]).is_err());

    let c4 = parse_cidr("10.199.0.0/24").unwrap();
    assert!(c4.contains("10.199.0.42".parse::<IpAddr>().unwrap()));
    assert!(!c4.contains("10.199.1.1".parse::<IpAddr>().unwrap()));

    let c6 = parse_cidr("fd00:199::/64").unwrap();
    assert!(c6.contains("fd00:199::1".parse::<IpAddr>().unwrap()));
    assert!(!c6.contains("fd00:200::1".parse::<IpAddr>().unwrap()));
}

#[test]
fn token_mtu_idle_alpn_and_congestion_validation() {
    assert!(validate_auth_token("secret-token_123.abc").is_ok());
    assert!(validate_auth_token("").is_err());
    assert!(validate_auth_token("has space").is_err());
    assert!(validate_auth_token("has\r\ncrlf").is_err());

    assert!(validate_mtu(576).is_ok());
    assert!(validate_mtu(1280).is_ok());
    assert!(validate_mtu(65535).is_ok());
    assert!(validate_mtu(575).is_err());
    assert!(validate_mtu(0).is_err());

    assert!(validate_max_idle_time(1).is_ok());
    assert!(validate_max_idle_time(3600).is_ok());
    assert!(validate_max_idle_time(0).is_err());
    assert!(validate_max_idle_time(3601).is_err());

    assert!(validate_alpn(&[]).is_ok());
    assert!(validate_alpn(&["h3".into()]).is_ok());
    assert!(validate_alpn(&["".into()]).is_err());

    assert_eq!(
        parse_congestion_control("cubic").unwrap(),
        CongestionControl::Cubic
    );
    assert_eq!(
        parse_congestion_control("new_reno").unwrap(),
        CongestionControl::NewReno
    );
    assert_eq!(
        parse_congestion_control("newreno").unwrap(),
        CongestionControl::NewReno
    );
    assert_eq!(
        parse_congestion_control("bbr").unwrap(),
        CongestionControl::Bbr
    );
    assert!(validate_congestion_control("bbr").is_ok());
    assert!(validate_congestion_control("vegas").is_err());
}
