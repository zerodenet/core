use tuic::metadata::{protocol_type, TuicProtocol, PROTOCOL_NAME};
use tuic::validation::{
    format_uuid, parse_congestion_control, parse_udp_relay_mode, parse_uuid, validate_alpn,
    validate_auth_timeout, validate_congestion_control, validate_gc_interval, validate_gc_lifetime,
    validate_heartbeat, validate_max_idle_time, validate_max_udp_relay_packet_size,
    validate_password, validate_task_negotiation_timeout, validate_udp_relay_mode, validate_uuid,
    CongestionControl, UdpRelayMode,
};
use zero_traits::{ProtocolCapabilityLevel, ProtocolCapabilityState, ProtocolMetadata};

#[test]
fn metadata_descriptor_matches_tuic_v5_capabilities() {
    let desc = TuicProtocol.descriptor();
    let supported = ProtocolCapabilityState::supported();
    assert_eq!(desc.protocol, PROTOCOL_NAME);
    assert_eq!(desc.protocol, "tuic");
    assert_eq!(desc.feature, "tuic");
    assert_eq!(desc.status, ProtocolCapabilityLevel::Supported);
    assert_eq!(desc.compatibility_baseline, "tuic_v5_1.0.0");
    assert_eq!(desc.inbound.tcp, supported);
    assert_eq!(desc.inbound.udp, supported);
    assert_eq!(desc.outbound.tcp, supported);
    assert_eq!(desc.outbound.udp, supported);
    assert_eq!(desc.transports, &["quic"]);
    assert_eq!(desc.mux, supported);
    assert_eq!(protocol_type().as_str(), "tuic");
}

#[test]
fn uuid_parsing_formatting_and_validation() {
    let hyphenated = "01234567-89ab-cdef-0123-456789abcdef";
    let unhyphenated = "0123456789ABCDEF0123456789abcdef";
    let expected = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];

    assert_eq!(parse_uuid(hyphenated).unwrap(), expected);
    assert_eq!(parse_uuid(unhyphenated).unwrap(), expected);
    assert_eq!(format_uuid(&expected), hyphenated);
    assert!(validate_uuid(hyphenated).is_ok());
    assert!(validate_uuid(unhyphenated).is_ok());

    for invalid in [
        "",
        "short",
        "01234567-89ab-cdef-0123-456789abcde",
        "01234567-89ab-cdef-0123-456789abcdef0",
        "012345678-9ab-cdef-0123-456789abcdef",
        "01234567-89ab-cdef-0123-456789abcdeg",
        "01234567_89ab_cdef_0123_456789abcdef",
    ] {
        assert!(parse_uuid(invalid).is_err(), "expected err for {invalid:?}");
        assert!(validate_uuid(invalid).is_err());
    }
}

#[test]
fn password_congestion_udp_mode_and_timeout_validators() {
    assert!(validate_password("").is_ok());
    assert!(validate_password("secret-pass").is_ok());
    assert!(validate_password(&"a".repeat(65536)).is_err());

    assert_eq!(
        parse_congestion_control("cubic"),
        Ok(CongestionControl::Cubic)
    );
    assert_eq!(
        parse_congestion_control("CUBIC"),
        Ok(CongestionControl::Cubic)
    );
    assert_eq!(
        parse_congestion_control("new_reno"),
        Ok(CongestionControl::NewReno)
    );
    assert_eq!(
        parse_congestion_control("newreno"),
        Ok(CongestionControl::NewReno)
    );
    assert_eq!(parse_congestion_control("bbr"), Ok(CongestionControl::Bbr));
    assert!(validate_congestion_control("brutal").is_err());

    assert_eq!(parse_udp_relay_mode("native"), Ok(UdpRelayMode::Native));
    assert_eq!(parse_udp_relay_mode("QUIC"), Ok(UdpRelayMode::Quic));
    assert!(validate_udp_relay_mode("tcp").is_err());

    assert!(validate_heartbeat(0).is_err());
    assert!(validate_heartbeat(3).is_ok());
    assert!(validate_heartbeat(3601).is_err());

    assert!(validate_gc_interval(0).is_err());
    assert!(validate_gc_interval(3).is_ok());
    assert!(validate_gc_lifetime(0).is_err());
    assert!(validate_gc_lifetime(15).is_ok());

    assert!(validate_auth_timeout(0).is_err());
    assert!(validate_auth_timeout(3).is_ok());
    assert!(validate_auth_timeout(301).is_err());

    assert!(validate_task_negotiation_timeout(0).is_err());
    assert!(validate_task_negotiation_timeout(3).is_ok());

    assert!(validate_max_idle_time(0).is_err());
    assert!(validate_max_idle_time(10).is_ok());

    assert!(validate_max_udp_relay_packet_size(0).is_err());
    assert!(validate_max_udp_relay_packet_size(1500).is_ok());
    assert!(validate_max_udp_relay_packet_size(65535).is_ok());
    assert!(validate_max_udp_relay_packet_size(65536).is_err());

    assert!(validate_alpn(&[]).is_ok());
    assert!(validate_alpn(&["h3".to_string()]).is_ok());
    assert!(validate_alpn(&["".to_string()]).is_err());
    assert!(validate_alpn(&["a".repeat(256)]).is_err());
}
