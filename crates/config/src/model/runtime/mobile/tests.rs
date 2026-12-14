use super::RuntimeProfile;
use crate::RuntimeOptionsConfig;

#[test]
fn mobile_ios_profile_tightens_memory_budgets_while_preserving_explicit_overrides() {
    let mut options = RuntimeOptionsConfig {
        raw_ip_max_tcp_connections: Some(99),
        ..RuntimeOptionsConfig::default()
    };
    options.apply_profile(RuntimeProfile::MobileIos);

    assert_eq!(options.profile, Some(RuntimeProfile::MobileIos));
    assert_eq!(options.effective_raw_ip_max_tcp_connections(), 99);
    assert_eq!(options.effective_raw_ip_max_udp_associations(), 128);
    assert_eq!(
        options.effective_packet_return_total_max_bytes(),
        2 * 1024 * 1024
    );
    assert_eq!(
        options.effective_quic_total_max_buffered_bytes(),
        4 * 1024 * 1024
    );
    assert_eq!(options.effective_device_load_sample_interval_seconds(), 0);
    assert_eq!(options.event_log_capacity, 128);
}

#[test]
fn mobile_profile_roundtrips_through_serde_json() {
    let json = r#"{"profile":"mobile"}"#;
    let mut options: RuntimeOptionsConfig = serde_json::from_str(json).expect("valid profile");
    assert_eq!(options.profile, Some(RuntimeProfile::Mobile));
    options.apply_configured_profile();
    assert_eq!(options.effective_raw_ip_max_tcp_connections(), 512);
    assert_eq!(
        options.effective_quic_total_max_buffered_bytes(),
        8 * 1024 * 1024
    );
    assert_eq!(options.event_log_capacity, 256);
}

#[test]
fn parsed_runtime_config_applies_mobile_profile_before_validation() {
    let config = crate::RuntimeConfig::parse(
        r#"{
        "inbounds":[], "outbounds":[], "route":{"final":{"type":"direct"}},
        "runtime":{"profile":"mobile_ios", "raw_ip_max_tcp_connections":99}
    }"#,
    )
    .unwrap();
    assert_eq!(config.runtime.effective_raw_ip_max_tcp_connections(), 99);
    assert_eq!(
        config.runtime.effective_packet_return_total_max_bytes(),
        2 * 1024 * 1024
    );
    assert_eq!(config.runtime.event_log_capacity, 128);
}
