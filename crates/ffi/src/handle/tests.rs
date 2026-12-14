use super::*;

const CONFIG: &str = r#"{"inbounds":[],"outbounds":[],"route":{"final":{"type":"direct"}}}"#;

fn start(profile: &str, dns: &str) -> ZeroHandle {
    let options = serde_json::from_value(serde_json::json!({
        "config_json": CONFIG, "profile": profile, "system_dns": [dns], "worker_threads": 2
    }))
    .unwrap();
    ZeroHandle::start(options, None).unwrap()
}

#[test]
fn host_profile_survives_reload_and_explicit_runtime_limits_still_win() {
    let handle = start("mobile_ios", "1.1.1.1");
    handle.reload_config_json(CONFIG, 10_000).unwrap();
    let config = handle.proxy_handle.engine_handle().inner().config();
    assert_eq!(config.runtime.profile, Some(RuntimeProfile::MobileIos));
    assert_eq!(config.runtime.event_log_capacity, 128);
    assert_eq!(
        config.runtime.effective_packet_return_total_max_bytes(),
        2 * 1024 * 1024
    );
    let mut explicit: serde_json::Value = serde_json::from_str(CONFIG).unwrap();
    explicit["runtime"] = serde_json::json!({
        "profile":"mobile", "raw_ip_max_tcp_connections":99
    });
    handle
        .reload_config_json(&explicit.to_string(), 10_000)
        .unwrap();
    let config = handle.proxy_handle.engine_handle().inner().config();
    assert_eq!(config.runtime.profile, Some(RuntimeProfile::Mobile));
    assert_eq!(config.runtime.effective_raw_ip_max_tcp_connections(), 99);
    assert_eq!(
        config.runtime.effective_packet_return_total_max_bytes(),
        4 * 1024 * 1024
    );
    handle.shutdown();
}

#[test]
fn startup_handoff_and_clear_dns_never_change_another_live_instance() {
    let first = start("mobile", "1.1.1.1");
    let second = start("mobile", "8.8.8.8");
    let first_egress = first.proxy_handle.egress_interface_control();
    let second_egress = second.proxy_handle.egress_interface_control();
    let first_generation = first_egress.generation();
    second
        .notify_network_change(Some(r#"{"dns_servers":["9.9.9.9"]}"#))
        .unwrap();
    assert_eq!(
        second_egress.system_dns_servers().unwrap(),
        vec!["9.9.9.9".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(first_egress.generation(), first_generation);
    assert_eq!(
        first_egress.system_dns_servers().unwrap(),
        vec!["1.1.1.1".parse::<std::net::IpAddr>().unwrap()]
    );
    second.set_system_dns(None);
    assert!(second_egress.system_dns_override().is_none());
    second.shutdown();
    assert_eq!(first_egress.generation(), first_generation);
    assert_eq!(
        first_egress.system_dns_servers().unwrap(),
        vec!["1.1.1.1".parse::<std::net::IpAddr>().unwrap()]
    );
    first.shutdown();
}
