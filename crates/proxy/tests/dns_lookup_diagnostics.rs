#![cfg(feature = "dns")]

use std::time::Duration;

use zero_api::{
    ApiErrorCode, CommandRequest, CommandService, DiagnosticsDnsLookupCommand, DnsLookupRecordType,
};
use zero_config::RuntimeConfig;
use zero_engine::EngineHandle;
use zero_proxy::{Proxy, ProxyHandle};
use zero_traits::IpAddress;

#[test]
fn diagnostics_dns_lookup_command_serde_is_backward_compatible_and_validates_record_type() {
    let legacy: DiagnosticsDnsLookupCommand =
        serde_json::from_str(r#"{"hostname":"example.com"}"#).expect("parse legacy command");
    assert_eq!(legacy.hostname, "example.com");
    assert_eq!(legacy.record_type, None);

    let typed: DiagnosticsDnsLookupCommand =
        serde_json::from_str(r#"{"hostname":"example.com","record_type":"AAAA"}"#)
            .expect("parse typed command");
    assert_eq!(typed.record_type, Some(DnsLookupRecordType::Aaaa));

    let both: DiagnosticsDnsLookupCommand =
        serde_json::from_str(r#"{"hostname":"example.com","record_type":"BOTH"}"#)
            .expect("parse BOTH command");
    assert_eq!(both.record_type, Some(DnsLookupRecordType::Both));

    assert!(
        serde_json::from_str::<DiagnosticsDnsLookupCommand>(
            r#"{"hostname":"example.com","record_type":"MX"}"#
        )
        .is_err(),
        "unsupported record_type must be rejected"
    );
}

#[tokio::test]
async fn diagnostics_dns_lookup_reports_attribution_cache_hit_record_type_and_failure_evidence() {
    let corp_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind corp mock DNS");
    let corp_port = corp_socket.local_addr().unwrap().port();
    let v4 = IpAddress::V4([10, 88, 0, 5]);
    let v6 = IpAddress::V6([0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
    let corp_task = tokio::spawn(async move {
        for _ in 0..2 {
            let mut request = [0_u8; 512];
            let Ok(Ok((size, peer))) =
                tokio::time::timeout(Duration::from_secs(5), corp_socket.recv_from(&mut request))
                    .await
            else {
                break;
            };
            let response = zero_dns::udp::build_dns_response(&request[..size], &[v4, v6]);
            corp_socket
                .send_to(&response, peer)
                .await
                .expect("send corp DNS answer");
        }
    });

    let silent_dead = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind silent failing DNS");
    let dead_port = silent_dead.local_addr().unwrap().port();

    let config = RuntimeConfig::parse(
        &serde_json::json!({
            "runtime": {
                "dns": {
                    "servers": {
                        "corp": {
                            "type": "udp",
                            "host": "127.0.0.1",
                            "port": corp_port
                        },
                        "dead-corp": {
                            "type": "udp",
                            "host": "127.0.0.1",
                            "port": dead_port
                        }
                    },
                    "default_server": "corp",
                    "dispatch": [
                        {
                            "condition": { "type": "domain", "values": ["ok.corp.internal"] },
                            "server": "corp"
                        },
                        {
                            "condition": { "type": "domain", "values": ["down.corp.internal"] },
                            "server": "dead-corp"
                        }
                    ],
                    "cache": {
                        "max_entries": 32,
                        "max_ttl_seconds": 60
                    },
                    "policy": {
                        "timeout_ms": 100,
                        "fallback_servers": ["corp"],
                        "address_family": "prefer_ipv4"
                    }
                }
            },
            "route": { "rules": [], "final": { "type": "direct" } }
        })
        .to_string(),
    )
    .expect("parse DNS diagnostic config");

    let proxy = Proxy::new(config.clone()).expect("build proxy");
    let running = proxy.spawn();
    let handle = ProxyHandle::new(EngineHandle::new(proxy.engine().clone()), proxy.clone());
    handle
        .apply_runtime_config_and_wait(config, Duration::from_secs(5))
        .await
        .expect("apply runtime config");

    // 1. Cache miss on A record through dispatch[0].
    let first = handle
        .execute_acknowledged(CommandRequest::DiagnosticsDnsLookup(
            DiagnosticsDnsLookupCommand {
                hostname: "app.ok.corp.internal".to_owned(),
                record_type: Some(DnsLookupRecordType::A),
            },
        ))
        .await
        .expect("execute first lookup")
        .result
        .expect("first lookup payload");
    assert_eq!(first["terminal_status"], "succeeded");
    assert_eq!(first["record_type"], "A");
    assert_eq!(first["cache_hit"], false);
    assert_eq!(first["selection_source"], "dispatch");
    assert_eq!(first["matched_dispatch_index"], 0);
    assert_eq!(first["selected_server"], "corp");
    assert_eq!(first["effective_outbound"], "direct");
    assert_eq!(first["fallback_used"], false);
    assert_eq!(
        first["resolved_addresses"],
        serde_json::json!(["10.88.0.5"])
    );
    assert_eq!(first["count"], 1);
    assert_eq!(first["error_code"], serde_json::Value::Null);
    assert_eq!(first["error"], serde_json::Value::Null);
    assert_eq!(first["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(first["attempts"][0]["record_type"], "A");
    assert_eq!(first["attempts"][0]["server_tag"], "corp");
    assert_eq!(first["attempts"][0]["success"], true);

    // 2. Cache hit on the same A record: cache_hit = true, attempts = [].
    let second = handle
        .execute_acknowledged(CommandRequest::DiagnosticsDnsLookup(
            DiagnosticsDnsLookupCommand {
                hostname: "app.ok.corp.internal".to_owned(),
                record_type: Some(DnsLookupRecordType::A),
            },
        ))
        .await
        .expect("execute cached lookup")
        .result
        .expect("cached lookup payload");
    assert_eq!(second["terminal_status"], "succeeded");
    assert_eq!(second["cache_hit"], true);
    assert_eq!(second["selection_source"], "dispatch");
    assert_eq!(second["matched_dispatch_index"], 0);
    assert_eq!(second["selected_server"], "corp");
    assert_eq!(second["effective_outbound"], "direct");
    assert_eq!(second["attempts"].as_array().unwrap().len(), 0);

    // 3. Separate AAAA probe resolves IPv6 only.
    let v6_lookup = handle
        .execute_acknowledged(CommandRequest::DiagnosticsDnsLookup(
            DiagnosticsDnsLookupCommand {
                hostname: "app.ok.corp.internal".to_owned(),
                record_type: Some(DnsLookupRecordType::Aaaa),
            },
        ))
        .await
        .expect("execute AAAA lookup")
        .result
        .expect("AAAA lookup payload");
    assert_eq!(v6_lookup["terminal_status"], "succeeded");
    assert_eq!(v6_lookup["record_type"], "AAAA");
    assert_eq!(v6_lookup["cache_hit"], false);
    assert_eq!(
        v6_lookup["resolved_addresses"],
        serde_json::json!(["fd00::5"])
    );
    assert_eq!(v6_lookup["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(v6_lookup["attempts"][0]["record_type"], "AAAA");

    // 4. Failing dispatch[1] returns structured failure evidence without falling back to `corp`.
    let failed = handle
        .execute_acknowledged(CommandRequest::DiagnosticsDnsLookup(
            DiagnosticsDnsLookupCommand {
                hostname: "db.down.corp.internal".to_owned(),
                record_type: Some(DnsLookupRecordType::A),
            },
        ))
        .await
        .expect("failing lookup should return structured evidence")
        .result
        .expect("failure payload");
    assert_eq!(failed["terminal_status"], "failed");
    assert_eq!(failed["count"], 0);
    assert_eq!(failed["cache_hit"], false);
    assert_eq!(failed["selection_source"], "dispatch");
    assert_eq!(failed["matched_dispatch_index"], 1);
    assert_eq!(failed["selected_server"], "dead-corp");
    assert_eq!(failed["effective_outbound"], "direct");
    assert_eq!(failed["fallback_used"], false);
    assert_eq!(failed["error_code"], "timed_out");
    assert!(failed["error"].as_str().is_some());
    let attempts = failed["attempts"].as_array().expect("failure attempts");
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0]["server_tag"], "dead-corp");
    assert_eq!(attempts[0]["outbound"], "direct");
    assert_eq!(attempts[0]["success"], false);
    assert!(attempts[0]["failure_reason"].as_str().is_some());

    // 5. Invalid hostname still returns ApiError::InvalidArgument.
    let invalid = handle
        .execute_acknowledged(CommandRequest::DiagnosticsDnsLookup(
            DiagnosticsDnsLookupCommand {
                hostname: String::new(),
                record_type: None,
            },
        ))
        .await
        .expect_err("empty hostname must fail pre-validation");
    assert_eq!(invalid.code, ApiErrorCode::InvalidArgument);

    drop(silent_dead);
    corp_task.await.unwrap();
    running.shutdown().await.expect("shutdown proxy");
}
