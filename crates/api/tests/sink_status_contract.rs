use zero_api::{SinkBacklogStatus, SinkDeliveryStatus, SinkEgressStatus, SinkStatus};

#[test]
fn older_sink_status_without_delivery_state_remains_compatible() {
    let status: SinkStatus = serde_json::from_str(
        r#"{
            "name": "receiver",
            "pending": 0,
            "total_delivered": 4,
            "total_failed": 1,
            "replay_gaps": 0,
            "last_success_at_unix_ms": 10,
            "last_failure_at_unix_ms": 9,
            "last_error": null
        }"#,
    )
    .expect("deserialize pre-delivery-state sink status");

    assert_eq!(status.delivery, SinkDeliveryStatus::default());
    assert_eq!(status.source_buffer, None);
    assert_eq!(status.delivery_buffer, None);
    assert_eq!(status.last_delivery_duration_ms, None);
    assert_eq!(status.backlog, None);
    assert_eq!(status.egress, None);
    let exported = serde_json::to_value(status).expect("serialize idle sink status");
    assert!(exported.get("delivery").is_none());
    assert!(exported.get("source_buffer").is_none());
    assert!(exported.get("delivery_buffer").is_none());
    assert!(exported.get("last_delivery_duration_ms").is_none());
    assert!(exported.get("backlog").is_none());
    assert!(exported.get("egress").is_none());
}

#[test]
fn sink_status_separates_unknown_from_actual_zero_and_exports_egress_and_backlog() {
    let observed_zero: SinkStatus = serde_json::from_str(
        r#"{
            "name": "telemetry",
            "pending": 0,
            "total_delivered": 12,
            "total_failed": 0,
            "replay_gaps": 0,
            "last_success_at_unix_ms": 1760000010000,
            "last_failure_at_unix_ms": null,
            "last_error": null,
            "last_delivery_duration_ms": 0,
            "backlog": {
                "unacked_count": 0,
                "sampled_at_unix_ms": 1760000015000
            },
            "egress": {
                "configured_target": "management-pool",
                "fallback_direct": true,
                "actual_egress": "hk-node-1",
                "fallback_active": false
            }
        }"#,
    )
    .expect("deserialize observed zero sink status");

    assert_eq!(observed_zero.last_delivery_duration_ms, Some(0));
    assert_eq!(
        observed_zero.backlog,
        Some(SinkBacklogStatus {
            unacked_count: 0,
            oldest_unacked_at_unix_ms: None,
            sampled_at_unix_ms: 1_760_000_015_000,
        })
    );
    assert_eq!(
        observed_zero.egress,
        Some(SinkEgressStatus {
            configured_target: Some("management-pool".to_owned()),
            fallback_direct: true,
            actual_egress: Some("hk-node-1".to_owned()),
            fallback_active: Some(false),
        })
    );
}

#[test]
fn sink_status_exports_independent_delivery_lifecycle_facts() {
    let status: SinkStatus = serde_json::from_str(
        r#"{
            "name": "receiver",
            "pending": 5,
            "delivery": {
                "in_flight": true,
                "retry_pending": 2,
                "ack_retry_pending": 1,
                "durable_pending": 5,
                "next_retry_at_unix_ms": 1234
            },
            "total_delivered": 7,
            "total_failed": 3,
            "replay_gaps": 1,
            "last_success_at_unix_ms": 10,
            "last_failure_at_unix_ms": 11,
            "last_error": "receiver unavailable"
        }"#,
    )
    .expect("deserialize delivery lifecycle");

    assert!(status.delivery.in_flight);
    assert_eq!(status.delivery.retry_pending, 2);
    assert_eq!(status.delivery.ack_retry_pending, 1);
    assert_eq!(status.delivery.durable_pending, 5);
    assert_eq!(status.delivery.next_retry_at_unix_ms, Some(1234));
}
