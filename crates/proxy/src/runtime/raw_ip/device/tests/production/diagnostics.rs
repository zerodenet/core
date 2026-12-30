//! Live WireGuard diagnostics parity across materialized and zero-copy control queries.
use super::*;
use serde_json::Value;
use zero_api::{
    EndpointGetQuery, OutboundDeviceCarrierKind, QueryRequest, QueryResponse, QueryService,
};
use zero_runtime::configuration::{ControlBudget, ControlBudgetLimits, ControlCharge};

fn strip_volatile_ages(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.remove("last_handshake_age_ms");
            map.remove("last_authenticated_packet_age_ms");
            map.remove("last_outer_tx_age_ms");
            map.remove("last_outer_tx_error_age_ms");
            map.remove("last_authenticated_rx_age_ms");
            map.remove("next_probe_in_ms");
            map.remove("observed_at_unix_ms");
            for child in map.values_mut() {
                strip_volatile_ages(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_volatile_ages(item);
            }
        }
        _ => {}
    }
}

#[tokio::test]
async fn live_wireguard_health_and_endpoint_details_expose_matching_diagnostics_across_quiescence()
{
    let (endpoint, peer_task) = peer::echo_peer().await;
    let config = configuration(endpoint, 0, false);
    let inbound = config.endpoints[0].inbound_tag();
    let proxy = Proxy::new(config.clone()).unwrap();
    let packet_memory = proxy
        .protocols
        .runtime_host()
        .original_budgets()
        .packet
        .clone();
    let handle = ProxyHandle::new(
        zero_engine::EngineHandle::new(proxy.engine().clone()),
        proxy.clone(),
    );
    let running = proxy.spawn();
    handle
        .apply_runtime_config_and_wait(config, Duration::from_secs(5))
        .await
        .unwrap();

    let QueryResponse::Capabilities(capabilities) = handle
        .query(QueryRequest::Capabilities(Default::default()))
        .unwrap()
    else {
        unreachable!("capabilities query returns capabilities");
    };
    assert!(capabilities
        .features
        .iter()
        .any(|feature| feature == "outbound_device_diagnostics_v1"));

    let socks_source = proxy.inbound_owners.owner("socks").unwrap();
    socks_source.wait_ready().await.unwrap();
    let socks = socks_source.original_listener_address.get().unwrap().port();
    let wg_source = proxy.inbound_owners.owner(&inbound).unwrap();
    wg_source.wait_ready().await.unwrap();
    let snapshot = proxy.engine().runtime_snapshot();
    let original = proxy
        .protocols
        .test_packet_source_origins(snapshot.config())
        .remove(0);

    let mut client = tokio::time::timeout_at(end(), connect(socks, false))
        .await
        .unwrap();
    client.write_all(b"diag-check").await.unwrap();
    let mut echoed = [0; 10];
    tokio::time::timeout_at(end(), client.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"diag-check");

    let devices = proxy.protocols.test_outbound_devices(snapshot.config());
    assert_eq!(devices.len(), 1);
    let joins = devices
        .iter()
        .flat_map(|device| device.task.test_original_witnesses())
        .collect::<Vec<_>>();

    // While the TCP stream is active, both materialized and streaming Health +
    // EndpointDetails queries must emit identical diagnostics showing active blockers.
    let health_response = handle
        .query(QueryRequest::Health(Default::default()))
        .unwrap();
    let QueryResponse::Health(ref health_snapshot) = health_response else {
        unreachable!("health query returns health");
    };
    assert_eq!(health_snapshot.outbound_devices.len(), 1);
    let active_diag = health_snapshot.outbound_devices[0]
        .diagnostics
        .expect("live WireGuard device exposes diagnostics");
    assert_eq!(
        active_diag.carrier_kind,
        OutboundDeviceCarrierKind::EndpointShared
    );
    assert!(!active_diag.closed);
    assert!(!active_diag.retired);
    assert_eq!(active_diag.tcp_active_connections, Some(1));
    assert_eq!(
        active_diag.timer_phase,
        Some(zero_api::OutboundDeviceTimerPhase::Active)
    );
    assert_eq!(active_diag.consecutive_failed_rounds, Some(0));
    assert_eq!(active_diag.backoff_active, Some(false));
    assert!(active_diag.outer_tx_packets.unwrap_or(0) >= 1);
    assert!(active_diag.authenticated_rx_packets.unwrap_or(0) >= 1);
    assert!(active_diag.last_outer_tx_age_ms.is_some());
    assert!(active_diag.last_authenticated_rx_age_ms.is_some());
    assert!(
        active_diag.quiescence_blocker.is_some(),
        "active TCP stream must report a quiescence blocker"
    );

    let mut limits = ControlBudgetLimits::from_runtime(&Default::default());
    limits.messages.response_bytes_total = 64 * 1024;
    let book = ControlBudget::new(limits);
    {
        let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
        let streaming_health = handle.control_health_query(&mut workspace).unwrap();
        let mut expected_health = serde_json::to_value(&health_response).unwrap();
        let mut actual_health = serde_json::to_value(&streaming_health).unwrap();
        strip_volatile_ages(&mut expected_health);
        strip_volatile_ages(&mut actual_health);
        assert_eq!(actual_health, expected_health);
    }
    {
        let details_request = QueryRequest::EndpointDetails(EndpointGetQuery {
            endpoint_id: "endpoint:wg".into(),
        });
        let materialized_details = handle.query(details_request.clone()).unwrap();
        let mut workspace = book.reserve(ControlCharge::ResponseBytes(0)).unwrap();
        let guard = handle
            .control_endpoint_query(&details_request)
            .unwrap()
            .unwrap();
        let streaming_details = guard.freeze(&mut workspace).unwrap();
        let mut expected_details = serde_json::to_value(&materialized_details).unwrap();
        let mut actual_details = serde_json::to_value(&streaming_details).unwrap();
        strip_volatile_ages(&mut expected_details);
        strip_volatile_ages(&mut actual_details);
        assert_eq!(actual_details, expected_details);
    }
    assert_eq!(book.usage().response_bytes, 0);
    book.close_admission();
    book.confirm_released().unwrap();

    // Closing the active client must drain logical users and TCP state to full quiescence.
    drop(client);
    tokio::time::timeout_at(end(), async {
        loop {
            let diag = devices[0].diagnostics_snapshot();
            if diag.quiescence_blocker.is_none()
                && diag.logical_users_quiescent
                && diag.packet_returns_quiescent
                && diag.udp_quiescent
                && diag.tcp_active_connections == Some(0)
                && diag.tcp_control_packets_pending == 0
                && diag.forwarded_queue_used == 0
                && diag.return_frames_used == 0
                && diag.return_bytes_used == 0
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("device diagnostics must report full quiescence once flow closes");

    tokio::time::timeout_at(end(), running.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert!(joins.iter().all(|join| join.is_joined()));
    assert!(devices[0].diagnostics_snapshot().closed);
    let closed = original
        .closed()
        .expect("original native listener close receipt");
    assert!(closed.matches(&original));
    assert_eq!(packet_memory.native().occupied.frames, 0);
    assert_eq!(packet_memory.native().occupied.bytes, 0);
    peer_task.abort();
    let _ = peer_task.await;
}
