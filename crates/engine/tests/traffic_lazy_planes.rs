//! Lazy per-plane allocation must stay per scope: an untouched plane belongs
//! only to its own counter set and never becomes a shared writable fallback.
use zero_api::*;
use zero_engine::{Engine, HostInterfaceSample};

fn engine() -> Engine {
    Engine::new(
        zero_config::RuntimeConfig::parse(
            r#"{
                "outbounds": [
                    { "tag": "direct", "protocol": { "type": "direct" } },
                    { "tag": "alt", "protocol": { "type": "direct" } }
                ],
                "route": { "rules": [], "final": { "type": "direct" } }
            }"#,
        )
        .unwrap(),
    )
    .unwrap()
}

fn stat(engine: &Engine, scope: TrafficScope) -> TrafficSnapshot {
    engine.traffic_snapshot(&TrafficGetQuery { scope }).unwrap()
}

fn outbound(tag: &str) -> TrafficScope {
    TrafficScope::Outbound { tag: tag.into() }
}

fn host(name: &str) -> TrafficScope {
    TrafficScope::HostInterface { name: name.into() }
}

fn sample(name: &str, index: u32, n: u64) -> HostInterfaceSample {
    HostInterfaceSample {
        name: name.into(),
        index,
        accounting_basis: "test_host_provider",
        counters: [
            None,
            None,
            Some(n),
            Some(n * 2),
            Some(n),
            Some(n),
            None,
            None,
            Some(n),
            None,
            Some(n),
            Some(n),
        ],
        sampled_at_unix_ms: n + 1000,
    }
}

#[test]
fn writing_one_lazy_plane_never_counts_on_another_scope() {
    let engine = engine();
    let direct = stat(&engine, outbound("direct"));
    let alt = stat(&engine, outbound("alt"));
    // Reconciliation enables the business flow plane for every declared
    // inbound/outbound, so it starts at a real zero.
    assert_eq!(
        direct.planes[0].available_metrics,
        vec![
            TrafficMetric::RxBytes,
            TrafficMetric::TxBytes,
            TrafficMetric::Errors
        ]
    );
    assert_eq!(direct.planes[0].counters.rx_bytes, Some(0));
    // The packet-carrier planes stay lazy: no observer has attached yet.
    for index in [1usize, 2] {
        let plane = &direct.planes[index];
        assert!(plane.available_metrics.is_empty(), "plane {index}");
        assert_eq!(plane.counters.rx_bytes, None, "plane {index}");
    }
    assert!(alt.planes[2].available_metrics.is_empty());

    let meter = engine.traffic_meter(&outbound("direct")).unwrap();
    meter.enable(TrafficPlane::Outer, &[TrafficMetric::RxBytes]);
    meter.record(TrafficPlane::Outer, TrafficMetric::RxBytes, 5);

    let direct = stat(&engine, outbound("direct"));
    assert_eq!(direct.planes[2].counters.rx_bytes, Some(5));
    assert_eq!(
        direct.planes[2].available_metrics,
        vec![TrafficMetric::RxBytes]
    );
    assert_eq!(direct.planes[0].counters.rx_bytes, Some(0));

    // The sibling scope never sees the created plane or its counters.
    let alt = stat(&engine, outbound("alt"));
    assert!(alt.planes[2].available_metrics.is_empty());
    assert_eq!(alt.planes[2].counters.rx_bytes, None);
    assert_eq!(alt.planes[0].counters.rx_bytes, Some(0));
}

#[test]
fn lazy_host_planes_keep_each_interface_and_the_flow_plane_independent() {
    let engine = engine();
    // The provider batch is the complete inventory: every observation keeps
    // all currently live interfaces instead of submitting a partial page.
    engine.observe_host_interfaces(Some(&[sample("eth0", 1, 100), sample("eth1", 2, 7)]));
    let eth0 = stat(&engine, host("eth0"));
    let eth1 = stat(&engine, host("eth1"));
    // A host snapshot projects only its provider plane; the first observation
    // anchors that interface's own baseline.
    assert_eq!(eth0.planes.len(), 1);
    assert_eq!(eth0.planes[0].counters.rx_bytes, Some(0));
    assert_eq!(eth1.planes[0].counters.rx_bytes, Some(0));
    assert_ne!(eth0.stats_epoch, eth1.stats_epoch);

    engine.observe_host_interfaces(Some(&[sample("eth0", 1, 150), sample("eth1", 2, 7)]));
    assert_eq!(
        stat(&engine, host("eth0")).planes[0].counters.rx_bytes,
        Some(50)
    );
    assert_eq!(
        stat(&engine, host("eth1")).planes[0].counters.rx_bytes,
        Some(0)
    );

    // Provider bytes stay on the host plane; the business flow plane and the
    // global statistics counters are separate counter sets.
    assert_eq!(
        stat(&engine, TrafficScope::Global).planes[0]
            .counters
            .bytes_up,
        Some(0)
    );
    assert_eq!(engine.stats_snapshot().bytes_up, 0);

    // A newly observed interface joins the complete inventory and starts from
    // its own epoch, generation and baseline instead of inheriting eth0's.
    engine.observe_host_interfaces(Some(&[
        sample("eth0", 1, 150),
        sample("eth1", 2, 7),
        sample("eth2", 3, 9),
    ]));
    let eth2 = stat(&engine, host("eth2"));
    assert_eq!(eth2.planes[0].counters.rx_bytes, Some(0));
    assert_ne!(eth2.stats_epoch, eth0.stats_epoch);
    assert_ne!(eth2.generation, eth0.generation);
}
