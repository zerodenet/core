use std::time::Duration;

use zero_config::DnsReverseMappingConfig;
use zero_traits::IpAddress;

use super::{RealIpReverseIndex, RealIpReverseLookup};

fn index(max_entries: usize, max_ttl_seconds: u64) -> RealIpReverseIndex {
    RealIpReverseIndex::new(&DnsReverseMappingConfig {
        max_entries,
        max_domains_per_address: 4,
        max_ttl_seconds,
    })
}

#[tokio::test]
async fn resolves_only_unambiguous_live_domain() {
    let index = index(8, 60);
    let address = IpAddress::V4([192, 0, 2, 1]);
    index.record("Example.COM.", &[address], 60).await;
    assert_eq!(
        index.lookup(address, 0).await,
        RealIpReverseLookup::Resolved("example.com".to_owned())
    );

    index.record("shared.example", &[address], 60).await;
    assert_eq!(
        index.lookup(address, 0).await,
        RealIpReverseLookup::Ambiguous
    );
}

#[tokio::test]
async fn expires_candidates_and_evicts_addresses_by_lru() {
    let index = index(2, 1);
    let first = IpAddress::V4([192, 0, 2, 1]);
    let second = IpAddress::V4([192, 0, 2, 2]);
    let third = IpAddress::V4([192, 0, 2, 3]);
    index.record("first.example", &[first], 60).await;
    index.record("second.example", &[second], 60).await;
    let _ = index.lookup(first, 0).await;
    index.record("third.example", &[third], 60).await;
    assert_eq!(index.lookup(second, 0).await, RealIpReverseLookup::Missing);

    tokio::time::sleep(Duration::from_millis(1_050)).await;
    assert_eq!(index.lookup(first, 0).await, RealIpReverseLookup::Missing);
}

#[tokio::test]
async fn network_change_while_waiting_for_reverse_lock_blocks_the_obsolete_write() {
    let index = index(8, 60);
    let address = IpAddress::V4([192, 0, 2, 10]);
    let egress = zero_platform_tokio::EgressInterfaceControl::default();
    let generation = egress.generation();
    let guard = index.inner.state.lock().await;
    let (entered, received) = tokio::sync::oneshot::channel();
    let writer = {
        let index = index.clone();
        let egress = egress.clone();
        tokio::spawn(async move {
            entered.send(()).unwrap();
            index
                .record_if("obsolete.test", &[address], 60, generation, || {
                    egress.generation() == generation
                })
                .await;
        })
    };
    received.await.unwrap();
    assert!(
        !writer.is_finished(),
        "writer is suspended on the actual reverse lock"
    );
    egress.invalidate_network();
    drop(guard);
    writer.await.unwrap();
    assert_eq!(
        index.lookup(address, egress.generation()).await,
        RealIpReverseLookup::Missing
    );
}

#[tokio::test]
async fn egress_generation_change_invalidates_stale_real_ip_reverse_entries() {
    let index = index(8, 60);
    let lan_ip = IpAddress::V4([192, 168, 1, 50]);
    index
        .record_for_generation("wifi-nas.local", &[lan_ip], 60, 1)
        .await;
    assert_eq!(
        index.lookup(lan_ip, 1).await,
        RealIpReverseLookup::Resolved("wifi-nas.local".to_owned())
    );

    // Network switch to generation 2 must not hit stale generation-1 reverse entries.
    assert_eq!(index.lookup(lan_ip, 2).await, RealIpReverseLookup::Missing);

    // A late write from obsolete generation 1 must be ignored.
    index
        .record_for_generation("stale-wifi.local", &[lan_ip], 60, 1)
        .await;
    assert_eq!(index.lookup(lan_ip, 2).await, RealIpReverseLookup::Missing);

    // Writes in generation 2 resolve cleanly.
    index
        .record_for_generation("cell-service.example", &[lan_ip], 60, 2)
        .await;
    assert_eq!(
        index.lookup(lan_ip, 2).await,
        RealIpReverseLookup::Resolved("cell-service.example".to_owned())
    );
}
