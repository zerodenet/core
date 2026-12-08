use crate::{dns_fixture::TlsDns, runtime::Proxy};
use std::time::Duration;
use tokio::time::{timeout_at, Instant};
use zero_dns::test_support::{doh_pool_witness, install_doh_ca};
use zero_traits::IpAddress;

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

async fn query(proxy: &Proxy, peer: &mut TlsDns, name: &str) -> zero_dns::OwnedDnsQueryObservation {
    let query = proxy.resolver.resolve_real_type(name, 1);
    tokio::pin!(query);
    let (request, reply) = timeout_at(deadline(), async {
        tokio::select! {
            request = peer.requests.recv() => request.unwrap(),
            answer = &mut query => panic!("expected a real DoH request before {answer:?}"),
        }
    })
    .await
    .unwrap();
    let driver = proxy
        .resolver
        .native_query_observations()
        .into_iter()
        .find(|actual| actual.io_pending && actual.original.is_some())
        .unwrap();
    let address = IpAddress::V4([203, 0, 113, 19]);
    reply
        .send(zero_dns::udp::build_dns_response(&request, &[address]))
        .unwrap();
    assert_eq!(
        timeout_at(deadline(), query).await.unwrap().unwrap(),
        vec![address]
    );
    driver
}

#[tokio::test]
async fn network_cutover_replaces_the_doh_backend_of_a_retired_scope_without_stopping() {
    let mut peer = TlsDns::new(true).await;
    let config = zero_config::RuntimeConfig::parse(
        &serde_json::json!({
            "runtime":{"dns":{"servers":{"wire":peer.server(true)},"default_server":"wire"}},
            "route":{"final":{"type":"direct"}}
        })
        .to_string(),
    )
    .unwrap();
    let proxy = Proxy::new(config).unwrap();
    let running = proxy.spawn();
    running.wait_ready(deadline()).await.unwrap();
    install_doh_ca(&proxy.resolver, "wire", peer.certificate.clone()).unwrap();
    let old = query(&proxy, &mut peer, "before.cutover.test").await;
    let native = old.original.as_ref().unwrap();
    let plan = proxy.tcp_runtime_services().components.clone().unwrap();
    let canonical = plan.component(native.instance().component).unwrap();
    assert_eq!(canonical.instance_id(), native.instance());
    let gate = proxy.host.apply_lock().lock().await;
    // Exercise the retired-provider state left by StopOld before an egress
    // reconciliation publishes its next catalog on this same running Host.
    let closed = canonical.shutdown(deadline()).await.unwrap();
    assert!(closed.is_complete(), "{closed:?}");
    assert!(old.task.try_joined().unwrap().registration_released());
    assert!(native.closed().unwrap().matches(native));
    assert!(doh_pool_witness(&proxy.resolver, "wire").unwrap().closing);

    let before = proxy.engine().runtime_snapshot();
    let mut reconciled = proxy.reconciled_device_generations();
    proxy.egress_interface.invalidate_network();
    let generation = proxy.egress_interface.generation();
    drop(gate);
    timeout_at(deadline(), reconciled.wait_for(|done| *done == generation))
        .await
        .unwrap()
        .unwrap();
    let fresh = doh_pool_witness(&proxy.resolver, "wire").unwrap();
    assert!(
        !fresh.closing && fresh.registered_driver_tasks == 0,
        "{fresh:?}"
    );
    install_doh_ca(&proxy.resolver, "wire", peer.certificate.clone()).unwrap();
    let next = query(&proxy, &mut peer, "after.cutover.test").await;
    assert!(!native.same_original(next.original.as_ref().unwrap()));
    assert!(!old
        .task
        .scope_identity()
        .same_scope(&next.task.scope_identity()));
    assert!(proxy
        .engine()
        .runtime_snapshot()
        .same_committed_baseline(&before));
    running.shutdown().await.unwrap();
    peer.close().await;
}
