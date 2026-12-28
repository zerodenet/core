//! Real loopback admissions. No mock capacity, close, or retirement receipts.
use super::{loopback::*, *};
use zero_api::{resource_usage::ResourceUsage, QueryRequest, QueryService};
use zero_platform_tokio::controlled_carrier::CarrierOriginalTotals;
use zero_platform_tokio::resource_metrics::Kind;

fn fixture() -> (crate::ProxyHandle, Arc<CarrierOriginalTotals>) {
    let config =
        zero_config::RuntimeConfig::parse(r#"{"route":{"final":{"type":"direct"}}}"#).unwrap();
    let proxy = crate::Proxy::new(config).unwrap();
    let root = proxy
        .protocols
        .runtime_host()
        .original_budgets()
        .carrier
        .clone();
    (
        crate::ProxyHandle::new(
            zero_engine::EngineHandle::new(proxy.engine().clone()),
            proxy,
        ),
        root,
    )
}

fn diagnostics(handle: &crate::ProxyHandle) -> serde_json::Value {
    serde_json::to_value(
        handle
            .query(QueryRequest::Diagnostics(Default::default()))
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn resource_usage_attributes_only_the_limiting_book_and_resets_at_replacement() {
    for (local, host) in [(1, 2), (2, 1)] {
        let (handle, root) = fixture();
        root.install_after_retirement(NonZeroUsize::new(host).unwrap())
            .unwrap();
        let f = Loopback::with_root(local, 7, root.clone(), true).await;
        let (loan, peer) = f.open().await;
        assert_eq!(
            f.role.reserve_transfer(None).err().unwrap().reason,
            Reason::Capacity
        );
        let stream = f.stream_sample();
        let total = root.metrics().snapshot(64).unwrap().0[0];
        assert_eq!(total.kind, Kind::HostCarrier);
        assert_eq!((total.limit, total.current, total.peak), (host, 1, 1));
        assert_eq!((stream.limit, stream.current, stream.peak), (local, 1, 1));
        assert_eq!(stream.phases, Some([0, 1, 0, 0]));
        assert_eq!(stream.rejections, [u64::from(local == 1), 0, 0, 0]);
        assert_eq!(total.rejections, [u64::from(host == 1), 0, 0, 0]);
        let refused = if local == 1 { stream } else { total };
        assert_eq!(refused.last_rejected_by, Some(f.owner.instance()));

        let body = diagnostics(&handle);
        let usage: ResourceUsage =
            serde_json::from_value(body["diagnostics"]["resource_usage"].clone()).unwrap();
        assert!(!usage.truncated);
        let row = usage
            .rows
            .iter()
            .find(|row| row.owner_id == refused.owner)
            .unwrap();
        assert_eq!(row.rejected.capacity, 1);
        assert_eq!(row.last_rejected_by.unwrap().generation, 7);
        assert!(body["diagnostics"]["healthy"].is_boolean());
        println!(
            "resource_example={}",
            serde_json::to_string(&usage).unwrap()
        );

        close(loan, peer).await;
        let idle = f.stream_sample();
        assert_eq!((idle.current, idle.peak), (0, 1));
        assert_eq!(idle.admission.unwrap().iter().sum::<u64>(), 1);
        assert_eq!(idle.native_close.iter().sum::<u64>(), 1);
        f.shutdown().await;
        let next = Loopback::with_root(local, 8, root.clone(), true).await;
        let fresh = next.stream_sample();
        assert_ne!(fresh.owner, stream.owner);
        assert_eq!(
            (fresh.current, fresh.peak, fresh.rejections),
            (0, 0, [0; 4])
        );
        let rows = root.metrics().snapshot(64).unwrap().0;
        let old = rows.iter().find(|row| row.owner == stream.owner).unwrap();
        assert!(old.retired);
        assert_eq!(
            (old.current, old.peak, old.rejections),
            (0, 1, stream.rejections)
        );
        assert_eq!(rows[0].rejections, total.rejections);
        next.shutdown().await;
        root.install_after_retirement(NonZeroUsize::new(3).unwrap())
            .unwrap();
        let fresh = root.metrics().snapshot(64).unwrap().0[0];
        assert_ne!(fresh.owner, total.owner);
        assert_eq!(
            (fresh.current, fresh.peak, fresh.rejections),
            (0, 0, [0; 4])
        );
    }
}

// Run the same release test binary under /usr/bin/time -l in fresh processes.
// ZERO_RESOURCE_PROBE=off disables both meters at construction. Measure the
// old wire size by serializing the same envelope without the optional field.
#[tokio::test]
#[ignore = "requires high FD limit and isolated release timing"]
async fn resource_usage_loopback_cost() {
    let enabled = match std::env::var("ZERO_RESOURCE_PROBE").as_deref() {
        Ok("off") => false,
        Ok("on") => true,
        _ => panic!("set ZERO_RESOURCE_PROBE=on or off"),
    };
    let (handle, root) = fixture();
    let root = if enabled {
        root
    } else {
        CarrierOriginalTotals::unobserved_for_test(root.snapshot().limit)
    };
    let f = Loopback::with_root(257, 1, root, enabled).await;
    let mut live = Vec::new();
    for _ in 0..256 {
        live.push(f.open().await);
    }
    for _ in 0..32 {
        let (loan, peer) = f.open().await;
        close(loan, peer).await;
    }
    let mut ns = Vec::with_capacity(1024);
    for _ in 0..1024 {
        let start = std::time::Instant::now();
        let mut loan = f
            .role
            .connect_carrier(f.request(), f.service())
            .await
            .unwrap()
            .io;
        ns.push(start.elapsed().as_nanos() as u64);
        let (mut peer, _) = f.listener.accept().await.unwrap();
        loan.io.write_all(b"x").await.unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, *b"x");
        close(loan, peer).await;
    }
    ns.sort_unstable();
    let mut body = diagnostics(&handle);
    if enabled {
        assert_eq!(f.stream_sample().current, 256);
    } else {
        assert!(f.totals.metrics().snapshot(64).unwrap().0.is_empty());
        body["diagnostics"]
            .as_object_mut()
            .unwrap()
            .remove("resource_usage")
            .unwrap();
    }
    println!(
        "probe enabled={enabled} successful={} p99_ns={} diagnostics_bytes={}",
        ns.len(),
        ns[(ns.len() * 99).div_ceil(100) - 1],
        serde_json::to_vec(&body).unwrap().len()
    );
    for (loan, peer) in live {
        close(loan, peer).await;
    }
    f.shutdown().await;
}
