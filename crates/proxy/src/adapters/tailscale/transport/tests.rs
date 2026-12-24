use super::*;
use tokio::net::TcpListener;
use zero_platform_tokio::{EgressInterface, EgressInterfaceControl};

use crate::runtime::raw_ip::RawIpTraffic;

#[tokio::test]
async fn dial_tcp_and_cleanup_fail_closed_when_tun_active_without_underlay() {
    let egress = EgressInterfaceControl::default();
    egress.replace_tunnel_addresses(["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()]);
    egress.mark_unavailable_for(false, "physical_link_lost");
    egress.mark_unavailable_for(true, "no_default_route");

    let transport = HostNodeTransport::new(
        Some(Arc::new(BackgroundNetwork::new(egress))),
        CancellationToken::new(),
        RawIpEndpointBoundary::new(RawIpTraffic::default()),
    );

    let err = match transport.dial_tcp("203.0.113.20", 443).await {
        Ok(_) => panic!("dial_tcp must fail closed when TUN has no IPv4 underlay"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), io::ErrorKind::NotConnected);

    let cleanup_err = match transport.dial_cleanup_tcp("2001:db8::20", 443).await {
        Ok(_) => panic!("dial_cleanup_tcp must fail closed when TUN has no IPv6 underlay"),
        Err(err) => err,
    };
    assert_eq!(cleanup_err.kind(), io::ErrorKind::NotConnected);
}

#[tokio::test]
async fn dial_tcp_and_cleanup_keep_loopback_unbound_even_when_physical_egress_is_set() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("loopback listener addr");

    let egress = EgressInterfaceControl::default();
    egress.replace_tunnel_addresses(["10.0.0.1".parse().unwrap()]);
    egress.replace_for(
        false,
        Some(EgressInterface::new("eth-fake", 9999).expect("valid fake egress")),
    );

    let transport = HostNodeTransport::new(
        Some(Arc::new(BackgroundNetwork::new(egress))),
        CancellationToken::new(),
        RawIpEndpointBoundary::new(RawIpTraffic::default()),
    );

    // Loopback must select no physical interface so local listeners stay reachable.
    assert!(transport.select_tcp_egress(addr).unwrap().is_none());

    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await.expect("accept dial_tcp");
        let _ = listener.accept().await.expect("accept dial_cleanup_tcp");
    });

    let _stream = transport
        .dial_tcp("127.0.0.1", addr.port())
        .await
        .expect("loopback dial_tcp should succeed without forcing physical interface");
    let _cleanup = transport
        .dial_cleanup_tcp("127.0.0.1", addr.port())
        .await
        .expect("loopback dial_cleanup_tcp should succeed without forcing physical interface");

    accept_task.await.expect("accept task finished");
}

#[tokio::test]
async fn dual_stack_candidates_fallback_past_unavailable_family_and_fail_closed_when_all_unavailable(
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback fallback listener");
    let addr = listener.local_addr().expect("loopback listener addr");

    let egress = EgressInterfaceControl::default();
    egress.replace_tunnel_addresses(["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()]);
    egress.mark_unavailable_for(false, "physical_link_lost");
    egress.mark_unavailable_for(true, "no_default_route");

    let cancel = CancellationToken::new();
    let transport = HostNodeTransport::new(
        Some(Arc::new(BackgroundNetwork::new(egress))),
        cancel.clone(),
        RawIpEndpointBoundary::new(RawIpTraffic::default()),
    );

    // When the first candidate family (public IPv6) has no underlay under active
    // TUN, both normal and cleanup candidate loops skip it and succeed on the
    // next reachable candidate without breaking fail-closed behavior.
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await.expect("accept normal fallback");
        let _ = listener.accept().await.expect("accept cleanup fallback");
    });

    let unavailable_v6: SocketAddr = format!("[2001:db8::20]:{}", addr.port()).parse().unwrap();
    let unavailable_v4: SocketAddr = format!("203.0.113.20:{}", addr.port()).parse().unwrap();

    let _normal = transport
        .connect_tcp_candidates(
            "dualstack.example",
            addr.port(),
            vec![unavailable_v6, addr],
            true,
        )
        .await
        .expect("normal TCP candidate loop must advance past unavailable family");

    // Cleanup path must still advance past unavailable families even after cancel.
    cancel.cancel();
    let _cleanup = transport
        .connect_tcp_candidates(
            "dualstack.example",
            addr.port(),
            vec![unavailable_v6, addr],
            false,
        )
        .await
        .expect("cleanup TCP candidate loop must advance past unavailable family");

    accept_task.await.expect("fallback accept task finished");

    // When every candidate family is unavailable under active TUN, neither loop
    // falls back to an unbound dial.
    let err_all_normal = HostNodeTransport::new(
        transport.network.clone(),
        CancellationToken::new(),
        RawIpEndpointBoundary::new(RawIpTraffic::default()),
    )
    .connect_tcp_candidates(
        "dualstack.example",
        443,
        vec![unavailable_v6, unavailable_v4],
        true,
    )
    .await
    .expect_err("normal loop must fail closed when all candidate families lack underlay");
    assert_eq!(err_all_normal.kind(), io::ErrorKind::NotConnected);

    let err_all_cleanup = transport
        .connect_tcp_candidates(
            "dualstack.example",
            443,
            vec![unavailable_v6, unavailable_v4],
            false,
        )
        .await
        .expect_err("cleanup loop must fail closed when all candidate families lack underlay");
    assert_eq!(err_all_cleanup.kind(), io::ErrorKind::NotConnected);
}
