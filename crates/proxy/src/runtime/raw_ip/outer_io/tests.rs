use super::*;
use zero_platform_tokio::EgressInterfaceControl;

#[tokio::test]
async fn bind_fails_closed_when_tun_active_without_any_physical_egress() {
    let egress = EgressInterfaceControl::default();
    egress.replace_tunnel_addresses(["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()]);
    egress.mark_unavailable_for(false, "physical_link_lost");
    egress.mark_unavailable_for(true, "no_default_route");
    let network = BackgroundNetwork::new(egress);

    let err =
        match ResilientEndpointUdpSocket::bind(Some(&network), 0, RawIpTraffic::default()).await {
            Ok(_) => panic!("outer UDP bind must fail closed when TUN has no physical egress"),
            Err(err) => err,
        };
    assert_eq!(err.kind(), io::ErrorKind::NotConnected);
}

#[test]
fn select_bind_egress_rejects_unavailable_family_under_active_tun() {
    let egress = EgressInterfaceControl::default();
    egress.replace_tunnel_addresses(["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()]);
    egress.replace_for(
        false,
        Some(EgressInterface::new("eth0", 7).expect("valid interface")),
    );
    egress.mark_unavailable_for(true, "no_default_route");

    let v4 = select_bind_egress(
        Some(&egress),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    )
    .expect("IPv4 family has an available physical underlay");
    assert_eq!(v4.as_ref().map(EgressInterface::name), Some("eth0"));

    let v6_err = select_bind_egress(
        Some(&egress),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    )
    .expect_err(
        "unavailable IPv6 family under active TUN must fail closed instead of binding unbound",
    );
    assert_eq!(v6_err.kind(), io::ErrorKind::NotConnected);
}

#[tokio::test]
async fn send_to_fails_closed_for_public_target_after_tun_activates_while_allowing_loopback() {
    let egress = EgressInterfaceControl::default();
    let network = BackgroundNetwork::new(egress.clone());
    let socket = ResilientEndpointUdpSocket::bind(Some(&network), 0, RawIpTraffic::default())
        .await
        .expect("bind without TUN active");

    // Simulate TUN starting after bind with no physical IPv4/IPv6 underlay.
    egress.replace_tunnel_addresses(["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()]);
    egress.mark_unavailable_for(false, "physical_link_lost");
    egress.mark_unavailable_for(true, "no_default_route");

    let public_v4: SocketAddr = "203.0.113.10:51820".parse().unwrap();
    let v4_err = socket
        .send_to(b"probe", public_v4)
        .await
        .expect_err("public IPv4 send must fail closed when TUN underlay is unavailable");
    assert_eq!(v4_err.kind(), io::ErrorKind::NotConnected);

    let public_v6: SocketAddr = "[2001:db8::10]:51820".parse().unwrap();
    let v6_err = socket
        .send_to(b"probe", public_v6)
        .await
        .expect_err("public IPv6 send must fail closed when TUN underlay is unavailable");
    assert_eq!(v6_err.kind(), io::ErrorKind::NotConnected);

    // Loopback targets remain reachable for local peer/test communication.
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind loopback peer");
    let echo_addr = echo.local_addr().expect("loopback addr");
    let sent = socket
        .send_to(b"loopback-ok", echo_addr)
        .await
        .expect("loopback send must remain allowed");
    assert_eq!(sent, b"loopback-ok".len());
    let mut buf = [0_u8; 32];
    let (n, _) = echo.recv_from(&mut buf).await.expect("recv loopback");
    assert_eq!(&buf[..n], b"loopback-ok");
}

#[tokio::test]
async fn bind_without_tun_keeps_v4_primary_matching_v6_port_and_isolates_single_family_recv_failure(
) {
    let socket = ResilientEndpointUdpSocket::bind(None, 0, RawIpTraffic::default())
        .await
        .expect("bind without TUN should succeed");
    let v4 = socket
        .v4
        .as_ref()
        .expect("IPv4 primary socket should be bound");
    let v4_port = v4.local_addr().expect("v4 local addr").port();
    assert_eq!(
        socket.local_addr().expect("socket local addr").port(),
        v4_port
    );
    if let Some(v6) = &socket.v6 {
        assert_eq!(
            v6.local_addr().expect("v6 local addr").port(),
            v4_port,
            "optional IPv6 socket should share the IPv4 ephemeral port"
        );
    }

    // Marking the optional IPv6 family failed must isolate the failure so IPv4
    // recv_from continues operating normally.
    socket.v6_failed.store(true, Ordering::Release);
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind loopback peer");
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4_port);
    peer.send_to(b"v4-still-alive", target)
        .await
        .expect("send loopback packet to outer socket");

    let mut buf = [0_u8; 32];
    let (n, from) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buf),
    )
    .await
    .expect("outer recv_from timed out")
    .expect("outer recv_from failed after v6 isolation");
    assert_eq!(from, peer.local_addr().expect("peer addr"));
    assert_eq!(&buf[..n], b"v4-still-alive");
}
