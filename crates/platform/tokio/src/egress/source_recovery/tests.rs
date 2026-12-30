use super::*;
use interfaces::LocalInterface;
use zero_traits::DialPolicy;

const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 443);
const OLD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const NEW: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);

fn failed() -> TcpConnectError {
    TcpConnectError {
        stage: "connect_socket",
        interface_bound: false,
        local_addr: Some(SocketAddr::from((OLD, 61093))),
        error: io::Error::from_raw_os_error(libc::EADDRNOTAVAIL),
    }
}

fn inventory(ips: &[Ipv4Addr]) -> Option<Vec<LocalInterface>> {
    Some(vec![LocalInterface {
        name: "en0".into(),
        aliases: vec![],
        ipv4_index: 7,
        ipv6_index: 7,
        addresses: ips.iter().copied().map(IpAddr::V4).collect(),
    }])
}

#[test]
fn startup_stale_source_waits_for_target_route_without_invalidating_other_sessions() {
    let control = EgressInterfaceControl::default();
    let changes = control.subscribe_generation();
    let select = |index| {
        control.recovery_with(
            PEER,
            0,
            || inventory(&[NEW]),
            |ip| {
                assert_eq!(ip, PEER.ip());
                index
            },
        )
    };
    assert_eq!(select(Some(7)), None);
    for _ in 0..104 {
        control.note_failed_source(PEER, 0, &failed());
        assert_eq!(select(None), None);
    }
    assert_eq!(control.0.read().unwrap().failed_sources.len(), 1);
    assert_eq!(select(Some(9)), None);
    let other = SocketAddr::new(PEER.ip(), 853);
    assert_eq!(
        control.recovery_with(other, 0, || panic!("unrelated lookup"), |_| unreachable!()),
        None
    );
    assert_eq!(select(Some(7)), Some(SocketAddr::from((NEW, 0))));
    assert!(!changes.has_changed().unwrap());
    assert!(control.invalidate_generation(0));
    assert!(!control.invalidate_generation(0));
    control.note_failed_source(PEER, 0, &failed());
    assert!(control.0.read().unwrap().failed_sources.is_empty());
}

#[test]
fn source_recovery_never_guesses_or_overrides_a_live_or_explicit_source() {
    let control = EgressInterfaceControl::default();
    let selection = control
        .select_for_peer_with_policy(PEER, &DialPolicy::default())
        .unwrap();
    assert!(selection.automatic_ipv4(PEER));
    let explicit = DialPolicy {
        source_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ..Default::default()
    };
    assert!(!control
        .select_for_peer_with_policy(PEER, &explicit)
        .unwrap()
        .automatic_ipv4(PEER));
    control.note_failed_source(PEER, 0, &failed());
    for ips in [
        vec![],
        vec![OLD],
        vec![OLD, NEW],
        vec![NEW, Ipv4Addr::new(198, 51, 100, 3)],
    ] {
        assert_eq!(
            control.recovery_with(PEER, 0, || inventory(&ips), |_| Some(7)),
            None
        );
    }
    assert_eq!(
        control.recovery_with(
            PEER,
            0,
            || inventory(&[NEW]),
            |_| {
                control.replace_tunnel_addresses([IpAddr::V4(OLD)]);
                Some(7)
            }
        ),
        None
    );
    assert!(!control
        .describe_for_peer_with_policy(PEER, &DialPolicy::default())
        .unwrap()
        .automatic_ipv4(PEER));
}

#[test]
fn recovery_is_bounded_and_requires_native_connect_evidence() {
    let control = EgressInterfaceControl::default();
    for error in [
        TcpConnectError {
            stage: "bind_source",
            ..failed()
        },
        TcpConnectError {
            interface_bound: true,
            ..failed()
        },
        TcpConnectError {
            error: io::ErrorKind::ConnectionRefused.into(),
            ..failed()
        },
        TcpConnectError {
            local_addr: None,
            ..failed()
        },
    ] {
        control.note_failed_source(PEER, 0, &error);
    }
    assert!(control.0.read().unwrap().failed_sources.is_empty());
    for port in 1..=104 {
        control.note_failed_source(SocketAddr::new(PEER.ip(), port), 0, &failed());
    }
    control.note_failed_source(PEER, 0, &failed());
    {
        let mut state = control.0.write().unwrap();
        assert_eq!(state.failed_sources.len(), LIMIT);
        state.failed_sources.back_mut().unwrap().2 -= LIFETIME;
    }
    assert_eq!(
        control.recovery_with(PEER, 0, || panic!("expired lookup"), |_| unreachable!()),
        None
    );
}

#[test]
fn darwin_read_only_lookup_returns_the_loopback_route_index() {
    let local = interfaces::read()
        .unwrap()
        .into_iter()
        .find(|i| i.addresses.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .unwrap();
    assert_eq!(route::index(Ipv4Addr::LOCALHOST), Some(local.ipv4_index));
}

/// Only the previous failure is injected. The new route, interface inventory,
/// pending native socket, connection and close receipt are all real.
#[tokio::test]
#[ignore = "set ZERO_TEST_TCP_PEER to a reachable non-local IPv4 socket address"]
async fn darwin_live_tcp_after_removed_source() {
    use crate::{
        contract::{lifecycle::ChannelControl, CancellationToken},
        PendingTcpConnect,
    };
    let peer: SocketAddr = std::env::var("ZERO_TEST_TCP_PEER")
        .unwrap()
        .parse()
        .unwrap();
    let egress = EgressInterfaceControl::default();
    let policy = DialPolicy::default();
    egress.note_failed_source(peer, 0, &failed());
    let expected = egress
        .recovery_source(peer, 0)
        .expect("unambiguous live target route");
    assert_ne!(expected.ip(), OLD);
    for _ in 0..3 {
        let end = tokio::time::Instant::now() + Duration::from_secs(5);
        let selection = egress.select_for_peer_with_policy(peer, &policy).unwrap();
        assert!(selection.automatic_ipv4(peer));
        let (mut pending, mut control) =
            PendingTcpConnect::prepare(peer, &policy, &selection, CancellationToken::new(), None)
                .unwrap();
        assert!(pending.local_addr().unwrap().ip().is_unspecified());
        let start = Instant::now();
        let socket = pending
            .connect_on_egress(end, &egress, 0, true)
            .await
            .unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), expected.ip());
        assert_eq!(socket.peer_addr().unwrap(), peer);
        eprintln!("connected from live route in {:?}", start.elapsed());
        assert_eq!(control.wait_closed(end).await.unwrap().closed_io.len(), 1);
    }
}
