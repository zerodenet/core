use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, time::Instant};
use zero_platform_tokio::{
    contract::CancellationToken,
    dial::{race_tcp_candidates, sort_candidates_rfc8305, DEFAULT_CONNECTION_ATTEMPT_DELAY},
    EgressInterfaceControl, TokioSocket,
};
use zero_traits::DialPolicy;

#[test]
fn sort_candidates_rfc8305_interleaves_deduplicates_and_respects_preference() {
    let v4_a: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let v4_b: SocketAddr = "192.0.2.2:443".parse().unwrap();
    let v4_c: SocketAddr = "192.0.2.3:443".parse().unwrap();
    let v6_a: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let v6_b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();

    // IPv6-first with duplicates
    assert_eq!(
        sort_candidates_rfc8305(vec![v4_a, v4_b, v4_a, v6_a, v6_b, v6_a], true),
        vec![v6_a, v4_a, v6_b, v4_b]
    );

    // IPv4-first with duplicates
    assert_eq!(
        sort_candidates_rfc8305(vec![v6_a, v6_b, v4_a, v4_b, v4_a], false),
        vec![v4_a, v6_a, v4_b, v6_b]
    );

    // Uneven counts (more IPv4 than IPv6, IPv6 preferred)
    assert_eq!(
        sort_candidates_rfc8305(vec![v4_a, v4_b, v4_c, v6_a], true),
        vec![v6_a, v4_a, v4_b, v4_c]
    );

    // Uneven counts (more IPv6 than IPv4, IPv4 preferred)
    assert_eq!(
        sort_candidates_rfc8305(vec![v6_a, v6_b, v4_a], false),
        vec![v4_a, v6_a, v6_b]
    );

    // Single-family & empty
    assert_eq!(
        sort_candidates_rfc8305(vec![v4_a, v4_b, v4_a], true),
        vec![v4_a, v4_b]
    );
    assert_eq!(
        sort_candidates_rfc8305(vec![v6_a, v6_b, v6_a], false),
        vec![v6_a, v6_b]
    );
    assert!(sort_candidates_rfc8305(Vec::new(), true).is_empty());
    assert_eq!(DEFAULT_CONNECTION_ATTEMPT_DELAY, Duration::from_millis(250));
}

#[tokio::test]
async fn race_tcp_candidates_staggers_and_cancels_slow_loser_immediately() {
    let slow: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let fast: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let cancel = CancellationToken::new();
    let observed_tokens: Arc<Mutex<Vec<(SocketAddr, CancellationToken)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let tokens_ref = observed_tokens.clone();

    let winner: SocketAddr = race_tcp_candidates(
        vec![slow, fast],
        Some(Duration::from_millis(25)),
        Some(Instant::now() + Duration::from_secs(3)),
        &cancel,
        move |peer, token| {
            tokens_ref.lock().unwrap().push((peer, token.clone()));
            async move {
                if peer == slow {
                    tokio::select! {
                        _ = token.cancelled() => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "loser cancelled")),
                        _ = tokio::time::sleep(Duration::from_secs(10)) => Ok(peer),
                    }
                } else {
                    Ok(peer)
                }
            }
        },
    )
    .await
    .expect("fast second candidate should win staggered race");

    assert_eq!(winner, fast);
    let tokens = observed_tokens.lock().unwrap();
    assert_eq!(tokens.len(), 2);
    assert_eq!(tokens[0].0, slow);
    assert!(
        tokens[0].1.is_cancelled(),
        "losing candidate's child CancellationToken must be cancelled immediately"
    );
    assert_eq!(tokens[1].0, fast);
    assert!(
        !tokens[1].1.is_cancelled(),
        "winning candidate's child CancellationToken must remain live"
    );
}

#[tokio::test]
async fn race_tcp_candidates_honors_outer_cancellation_and_deadline() {
    let peer: SocketAddr = "192.0.2.1:443".parse().unwrap();

    // Outer cancellation
    let cancel = CancellationToken::new();
    let child_seen: Arc<Mutex<Option<CancellationToken>>> = Arc::new(Mutex::new(None));
    let child_seen_ref = child_seen.clone();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        trigger.cancel();
    });
    let err = race_tcp_candidates::<_, _, (), io::Error>(
        vec![peer],
        Some(Duration::from_millis(50)),
        Some(Instant::now() + Duration::from_secs(3)),
        &cancel,
        move |_, token| {
            *child_seen_ref.lock().unwrap() = Some(token.clone());
            async move {
                token.cancelled().await;
                Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "cancelled",
                ))
            }
        },
    )
    .await
    .expect_err("outer cancel must abort race");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    assert!(child_seen.lock().unwrap().as_ref().unwrap().is_cancelled());

    // Deadline expiration
    let cancel = CancellationToken::new();
    let child_seen: Arc<Mutex<Option<CancellationToken>>> = Arc::new(Mutex::new(None));
    let child_seen_ref = child_seen.clone();
    let err = race_tcp_candidates::<_, _, (), io::Error>(
        vec![peer],
        Some(Duration::from_millis(50)),
        Some(Instant::now() + Duration::from_millis(30)),
        &cancel,
        move |_, token| {
            *child_seen_ref.lock().unwrap() = Some(token.clone());
            async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(())
            }
        },
    )
    .await
    .expect_err("deadline must abort race");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(child_seen.lock().unwrap().as_ref().unwrap().is_cancelled());
}

#[tokio::test]
async fn connect_addrs_happy_eyeballs_connects_loopback_after_refused_candidate() {
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_addr = live_listener.local_addr().unwrap();

    let egress = EgressInterfaceControl::default();
    let cancel = CancellationToken::new();
    let socket = TokioSocket::connect_addrs_happy_eyeballs(
        vec![dead_addr, live_addr],
        &DialPolicy::default(),
        &egress,
        Some(Duration::from_millis(25)),
        Some(Instant::now() + Duration::from_secs(3)),
        &cancel,
    )
    .await
    .expect("live loopback candidate should succeed");
    assert_eq!(socket.peer_addr().unwrap(), live_addr);

    #[cfg(not(target_os = "linux"))]
    {
        let err = socket
            .original_dst()
            .expect_err("SO_ORIGINAL_DST must return Unsupported on non-Linux");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn routing_mark_and_transparent_listener_return_unsupported_on_non_linux() {
    use std::num::NonZeroUsize;
    use zero_core::{request::Destination, Address};
    use zero_platform_tokio::{
        contract::component::ResourceDeclaration, ControlledTcpListenerOwner, TokioDatagramSocket,
    };

    let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_addr = live_listener.local_addr().unwrap();
    let egress = EgressInterfaceControl::default();
    let policy = DialPolicy {
        routing_mark: Some(0x1234),
        ..Default::default()
    };
    let selection = egress
        .select_for_peer_with_policy(live_addr, &policy)
        .unwrap();
    let tcp_err = TokioSocket::connect_addr_with_policy(live_addr, &policy, &selection)
        .await
        .expect_err("routing_mark TCP dial must return Unsupported on non-Linux");
    assert_eq!(tcp_err.kind(), io::ErrorKind::Unsupported);

    let udp_err = TokioDatagramSocket::bind_for_peer_with_policy(live_addr, &policy, &selection)
        .await
        .expect_err("routing_mark UDP bind must return Unsupported on non-Linux");
    assert_eq!(udp_err.kind(), io::ErrorKind::Unsupported);

    let decl = ResourceDeclaration::TransparentTcpListener {
        destination: Destination::new(Address::Ipv4([127, 0, 0, 1]), 0),
        accepted: None,
        max_bind_attempts: NonZeroUsize::new(1).unwrap(),
    };
    let mut owner = ControlledTcpListenerOwner::new(
        &decl,
        NonZeroUsize::new(1).unwrap(),
        CancellationToken::new(),
    )
    .expect("cold transparent listener owner should construct");
    let Err(bind_err) = owner.bind_listener("127.0.0.1:0".parse().unwrap()) else {
        panic!("IP_TRANSPARENT bind must fail on non-Linux");
    };
    assert_eq!(
        owner
            .acquisition_source()
            .expect("recorded acquisition error")
            .kind(),
        io::ErrorKind::Unsupported,
        "unexpected error: {bind_err:?}"
    );
}
