use super::*;
use crate::runtime::tcp_ingress::NoClientResponseStreamProtocol;
use crate::runtime::udp_ingress::test_source;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration, Instant};
use zero_engine::{Engine, PassiveRelaySelection, SessionOutcome};

const LIMIT: Duration = Duration::from_secs(5);

fn target(last: u8) -> Address {
    Address::Ipv4([203, 0, 113, last])
}

fn selection(engine: &Engine, last: u8) -> PassiveRelaySelection {
    engine
        .resolve_route_decision_for_flow(RouteDecision::Route("auto".into()), &target(last), 443)
        .unwrap()
        .2
        .remove(0)
}

async fn setup() -> (crate::Proxy, TcpListener) {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = |tag| {
        json!({"tag":tag,"protocol":{
            "type":"shadowsocks","server":"127.0.0.1","port":peer.local_addr().unwrap().port(),
            "cipher":"aes-256-gcm","password":"test"
        }})
    };
    let config = json!({
        "outbounds":[node("primary"),node("backup")],
        "outbound_groups":[{"tag":"auto","type":"url_test","outbounds":["primary","backup"],
            "url":"http://probe.example/","interval_seconds":300}],
        "route":{"final":{"type":"route","outbound":"auto"}}
    });
    let proxy = crate::Proxy::new(serde_json::from_value(config).unwrap()).unwrap();
    let config = proxy.engine().config();
    proxy
        .protocols
        .start_components(config.clone(), Instant::now() + LIMIT)
        .await
        .unwrap();
    proxy
        .protocols
        .commit_components(&config, || Ok(()))
        .unwrap();
    (proxy, peer)
}

async fn request(
    peer: &TcpListener,
    last: u8,
) -> impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
    let acceptor = shadowsocks::ShadowsocksInboundTcpAcceptor::new(
        shadowsocks::ShadowsocksInboundProfile::from_config("aes-256-gcm", "test").unwrap(),
    );
    let (io, _) = peer.accept().await.unwrap();
    let (destination, _, mut server) = acceptor
        .accept_stream_facts(zero_platform_tokio::TokioSocket::new(io))
        .await
        .unwrap();
    assert_eq!(destination.address, target(last));
    let mut data = [0; 4];
    server.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"ping");
    server
}

fn session(last: u8) -> Session {
    Session::new(0, target(last), 443, Network::Tcp, ProtocolType::UNKNOWN)
}

#[derive(Clone, Copy, PartialEq)]
enum End {
    ClientFin,
    UpstreamEof,
    ResponseAfterFin,
}

async fn exchange(proxy: &crate::Proxy, peer: &TcpListener, last: u8, end: End) {
    let (client, mut app) = tokio::io::duplex(64);
    app.write_all(b"ping").await.unwrap();
    let flow = test_source::run(proxy, move |_, source| async move {
        source
            .tcp_runtime("in")
            .serve(
                session(last),
                client,
                &NoClientResponseStreamProtocol::new(),
            )
            .await
    });
    let remote = async {
        let mut server = request(peer, last).await;
        if end != End::UpstreamEof {
            app.shutdown().await.unwrap();
            // The peer must observe the forwarded FIN before closing or replying.
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
        }
        if end == End::ResponseAfterFin {
            server.write_all(b"pong").await.unwrap();
            server.shutdown().await.unwrap();
        }
        // shutdown() would flush the response salt even without a payload.
        // Drop the peer without emitting any bytes for the early EOF cases.
        drop(server);
        let mut response = Vec::new();
        app.read_to_end(&mut response).await.unwrap();
        response
    };
    let (result, response) = timeout(LIMIT, async { tokio::join!(flow, remote) })
        .await
        .unwrap();
    if end == End::ResponseAfterFin {
        result.unwrap();
        assert_eq!(response, b"pong");
    } else {
        let error = result.unwrap_err();
        assert!(
            crate::runtime::passive_relay_health::is_unexpected_eof(&error),
            "{error}"
        );
        assert!(response.is_empty());
        let records = proxy.engine().completed_sessions();
        assert!(records.iter().any(|r| r.target == target(last)
            && r.failure
                .as_ref()
                .is_some_and(|f| f.message.contains("unexpected EOF"))));
    }
}

#[tokio::test]
async fn client_fin_does_not_evict_a_shared_member_or_block_a_reply() {
    let (proxy, peer) = setup().await;
    for last in [3, 4, 4, 4] {
        exchange(&proxy, &peer, last, End::ClientFin).await;
        exchange(&proxy, &peer, 5, End::ResponseAfterFin).await;
        proxy.engine().check_outbound_health("primary").unwrap();
        assert_eq!(selection(proxy.engine(), last).member_tag, "primary");
    }
    proxy
        .protocols
        .shutdown_components(Instant::now() + LIMIT)
        .await
        .unwrap();
}

#[tokio::test]
async fn upstream_first_eof_avoids_the_target_then_the_carrier_across_targets() {
    let (proxy, peer) = setup().await;
    for _ in 0..3 {
        exchange(&proxy, &peer, 4, End::UpstreamEof).await;
    }
    assert_eq!(selection(proxy.engine(), 4).member_tag, "backup");
    assert_eq!(selection(proxy.engine(), 3).member_tag, "primary");
    exchange(&proxy, &peer, 3, End::UpstreamEof).await;
    proxy.engine().record_outbound_success("primary");
    proxy.engine().check_outbound_health("primary").unwrap_err();
    assert_eq!(selection(proxy.engine(), 5).member_tag, "backup");
    proxy
        .protocols
        .shutdown_components(Instant::now() + LIMIT)
        .await
        .unwrap();
}

#[derive(Clone, Copy, Debug)]
enum Exit {
    Cancel,
    Abort,
    Timeout,
    Drop,
}

#[tokio::test]
async fn interrupted_half_open_tcp_relay_returns_its_only_trial() {
    use std::sync::Arc;
    let (proxy, peer) = setup().await;
    for _ in 0..3 {
        exchange(&proxy, &peer, 4, End::UpstreamEof).await;
    }
    assert_eq!(selection(proxy.engine(), 4).member_tag, "backup");
    // Engine cooldown uses std::time, not Tokio's virtual clock.
    tokio::time::sleep(Duration::from_secs(15)).await;
    let peer = Arc::new(peer);
    for exit in [Exit::Cancel, Exit::Abort, Exit::Timeout, Exit::Drop] {
        let listener = peer.clone();
        timeout(
            LIMIT,
            test_source::run(&proxy, move |actual, source| async move {
                let (client, mut app) = tokio::io::duplex(64);
                app.write_all(b"ping").await.unwrap();
                let runtime = source.tcp_runtime("in");
                let mut flow = Box::pin(async move {
                    runtime
                        .serve(session(4), client, &NoClientResponseStreamProtocol::new())
                        .await
                });
                let mut server = tokio::select! {
                    peer = request(&listener,4) => peer,
                    result = &mut flow => panic!("relay ended before suspension: {result:?}"),
                };
                let engine = actual.engine();
                let active = engine.active_sessions();
                assert_eq!(active.len(), 1);
                assert_eq!(active[0].outbound_tag.as_deref(), Some("primary"));
                assert_eq!(selection(engine, 4).member_tag, "backup");
                match exit {
                    Exit::Cancel => {
                        engine.close_flow(&active[0].id.to_string()).unwrap();
                        flow.await.unwrap();
                        assert!(engine.completed_sessions().iter().any(
                            |r| r.id == active[0].id && r.outcome == SessionOutcome::Cancelled
                        ));
                    }
                    Exit::Abort => {
                        let task = tokio::spawn(flow);
                        task.abort();
                        assert!(task.await.unwrap_err().is_cancelled());
                    }
                    Exit::Timeout => {
                        assert!(timeout(Duration::from_millis(1), flow).await.is_err())
                    }
                    Exit::Drop => drop(flow),
                }
                assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            }),
        )
        .await
        .unwrap();
        let next = selection(proxy.engine(), 4);
        assert_eq!(next.member_tag, "primary", "{exit:?}");
        assert!(next.half_open, "{exit:?}");
        assert_eq!(selection(proxy.engine(), 4).member_tag, "backup");
    }
    exchange(&proxy, &peer, 4, End::ResponseAfterFin).await;
    let recovered = selection(proxy.engine(), 4);
    assert_eq!(recovered.member_tag, "primary");
    assert!(!recovered.half_open);
    proxy
        .protocols
        .shutdown_components(Instant::now() + LIMIT)
        .await
        .unwrap();
}

#[tokio::test]
async fn unordered_eof_on_two_targets_is_not_carrier_evidence() {
    let (proxy, peer) = setup().await;
    exchange(&proxy, &peer, 3, End::ClientFin).await;
    let mut record = proxy.engine().completed_sessions().remove(0);
    assert!(record.inbound_rx_bytes > 0 && record.outbound_rx_bytes == 0);
    let runtime = TcpIngressRuntime::new(proxy.tcp_runtime_services(), "in".into(), None);
    // Only the final error survived this boundary, not the order of the halves.
    let error = zero_engine::EngineError::Io(std::io::ErrorKind::UnexpectedEof.into());
    for last in [3, 4, 4, 4] {
        record.target = target(last);
        runtime.record_completed_relay(
            &[selection(proxy.engine(), last)],
            &session(last),
            &record,
            Some(&error),
        );
        proxy.engine().check_outbound_health("primary").unwrap();
        assert_eq!(selection(proxy.engine(), last).member_tag, "primary");
    }
    proxy
        .protocols
        .shutdown_components(Instant::now() + LIMIT)
        .await
        .unwrap();
}

#[tokio::test]
async fn repeated_first_hop_refusals_still_switch_new_targets() {
    let (proxy, peer) = setup().await;
    drop(peer);
    for last in 1..=5 {
        let (client, _app) = tokio::io::duplex(64);
        let error = timeout(
            LIMIT,
            test_source::run(&proxy, move |_, source| async move {
                source
                    .tcp_runtime("in")
                    .serve(
                        session(last),
                        client,
                        &NoClientResponseStreamProtocol::new(),
                    )
                    .await
            }),
        )
        .await
        .unwrap()
        .unwrap_err();
        let cause = crate::transport::establishment::establishment_failure(&error).unwrap();
        assert_eq!(cause.tag.as_deref(), Some("primary"));
        assert_eq!(cause.stage, "connect_socket");
        assert!(cause.dial.as_ref().unwrap().os_error.is_some());
    }
    proxy.engine().check_outbound_health("primary").unwrap_err();
    assert_eq!(selection(proxy.engine(), 6).member_tag, "backup");
    proxy
        .protocols
        .shutdown_components(Instant::now() + LIMIT)
        .await
        .unwrap();
}
