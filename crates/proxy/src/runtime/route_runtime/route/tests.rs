use zero_config::RuntimeConfig;
use zero_core::{Address, Network, ProtocolType, Session};
use zero_engine::RouteDecision;

use super::super::{InboundRouteRuntimeFactory, SharedIngressRuntimeServices};

#[cfg(feature = "raw-ip-runtime")]
mod packet_dns;

#[cfg(feature = "raw-ip-runtime")]
#[tokio::test]
async fn tun_package_name_is_flow_scoped_and_only_requested_by_interested_routes() {
    use crate::runtime::pipe::UdpPipeInput;
    use std::net::SocketAddr;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use zero_platform_tokio::{RawSocketDescriptor, SocketProtector};

    struct Owner(AtomicUsize);
    impl SocketProtector for Owner {
        fn protect_fd(&self, _: RawSocketDescriptor) -> std::io::Result<()> {
            panic!("routing must not dial")
        }
        fn tun_package_name(
            &self,
            protocol: u8,
            local: SocketAddr,
            remote: SocketAddr,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>>
        {
            self.0.fetch_add(1, Ordering::Relaxed);
            assert_eq!(local, "192.0.2.1:5000".parse().unwrap());
            assert_eq!(
                remote.ip(),
                "198.18.0.5".parse::<std::net::IpAddr>().unwrap()
            );
            Box::pin(async move {
                match (protocol, remote.port()) {
                    (6 | 17, 443) => Some("Editor".into()),
                    (6, 80) => std::future::pending().await,
                    (17, 444) => None,
                    (17, 445) => Some("Editor.extra".into()),
                    _ => panic!("unexpected tuple"),
                }
            })
        }
    }
    let owner = Arc::new(Owner(AtomicUsize::new(0)));
    let proxy = crate::runtime::Proxy::new(config_with_final("direct")).unwrap();
    proxy.set_socket_protector(Some(owner.clone())).unwrap();
    let factory = InboundRouteRuntimeFactory::new(
        SharedIngressRuntimeServices::new(proxy.tcp_runtime_services()),
        "tun".into(),
    );
    let local_addr: SocketAddr = "192.0.2.1:5000".parse().unwrap();
    let local = Some(local_addr);
    let remote: SocketAddr = "198.18.0.5:443".parse().unwrap();
    let old = factory.for_connection(local);
    let mut tcp = Session::new(
        1,
        Address::from_ip(remote.ip()),
        443,
        Network::Tcp,
        ProtocolType::UNKNOWN,
    );
    tcp.source_ip = Some(Address::from_ip(local_addr.ip()));
    tcp.source_port = Some(5000);
    tcp.android_tun_remote = Some(remote);
    assert_eq!(
        old.tcp_runtime.route_trace(&tcp).await.decision,
        RouteDecision::Direct
    );
    assert_eq!(owner.0.load(Ordering::Relaxed), 0);
    proxy
        .engine()
        .reload_runtime_config(
            RuntimeConfig::parse(
                r#"{"route":{"rules":[
        {"condition":{"type":"domain","values":["early.invalid"]},"action":{"type":"direct"}},
        {"condition":{"type":"clash_process_name","values":["other"]},"action":{"type":"direct"}},
        {"condition":{"type":"clash_process_name","values":["editor"]},"action":{"type":"reject"}},
        {"condition":{"type":"network","values":["tcp","udp"]},"action":{"type":"direct"}}
    ],"final":{"type":"reject"}}}"#,
            )
            .unwrap(),
        )
        .unwrap();
    let runtime = factory.for_connection(local);
    let address = Address::Ipv4([198, 18, 0, 5]);
    tcp.route_target = Some(Address::Domain("early.invalid".into()));
    assert_eq!(
        runtime
            .tcp_runtime
            .route_trace(&tcp)
            .await
            .matched_rule
            .unwrap()
            .index,
        0
    );
    assert_eq!(owner.0.load(Ordering::Relaxed), 0);
    tcp.route_target = None;
    assert_eq!(
        runtime.tcp_runtime.route_trace(&tcp).await.decision,
        RouteDecision::Reject
    );
    assert!(tcp.process_name.is_none());
    tcp.process_name = Some("editor".into());
    tcp.android_tun_remote = Some(SocketAddr::new(remote.ip(), 80));
    assert_eq!(
        runtime.tcp_runtime.route_trace(&tcp).await.decision,
        RouteDecision::Direct
    );
    let udp = runtime.udp_runtime();
    let dispatch = zero_core::InboundUdpDispatch::new(
        ProtocolType::UNKNOWN,
        Address::Domain("sniff.invalid".into()),
        443,
        vec![],
        None,
    )
    .with_transparent_domain(address.clone(), zero_core::TargetHostSource::QuicSni);
    let mut input = UdpPipeInput::from_inbound_dispatch(&dispatch, None, local);
    assert_eq!(udp.tun_remote(&input), None);
    let udp = udp.with_device_tun().with_current_snapshot();
    let mut session = Session::new(2, address, 443, Network::Udp, ProtocolType::UNKNOWN);
    session.source_ip = tcp.source_ip;
    session.source_port = tcp.source_port;
    session.process_name = tcp.process_name;
    session.android_tun_remote = udp.tun_remote(&input);
    assert_eq!(udp.route_decision(&session).await, RouteDecision::Reject);
    for port in [444, 445] {
        input.port = port;
        session.port = port;
        session.android_tun_remote = udp.tun_remote(&input);
        assert_eq!(
            udp.route_trace(&session).await.matched_rule.unwrap().index,
            3
        );
    }
    assert_eq!(owner.0.load(Ordering::Relaxed), 5);
}

#[tokio::test]
async fn existing_connection_keeps_old_snapshot_and_new_connection_captures_new_snapshot() {
    let proxy = crate::runtime::Proxy::new(config_with_final("direct")).expect("build proxy");
    let factory = InboundRouteRuntimeFactory::new(
        SharedIngressRuntimeServices::new(proxy.tcp_runtime_services()),
        "test-inbound".to_owned(),
    );
    let old_connection = factory.for_connection(None);

    proxy
        .engine()
        .reload_runtime_config(config_with_final("reject"))
        .expect("reload config");
    let new_connection = factory.for_connection(None);
    let session = Session::new(
        1,
        Address::Domain("example.com".to_owned()),
        443,
        Network::Tcp,
        ProtocolType::UNKNOWN,
    );

    assert_eq!(
        old_connection
            .tcp_runtime
            .route_trace(&session)
            .await
            .decision,
        RouteDecision::Direct
    );
    assert_eq!(
        new_connection
            .tcp_runtime
            .route_trace(&session)
            .await
            .decision,
        RouteDecision::Reject
    );
}

fn config_with_final(action: &str) -> RuntimeConfig {
    RuntimeConfig::parse(
        &serde_json::json!({
            "inbounds": [],
            "outbounds": [],
            "route": { "rules": [], "final": { "type": action } }
        })
        .to_string(),
    )
    .expect("parse config")
}
