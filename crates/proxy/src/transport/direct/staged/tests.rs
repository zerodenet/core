use super::*;
use crate::transport::direct_dial::candidate::{
    CandidateOpenFailure, CandidateOpened, LegacyCandidateOpener,
};
use crate::transport::direct_dial::DirectCandidate;
use std::{
    collections::BTreeMap,
    io,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Notify,
    time::timeout,
};
use zero_config::{
    DnsAddressFamilyPolicy, DnsAnswerConfig, DnsCacheConfig, DnsConfig, DnsPolicyConfig,
    DnsServerConfig,
};
use zero_core::{Network, ProtocolType};
use zero_dns::{udp, DnsLookupRecordType, DnsQueryRole};
use zero_platform_tokio::EgressSelection;
use zero_traits::{DialPolicy, IpAddress};

const WAIT: Duration = Duration::from_secs(4);
const V4: IpAddress = IpAddress::V4([127, 0, 0, 1]);
const V6: IpAddress = IpAddress::V6(std::net::Ipv6Addr::LOCALHOST.octets());

fn resolver(
    wire: &UdpSocket,
    egress: EgressInterfaceControl,
    family: DnsAddressFamilyPolicy,
) -> Arc<DnsSystem> {
    Arc::new(
        DnsSystem::build_with_egress(
            Some(&DnsConfig {
                servers: BTreeMap::from([(
                    "primary".into(),
                    DnsServerConfig::Udp {
                        host: "127.0.0.1".into(),
                        port: wire.local_addr().unwrap().port(),
                        bootstrap: Vec::new(),
                        detour: None,
                    },
                )]),
                default_server: "primary".into(),
                dispatch: Vec::new(),
                hosts: BTreeMap::new(),
                cache: Some(DnsCacheConfig {
                    max_entries: 16,
                    max_ttl_seconds: Some(60),
                }),
                reverse_mapping: None,
                answer: DnsAnswerConfig::Real,
                policy: DnsPolicyConfig {
                    address_family: family,
                    timeout_ms: 10_000,
                    ..Default::default()
                },
            }),
            egress,
        )
        .unwrap(),
    )
}

fn session(port: u16) -> Session {
    Session::new(
        1,
        Address::Domain("staged.example".into()),
        port,
        Network::Tcp,
        ProtocolType::UNKNOWN,
    )
}

async fn responses(wire: &UdpSocket) -> [(Vec<u8>, SocketAddr); 2] {
    let mut answers = [None, None];
    for _ in 0..2 {
        let mut query = [0; 512];
        let (len, peer) = wire.recv_from(&mut query).await.unwrap();
        let query = &query[..len];
        let (index, address) = match udp::parse_dns_question(query).unwrap().query_type {
            1 => (0, V4),
            28 => (1, V6),
            other => panic!("unexpected DNS record type {other}"),
        };
        answers[index] = Some((udp::build_dns_response(query, &[address]), peer));
    }
    answers.map(Option::unwrap)
}

#[tokio::test]
async fn direct_connects_while_the_other_wire_family_is_pending() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wire = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let egress = EgressInterfaceControl::default();
    let dns = resolver(&wire, egress.clone(), DnsAddressFamilyPolicy::PreferIpv4);
    let addr = listener.local_addr().unwrap();
    timeout(WAIT, async {
        let lookup_peer = async {
            let [(answer, peer), _withheld_aaaa] = responses(&wire).await;
            wire.send_to(&answer, peer).await.unwrap();
            // No AAAA reply can make the final lookup ready before the dial.
        };
        let session = session(addr.port());
        let (connection, (), accepted) = tokio::join!(
            DirectConnector.connect(&session, &dns, &egress),
            lookup_peer,
            listener.accept(),
        );
        assert_eq!(
            connection.map_err(|failure| failure.error).unwrap().remote,
            addr
        );
        assert!(accepted.is_ok());
    })
    .await
    .unwrap();
}

struct SerialOpener {
    attempts: AtomicUsize,
    pending: Notify,
    dns_completed: Notify,
    release: Notify,
}

impl CandidateOpener for SerialOpener {
    type Socket = TokioSocket;

    fn resolve<'a>(
        &'a self,
        _: &'a DnsSystem,
        work: BoxFuture<'a, Result<DirectTargetResolution, Error>>,
    ) -> BoxFuture<'a, Result<DirectTargetResolution, Error>> {
        Box::pin(async move {
            let result = work.await;
            self.dns_completed.notify_one();
            result
        })
    }

    fn open<'a>(
        &'a self,
        candidate: DirectCandidate,
        egress: &'a EgressInterfaceControl,
        selection: &'a EgressSelection,
        policy: &'a DialPolicy,
    ) -> BoxFuture<'a, Result<CandidateOpened<TokioSocket>, CandidateOpenFailure>> {
        Box::pin(async move {
            let index = self.attempts.fetch_add(1, Ordering::Relaxed);
            if candidate.peer().is_ipv6() {
                assert_eq!(index, 0);
                self.pending.notify_one();
                self.release.notified().await;
                return Err(CandidateOpenFailure {
                    operation: "connect_socket",
                    interface_bound: false,
                    local: None,
                    os_error: None,
                    source: io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "first native candidate refused",
                    ),
                });
            }
            assert_eq!(index, 1, "late IPv4 must not retry a consumed candidate");
            LegacyCandidateOpener
                .open(candidate, egress, selection, policy)
                .await
        })
    }
}

#[tokio::test]
async fn late_family_is_queued_without_overlapping_single_original_opens() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wire = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let egress = EgressInterfaceControl::default();
    let dns = resolver(&wire, egress.clone(), DnsAddressFamilyPolicy::PreferIpv6);
    let addr = listener.local_addr().unwrap();
    let opener = SerialOpener {
        attempts: AtomicUsize::new(0),
        pending: Notify::new(),
        dns_completed: Notify::new(),
        release: Notify::new(),
    };
    timeout(WAIT, async {
        let peer = async {
            let [(a, v4), (aaaa, v6)] = responses(&wire).await;
            wire.send_to(&aaaa, v6).await.unwrap();
            opener.pending.notified().await;
            wire.send_to(&a, v4).await.unwrap();
            opener.dns_completed.notified().await;
            assert_eq!(opener.attempts.load(Ordering::Relaxed), 1);
            opener.release.notify_one();
        };
        let session = session(addr.port());
        let policy = DialPolicy::default();
        let (connection, (), accepted) = tokio::join!(
            DirectConnector.connect_using(&session, &dns, &egress, &policy, &opener),
            peer,
            listener.accept(),
        );
        let connection = connection.map_err(|failure| failure.error).unwrap();
        assert_eq!(connection.remote, addr);
        assert_eq!(connection.network.connection_attempts.len(), 2);
        assert_eq!(opener.attempts.load(Ordering::Relaxed), 2);
        assert!(accepted.is_ok());
    })
    .await
    .unwrap();
}

struct PreferredOpener {
    peer: SocketAddr,
    attempts: AtomicUsize,
}

impl CandidateOpener for PreferredOpener {
    type Socket = TokioSocket;

    fn open<'a>(
        &'a self,
        candidate: DirectCandidate,
        egress: &'a EgressInterfaceControl,
        selection: &'a EgressSelection,
        policy: &'a DialPolicy,
    ) -> BoxFuture<'a, Result<CandidateOpened<TokioSocket>, CandidateOpenFailure>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            if candidate.peer() != self.peer {
                // A blackholed alternate would occupy the only original.
                return std::future::pending().await;
            }
            LegacyCandidateOpener
                .open(candidate, egress, selection, policy)
                .await
        })
    }
}

#[tokio::test]
async fn serial_prefer_ipv4_does_not_dial_an_early_ipv6_alternate() {
    preferred_family_precedes_early_alternate(false).await;
}

#[tokio::test]
async fn serial_prefer_ipv6_does_not_dial_an_early_ipv4_alternate() {
    preferred_family_precedes_early_alternate(true).await;
}

async fn preferred_family_precedes_early_alternate(ipv6: bool) {
    let (policy, preferred, alternate, alternate_ip, bind) = if ipv6 {
        (
            DnsAddressFamilyPolicy::PreferIpv6,
            28,
            DnsLookupRecordType::A,
            V4,
            "[::1]:0",
        )
    } else {
        (
            DnsAddressFamilyPolicy::PreferIpv4,
            1,
            DnsLookupRecordType::Aaaa,
            V6,
            "127.0.0.1:0",
        )
    };
    let listener = TcpListener::bind(bind).await.unwrap();
    let wire = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let egress = EgressInterfaceControl::default();
    let dns = resolver(&wire, egress.clone(), policy);
    let opener = PreferredOpener {
        peer: listener.local_addr().unwrap(),
        attempts: AtomicUsize::new(0),
    };
    let session = session(opener.peer.port());
    let dial_policy = DialPolicy::default();
    timeout(WAIT, async {
        // Put a real alternate DNS response in this Direct role's cache, so it
        // is available before the preferred wire response, without sleeps.
        let priming = dns.resolve_traced("staged.example", DnsQueryRole::Direct, Some(alternate));
        let respond = async {
            let mut query = [0; 512];
            let (len, peer) = wire.recv_from(&mut query).await.unwrap();
            assert_eq!(udp::parse_dns_question(&query[..len]).unwrap().query_type, if ipv6 { 1 } else { 28 });
            let response = udp::build_dns_response(&query[..len], &[alternate_ip]);
            wire.send_to(&response, peer).await.unwrap();
        };
        assert_eq!(tokio::join!(priming, respond).0.unwrap().resolved_addresses, vec![alternate_ip]);

        let connect = DirectConnector.connect_using(&session, &dns, &egress, &dial_policy, &opener);
        tokio::pin!(connect);
        let mut query = [0; 512];
        let (len, peer) = tokio::select! {
            result = &mut connect => panic!("dial completed before preferred DNS answered: {:?}", result.err().map(|failure| failure.error)),
            received = wire.recv_from(&mut query) => received.unwrap(),
        };
        assert_eq!(udp::parse_dns_question(&query[..len]).unwrap().query_type, preferred);
        assert!(futures_util::poll!(connect.as_mut()).is_pending());
        assert_eq!(opener.attempts.load(Ordering::Relaxed), 0, "do not give the single original to the cached alternate");

        let response = udp::build_dns_response(&query[..len], &[if ipv6 { V6 } else { V4 }]);
        wire.send_to(&response, peer).await.unwrap();
        let (connected, accepted) = tokio::join!(connect, listener.accept());
        assert_eq!(connected.map_err(|failure| failure.error).unwrap().remote, opener.peer);
        assert!(accepted.is_ok());
        assert_eq!(opener.attempts.load(Ordering::Relaxed), 1);
    }).await.unwrap();
}
