use std::{
    error::Error as StdError,
    io,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use http::{
    component::{
        connect_stream, BasicAuth, OutboundFactory, OutboundHandshakeError, OutboundOptions,
    },
    HttpBasicAuth, HttpConnectError, HttpConnectInbound, HttpConnectResponse, HttpInboundCommand,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zero_core::{
    component::{
        ComponentId, ComponentInstanceId, ComponentRoleIds, NetworkGeneration, OutboundId,
        ResourceGeneration, RoleId, RoleInstanceId, SessionId,
    },
    request::{Destination, ServiceOrigin, ServicePurpose, ServiceRequestFacts},
    Address,
};
use zero_platform_tokio::{
    contract::{
        component::{
            BuildContext, ComponentFactory, ComponentInstance, ResourceAccess, ResourceOwner,
            RoleKind,
        },
        context::{ConnectFact, ConnectObserver, OpenContext, RequestIdentity},
        datagram::{BoxDatagramSession, DatagramRequest},
        lifecycle::BuildError,
        network::{
            CarrierContext, UpstreamBinding, UpstreamOpener, UpstreamRejection, UpstreamTransport,
        },
        packet::BoxPacketSession,
        scope::TaskScope,
        stream::{BoxStream, ConnectRequest, PeerConfirmation},
        BoxFuture, CancellationToken, ChannelError, CloseReason, DeliveryState, Reason, RetryClass,
        Stage,
    },
    controlled_carrier::{loan::StreamLoan, CarrierOwner, NativeCarrierOpener},
    EgressInterfaceControl, TokioSocket,
};

fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(5)
}

struct NoResources;
impl ResourceAccess for NoResources {
    fn read_file(&self, _: PathBuf, _: usize) -> BoxFuture<'_, Result<Vec<u8>, BuildError>> {
        panic!("unexpected file read")
    }
    fn listen_tcp(
        &self,
        _: Destination,
    ) -> BoxFuture<'_, Result<zero_platform_tokio::ControlledTcpListener, BuildError>> {
        panic!("unexpected listener")
    }
    fn listen_datagram(
        &self,
        _: Destination,
    ) -> BoxFuture<
        '_,
        Result<zero_platform_tokio::contract::component::GrantedDatagramListener, BuildError>,
    > {
        panic!("unexpected datagram listener")
    }
    fn open_device(&self, _: Arc<str>) -> BoxFuture<'_, Result<BoxPacketSession, BuildError>> {
        panic!("unexpected device open")
    }
}

#[derive(Default)]
struct Facts {
    events: Mutex<Vec<(Option<SessionId>, ConnectFact)>>,
    traffic: Mutex<Vec<(u64, u64)>>,
}

impl ConnectObserver for Facts {
    fn record(&self, session: Option<SessionId>, fact: ConnectFact) {
        self.events.lock().unwrap().push((session, fact));
    }

    fn protocol_traffic(&self, _session: Option<SessionId>, rx_bytes: u64, tx_bytes: u64) {
        self.traffic.lock().unwrap().push((rx_bytes, tx_bytes));
    }
}

struct SingleOpener {
    io: Mutex<Option<BoxStream>>,
}

impl SingleOpener {
    fn new(io: BoxStream) -> Arc<Self> {
        Arc::new(Self {
            io: Mutex::new(Some(io)),
        })
    }
}

impl UpstreamOpener for SingleOpener {
    fn open_stream(
        &self,
        _: &UpstreamBinding,
        _: Destination,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<BoxStream, ChannelError>> {
        let io = self.io.lock().unwrap().take().expect("one carrier");
        Box::pin(async { Ok(io) })
    }

    fn open_datagram(
        &self,
        _: &UpstreamBinding,
        _: DatagramRequest,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<BoxDatagramSession, ChannelError>> {
        panic!("no datagram")
    }
}

struct TcpOpener {
    addr: std::net::SocketAddr,
}

impl UpstreamOpener for TcpOpener {
    fn open_stream(
        &self,
        _: &UpstreamBinding,
        _: Destination,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<BoxStream, ChannelError>> {
        let addr = self.addr;
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|source| {
                    ChannelError::new(Stage::Dial, Reason::Io, zero_core::channel::Impact::Session)
                        .with_source(source)
                })?;
            Ok(Box::pin(stream) as BoxStream)
        })
    }

    fn open_datagram(
        &self,
        _: &UpstreamBinding,
        _: DatagramRequest,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<BoxDatagramSession, ChannelError>> {
        panic!("no datagram")
    }
}

async fn build_instance(options: OutboundOptions) -> (ComponentInstance, TaskScope) {
    let scope = TaskScope::empty(tokio::runtime::Handle::current());
    let mut instance = OutboundFactory
        .build(
            Arc::new(options),
            BuildContext {
                component: ComponentId(9),
                generation: ResourceGeneration(1),
                dependencies: Arc::from([]),
                roles: ComponentRoleIds {
                    outbound: Some(OutboundId(10)),
                    ..Default::default()
                },
                resources: Arc::new(NoResources),
                tasks: scope.registrar(),
                cancel: CancellationToken::new(),
                background_carrier: None,
            },
        )
        .unwrap();
    instance.lifecycle.start(deadline()).await.unwrap();
    (instance, scope)
}

fn open_context(
    opener: Arc<dyn UpstreamOpener>,
    prefix: Vec<RoleInstanceId>,
    facts: Arc<Facts>,
) -> OpenContext {
    OpenContext {
        identity: RequestIdentity::Service(
            Arc::new(ServiceRequestFacts {
                origin: ServiceOrigin::Runtime,
                purpose: ServicePurpose::DiagnosticProbe,
            })
            .into(),
        ),
        deadline: Some(deadline()),
        cancel: CancellationToken::new(),
        observer: Some(facts),
        upstream: UpstreamTransport::new(
            UpstreamBinding {
                prefix,
                dial: Default::default(),
                network_generation: NetworkGeneration(
                    EgressInterfaceControl::default().generation(),
                ),
            },
            opener,
        ),
    }
}

#[test]
fn describe_and_options_redact_secrets_and_hash_distinct_identities() {
    let endpoint = Destination::new(Address::Domain("proxy.example".into()), 8080);
    let plain =
        OutboundOptions::new(endpoint.clone(), None, vec![], None, Default::default()).unwrap();
    let authed = OutboundOptions::new(
        endpoint.clone(),
        Some(BasicAuth::new("alice", "top-secret-password").unwrap()),
        vec![("User-Agent".into(), "secret-agent".into())],
        None,
        Default::default(),
    )
    .unwrap();

    let debug = format!("{authed:?}");
    assert!(!debug.contains("alice"));
    assert!(!debug.contains("top-secret-password"));
    assert!(!debug.contains("secret-agent"));

    let plain_spec = OutboundFactory.describe(&plain);
    let authed_spec = OutboundFactory.describe(&authed);
    assert_eq!(plain_spec.owner, ResourceOwner::Component);
    assert_eq!(plain_spec.roles, vec![RoleKind::Stream]);
    assert!(plain_spec.dependencies.is_empty());
    assert!(plain_spec.resources.is_empty());
    assert!(plain_spec.task_limit.is_none());
    assert_ne!(plain_spec.static_identity, authed_spec.static_identity);
}

#[tokio::test]
async fn loopback_plain_connect_and_bidirectional_tunnel_with_inbound() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target = Destination::new(Address::Domain("target.internal".into()), 443);
    let expected_target = target.clone();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut io = TokioSocket::new(stream);
        let command = HttpConnectInbound
            .accept_next_command(&mut io)
            .await
            .unwrap()
            .unwrap();
        let HttpInboundCommand::Connect(dest) = command else {
            panic!("expected CONNECT command");
        };
        assert_eq!(dest, expected_target);
        HttpConnectInbound
            .send_response(&mut io, HttpConnectResponse::ConnectionEstablished)
            .await
            .unwrap();
        let mut buf = Vec::new();
        io.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"hello-tunnel");
        io.write_all(b"world-tunnel").await.unwrap();
        io.shutdown().await.unwrap();
    });

    let options = OutboundOptions::new(
        Destination::new(Address::Ipv4([127, 0, 0, 1]), addr.port()),
        None,
        vec![("User-Agent".into(), "zero-test/1.0".into())],
        None,
        Default::default(),
    )
    .unwrap();
    let (mut instance, mut scope) = build_instance(options).await;
    let facts = Arc::new(Facts::default());
    let mut connected = instance
        .roles
        .stream
        .as_ref()
        .unwrap()
        .connect(
            ConnectRequest {
                destination: target,
            },
            open_context(Arc::new(TcpOpener { addr }), vec![], facts.clone()),
        )
        .await
        .unwrap();

    assert_eq!(connected.peer_confirmation, PeerConfirmation::Confirmed);
    connected.io.write_all(b"hello-tunnel").await.unwrap();
    connected.io.shutdown().await.unwrap();
    let mut reply = Vec::new();
    connected.io.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"world-tunnel");
    server.await.unwrap();

    assert_eq!(
        *facts.events.lock().unwrap(),
        vec![
            (None, ConnectFact::CarrierReady),
            (None, ConnectFact::RequestSubmitted),
            (None, ConnectFact::PeerConfirmed),
        ]
    );
    {
        let traffic = facts.traffic.lock().unwrap();
        assert!(traffic.iter().any(|(_, tx)| *tx > 0));
        assert!(traffic.iter().any(|(rx, _)| *rx > 0));
    }

    instance.lifecycle.revoke(CloseReason::Shutdown);
    assert!(instance
        .lifecycle
        .shutdown(deadline())
        .await
        .unwrap()
        .is_complete());
    assert!(scope.shutdown(deadline()).await.is_complete());
}

#[tokio::test]
async fn basic_auth_headers_pipelined_payload_and_407_rejection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // First connection: valid auth + pipelined payload right after \r\n\r\n
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        let mut byte = [0_u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            req.push(byte[0]);
        }
        let req_text = String::from_utf8(req).unwrap();
        assert!(req_text.starts_with("CONNECT [::1]:8443 HTTP/1.1\r\n"));
        assert!(req_text.contains("Host: [::1]:8443\r\n"));
        assert!(req_text.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));
        assert!(req_text.contains("X-Custom: ok\r\n"));

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nBANNER-FIRST")
            .await
            .unwrap();
        let mut client_data = [0_u8; 4];
        stream.read_exact(&mut client_data).await.unwrap();
        assert_eq!(&client_data, b"PING");
        stream.write_all(b"PONG").await.unwrap();
        stream.shutdown().await.unwrap();

        // Second connection: wrong auth -> 407
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        while !req.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            req.push(byte[0]);
        }
        stream
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
            )
            .await
            .unwrap();
        let _ = stream.shutdown().await;
    });

    // 1. Valid auth + pipelined bytes
    let options = OutboundOptions::new(
        Destination::new(Address::Ipv4([127, 0, 0, 1]), addr.port()),
        Some(BasicAuth::new("alice", "secret").unwrap()),
        vec![("X-Custom".into(), "ok".into())],
        None,
        Default::default(),
    )
    .unwrap();
    let (mut instance, mut scope) = build_instance(options).await;
    let facts = Arc::new(Facts::default());
    let ipv6_target = Destination::new(
        Address::Ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        8443,
    );
    let mut connected = instance
        .roles
        .stream
        .as_ref()
        .unwrap()
        .connect(
            ConnectRequest {
                destination: ipv6_target.clone(),
            },
            open_context(Arc::new(TcpOpener { addr }), vec![], facts),
        )
        .await
        .unwrap();
    assert_eq!(connected.peer_confirmation, PeerConfirmation::Confirmed);
    let mut banner = [0_u8; 12];
    connected.io.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"BANNER-FIRST");
    connected.io.write_all(b"PING").await.unwrap();
    let mut pong = [0_u8; 4];
    connected.io.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");
    drop(connected);

    // 2. Bad auth -> 407 AuthRequired wrapped in UpstreamRejection
    let bad_options = OutboundOptions::new(
        Destination::new(Address::Ipv4([127, 0, 0, 1]), addr.port()),
        Some(BasicAuth::new("alice", "wrong").unwrap()),
        vec![],
        None,
        Default::default(),
    )
    .unwrap();
    let (mut bad_instance, mut bad_scope) = build_instance(bad_options).await;
    let bad_facts = Arc::new(Facts::default());
    let err = match bad_instance
        .roles
        .stream
        .as_ref()
        .unwrap()
        .connect(
            ConnectRequest {
                destination: ipv6_target,
            },
            open_context(Arc::new(TcpOpener { addr }), vec![], bad_facts.clone()),
        )
        .await
    {
        Ok(_) => panic!("407 must fail"),
        Err(err) => err,
    };
    assert_eq!(err.stage, Stage::Handshake);
    assert_eq!(err.reason, Reason::Protocol);
    assert_eq!(err.delivery, DeliveryState::Unknown);
    assert_eq!(
        *bad_facts.events.lock().unwrap(),
        vec![
            (None, ConnectFact::CarrierReady),
            (None, ConnectFact::RequestSubmitted),
            (None, ConnectFact::PeerRejected),
        ]
    );
    let rejection = err
        .source()
        .expect("source")
        .downcast_ref::<UpstreamRejection>()
        .expect("UpstreamRejection");
    let inner = rejection
        .source()
        .expect("inner")
        .downcast_ref::<OutboundHandshakeError>()
        .expect("OutboundHandshakeError");
    assert_eq!(
        inner.wire(),
        &HttpConnectError::AuthRequired {
            status: 407,
            reason: "Proxy Authentication Required".to_string(),
        }
    );

    server.await.unwrap();
    instance.lifecycle.revoke(CloseReason::Shutdown);
    assert!(instance
        .lifecycle
        .shutdown(deadline())
        .await
        .unwrap()
        .is_complete());
    assert!(scope.shutdown(deadline()).await.is_complete());
    bad_instance.lifecycle.revoke(CloseReason::Shutdown);
    assert!(bad_instance
        .lifecycle
        .shutdown(deadline())
        .await
        .unwrap()
        .is_complete());
    assert!(bad_scope.shutdown(deadline()).await.is_complete());
}

struct LoanOpener {
    addr: std::net::SocketAddr,
    binding: UpstreamBinding,
    instance: ComponentInstanceId,
    grants: zero_platform_tokio::controlled_carrier::CarrierGrants,
}

impl UpstreamOpener for LoanOpener {
    fn borrow_stream(
        &self,
        binding: &UpstreamBinding,
        endpoint: Destination,
        context: CarrierContext,
    ) -> BoxFuture<'_, Result<StreamLoan, ChannelError>> {
        let addr = self.addr;
        let selected = self.binding.clone();
        let instance = self.instance;
        let grants = self.grants.clone();
        let binding = binding.clone();
        Box::pin(async move {
            let native = NativeCarrierOpener::new(
                instance,
                selected,
                addr,
                Arc::new(EgressInterfaceControl::default()),
                None,
            )?;
            let mut grant = grants.reserve()?;
            let view = grant.claim_transferred_view()?;
            let io = native
                .acquire_controlled_stream(&binding, endpoint, context, grant)
                .await?;
            io.into_stream_loan(view)
        })
    }

    fn open_stream(
        &self,
        _: &UpstreamBinding,
        _: Destination,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<BoxStream, ChannelError>> {
        panic!("connect_carrier must call borrow_stream, not open_stream")
    }

    fn open_datagram(
        &self,
        _: &UpstreamBinding,
        _: DatagramRequest,
        _: CarrierContext,
    ) -> BoxFuture<'_, Result<BoxDatagramSession, ChannelError>> {
        panic!("no datagram")
    }
}

#[tokio::test]
async fn connect_carrier_borrows_stream_loan_and_relays_traffic() {
    use zero_platform_tokio::contract::lifecycle::ResourceLifecycle;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target = Destination::new(Address::Domain("chained.example".into()), 443);
    let expected = target.clone();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut io = TokioSocket::new(stream);
        let HttpInboundCommand::Connect(dest) = HttpConnectInbound
            .accept_next_command(&mut io)
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("CONNECT");
        };
        assert_eq!(dest, expected);
        HttpConnectInbound
            .send_response(&mut io, HttpConnectResponse::ConnectionEstablished)
            .await
            .unwrap();
        let mut data = [0_u8; 4];
        io.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"loan");
        io.write_all(b"back").await.unwrap();
        io.shutdown().await.unwrap();
    });

    let proxy_endpoint = Destination::new(Address::Ipv4([127, 0, 0, 1]), addr.port());
    let options = OutboundOptions::new(
        proxy_endpoint.clone(),
        None,
        vec![],
        None,
        Default::default(),
    )
    .unwrap();
    let (mut instance, mut scope) = build_instance(options).await;

    let donor_instance = ComponentInstanceId {
        component: ComponentId(19),
        generation: ResourceGeneration(1),
    };
    let donor_cancel = Arc::new(CancellationToken::new());
    let mut donor_scope = TaskScope::empty(tokio::runtime::Handle::current());
    let mut donor_owner = CarrierOwner::new(
        donor_instance,
        std::num::NonZeroUsize::new(1).unwrap(),
        &donor_cancel,
    );
    let registration = donor_owner.registration();
    let declaration =
        zero_platform_tokio::contract::component::ResourceDeclaration::ControlledCarrierPool {
            endpoint: proxy_endpoint,
            dial: Default::default(),
            datagram: false,
            max_sockets: std::num::NonZeroUsize::new(1).unwrap(),
        };
    let _bound = registration
        .bind_declared(&declaration, &donor_scope.registrar(), &donor_cancel)
        .unwrap();
    donor_owner.start(deadline()).await.unwrap();

    let binding = UpstreamBinding {
        prefix: vec![],
        dial: Default::default(),
        network_generation: NetworkGeneration(EgressInterfaceControl::default().generation()),
    };
    let loan_opener = Arc::new(LoanOpener {
        addr,
        binding,
        instance: donor_instance,
        grants: donor_owner.grants(),
    });
    let facts = Arc::new(Facts::default());
    let mut connected = instance
        .roles
        .stream
        .as_ref()
        .unwrap()
        .connect_carrier(
            ConnectRequest {
                destination: target,
            },
            open_context(loan_opener, vec![], facts),
        )
        .await
        .unwrap();

    assert_eq!(connected.peer_confirmation, PeerConfirmation::Confirmed);
    connected.io.io.write_all(b"loan").await.unwrap();
    let mut reply = [0_u8; 4];
    connected.io.io.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"back");
    drop(connected);

    server.await.unwrap();
    donor_owner.revoke();
    assert!(donor_owner
        .shutdown(deadline())
        .await
        .unwrap()
        .is_complete());
    assert!(donor_scope.shutdown(deadline()).await.is_complete());
    instance.lifecycle.revoke(CloseReason::Shutdown);
    assert!(instance
        .lifecycle
        .shutdown(deadline())
        .await
        .unwrap()
        .is_complete());
    assert!(scope.shutdown(deadline()).await.is_complete());
}

struct ImmediateWriteFailure;
impl AsyncRead for ImmediateWriteFailure {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for ImmediateWriteFailure {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "broken before first byte",
        )))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn pre_submission_io_failure_marks_before_submission_only_on_empty_prefix() {
    let options = OutboundOptions::new(
        Destination::new(Address::Domain("proxy.example".into()), 8080),
        None,
        vec![],
        None,
        Default::default(),
    )
    .unwrap();
    let (mut instance, mut scope) = build_instance(options).await;
    let role = instance.roles.stream.as_ref().unwrap();
    let req = ConnectRequest {
        destination: Destination::new(Address::Ipv4([1, 1, 1, 1]), 443),
    };

    // Empty prefix -> NotSubmitted + BeforeSubmission
    let err = match role
        .connect(
            req.clone(),
            open_context(
                SingleOpener::new(Box::pin(ImmediateWriteFailure)),
                vec![],
                Arc::new(Facts::default()),
            ),
        )
        .await
    {
        Ok(_) => panic!("expected failure"),
        Err(err) => err,
    };
    assert_eq!(err.stage, Stage::Handshake);
    assert_eq!(err.reason, Reason::Io);
    assert_eq!(err.delivery, DeliveryState::NotSubmitted);
    assert_eq!(err.retry, RetryClass::BeforeSubmission);

    // Non-empty prefix -> Unknown + Never (never replay behind another hop)
    let prefix = vec![RoleInstanceId {
        component: ComponentId(20),
        role: RoleId::Outbound(OutboundId(21)),
        generation: ResourceGeneration(1),
    }];
    let err = match role
        .connect(
            req,
            open_context(
                SingleOpener::new(Box::pin(ImmediateWriteFailure)),
                prefix,
                Arc::new(Facts::default()),
            ),
        )
        .await
    {
        Ok(_) => panic!("expected failure"),
        Err(err) => err,
    };
    assert_eq!(err.delivery, DeliveryState::Unknown);
    assert_eq!(err.retry, RetryClass::Never);

    instance.lifecycle.revoke(CloseReason::Shutdown);
    assert!(instance
        .lifecycle
        .shutdown(deadline())
        .await
        .unwrap()
        .is_complete());
    assert!(scope.shutdown(deadline()).await.is_complete());
}

#[tokio::test]
async fn connect_stream_helper_preserves_pipelined_bytes() {
    let (client, mut server) = tokio::io::duplex(512);
    let peer = tokio::spawn(async move {
        let mut req = Vec::new();
        let mut byte = [0_u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            server.read_exact(&mut byte).await.unwrap();
            req.push(byte[0]);
        }
        let text = String::from_utf8(req).unwrap();
        assert!(text.contains("CONNECT helper.example:443 HTTP/1.1\r\n"));
        assert!(text.contains("Proxy-Authorization: Basic dTpw\r\n"));
        server
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nEXTRA-BYTES")
            .await
            .unwrap();
        let mut echo = [0_u8; 2];
        server.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ok");
    });

    let mut stream = connect_stream(
        client,
        &Address::Domain("helper.example".into()),
        443,
        Some(HttpBasicAuth {
            username: "u",
            password: "p",
        }),
        &[],
    )
    .await
    .unwrap();

    let mut extra = [0_u8; 11];
    stream.read_exact(&mut extra).await.unwrap();
    assert_eq!(&extra, b"EXTRA-BYTES");
    stream.write_all(b"ok").await.unwrap();
    peer.await.unwrap();
}
