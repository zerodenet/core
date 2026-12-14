//! Real QUIC loopback integration tests exercising MASQUE inbound
//! (`component::Factory`) and outbound (`MasquePendingSession` / `MasqueSession`)
//! for both RFC 9298 `CONNECT-UDP` and RFC 9484 `CONNECT-IP` (via `zero-stack`).

use masque::component::{Factory, Options};
use masque::inbound::{
    MasqueInboundBindPlan, MasqueInboundProfile, MasqueInboundProfileStore, MasqueInboundSettings,
    MasqueInboundUserRef,
};
use masque::outbound::{
    hash_identity, MasqueOutboundOptionsRef, MasquePendingSession, MasqueSession, Profile,
};
use masque::quic_config::build_client_config;
use masque::validation::MasqueMode;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use zero_core::component::{
    ComponentId, InboundId, NetworkGeneration, ResourceGeneration, RoleId, RoleInstanceId,
    SessionId,
};
use zero_core::request::{DatagramTargets, Destination};
use zero_core::{Address, SessionAuth};
use zero_platform_tokio::contract::component::{
    BuildContext, ComponentFactory, GrantedDatagramListener, GrantedMetadataListener,
    MetadataDatagramRequest, PacketDriverMetadataView, ResourceAccess,
};
use zero_platform_tokio::contract::context::{
    AcceptContext, HandshakeContext, SessionIdentitySource,
};
use zero_platform_tokio::contract::datagram::recv;
use zero_platform_tokio::contract::inbound::{
    AcceptedRequest, InboundDatagramEvent, InboundDatagramResponse, ReplyOutcome,
};
use zero_platform_tokio::contract::network::UpstreamBinding;
use zero_platform_tokio::contract::packet::BoxPacketSession;
use zero_platform_tokio::contract::scope::{
    TaskClass, TaskRegistrar, TaskScope, TaskScopeIdentity,
};
use zero_platform_tokio::contract::{
    BoxFuture, CancellationToken, ChannelError, Impact, Reason, Stage,
};
use zero_platform_tokio::controlled_carrier::CarrierBufferBudget;
use zero_platform_tokio::controlled_datagram::metadata::{
    users::MetadataUsersClosedReceipt, MetadataDatagramControl, MetadataLimits, MetadataOwner,
    MetadataViewIssuer,
};
use zero_platform_tokio::{AcceptedPeerScope, ControlledTcpListener};
use zero_transport::quic::owned::{
    MetadataSocketOwner, OwnedConnection, OwnedEndpointHandle, OwnedEndpointLimits,
    OwnedEndpointOwner,
};

const TEST_TOKEN: &str = "masque-super-secret-bearer-token";

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}

struct TestIdentities(AtomicU64);

impl SessionIdentitySource for TestIdentities {
    fn allocate(&self) -> Result<SessionId, ChannelError> {
        Ok(SessionId(self.0.fetch_add(1, Ordering::Relaxed) + 1))
    }

    fn allocate_authenticated(
        &self,
        _auth: Option<SessionAuth>,
    ) -> Result<SessionId, ChannelError> {
        self.allocate()
    }
}

struct LoopbackResources {
    buffers: CarrierBufferBudget,
    metadata: PacketDriverMetadataView,
    native: Mutex<MetadataOwner>,
    control: Mutex<Option<MetadataDatagramControl>>,
    issuer: Mutex<Option<MetadataViewIssuer>>,
    received: Mutex<Option<MetadataUsersClosedReceipt>>,
    bound_addr: Mutex<Option<SocketAddr>>,
    scope: TaskScopeIdentity,
}

impl LoopbackResources {
    fn new(limits: MetadataLimits, scope: TaskScopeIdentity) -> Arc<Self> {
        Arc::new(Self {
            buffers: Default::default(),
            metadata: Arc::new(zero_packet_memory::PacketReturnTotals::default())
                .driver_metadata_view(),
            native: Mutex::new(MetadataOwner::new(limits).unwrap()),
            control: Mutex::new(None),
            issuer: Mutex::new(None),
            received: Mutex::new(None),
            bound_addr: Mutex::new(None),
            scope,
        })
    }

    fn bound_addr(&self) -> SocketAddr {
        self.bound_addr.lock().unwrap().expect("listener bound")
    }

    fn close_native(&self) {
        if let Some(mut control) = self.control.lock().unwrap().take() {
            control.close().unwrap();
        }
        let report = self.native.lock().unwrap().take_report();
        assert_eq!(report.main.confirmed_closed, 1);
        assert!(report.is_complete());
    }
}

impl ResourceAccess for LoopbackResources {
    fn carrier_buffer_budget(&self) -> Option<CarrierBufferBudget> {
        Some(self.buffers.clone())
    }

    fn packet_driver_metadata(&self) -> Result<PacketDriverMetadataView, ChannelError> {
        Ok(self.metadata.clone())
    }

    fn listen_metadata_datagram(
        &self,
        request: MetadataDatagramRequest,
    ) -> BoxFuture<'_, Result<GrantedMetadataListener, ChannelError>> {
        Box::pin(async move {
            let grant = self
                .native
                .lock()
                .unwrap()
                .bind(request.source)
                .map_err(|e| {
                    ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component).with_source(e)
                })?;
            *self.bound_addr.lock().unwrap() = Some(grant.rx.local_addr().unwrap());
            let mut holder = self.control.lock().unwrap();
            assert!(holder.is_none());
            *holder = Some(grant.control);
            let control = holder.as_mut().unwrap();
            let (issuer, claim) = control.claim_views(self.scope.clone()).unwrap();
            *self.issuer.lock().unwrap() = Some(issuer);
            let observation = control.take_observation().unwrap();
            Ok(GrantedMetadataListener {
                scope: self.scope.clone(),
                rx: grant.rx,
                tx: grant.tx,
                observation,
                users_claim: Some(claim),
            })
        })
    }

    fn confirm_metadata_users(
        &self,
        ordinal: usize,
        receipt: &MetadataUsersClosedReceipt,
        tasks: &TaskRegistrar,
    ) -> Result<(), ChannelError> {
        assert_eq!(ordinal, 0);
        assert!(self
            .issuer
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .validates_users(receipt, tasks));
        *self.received.lock().unwrap() = Some(receipt.clone());
        Ok(())
    }

    fn read_file(
        &self,
        path: PathBuf,
        max_bytes: usize,
    ) -> BoxFuture<'_, Result<Vec<u8>, ChannelError>> {
        Box::pin(async move {
            let bytes = tokio::fs::read(&path).await.map_err(|e| {
                ChannelError::new(Stage::Prepare, Reason::Io, Impact::Component).with_source(e)
            })?;
            if bytes.len() > max_bytes {
                return Err(ChannelError::new(
                    Stage::Prepare,
                    Reason::Capacity,
                    Impact::Component,
                ));
            }
            Ok(bytes)
        })
    }

    fn listen_tcp(
        &self,
        _: Destination,
    ) -> BoxFuture<'_, Result<ControlledTcpListener, ChannelError>> {
        Box::pin(async {
            Err(ChannelError::new(
                Stage::Prepare,
                Reason::Unsupported,
                Impact::Component,
            ))
        })
    }

    fn listen_datagram(
        &self,
        _: Destination,
    ) -> BoxFuture<'_, Result<GrantedDatagramListener, ChannelError>> {
        Box::pin(async {
            Err(ChannelError::new(
                Stage::Prepare,
                Reason::Unsupported,
                Impact::Component,
            ))
        })
    }

    fn open_device(&self, _: Arc<str>) -> BoxFuture<'_, Result<BoxPacketSession, ChannelError>> {
        Box::pin(async {
            Err(ChannelError::new(
                Stage::Prepare,
                Reason::Unsupported,
                Impact::Component,
            ))
        })
    }
}

struct CertFixture {
    _dir: tempfile::TempDir,
    cert_path: String,
    key_path: String,
    cert_pem: Vec<u8>,
}

fn generate_cert() -> CertFixture {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.signing_key.serialize_pem().into_bytes();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();
    CertFixture {
        _dir: dir,
        cert_path: cert_path.to_string_lossy().into_owned(),
        key_path: key_path.to_string_lossy().into_owned(),
        cert_pem,
    }
}

struct ServerHarness {
    addr: SocketAddr,
    cancel: CancellationToken,
    server_task: tokio::task::JoinHandle<()>,
    lifecycle: Box<dyn zero_platform_tokio::contract::lifecycle::DynResourceLifecycle>,
    scope: TaskScope,
    resources: Arc<LoopbackResources>,
    cert: CertFixture,
}

impl ServerHarness {
    async fn start(settings: MasqueInboundSettings, tokens: &[&str]) -> Self {
        let cert = generate_cert();
        let store = MasqueInboundProfileStore::default();
        let user_refs: Vec<MasqueInboundUserRef<'_>> = tokens
            .iter()
            .map(|t| MasqueInboundUserRef::new(t))
            .collect();
        let profile = MasqueInboundProfile::from_config_users(user_refs).unwrap();
        let tls_opts = zero_traits::ServerTlsOptions {
            one_time_loading: true,
            ..Default::default()
        };
        let bind = MasqueInboundBindPlan::new(&cert.cert_path, &cert.key_path, None)
            .with_tls_options(tls_opts)
            .with_settings(settings);
        let options = Arc::new(
            Options::new(
                "127.0.0.1:0".parse().unwrap(),
                bind,
                profile,
                store,
                "masque-in",
                b"test-masque-inbound",
            )
            .unwrap()
            .with_quic_limits(n(16), n(256))
            .unwrap(),
        );

        let spec = Factory.describe(&options);
        let limits = match &spec.resources[0] {
            zero_platform_tokio::contract::component::ResourceDeclaration::MetadataDatagram {
                limits,
                ..
            } => *limits,
            _ => panic!("expected MetadataDatagram declaration"),
        };

        let scope = TaskScope::new(tokio::runtime::Handle::current(), n(256));
        let tasks = scope.registrar();
        let resources = LoopbackResources::new(limits, tasks.scope_identity());
        let cancel = CancellationToken::new();

        let mut instance = Factory
            .build(
                options,
                BuildContext {
                    component: ComponentId(1),
                    generation: ResourceGeneration(1),
                    roles: Default::default(),
                    dependencies: Default::default(),
                    background_carrier: None,
                    resources: resources.clone(),
                    tasks: tasks.clone(),
                    cancel: cancel.clone(),
                },
            )
            .unwrap();

        instance
            .lifecycle
            .start(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();

        let addr = resources.bound_addr();
        let mut inbound = instance.roles.inbound.take().unwrap();
        let loop_cancel = cancel.clone();
        let loop_tasks = tasks.clone();

        let server_task = tokio::spawn(async move {
            let identities = Arc::new(TestIdentities(AtomicU64::new(0)));
            let mut conn_handles = Vec::new();
            while let Ok(Some(pending)) = inbound
                .next(AcceptContext {
                    deadline: None,
                    cancel: loop_cancel.clone(),
                })
                .await
            {
                let conn_cancel = loop_cancel.child_token();
                let conn_tasks = loop_tasks.clone();
                let conn_ids = identities.clone();
                let handle = tokio::spawn(async move {
                    let (peer_ready_tx, peer_ready_rx) = tokio::sync::oneshot::channel();
                    let carrier_cancel = conn_cancel.child_token();
                    let (task_id, witness) = conn_tasks
                        .spawn_tracked(TaskClass::Auxiliary, async move {
                            let _ = peer_ready_rx.await;
                            Ok(())
                        })
                        .unwrap();
                    let peer_scope = AcceptedPeerScope::for_carrier(
                        &conn_tasks.downgrade(),
                        task_id,
                        witness,
                        carrier_cancel.clone(),
                        n(128),
                        64,
                        addr,
                    )
                    .unwrap();
                    let caller = peer_scope.tasks().caller().unwrap();
                    let hctx = HandshakeContext {
                        accepted: Some(caller),
                        connection: None,
                        inbound: RoleInstanceId {
                            component: ComponentId(1),
                            role: RoleId::Inbound(InboundId(1)),
                            generation: ResourceGeneration(1),
                        },
                        identities: conn_ids.clone(),
                        deadline: Instant::now() + Duration::from_secs(5),
                        cancel: carrier_cancel.clone(),
                    };
                    let Ok(AcceptedRequest::Multiplex(mut mux)) = pending.complete(hctx).await
                    else {
                        carrier_cancel.cancel();
                        let _ = peer_ready_tx.send(());
                        return;
                    };
                    let mut req_handles = Vec::new();
                    while let Ok(Some(req)) = mux
                        .next(AcceptContext {
                            deadline: None,
                            cancel: carrier_cancel.clone(),
                        })
                        .await
                    {
                        let req_cancel = carrier_cancel.child_token();
                        let req_ids = conn_ids.clone();
                        req_handles.push(tokio::spawn(async move {
                            let rctx = HandshakeContext {
                                accepted: None,
                                connection: None,
                                inbound: RoleInstanceId {
                                    component: ComponentId(1),
                                    role: RoleId::Inbound(InboundId(1)),
                                    generation: ResourceGeneration(1),
                                },
                                identities: req_ids,
                                deadline: Instant::now() + Duration::from_secs(5),
                                cancel: req_cancel,
                            };
                            match req.complete(rctx).await {
                                Ok(AcceptedRequest::Stream(accepted)) => {
                                    if let Ok(Some(mut stream)) =
                                        accepted.respond(ReplyOutcome::LocalChannelReady).await
                                    {
                                        let mut buf = vec![0u8; 16384];
                                        while let Ok(n) = stream.read(&mut buf).await {
                                            if n == 0 {
                                                break;
                                            }
                                            if stream.write_all(&buf[..n]).await.is_err() {
                                                break;
                                            }
                                        }
                                        let _ = stream.shutdown().await;
                                    }
                                }
                                Ok(AcceptedRequest::Datagram(accepted)) => {
                                    if let Ok(Some(session)) =
                                        accepted.respond(ReplyOutcome::LocalChannelReady).await
                                    {
                                        let mut tx = session.io.tx;
                                        let mut rx = session.io.rx;
                                        let mut control = session.io.control;
                                        while let Ok(Some(event)) = recv(rx.as_mut()).await {
                                            if let InboundDatagramEvent::Packet {
                                                dispatch, ..
                                            } = event
                                            {
                                                let resp = InboundDatagramResponse {
                                                    source: Destination::new(
                                                        dispatch.target().clone(),
                                                        dispatch.port(),
                                                    ),
                                                    client_session_id: dispatch.client_session_id(),
                                                    payload: dispatch.payload(),
                                                };
                                                let _ = std::future::poll_fn(|cx| {
                                                    tx.as_mut().poll_send(cx, &resp)
                                                })
                                                .await;
                                            }
                                        }
                                        drop(tx);
                                        drop(rx);
                                        let _ = control
                                            .wait_closed(Instant::now() + Duration::from_secs(2))
                                            .await;
                                    }
                                }
                                _ => {}
                            }
                        }));
                    }
                    drop(mux);
                    for h in req_handles {
                        let _ = h.await;
                    }
                    carrier_cancel.cancel();
                    let _ = peer_ready_tx.send(());
                });
                conn_handles.push(handle);
            }
            for h in conn_handles {
                let _ = h.await;
            }
        });

        Self {
            addr,
            cancel,
            server_task,
            lifecycle: instance.lifecycle,
            scope,
            resources,
            cert,
        }
    }

    async fn shutdown(mut self) -> usize {
        self.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), self.server_task).await;
        self.scope.begin_shutdown();
        let (closed, exited) = tokio::join!(
            self.lifecycle
                .shutdown(Instant::now() + Duration::from_secs(3)),
            async {
                let mut count = 0usize;
                while let Some(exit) = self.scope.next_exit().await {
                    assert!(
                        exit.result.is_ok(),
                        "unexpected server task failure: {:?}",
                        exit.result
                    );
                    count += 1;
                }
                count
            }
        );
        assert!(closed.unwrap().is_complete());
        assert!(self.resources.received.lock().unwrap().is_some());
        self.resources.close_native();
        exited
    }
}

struct ClientEndpoint {
    handle: OwnedEndpointHandle,
    owner: OwnedEndpointOwner,
    receiver: zero_transport::quic::owned::DriverExitReceiver,
    scope: TaskScope,
}

impl ClientEndpoint {
    async fn start(profile: &Profile, ca_pem: Option<&[u8]>) -> Self {
        let client_cfg = build_client_config(profile, ca_pem).unwrap();
        let scope = TaskScope::new(tokio::runtime::Handle::current(), n(32));
        let tasks = scope.registrar();
        let limits = MetadataLimits {
            main_sockets: n(1),
            probe_sockets: n(2),
            probe_attempts_per_initialization: n(8),
            concurrent_send_calls: n(2),
            write_pollers: n(32),
        };
        let mut owner_meta = MetadataOwner::new(limits).unwrap();
        let grant = owner_meta.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let native = MetadataSocketOwner::new(owner_meta, grant).unwrap();
        let (mut owner, receiver) = OwnedEndpointOwner::new(
            native,
            tasks,
            OwnedEndpointLimits {
                drivers: n(4),
                users: n(256),
            },
        );
        let handle = owner
            .start(Default::default(), None, Some(client_cfg))
            .unwrap();
        Self {
            handle,
            owner,
            receiver,
            scope,
        }
    }

    async fn connect(&self, server_addr: SocketAddr, server_name: &str) -> OwnedConnection {
        self.handle.connect(server_addr, server_name).await.unwrap()
    }

    fn registrar(&self) -> TaskRegistrar {
        self.scope.registrar()
    }

    async fn shutdown(mut self) {
        self.owner.begin_shutdown();
        self.scope.begin_shutdown();
        let (report, _) = tokio::join!(
            async {
                let ids = self.owner.driver_tasks();
                for id in ids {
                    let delivery = self
                        .receiver
                        .receive(id, Instant::now() + Duration::from_secs(3))
                        .await
                        .unwrap();
                    self.receiver.release_body(&delivery).unwrap();
                }
                self.owner
                    .shutdown(Instant::now() + Duration::from_secs(3))
                    .await
                    .unwrap()
            },
            async {
                while let Some(exit) = self.scope.next_exit().await {
                    assert!(exit.result.is_ok(), "client task failed: {:?}", exit.result);
                }
            }
        );
        assert!(report.is_complete());
    }
}

fn test_binding() -> UpstreamBinding {
    UpstreamBinding {
        dial: Default::default(),
        prefix: Vec::new(),
        network_generation: NetworkGeneration(1),
    }
}

fn make_profile(addr: SocketAddr, mode: MasqueMode, token: Option<&str>, ca_path: &str) -> Profile {
    let mut opts = MasqueOutboundOptionsRef::new();
    opts.mode = mode;
    opts.auth_token = token;
    opts.server_name = Some("localhost");
    Profile::new(
        "masque-out",
        "127.0.0.1",
        addr.port(),
        opts,
        test_binding(),
        hash_identity(b"test-masque-out"),
    )
    .unwrap()
    .with_ca_cert_path(Some(ca_path))
}

async fn connect_session(
    client: &ClientEndpoint,
    addr: SocketAddr,
    profile: &Profile,
) -> Result<Arc<MasqueSession>, ChannelError> {
    let conn = client.connect(addr, "localhost").await;
    let mut pending = MasquePendingSession::prepare(conn, profile, n(64));
    pending.authenticate(profile, &client.registrar()).await?;
    let (session, _witness) = pending.finalize(None, None);
    Ok(session)
}

#[tokio::test]
async fn connect_udp_echo_capsule_fallback_and_auth_rejection() {
    let server = ServerHarness::start(
        MasqueInboundSettings::default().with_mode(MasqueMode::ConnectUdp),
        &[TEST_TOKEN],
    )
    .await;

    let profile = make_profile(
        server.addr,
        MasqueMode::ConnectUdp,
        Some(TEST_TOKEN),
        &server.cert.cert_path,
    );
    let client = ClientEndpoint::start(&profile, Some(&server.cert.cert_pem)).await;
    let session = connect_session(&client, server.addr, &profile)
        .await
        .expect("authenticated connect-udp session");

    // 1. Fixed target small datagram + oversized capsule-fallback datagram
    let target = Destination::new(Address::Ipv4([198, 51, 100, 10]), 5353);
    let channel = session
        .open_udp(DatagramTargets::Fixed(target.clone()))
        .await
        .expect("open fixed connect-udp");

    let small_payload = b"masque-udp-small-hello";
    channel
        .send(&target.address, target.port, small_payload)
        .await
        .expect("send small udp");
    let (addr, port, echoed) = tokio::time::timeout(Duration::from_secs(3), channel.receive())
        .await
        .expect("small udp echo timeout")
        .expect("small udp echo");
    assert_eq!(addr, target.address);
    assert_eq!(port, target.port);
    assert_eq!(echoed, small_payload);

    // Oversized payload (> max_datagram_size) automatically uses RFC 9297 DATAGRAM capsules!
    let large_payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    channel
        .send(&target.address, target.port, &large_payload)
        .await
        .expect("send oversized udp via capsule fallback");
    let (addr, port, echoed_large) =
        tokio::time::timeout(Duration::from_secs(3), channel.receive())
            .await
            .expect("large udp echo timeout")
            .expect("large udp echo");
    assert_eq!(addr, target.address);
    assert_eq!(port, target.port);
    assert_eq!(echoed_large, large_payload);

    let report = channel
        .retire_async(Instant::now() + Duration::from_secs(2))
        .await;
    assert!(report.is_complete());

    // 2. Dynamic multi-target channel (two targets multiplexed over separate CONNECT-UDP streams)
    let multi = session
        .open_udp(DatagramTargets::Multiple)
        .await
        .expect("open multiple connect-udp");
    let target_a = Address::Ipv4([198, 51, 100, 20]);
    let target_b = Address::Domain("echo.example.test".into());
    multi.send(&target_a, 10001, b"pkt-a").await.unwrap();
    let (ra, pa, da) = tokio::time::timeout(Duration::from_secs(3), multi.receive())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (ra, pa, da.as_slice()),
        (target_a, 10001, b"pkt-a".as_slice())
    );

    multi.send(&target_b, 10002, b"pkt-b").await.unwrap();
    let (rb, pb, db) = tokio::time::timeout(Duration::from_secs(3), multi.receive())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (rb, pb, db.as_slice()),
        (target_b, 10002, b"pkt-b".as_slice())
    );
    let _ = multi
        .retire_async(Instant::now() + Duration::from_secs(2))
        .await;

    // 3. Invalid Bearer token must be rejected with HTTP 401
    let bad_profile = make_profile(
        server.addr,
        MasqueMode::ConnectUdp,
        Some("wrong-token"),
        &server.cert.cert_path,
    );
    let bad_session = connect_session(&client, server.addr, &bad_profile)
        .await
        .expect("H3 control handshake succeeds before per-stream auth check");
    let bad_open = bad_session
        .open_udp(DatagramTargets::Fixed(target.clone()))
        .await;
    assert!(bad_open.is_err(), "invalid bearer token must be rejected");

    bad_session.stop();
    session.stop();
    drop(bad_session);
    drop(session);

    client.shutdown().await;
    let exited = server.shutdown().await;
    assert!(exited > 0);
}

#[tokio::test]
async fn connect_ip_assign_routes_tcp_and_udp_echo_via_zero_stack() {
    let server = ServerHarness::start(
        MasqueInboundSettings::default().with_mode(MasqueMode::ConnectIp),
        &[TEST_TOKEN],
    )
    .await;

    let profile = make_profile(
        server.addr,
        MasqueMode::ConnectIp,
        Some(TEST_TOKEN),
        &server.cert.cert_path,
    );
    let client = ClientEndpoint::start(&profile, Some(&server.cert.cert_pem)).await;
    let session = connect_session(&client, server.addr, &profile)
        .await
        .expect("connect-ip session negotiated");

    // Verify RFC 9484 ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT
    let assigned = session.assigned_addresses();
    assert!(
        assigned.iter().any(|a| a.ip.is_ipv4()),
        "expected assigned IPv4 address from pool: {assigned:?}"
    );
    assert!(
        assigned.iter().any(|a| a.ip.is_ipv6()),
        "expected assigned IPv6 address from pool: {assigned:?}"
    );
    let routes = session.advertised_routes();
    assert!(
        !routes.is_empty(),
        "expected advertised default routes from server"
    );

    // 1. TCP echo over CONNECT-IP (ClientTcpStack <-> UserTcpStack)
    let tcp_dest = Destination::new(Address::Ipv4([198, 51, 100, 42]), 8080);
    let mut tcp_stream = session
        .open_tcp_stream(&tcp_dest, None, None)
        .await
        .expect("open tcp stream over connect-ip");
    let tcp_payload: Vec<u8> = (0..8192).map(|i| (i % 253) as u8).collect();
    tcp_stream.write_all(&tcp_payload).await.unwrap();
    let mut tcp_echo = vec![0u8; tcp_payload.len()];
    tokio::time::timeout(Duration::from_secs(5), tcp_stream.read_exact(&mut tcp_echo))
        .await
        .expect("connect-ip tcp echo timeout")
        .expect("connect-ip tcp read_exact");
    assert_eq!(tcp_echo, tcp_payload);
    let _ = tcp_stream.shutdown().await;
    drop(tcp_stream);

    // 2. UDP echo over CONNECT-IP (ClientUdpStack <-> UserUdpStack)
    let udp_channel = session
        .open_udp(DatagramTargets::Multiple)
        .await
        .expect("open connect-ip udp channel");
    let udp_dst = Address::Ipv4([198, 51, 100, 99]);
    let udp_msg = b"connect-ip-udp-echo-payload";
    udp_channel.send(&udp_dst, 9090, udp_msg).await.unwrap();
    let (src_addr, src_port, resp) =
        tokio::time::timeout(Duration::from_secs(5), udp_channel.receive())
            .await
            .expect("connect-ip udp echo timeout")
            .expect("connect-ip udp recv");
    assert_eq!(src_addr, udp_dst);
    assert_eq!(src_port, 9090);
    assert_eq!(resp, udp_msg);

    let report = udp_channel
        .retire_async(Instant::now() + Duration::from_secs(2))
        .await;
    assert!(report.is_complete());

    // 3. Invalid Bearer token rejected on CONNECT-IP handshake (401)
    let bad_profile = make_profile(
        server.addr,
        MasqueMode::ConnectIp,
        Some("bad-token"),
        &server.cert.cert_path,
    );
    let bad_res = connect_session(&client, server.addr, &bad_profile).await;
    assert!(
        bad_res.is_err(),
        "connect-ip must reject invalid bearer token"
    );

    session.stop();
    drop(session);

    client.shutdown().await;
    let exited = server.shutdown().await;
    assert!(exited > 0);
}

#[tokio::test]
async fn dual_mode_tcp_and_udp_and_cold_credential_staging() {
    // Verify dropping unbuilt Options never mutates live store.
    let cert = generate_cert();
    let store = MasqueInboundProfileStore::default();
    let live = store
        .replace("dual-in", &[MasqueInboundUserRef::new(TEST_TOKEN)])
        .unwrap();
    assert_eq!(live.user_count(), 1);
    {
        let candidate_profile = MasqueInboundProfile::from_config_users([
            MasqueInboundUserRef::new("staged-only-token-1"),
            MasqueInboundUserRef::new("staged-only-token-2"),
        ])
        .unwrap();
        let bind = MasqueInboundBindPlan::new(&cert.cert_path, &cert.key_path, None);
        let _dropped = Options::new(
            "127.0.0.1:0".parse().unwrap(),
            bind,
            candidate_profile,
            store.clone(),
            "dual-in",
            b"dropped-candidate",
        )
        .unwrap();
    }
    assert_eq!(live.user_count(), 1);
    assert!(live
        .authenticate_authorization(Some(&format!("Bearer {TEST_TOKEN}")), false)
        .is_ok());

    // Dual mode: TCP via CONNECT-IP + UDP via CONNECT-UDP on the exact same QUIC session
    let server = ServerHarness::start(
        MasqueInboundSettings::default().with_mode(MasqueMode::Both),
        &[TEST_TOKEN],
    )
    .await;
    let profile = make_profile(
        server.addr,
        MasqueMode::Both,
        Some(TEST_TOKEN),
        &server.cert.cert_path,
    );
    let client = ClientEndpoint::start(&profile, Some(&server.cert.cert_pem)).await;
    let session = connect_session(&client, server.addr, &profile)
        .await
        .expect("dual-mode session");

    let tcp_dest = Destination::new(Address::Ipv4([203, 0, 113, 5]), 443);
    let mut tcp = session
        .open_tcp_stream(&tcp_dest, None, None)
        .await
        .unwrap();
    tcp.write_all(b"dual-tcp").await.unwrap();
    let mut tcp_buf = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut tcp_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&tcp_buf, b"dual-tcp");

    let udp_dest = Destination::new(Address::Ipv4([203, 0, 113, 6]), 53);
    let udp = session
        .open_udp(DatagramTargets::Fixed(udp_dest.clone()))
        .await
        .unwrap();
    udp.send(&udp_dest.address, udp_dest.port, b"dual-udp")
        .await
        .unwrap();
    let (_, _, udp_buf) = tokio::time::timeout(Duration::from_secs(3), udp.receive())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(udp_buf, b"dual-udp");

    drop(tcp);
    let _ = udp
        .retire_async(Instant::now() + Duration::from_secs(2))
        .await;
    session.stop();
    drop(session);

    client.shutdown().await;
    let _ = server.shutdown().await;
}

#[tokio::test]
async fn server_shutdown_marks_masque_session_not_ready() {
    let server = ServerHarness::start(
        MasqueInboundSettings::default().with_mode(MasqueMode::Both),
        &[TEST_TOKEN],
    )
    .await;
    let profile = make_profile(
        server.addr,
        MasqueMode::Both,
        Some(TEST_TOKEN),
        &server.cert.cert_path,
    );
    let client = ClientEndpoint::start(&profile, Some(&server.cert.cert_pem)).await;
    let session = connect_session(&client, server.addr, &profile)
        .await
        .expect("masque dual session");
    assert!(session.is_ready());

    let tcp_dest = Destination::new(Address::Ipv4([203, 0, 113, 9]), 443);
    let mut tcp = session
        .open_tcp_stream(&tcp_dest, None, None)
        .await
        .unwrap();
    tcp.write_all(b"masque-ok").await.unwrap();
    let mut buf = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"masque-ok");
    drop(tcp);

    // Server shuts down: MASQUE driver closes shared state & QUIC connection so is_ready() flips false.
    let _ = server.shutdown().await;

    let deadline = Instant::now() + Duration::from_secs(3);
    while session.is_ready() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !session.is_ready(),
        "MASQUE session must transition to !is_ready() after server disconnect"
    );

    session.stop();
    drop(session);
    client.shutdown().await;
}
