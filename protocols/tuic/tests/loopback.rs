//! Real QUIC loopback integration tests exercising TUIC v5 inbound
//! (`component::Factory`) and outbound (`TuicPendingSession` / `TuicSession`
//! + raw QUIC peer).

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use tuic::component::{Factory, Options};
use tuic::inbound::{
    TuicInboundBindPlan, TuicInboundProfile, TuicInboundProfileStore, TuicInboundSettings,
    TuicInboundUserRef,
};
use tuic::outbound::{
    hash_identity, Profile, TuicOutboundOptionsRef, TuicPendingSession, TuicSession,
};
use tuic::quic_config::build_client_config;
use tuic::validation::{parse_uuid, CongestionControl, UdpRelayMode};
use tuic::wire::{encode_authenticate, encode_connect, WireAddress};
use zero_core::component::{
    ComponentId, InboundId, NetworkGeneration, ResourceGeneration, RoleId, RoleInstanceId,
    SessionId,
};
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

const TEST_UUID: &str = "01234567-89ab-cdef-0123-456789abcdef";
const TEST_PASS: &str = "tuic-v5-secret-password";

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
        _: zero_core::request::Destination,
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
        _: zero_core::request::Destination,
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
    assoc_eof_rx: tokio::sync::mpsc::UnboundedReceiver<u16>,
    _cert: CertFixture,
}

impl ServerHarness {
    async fn start(settings: TuicInboundSettings) -> Self {
        let cert = generate_cert();
        let store = TuicInboundProfileStore::default();
        let profile =
            TuicInboundProfile::from_config_users([TuicInboundUserRef::new(TEST_UUID, TEST_PASS)])
                .unwrap();
        let tls_opts = zero_traits::ServerTlsOptions {
            one_time_loading: true,
            ..Default::default()
        };
        let bind = TuicInboundBindPlan::new(&cert.cert_path, &cert.key_path, None)
            .with_tls_options(tls_opts)
            .with_settings(settings);
        let options = Arc::new(
            Options::new(
                "127.0.0.1:0".parse().unwrap(),
                bind,
                profile,
                store,
                "tuic-in",
                b"test-tuic-inbound",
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
        let (assoc_eof_tx, assoc_eof_rx) = tokio::sync::mpsc::unbounded_channel();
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
                let eof_tx = assoc_eof_tx.clone();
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
                        let req_eof_tx = eof_tx.clone();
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
                                        let mut last_assoc: Option<u16> = None;
                                        while let Ok(Some(event)) = recv(rx.as_mut()).await {
                                            if let InboundDatagramEvent::Packet {
                                                dispatch, ..
                                            } = event
                                            {
                                                let assoc_id = dispatch
                                                    .client_session_id()
                                                    .map(|id| id as u16);
                                                last_assoc = assoc_id;
                                                let resp = InboundDatagramResponse {
                                                    source: zero_core::request::Destination::new(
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
                                        if let Some(assoc_id) = last_assoc {
                                            let _ = req_eof_tx.send(assoc_id);
                                        }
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
            assoc_eof_rx,
            _cert: cert,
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
                        "unexpected task failure: {:?}",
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
        prefix: Vec::new(),
        dial: Default::default(),
        network_generation: NetworkGeneration(1),
    }
}

fn make_profile(addr: SocketAddr, mode: UdpRelayMode, cert_path: Option<&str>) -> Profile {
    let mut opts = TuicOutboundOptionsRef::new(TEST_UUID, TEST_PASS);
    opts.udp_relay_mode = mode;
    opts.congestion_control = CongestionControl::Bbr;
    opts.server_name = Some("localhost");
    opts.insecure = cert_path.is_none();
    let profile = Profile::new(
        "tuic-out",
        "127.0.0.1",
        addr.port(),
        opts,
        test_binding(),
        hash_identity(b"test-tuic-out"),
    )
    .unwrap();
    profile.with_ca_cert_path(cert_path)
}

async fn open_session(
    endpoint: &ClientEndpoint,
    addr: SocketAddr,
    profile: &Profile,
) -> (
    Arc<TuicSession>,
    zero_platform_tokio::contract::scope::TaskJoinWitness,
) {
    let conn = endpoint.connect(addr, profile.server_name()).await;
    let mut pending = TuicPendingSession::prepare(conn, profile, n(64), n(4 * 1024 * 1024));
    pending
        .authenticate(profile, &endpoint.registrar())
        .await
        .unwrap();
    let (session, witness) = pending.finalize(None, None);
    (session, witness.expect("driver witness"))
}

#[test]
fn cold_staging_does_not_publish_until_build() {
    let cert = generate_cert();
    let store = TuicInboundProfileStore::default();
    let initial =
        TuicInboundProfile::from_config_users([TuicInboundUserRef::new(TEST_UUID, "initial")])
            .unwrap();
    let live = store
        .replace("tuic-in", &[TuicInboundUserRef::new(TEST_UUID, "initial")])
        .unwrap();
    assert_eq!(live.user_count(), 1);
    drop(initial);

    let candidate = TuicInboundProfile::from_config_users([
        TuicInboundUserRef::new(TEST_UUID, "updated"),
        TuicInboundUserRef::new("ffffffff-ffff-ffff-ffff-ffffffffffff", "second"),
    ])
    .unwrap();
    let bind = TuicInboundBindPlan::new(&cert.cert_path, &cert.key_path, None);
    let options = Options::new(
        "127.0.0.1:0".parse().unwrap(),
        bind,
        candidate,
        store.clone(),
        "tuic-in",
        b"cold-staging-test",
    )
    .unwrap();
    // Dropping options before build() must NEVER mutate the live store.
    drop(options);
    assert_eq!(live.user_count(), 1);
}

#[tokio::test]
async fn loopback_tcp_connect_small_and_large_stream() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let server = ServerHarness::start(TuicInboundSettings::default()).await;
        let profile = make_profile(
            server.addr,
            UdpRelayMode::Native,
            Some(&server._cert.cert_path),
        );
        let client = ClientEndpoint::start(&profile, Some(&server._cert.cert_pem)).await;
        let (session, witness) = open_session(&client, server.addr, &profile).await;

        // Small echo stream.
        let dest = zero_core::request::Destination::new(Address::Domain("echo.test".into()), 443);
        let mut s1 = session.open_stream(&dest, None, None).await.unwrap();
        s1.write_all(b"hello tuic v5").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut out = Vec::new();
        s1.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello tuic v5");
        drop(s1);

        // Large >128 KiB stream (200 KiB).
        let big: Vec<u8> = (0..204_800).map(|i| (i % 251) as u8).collect();
        let s2 = session.open_stream(&dest, None, None).await.unwrap();
        let expected = big.clone();
        let (mut rd, mut wr) = tokio::io::split(s2);
        let (written, received) = tokio::join!(
            async {
                let mut total = 0;
                for chunk in big.chunks(16384) {
                    wr.write_all(chunk).await.unwrap();
                    total += chunk.len();
                }
                wr.shutdown().await.unwrap();
                total
            },
            async {
                let mut buf = Vec::with_capacity(expected.len());
                rd.read_to_end(&mut buf).await.unwrap();
                buf
            }
        );
        assert_eq!(written, expected.len());
        assert_eq!(received, expected);
        drop((rd, wr));

        session.stop();
        drop(session);
        let _ = witness;
        client.shutdown().await;
        let exited = server.shutdown().await;
        assert!(exited >= 1, "server tasks exited cleanly");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loopback_udp_native_mode_echo_and_dissociate() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut server = ServerHarness::start(TuicInboundSettings::default()).await;
        let profile = make_profile(server.addr, UdpRelayMode::Native, None);
        let client = ClientEndpoint::start(&profile, None).await;
        let (session, _witness) = open_session(&client, server.addr, &profile).await;

        let channel = session.open_udp().unwrap();
        let assoc_id = channel.assoc_id();

        // Small native UDP packet.
        let target = Address::Ipv4([198, 51, 100, 10]);
        channel.send(&target, 53, b"ping-native").await.unwrap();
        let (addr, port, payload) = channel.receive().await.unwrap();
        assert_eq!(addr, target);
        assert_eq!(port, 53);
        assert_eq!(payload, b"ping-native");

        // Multi-fragment native UDP packet (> QUIC datagram MTU: 3000 bytes).
        let big: Vec<u8> = (0..3000).map(|i| ((i * 7) % 256) as u8).collect();
        channel.send(&target, 5353, &big).await.unwrap();
        let (addr, port, payload) = channel.receive().await.unwrap();
        assert_eq!(addr, target);
        assert_eq!(port, 5353);
        assert_eq!(payload, big);

        // Explicit Dissociate closes the server-side association cleanly while
        // keeping the QUIC connection healthy.
        let report = channel
            .retire_async(Instant::now() + Duration::from_secs(2))
            .await;
        assert!(report.is_complete());
        let closed_assoc = tokio::time::timeout(Duration::from_secs(3), server.assoc_eof_rx.recv())
            .await
            .unwrap()
            .expect("server observed Dissociate EOF");
        assert_eq!(closed_assoc, assoc_id);
        assert!(
            session.is_ready(),
            "QUIC connection remains open after Dissociate"
        );

        session.stop();
        drop(session);
        client.shutdown().await;
        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loopback_udp_quic_mode_large_multifragment_and_dissociate() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut server = ServerHarness::start(TuicInboundSettings::default()).await;
        let profile = make_profile(server.addr, UdpRelayMode::Quic, None);
        let client = ClientEndpoint::start(&profile, None).await;
        let (session, _witness) = open_session(&client, server.addr, &profile).await;

        let channel = session.open_udp().unwrap();
        let assoc_id = channel.assoc_id();
        let target = Address::Domain("udp-quic.example".into());

        // >4 KiB UDP payload (8 KiB) in quic uni-stream mode.
        let payload_8k: Vec<u8> = (0..8192).map(|i| ((i * 13) % 256) as u8).collect();
        channel.send(&target, 443, &payload_8k).await.unwrap();
        let (addr, port, recv_8k) = channel.receive().await.unwrap();
        assert_eq!(addr, target);
        assert_eq!(port, 443);
        assert_eq!(recv_8k, payload_8k);

        // Max-size multi-fragment UDP payload in quic mode (65530B + domain header > 65535 => 2 uni streams).
        let payload_big: Vec<u8> = (0..65530).map(|i| ((i * 17) % 256) as u8).collect();
        channel.send(&target, 8443, &payload_big).await.unwrap();
        let (addr, port, recv_big) = channel.receive().await.unwrap();
        assert_eq!(addr, target);
        assert_eq!(port, 8443);
        assert_eq!(recv_big, payload_big);

        let report = channel
            .retire_async(Instant::now() + Duration::from_secs(2))
            .await;
        assert!(report.is_complete());
        let closed_assoc = tokio::time::timeout(Duration::from_secs(3), server.assoc_eof_rx.recv())
            .await
            .unwrap()
            .expect("server observed Dissociate EOF");
        assert_eq!(closed_assoc, assoc_id);

        session.stop();
        drop(session);
        client.shutdown().await;
        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loopback_auth_failure_closes_connection_with_code_zero() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let server = ServerHarness::start(TuicInboundSettings::default()).await;

        for (uuid, pass) in [
            (TEST_UUID, "wrong-password"),
            ("ffffffff-ffff-ffff-ffff-ffffffffffff", TEST_PASS),
        ] {
            let mut opts = TuicOutboundOptionsRef::new(uuid, pass);
            opts.server_name = Some("localhost");
            opts.insecure = true;
            let profile = Profile::new(
                "bad-auth",
                "127.0.0.1",
                server.addr.port(),
                opts,
                test_binding(),
                hash_identity(b"bad-auth"),
            )
            .unwrap();
            let client = ClientEndpoint::start(&profile, None).await;
            let conn = client.connect(server.addr, "localhost").await;

            let uuid_bytes = parse_uuid(uuid).unwrap();
            let mut token = [0u8; 32];
            conn.export_keying_material(&mut token, &uuid_bytes, pass.as_bytes())
                .unwrap();
            let mut uni = conn.open_uni().await.unwrap();
            uni.write_all(&encode_authenticate(uuid_bytes, token))
                .await
                .unwrap();
            uni.finish().unwrap();
            drop(uni);

            let reason = tokio::time::timeout(Duration::from_secs(3), conn.closed())
                .await
                .unwrap()
                .unwrap();
            match reason {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    assert_eq!(close.error_code, quinn::VarInt::from_u32(0));
                    assert!(close.reason.is_empty());
                }
                other => panic!("expected ApplicationClosed(0, []), got {other:?}"),
            }
            drop(conn);
            client.shutdown().await;
        }

        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loopback_pre_auth_connect_succeeds_after_authenticate_arrives() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let server = ServerHarness::start(TuicInboundSettings::default()).await;
        let profile = make_profile(server.addr, UdpRelayMode::Native, None);
        let client = ClientEndpoint::start(&profile, None).await;
        let conn = client.connect(server.addr, "localhost").await;

        // Send Connect + payload BEFORE sending Authenticate!
        let (mut bi_tx, mut bi_rx) = conn.open_bi().await.unwrap();
        let connect_hdr = encode_connect(&WireAddress::Domain("pre-auth.test".into(), 80)).unwrap();
        bi_tx.write_all(&connect_hdr).await.unwrap();
        bi_tx.write_all(b"pre-auth-payload").await.unwrap();
        bi_tx.finish().unwrap();

        // Give the server time to accept and pause the pre-auth Connect stream.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Now send Authenticate on a uni stream.
        let uuid_bytes = parse_uuid(TEST_UUID).unwrap();
        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &uuid_bytes, TEST_PASS.as_bytes())
            .unwrap();
        let mut uni = conn.open_uni().await.unwrap();
        uni.write_all(&encode_authenticate(uuid_bytes, token))
            .await
            .unwrap();
        uni.finish().unwrap();
        drop(uni);

        // The paused Connect stream must now complete and echo our payload.
        let mut echoed = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), bi_rx.read_to_end(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, b"pre-auth-payload");

        drop((bi_tx, bi_rx));
        conn.close(quinn::VarInt::from_u32(0), b"");
        drop(conn);
        client.shutdown().await;
        server.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn loopback_true_zero_rtt_tcp_connect_and_echo() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let server =
            ServerHarness::start(TuicInboundSettings::default().with_zero_rtt_handshake(true))
                .await;

        let mut opts = TuicOutboundOptionsRef::new(TEST_UUID, TEST_PASS);
        opts.udp_relay_mode = UdpRelayMode::Native;
        opts.congestion_control = CongestionControl::Bbr;
        opts.server_name = Some("localhost");
        opts.zero_rtt_handshake = true;
        opts.insecure = false;
        let profile = Profile::new(
            "tuic-out-0rtt",
            "127.0.0.1",
            server.addr.port(),
            opts,
            test_binding(),
            hash_identity(b"test-tuic-out-0rtt"),
        )
        .unwrap()
        .with_ca_cert_path(Some(&server._cert.cert_path));

        let client = ClientEndpoint::start(&profile, Some(&server._cert.cert_pem)).await;
        let dest =
            zero_core::request::Destination::new(Address::Domain("zero-rtt.test".into()), 443);

        // 1st connection: no cached session ticket yet -> falls back cleanly to 1-RTT
        // and receives TLS 1.3 NewSessionTicket(s) with max_early_data_size = u32::MAX.
        let (conn1, z1) = client
            .handle
            .connect_0rtt(server.addr, profile.server_name())
            .await
            .unwrap();
        assert!(z1.is_none(), "1st connection without ticket must use 1-RTT");
        let mut pending1 = TuicPendingSession::prepare_with_zero_rtt(
            conn1,
            z1,
            &profile,
            n(64),
            n(4 * 1024 * 1024),
        );
        pending1
            .authenticate(&profile, &client.registrar())
            .await
            .unwrap();
        let (session1, _witness1) = pending1.finalize(None, None);
        assert_eq!(session1.wait_zero_rtt_accepted().await, None);

        let mut s1 = session1.open_stream(&dest, None, None).await.unwrap();
        s1.write_all(b"first-1rtt-echo").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut out1 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s1.read_to_end(&mut out1))
            .await
            .expect("s1 read_to_end timed out")
            .unwrap();
        assert_eq!(out1, b"first-1rtt-echo");
        drop(s1);

        // Allow post-handshake NewSessionTicket delivery to populate ClientSessionStore.
        tokio::time::sleep(Duration::from_millis(50)).await;
        session1.stop();
        drop(session1);

        // 2nd connection on the same ClientConfig: true 0-RTT via into_0rtt() -> Ok.
        let (conn2, z2) = tokio::time::timeout(
            Duration::from_secs(3),
            client
                .handle
                .connect_0rtt(server.addr, profile.server_name()),
        )
        .await
        .expect("connect_0rtt 2 timed out")
        .unwrap();
        assert!(
            z2.is_some(),
            "2nd connection with cached ticket must establish via true 0-RTT"
        );
        let mut pending2 = TuicPendingSession::prepare_with_zero_rtt(
            conn2,
            z2,
            &profile,
            n(64),
            n(4 * 1024 * 1024),
        );
        // Returns immediately in 0-RTT while Authenticate runs in the driver after 1-RTT.
        tokio::time::timeout(
            Duration::from_secs(3),
            pending2.authenticate(&profile, &client.registrar()),
        )
        .await
        .expect("authenticate 2 timed out")
        .unwrap();
        let (session2, _witness2) = pending2.finalize(None, None);

        // Send Connect + TCP payload immediately in 0-RTT!
        let mut s2 = tokio::time::timeout(
            Duration::from_secs(3),
            session2.open_stream(&dest, None, None),
        )
        .await
        .expect("s2 open_stream timed out")
        .unwrap();
        s2.write_all(b"hello-true-0rtt-payload").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut out2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s2.read_to_end(&mut out2))
            .await
            .expect("s2 read_to_end timed out")
            .unwrap();
        assert_eq!(out2, b"hello-true-0rtt-payload");
        drop(s2);

        // Verify the server genuinely accepted 0-RTT early data.
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), session2.wait_zero_rtt_accepted())
                .await
                .expect("wait_zero_rtt_accepted timed out"),
            Some(true),
            "server must accept 0-RTT early data"
        );

        // Subsequent post-1-RTT stream on the same session also works cleanly.
        let mut s3 = session2.open_stream(&dest, None, None).await.unwrap();
        s3.write_all(b"post-0rtt-stream").await.unwrap();
        s3.shutdown().await.unwrap();
        let mut out3 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s3.read_to_end(&mut out3))
            .await
            .expect("s3 read_to_end timed out")
            .unwrap();
        assert_eq!(out3, b"post-0rtt-stream");
        drop(s3);

        session2.stop();
        drop(session2);
        tokio::time::timeout(Duration::from_secs(5), client.shutdown())
            .await
            .expect("client shutdown timed out");
        let exited = tokio::time::timeout(Duration::from_secs(5), server.shutdown())
            .await
            .expect("server shutdown timed out");
        assert!(exited >= 1, "server tasks exited cleanly");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_shutdown_marks_tuic_session_not_ready() {
    let server = ServerHarness::start(TuicInboundSettings::default()).await;
    let profile = make_profile(
        server.addr,
        UdpRelayMode::Native,
        Some(&server._cert.cert_path),
    );
    let client = ClientEndpoint::start(&profile, Some(&server._cert.cert_pem)).await;
    let (session, _witness) = open_session(&client, server.addr, &profile).await;
    assert!(session.is_ready());

    let dest = zero_core::request::Destination::new(
        zero_core::Address::Domain("echo.example".into()),
        443,
    );
    let mut s = session.open_stream(&dest, None, None).await.unwrap();
    s.write_all(b"before-server-stop").await.unwrap();
    s.shutdown().await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out, b"before-server-stop");
    drop(s);

    // Server goes away: session must promptly report !is_ready() so QuicPool retires and redials.
    let _ = tokio::time::timeout(Duration::from_secs(5), server.shutdown())
        .await
        .expect("server shutdown timed out");

    let deadline = Instant::now() + Duration::from_secs(3);
    while session.is_ready() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !session.is_ready(),
        "TUIC session must transition to !is_ready() after server disconnect"
    );

    session.stop();
    drop(session);
    client.shutdown().await;
}
