//! Deterministic regression suite for coordinated runtime carrier budgets (#158):
//! explicit hard caps, single-hotspot burst borrowing, critical-work reserve,
//! opening-burst separation, multi-outbound fair return-round handover, burst
//! replays (166 and 1,000), overload recovery, and #156 budget conservation.
use super::{loopback::*, *};
use tokio::net::TcpListener;
use zero_platform_tokio::controlled_carrier::{
    local_capacity_denial, CapacityDenialScope, CarrierOriginalTotals, CarrierOwnerPolicy,
    CarrierTotalsPolicy,
};

mod contention;
mod fairness;
mod ineligible_head;
mod mixed_pressure;

struct CoordinatedNode {
    role: Outbound,
    listener: TcpListener,
    owner: CarrierOwner,
    totals: Arc<CarrierOriginalTotals>,
    scope: TaskScope,
    transport: UpstreamTransport,
}

impl CoordinatedNode {
    async fn new(
        component_id: u64,
        hard_limit: usize,
        policy: CarrierOwnerPolicy,
        max_opening: usize,
        totals: Arc<CarrierOriginalTotals>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let endpoint = Destination::new(Address::Ipv4([127, 0, 0, 1]), peer.port());
        let hard = NonZeroUsize::new(hard_limit).unwrap();
        let opening = NonZeroUsize::new(max_opening).unwrap();
        let instance = ComponentInstanceId {
            component: ComponentId(component_id),
            generation: ResourceGeneration(1),
        };
        let host = Arc::new(CancellationToken::new());
        let scope = TaskScope::empty(tokio::runtime::Handle::current());
        let mut owner = CarrierOwner::with_policy(instance, hard, policy, &host);
        owner
            .registration()
            .bind_declared_with_totals(
                &ResourceDeclaration::ControlledNodeCarrier {
                    endpoint: endpoint.clone(),
                    dial: Default::default(),
                    max_sockets: hard,
                },
                &scope.registrar(),
                &host,
                &totals,
            )
            .unwrap();
        owner.start(deadline()).await.unwrap();
        let egress = Arc::new(zero_platform_tokio::EgressInterfaceControl::default());
        let binding = UpstreamBinding {
            prefix: vec![],
            dial: Default::default(),
            network_generation: zero_core::component::NetworkGeneration(egress.generation()),
        };
        let native =
            NativeCarrierOpener::new(instance, binding.clone(), peer, egress.clone(), None)
                .unwrap();
        let transport = UpstreamTransport::new(binding, Arc::new(native));
        let role = Outbound {
            control_only: false,
            inner: erase_stream(RawRole(endpoint.clone())),
            tasks: None,
            cleanup_network: None,
            process: None,
            endpoint,
            dial: Default::default(),
            grants: owner.grants(),
            transfers: Transfers::observed(&totals.metrics().recorder(), instance, hard),
            limit: hard,
            max_opening: opening,
        };
        Self {
            role,
            listener,
            owner,
            totals,
            scope,
            transport,
        }
    }

    fn request(&self) -> ConnectRequest {
        ConnectRequest {
            destination: self.role.endpoint.clone(),
        }
    }

    fn service(&self) -> OpenContext {
        OpenContext {
            identity: RequestIdentity::Service(
                Arc::new(zero_core::request::ServiceRequestFacts {
                    origin: zero_core::request::ServiceOrigin::Component(
                        zero_core::component::RoleInstanceId {
                            role: zero_core::component::RoleId::Outbound(
                                zero_core::component::OutboundId(self.owner.instance().component.0),
                            ),
                            component: self.owner.instance().component,
                            generation: self.owner.instance().generation,
                        },
                    ),
                    purpose: zero_core::request::ServicePurpose::BackgroundControl,
                })
                .into(),
            ),
            deadline: Some(deadline()),
            cancel: CancellationToken::new(),
            upstream: self.transport.clone(),
            observer: None,
        }
    }

    fn runtime_service(&self, purpose: zero_core::request::ServicePurpose) -> OpenContext {
        OpenContext {
            identity: RequestIdentity::Service(
                Arc::new(zero_core::request::ServiceRequestFacts {
                    origin: zero_core::request::ServiceOrigin::Runtime,
                    purpose,
                })
                .into(),
            ),
            deadline: Some(deadline()),
            cancel: CancellationToken::new(),
            upstream: self.transport.clone(),
            observer: None,
        }
    }

    async fn open_runtime_service(
        &self,
        purpose: zero_core::request::ServicePurpose,
    ) -> Result<(StreamLoan, tokio::net::TcpStream), ChannelError> {
        let loan = self
            .role
            .connect_carrier(self.request(), self.runtime_service(purpose))
            .await?
            .io;
        Ok((loan, self.listener.accept().await.unwrap().0))
    }

    async fn open(&self) -> (StreamLoan, tokio::net::TcpStream) {
        let loan = self
            .role
            .connect_carrier(self.request(), self.service())
            .await
            .unwrap()
            .io;
        (loan, self.listener.accept().await.unwrap().0)
    }

    fn assert_stream_conserved(&self) {
        let rows = self.totals.metrics().snapshot(64).unwrap().0;
        let sample = rows
            .into_iter()
            .find(|row| row.instance == Some(self.owner.instance()))
            .unwrap();
        let counts = self.role.transfers.lock().counts();
        assert_eq!(sample.phases, Some(counts));
        assert_eq!(sample.current, counts.iter().sum::<usize>());
        assert_eq!(sample.current, self.role.transfers.lock().len());
        assert_eq!(sample.current, self.owner.retained());
    }

    async fn shutdown(mut self) {
        assert!(self.owner.shutdown(deadline()).await.unwrap().is_complete());
        assert_eq!(self.owner.retained(), 0);
        assert_eq!(self.role.transfers.lock().len(), 0);
        assert!(self.scope.shutdown(deadline()).await.is_complete());
    }
}

fn assert_host_conserved(totals: &CarrierOriginalTotals) {
    let snap = totals.budget_snapshot();
    assert_eq!(snap.charged, snap.originals_charged + snap.other_charged);
    assert_eq!(snap.per_owner_originals_sum, snap.originals_charged);
    assert!(snap.charged <= snap.policy.limit.get());
    let rows = totals.metrics().snapshot(64).unwrap().0;
    let host_row = rows
        .iter()
        .find(|row| row.kind == zero_platform_tokio::resource_metrics::Kind::HostCarrier)
        .unwrap();
    assert_eq!(host_row.current, snap.charged);
    assert!(host_row.peak <= snap.policy.limit.get());
}

#[tokio::test]
async fn single_hotspot_borrows_past_legacy_256_while_preserving_critical_reserve_and_explicit_hard_caps(
) {
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(1024).unwrap(),
        64,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);

    let explicit = CoordinatedNode::new(
        1001,
        128,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(128).unwrap(), false),
        128,
        totals.clone(),
    )
    .await;
    let mut explicit_held = Vec::with_capacity(128);
    for _ in 0..128 {
        explicit_held.push(Opening(explicit.role.reserve_transfer(None).unwrap()));
    }
    let denied = explicit.role.reserve_transfer(None).err().unwrap();
    assert_eq!(denied.reason, Reason::Capacity);
    let structured = local_capacity_denial(&denied).expect("structured local capacity denial");
    assert_eq!(structured.scope, CapacityDenialScope::LocalHardLimit);
    assert_eq!((structured.limit, structured.in_use), (128, 128));
    assert_host_conserved(&totals);
    explicit.assert_stream_conserved();
    drop(explicit_held);
    explicit.shutdown().await;
    assert_eq!(totals.snapshot().charged, 0);

    let hotspot = CoordinatedNode::new(
        1002,
        1024,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(256).unwrap(), true),
        1024,
        totals.clone(),
    )
    .await;
    let mut hot_held = Vec::with_capacity(960);
    for _ in 0..960 {
        hot_held.push(Opening(hotspot.role.reserve_transfer(None).unwrap()));
    }
    let denied_standard = hotspot.role.reserve_transfer(None).err().unwrap();
    assert_eq!(denied_standard.reason, Reason::Capacity);
    let structured = local_capacity_denial(&denied_standard).unwrap();
    assert_eq!(structured.scope, CapacityDenialScope::CriticalReserve);
    assert_eq!((structured.limit, structured.in_use), (960, 960));

    let snap = totals.budget_snapshot();
    assert_eq!(snap.standard_charged, 960);
    assert_eq!(snap.total_borrowed_admissions, 960 - 256);
    assert_host_conserved(&totals);

    let critical = CoordinatedNode::new(
        1003,
        64,
        CarrierOwnerPolicy::critical(NonZeroUsize::new(64).unwrap()),
        64,
        totals.clone(),
    )
    .await;
    let mut critical_held = Vec::with_capacity(64);
    for _ in 0..64 {
        critical_held.push(Opening(critical.role.reserve_transfer(None).unwrap()));
    }
    assert_eq!(totals.snapshot().charged, 1024);
    assert_host_conserved(&totals);

    let critical_overflow = CoordinatedNode::new(
        1004,
        2,
        CarrierOwnerPolicy::critical(NonZeroUsize::new(2).unwrap()),
        2,
        totals.clone(),
    )
    .await;
    let host_full = critical_overflow.role.reserve_transfer(None).err().unwrap();
    assert_eq!(host_full.reason, Reason::Capacity);
    assert_eq!(
        local_capacity_denial(&host_full).unwrap().scope,
        CapacityDenialScope::HostHardLimit
    );

    drop(critical_held);
    drop(hot_held);
    critical_overflow.shutdown().await;
    critical.shutdown().await;
    hotspot.shutdown().await;
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}

#[tokio::test]
async fn opening_burst_limit_isolates_dial_storm_from_long_lived_borrowed_holds() {
    let policy = CarrierTotalsPolicy::new(
        NonZeroUsize::new(128).unwrap(),
        16,
        NonZeroUsize::new(1).unwrap(),
    )
    .unwrap();
    let totals = CarrierOriginalTotals::with_policy(policy);
    let node = CoordinatedNode::new(
        1010,
        112,
        CarrierOwnerPolicy::standard(NonZeroUsize::new(16).unwrap(), true),
        4,
        totals.clone(),
    )
    .await;

    let mut openings = Vec::new();
    for _ in 0..4 {
        openings.push(Opening(node.role.reserve_transfer(None).unwrap()));
    }
    let burst_err = node.role.reserve_transfer(None).err().unwrap();
    assert_eq!(burst_err.reason, Reason::Capacity);
    let denial = local_capacity_denial(&burst_err).unwrap();
    assert_eq!(denial.scope, CapacityDenialScope::OpeningBurst);
    assert_eq!((denial.limit, denial.in_use), (4, 4));
    drop(openings);

    let mut established = Vec::new();
    for _ in 0..24 {
        established.push(node.open().await);
    }
    assert_eq!(node.role.transfers.lock().counts(), [0, 24, 0, 0]);
    assert_eq!(totals.budget_snapshot().total_borrowed_admissions, 24 - 16);
    assert_host_conserved(&totals);
    node.assert_stream_conserved();

    let mut second_burst = Vec::new();
    for _ in 0..4 {
        second_burst.push(Opening(node.role.reserve_transfer(None).unwrap()));
    }
    assert_eq!(
        local_capacity_denial(&node.role.reserve_transfer(None).err().unwrap())
            .unwrap()
            .scope,
        CapacityDenialScope::OpeningBurst
    );
    drop(second_burst);

    for (loan, peer) in established {
        close(loan, peer).await;
    }
    node.shutdown().await;
    assert_host_conserved(&totals);
    assert_eq!(totals.snapshot().charged, 0);
}
