//! Same declared local and Host limits, with an actual socket at both ends.
use super::*;
use tokio::net::{TcpListener, TcpStream};
use zero_platform_tokio::controlled_carrier::CarrierOriginalTotals;

pub(super) struct Loopback {
    pub role: Outbound,
    pub listener: TcpListener,
    pub owner: CarrierOwner,
    pub totals: Arc<CarrierOriginalTotals>,
    pub scope: TaskScope,
    pub transport: UpstreamTransport,
    pub host: Arc<CancellationToken>,
    pub egress: Arc<zero_platform_tokio::EgressInterfaceControl>,
}
impl Loopback {
    pub async fn new(n: usize, generation: u64) -> Self {
        Self::with_root(
            n,
            generation,
            CarrierOriginalTotals::new(NonZeroUsize::new(n).unwrap()),
            true,
        )
        .await
    }

    pub async fn with_root(
        n: usize,
        generation: u64,
        totals: Arc<CarrierOriginalTotals>,
        observed: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let endpoint = Destination::new(Address::Ipv4([127, 0, 0, 1]), peer.port());
        let limit = NonZeroUsize::new(n).unwrap();
        let instance = ComponentInstanceId {
            component: ComponentId(957),
            generation: ResourceGeneration(generation),
        };
        let host = Arc::new(CancellationToken::new());
        let scope = TaskScope::empty(tokio::runtime::Handle::current());
        let mut owner = CarrierOwner::new(instance, limit, &host);
        owner
            .registration()
            .bind_declared_with_totals(
                &ResourceDeclaration::ControlledNodeCarrier {
                    endpoint: endpoint.clone(),
                    dial: Default::default(),
                    max_sockets: limit,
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
            transfers: if observed {
                Transfers::observed(&totals.metrics().recorder(), instance, limit)
            } else {
                Transfers::default()
            },
            limit,
            max_opening: limit,
        };
        Self {
            role,
            listener,
            owner,
            totals,
            scope,
            transport,
            host,
            egress,
        }
    }
    pub fn stream_sample(&self) -> zero_platform_tokio::resource_metrics::Sample {
        let rows = self.totals.metrics().snapshot(64).unwrap().0;
        let sample = rows
            .into_iter()
            .find(|row| row.instance == Some(self.owner.instance()))
            .unwrap();
        assert_eq!(sample.phases.unwrap(), self.role.transfers.lock().counts());
        assert_eq!(sample.current, sample.phases.unwrap().iter().sum::<usize>());
        assert_eq!(sample.current, self.role.transfers.lock().len());
        sample
    }

    pub fn request(&self) -> ConnectRequest {
        ConnectRequest {
            destination: self.role.endpoint.clone(),
        }
    }
    pub fn service(&self) -> OpenContext {
        OpenContext {
            identity: RequestIdentity::Service(
                Arc::new(zero_core::request::ServiceRequestFacts {
                    origin: zero_core::request::ServiceOrigin::Runtime,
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
    pub async fn open(&self) -> (StreamLoan, TcpStream) {
        let loan = self
            .role
            .connect_carrier(self.request(), self.service())
            .await
            .unwrap()
            .io;
        (loan, self.listener.accept().await.unwrap().0)
    }
    pub async fn shutdown(mut self) {
        assert!(self.owner.shutdown(deadline()).await.unwrap().is_complete());
        assert_eq!(self.owner.retained(), 0);
        assert_eq!(self.role.transfers.lock().len(), 0);
        assert_eq!(self.totals.snapshot().charged, 0);
        assert!(self.scope.shutdown(deadline()).await.is_complete());
    }
}
pub(super) async fn close(loan: StreamLoan, mut peer: TcpStream) {
    let StreamLoan { io, mut owner } = loan;
    drop(io);
    assert!(owner.close(deadline()).await.unwrap().is_complete());
    assert!(owner.closed().unwrap().matches(&owner));
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}
