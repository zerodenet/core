use super::*;
use std::{
    future::Future,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Wake, Waker},
};
use zero_core::component::{NetworkGeneration, ResourceGeneration};
use zero_platform_tokio::{
    contract::{packet::BoxPacketSession, scope::TaskScope},
    controlled_carrier::CarrierOriginalTotals,
    ControlledTcpListener,
};

struct TimerProbeProtocol;

impl QuicPoolProtocol for TimerProbeProtocol {
    type Profile = ();
    type Pending = ();
    type Session = ();

    const ENDPOINT_OWNER_NAME: &'static str = "test.quic_pool.maintenance";
    const POOL_DEBUG_NAME: &'static str = "TimerProbePool";
    const DISPLAY_NAME: &'static str = "TimerProbe";

    fn profile_endpoint(_: &()) -> &Destination {
        unreachable!("the fixture admits an entry but does not dial")
    }
    fn profile_binding(_: &()) -> &UpstreamBinding {
        unreachable!()
    }
    fn profile_identity(_: &()) -> &Arc<[u8]> {
        unreachable!()
    }
    fn profile_server_name(_: &()) -> &str {
        unreachable!()
    }
    fn profile_port(_: &()) -> u16 {
        unreachable!()
    }
    fn profile_max_idle_timeout(_: &()) -> Duration {
        Duration::from_secs(10)
    }
    fn build_client_config(_: &(), _: Option<&[u8]>) -> Result<quinn::ClientConfig, ChannelError> {
        unreachable!()
    }
    fn prepare_session(
        _: OwnedConnection,
        _: &OwnedEndpointOwner,
        _: &(),
        _: &QuicPoolLimits,
    ) -> Result<(), ChannelError> {
        unreachable!()
    }
    fn authenticate<'a>(
        _: &'a mut (),
        _: &'a (),
        _: &'a TaskRegistrar,
    ) -> BoxFuture<'a, Result<(), ChannelError>> {
        unreachable!()
    }
    fn finalize_session(
        _: (),
        _: Option<MetadataPoolOrigin>,
        _: Option<DnsGeneration>,
    ) -> BoxFuture<'static, protocol::FinalizedPoolSession<()>> {
        unreachable!()
    }
    fn is_session_ready(_: &()) -> bool {
        unreachable!()
    }
    fn request_pending_stop(_: &()) {
        unreachable!()
    }
    fn stop_pending(_: &()) {
        unreachable!()
    }
    fn request_session_stop(_: &()) {
        unreachable!()
    }
    fn stop_session(
        _: &Arc<()>,
    ) -> BoxFuture<'static, Result<Option<TaskJoinWitness>, ChannelError>> {
        unreachable!()
    }
}

struct NoResources;

impl ResourceAccess for NoResources {
    fn read_file(&self, _: PathBuf, _: usize) -> BoxFuture<'_, Result<Vec<u8>, BuildError>> {
        unreachable!()
    }
    fn listen_tcp(
        &self,
        _: Destination,
    ) -> BoxFuture<'_, Result<ControlledTcpListener, BuildError>> {
        unreachable!()
    }
    fn listen_datagram(
        &self,
        _: Destination,
    ) -> BoxFuture<'_, Result<GrantedDatagramListener, BuildError>> {
        unreachable!()
    }
    fn open_device(&self, _: Arc<str>) -> BoxFuture<'_, Result<BoxPacketSession, BuildError>> {
        unreachable!()
    }
}

#[derive(Default)]
struct WakeCounter(AtomicUsize);

impl WakeCounter {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test(start_paused = true)]
async fn empty_pool_has_no_timer_wakes_until_first_entry_admission() {
    let scope = TaskScope::empty(tokio::runtime::Handle::current());
    let generation = Arc::new(QuicPoolGeneration::<TimerProbeProtocol> {
        resources: Arc::new(NoResources),
        buffers: CarrierOriginalTotals::new(n(1)).buffer_budget(),
        instance: ComponentInstanceId {
            component: ComponentId(1),
            generation: ResourceGeneration(1),
        },
        profiles: Arc::from([()]),
        upstreams: Vec::new(),
        tasks: scope.registrar(),
        metadata: Vec::new(),
        cancel: CancellationToken::new(),
        entries: Default::default(),
        entry_admission: Default::default(),
        entry_changed: Default::default(),
        failures: Default::default(),
        maintenance: Default::default(),
        maintenance_cursor: Default::default(),
        clients: Default::default(),
        prepared_ca: None,
        limits: QuicPoolLimits {
            entry_limit: n(1),
            udp_sessions: n(1),
            udp_pending_bytes: n(1),
            metadata_limits: default_metadata_limits(),
            endpoint_users: n(1),
        },
    });
    // The owner spawns this exact future. Only its registered waker is counted;
    // the test timer, runtime unparks and other tasks cannot increment it.
    let wakes = Arc::new(WakeCounter::default());
    let waker = Waker::from(wakes.clone());
    let maintenance = generation.maintenance_loop();
    tokio::pin!(maintenance);
    let mut poll = || maintenance.as_mut().poll(&mut Context::from_waker(&waker));

    assert!(poll().is_pending());
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(wakes.count(), 0, "empty pool armed a timer");

    let key = Key {
        profile: 0,
        binding: UpstreamBinding {
            prefix: Vec::new(),
            dial: zero_traits::DialPolicy::default(),
            network_generation: NetworkGeneration(1),
        },
        dns_generation: None,
    };
    let entry = generation
        .admit_entry(&key, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        wakes.count(),
        1,
        "first admission must wake maintenance directly"
    );
    assert!(poll().is_pending());

    entry.cancel.cancel();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        wakes.count(),
        2,
        "non-empty pool must arm its maintenance timer"
    );
    assert!(poll().is_pending());
    assert!(
        generation.entries.lock().unwrap().is_empty(),
        "maintenance must reap the cancelled entry"
    );

    let after_reap = wakes.count();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        wakes.count(),
        after_reap,
        "drained pool must stop arming timers"
    );
    generation.cancel.cancel();
    assert!(matches!(poll(), Poll::Ready(Ok(()))));
}
