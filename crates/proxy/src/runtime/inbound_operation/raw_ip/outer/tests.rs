use std::{
    future::Future,
    io,
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    task::Poll,
    time::Duration,
};

use tokio::sync::{mpsc, watch, Notify};
use zero_platform_tokio::{
    contract::{
        component::GrantedDatagramListener,
        lifecycle::TaskClass,
        packet::{PacketEvent, PacketObserver, PacketPlane},
        scope::TaskScope,
    },
    controlled_datagram::ControlledDatagramOwner,
    EgressInterfaceControl, PacketSocketReceiver,
};
use zero_stack::OwnedFragmentReassembler;
use zero_tun::packet_memory::PacketReturnTotals;

use super::{refresh_endpoint_peers, send_network_actions, ProxiedWirePacket};
use crate::runtime::{
    inbound_operation::raw_ip::{
        observation::WireTraffic, tasks::RetainedTasks, EndpointPeerState, RawIpInboundAction,
        RawIpInboundEndpoint,
    },
    raw_ip::RawIpWireCarrier,
};

struct NoopObserver;
impl PacketObserver for NoopObserver {
    fn ready(&self) {}
    fn event(&self, _: PacketPlane, _: Option<usize>, _: PacketEvent) {}
    fn egress(&self) -> EgressInterfaceControl {
        EgressInterfaceControl::default()
    }
    fn peers(&self, _: &[Option<String>]) {}
    fn ingress_allowed(&self) -> bool {
        true
    }
}

struct SinglePacketCarrier {
    emitted: AtomicBool,
    emitted_count: Arc<AtomicUsize>,
    all_emitted: Arc<Notify>,
    expected_total: usize,
}

#[async_trait::async_trait]
impl RawIpWireCarrier for SinglePacketCarrier {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
        if !self.emitted.swap(true, Ordering::AcqRel) {
            buf[..4].copy_from_slice(&[1, 2, 3, 4]);
            if self.emitted_count.fetch_add(1, Ordering::AcqRel) + 1 == self.expected_total {
                self.all_emitted.notify_one();
            }
            Ok((4, Some("192.0.2.9:51820".parse().unwrap())))
        } else {
            std::future::pending().await
        }
    }

    async fn send(&self, _: &[u8], _: SocketAddr) -> io::Result<()> {
        Ok(())
    }
}

struct StalledSendCarrier {
    entered: Arc<Notify>,
}

#[async_trait::async_trait]
impl RawIpWireCarrier for StalledSendCarrier {
    async fn recv(&self, _: &mut [u8]) -> io::Result<(usize, Option<SocketAddr>)> {
        std::future::pending().await
    }

    async fn send(&self, _: &[u8], _: SocketAddr) -> io::Result<()> {
        self.entered.notify_one();
        std::future::pending().await
    }
}

#[tokio::test]
async fn refresh_endpoint_peers_drains_full_proxied_channel_without_deadlock_and_returns_memory() {
    let root = Arc::new(PacketReturnTotals::default());
    let read_grant_0 = root.native_grant(2048).unwrap();
    let read_grant_1 = root.native_grant(2048).unwrap();
    let memory = read_grant_0.memory_view().unwrap();
    let mut fragments = OwnedFragmentReassembler::new_with_memory(memory.clone()).unwrap();
    let mut endpoint_fragments = OwnedFragmentReassembler::new_with_memory(memory).unwrap();

    let emitted_count = Arc::new(AtomicUsize::new(0));
    let all_emitted = Arc::new(Notify::new());
    let carrier_0: Arc<dyn RawIpWireCarrier> = Arc::new(SinglePacketCarrier {
        emitted: AtomicBool::new(false),
        emitted_count: emitted_count.clone(),
        all_emitted: all_emitted.clone(),
        expected_total: 2,
    });
    let carrier_1: Arc<dyn RawIpWireCarrier> = Arc::new(SinglePacketCarrier {
        emitted: AtomicBool::new(false),
        emitted_count: emitted_count.clone(),
        all_emitted: all_emitted.clone(),
        expected_total: 2,
    });
    let declared = vec![Some(carrier_0), Some(carrier_1)];
    let reads = vec![Some(read_grant_0.clone()), Some(read_grant_1.clone())];

    let (_pkt_tx, pkt_rx) = mpsc::channel(4);
    let initial_state = Arc::new(EndpointPeerState {
        revision: 1,
        network_generation: 0,
        devices: Vec::new(),
        initial_endpoints: vec![
            Some("192.0.2.9:51820".parse().unwrap()),
            Some("192.0.2.10:51820".parse().unwrap()),
        ],
        prepared_outer: Vec::new(),
        outer_memory: Vec::new(),
    });
    let (peers_tx, peers_rx) = watch::channel(initial_state);
    let mut endpoint = Some(RawIpInboundEndpoint {
        packets: pkt_rx,
        peers: peers_rx,
        lease: Arc::new(AtomicBool::new(true)),
    });

    let mut scope =
        TaskScope::suspended_hosted(tokio::runtime::Handle::current(), NonZeroUsize::new(4));
    scope.enable_registration().unwrap();
    let owner = RetainedTasks::new("proxied outer reader test", 4, TaskClass::Critical);
    owner.bind(scope.registrar().downgrade()).unwrap();
    let mut proxied_tasks = owner.lock().await.unwrap();
    // Capacity 1 with 2 peers: one peer fills proxied_tx, the second parks in
    // proxied_tx.send(...).await (reproducing the full-queue refresh deadlock).
    let (proxied_tx, mut proxied_rx) = mpsc::channel::<ProxiedWirePacket>(1);
    let mut peer_revision = u64::MAX;
    let mut initial_endpoints = Vec::new();
    let mut endpoints = Vec::new();
    let mut peer_uses_proxy = Vec::new();
    let mut generation = zero_platform_tokio::contract::CancellationToken::new();

    refresh_endpoint_peers(
        endpoint.as_mut(),
        &mut peer_revision,
        &mut initial_endpoints,
        &mut endpoints,
        &mut fragments,
        &mut endpoint_fragments,
        &owner,
        &mut proxied_tasks,
        &proxied_tx,
        &mut proxied_rx,
        &mut peer_uses_proxy,
        &mut generation,
        &reads,
        &declared,
    )
    .await
    .unwrap();

    // Wait until both peers have received packets and proxied_tx is saturated.
    tokio::time::timeout(Duration::from_secs(1), all_emitted.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while proxied_tx.capacity() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // Yield once so the second peer parks inside proxied_tx.send().await.
    tokio::task::yield_now().await;

    // Trigger peer revision bump while proxied_tx is 100% full and a reader is parked.
    peers_tx.send_replace(Arc::new(EndpointPeerState {
        revision: 2,
        network_generation: 0,
        devices: Vec::new(),
        initial_endpoints: vec![
            Some("192.0.2.11:51820".parse().unwrap()),
            Some("192.0.2.12:51820".parse().unwrap()),
        ],
        prepared_outer: Vec::new(),
        outer_memory: Vec::new(),
    }));
    let empty_declared: Vec<Option<Arc<dyn RawIpWireCarrier>>> = Vec::new();
    let (refreshed, ()) = tokio::join!(
        tokio::time::timeout(
            Duration::from_secs(1),
            refresh_endpoint_peers(
                endpoint.as_mut(),
                &mut peer_revision,
                &mut initial_endpoints,
                &mut endpoints,
                &mut fragments,
                &mut endpoint_fragments,
                &owner,
                &mut proxied_tasks,
                &proxied_tx,
                &mut proxied_rx,
                &mut peer_uses_proxy,
                &mut generation,
                &[],
                &empty_declared,
            ),
        ),
        async {
            for _ in 0..2 {
                let exit = tokio::time::timeout(Duration::from_secs(1), scope.next_receipt())
                    .await
                    .expect("parked proxied reader tasks must exit and deliver Scope receipts")
                    .unwrap();
                scope.acknowledge(&exit).unwrap();
            }
        }
    );
    refreshed
        .expect("peer refresh must drain full proxied_rx instead of deadlocking")
        .unwrap();

    assert_eq!(peer_revision, 2);
    assert!(proxied_tasks.is_empty());
    while proxied_rx.try_recv().is_ok() {}
    assert!(
        read_grant_0.workspace_returned() && read_grant_1.workspace_returned(),
        "all drained native read buffers must return their workspace credits"
    );
    owner.finish(&mut proxied_tasks).await;
}

#[tokio::test]
async fn send_network_actions_preempts_stalled_carrier_send_on_shutdown() {
    let mut datagram_owner = ControlledDatagramOwner::new(NonZeroUsize::new(1).unwrap());
    let (rx, tx, mut control) = datagram_owner
        .bind_listener(
            "127.0.0.1:0".parse().unwrap(),
            NonZeroUsize::new(1).unwrap(),
        )
        .unwrap();
    let (_receiver, mut sender) = PacketSocketReceiver::from_granted(
        GrantedDatagramListener { rx, tx },
        EgressInterfaceControl::default(),
    );
    let entered = Arc::new(Notify::new());
    let carrier: Arc<dyn RawIpWireCarrier> = Arc::new(StalledSendCarrier {
        entered: entered.clone(),
    });
    let traffic = WireTraffic::new(Arc::new(NoopObserver));
    let observed = traffic.peer(Some(0));
    let actions = vec![RawIpInboundAction::SendNetwork(vec![1, 2, 3, 4].into())];
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let cancel = zero_platform_tokio::contract::CancellationToken::new();

    let target: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let sending = send_network_actions(
        &mut sender,
        Some(carrier),
        target,
        &actions,
        &observed,
        None,
        &mut shutdown_rx,
        &cancel,
    );
    tokio::pin!(sending);

    // Establish that send_network_actions is actively suspended inside carrier.send().
    std::future::poll_fn(|cx| {
        assert!(sending.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();

    shutdown_tx.send_replace(true);
    let completed = tokio::time::timeout(Duration::from_secs(1), sending)
        .await
        .expect("shutdown must preempt stalled outer carrier send");
    assert!(!completed);

    control.revoke();
    control.close().unwrap();
    assert_eq!(datagram_owner.take_report().confirmed_closed, 1);
}
