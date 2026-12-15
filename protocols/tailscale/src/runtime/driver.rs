//! Main `tailscale-driver` event loop coordinating control, DERP, UDP, Magicsock,
//! PacketFilter, and MagicDNS.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use zero_platform_tokio::contract::CancellationToken;

use crate::dns::{DnsDecision, MagicDnsTable};
use crate::filter::{extract_ip_endpoints, FilterVerdict, PacketFilter};
use crate::key::DiscoPrivate;
use crate::magicsock::{MagicAction, Magicsock};
use crate::netmap::NetMap;
use crate::state::NodeState;

use super::control_loop::{
    run_control_loop, ControlDynamicState, ControlEvent, ControlLoopArgs, ControlUpdate,
};
use super::derp_pool::{DerpEvent, DerpPool};
use super::derp_probe::probe_derp_regions;
use super::derp_selector::{DerpProbeOutcome, DerpSelector, HomeDisconnectDecision};
use super::dns_forward::{spawn_dns_forward, OwnedDnsQuery};
use super::dns_packet::{build_magic_dns_reply, parse_magic_dns_query};
use super::driver_netmap::{collect_stun_targets, effective_advertised_routes};
use super::icmp::{build_icmp_echo_reply, is_icmp_echo_candidate};
use super::portmap_worker::{probe_portmap, release_portmap, PortmapOutcome};
use super::transport::{NodeTaskSpawner, NodeTransport, NodeUdpSocket};
use super::{DiagnosticCommand, NodeConfig, NodeEvent, NodePhase, NodeSnapshot};

const UDP_RX_QUEUE_CAP: usize = 256;
const UDP_RX_RECYCLE_CAP: usize = 32;
const DERP_RX_QUEUE_CAP: usize = 256;
const DATA_BURST_LIMIT: usize = 32;
const DERP_PROBE_QUEUE_CAP: usize = 4;
const PORTMAP_QUEUE_CAP: usize = 4;
const CONTROL_EVENT_QUEUE_CAP: usize = 64;
const CONTROL_UPDATE_QUEUE_CAP: usize = 32;
const UDP_RECV_BUF_SIZE: usize = 65_536;
const DEFAULT_IDLE_TICK: Duration = Duration::from_secs(30);
const PERIODIC_DERP_PROBE_INTERVAL: Duration = Duration::from_secs(300);
const PORTMAP_FAILURE_RETRY_INTERVAL: Duration = Duration::from_secs(600);
const PORTMAP_MIN_RENEW_INTERVAL: Duration = Duration::from_secs(60);
const PORTMAP_MAX_RENEW_INTERVAL: Duration = Duration::from_secs(1800);
const STUN_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
const UDP_RECV_ERROR_BACKOFF: Duration = Duration::from_millis(100);

pub(crate) struct DriverInit {
    pub config: NodeConfig,
    pub node_state: NodeState,
    pub disco_priv: DiscoPrivate,
    pub magicsock: Magicsock,
    pub transport: Arc<dyn NodeTransport>,
    pub spawner: Arc<dyn NodeTaskSpawner>,
    pub cancel: CancellationToken,
    pub outbound_rx: mpsc::Receiver<Vec<u8>>,
    pub network_change_rx: watch::Receiver<u64>,
    pub diagnostic_rx: mpsc::Receiver<DiagnosticCommand>,
    pub event_tx: mpsc::Sender<NodeEvent>,
    pub snapshot: Arc<RwLock<NodeSnapshot>>,
    pub dns_table: Arc<RwLock<MagicDnsTable>>,
    pub self_addresses: Arc<RwLock<Vec<IpAddr>>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SentNatInfo {
    working_ipv6: Option<bool>,
    mapping_varies_by_dest_ip: Option<bool>,
    upnp: Option<bool>,
    pmp: Option<bool>,
    pcp: Option<bool>,
}

pub(crate) struct NodeDriver {
    pub(crate) config: NodeConfig,
    pub(crate) node_state: NodeState,
    pub(crate) disco_priv: DiscoPrivate,
    pub(crate) magicsock: Magicsock,
    pub(crate) netmap: NetMap,
    pub(crate) filter: PacketFilter,
    pub(crate) derp_selector: DerpSelector,
    transport: Arc<dyn NodeTransport>,
    spawner: Arc<dyn NodeTaskSpawner>,
    cancel: CancellationToken,
    outbound_rx: mpsc::Receiver<Vec<u8>>,
    network_change_rx: watch::Receiver<u64>,
    diagnostic_rx: mpsc::Receiver<DiagnosticCommand>,
    event_tx: mpsc::Sender<NodeEvent>,
    pub(crate) snapshot: Arc<RwLock<NodeSnapshot>>,
    pub(crate) dns_table: Arc<RwLock<MagicDnsTable>>,
    pub(crate) self_addresses: Arc<RwLock<Vec<IpAddr>>>,
    pub(crate) udp_socket: Option<Arc<dyn NodeUdpSocket>>,
    pub(crate) local_udp_endpoints: Vec<SocketAddr>,
    pub(crate) selected_exit_node_stable_id: Option<String>,
    pub(crate) initial_stun_sent: bool,
    home_derp_retry_at: Option<Instant>,
    pending_home_retry_region: Option<u16>,
    probe_inflight: bool,
    next_periodic_probe_at: Option<Instant>,
    portmap_inflight: bool,
    portmap_outcome: PortmapOutcome,
    next_portmap_probe_at: Option<Instant>,
    last_sent_nat_info: SentNatInfo,
    last_control_phase: Option<NodePhase>,
    dns_forward_inflight: Arc<AtomicUsize>,
    actions_scratch: Vec<MagicAction>,
    action_queue: VecDeque<MagicAction>,
}

impl NodeDriver {
    pub(crate) fn new(init: DriverInit) -> Self {
        let advertised = effective_advertised_routes(&init.config);
        let filter = PacketFilter::new(Vec::new(), advertised, None);
        Self {
            config: init.config,
            node_state: init.node_state,
            disco_priv: init.disco_priv,
            magicsock: init.magicsock,
            netmap: NetMap::new(),
            filter,
            derp_selector: DerpSelector::new(),
            transport: init.transport,
            spawner: init.spawner,
            cancel: init.cancel,
            outbound_rx: init.outbound_rx,
            network_change_rx: init.network_change_rx,
            diagnostic_rx: init.diagnostic_rx,
            event_tx: init.event_tx,
            snapshot: init.snapshot,
            dns_table: init.dns_table,
            self_addresses: init.self_addresses,
            udp_socket: None,
            local_udp_endpoints: Vec::new(),
            selected_exit_node_stable_id: None,
            initial_stun_sent: false,
            home_derp_retry_at: None,
            pending_home_retry_region: None,
            probe_inflight: false,
            next_periodic_probe_at: None,
            portmap_inflight: false,
            portmap_outcome: PortmapOutcome::default(),
            next_portmap_probe_at: None,
            last_sent_nat_info: SentNatInfo::default(),
            last_control_phase: None,
            dns_forward_inflight: Arc::new(AtomicUsize::new(0)),
            actions_scratch: Vec::with_capacity(16),
            action_queue: VecDeque::with_capacity(16),
        }
    }

    pub(crate) async fn run(mut self) {
        let child_cancel = self.cancel.child_token();
        let _child_guard = child_cancel.clone().drop_guard();

        let (udp_rx_tx, mut udp_rx) =
            mpsc::channel::<(Vec<u8>, usize, SocketAddr)>(UDP_RX_QUEUE_CAP);
        let (udp_recycle_tx, udp_recycle_rx) = mpsc::channel::<Vec<u8>>(UDP_RX_RECYCLE_CAP);
        let initial_dynamic = self
            .init_udp_socket(&child_cancel, udp_rx_tx, udp_recycle_rx)
            .await;
        if self.cancel.is_cancelled() {
            self.mark_stopped();
            return;
        }

        let (derp_tx, mut derp_rx) = mpsc::channel::<DerpEvent>(DERP_RX_QUEUE_CAP);
        let (probe_tx, mut probe_rx) = mpsc::channel::<Vec<DerpProbeOutcome>>(DERP_PROBE_QUEUE_CAP);
        let (portmap_tx, mut portmap_rx) = mpsc::channel::<PortmapOutcome>(PORTMAP_QUEUE_CAP);
        let mut derp_pool = DerpPool::new(
            Arc::clone(&self.transport),
            Arc::clone(&self.spawner),
            child_cancel.clone(),
            self.node_state.node_private.clone(),
            derp_tx,
        );

        self.maybe_spawn_portmap_probe(&child_cancel, &portmap_tx);

        let (control_tx, mut control_rx) = mpsc::channel::<ControlEvent>(CONTROL_EVENT_QUEUE_CAP);
        let (control_update_tx, control_update_rx) =
            mpsc::channel::<ControlUpdate>(CONTROL_UPDATE_QUEUE_CAP);

        let control_args = ControlLoopArgs {
            config: self.config.clone(),
            node_state: self.node_state.clone(),
            disco_pub: self.magicsock.our_disco_key(),
            dynamic: initial_dynamic,
            transport: Arc::clone(&self.transport),
            spawner: Arc::clone(&self.spawner),
            cancel: child_cancel.clone(),
            snapshot: Arc::clone(&self.snapshot),
            event_tx: control_tx,
            update_rx: control_update_rx,
        };
        if let Err(err) = self.spawner.spawn(
            "tailscale-control",
            Box::pin(run_control_loop(control_args)),
        ) {
            tracing::error!(%err, "failed to spawn tailscale-control task");
            {
                let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
                snap.phase = NodePhase::Degraded;
                snap.last_error = Some(format!("spawn tailscale-control failed: {err}"));
            }
            self.cancel.cancelled().await;
            derp_pool.shutdown_all();
            self.mark_stopped();
            return;
        }

        let mut outbound_closed = false;
        let mut network_change_closed = false;
        let mut diagnostic_closed = false;
        let timer_sleep = tokio::time::sleep(DEFAULT_IDLE_TICK);
        tokio::pin!(timer_sleep);

        loop {
            let timer_delay = self.next_sleep_delay(Instant::now());
            timer_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + timer_delay);
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                maybe_pkt = self.outbound_rx.recv(), if !outbound_closed => {
                    match maybe_pkt {
                        Some(packet) => {
                            self.handle_outbound_ip(packet, &mut derp_pool, &control_update_tx, &child_cancel).await;
                            for _ in 1..DATA_BURST_LIMIT {
                                if self.cancel.is_cancelled() {
                                    break;
                                }
                                match self.outbound_rx.try_recv() {
                                    Ok(pkt) => {
                                        self.handle_outbound_ip(pkt, &mut derp_pool, &control_update_tx, &child_cancel).await;
                                    }
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        outbound_closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        None => outbound_closed = true,
                    }
                }
                changed = self.network_change_rx.changed(), if !network_change_closed => {
                    match changed {
                        Ok(()) => {
                            self.handle_network_change(&child_cancel, &mut derp_pool, &control_update_tx, &probe_tx, &portmap_tx).await;
                        }
                        Err(_) => network_change_closed = true,
                    }
                }
                maybe_diag = self.diagnostic_rx.recv(), if !diagnostic_closed => {
                    match maybe_diag {
                        Some(cmd) => {
                            self.handle_diagnostic_command(cmd, &child_cancel, &mut derp_pool, &control_update_tx, &probe_tx, &portmap_tx).await;
                        }
                        None => diagnostic_closed = true,
                    }
                }
                Some((data, len, src)) = udp_rx.recv() => {
                    let now = Instant::now();
                    self.actions_scratch.clear();
                    self.magicsock.receive_udp_into(now, src, &data[..len], &mut self.actions_scratch);
                    recycle_udp_rx_buf(&udp_recycle_tx, data);
                    for _ in 1..DATA_BURST_LIMIT {
                        if self.cancel.is_cancelled() {
                            break;
                        }
                        match udp_rx.try_recv() {
                            Ok((buf, n, peer_src)) => {
                                self.magicsock.receive_udp_into(now, peer_src, &buf[..n], &mut self.actions_scratch);
                                recycle_udp_rx_buf(&udp_recycle_tx, buf);
                            }
                            Err(_) => break,
                        }
                    }
                    self.dispatch_scratch_actions(&mut derp_pool, &control_update_tx).await;
                    if self.magicsock.take_snapshot_dirty() {
                        self.maybe_push_nat_info(&control_update_tx);
                        self.refresh_live_snapshot(&derp_pool);
                    }
                }
                Some(derp_ev) = derp_rx.recv() => {
                    self.handle_derp_event(derp_ev, &mut derp_pool, &control_update_tx).await;
                    for _ in 1..DATA_BURST_LIMIT {
                        if self.cancel.is_cancelled() {
                            break;
                        }
                        match derp_rx.try_recv() {
                            Ok(next_ev) => {
                                self.handle_derp_event(next_ev, &mut derp_pool, &control_update_tx).await;
                            }
                            Err(_) => break,
                        }
                    }
                }
                Some(outcomes) = probe_rx.recv() => {
                    self.handle_derp_probe_results(outcomes, &mut derp_pool, &control_update_tx);
                }
                Some(outcome) = portmap_rx.recv() => {
                    self.handle_portmap_outcome(outcome, &mut derp_pool, &control_update_tx).await;
                }
                Some(ctrl_ev) = control_rx.recv() => {
                    self.handle_control_event(ctrl_ev, &mut derp_pool, &control_update_tx, &child_cancel, &probe_tx).await;
                }
                _ = &mut timer_sleep => {
                    self.handle_timer_tick(&mut derp_pool, &control_update_tx, &child_cancel, &probe_tx, &portmap_tx).await;
                }
            }
        }

        derp_pool.shutdown_all();
        if let Some(lease) = self.portmap_outcome.lease.take() {
            release_portmap(
                &lease,
                self.udp_socket.as_deref(),
                Arc::clone(&self.transport),
            )
            .await;
        }
        self.mark_stopped();
    }

    async fn init_udp_socket(
        &mut self,
        child_cancel: &CancellationToken,
        udp_rx_tx: mpsc::Sender<(Vec<u8>, usize, SocketAddr)>,
        mut udp_recycle_rx: mpsc::Receiver<Vec<u8>>,
    ) -> ControlDynamicState {
        let mut dynamic = ControlDynamicState::default();

        let Some(open_res) = child_cancel
            .run_until_cancelled(self.transport.open_udp(self.config.udp_port))
            .await
        else {
            return dynamic;
        };

        let sock = match open_res {
            Ok(sock) => sock,
            Err(err) => {
                tracing::warn!(%err, "tailscale UDP socket unavailable; continuing DERP-only");
                dynamic.working_udp = Some(false);
                return dynamic;
            }
        };

        dynamic.working_udp = Some(true);
        if let Ok(bound) = sock.local_addr() {
            let mut local_eps = Vec::new();
            for ip in self.transport.local_interface_ips() {
                if !ip.is_unspecified() {
                    let addr = SocketAddr::new(ip, bound.port());
                    if !local_eps.contains(&addr) {
                        local_eps.push(addr);
                    }
                }
            }
            if local_eps.is_empty() && !bound.ip().is_unspecified() && bound.port() != 0 {
                local_eps.push(bound);
            }
            self.local_udp_endpoints = local_eps.clone();
            if let Some(MagicAction::EndpointsChanged {
                endpoints,
                endpoint_types,
            }) = self.magicsock.set_local_endpoints(local_eps)
            {
                dynamic.endpoints = endpoints;
                dynamic.endpoint_types = endpoint_types;
            }
        }

        let rx_sock = Arc::clone(&sock);
        let rx_cancel = child_cancel.clone();
        let rx_fut = async move {
            let mut spare: Option<Vec<u8>> = None;
            loop {
                let mut buf = spare.take().unwrap_or_else(|| {
                    udp_recycle_rx
                        .try_recv()
                        .unwrap_or_else(|_| vec![0u8; UDP_RECV_BUF_SIZE])
                });
                if buf.len() != UDP_RECV_BUF_SIZE {
                    buf.resize(UDP_RECV_BUF_SIZE, 0);
                }
                match rx_cancel
                    .run_until_cancelled(rx_sock.recv_from(&mut buf))
                    .await
                {
                    None => break,
                    Some(Ok((0, _))) => {
                        spare = Some(buf);
                        continue;
                    }
                    Some(Ok((n, src))) => {
                        if rx_cancel
                            .run_until_cancelled(udp_rx_tx.send((buf, n, src)))
                            .await
                            .is_none_or(|res| res.is_err())
                        {
                            break;
                        }
                    }
                    Some(Err(err)) => {
                        spare = Some(buf);
                        if is_transient_udp_recv_error(&err) {
                            tracing::trace!(%err, "ignoring transient tailscale UDP receive error");
                            continue;
                        }
                        tracing::debug!(%err, "tailscale UDP receive error; backing off");
                        if rx_cancel
                            .run_until_cancelled(tokio::time::sleep(UDP_RECV_ERROR_BACKOFF))
                            .await
                            .is_none()
                        {
                            break;
                        }
                    }
                }
            }
        };

        if let Err(err) = self.spawner.spawn("tailscale-udp-rx", Box::pin(rx_fut)) {
            tracing::warn!(%err, "failed to spawn tailscale-udp-rx; continuing DERP-only");
            dynamic.working_udp = Some(false);
            return dynamic;
        }

        self.udp_socket = Some(sock);
        dynamic
    }

    async fn handle_outbound_ip(
        &mut self,
        packet: Vec<u8>,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
        child_cancel: &CancellationToken,
    ) {
        if self.config.accept_dns {
            if let Some(query) = parse_magic_dns_query(&packet) {
                let decision = {
                    let table = self.dns_table.read().unwrap_or_else(|e| e.into_inner());
                    table.handle_query(query.dns_payload)
                };
                match decision {
                    Ok(DnsDecision::Answered(reply_wire)) => {
                        if let Some(reply_packet) = build_magic_dns_reply(&query, &reply_wire) {
                            self.send_event(NodeEvent::MagicDnsReply {
                                packet: reply_packet,
                            })
                            .await;
                        }
                    }
                    Ok(DnsDecision::Forward(resolvers)) => {
                        let owned = OwnedDnsQuery::from_borrowed(&query);
                        spawn_dns_forward(
                            owned,
                            resolvers,
                            Arc::clone(&self.transport),
                            Arc::clone(&self.spawner),
                            child_cancel.clone(),
                            self.event_tx.clone(),
                            Arc::clone(&self.dns_forward_inflight),
                        )
                        .await;
                    }
                    Err(_) => {}
                }
                return;
            }
        }

        let now = Instant::now();
        self.filter.record_outbound(now, &packet);

        let Some((_src, dst)) = extract_ip_endpoints(&packet) else {
            return;
        };

        self.actions_scratch.clear();
        match self
            .magicsock
            .send_ip_packet_into(now, dst, &packet, &mut self.actions_scratch)
        {
            Ok(()) => {
                self.dispatch_scratch_actions(derp_pool, control_update_tx)
                    .await;
            }
            Err(err) => {
                tracing::debug!(%dst, %err, "dropping outbound tailscale IP packet");
            }
        }
    }

    async fn handle_derp_event(
        &mut self,
        event: DerpEvent,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
    ) {
        match event {
            DerpEvent::Connected {
                region_id,
                generation,
            } => {
                let now = Instant::now();
                derp_pool.handle_connected(region_id, generation);
                self.derp_selector.on_connected(region_id, now);
                if region_id == self.magicsock.home_derp() {
                    self.home_derp_retry_at = None;
                    self.pending_home_retry_region = None;
                    tracing::info!(region_id, "tailscale home DERP connected");
                }
                self.refresh_live_snapshot(derp_pool);
            }
            DerpEvent::RecvPacket {
                region_id,
                src,
                data,
            } => {
                self.actions_scratch.clear();
                self.magicsock.receive_derp_into(
                    Instant::now(),
                    region_id,
                    src,
                    &data,
                    &mut self.actions_scratch,
                );
                self.dispatch_scratch_actions(derp_pool, control_update_tx)
                    .await;
                if self.magicsock.take_snapshot_dirty() {
                    self.refresh_live_snapshot(derp_pool);
                }
            }
            DerpEvent::PeerGone { region_id, peer } => {
                self.magicsock.handle_peer_gone(region_id, peer);
                if self.magicsock.take_snapshot_dirty() {
                    self.refresh_live_snapshot(derp_pool);
                }
            }
            DerpEvent::Disconnected {
                region_id,
                generation,
                error,
            } => {
                if let Some(err) = &error {
                    tracing::debug!(region_id, %err, "DERP region disconnected");
                }
                let info = derp_pool.handle_disconnected(region_id, generation);
                if info.was_home && !self.cancel.is_cancelled() {
                    let now = Instant::now();
                    match self.derp_selector.on_home_disconnected(
                        region_id,
                        info.was_connected,
                        error.clone(),
                        now,
                        self.netmap.derp_map(),
                    ) {
                        HomeDisconnectDecision::Failover {
                            next_region,
                            reason,
                        } => {
                            tracing::warn!(
                                from_region = region_id,
                                to_region = next_region,
                                reason,
                                error = error.as_deref().unwrap_or("disconnected"),
                                "tailscale home DERP failing over to healthy candidate region"
                            );
                            self.switch_home_derp(
                                next_region,
                                reason,
                                derp_pool,
                                control_update_tx,
                            );
                        }
                        HomeDisconnectDecision::RetryAfter {
                            region_id: retry_region,
                            delay,
                            reason,
                        } => {
                            tracing::debug!(
                                current_region = region_id,
                                retry_region,
                                delay_ms = delay.as_millis() as u64,
                                reason,
                                "tailscale home DERP retry scheduled"
                            );
                            self.home_derp_retry_at = Some(now + delay);
                            self.pending_home_retry_region = Some(retry_region);
                        }
                        HomeDisconnectDecision::NoEligibleRegion => {
                            self.home_derp_retry_at = None;
                            self.pending_home_retry_region = None;
                        }
                    }
                }
                self.refresh_live_snapshot(derp_pool);
            }
        }
    }

    pub(crate) fn switch_home_derp(
        &mut self,
        next_region: u16,
        reason: &'static str,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
    ) {
        let prev_region = self.magicsock.home_derp();
        self.home_derp_retry_at = None;
        self.pending_home_retry_region = None;
        self.magicsock.set_home_derp(next_region);
        derp_pool.set_home_derp(next_region);
        if prev_region != next_region {
            tracing::info!(
                prev_region,
                next_region,
                reason,
                "tailscale home DERP selected"
            );
            let _ = control_update_tx.try_send(ControlUpdate::HomeDerp(next_region));
            let _ = self.event_tx.try_send(NodeEvent::DiagnosticTransition {
                reason: "home_derp_changed",
                detail: format!("prev={prev_region} next={next_region} cause={reason}"),
            });
        }
    }

    pub(crate) fn maybe_spawn_derp_probe(
        &mut self,
        child_cancel: &CancellationToken,
        probe_tx: &mpsc::Sender<Vec<DerpProbeOutcome>>,
    ) {
        if self.probe_inflight || self.cancel.is_cancelled() {
            return;
        }
        let candidates = self.derp_selector.probe_candidates(self.netmap.derp_map());
        if candidates.len() < 2 {
            self.next_periodic_probe_at = None;
            return;
        }
        self.probe_inflight = true;
        let transport = Arc::clone(&self.transport);
        let cancel = child_cancel.child_token();
        let tx = probe_tx.clone();
        let fut = async move {
            let outcomes = probe_derp_regions(candidates, transport, cancel.clone()).await;
            if !cancel.is_cancelled() {
                let _ = tx.send(outcomes).await;
            }
        };
        if let Err(err) = self.spawner.spawn("tailscale-derp-probe", Box::pin(fut)) {
            self.probe_inflight = false;
            tracing::debug!(%err, "failed to spawn tailscale-derp-probe task");
        }
    }

    fn handle_derp_probe_results(
        &mut self,
        outcomes: Vec<DerpProbeOutcome>,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
    ) {
        self.probe_inflight = false;
        let now = Instant::now();
        self.next_periodic_probe_at = Some(now + PERIODIC_DERP_PROBE_INTERVAL);

        let current_home = self.magicsock.home_derp();
        let current_connected = derp_pool.is_connected(current_home);
        let next = self.derp_selector.apply_probe_results(
            &outcomes,
            now,
            current_home,
            current_connected,
            self.netmap.derp_map(),
        );

        let latencies = self.derp_selector.netinfo_latencies();
        if !latencies.is_empty() {
            let _ = control_update_tx.try_send(ControlUpdate::DerpLatencies(latencies));
        }

        if let Some(better_home) = next {
            self.switch_home_derp(
                better_home,
                "netcheck_probe_selected",
                derp_pool,
                control_update_tx,
            );
        }
        self.refresh_live_snapshot(derp_pool);
    }

    fn maybe_spawn_portmap_probe(
        &mut self,
        child_cancel: &CancellationToken,
        portmap_tx: &mpsc::Sender<PortmapOutcome>,
    ) {
        if !self.config.enable_portmap || self.portmap_inflight || self.cancel.is_cancelled() {
            return;
        }
        let Some(gateway) = self.transport.default_gateway() else {
            return;
        };
        let Some(local_v4) = self.local_udp_endpoints.iter().find_map(|addr| match addr {
            SocketAddr::V4(v4) if v4.port() != 0 && !v4.ip().is_unspecified() => Some(*v4),
            _ => None,
        }) else {
            return;
        };
        self.portmap_inflight = true;
        let transport = Arc::clone(&self.transport);
        let cancel = child_cancel.child_token();
        let tx = portmap_tx.clone();
        let fut = async move {
            let outcome = probe_portmap(
                gateway,
                *local_v4.ip(),
                local_v4.port(),
                transport,
                cancel.clone(),
            )
            .await;
            if !cancel.is_cancelled() {
                let _ = tx.send(outcome).await;
            }
        };
        if let Err(err) = self.spawner.spawn("tailscale-portmap", Box::pin(fut)) {
            self.portmap_inflight = false;
            tracing::debug!(%err, "failed to spawn tailscale-portmap task");
        }
    }

    async fn handle_portmap_outcome(
        &mut self,
        outcome: PortmapOutcome,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
    ) {
        self.portmap_inflight = false;
        let now = Instant::now();
        if let Some(mapping) = outcome.mapping {
            let renew = (mapping.lifetime / 2)
                .clamp(PORTMAP_MIN_RENEW_INTERVAL, PORTMAP_MAX_RENEW_INTERVAL);
            self.next_portmap_probe_at = Some(now + renew);
            tracing::info!(
                protocol = mapping.protocol.as_str(),
                external_addr = %mapping.external_addr,
                lifetime_secs = mapping.lifetime.as_secs(),
                "tailscale LAN port mapping established"
            );
            let _ = self.event_tx.try_send(NodeEvent::DiagnosticTransition {
                reason: "portmap_established",
                detail: format!(
                    "protocol={} external={}",
                    mapping.protocol.as_str(),
                    mapping.external_addr
                ),
            });
        } else {
            self.next_portmap_probe_at = Some(now + PORTMAP_FAILURE_RETRY_INTERVAL);
        }

        let ext_addr = outcome.mapping.map(|m| m.external_addr);
        self.portmap_outcome = outcome;
        if let Some(action) = self.magicsock.set_portmap_endpoint(ext_addr) {
            self.dispatch_actions(vec![action], derp_pool, control_update_tx)
                .await;
        }
        self.maybe_push_nat_info(control_update_tx);
        self.refresh_live_snapshot(derp_pool);
    }

    fn maybe_push_nat_info(&mut self, control_update_tx: &mpsc::Sender<ControlUpdate>) {
        let nat = self.magicsock.nat_telemetry();
        let current = SentNatInfo {
            working_ipv6: nat.working_ipv6,
            mapping_varies_by_dest_ip: nat.mapping_varies_by_dest_ip,
            upnp: self.portmap_outcome.upnp_supported,
            pmp: self.portmap_outcome.pmp_supported,
            pcp: self.portmap_outcome.pcp_supported,
        };
        if current == self.last_sent_nat_info {
            return;
        }
        let prev_sym = self.last_sent_nat_info.mapping_varies_by_dest_ip;
        self.last_sent_nat_info = current;
        if current.mapping_varies_by_dest_ip == Some(true) && prev_sym != Some(true) {
            let _ = self.event_tx.try_send(NodeEvent::DiagnosticTransition {
                reason: "symmetric_nat_detected",
                detail: "mapping_varies_by_dest_ip=true".to_string(),
            });
        }
        let _ = control_update_tx.try_send(ControlUpdate::NatInfo {
            working_ipv6: current.working_ipv6,
            mapping_varies_by_dest_ip: current.mapping_varies_by_dest_ip,
            upnp: current.upnp,
            pmp: current.pmp,
            pcp: current.pcp,
        });
    }

    async fn handle_diagnostic_command(
        &mut self,
        cmd: DiagnosticCommand,
        child_cancel: &CancellationToken,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
        probe_tx: &mpsc::Sender<Vec<DerpProbeOutcome>>,
        portmap_tx: &mpsc::Sender<PortmapOutcome>,
    ) {
        match cmd {
            DiagnosticCommand::RefreshAll => {
                self.maybe_spawn_derp_probe(child_cancel, probe_tx);
                self.maybe_spawn_portmap_probe(child_cancel, portmap_tx);
                self.send_stun_probes().await;
                self.refresh_live_snapshot(derp_pool);
            }
            DiagnosticCommand::ProbePeer(peer_key) => {
                let actions = self.magicsock.trigger_peer_probe(Instant::now(), peer_key);
                self.dispatch_actions(actions, derp_pool, control_update_tx)
                    .await;
                self.refresh_live_snapshot(derp_pool);
            }
        }
    }

    async fn handle_network_change(
        &mut self,
        child_cancel: &CancellationToken,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
        probe_tx: &mpsc::Sender<Vec<DerpProbeOutcome>>,
        portmap_tx: &mpsc::Sender<PortmapOutcome>,
    ) {
        let now = Instant::now();
        tracing::info!(
            home_derp = self.magicsock.home_derp(),
            "tailscale host network change detected; refreshing endpoints, DERP, STUN, and control"
        );

        if let Some(sock) = &self.udp_socket {
            if let Ok(bound) = sock.local_addr() {
                let mut local_eps = Vec::new();
                for ip in self.transport.local_interface_ips() {
                    if !ip.is_unspecified() {
                        let addr = SocketAddr::new(ip, bound.port());
                        if !local_eps.contains(&addr) {
                            local_eps.push(addr);
                        }
                    }
                }
                if local_eps.is_empty() && !bound.ip().is_unspecified() && bound.port() != 0 {
                    local_eps.push(bound);
                }
                self.local_udp_endpoints = local_eps.clone();
                if let Some(action) = self.magicsock.set_local_endpoints(local_eps) {
                    self.dispatch_actions(vec![action], derp_pool, control_update_tx)
                        .await;
                }
            }
        }

        self.derp_selector.on_network_change();
        self.home_derp_retry_at = None;
        self.pending_home_retry_region = None;
        if let Some(lease) = self.portmap_outcome.lease.take() {
            release_portmap(
                &lease,
                self.udp_socket.as_deref(),
                Arc::clone(&self.transport),
            )
            .await;
        }
        self.portmap_outcome = PortmapOutcome::default();
        self.next_portmap_probe_at = None;
        derp_pool.reconnect_for_network_change();
        self.maybe_spawn_derp_probe(child_cancel, probe_tx);
        self.maybe_spawn_portmap_probe(child_cancel, portmap_tx);

        let actions = self.magicsock.handle_network_change(now);
        self.dispatch_actions(actions, derp_pool, control_update_tx)
            .await;
        self.maybe_push_nat_info(control_update_tx);

        let _ = control_update_tx.try_send(ControlUpdate::NetworkChanged);
        let _ = self.event_tx.try_send(NodeEvent::DiagnosticTransition {
            reason: "network_changed",
            detail: format!("home_derp={}", self.magicsock.home_derp()),
        });
        self.refresh_live_snapshot(derp_pool);
    }

    async fn handle_control_event(
        &mut self,
        event: ControlEvent,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
        child_cancel: &CancellationToken,
        probe_tx: &mpsc::Sender<Vec<DerpProbeOutcome>>,
    ) {
        match event {
            ControlEvent::MapResponse(resp) => {
                self.handle_map_response(
                    *resp,
                    derp_pool,
                    control_update_tx,
                    child_cancel,
                    probe_tx,
                )
                .await;
            }
            ControlEvent::NodeKeyRotated(new_priv) => {
                self.handle_node_key_rotated(new_priv, derp_pool);
            }
            ControlEvent::PhaseChanged { phase, detail } => {
                let prev = self.last_control_phase;
                self.last_control_phase = Some(phase);
                match (prev, phase) {
                    (_, NodePhase::Degraded) if prev != Some(NodePhase::Degraded) => {
                        let _ = self.event_tx.try_send(NodeEvent::DiagnosticTransition {
                            reason: "control_degraded",
                            detail: detail
                                .unwrap_or_else(|| "control session degraded".to_string()),
                        });
                    }
                    (Some(NodePhase::Degraded), NodePhase::Running) => {
                        let _ = self.event_tx.try_send(NodeEvent::DiagnosticTransition {
                            reason: "control_recovered",
                            detail: "control map stream restored".to_string(),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    async fn handle_timer_tick(
        &mut self,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
        child_cancel: &CancellationToken,
        probe_tx: &mpsc::Sender<Vec<DerpProbeOutcome>>,
        portmap_tx: &mpsc::Sender<PortmapOutcome>,
    ) {
        let now = Instant::now();
        self.actions_scratch.clear();
        self.magicsock.tick_into(now, &mut self.actions_scratch);
        self.dispatch_scratch_actions(derp_pool, control_update_tx)
            .await;

        if let Some(retry_at) = self.home_derp_retry_at {
            if now >= retry_at {
                self.home_derp_retry_at = None;
                let target = self
                    .pending_home_retry_region
                    .take()
                    .unwrap_or_else(|| self.magicsock.home_derp());
                if target != 0 {
                    if target != self.magicsock.home_derp() {
                        self.switch_home_derp(
                            target,
                            "all_regions_degraded_rotate",
                            derp_pool,
                            control_update_tx,
                        );
                    } else {
                        derp_pool.ensure_region(target);
                    }
                }
            }
        }

        if let Some(probe_at) = self.next_periodic_probe_at {
            if now >= probe_at {
                self.next_periodic_probe_at = None;
                self.maybe_spawn_derp_probe(child_cancel, probe_tx);
            }
        }

        if let Some(portmap_at) = self.next_portmap_probe_at {
            if now >= portmap_at {
                self.next_portmap_probe_at = None;
                self.maybe_spawn_portmap_probe(child_cancel, portmap_tx);
            }
        }

        self.refresh_live_snapshot(derp_pool);
    }

    async fn dispatch_actions(
        &mut self,
        actions: Vec<MagicAction>,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
    ) {
        self.action_queue.extend(actions);
        self.drain_action_queue(derp_pool, control_update_tx).await;
    }

    async fn dispatch_scratch_actions(
        &mut self,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
    ) {
        self.action_queue.extend(self.actions_scratch.drain(..));
        self.drain_action_queue(derp_pool, control_update_tx).await;
    }

    async fn drain_action_queue(
        &mut self,
        derp_pool: &mut DerpPool,
        control_update_tx: &mpsc::Sender<ControlUpdate>,
    ) {
        while let Some(action) = self.action_queue.pop_front() {
            match action {
                MagicAction::SendUdp { dst, data } => {
                    if let Some(sock) = &self.udp_socket {
                        let _ = self
                            .cancel
                            .run_until_cancelled(sock.send_to(&data, dst))
                            .await;
                    }
                }
                MagicAction::SendDerp {
                    region_id,
                    dst,
                    data,
                } => {
                    derp_pool.send_packet(region_id, dst, data);
                }
                MagicAction::ReceiveIp {
                    peer,
                    packet,
                    source,
                } => {
                    let now = Instant::now();
                    if self.filter.check_inbound(now, &packet) == FilterVerdict::Accept {
                        let icmp_reply = if is_icmp_echo_candidate(&packet) {
                            let self_addrs = self
                                .self_addresses
                                .read()
                                .unwrap_or_else(|e| e.into_inner());
                            build_icmp_echo_reply(&packet, &self_addrs)
                        } else {
                            None
                        };
                        if let Some(reply) = icmp_reply {
                            self.actions_scratch.clear();
                            match self.magicsock.send_ip_packet_into(
                                now,
                                source,
                                &reply,
                                &mut self.actions_scratch,
                            ) {
                                Ok(()) => {
                                    self.action_queue.extend(self.actions_scratch.drain(..));
                                }
                                Err(err) => {
                                    tracing::debug!(%source, %err, "failed to send ICMP echo reply");
                                }
                            }
                            continue;
                        }
                        self.send_event(NodeEvent::ReceiveIp {
                            peer,
                            packet,
                            source,
                        })
                        .await;
                    }
                }
                MagicAction::NeedStunProbe => {
                    self.send_stun_probes().await;
                }
                MagicAction::EndpointsChanged {
                    endpoints,
                    endpoint_types,
                } => {
                    let _ = control_update_tx.try_send(ControlUpdate::Endpoints {
                        endpoints,
                        endpoint_types,
                    });
                }
                MagicAction::CloseIdleDerp { region_id } => {
                    derp_pool.close_region(region_id);
                }
            }
        }
    }

    pub(crate) async fn send_stun_probes(&mut self) {
        let Some(sock) = self.udp_socket.clone() else {
            return;
        };
        let region_order = self
            .derp_selector
            .ordered_stun_regions(self.netmap.derp_map(), self.magicsock.home_derp());
        let mut targets = collect_stun_targets(self.netmap.derp_map(), &region_order);
        for (host, port) in targets.domains {
            let resolved = self
                .cancel
                .run_until_cancelled(tokio::time::timeout(
                    STUN_RESOLVE_TIMEOUT,
                    self.transport.resolve_host(&host, port),
                ))
                .await;
            match resolved {
                None => return,
                Some(Ok(Ok(addrs))) => {
                    for addr in addrs {
                        if !targets.addrs.contains(&addr) {
                            targets.addrs.push(addr);
                        }
                    }
                }
                Some(Ok(Err(err))) => {
                    tracing::debug!(%host, port, %err, "STUN host resolution failed");
                }
                Some(Err(_)) => {
                    tracing::debug!(%host, port, "STUN host resolution timed out");
                }
            }
        }
        let now = Instant::now();
        for target in targets.addrs {
            let (_tx_id, req) = self.magicsock.create_stun_probe(now);
            if self
                .cancel
                .run_until_cancelled(sock.send_to(&req, target))
                .await
                .is_none()
            {
                return;
            }
        }
    }

    fn next_sleep_delay(&self, now: Instant) -> Duration {
        let mut delay = self
            .magicsock
            .next_timer_delay(now)
            .unwrap_or(DEFAULT_IDLE_TICK);
        if let Some(retry_at) = self.home_derp_retry_at {
            delay = delay.min(retry_at.saturating_duration_since(now));
        }
        if let Some(probe_at) = self.next_periodic_probe_at {
            delay = delay.min(probe_at.saturating_duration_since(now));
        }
        if let Some(portmap_at) = self.next_portmap_probe_at {
            delay = delay.min(portmap_at.saturating_duration_since(now));
        }
        delay
    }

    pub(crate) fn refresh_live_snapshot(&mut self, derp_pool: &DerpPool) {
        let _ = self.magicsock.take_snapshot_dirty();
        let nat = self.magicsock.nat_telemetry();
        let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        snap.self_node_key = self.magicsock.our_node_key();
        snap.home_derp = self.magicsock.home_derp();
        snap.connected_derp_regions = derp_pool.connected_regions();
        snap.derp_latencies_ms = self.derp_selector.latencies_ms();
        snap.mapping_varies_by_dest_ip = nat.mapping_varies_by_dest_ip;
        snap.working_ipv6 = nat.working_ipv6;
        snap.portmap_protocol = self
            .portmap_outcome
            .mapping
            .map(|mapping| mapping.protocol.as_str());
        snap.portmap_external_addr = self
            .portmap_outcome
            .mapping
            .map(|mapping| mapping.external_addr);
        snap.advertised_endpoints = self.magicsock.advertised_endpoints();
        snap.peers = self.magicsock.peer_snapshot();
    }

    fn mark_stopped(&self) {
        let mut snap = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        snap.phase = NodePhase::Stopped;
        snap.connected_derp_regions.clear();
    }

    pub(crate) async fn send_event(&self, event: NodeEvent) {
        let _ = self
            .cancel
            .run_until_cancelled(self.event_tx.send(event))
            .await;
    }
}

fn recycle_udp_rx_buf(tx: &mpsc::Sender<Vec<u8>>, buf: Vec<u8>) {
    if buf.len() == UDP_RECV_BUF_SIZE && buf.capacity() <= UDP_RECV_BUF_SIZE {
        let _ = tx.try_send(buf);
    }
}

fn is_transient_udp_recv_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionAborted
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::AddrNotAvailable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
    )
}
