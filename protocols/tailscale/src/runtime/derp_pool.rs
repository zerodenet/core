//! Managed pool of up to [`MAX_CONCURRENT_DERP_REGIONS`] DERP v2 relay connections.
//!
//! Each region owns a bounded depth-32 drop-oldest outbound packet queue and at
//! most two host-spawned tasks (`"tailscale-derp-rx"` and `"tailscale-derp-tx"`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::{mpsc, Notify};
use zero_platform_tokio::contract::CancellationToken;

use crate::key::{NodePrivate, NodePublic};
use crate::tailcfg::{DerpMap, DerpRegion};

use super::derp_worker::run_derp_region;
use super::transport::{NodeTaskSpawner, NodeTransport};
use super::MAX_CONCURRENT_DERP_REGIONS;

const DERP_WRITE_QUEUE_DEPTH: usize = 32;

/// Events emitted by background DERP region tasks to the main node driver.
#[derive(Debug)]
pub(crate) enum DerpEvent {
    Connected {
        region_id: u16,
        generation: u64,
    },
    RecvPacket {
        region_id: u16,
        src: NodePublic,
        data: Vec<u8>,
    },
    PeerGone {
        region_id: u16,
        peer: NodePublic,
    },
    Disconnected {
        region_id: u16,
        generation: u64,
        error: Option<String>,
    },
}

pub(crate) enum OutboundItem {
    Pong([u8; 8]),
    NotePreferred(bool),
    Packet { dst: NodePublic, data: Vec<u8> },
}

struct WriteQueueState {
    control: VecDeque<OutboundItem>,
    packets: VecDeque<(NodePublic, Vec<u8>)>,
    closed: bool,
}

/// Bounded drop-oldest outbound queue (depth 32 for packets, separate control slot).
pub(crate) struct DerpWriteQueue {
    state: Mutex<WriteQueueState>,
    notify: Notify,
}

impl DerpWriteQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(WriteQueueState {
                control: VecDeque::new(),
                packets: VecDeque::with_capacity(DERP_WRITE_QUEUE_DEPTH),
                closed: false,
            }),
            notify: Notify::new(),
        }
    }

    pub(crate) fn push_packet(&self, dst: NodePublic, data: Vec<u8>) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return false;
        }
        while guard.packets.len() >= DERP_WRITE_QUEUE_DEPTH {
            guard.packets.pop_front();
        }
        guard.packets.push_back((dst, data));
        drop(guard);
        self.notify.notify_one();
        true
    }

    pub(crate) fn push_control(&self, item: OutboundItem) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return false;
        }
        if guard.control.len() >= DERP_WRITE_QUEUE_DEPTH {
            guard.control.pop_front();
        }
        guard.control.push_back(item);
        drop(guard);
        self.notify.notify_one();
        true
    }

    pub(crate) fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        drop(guard);
        self.notify.notify_one();
    }

    pub(crate) async fn pop(&self, cancel: &CancellationToken) -> Option<OutboundItem> {
        loop {
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ctrl) = guard.control.pop_front() {
                    return Some(ctrl);
                }
                if let Some((dst, data)) = guard.packets.pop_front() {
                    return Some(OutboundItem::Packet { dst, data });
                }
                if guard.closed {
                    return None;
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => return None,
                _ = self.notify.notified() => {}
            }
        }
    }
}

struct RegionHandle {
    generation: u64,
    cancel: CancellationToken,
    queue: Arc<DerpWriteQueue>,
    last_used: Instant,
    connected: bool,
}

/// Outcome returned by [`DerpPool::handle_disconnected`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DerpDisconnectInfo {
    pub was_home: bool,
    pub was_connected: bool,
}

/// Manages active DERP region connections for a [`TailscaleNode`](super::TailscaleNode).
pub(crate) struct DerpPool {
    transport: Arc<dyn NodeTransport>,
    spawner: Arc<dyn NodeTaskSpawner>,
    cancel: CancellationToken,
    node_priv: NodePrivate,
    derp_map: DerpMap,
    home_derp: u16,
    inbound_tx: mpsc::Sender<DerpEvent>,
    regions: HashMap<u16, RegionHandle>,
    next_generation: u64,
}

impl DerpPool {
    pub(crate) fn new(
        transport: Arc<dyn NodeTransport>,
        spawner: Arc<dyn NodeTaskSpawner>,
        cancel: CancellationToken,
        node_priv: NodePrivate,
        inbound_tx: mpsc::Sender<DerpEvent>,
    ) -> Self {
        Self {
            transport,
            spawner,
            cancel,
            node_priv,
            derp_map: DerpMap::default(),
            home_derp: 0,
            inbound_tx,
            regions: HashMap::new(),
            next_generation: 1,
        }
    }

    pub(crate) fn update_derp_map(&mut self, map: DerpMap) {
        self.derp_map = map;
        let stale: Vec<u16> = self
            .regions
            .keys()
            .copied()
            .filter(|&id| {
                self.lookup_region(id)
                    .is_none_or(|r| !r.nodes.iter().any(|n| !n.stun_only))
            })
            .collect();
        for id in stale {
            if let Some(handle) = self.regions.remove(&id) {
                handle.cancel.cancel();
                handle.queue.close();
            }
        }
    }

    pub(crate) fn set_home_derp(&mut self, region_id: u16) {
        let prev_home = self.home_derp;
        let changed = prev_home != region_id;
        self.home_derp = region_id;
        if changed {
            // Cancel any in-flight (not yet connected) dial to the previous home
            // region immediately so failover does not keep an offline dial hanging.
            if prev_home != 0
                && self
                    .regions
                    .get(&prev_home)
                    .is_some_and(|handle| !handle.connected)
            {
                if let Some(handle) = self.regions.remove(&prev_home) {
                    handle.cancel.cancel();
                    handle.queue.close();
                }
            }
            for (&rid, handle) in &self.regions {
                handle
                    .queue
                    .push_control(OutboundItem::NotePreferred(rid == region_id));
            }
        }
        if region_id != 0 {
            self.ensure_region(region_id);
        }
    }

    pub(crate) fn is_connected(&self, region_id: u16) -> bool {
        self.regions
            .get(&region_id)
            .is_some_and(|handle| handle.connected)
    }

    pub(crate) fn reconnect_for_network_change(&mut self) {
        self.shutdown_all();
        if self.home_derp != 0 {
            self.ensure_region(self.home_derp);
        }
    }

    pub(crate) fn send_packet(&mut self, region_id: u16, dst: NodePublic, data: Vec<u8>) {
        if region_id == 0 {
            return;
        }
        self.ensure_region(region_id);
        if let Some(handle) = self.regions.get_mut(&region_id) {
            handle.last_used = Instant::now();
            handle.queue.push_packet(dst, data);
        }
    }

    pub(crate) fn ensure_region(&mut self, region_id: u16) {
        if region_id == 0 || self.cancel.is_cancelled() {
            return;
        }
        if let Some(existing) = self.regions.get_mut(&region_id) {
            existing.last_used = Instant::now();
            return;
        }
        let Some(region) = self.lookup_region(region_id) else {
            return;
        };
        if !region.nodes.iter().any(|n| !n.stun_only) {
            return;
        }

        if self.regions.len() >= MAX_CONCURRENT_DERP_REGIONS && !self.evict_lru_non_home() {
            return;
        }

        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);

        let region_cancel = self.cancel.child_token();
        let queue = Arc::new(DerpWriteQueue::new());
        let is_preferred = region_id == self.home_derp;

        let fut = run_derp_region(
            region,
            generation,
            is_preferred,
            self.node_priv.clone(),
            Arc::clone(&self.transport),
            Arc::clone(&self.spawner),
            region_cancel.clone(),
            Arc::clone(&queue),
            self.inbound_tx.clone(),
        );

        if let Err(err) = self.spawner.spawn("tailscale-derp-rx", Box::pin(fut)) {
            tracing::warn!(region_id, %err, "failed to spawn tailscale-derp-rx task");
            region_cancel.cancel();
            queue.close();
            return;
        }

        self.regions.insert(
            region_id,
            RegionHandle {
                generation,
                cancel: region_cancel,
                queue,
                last_used: Instant::now(),
                connected: false,
            },
        );
    }

    pub(crate) fn close_region(&mut self, region_id: u16) {
        if region_id == self.home_derp {
            return;
        }
        if let Some(handle) = self.regions.remove(&region_id) {
            handle.cancel.cancel();
            handle.queue.close();
        }
    }

    pub(crate) fn handle_connected(&mut self, region_id: u16, generation: u64) {
        if let Some(handle) = self.regions.get_mut(&region_id) {
            if handle.generation == generation {
                handle.connected = true;
                handle.last_used = Instant::now();
            }
        }
    }

    pub(crate) fn handle_disconnected(
        &mut self,
        region_id: u16,
        generation: u64,
    ) -> DerpDisconnectInfo {
        let should_remove = self
            .regions
            .get(&region_id)
            .is_some_and(|handle| handle.generation == generation);
        if should_remove {
            if let Some(handle) = self.regions.remove(&region_id) {
                let was_connected = handle.connected;
                handle.cancel.cancel();
                handle.queue.close();
                return DerpDisconnectInfo {
                    was_home: region_id == self.home_derp,
                    was_connected,
                };
            }
        }
        DerpDisconnectInfo::default()
    }

    pub(crate) fn rotate_node_key(&mut self, new_priv: NodePrivate) {
        self.node_priv = new_priv;
        self.shutdown_all();
        if self.home_derp != 0 {
            self.ensure_region(self.home_derp);
        }
    }

    pub(crate) fn connected_regions(&self) -> Vec<u16> {
        let mut ids: Vec<u16> = self
            .regions
            .iter()
            .filter_map(|(&id, handle)| handle.connected.then_some(id))
            .collect();
        ids.sort_unstable();
        ids
    }

    pub(crate) fn shutdown_all(&mut self) {
        for (_, handle) in self.regions.drain() {
            handle.cancel.cancel();
            handle.queue.close();
        }
    }

    fn lookup_region(&self, region_id: u16) -> Option<DerpRegion> {
        self.derp_map
            .regions
            .as_ref()?
            .get(&region_id)?
            .as_ref()
            .cloned()
    }

    fn evict_lru_non_home(&mut self) -> bool {
        let victim = self
            .regions
            .iter()
            .filter(|&(&id, _)| id != self.home_derp)
            .min_by_key(|(_, handle)| handle.last_used)
            .map(|(&id, _)| id);
        if let Some(id) = victim {
            self.close_region(id);
            true
        } else {
            false
        }
    }
}
