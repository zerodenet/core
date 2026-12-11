//! The one actual Source's endpoint queue and peer watch survive graph changes.
//! A retained recipe aliases this same pipe; it neither binds nor spawns.
use super::*;
pub(in crate::adapters::wireguard) struct EndpointIo {
    pub(super) peers: watch::Sender<Arc<EndpointPeerState>>,
    pub(super) packets: Mutex<Option<mpsc::Receiver<EndpointPacket>>>,
    pub(super) active: Arc<AtomicBool>,
}
pub(in crate::adapters::wireguard) struct EndpointIoRecipe {
    pub(in crate::adapters::wireguard) sender: watch::Sender<mpsc::Sender<EndpointPacket>>,
    custody: IoCustody,
}
enum IoCustody {
    Fresh(mpsc::Receiver<EndpointPacket>),
    Retained(Arc<EndpointIo>),
}
impl EndpointIoRecipe {
    pub(in crate::adapters::wireguard) fn new() -> Self {
        let (sender, packets) = mpsc::channel(256);
        let (sender, _) = watch::channel(sender);
        Self::fresh(sender, packets)
    }
    pub(super) fn fresh(
        sender: watch::Sender<mpsc::Sender<EndpointPacket>>,
        packets: mpsc::Receiver<EndpointPacket>,
    ) -> Self {
        Self {
            sender,
            custody: IoCustody::Fresh(packets),
        }
    }
    pub(in crate::adapters::wireguard) fn retained(link: &LinkedEndpoint) -> Self {
        Self {
            sender: link.sender.clone(),
            custody: IoCustody::Retained(link.io.clone()),
        }
    }
}
impl LinkedEndpoint {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::adapters::wireguard) fn with_endpoint_io(
        identity: [u8; 32],
        generation: u64,
        listen: zero_config::ListenConfig,
        live: Arc<LiveInboundDevice>,
        devices: Vec<Arc<SharedRawIpDevice>>,
        endpoints: Vec<Option<SocketAddr>>,
        recipe: EndpointIoRecipe,
    ) -> Self {
        let peers = Arc::new(EndpointPeerState {
            outer_memory: Vec::new(),
            prepared_outer: Vec::new(),
            revision: 0,
            network_generation: generation,
            devices: devices.clone(),
            initial_endpoints: endpoints,
        });
        let (io, pending) = match recipe.custody {
            IoCustody::Fresh(packets) => {
                let (peers, _) = watch::channel(peers);
                (
                    Arc::new(EndpointIo {
                        peers,
                        packets: Mutex::new(Some(packets)),
                        active: Arc::new(AtomicBool::new(false)),
                    }),
                    None,
                )
            }
            IoCustody::Retained(io) => (io, Some(peers)),
        };
        Self {
            listen,
            live,
            io_incarnation: AtomicU64::new(crate::runtime::raw_ip::next_incarnation()),
            state: Mutex::new(LinkedEndpointState {
                identity,
                generation,
                devices,
            }),
            sender: recipe.sender,
            io,
            pending_peers: Mutex::new(pending),
            owned_resources: OnceLock::new(),
        }
    }

    /// Triggers an immediate WireGuard handshake initiation across active peers
    /// bound to this shared bidirectional endpoint by advancing its peer watch generation.
    pub(in crate::adapters::wireguard) fn trigger_rehandshake(&self) -> usize {
        if !self.io.active.load(Ordering::Acquire) {
            return 0;
        }
        let current = self.io.peers.borrow().clone();
        let peer_count = current.devices.len();
        self.io.peers.send_replace(Arc::new(EndpointPeerState {
            revision: current.revision,
            network_generation: current.network_generation.wrapping_add(1),
            devices: current.devices.clone(),
            initial_endpoints: current.initial_endpoints.clone(),
            prepared_outer: current.prepared_outer.clone(),
            outer_memory: current.outer_memory.clone(),
        }));
        peer_count
    }
    /// A new virtual graph can retain this Source's exact native wire pipe.
    /// This is reuse of live custody, never a task/native close receipt.
    pub(in crate::adapters::wireguard) fn retains_active_source(
        &self,
        current: &Self,
        inbound: &InboundConfig,
    ) -> bool {
        self.listen == inbound.listen
            && self.listen == current.listen
            && Arc::ptr_eq(&self.live, &current.live)
            && Arc::ptr_eq(&self.io, &current.io)
            && self.io.active.load(Ordering::Acquire)
            && self.live.listener_active()
            && inbound_protocol_identity(&inbound.protocol)
                .is_some_and(|identity| self.live.matches_identity(identity))
    }

    /// A synchronous part of the existing actual candidate publication guard.
    /// The original Source keeps its sole receiver and real driver; only its
    /// peer graph changes after the old graph's confirmed retirement.
    pub(in crate::adapters::wireguard) fn publish_endpoint_io(&self) {
        let pending = self.pending_peers.lock().unwrap().take();
        if let Some(pending) = pending {
            let revision = self.io.peers.borrow().revision.wrapping_add(1);
            self.io.peers.send_replace(Arc::new(EndpointPeerState {
                outer_memory: pending.outer_memory.clone(),
                prepared_outer: pending.prepared_outer.clone(),
                revision,
                network_generation: pending.network_generation,
                devices: pending.devices.clone(),
                initial_endpoints: pending.initial_endpoints.clone(),
            }));
        }
    }
    /// Refresh peer endpoints and notify the live wire driver to re-handshake
    /// after a physical network change without rebuilding virtual stacks.
    pub(in crate::adapters::wireguard) fn refresh_network_endpoints(
        &self,
        generation: u64,
        endpoints: Vec<Option<SocketAddr>>,
    ) {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.generation = generation;
        }
        let current = self.io.peers.borrow().clone();
        self.io.peers.send_replace(Arc::new(EndpointPeerState {
            revision: current.revision,
            network_generation: generation,
            devices: current.devices.clone(),
            initial_endpoints: endpoints,
            prepared_outer: current.prepared_outer.clone(),
            outer_memory: current.outer_memory.clone(),
        }));
    }
    pub(super) fn declared_peers(&self) -> Arc<EndpointPeerState> {
        self.pending_peers
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| self.io.peers.borrow().clone())
    }
}

impl LinkedEndpoint {
    pub(in crate::adapters::wireguard) fn owned_resources(
        &self,
    ) -> Option<Arc<super::super::lifecycle::PeerResources>> {
        self.owned_resources.get().cloned()
    }
    pub(in crate::adapters::wireguard) fn install_owned_resources(
        &self,
        resources: Arc<super::super::lifecycle::PeerResources>,
    ) -> Result<(), EngineError> {
        if let Some(current) = self.owned_resources.get() {
            if Arc::ptr_eq(current, &resources) {
                return Ok(());
            }
            return Err(invalid(
                "linked endpoint already belongs to another resource owner",
            ));
        }
        self.owned_resources
            .set(resources)
            .map_err(|_| invalid("linked resource owner changed during installation"))
    }
    /// Pure shape consistency only. This issues no native/Scope close proof.
    pub(in crate::adapters::wireguard) fn matches_declared_peers(&self, count: usize) -> bool {
        let peers = self.declared_peers();
        peers.initial_endpoints.len() == count
            && (peers.prepared_outer.is_empty() || peers.prepared_outer.len() == count)
    }
    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub(in crate::adapters::wireguard) fn new(
        identity: [u8; 32],
        generation: u64,
        listen: zero_config::ListenConfig,
        live: Arc<LiveInboundDevice>,
        devices: Vec<Arc<SharedRawIpDevice>>,
        endpoints: Vec<Option<SocketAddr>>,
        sender: watch::Sender<mpsc::Sender<EndpointPacket>>,
        packets: mpsc::Receiver<EndpointPacket>,
    ) -> Self {
        Self::with_endpoint_io(
            identity,
            generation,
            listen,
            live,
            devices,
            endpoints,
            EndpointIoRecipe::fresh(sender, packets),
        )
    }

    pub(in crate::adapters::wireguard) fn take_endpoint(
        &self,
    ) -> Result<RawIpInboundEndpoint, EngineError> {
        if self.io.active.swap(true, Ordering::AcqRel) {
            return Err(invalid(
                "linked WireGuard endpoint listener already running",
            ));
        }
        let packets = self
            .io
            .packets
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
            .unwrap_or_else(|| {
                let (sender, packets) = mpsc::channel(256);
                self.sender.send_replace(sender);
                packets
            });
        Ok(RawIpInboundEndpoint {
            packets,
            peers: self.io.peers.subscribe(),
            lease: self.io.active.clone(),
        })
    }
}

impl LinkedEndpoint {
    pub(in crate::adapters::wireguard) fn install_prepared_outer(
        &self,
        paths: Vec<Option<crate::adapters::devices::PreparedDevicePacketPath>>,
        layouts: Arc<[Arc<[std::num::NonZeroUsize]>]>,
    ) -> Result<(), EngineError> {
        let previous = self.declared_peers();
        if paths.len() != previous.initial_endpoints.len() {
            return Err(super::invalid("actual Source prepared path count changed"));
        }
        let outer_memory = paths
            .iter()
            .map(|path| path.as_ref().map(|_| layouts.clone()))
            .collect();
        let prepared = Arc::new(EndpointPeerState {
            revision: previous.revision.wrapping_add(1),
            network_generation: previous.network_generation,
            devices: previous.devices.clone(),
            initial_endpoints: previous.initial_endpoints.clone(),
            outer_memory,
            prepared_outer: paths,
        });
        let mut pending = self.pending_peers.lock().unwrap();
        if pending.is_some() {
            // Retained IO remains owned by the old Source. Candidate material
            // becomes visible only in the existing synchronous publication.
            *pending = Some(prepared);
        } else {
            if self.io.active.load(Ordering::Acquire) {
                return Err(super::invalid(
                    "unpublished outer material cannot mutate the active Source",
                ));
            }
            drop(pending);
            self.io.peers.send_replace(prepared);
        }
        Ok(())
    }
}
