//! One standard host slot owns each standalone peer's existing wire and stack.
mod component;
mod logical;
mod pause;
mod preparation;
mod resolve;
mod weak;
use super::*;
use crate::runtime::{
    packet_route::host::pause::ReadPause,
    raw_ip::{EndpointStackOwner, RawIpStackOptions},
};
pub(super) use preparation::Candidate;
use std::{net::SocketAddr, num::NonZeroUsize, sync::OnceLock};
pub(in crate::adapters::wireguard) use weak::WeakStandaloneGraph;
use zero_core::component::{ComponentId, ComponentInstanceId, NetworkGeneration};
use zero_platform_tokio::{
    contract::{
        component::{ComponentSpec, ResourceAccess, ResourceDeclaration, ResourceOwner, RoleKind},
        network::UpstreamBinding,
        scope::TaskScopeIdentity,
        ChannelError, Impact, Reason, Stage,
    },
    controlled_datagram::provider::NativeDatagramOrigin,
};

pub(super) const NAMESPACE: &str = "actual.assembly.wireguard.standalone.peers";
pub(in crate::adapters::wireguard) struct StandaloneStackOptions {
    pub(super) plan: Arc<WireguardRawIpPlan>,
    pub(super) outer: Option<super::recipe::outer::OuterPathRecipe>,
    logical_source:
        OnceLock<zero_platform_tokio::controlled_carrier::LogicalPacketProviderRegistration>,
    pub(super) spec: ComponentSpec,
    pub(super) binding: UpstreamBinding,
    active_network_generation: std::sync::atomic::AtomicU64,
    pub(super) resource: OnceLock<ComponentId>,
    pub(super) carrier: OnceLock<super::recipe::carrier::WeakCarrier>,
    pub(super) peers: Vec<Peer>,
    state: Mutex<State>,
}
pub(super) struct Peer {
    owner: Arc<EndpointStackOwner>,
    original: OnceLock<Arc<crate::runtime::raw_ip::HostedRawIpWireCarrier>>,
    rebind: OnceLock<tokio::sync::mpsc::Sender<crate::runtime::raw_ip::WireRebindRequest>>,
    pause: OnceLock<Arc<ReadPause>>,
    memory: Arc<OnceLock<zero_tun::packet_memory::PacketMemoryView>>,
    logical: OnceLock<logical::Original>,
}
struct State {
    scope: Option<TaskScopeIdentity>,
    tasks: Option<zero_platform_tokio::contract::scope::WeakTaskRegistrar>,
    completion: Option<zero_platform_tokio::contract::scope::ScopeRetirementCompletion>,
    cancel: Option<zero_platform_tokio::contract::CancellationToken>,
    dependencies: Option<Arc<[ComponentInstanceId]>>,
    resources: Option<Arc<dyn ResourceAccess>>,
    endpoints: Option<Vec<SocketAddr>>,
    stacks: Vec<RawIpStackOptions>,
    attempted: bool,
    stopped: bool,
}
impl StandaloneStackOptions {
    #[expect(
        clippy::too_many_arguments,
        reason = "original generation, caller, native and budget inputs remain explicitly bound"
    )]
    fn new(
        outbound: &OutboundConfig,
        plan: Arc<WireguardRawIpPlan>,
        options: RawIpStackOptions,
        network_generation: NetworkGeneration,
        dependencies: Vec<ComponentId>,
        count: usize,
        outer: Option<super::recipe::outer::OuterPathRecipe>,
        device_identity: [u8; 32],
    ) -> Result<Self, EngineError> {
        if !matches!(
            outbound.protocol,
            OutboundProtocolConfig::Wireguard {
                inbound_tag: None,
                ..
            }
        ) {
            return Err(invalid(
                "standalone host recipe requires its actual plain WireGuard outbound",
            ));
        }
        if count > plan.peer_count() || count > crate::runtime::raw_ip::MAX_RAW_IP_DEVICES {
            return Err(invalid(
                "standalone peer count exceeds the actual device bound",
            ));
        }
        let mut resources = Vec::with_capacity(count * 2);
        for _ in 0..count {
            if let Some(outer) = &outer {
                let mut supplemental = outer.supplemental_memory(1)?;
                // This peer's first declared read IS the proxy wire read. The
                // separate extra reader is needed only by a linked Source.
                if supplemental.receive_workspaces.first().map(|n| n.get()) != Some(65536) {
                    return Err(invalid("outer original proxy reader layout changed"));
                }
                supplemental.receive_workspaces.remove(0);
                resources.push(ResourceDeclaration::LogicalPacketWorkspaces {
                    workspaces: [NonZeroUsize::new(65_536).unwrap(); 2],
                    control_workspace: NonZeroUsize::new(148),
                    supplemental,
                });
                continue;
            }
            let datagram = resources.len();
            resources.push(ResourceDeclaration::BoundOutboundDatagram {
                max_sockets: NonZeroUsize::MIN,
                max_bindings: NonZeroUsize::MIN,
            });
            resources.push(ResourceDeclaration::PacketDatagramReads {
                datagram,
                workspaces: [NonZeroUsize::new(65_536).unwrap(); 2],
                control_workspace: NonZeroUsize::new(148),
                supplemental: Default::default(),
            });
        }
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"zero.wireguard.standalone.graph.v1");
        for encoded in [
            serde_json::to_vec(&outbound.tag),
            serde_json::to_vec(&outbound.protocol),
            serde_json::to_vec(&outbound.dial),
            serde_json::to_vec(&outbound.udp),
        ] {
            let encoded =
                encoded.map_err(|source| EngineError::Io(std::io::Error::other(source)))?;
            hash.update((encoded.len() as u64).to_le_bytes());
            hash.update(encoded);
        }
        hash.update(device_identity);
        // Plain direct standalone WireGuard rebinds its outer UDP socket
        // in-place on physical network changes without tearing down its
        // virtual stacks. Outer-proxied WG still tracks network generation
        // in its component identity so its proxy carrier graph rebuilds.
        if let Some(outer) = &outer {
            hash.update(network_generation.0.to_le_bytes());
            outer.hash(&mut hash);
        }
        hash.update((count as u64).to_le_bytes());
        for dependency in &dependencies {
            hash.update(dependency.0.to_le_bytes());
        }
        let per_peer = EndpointStackOwner::TASK_LIMIT
            .checked_add(usize::from(outer.is_some()))
            .ok_or_else(|| invalid("standalone actual worker layout overflow"))?;
        let task_limit = count
            .checked_mul(per_peer)
            .map(NonZeroUsize::new)
            .ok_or_else(|| invalid("standalone actual task bound overflow"))?;
        Ok(Self {
            plan,
            outer,
            logical_source: OnceLock::new(),
            spec: ComponentSpec {
                owner: ResourceOwner::Component,
                roles: vec![RoleKind::Packet, RoleKind::Stream, RoleKind::Datagram],
                dependencies,
                static_identity: hash.finalize().to_vec().into(),
                resources,
                task_limit,
            },
            binding: UpstreamBinding {
                prefix: Vec::new(),
                dial: outbound.dial.to_policy(),
                network_generation,
            },
            active_network_generation: std::sync::atomic::AtomicU64::new(network_generation.0),
            resource: OnceLock::new(),
            carrier: OnceLock::new(),
            peers: (0..count)
                .map(|_| Peer {
                    owner: EndpointStackOwner::suspended(),
                    original: OnceLock::new(),
                    rebind: OnceLock::new(),
                    pause: OnceLock::new(),
                    memory: Arc::default(),
                    logical: OnceLock::new(),
                })
                .collect(),
            state: Mutex::new(State {
                scope: None,
                tasks: None,
                completion: None,
                cancel: None,
                dependencies: None,
                resources: None,
                endpoints: None,
                stacks: vec![options; count],
                attempted: false,
                stopped: false,
            }),
        })
    }
    fn reusable_in(
        &self,
        preparation: &crate::component::ResourcePreparation<'_>,
        dependencies: &[ComponentInstanceId],
    ) -> bool {
        let (stopped, actual, scope) = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            (
                state.stopped,
                state.dependencies.clone(),
                state.scope.clone(),
            )
        };
        !stopped
            && actual
                .as_ref()
                .is_none_or(|actual| actual.as_ref() == dependencies)
            && preparation.can_reuse_shared_resource(NAMESPACE, &self.spec, scope.as_ref())
    }
    pub(in crate::adapters::wireguard) fn active_network_generation(&self) -> u64 {
        self.active_network_generation
            .load(std::sync::atomic::Ordering::Acquire)
    }
    pub(in crate::adapters::wireguard) async fn rebind_network(
        &self,
        upstream: &crate::protocol_registry::UpstreamConnectServices,
        target_generation: u64,
        deadline: tokio::time::Instant,
    ) -> Result<(), EngineError> {
        if self.outer.is_some() {
            return Ok(());
        }
        if self.active_network_generation() == target_generation {
            return Ok(());
        }
        {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.stopped {
                return Err(invalid("standalone original graph is retired"));
            }
        }
        let mut endpoints = Vec::with_capacity(self.peers.len());
        for index in 0..self.peers.len() {
            let (host, port) = self
                .plan
                .peer_endpoint(index)
                .ok_or_else(|| invalid("standalone peer has no actual endpoint"))?;
            let address = match host.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => Address::Ipv4(ip.octets()),
                Ok(IpAddr::V6(ip)) => Address::Ipv6(ip.octets()),
                Err(_) => Address::Domain(host.to_owned()),
            };
            let resolved = tokio::time::timeout_at(
                deadline,
                upstream.resolve_node_address(&address, port, "WireGuard peer endpoint"),
            )
            .await
            .map_err(std::io::Error::other)??;
            endpoints.push(resolved);
        }
        for (peer, endpoint) in self.peers.iter().zip(endpoints) {
            let tx = peer
                .rebind
                .get()
                .ok_or_else(|| invalid("standalone peer rebind control unavailable"))?;
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            tokio::time::timeout_at(
                deadline,
                tx.send(crate::runtime::raw_ip::WireRebindRequest {
                    endpoint,
                    network_generation: NetworkGeneration(target_generation),
                    reply: reply_tx,
                }),
            )
            .await
            .map_err(std::io::Error::other)?
            .map_err(|_| invalid("standalone peer driver closed before network rebind"))?;
            tokio::time::timeout_at(deadline, reply_rx)
                .await
                .map_err(std::io::Error::other)?
                .map_err(|_| invalid("standalone peer driver dropped rebind acknowledgement"))??;
        }
        self.active_network_generation
            .store(target_generation, std::sync::atomic::Ordering::Release);
        Ok(())
    }
    pub(super) fn device(&self, peer: usize) -> Result<Arc<SharedRawIpDevice>, ChannelError> {
        self.peers
            .get(peer)
            .and_then(|peer| peer.owner.device())
            .filter(|device| device.is_usable())
            .ok_or_else(|| error(Stage::Prepare, Reason::Revoked))
    }
    pub(super) fn original(&self, peer: usize) -> Result<NativeDatagramOrigin, ChannelError> {
        self.peers
            .get(peer)
            .and_then(|peer| peer.original.get())
            .and_then(|wire| wire.original())
            .filter(|original| !original.is_retired())
            .ok_or_else(|| error(Stage::Prepare, Reason::Revoked))
    }
    pub(super) fn carrier_origin(
        &self,
        peer: usize,
    ) -> Result<zero_platform_tokio::controlled_carrier::CarrierOrigin, ChannelError> {
        if self.outer.is_some() {
            self.peers
                .get(peer)
                .ok_or_else(|| error(Stage::Prepare, Reason::Revoked))?;
            return self
                .logical_source
                .get()
                .filter(|source| !source.is_retired())
                .cloned()
                .map(zero_platform_tokio::controlled_carrier::CarrierOrigin::from_logical_packet)
                .ok_or_else(|| error(Stage::Prepare, Reason::Revoked));
        }
        self.original(peer)
            .map(zero_platform_tokio::controlled_carrier::CarrierOrigin::from_listener)
    }
    pub(super) fn acquisition(
        &self,
        peer: usize,
    ) -> Result<crate::runtime::packet_route::host::pause::Acquisition, ChannelError> {
        self.peers
            .get(peer)
            .and_then(|peer| peer.pause.get())
            .ok_or_else(|| error(Stage::Prepare, Reason::Revoked))?
            .try_enter()
    }
    fn revoke(&self) {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .stopped = true;
        for peer in &self.peers {
            peer.owner.revoke();
            if let Some(original) = peer.logical.get() {
                original.request_stop();
            }
        }
    }
    fn needs_cleanup(&self) -> bool {
        let resources = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if state.scope.is_none() {
                return false;
            } // Pure cold metadata only.
            if self.outer.is_some()
                && state
                    .completion
                    .as_ref()
                    .is_none_or(|done| !done.is_drained())
            {
                return true; // includes the original N=1 reconnect registration and its Host ACK
            }
            state.resources.clone()
        };
        if self.peers.iter().any(|peer| {
            !peer.owner.is_drained()
                || peer
                    .logical
                    .get()
                    .is_some_and(|original| !original.carrier_retired())
        }) {
            return true;
        }
        resources.as_ref().is_none_or(|resources| {
            self.outer.is_none()
                && (0..self.peers.len()).any(|index| !resources.bound_datagram_retired(index * 2))
        })
    }
}
fn error(stage: Stage, reason: Reason) -> ChannelError {
    ChannelError::new(stage, reason, Impact::Component)
}
fn failure(stage: Stage, source: EngineError) -> ChannelError {
    error(stage, Reason::Io).with_source(source)
}
