//! Async [`TailscaleNode`] runtime engine.
//!
//! Orchestrates ts2021 control-plane registration and map streaming, managed
//! DERP relay connections, UDP/STUN/Disco/WireGuard via [`Magicsock`],
//! [`PacketFilter`], and [`MagicDnsTable`] strictly through host-injected
//! [`NodeTransport`], [`NodeTaskSpawner`], and [`CancellationToken`].

mod control_dial;
mod control_loop;
mod derp_pool;
mod derp_probe;
mod derp_selector;
mod derp_worker;
mod dns_forward;
mod dns_packet;
mod driver;
mod driver_netmap;
mod icmp;
mod portmap_worker;
pub mod transport;

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use zero_platform_tokio::contract::CancellationToken;

use crate::dns::MagicDnsTable;
use crate::key::{DiscoPrivate, NodePublic};
use crate::magicsock::{MagicError, Magicsock, PeerStatus};
use crate::state::{NodeState, StateError};
use crate::validation::{IpPrefix, ParsedControlUrl};

use driver::{DriverInit, NodeDriver};

pub use transport::{
    BoxFuture, BoxNodeStream, NodeStream, NodeTaskSpawner, NodeTransport, NodeUdpSocket,
};

/// Maximum number of DERP regions kept connected concurrently.
pub const MAX_CONCURRENT_DERP_REGIONS: usize = 8;

/// Task budget required by [`TailscaleNode`] in a host component scope:
/// 1 driver + 1 control loop + 1 h2 connection + 1 UDP rx + 2 * 8 DERP r/w
/// + 4 reconnect headroom + 8 concurrent DNS forward tasks.
pub const REQUIRED_TASK_BUDGET: usize = 32;

const OUTBOUND_IP_QUEUE_CAP: usize = 256;
const NODE_EVENT_QUEUE_CAP: usize = 256;
const DIAGNOSTIC_CMD_QUEUE_CAP: usize = 16;

/// On-demand diagnostic trigger sent from [`TailscaleNodeHandle`] to [`NodeDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiagnosticCommand {
    /// Immediately re-run Netcheck DERP RTT probing, STUN, and LAN port mapping.
    RefreshAll,
    /// Immediately trigger a fresh Disco Ping + CallMeMaybe probe toward one peer.
    ProbePeer(NodePublic),
}

/// Runtime configuration for a [`TailscaleNode`].
#[derive(Clone, PartialEq, Eq)]
pub struct NodeConfig {
    pub control_url: ParsedControlUrl,
    pub auth_key: Option<String>,
    pub hostname: String,
    pub state_path: Option<PathBuf>,
    pub ephemeral: bool,
    pub exit_node: Option<String>,
    pub exit_node_allow_lan_access: bool,
    pub accept_routes: bool,
    pub advertise_routes: Vec<IpPrefix>,
    pub advertise_exit_node: bool,
    pub accept_dns: bool,
    pub enable_portmap: bool,
    pub mtu: u16,
    pub udp_port: u16,
}

impl fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("control_url", &self.control_url)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "[REDACTED]"))
            .field("hostname", &self.hostname)
            .field("state_path", &self.state_path)
            .field("ephemeral", &self.ephemeral)
            .field("exit_node", &self.exit_node)
            .field(
                "exit_node_allow_lan_access",
                &self.exit_node_allow_lan_access,
            )
            .field("accept_routes", &self.accept_routes)
            .field("advertise_routes", &self.advertise_routes)
            .field("advertise_exit_node", &self.advertise_exit_node)
            .field("accept_dns", &self.accept_dns)
            .field("enable_portmap", &self.enable_portmap)
            .field("mtu", &self.mtu)
            .field("udp_port", &self.udp_port)
            .finish()
    }
}

/// Lifecycle phase of a running [`TailscaleNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePhase {
    Starting,
    ConnectingControl,
    Registering,
    Running,
    Degraded,
    Stopped,
}

/// Point-in-time observable state snapshot of a [`TailscaleNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSnapshot {
    pub phase: NodePhase,
    pub self_node_key: NodePublic,
    pub self_addresses: Vec<IpAddr>,
    pub home_derp: u16,
    pub selected_exit_node: Option<String>,
    pub magic_dns_suffix: Option<String>,
    pub connected_derp_regions: Vec<u16>,
    pub derp_latencies_ms: BTreeMap<u16, u64>,
    pub mapping_varies_by_dest_ip: Option<bool>,
    pub working_ipv6: Option<bool>,
    pub portmap_protocol: Option<&'static str>,
    pub portmap_external_addr: Option<SocketAddr>,
    pub advertised_endpoints: Vec<String>,
    pub peers: Vec<PeerStatus>,
    pub last_error: Option<String>,
}

/// Asynchronous events emitted by [`TailscaleNode`] to its consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    /// Local Tailscale IP addresses were assigned or updated by control.
    SelfAddressesChanged(Vec<IpAddr>),
    /// Inbound decrypted, AllowedIPs-verified, and PacketFilter-accepted IP packet.
    ReceiveIp {
        peer: NodePublic,
        packet: Vec<u8>,
        source: IpAddr,
    },
    /// Synthesized IPv4/IPv6 + UDP reply for an intercepted MagicDNS query.
    MagicDnsReply { packet: Vec<u8> },
    /// High-signal runtime health, DERP failover, or NAT state transition for control events.
    DiagnosticTransition {
        reason: &'static str,
        detail: String,
    },
}

/// Errors returned while starting or sending packets to a [`TailscaleNode`].
#[derive(Debug)]
pub enum NodeError {
    /// Loading or creating persistent key state failed.
    State(StateError),
    /// Initializing Magicsock / WireGuard failed.
    Magic(MagicError),
    /// Spawning the main driver task via [`NodeTaskSpawner`] failed.
    Spawn(io::Error),
    /// Outbound IP channel is full (backpressure on non-blocking `send_ip`).
    QueueFull,
    /// Node driver has stopped and closed its inbound command channel.
    ChannelClosed,
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(err) => write!(f, "tailscale node state error: {err}"),
            Self::Magic(err) => write!(f, "tailscale magicsock error: {err}"),
            Self::Spawn(err) => write!(f, "tailscale node task spawn failed: {err}"),
            Self::QueueFull => f.write_str("tailscale outbound IP queue is full"),
            Self::ChannelClosed => f.write_str("tailscale node driver channel is closed"),
        }
    }
}

impl std::error::Error for NodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::State(err) => Some(err),
            Self::Magic(err) => Some(err),
            Self::Spawn(err) => Some(err),
            Self::QueueFull | Self::ChannelClosed => None,
        }
    }
}

impl From<StateError> for NodeError {
    fn from(err: StateError) -> Self {
        Self::State(err)
    }
}

impl From<MagicError> for NodeError {
    fn from(err: MagicError) -> Self {
        Self::Magic(err)
    }
}

/// Entry point for launching a host-owned async Tailscale node.
pub struct TailscaleNode;

impl TailscaleNode {
    /// Initializes node identity state and [`Magicsock`], spawns the
    /// `"tailscale-driver"` task through `spawner`, and returns a clonable
    /// [`TailscaleNodeHandle`] plus the [`NodeEvent`] stream.
    pub fn start(
        config: NodeConfig,
        transport: Arc<dyn NodeTransport>,
        spawner: Arc<dyn NodeTaskSpawner>,
        cancel: CancellationToken,
    ) -> Result<(TailscaleNodeHandle, mpsc::Receiver<NodeEvent>), NodeError> {
        let node_state = match &config.state_path {
            Some(path) => NodeState::load_or_create(path)?.0,
            None => NodeState::generate(),
        };

        let disco_priv = DiscoPrivate::generate();
        let magicsock = Magicsock::new(&node_state.node_private, disco_priv.clone(), config.mtu)?;

        let initial_snapshot = NodeSnapshot {
            phase: NodePhase::Starting,
            self_node_key: node_state.node_private.public(),
            self_addresses: Vec::new(),
            home_derp: 0,
            selected_exit_node: None,
            magic_dns_suffix: None,
            connected_derp_regions: Vec::new(),
            derp_latencies_ms: BTreeMap::new(),
            mapping_varies_by_dest_ip: None,
            working_ipv6: None,
            portmap_protocol: None,
            portmap_external_addr: None,
            advertised_endpoints: Vec::new(),
            peers: Vec::new(),
            last_error: None,
        };

        let snapshot = Arc::new(RwLock::new(initial_snapshot));
        let dns_table = Arc::new(RwLock::new(MagicDnsTable::default()));
        let self_addresses = Arc::new(RwLock::new(Vec::new()));

        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_IP_QUEUE_CAP);
        let (event_tx, event_rx) = mpsc::channel(NODE_EVENT_QUEUE_CAP);
        let (network_change_tx, network_change_rx) = watch::channel(0_u64);
        let (diagnostic_tx, diagnostic_rx) = mpsc::channel(DIAGNOSTIC_CMD_QUEUE_CAP);

        let driver = NodeDriver::new(DriverInit {
            config,
            node_state,
            disco_priv,
            magicsock,
            transport,
            spawner: Arc::clone(&spawner),
            cancel: cancel.clone(),
            outbound_rx,
            network_change_rx,
            diagnostic_rx,
            event_tx,
            snapshot: Arc::clone(&snapshot),
            dns_table: Arc::clone(&dns_table),
            self_addresses: Arc::clone(&self_addresses),
        });

        spawner
            .spawn("tailscale-driver", Box::pin(driver.run()))
            .map_err(NodeError::Spawn)?;

        let handle = TailscaleNodeHandle {
            outbound_tx,
            network_change_tx,
            diagnostic_tx,
            snapshot,
            dns_table,
            self_addresses,
            cancel,
        };

        Ok((handle, event_rx))
    }
}

/// Clonable control, packet-injection, and observation handle for a running [`TailscaleNode`].
#[derive(Clone)]
pub struct TailscaleNodeHandle {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    network_change_tx: watch::Sender<u64>,
    diagnostic_tx: mpsc::Sender<DiagnosticCommand>,
    snapshot: Arc<RwLock<NodeSnapshot>>,
    dns_table: Arc<RwLock<MagicDnsTable>>,
    self_addresses: Arc<RwLock<Vec<IpAddr>>>,
    cancel: CancellationToken,
}

impl fmt::Debug for TailscaleNodeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TailscaleNodeHandle")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl TailscaleNodeHandle {
    /// Non-blocking enqueue of an outbound IPv4/IPv6 packet into the node tunnel.
    pub fn send_ip(&self, packet: Vec<u8>) -> Result<(), NodeError> {
        self.outbound_tx.try_send(packet).map_err(|err| match err {
            TrySendError::Full(_) => NodeError::QueueFull,
            TrySendError::Closed(_) => NodeError::ChannelClosed,
        })
    }

    /// Asynchronously enqueues an outbound IPv4/IPv6 packet, awaiting backpressure.
    pub async fn send_ip_async(&self, packet: Vec<u8>) -> Result<(), NodeError> {
        self.outbound_tx
            .send(packet)
            .await
            .map_err(|_| NodeError::ChannelClosed)
    }

    /// Resolves a hostname or MagicDNS FQDN against the node's live [`MagicDnsTable`].
    pub fn resolve_magic_dns(&self, name: &str) -> Option<Vec<IpAddr>> {
        let table = self.dns_table.read().unwrap_or_else(|e| e.into_inner());
        table.resolve_name(name)
    }

    /// Returns the node's currently assigned Tailscale IP addresses.
    pub fn self_addresses(&self) -> Vec<IpAddr> {
        self.self_addresses
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns the first local Tailscale IP matching the address family of `dst`.
    pub fn local_address_for(&self, dst: IpAddr) -> Option<IpAddr> {
        let addrs = self
            .self_addresses
            .read()
            .unwrap_or_else(|e| e.into_inner());
        addrs
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == dst.is_ipv4())
    }

    /// Returns a point-in-time snapshot of the node's phase, DERP regions, and peers.
    pub fn snapshot(&self) -> NodeSnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Signals that host network topology or egress interfaces changed,
    /// prompting local endpoint refresh, STUN/DERP re-probing, and control reconnect.
    pub fn notify_network_change(&self) {
        self.network_change_tx.send_modify(|gen| {
            *gen = gen.wrapping_add(1);
        });
    }

    /// Triggers an immediate Netcheck DERP RTT probe, STUN probe, and LAN portmap refresh.
    pub fn trigger_diagnostic_refresh(&self) -> Result<(), NodeError> {
        self.diagnostic_tx
            .try_send(DiagnosticCommand::RefreshAll)
            .map_err(|err| match err {
                TrySendError::Full(_) => NodeError::QueueFull,
                TrySendError::Closed(_) => NodeError::ChannelClosed,
            })
    }

    /// Triggers an immediate Disco Ping + CallMeMaybe probe toward `peer_key`.
    pub fn trigger_peer_probe(&self, peer_key: NodePublic) -> Result<(), NodeError> {
        self.diagnostic_tx
            .try_send(DiagnosticCommand::ProbePeer(peer_key))
            .map_err(|err| match err {
                TrySendError::Full(_) => NodeError::QueueFull,
                TrySendError::Closed(_) => NodeError::ChannelClosed,
            })
    }

    /// Triggers an immediate Disco Ping + CallMeMaybe probe toward `peer_key` and
    /// awaits a fresh Disco Pong (up to `timeout`), returning `(latest_status, fresh_pong, elapsed)`.
    pub async fn probe_peer_and_wait(
        &self,
        peer_key: NodePublic,
        timeout: std::time::Duration,
    ) -> Result<(Option<PeerStatus>, bool, std::time::Duration), NodeError> {
        let before_seq = self
            .snapshot()
            .peers
            .iter()
            .find(|p| p.node_key == peer_key)
            .map(|p| p.disco_pong_seq)
            .unwrap_or(0);
        let started = std::time::Instant::now();
        self.trigger_peer_probe(peer_key)?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let current = self
                .snapshot()
                .peers
                .into_iter()
                .find(|p| p.node_key == peer_key);
            if current
                .as_ref()
                .is_some_and(|p| p.disco_pong_seq != before_seq)
            {
                return Ok((current, true, started.elapsed()));
            }
            if tokio::time::Instant::now() >= deadline || self.cancel.is_cancelled() {
                return Ok((current, false, started.elapsed()));
            }
            let step = std::time::Duration::from_millis(25)
                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            if self
                .cancel
                .run_until_cancelled(tokio::time::sleep(step))
                .await
                .is_none()
            {
                let latest = self
                    .snapshot()
                    .peers
                    .into_iter()
                    .find(|p| p.node_key == peer_key);
                return Ok((latest, false, started.elapsed()));
            }
        }
    }

    /// Signals graceful shutdown by cancelling the node's [`CancellationToken`].
    pub fn request_shutdown(&self) {
        self.cancel.cancel();
    }
}
