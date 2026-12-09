//! Public constants, action enum, and error type for [`Magicsock`](super::Magicsock).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use wireguard::runtime::TunnelError;

use crate::disco::DiscoError;
use crate::key::NodePublic;

/// Interval between active-session disco heartbeats (section 5.4).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);

/// Duration a peer's best UDP address stays trusted after a Pong (section 5.4).
pub const TRUST_UDP_DURATION: Duration = Duration::from_millis(6500);

/// Maximum wait for a disco Pong before expiring an in-flight Ping (section 5.4).
pub const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Minimum interval between disco Pings to the same endpoint (section 5.4).
pub const PING_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// Window after the last outbound packet during which heartbeats keep running (section 5.4).
pub const SESSION_ACTIVE_DURATION: Duration = Duration::from_secs(45);

/// Periodic full re-ping interval when current direct latency exceeds [`GOOD_ENOUGH_LATENCY`] (section 5.4).
pub const UPGRADE_UDP_INTERVAL: Duration = Duration::from_secs(60);

/// Direct UDP latency threshold below which periodic upgrade re-pings are skipped (section 5.4).
pub const GOOD_ENOUGH_LATENCY: Duration = Duration::from_millis(5);

/// Maximum age of STUN endpoints before requesting a fresh STUN probe (section 5.4).
pub const ENDPOINTS_FRESH_DURATION: Duration = Duration::from_secs(27);

/// Idle timeout before closing non-home DERP region connections (section 4.2).
pub const DERP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Errors returned by [`Magicsock`](super::Magicsock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagicError {
    /// Underlying WireGuard tunnel error.
    WireGuard(TunnelError),
    /// Disco packet codec error.
    Disco(DiscoError),
    /// No peer AllowedIPs route matched the destination IP.
    UnknownDestination(IpAddr),
    /// An exit node was configured but no eligible exit peer is active (fail-closed).
    BlackholeExit,
}

impl fmt::Display for MagicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireGuard(err) => write!(f, "wireguard tunnel error: {err:?}"),
            Self::Disco(err) => write!(f, "disco codec error: {err}"),
            Self::UnknownDestination(ip) => write!(f, "no tailscale peer route for {ip}"),
            Self::BlackholeExit => {
                f.write_str("selected exit node is unavailable; traffic blackholed")
            }
        }
    }
}

impl std::error::Error for MagicError {}

impl From<TunnelError> for MagicError {
    fn from(err: TunnelError) -> Self {
        Self::WireGuard(err)
    }
}

impl From<DiscoError> for MagicError {
    fn from(err: DiscoError) -> Self {
        Self::Disco(err)
    }
}

/// Outbound I/O and lifecycle actions emitted by [`Magicsock`](super::Magicsock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagicAction {
    /// Transmit a UDP datagram (WireGuard, Disco, or STUN) to `dst`.
    SendUdp { dst: SocketAddr, data: Vec<u8> },
    /// Transmit a packet (WireGuard or Disco) over DERP `region_id` to `dst`.
    SendDerp {
        region_id: u16,
        dst: NodePublic,
        data: Vec<u8>,
    },
    /// Deliver a decrypted and AllowedIPs-verified inner IP packet to the tunnel stack.
    ReceiveIp {
        peer: NodePublic,
        packet: Vec<u8>,
        source: IpAddr,
    },
    /// Local STUN-discovered endpoints are missing or stale (> 27 s); send a STUN probe.
    NeedStunProbe,
    /// Advertised endpoint list changed and should be pushed via a lite map update.
    EndpointsChanged {
        endpoints: Vec<String>,
        endpoint_types: Vec<u32>,
    },
    /// A non-home DERP region has been idle for [`DERP_IDLE_TIMEOUT`] and can be closed.
    CloseIdleDerp { region_id: u16 },
}
