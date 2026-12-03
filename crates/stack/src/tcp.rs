//! User-space TCP termination stack.
//!
//! Implements [`zero_traits::TcpStack`] by maintaining a minimal TCP state machine
//! per connection.  Raw IP packets arrive via [`feed`]; the stack
//! completes three-way handshakes, extracts payload, and makes
//! established connections available via [`accept`].
//!
//! # State machine
//!
//! ```text
//!  SYN ──► SynReceived ──ACK──► Established ──FIN──► CloseWait ──FIN-ACK──► (removed)
//!                                         │
//!                                         └──proxy shutdown──► (FIN sent, removed)
//! ```
//!
//! [`feed`]: zero_traits::TcpStack::feed
//! [`accept`]: zero_traits::TcpStack::accept

mod accept_wake;
#[cfg(test)]
mod cancellation_tests;
pub mod client;
mod control;
mod cubic;
mod feed;
#[cfg(all(test, feature = "packet-memory"))]
#[path = "tcp/memory_tests.rs"]
mod memory_tests;
mod output;
mod quiescence;
mod receive;
mod retransmission;
mod stack;
mod stream;
#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use tracing::warn;
use zero_traits::SocketAddress;

use crate::packet::{self, tcp_flags, Endpoint, ParsedTcp};
use control::TcpControlPackets;
use receive::TcpReceiveBuffer;
use retransmission::{RetransmissionResult, RetransmissionWait, TcpSendControl};

pub use stack::UserTcpStack;
pub use stream::UserTcpStream;

use stack::run_retransmission_worker;
use stream::TcpWrite;

const MAX_TCP_CONNECTIONS: usize = 8_192;
const MAX_TCP_HALF_OPEN_CONNECTIONS: usize = 1_024;
const TCP_RECEIVE_BUFFER_BYTES: usize = u16::MAX as usize;
const TCP_SCALED_RECEIVE_SHIFT: u8 = 3;
const TCP_SCALED_RECEIVE_BUFFER_BYTES: usize = 256 * 1024;

// ── ISS generator ─────────────────────────────────────────────────────

static NEXT_ISS: OnceLock<AtomicU32> = OnceLock::new();
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

fn next_iss() -> u32 {
    NEXT_ISS
        .get_or_init(|| AtomicU32::new(rand::random::<u32>()))
        .fetch_add(128_000, Ordering::Relaxed)
}

fn rst_sequence_acceptable(conn: &Conn, tcp: &ParsedTcp<'_>) -> bool {
    match conn.state {
        TcpState::SynSent => !tcp.ack_flag || tcp.ack == conn.snd_nxt.load(Ordering::Acquire),
        TcpState::SynReceived | TcpState::Established | TcpState::CloseWait => {
            let rcv_nxt = conn.rcv_nxt.load(Ordering::Acquire);
            let window = conn.receive_buffer.window_bytes().max(1);
            !sequence_before(tcp.seq, rcv_nxt)
                && !sequence_after(tcp.seq, rcv_nxt.wrapping_add(window))
        }
    }
}

fn sequence_before(candidate: u32, reference: u32) -> bool {
    (candidate.wrapping_sub(reference) as i32) < 0
}

fn sequence_after(candidate: u32, reference: u32) -> bool {
    sequence_before(reference, candidate)
}

// ── Connection key ────────────────────────────────────────────────────

/// (src_ip, src_port, dst_ip, dst_port) — as seen in the incoming packet.
type ConnKey = (IpAddr, u16, IpAddr, u16);

fn key_from_parsed(t: &ParsedTcp) -> ConnKey {
    (t.src.ip, t.src.port, t.dst.ip, t.dst.port)
}

fn key_reversed(k: &ConnKey) -> ConnKey {
    (k.2, k.3, k.0, k.1)
}

fn endpoint_to_sockaddr(ep: &Endpoint) -> SocketAddress {
    let ip = match ep.ip {
        IpAddr::V4(v4) => zero_traits::IpAddress::V4(v4.octets()),
        IpAddr::V6(v6) => zero_traits::IpAddress::V6(v6.octets()),
    };
    SocketAddress::new(ip, ep.port)
}

fn default_peer_mss(ip: IpAddr) -> u16 {
    if ip.is_ipv4() {
        536
    } else {
        1_220
    }
}

// ── TCP state ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    /// We sent SYN, waiting for SYN-ACK from the remote peer.
    SynSent,
    /// We sent SYN-ACK, waiting for ACK from client.
    SynReceived,
    /// Three-way handshake complete, data transfer.
    Established,
    /// Received FIN from client, waiting for our FIN-ACK to be sent.
    CloseWait,
}

/// Per-connection state tracked by the stack.
struct Conn {
    id: u64,
    state: TcpState,
    /// Next sequence number to send (our side).
    snd_nxt: Arc<AtomicU32>,
    /// Send-side acknowledgement and peer receive-window state.
    send_control: Arc<TcpSendControl>,
    /// Next expected receive sequence number (client side).
    rcv_nxt: Arc<AtomicU32>,
    /// Byte-bounded inbound payload storage shared with the proxy stream.
    receive_buffer: Arc<TcpReceiveBuffer>,
    /// Last time we saw activity on this connection.
    last_active: Instant,
    /// Shared with the stream writer so the stack can retire a fully closed flow.
    fin_sent: Arc<AtomicBool>,
    peer_mss: u16,
    /// Client-side tunnel path MTU learned from an authenticated ICMP error.
    path_mtu: Option<usize>,
    connect_waiter: Option<tokio::sync::oneshot::Sender<UserTcpStream>>,
    peer_identity: Option<Arc<str>>,
    observer: Option<Arc<dyn zero_traits::IoObserver>>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.send_control.stop();
    }
}

fn accept_client_segment(conn: &mut Conn, tcp: &ParsedTcp<'_>) -> (bool, bool) {
    if tcp.payload.is_empty() && !tcp.fin {
        return (false, false);
    }

    let rcv_nxt = conn.rcv_nxt.load(Ordering::Acquire);
    let (relative_offset, payload, fin) = if tcp.seq == rcv_nxt {
        (0usize, tcp.payload, tcp.fin)
    } else if sequence_before(tcp.seq, rcv_nxt) {
        let overlap = rcv_nxt.wrapping_sub(tcp.seq) as usize;
        if overlap < tcp.payload.len() {
            (0usize, &tcp.payload[overlap..], tcp.fin)
        } else if overlap == tcp.payload.len() && tcp.fin {
            (0usize, &[][..], true)
        } else {
            // Pure retransmission already below rcv_nxt: send duplicate ACK.
            return (true, false);
        }
    } else {
        let gap = tcp.seq.wrapping_sub(rcv_nxt) as usize;
        if gap > conn.receive_buffer.capacity() {
            return (true, false);
        }
        (gap, tcp.payload, tcp.fin)
    };

    let outcome = conn.receive_buffer.ingest(relative_offset, payload, fin);
    if outcome.rejected_full {
        if let Some(report) = conn.receive_buffer.rejection_report(Instant::now()) {
            warn!(
                connection_id = conn.id,
                source = ?tcp.src,
                destination = ?tcp.dst,
                buffered_bytes = report.buffered,
                available_bytes = report.available,
                payload_bytes = payload.len(),
                buffer_closed = report.closed,
                suppressed_rejections = report.suppressed,
                "tcp receive buffer full, rejecting segment"
            );
        }
        return (true, false);
    }

    let mut next_rcv = rcv_nxt.wrapping_add(outcome.advanced as u32);
    if outcome.accepted_fin {
        next_rcv = next_rcv.wrapping_add(1);
        conn.state = TcpState::CloseWait;
    }
    if next_rcv != rcv_nxt {
        conn.rcv_nxt.store(next_rcv, Ordering::Release);
    }

    (true, outcome.accepted_fin)
}
