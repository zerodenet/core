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
use std::sync::Arc;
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

// ── ISS generator ─────────────────────────────────────────────────────

static NEXT_ISS: AtomicU32 = AtomicU32::new(1_000_000);
static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

fn next_iss() -> u32 {
    NEXT_ISS.fetch_add(128_000, Ordering::Relaxed)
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
    let mut needs_ack = false;
    let mut accepted_fin = false;
    let mut accepted_through = conn.rcv_nxt.load(Ordering::Acquire);

    if !tcp.payload.is_empty() {
        let payload_offset = if tcp.seq == accepted_through {
            Some(0)
        } else if sequence_before(tcp.seq, accepted_through) {
            let overlap = accepted_through.wrapping_sub(tcp.seq) as usize;
            (overlap < tcp.payload.len()).then_some(overlap)
        } else {
            None
        };

        if let Some(offset) = payload_offset {
            let payload = &tcp.payload[offset..];
            if conn.receive_buffer.push(payload) {
                accepted_through = accepted_through.wrapping_add(payload.len() as u32);
                conn.rcv_nxt.store(accepted_through, Ordering::Release);
            } else {
                // Keep rcv_nxt unchanged so the peer retransmits the segment.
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
            }
        }
        needs_ack = true;
    }

    if tcp.fin {
        let fin_sequence = tcp.seq.wrapping_add(tcp.payload.len() as u32);
        if fin_sequence == accepted_through {
            accepted_through = accepted_through.wrapping_add(1);
            conn.rcv_nxt.store(accepted_through, Ordering::Release);
            // Closing the shared buffer makes AsyncRead return EOF after all
            // accepted bytes are drained, preserving normal half-close.
            conn.receive_buffer.close();
            conn.state = TcpState::CloseWait;
            accepted_fin = true;
        }
        needs_ack = true;
    }

    (needs_ack, accepted_fin)
}
