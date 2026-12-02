//! Original client connections and retransmission/control payloads.
use super::*;
impl ClientTcpStack {
    pub async fn quiescent(&self) -> bool {
        self.connections.lock().await.is_empty() && self.control_packets.pending_packets() == 0
    }

    /// Non-blocking snapshot of `(active_connections, pending_control_packets)`.
    /// Returns `None` for active connections when the connection table lock is contended.
    pub fn try_diagnostics(&self) -> (Option<usize>, usize) {
        let active = self.connections.try_lock().ok().map(|map| map.len());
        (active, self.control_packets.pending_packets())
    }
}
