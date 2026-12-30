//! Same graph's actual users, virtual sockets and charged return originals.
use super::*;
impl SharedRawIpDevice {
    /// Preflight only; normal quiescence still requires the real flows/sockets
    /// and queued return originals to end before native/Scope replacement.
    pub(crate) fn replacement_users_retained(
        &self,
        stopping: &crate::component::catalog::ReplacementUsersPause,
        source: &zero_platform_tokio::controlled_carrier::CarrierOrigin,
    ) -> bool {
        self.task
            .flow_users()
            .is_some_and(|users| users.replacement_receivers_retained(stopping, source))
    }

    pub(crate) async fn quiescent(&self) -> bool {
        let domain = if !self
            .task
            .flow_users()
            .is_some_and(|users| users.quiescent())
        {
            Some("logical_users")
        } else if !self.returns.quiescent() {
            Some("packet_returns")
        } else if self.forwarded_packets.capacity() != self.forwarded_packets.max_capacity() {
            Some("forwarded_packets")
        } else if !self.udp.quiescent() {
            Some("udp_sockets_or_fragments")
        } else if !self.tcp.quiescent().await {
            Some("tcp_connections_or_control")
        } else {
            None
        };
        if let Some(domain) = domain {
            tracing::debug!(
                incarnation = self.incarnation,
                domain,
                "Packet stack quiescence remains charged"
            );
        }
        domain.is_none()
    }

    pub(crate) fn diagnostics_snapshot(&self) -> zero_api::OutboundDeviceDiagnosticsSnapshot {
        use zero_api::{OutboundDeviceCarrierKind, OutboundDeviceQuiescenceBlocker};
        let forwarded_queue_capacity = self.forwarded_packets.max_capacity();
        let forwarded_queue_used =
            forwarded_queue_capacity.saturating_sub(self.forwarded_packets.capacity());
        let ((return_frames_used, return_bytes_used), (return_frames_limit, return_bytes_limit)) =
            self.returns.budget_usage();
        let logical_users_quiescent = self
            .task
            .flow_users()
            .is_some_and(|users| users.quiescent());
        let packet_returns_quiescent = self.returns.quiescent();
        let udp_quiescent = self.udp.quiescent();
        let (tcp_active_connections, tcp_control_packets_pending) = self.tcp.try_diagnostics();
        let quiescence_blocker = if !logical_users_quiescent {
            Some(OutboundDeviceQuiescenceBlocker::LogicalUsers)
        } else if !packet_returns_quiescent {
            Some(OutboundDeviceQuiescenceBlocker::PacketReturns)
        } else if forwarded_queue_used > 0 {
            Some(OutboundDeviceQuiescenceBlocker::ForwardedPackets)
        } else if !udp_quiescent {
            Some(OutboundDeviceQuiescenceBlocker::UdpSocketsOrFragments)
        } else if tcp_active_connections.is_none() {
            Some(OutboundDeviceQuiescenceBlocker::TcpConnectionsContended)
        } else if tcp_active_connections.is_some_and(|active| active > 0)
            || tcp_control_packets_pending > 0
        {
            Some(OutboundDeviceQuiescenceBlocker::TcpConnectionsOrControl)
        } else {
            None
        };
        let carrier_kind = self.carrier.as_ref().map_or(
            OutboundDeviceCarrierKind::EndpointShared,
            wire::Carrier::kind,
        );
        let mut diagnostics = zero_api::OutboundDeviceDiagnosticsSnapshot {
            incarnation: self.incarnation,
            retired: self.retired.load(Ordering::Acquire),
            closed: self.is_closed(),
            carrier_kind,
            forwarded_queue_used,
            forwarded_queue_capacity,
            return_frames_used,
            return_frames_limit,
            return_bytes_used: return_bytes_used as u64,
            return_bytes_limit: return_bytes_limit as u64,
            logical_users_quiescent,
            packet_returns_quiescent,
            udp_quiescent,
            tcp_active_connections,
            tcp_control_packets_pending,
            quiescence_blocker,
            ..Default::default()
        };
        self.health
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .apply_diagnostics(&mut diagnostics);
        diagnostics
    }
}
