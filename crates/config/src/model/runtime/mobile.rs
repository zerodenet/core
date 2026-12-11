//! Mobile resource-budget presets (including iOS 50 MiB NEPacketTunnelProvider jetsam guard).
//!
//! Presets only fill omitted (`None`) owner bounds so explicit user overrides
//! always win.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfile {
    /// Standard desktop/server defaults.
    #[default]
    Default,
    /// Android VpnService / general mobile memory & battery budget.
    Mobile,
    /// Strict iOS `NEPacketTunnelProvider` budget sized to stay safely below
    /// Apple's 50 MiB jetsam termination ceiling.
    MobileIos,
}

impl RuntimeOptionsConfig {
    /// Apply resource-budget ceilings for `profile` to any omitted (`None`)
    /// fields. Explicit user-supplied limits are preserved unchanged.
    pub fn apply_profile(&mut self, profile: RuntimeProfile) {
        self.profile = match profile {
            RuntimeProfile::Default => self.profile,
            other => Some(other),
        };
        match profile {
            RuntimeProfile::Default => {}
            RuntimeProfile::Mobile => {
                self.raw_ip_max_tcp_connections.get_or_insert(512);
                self.raw_ip_max_udp_associations.get_or_insert(256);
                self.raw_ip_max_dns_queries.get_or_insert(64);
                self.raw_ip_max_icmp_probes.get_or_insert(32);
                self.system_tun_max_tcp_dns_connections.get_or_insert(64);
                self.packet_return_max_routes.get_or_insert(512);
                self.packet_return_max_conversations.get_or_insert(1024);
                self.packet_return_max_observations.get_or_insert(512);
                self.packet_return_max_frames.get_or_insert(128);
                self.packet_return_max_bytes.get_or_insert(2 * 1024 * 1024);
                self.packet_return_total_max_frames.get_or_insert(256);
                self.packet_return_total_max_bytes
                    .get_or_insert(4 * 1024 * 1024);
                self.packet_transmit_total_max_frames.get_or_insert(1024);
                self.packet_transmit_total_max_bytes
                    .get_or_insert(4 * 1024 * 1024);
                self.packet_native_read_total_max_frames.get_or_insert(128);
                self.packet_native_read_total_max_bytes
                    .get_or_insert(2 * 1024 * 1024);
                self.packet_driver_metadata_total_max_allocations
                    .get_or_insert(4096);
                self.packet_driver_metadata_total_max_bytes
                    .get_or_insert(2 * 1024 * 1024);
                self.quic_source_max_connections.get_or_insert(256);
                self.quic_max_queue_packets.get_or_insert(64);
                self.quic_total_max_buffered_bytes
                    .get_or_insert(8 * 1024 * 1024);
                self.dns_wire_total_max_buffered_bytes
                    .get_or_insert(2 * 1024 * 1024);
                self.ss_legacy_replay_max_bytes
                    .get_or_insert(4 * 1024 * 1024);
                self.ss_tcp_replay_max_salts.get_or_insert(32_768);
                self.hysteria2_max_entries.get_or_insert(32);
                self.hysteria2_max_udp_sessions.get_or_insert(256);
                self.hysteria2_udp_pending_bytes.get_or_insert(1024 * 1024);
                self.carrier_max_total_originals.get_or_insert(512);
                self.component_total_max_tasks.get_or_insert(1024);
                self.direct_max_originals.get_or_insert(512);
                self.direct_max_tasks.get_or_insert(64);
                self.inbound_max_accepted_sockets.get_or_insert(512);
                self.inbound_max_datagram_associations.get_or_insert(512);
                self.event_log_stats_max_bytes.get_or_insert(512 * 1024);
                self.device_load_sample_interval_seconds.get_or_insert(0);
                if self.event_log_capacity == DEFAULT_EVENT_LOG_CAPACITY {
                    self.event_log_capacity = 256;
                }
            }
            RuntimeProfile::MobileIos => {
                self.raw_ip_max_tcp_connections.get_or_insert(256);
                self.raw_ip_max_udp_associations.get_or_insert(128);
                self.raw_ip_max_dns_queries.get_or_insert(64);
                self.raw_ip_max_icmp_probes.get_or_insert(16);
                self.system_tun_max_tcp_dns_connections.get_or_insert(32);
                self.packet_return_max_routes.get_or_insert(256);
                self.packet_return_max_conversations.get_or_insert(512);
                self.packet_return_max_observations.get_or_insert(256);
                self.packet_return_max_frames.get_or_insert(64);
                self.packet_return_max_bytes.get_or_insert(1024 * 1024);
                self.packet_return_total_max_frames.get_or_insert(128);
                self.packet_return_total_max_bytes
                    .get_or_insert(2 * 1024 * 1024);
                self.packet_transmit_total_max_frames.get_or_insert(512);
                self.packet_transmit_total_max_bytes
                    .get_or_insert(2 * 1024 * 1024);
                self.packet_native_read_total_max_frames.get_or_insert(64);
                self.packet_native_read_total_max_bytes
                    .get_or_insert(1024 * 1024);
                self.packet_driver_metadata_total_max_allocations
                    .get_or_insert(2048);
                self.packet_driver_metadata_total_max_bytes
                    .get_or_insert(1024 * 1024);
                self.quic_source_max_connections.get_or_insert(128);
                self.quic_max_queue_packets.get_or_insert(32);
                self.quic_total_max_buffered_bytes
                    .get_or_insert(4 * 1024 * 1024);
                self.dns_wire_total_max_buffered_bytes
                    .get_or_insert(1024 * 1024);
                self.ss_legacy_replay_max_bytes
                    .get_or_insert(2 * 1024 * 1024);
                self.ss_tcp_replay_max_salts.get_or_insert(16_384);
                self.hysteria2_max_entries.get_or_insert(16);
                self.hysteria2_max_udp_sessions.get_or_insert(128);
                self.hysteria2_udp_pending_bytes.get_or_insert(512 * 1024);
                self.carrier_max_total_originals.get_or_insert(256);
                self.component_total_max_tasks.get_or_insert(512);
                self.direct_max_originals.get_or_insert(256);
                self.direct_max_tasks.get_or_insert(32);
                self.inbound_max_accepted_sockets.get_or_insert(256);
                self.inbound_max_datagram_associations.get_or_insert(256);
                self.event_log_stats_max_bytes.get_or_insert(256 * 1024);
                self.device_load_sample_interval_seconds.get_or_insert(0);
                if self.event_log_capacity == DEFAULT_EVENT_LOG_CAPACITY {
                    self.event_log_capacity = 128;
                }
            }
        }
    }

    /// Apply any profile declared in `self.profile`.
    pub fn apply_configured_profile(&mut self) {
        if let Some(profile) = self.profile {
            self.apply_profile(profile);
        }
    }
}

#[cfg(test)]
mod tests;
