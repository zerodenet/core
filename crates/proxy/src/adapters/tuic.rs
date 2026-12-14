//! TUIC v5 (`1.0.0`) protocol adapter.

use std::{sync::Arc, time::Duration};

use ::tuic::{
    inbound::{TuicInboundProfileStore, TuicInboundUserRef},
    outbound::TuicOutboundOptionsRef,
    validation::{
        parse_congestion_control, parse_udp_relay_mode, CongestionControl, UdpRelayMode,
        DEFAULT_GC_INTERVAL_SECS, DEFAULT_GC_LIFETIME_SECS, DEFAULT_HEARTBEAT_SECS,
        DEFAULT_MAX_IDLE_TIME_SECS, DEFAULT_SEND_WINDOW, DEFAULT_STREAM_RECEIVE_WINDOW,
        MAX_UDP_RELAY_PACKET_SIZE,
    },
};
use zero_config::{InboundProtocolConfig, OutboundProtocolConfig};
use zero_traits::{ProtocolCapabilityDescriptor, ProtocolMetadata};

use crate::adapters::identity::NamedProtocolAdapter;

#[cfg(feature = "tuic")]
pub(crate) mod inbound;
#[cfg(feature = "tuic")]
pub(crate) mod outbound;

#[cfg(feature = "tuic")]
#[derive(Debug, Default)]
pub(crate) struct TuicAdapter {
    inbound_profiles: TuicInboundProfileStore,
    outbound_pool: Arc<::tuic::outbound::Pool>,
}

#[cfg(feature = "tuic")]
pub(super) fn inbound_user_refs<'a>(
    uuid: Option<&'a str>,
    password: &'a str,
    users: &'a [zero_config::TuicUserConfig],
    up_bps: Option<u64>,
    down_bps: Option<u64>,
) -> Vec<TuicInboundUserRef<'a>> {
    if users.is_empty() {
        return uuid
            .filter(|id| !id.is_empty())
            .map(|id| TuicInboundUserRef {
                uuid: id,
                password,
                principal_key: None,
                up_bps,
                down_bps,
                device_limit: None,
                quota_remaining_bytes: None,
                policy_revision: None,
            })
            .into_iter()
            .collect();
    }
    users
        .iter()
        .map(|user| TuicInboundUserRef {
            uuid: user.uuid.as_str(),
            password: user.password.as_str(),
            principal_key: user.principal_key.as_deref(),
            up_bps: user.up_bps.or(up_bps),
            down_bps: user.down_bps.or(down_bps),
            device_limit: user.device_limit,
            quota_remaining_bytes: user.quota_remaining_bytes,
            policy_revision: user.policy_revision,
        })
        .collect()
}

#[cfg(feature = "tuic")]
pub(super) fn pool_profile(
    tag: &str,
    protocol: &OutboundProtocolConfig,
    binding: zero_platform_tokio::contract::network::UpstreamBinding,
    identity: Arc<[u8]>,
) -> Result<Option<::tuic::outbound::Profile>, &'static str> {
    let OutboundProtocolConfig::Tuic {
        server,
        port,
        uuid,
        password,
        congestion_control,
        udp_relay_mode,
        zero_rtt_handshake,
        heartbeat_secs,
        gc_interval_secs,
        gc_lifetime_secs,
        max_idle_time_secs,
        max_udp_relay_packet_size,
        alpn,
        server_name,
        disable_sni,
        insecure,
        client_fingerprint,
        ca_cert_path,
        tls_options,
    } = protocol
    else {
        return Ok(None);
    };
    let congestion_control = match congestion_control.as_deref() {
        Some(value) => parse_congestion_control(value)?,
        None => CongestionControl::Cubic,
    };
    let udp_relay_mode = match udp_relay_mode.as_deref() {
        Some(value) => parse_udp_relay_mode(value)?,
        None => UdpRelayMode::Native,
    };
    let profile = ::tuic::outbound::Profile::new(
        tag,
        server,
        *port,
        TuicOutboundOptionsRef {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake: *zero_rtt_handshake,
            heartbeat: Duration::from_secs(heartbeat_secs.unwrap_or(DEFAULT_HEARTBEAT_SECS)),
            gc_interval: Duration::from_secs(gc_interval_secs.unwrap_or(DEFAULT_GC_INTERVAL_SECS)),
            gc_lifetime: Duration::from_secs(gc_lifetime_secs.unwrap_or(DEFAULT_GC_LIFETIME_SECS)),
            max_idle_timeout: Duration::from_secs(
                max_idle_time_secs.unwrap_or(DEFAULT_MAX_IDLE_TIME_SECS),
            ),
            max_udp_relay_packet_size: max_udp_relay_packet_size
                .unwrap_or(MAX_UDP_RELAY_PACKET_SIZE),
            send_window: DEFAULT_SEND_WINDOW,
            stream_receive_window: DEFAULT_STREAM_RECEIVE_WINDOW,
            alpn,
            server_name: server_name.as_deref(),
            disable_sni: *disable_sni,
            insecure: *insecure,
            client_fingerprint: client_fingerprint.as_deref(),
        },
        binding,
        identity,
    )?
    .with_ca_cert_path(ca_cert_path.as_deref())
    .with_tls_options(tls_options.to_options());
    Ok(Some(profile))
}

#[cfg(feature = "tuic")]
impl NamedProtocolAdapter for TuicAdapter {
    const PROTOCOL_NAME: &'static str = "tuic";
    const FEATURE_NAME: &'static str = "tuic";

    fn on_config_reloaded(&self, config: &zero_config::RuntimeConfig) {
        for inbound in &config.inbounds {
            let InboundProtocolConfig::Tuic {
                uuid,
                password,
                users,
                up_bps,
                down_bps,
                ..
            } = &inbound.protocol
            else {
                continue;
            };
            let user_refs = inbound_user_refs(uuid.as_deref(), password, users, *up_bps, *down_bps);
            let _ = self.inbound_profiles.replace(&inbound.tag, &user_refs);
        }
    }
}

#[cfg(feature = "tuic")]
impl ProtocolMetadata for TuicAdapter {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        ::tuic::TuicProtocol.descriptor()
    }
}
