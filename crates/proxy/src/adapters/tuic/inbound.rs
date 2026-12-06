//! Thin validated config projection into the protocol-owned TUIC v5 inbound component.

use super::{inbound_user_refs, TuicAdapter};
use ::tuic::{
    inbound::{TuicInboundBindPlan, TuicInboundProfile, TuicInboundSettings},
    validation::{
        parse_congestion_control, CongestionControl, DEFAULT_AUTH_TIMEOUT_SECS,
        DEFAULT_GC_INTERVAL_SECS, DEFAULT_GC_LIFETIME_SECS, DEFAULT_MAX_IDLE_TIME_SECS,
        DEFAULT_TASK_NEGOTIATION_TIMEOUT_SECS, MAX_UDP_RELAY_PACKET_SIZE,
    },
};
use std::{path::Path, time::Duration};
use zero_config::{InboundConfig, InboundProtocolConfig, RuntimeOptionsConfig};
use zero_engine::EngineError;
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};

use crate::component::RegistrationError;

impl TuicAdapter {
    pub(crate) fn inbound_options_in_runtime(
        &self,
        inbound: &InboundConfig,
        source_dir: Option<&Path>,
        runtime: &RuntimeOptionsConfig,
    ) -> Result<::tuic::component::Options, RegistrationError> {
        let n = |value| std::num::NonZeroUsize::new(value).expect("validated runtime budget");
        self.inbound_options(inbound, source_dir)?
            .with_metadata_limits(
                n(runtime.effective_metadata_max_probe_sockets(2)),
                n(runtime.effective_metadata_max_probe_attempts(8)),
                n(runtime.effective_metadata_max_send_calls(2)),
            )
            .and_then(|options| {
                options.with_quic_limits(
                    n(runtime.effective_quic_source_max_connections()),
                    n(runtime.effective_quic_shared_endpoint_max_users()),
                )
            })
            .map_err(|source| {
                ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
                    .with_source(source)
                    .into()
            })
    }

    pub(crate) fn inbound_options(
        &self,
        inbound: &InboundConfig,
        source_dir: Option<&Path>,
    ) -> Result<::tuic::component::Options, RegistrationError> {
        self.standard_options(inbound, source_dir)
            .map_err(|source| {
                ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
                    .with_source(source)
                    .into()
            })
    }

    fn standard_options(
        &self,
        inbound: &InboundConfig,
        source_dir: Option<&Path>,
    ) -> Result<::tuic::component::Options, EngineError> {
        let InboundProtocolConfig::Tuic {
            uuid,
            password,
            users,
            cert_path,
            key_path,
            congestion_control,
            zero_rtt_handshake,
            auth_timeout_secs,
            task_negotiation_timeout_secs,
            max_idle_time_secs,
            gc_interval_secs,
            gc_lifetime_secs,
            max_udp_relay_packet_size,
            alpn,
            up_bps,
            down_bps,
        } = &inbound.protocol
        else {
            return Err(std::io::Error::other("TUIC source received another protocol").into());
        };
        let listen = zero_core::address::socket_addr(&inbound.listen.address, inbound.listen.port)
            .ok_or_else(|| {
                std::io::Error::other("TUIC QUIC listener requires a literal IP address")
            })?;
        let cert_path = cert_path
            .as_deref()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| std::io::Error::other("TUIC inbound requires cert_path"))?;
        let key_path = key_path
            .as_deref()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| std::io::Error::other("TUIC inbound requires key_path"))?;
        let congestion_control = match congestion_control.as_deref() {
            Some(value) => parse_congestion_control(value).map_err(std::io::Error::other)?,
            None => CongestionControl::Cubic,
        };
        let settings = TuicInboundSettings {
            congestion_control,
            zero_rtt_handshake: *zero_rtt_handshake,
            auth_timeout: Duration::from_secs(
                auth_timeout_secs.unwrap_or(DEFAULT_AUTH_TIMEOUT_SECS),
            ),
            task_negotiation_timeout: Duration::from_secs(
                task_negotiation_timeout_secs.unwrap_or(DEFAULT_TASK_NEGOTIATION_TIMEOUT_SECS),
            ),
            max_idle_time: Duration::from_secs(
                max_idle_time_secs.unwrap_or(DEFAULT_MAX_IDLE_TIME_SECS),
            ),
            gc_interval: Duration::from_secs(gc_interval_secs.unwrap_or(DEFAULT_GC_INTERVAL_SECS)),
            gc_lifetime: Duration::from_secs(gc_lifetime_secs.unwrap_or(DEFAULT_GC_LIFETIME_SECS)),
            max_udp_relay_packet_size: max_udp_relay_packet_size
                .unwrap_or(MAX_UDP_RELAY_PACKET_SIZE),
            ..TuicInboundSettings::default()
        };
        let bind = TuicInboundBindPlan::new(cert_path, key_path, source_dir)
            .with_alpn(alpn.clone())
            .with_settings(settings);
        let user_refs = inbound_user_refs(uuid.as_deref(), password, users, *up_bps, *down_bps);
        let profile =
            TuicInboundProfile::from_config_users(user_refs).map_err(std::io::Error::other)?;
        let mut identity = serde_json::to_vec(inbound).map_err(std::io::Error::other)?;
        if let Some(dir) = source_dir {
            identity.extend_from_slice(dir.as_os_str().as_encoded_bytes());
        }
        Ok(::tuic::component::Options::new(
            listen,
            bind,
            profile,
            self.inbound_profiles.clone(),
            &inbound.tag,
            &identity,
        )?)
    }
}
