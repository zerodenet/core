//! Thin validated config projection into the protocol-owned MASQUE inbound component.

use super::{inbound_user_refs, MasqueAdapter};
use ::masque::{
    inbound::{MasqueInboundBindPlan, MasqueInboundProfile, MasqueInboundSettings},
    validation::{
        parse_congestion_control, parse_mode, CongestionControl, MasqueMode,
        DEFAULT_MAX_IDLE_TIME_SECS, DEFAULT_MTU,
    },
};
use std::{path::Path, time::Duration};
use zero_config::{InboundConfig, InboundProtocolConfig, RuntimeOptionsConfig};
use zero_engine::EngineError;
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};

use crate::component::RegistrationError;

impl MasqueAdapter {
    pub(crate) fn inbound_options_in_runtime(
        &self,
        inbound: &InboundConfig,
        source_dir: Option<&Path>,
        runtime: &RuntimeOptionsConfig,
    ) -> Result<::masque::component::Options, RegistrationError> {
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
    ) -> Result<::masque::component::Options, RegistrationError> {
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
    ) -> Result<::masque::component::Options, EngineError> {
        let InboundProtocolConfig::Masque {
            mode,
            auth_token,
            users,
            allow_anonymous,
            cidr_pool,
            mtu,
            cert_path,
            key_path,
            congestion_control,
            zero_rtt_handshake,
            max_idle_time_secs,
            alpn,
            up_bps,
            down_bps,
        } = &inbound.protocol
        else {
            return Err(std::io::Error::other("MASQUE source received another protocol").into());
        };
        let listen = zero_core::address::socket_addr(&inbound.listen.address, inbound.listen.port)
            .ok_or_else(|| {
                std::io::Error::other("MASQUE QUIC listener requires a literal IP address")
            })?;
        let cert_path = cert_path
            .as_deref()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| std::io::Error::other("MASQUE inbound requires cert_path"))?;
        let key_path = key_path
            .as_deref()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| std::io::Error::other("MASQUE inbound requires key_path"))?;
        let mode = match mode.as_deref() {
            Some(value) => parse_mode(value).map_err(std::io::Error::other)?,
            None => MasqueMode::Both,
        };
        let congestion_control = match congestion_control.as_deref() {
            Some(value) => parse_congestion_control(value).map_err(std::io::Error::other)?,
            None => CongestionControl::Cubic,
        };
        let defaults = MasqueInboundSettings::default();
        let settings = MasqueInboundSettings {
            mode,
            cidr_pool: if cidr_pool.is_empty() {
                defaults.cidr_pool.clone()
            } else {
                cidr_pool.clone()
            },
            mtu: mtu.unwrap_or(DEFAULT_MTU),
            allow_anonymous: *allow_anonymous,
            congestion_control,
            zero_rtt_handshake: *zero_rtt_handshake,
            max_idle_time: Duration::from_secs(
                max_idle_time_secs.unwrap_or(DEFAULT_MAX_IDLE_TIME_SECS),
            ),
            ..defaults
        };
        let bind = MasqueInboundBindPlan::new(cert_path, key_path, source_dir)
            .with_alpn(alpn.clone())
            .with_settings(settings);
        let user_refs = inbound_user_refs(auth_token.as_deref(), users, *up_bps, *down_bps);
        let profile =
            MasqueInboundProfile::from_config_users(user_refs).map_err(std::io::Error::other)?;
        let mut identity = serde_json::to_vec(inbound).map_err(std::io::Error::other)?;
        if let Some(dir) = source_dir {
            identity.extend_from_slice(dir.as_os_str().as_encoded_bytes());
        }
        Ok(::masque::component::Options::new(
            listen,
            bind,
            profile,
            self.inbound_profiles.clone(),
            &inbound.tag,
            &identity,
        )?)
    }
}
