//! MASQUE (`0.1.0`, RFC 9298 `CONNECT-UDP` & RFC 9484 `CONNECT-IP`) protocol adapter.

use std::{sync::Arc, time::Duration};

use ::masque::{
    inbound::{MasqueInboundProfileStore, MasqueInboundUserRef},
    outbound::MasqueOutboundOptionsRef,
    validation::{
        parse_congestion_control, parse_mode, CongestionControl, MasqueMode,
        DEFAULT_IP_URI_TEMPLATE, DEFAULT_MAX_IDLE_TIME_SECS, DEFAULT_MTU, DEFAULT_SEND_WINDOW,
        DEFAULT_STREAM_RECEIVE_WINDOW, DEFAULT_UDP_URI_TEMPLATE,
    },
};
use zero_config::{InboundProtocolConfig, OutboundProtocolConfig};
use zero_traits::{ProtocolCapabilityDescriptor, ProtocolMetadata};

use crate::adapters::identity::NamedProtocolAdapter;

#[cfg(feature = "masque")]
pub(crate) mod inbound;
#[cfg(feature = "masque")]
pub(crate) mod outbound;

#[cfg(feature = "masque")]
#[derive(Debug, Default)]
pub(crate) struct MasqueAdapter {
    inbound_profiles: MasqueInboundProfileStore,
    outbound_pool: Arc<::masque::outbound::Pool>,
}

#[cfg(feature = "masque")]
pub(super) fn inbound_user_refs<'a>(
    auth_token: Option<&'a str>,
    users: &'a [zero_config::MasqueUserConfig],
    up_bps: Option<u64>,
    down_bps: Option<u64>,
) -> Vec<MasqueInboundUserRef<'a>> {
    if users.is_empty() {
        return auth_token
            .filter(|token| !token.is_empty())
            .map(|token| MasqueInboundUserRef {
                token,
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
        .map(|user| MasqueInboundUserRef {
            token: user.token.as_str(),
            principal_key: user.principal_key.as_deref(),
            up_bps: user.up_bps.or(up_bps),
            down_bps: user.down_bps.or(down_bps),
            device_limit: user.device_limit,
            quota_remaining_bytes: user.quota_remaining_bytes,
            policy_revision: user.policy_revision,
        })
        .collect()
}

#[cfg(feature = "masque")]
pub(super) fn pool_profile(
    tag: &str,
    protocol: &OutboundProtocolConfig,
    binding: zero_platform_tokio::contract::network::UpstreamBinding,
    identity: Arc<[u8]>,
) -> Result<Option<::masque::outbound::Profile>, &'static str> {
    let OutboundProtocolConfig::Masque {
        server,
        port,
        mode,
        auth_token,
        udp_uri_template,
        ip_uri_template,
        mtu,
        congestion_control,
        zero_rtt_handshake,
        max_idle_time_secs,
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
    let mode = match mode.as_deref() {
        Some(value) => parse_mode(value)?,
        None => MasqueMode::Both,
    };
    let congestion_control = match congestion_control.as_deref() {
        Some(value) => parse_congestion_control(value)?,
        None => CongestionControl::Cubic,
    };
    let profile = ::masque::outbound::Profile::new(
        tag,
        server,
        *port,
        MasqueOutboundOptionsRef {
            mode,
            auth_token: auth_token.as_deref(),
            udp_uri_template: udp_uri_template
                .as_deref()
                .unwrap_or(DEFAULT_UDP_URI_TEMPLATE),
            ip_uri_template: ip_uri_template
                .as_deref()
                .unwrap_or(DEFAULT_IP_URI_TEMPLATE),
            mtu: mtu.unwrap_or(DEFAULT_MTU),
            congestion_control,
            zero_rtt_handshake: *zero_rtt_handshake,
            max_idle_timeout: Duration::from_secs(
                max_idle_time_secs.unwrap_or(DEFAULT_MAX_IDLE_TIME_SECS),
            ),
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

#[cfg(feature = "masque")]
impl NamedProtocolAdapter for MasqueAdapter {
    const PROTOCOL_NAME: &'static str = "masque";
    const FEATURE_NAME: &'static str = "masque";

    fn on_config_reloaded(&self, config: &zero_config::RuntimeConfig) {
        for inbound in &config.inbounds {
            let InboundProtocolConfig::Masque {
                auth_token,
                users,
                up_bps,
                down_bps,
                ..
            } = &inbound.protocol
            else {
                continue;
            };
            let user_refs = inbound_user_refs(auth_token.as_deref(), users, *up_bps, *down_bps);
            let _ = self.inbound_profiles.replace(&inbound.tag, &user_refs);
        }
    }
}

#[cfg(feature = "masque")]
impl ProtocolMetadata for MasqueAdapter {
    fn descriptor(&self) -> ProtocolCapabilityDescriptor {
        ::masque::MasqueProtocol.descriptor()
    }
}
