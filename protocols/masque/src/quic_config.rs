//! Shared QUIC transport and TLS 1.3 configuration builders for MASQUE over HTTP/3.

use crate::outbound::Profile;
use crate::validation::{CongestionControl, DEFAULT_ALPN};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use zero_platform_tokio::contract::{ChannelError, Impact, Reason, Stage};

/// Default QUIC datagram receive/send buffer sizes (`1 MiB`).
const DATAGRAM_BUFFER_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_STREAMS: u32 = 1024;

/// Build the Quinn congestion controller factory for the selected algorithm.
pub fn congestion_controller_factory(
    algorithm: CongestionControl,
) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
    match algorithm {
        CongestionControl::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
        CongestionControl::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
        CongestionControl::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
    }
}

/// Build a MASQUE `quinn::TransportConfig` with flow-control windows,
/// congestion control, idle timeout, and RFC 9221 QUIC datagrams enabled.
pub fn build_transport_config(
    congestion: CongestionControl,
    max_idle_timeout: Option<Duration>,
    send_window: u64,
    stream_receive_window: u64,
) -> Result<quinn::TransportConfig, io::Error> {
    let mut config = quinn::TransportConfig::default();
    config.congestion_controller_factory(congestion_controller_factory(congestion));
    config.send_window(send_window);
    let stream_rwnd: quinn::VarInt = stream_receive_window.try_into().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid stream_receive_window")
    })?;
    let conn_rwnd: quinn::VarInt = stream_receive_window
        .saturating_mul(2)
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid receive_window"))?;
    config.stream_receive_window(stream_rwnd);
    config.receive_window(conn_rwnd);
    if let Some(idle) = max_idle_timeout {
        let idle = idle
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid max_idle_timeout"))?;
        config.max_idle_timeout(Some(idle));
    } else {
        config.max_idle_timeout(None);
    }
    config.max_concurrent_bidi_streams(MAX_CONCURRENT_STREAMS.into());
    config.max_concurrent_uni_streams(MAX_CONCURRENT_STREAMS.into());
    config.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_BYTES));
    config.datagram_send_buffer_size(DATAGRAM_BUFFER_BYTES);
    Ok(config)
}

/// Normalize ALPN list, defaulting to `["h3"]` when empty.
pub(crate) fn effective_alpn(alpn: &[String]) -> Vec<String> {
    if alpn.is_empty() {
        vec![DEFAULT_ALPN.to_owned()]
    } else {
        alpn.to_vec()
    }
}

/// Build a TLS 1.3-only `quinn::ClientConfig` for an outbound MASQUE [`Profile`].
pub fn build_client_config(
    profile: &Profile,
    ca_pem: Option<&[u8]>,
) -> Result<quinn::ClientConfig, ChannelError> {
    let ca_path = profile.ca_cert_path();
    let tls_profile = zero_transport::profile::OwnedClientTlsProfile {
        options: profile.tls_options().clone(),
        server_name: profile.server_name_override().map(str::to_owned),
        disable_sni: profile.disable_sni(),
        ca_cert_path: ca_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        insecure: profile.insecure(),
        alpn: effective_alpn(profile.alpn()),
        client_fingerprint: profile.client_fingerprint().map(str::to_owned),
    };

    let mut tls = match (ca_path.as_deref(), ca_pem) {
        (Some(_), Some(pem)) => {
            zero_transport::tls::config::client_with_ca_pem(&tls_profile, None, true, pem)
        }
        (Some(_), None) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "declared QUIC CA material was not prepared",
        )),
        (None, Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected QUIC CA material",
        )),
        (None, None) => zero_transport::tls::config::client(&tls_profile, None, true),
    }
    .map_err(|source| {
        ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
            .with_source(source)
    })?;

    tls.enable_sni = !profile.disable_sni();
    if profile.zero_rtt_handshake() {
        tls.enable_early_data = true;
        if !profile.tls_options().parameters.enable_session_resumption {
            tls.resumption = rustls::client::Resumption::in_memory_sessions(256);
        }
    }

    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|source| {
        ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
            .with_source(io::Error::other(source))
    })?;

    let transport = build_transport_config(
        profile.congestion_control(),
        Some(profile.max_idle_timeout()),
        profile.send_window(),
        profile.stream_receive_window(),
    )
    .map_err(|source| {
        ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
            .with_source(source)
    })?;

    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    Ok(config)
}
