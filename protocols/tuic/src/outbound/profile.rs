//! Cold outbound TUIC v5 pool profile.

use crate::validation::{
    parse_uuid, validate_alpn, validate_gc_interval, validate_gc_lifetime, validate_heartbeat,
    validate_max_idle_time, validate_max_udp_relay_packet_size, validate_password,
    CongestionControl, UdpRelayMode, DEFAULT_GC_INTERVAL_SECS, DEFAULT_GC_LIFETIME_SECS,
    DEFAULT_HEARTBEAT_SECS, DEFAULT_MAX_IDLE_TIME_SECS, DEFAULT_SEND_WINDOW,
    DEFAULT_STREAM_RECEIVE_WINDOW, MAX_UDP_RELAY_PACKET_SIZE,
};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use zero_core::request::Destination;
use zero_platform_tokio::contract::network::UpstreamBinding;

/// Hash private credential/config bytes with process-local random keys so secrets
/// never appear in `Debug` output or `ComponentSpec::static_identity`.
pub fn hash_identity(private_identity: &[u8]) -> Arc<[u8]> {
    static KEYS: OnceLock<[RandomState; 2]> = OnceLock::new();
    let mut identity = Vec::with_capacity(16);
    for key in KEYS.get_or_init(|| [RandomState::new(), RandomState::new()]) {
        let mut h = key.build_hasher();
        h.write(private_identity);
        identity.extend_from_slice(&h.finish().to_le_bytes());
    }
    identity.into()
}

/// Borrowed outbound configuration projection passed by proxy adapters.
#[derive(Debug, Clone, Copy)]
pub struct TuicOutboundOptionsRef<'a> {
    pub uuid: &'a str,
    pub password: &'a str,
    pub congestion_control: CongestionControl,
    pub udp_relay_mode: UdpRelayMode,
    pub zero_rtt_handshake: bool,
    pub heartbeat: Duration,
    pub gc_interval: Duration,
    pub gc_lifetime: Duration,
    pub max_idle_timeout: Duration,
    pub max_udp_relay_packet_size: usize,
    pub send_window: u64,
    pub stream_receive_window: u64,
    pub alpn: &'a [String],
    pub server_name: Option<&'a str>,
    pub disable_sni: bool,
    pub insecure: bool,
    pub client_fingerprint: Option<&'a str>,
}

impl<'a> TuicOutboundOptionsRef<'a> {
    pub fn new(uuid: &'a str, password: &'a str) -> Self {
        Self {
            uuid,
            password,
            congestion_control: CongestionControl::Cubic,
            udp_relay_mode: UdpRelayMode::Native,
            zero_rtt_handshake: false,
            heartbeat: Duration::from_secs(DEFAULT_HEARTBEAT_SECS),
            gc_interval: Duration::from_secs(DEFAULT_GC_INTERVAL_SECS),
            gc_lifetime: Duration::from_secs(DEFAULT_GC_LIFETIME_SECS),
            max_idle_timeout: Duration::from_secs(DEFAULT_MAX_IDLE_TIME_SECS),
            max_udp_relay_packet_size: MAX_UDP_RELAY_PACKET_SIZE,
            send_window: DEFAULT_SEND_WINDOW,
            stream_receive_window: DEFAULT_STREAM_RECEIVE_WINDOW,
            alpn: &[],
            server_name: None,
            disable_sni: false,
            insecure: false,
            client_fingerprint: None,
        }
    }
}

/// Complete cold TUIC v5 outbound profile for [`super::Pool`].
#[derive(Clone)]
pub struct Profile {
    tag: String,
    server: String,
    port: u16,
    uuid: [u8; 16],
    password: String,
    congestion_control: CongestionControl,
    udp_relay_mode: UdpRelayMode,
    zero_rtt_handshake: bool,
    heartbeat: Duration,
    gc_interval: Duration,
    gc_lifetime: Duration,
    max_idle_timeout: Duration,
    max_udp_relay_packet_size: usize,
    send_window: u64,
    stream_receive_window: u64,
    alpn: Vec<String>,
    server_name: Option<String>,
    disable_sni: bool,
    insecure: bool,
    client_fingerprint: Option<String>,
    ca_cert_path: Option<String>,
    source_dir: Option<PathBuf>,
    tls_options: zero_traits::ClientTlsOptions,
    binding: UpstreamBinding,
    endpoint: Destination,
    identity: Arc<[u8]>,
}

impl Profile {
    pub fn new(
        tag: &str,
        server: &str,
        port: u16,
        options: TuicOutboundOptionsRef<'_>,
        binding: UpstreamBinding,
        identity: Arc<[u8]>,
    ) -> Result<Self, &'static str> {
        let uuid = parse_uuid(options.uuid)?;
        validate_password(options.password)?;
        validate_alpn(options.alpn)?;
        validate_max_udp_relay_packet_size(options.max_udp_relay_packet_size)?;
        validate_heartbeat(
            options
                .heartbeat
                .as_secs()
                .max(u64::from(!options.heartbeat.is_zero())),
        )?;
        validate_gc_interval(
            options
                .gc_interval
                .as_secs()
                .max(u64::from(!options.gc_interval.is_zero())),
        )?;
        validate_gc_lifetime(
            options
                .gc_lifetime
                .as_secs()
                .max(u64::from(!options.gc_lifetime.is_zero())),
        )?;
        validate_max_idle_time(
            options
                .max_idle_timeout
                .as_secs()
                .max(u64::from(!options.max_idle_timeout.is_zero())),
        )?;

        let endpoint = Destination::new(
            match zero_core::address::parse_ip_literal(server) {
                Some(std::net::IpAddr::V4(ip)) => zero_core::Address::Ipv4(ip.octets()),
                Some(std::net::IpAddr::V6(ip)) => zero_core::Address::Ipv6(ip.octets()),
                None => zero_core::Address::Domain(server.to_owned()),
            },
            port,
        );

        Ok(Self {
            tag: tag.to_owned(),
            server: server.to_owned(),
            port,
            uuid,
            password: options.password.to_owned(),
            congestion_control: options.congestion_control,
            udp_relay_mode: options.udp_relay_mode,
            zero_rtt_handshake: options.zero_rtt_handshake,
            heartbeat: options.heartbeat,
            gc_interval: options.gc_interval,
            gc_lifetime: options.gc_lifetime,
            max_idle_timeout: options.max_idle_timeout,
            max_udp_relay_packet_size: options.max_udp_relay_packet_size,
            send_window: options.send_window,
            stream_receive_window: options.stream_receive_window,
            alpn: options.alpn.to_vec(),
            server_name: options.server_name.map(str::to_owned),
            disable_sni: options.disable_sni,
            insecure: options.insecure,
            client_fingerprint: options.client_fingerprint.map(str::to_owned),
            ca_cert_path: None,
            source_dir: None,
            tls_options: Default::default(),
            binding,
            endpoint,
            identity,
        })
    }

    pub fn with_ca_cert_path(mut self, path: Option<&str>) -> Self {
        self.ca_cert_path = path.map(str::to_owned);
        self
    }

    pub fn with_source_dir(mut self, dir: Option<&Path>) -> Self {
        self.source_dir = dir.map(Path::to_path_buf);
        self
    }

    pub fn with_tls_options(mut self, options: zero_traits::ClientTlsOptions) -> Self {
        self.tls_options = options;
        self
    }

    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    pub fn with_disable_sni(mut self, disable_sni: bool) -> Self {
        self.disable_sni = disable_sni;
        self
    }

    pub fn with_zero_rtt_handshake(mut self, zero_rtt: bool) -> Self {
        self.zero_rtt_handshake = zero_rtt;
        self
    }

    pub fn with_congestion_control(mut self, cc: CongestionControl) -> Self {
        self.congestion_control = cc;
        self
    }

    pub fn with_udp_relay_mode(mut self, mode: UdpRelayMode) -> Self {
        self.udp_relay_mode = mode;
        self
    }

    pub fn with_heartbeat(mut self, heartbeat: Duration) -> Self {
        self.heartbeat = heartbeat;
        self
    }

    pub fn with_gc(mut self, interval: Duration, lifetime: Duration) -> Self {
        self.gc_interval = interval;
        self.gc_lifetime = lifetime;
        self
    }

    pub fn with_max_idle_timeout(mut self, timeout: Duration) -> Self {
        self.max_idle_timeout = timeout;
        self
    }

    pub fn with_max_udp_relay_packet_size(mut self, size: usize) -> Self {
        self.max_udp_relay_packet_size = size;
        self
    }

    pub fn with_windows(mut self, send_window: u64, stream_receive_window: u64) -> Self {
        self.send_window = send_window;
        self.stream_receive_window = stream_receive_window;
        self
    }

    pub fn ca_cert_path(&self) -> Option<PathBuf> {
        self.ca_cert_path.as_ref().map(|path| {
            let path = PathBuf::from(path);
            if path.is_absolute() {
                path
            } else if let Some(dir) = &self.source_dir {
                dir.join(path)
            } else {
                path
            }
        })
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn endpoint(&self) -> &Destination {
        &self.endpoint
    }

    pub fn binding(&self) -> &UpstreamBinding {
        &self.binding
    }

    pub fn identity(&self) -> &Arc<[u8]> {
        &self.identity
    }

    pub fn server_name(&self) -> &str {
        self.server_name.as_deref().unwrap_or(&self.server)
    }

    pub fn server_name_override(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn uuid(&self) -> [u8; 16] {
        self.uuid
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn congestion_control(&self) -> CongestionControl {
        self.congestion_control
    }

    pub fn udp_relay_mode(&self) -> UdpRelayMode {
        self.udp_relay_mode
    }

    pub fn zero_rtt_handshake(&self) -> bool {
        self.zero_rtt_handshake
    }

    pub fn heartbeat(&self) -> Duration {
        self.heartbeat
    }

    pub fn gc_interval(&self) -> Duration {
        self.gc_interval
    }

    pub fn gc_lifetime(&self) -> Duration {
        self.gc_lifetime
    }

    pub fn max_idle_timeout(&self) -> Duration {
        self.max_idle_timeout
    }

    pub fn max_udp_relay_packet_size(&self) -> usize {
        self.max_udp_relay_packet_size
    }

    pub fn send_window(&self) -> u64 {
        self.send_window
    }

    pub fn stream_receive_window(&self) -> u64 {
        self.stream_receive_window
    }

    pub fn alpn(&self) -> &[String] {
        &self.alpn
    }

    pub fn disable_sni(&self) -> bool {
        self.disable_sni
    }

    pub fn insecure(&self) -> bool {
        self.insecure
    }

    pub fn client_fingerprint(&self) -> Option<&str> {
        self.client_fingerprint.as_deref()
    }

    pub fn tls_options(&self) -> &zero_traits::ClientTlsOptions {
        &self.tls_options
    }
}
