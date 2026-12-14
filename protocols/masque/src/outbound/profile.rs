//! Cold outbound MASQUE pool profile.

use crate::validation::{
    validate_alpn, validate_auth_token, validate_max_idle_time, validate_mtu,
    validate_uri_template, CongestionControl, MasqueMode, DEFAULT_IP_URI_TEMPLATE,
    DEFAULT_MAX_IDLE_TIME_SECS, DEFAULT_MTU, DEFAULT_SEND_WINDOW, DEFAULT_STREAM_RECEIVE_WINDOW,
    DEFAULT_UDP_URI_TEMPLATE,
};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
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
pub struct MasqueOutboundOptionsRef<'a> {
    pub mode: MasqueMode,
    pub auth_token: Option<&'a str>,
    pub udp_uri_template: &'a str,
    pub ip_uri_template: &'a str,
    pub mtu: u16,
    pub congestion_control: CongestionControl,
    pub zero_rtt_handshake: bool,
    pub max_idle_timeout: Duration,
    pub send_window: u64,
    pub stream_receive_window: u64,
    pub alpn: &'a [String],
    pub server_name: Option<&'a str>,
    pub disable_sni: bool,
    pub insecure: bool,
    pub client_fingerprint: Option<&'a str>,
}

impl Default for MasqueOutboundOptionsRef<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> MasqueOutboundOptionsRef<'a> {
    pub const fn new() -> Self {
        Self {
            mode: MasqueMode::Both,
            auth_token: None,
            udp_uri_template: DEFAULT_UDP_URI_TEMPLATE,
            ip_uri_template: DEFAULT_IP_URI_TEMPLATE,
            mtu: DEFAULT_MTU,
            congestion_control: CongestionControl::Cubic,
            zero_rtt_handshake: false,
            max_idle_timeout: Duration::from_secs(DEFAULT_MAX_IDLE_TIME_SECS),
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

/// Complete cold MASQUE outbound profile for [`super::Pool`].
#[derive(Clone)]
pub struct Profile {
    tag: String,
    server: String,
    port: u16,
    mode: MasqueMode,
    auth_token: Option<String>,
    udp_uri_template: String,
    ip_uri_template: String,
    mtu: u16,
    congestion_control: CongestionControl,
    zero_rtt_handshake: bool,
    max_idle_timeout: Duration,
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
        options: MasqueOutboundOptionsRef<'_>,
        binding: UpstreamBinding,
        identity: Arc<[u8]>,
    ) -> Result<Self, &'static str> {
        if let Some(token) = options.auth_token {
            validate_auth_token(token)?;
        }
        validate_uri_template(options.udp_uri_template)?;
        validate_uri_template(options.ip_uri_template)?;
        validate_mtu(options.mtu)?;
        validate_alpn(options.alpn)?;
        validate_max_idle_time(
            options
                .max_idle_timeout
                .as_secs()
                .max(u64::from(!options.max_idle_timeout.is_zero())),
        )?;

        let endpoint = Destination::new(
            match zero_core::address::parse_ip_literal(server) {
                Some(IpAddr::V4(ip)) => zero_core::Address::Ipv4(ip.octets()),
                Some(IpAddr::V6(ip)) => zero_core::Address::Ipv6(ip.octets()),
                None => zero_core::Address::Domain(server.to_owned()),
            },
            port,
        );

        Ok(Self {
            tag: tag.to_owned(),
            server: server.to_owned(),
            port,
            mode: options.mode,
            auth_token: options.auth_token.map(str::to_owned),
            udp_uri_template: options.udp_uri_template.to_owned(),
            ip_uri_template: options.ip_uri_template.to_owned(),
            mtu: options.mtu,
            congestion_control: options.congestion_control,
            zero_rtt_handshake: options.zero_rtt_handshake,
            max_idle_timeout: options.max_idle_timeout,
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

    pub fn with_max_idle_timeout(mut self, timeout: Duration) -> Self {
        self.max_idle_timeout = timeout;
        self
    }

    pub fn with_windows(mut self, send_window: u64, stream_receive_window: u64) -> Self {
        self.send_window = send_window;
        self.stream_receive_window = stream_receive_window;
        self
    }

    pub fn with_mode(mut self, mode: MasqueMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_auth_token(mut self, token: Option<&str>) -> Self {
        self.auth_token = token.map(str::to_owned);
        self
    }

    pub fn with_udp_uri_template(mut self, template: &str) -> Self {
        self.udp_uri_template = template.to_owned();
        self
    }

    pub fn with_ip_uri_template(mut self, template: &str) -> Self {
        self.ip_uri_template = template.to_owned();
        self
    }

    pub fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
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

    /// HTTP/3 `:authority` header value (`host:port`, with IPv6 bracketed).
    pub fn authority(&self) -> String {
        let host = self.server_name();
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{}", self.port)
        } else {
            format!("{host}:{}", self.port)
        }
    }

    pub fn mode(&self) -> MasqueMode {
        self.mode
    }

    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref()
    }

    pub fn udp_uri_template(&self) -> &str {
        &self.udp_uri_template
    }

    pub fn ip_uri_template(&self) -> &str {
        &self.ip_uri_template
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub fn congestion_control(&self) -> CongestionControl {
        self.congestion_control
    }

    pub fn zero_rtt_handshake(&self) -> bool {
        self.zero_rtt_handshake
    }

    pub fn max_idle_timeout(&self) -> Duration {
        self.max_idle_timeout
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

impl Drop for Profile {
    fn drop(&mut self) {
        if let Some(token) = &mut self.auth_token {
            // SAFETY: scrub bearer token bytes right before deallocation.
            unsafe {
                for byte in token.as_bytes_mut() {
                    std::ptr::write_volatile(byte, 0);
                }
            }
        }
    }
}
