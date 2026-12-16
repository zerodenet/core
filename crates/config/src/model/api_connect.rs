use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Outbound reverse control-link configuration (`api.control.connect`).
///
/// The kernel dials out to one of the candidate controller endpoints in order,
/// authenticates using standard HTTP/gRPC metadata (and optional mTLS), and
/// serves the exact same `zero-api` `ControlRequest` / `ApiResponse` /
/// `ApiEvent` contract over the established connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConnectConfig {
    /// Ordered candidate controller endpoints (`wss://`, `ws://`, `grpcs://`,
    /// or `grpc://`). When one endpoint fails or disconnects, the session
    /// rotates to the next candidate with bounded exponential backoff.
    pub urls: Vec<String>,
    /// Inline bearer token sent in the `Authorization` header/metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Environment variable containing the bearer token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    /// Optional producer metadata sent as `X-Zero-Source-Id` / `x-zero-source-id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    /// Additional opaque HTTP headers / gRPC metadata sent during connect.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Optional outbound, endpoint, or policy group tag used to reach the
    /// remote controller when direct egress is unreachable or unstable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,
    /// Optional TLS trust anchor / mTLS client identity configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ControlConnectTlsConfig>,
    /// Allow plaintext `ws://` / `grpc://` to non-loopback hosts.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Interval between transport keepalive pings in milliseconds.
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    /// Maximum wait for keepalive acknowledgement before reconnecting.
    #[serde(default = "default_heartbeat_timeout_ms")]
    pub heartbeat_timeout_ms: u64,
    /// Maximum wait for outbound TCP/TLS/transport handshake in milliseconds.
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Initial reconnect backoff delay in milliseconds.
    #[serde(default = "default_reconnect_initial_delay_ms")]
    pub reconnect_initial_delay_ms: u64,
    /// Maximum reconnect backoff delay in milliseconds.
    #[serde(default = "default_reconnect_max_delay_ms")]
    pub reconnect_max_delay_ms: u64,
    /// Optional list of `zero.event.v2` event types to proactively subscribe
    /// to immediately upon connect/reconnect (`Some([])` subscribes to all
    /// events; `None` waits for an explicit remote `subscribe` request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_subscribe_events: Option<Vec<String>>,
    /// When true, proactively push one standard `Health` snapshot response
    /// frame (`id: null`) immediately upon connect/reconnect so remote
    /// controllers learn node identity and revision without polling.
    #[serde(default)]
    pub announce_health_on_connect: bool,
    /// Optional explicit RBAC permission allowlist granted to this reverse
    /// control-link session (`read`, `control`, `config`, `admin`).
    ///
    /// When omitted (`None`), authenticated sessions (bearer token or mTLS)
    /// receive `[read, control, config, admin]` for backward-compatible full
    /// management, while unauthenticated sessions receive `[read]` only.
    /// When specified, the remote controller is strictly restricted to the
    /// listed permissions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<zero_api::Permission>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ControlConnectTlsConfig {
    /// Optional PEM CA certificate bundle replacing default Mozilla roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    /// Optional PEM client certificate chain for mTLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_path: Option<String>,
    /// Optional PEM client private key for mTLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_path: Option<String>,
    /// Optional TLS SNI / verification hostname override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

/// Supported wire transports for `api.control.connect.urls`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlConnectScheme {
    Ws,
    Wss,
    Grpc,
    Grpcs,
}

impl ControlConnectScheme {
    pub const fn is_tls(self) -> bool {
        matches!(self, Self::Wss | Self::Grpcs)
    }

    pub const fn is_grpc(self) -> bool {
        matches!(self, Self::Grpc | Self::Grpcs)
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Ws | Self::Grpc => 80,
            Self::Wss | Self::Grpcs => 443,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ws => "ws",
            Self::Wss => "wss",
            Self::Grpc => "grpc",
            Self::Grpcs => "grpcs",
        }
    }
}

/// Parsed, structurally validated `api.control.connect` endpoint URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlConnectEndpoint {
    pub raw_url: String,
    pub scheme: ControlConnectScheme,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ControlConnectEndpoint {
    pub fn is_loopback(&self) -> bool {
        if self.host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        zero_core::address::parse_ip_literal(&self.host)
            .map(|ip| ip.to_canonical().is_loopback())
            .unwrap_or(false)
    }

    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Parse and validate one `api.control.connect` endpoint URL without external
/// URL-crate dependencies.
pub fn parse_control_connect_url(raw: &str) -> Result<ControlConnectEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".to_owned());
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err("URL must not contain whitespace or control characters".to_owned());
    }

    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("wss://") {
        (ControlConnectScheme::Wss, rest)
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        (ControlConnectScheme::Ws, rest)
    } else if let Some(rest) = trimmed.strip_prefix("grpcs://") {
        (ControlConnectScheme::Grpcs, rest)
    } else if let Some(rest) = trimmed.strip_prefix("grpc://") {
        (ControlConnectScheme::Grpc, rest)
    } else {
        return Err("URL scheme must be `wss://`, `ws://`, `grpcs://`, or `grpc://`".to_owned());
    };

    if rest.contains('#') {
        return Err("URL must not contain a `#fragment`".to_owned());
    }

    let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let tail = &rest[split_idx..];

    if authority.is_empty() {
        return Err("URL must include a host".to_owned());
    }
    if authority.contains('@') {
        return Err(
            "URL must not embed userinfo credentials; use `api_key` or `api_key_env`".to_owned(),
        );
    }

    let (host, port) = parse_authority(authority, scheme.default_port())?;
    let path_and_query = if tail.is_empty() {
        "/".to_owned()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_owned()
    };

    Ok(ControlConnectEndpoint {
        raw_url: trimmed.to_owned(),
        scheme,
        host,
        port,
        path_and_query,
    })
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open
            .find(']')
            .ok_or_else(|| "IPv6 host is missing closing `]`".to_owned())?;
        let host = &after_open[..close_idx];
        if host.is_empty() || zero_core::address::parse_ip_literal(host).is_none() {
            return Err(format!("invalid bracketed IP literal `{host}`"));
        }
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(format!(
                "unexpected trailing authority characters `{remainder}`"
            ));
        };
        return Ok((host.to_owned(), port));
    }

    if let Some(colon_idx) = authority.rfind(':') {
        let host = &authority[..colon_idx];
        let port_str = &authority[colon_idx + 1..];
        if host.contains(':') {
            return Err("IPv6 literals must be enclosed in `[...]`".to_owned());
        }
        if host.is_empty() {
            return Err("URL must include a host".to_owned());
        }
        let port = parse_port(port_str)?;
        Ok((host.to_owned(), port))
    } else {
        Ok((authority.to_owned(), default_port))
    }
}

fn parse_port(port_str: &str) -> Result<u16, String> {
    if port_str.is_empty() {
        return Err("URL port must not be empty".to_owned());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid URL port `{port_str}`"))?;
    if port == 0 {
        return Err("URL port must be greater than zero".to_owned());
    }
    Ok(port)
}

fn default_heartbeat_interval_ms() -> u64 {
    25_000
}

fn default_heartbeat_timeout_ms() -> u64 {
    10_000
}

fn default_connect_timeout_ms() -> u64 {
    15_000
}

fn default_reconnect_initial_delay_ms() -> u64 {
    1_000
}

fn default_reconnect_max_delay_ms() -> u64 {
    30_000
}
