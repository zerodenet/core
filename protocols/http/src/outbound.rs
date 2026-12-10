//! Pure `#![no_std]` HTTP CONNECT outbound client wire implementation (RFC 9110 §9.3.6).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

use zero_core::{Address, Error, ProtocolType};
use zero_traits::AsyncSocket;

use crate::validation::{validate_basic_credentials, validate_headers};
use crate::wire::{append_header, parse_head, read_head};

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Borrowed HTTP Basic authentication credentials for `Proxy-Authorization`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HttpBasicAuth<'a> {
    pub username: &'a str,
    pub password: &'a str,
}

impl fmt::Debug for HttpBasicAuth<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpBasicAuth")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Validated owned HTTP Basic authentication credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpOwnedBasicAuth {
    username: String,
    password: String,
}

impl fmt::Debug for HttpOwnedBasicAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpOwnedBasicAuth")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

impl HttpOwnedBasicAuth {
    pub fn new(
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, HttpConnectError> {
        let username = username.into();
        let password = password.into();
        validate_basic_credentials(Some(&username), Some(&password))
            .map_err(HttpConnectError::InvalidConfig)?;
        Ok(Self { username, password })
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn as_ref(&self) -> HttpBasicAuth<'_> {
        HttpBasicAuth {
            username: &self.username,
            password: &self.password,
        }
    }
}

/// Progress milestones observed during an HTTP CONNECT outbound handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectProgress {
    Submitting,
    Submitted,
    Rejected,
    Confirmed,
}

/// Wire and configuration errors returned by the HTTP CONNECT outbound client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpConnectError {
    InvalidConfig(&'static str),
    Io(&'static str),
    Protocol(&'static str),
    AuthRequired { status: u16, reason: String },
    Rejected { status: u16, reason: String },
}

impl HttpConnectError {
    /// Returns `true` when the upstream HTTP proxy returned a valid non-2xx status.
    pub fn is_upstream_rejection(&self) -> bool {
        matches!(self, Self::AuthRequired { .. } | Self::Rejected { .. })
    }

    /// Returns the HTTP status code for upstream rejection errors.
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::AuthRequired { status, .. } | Self::Rejected { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl fmt::Display for HttpConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "HTTP CONNECT config error: {message}"),
            Self::Io(message) => write!(f, "HTTP CONNECT I/O error: {message}"),
            Self::Protocol(message) => write!(f, "HTTP CONNECT protocol error: {message}"),
            Self::AuthRequired { status, reason } => {
                if reason.is_empty() {
                    write!(f, "HTTP CONNECT proxy authentication required ({status})")
                } else {
                    write!(
                        f,
                        "HTTP CONNECT proxy authentication required ({status} {reason})"
                    )
                }
            }
            Self::Rejected { status, reason } => {
                if reason.is_empty() {
                    write!(f, "HTTP CONNECT proxy rejected tunnel ({status})")
                } else {
                    write!(f, "HTTP CONNECT proxy rejected tunnel ({status} {reason})")
                }
            }
        }
    }
}

impl core::error::Error for HttpConnectError {}

impl From<HttpConnectError> for Error {
    fn from(error: HttpConnectError) -> Self {
        match error {
            HttpConnectError::InvalidConfig(message) => Error::Config(message),
            HttpConnectError::Io(message) => Error::Io(message),
            HttpConnectError::Protocol(message) => Error::Protocol(message),
            HttpConnectError::AuthRequired { .. } => {
                Error::Unsupported("HTTP CONNECT proxy authentication required (407)")
            }
            HttpConnectError::Rejected { .. } => {
                Error::Route("HTTP CONNECT proxy rejected tunnel request")
            }
        }
    }
}

/// Encode bytes using RFC 4648 standard Base64 with `=` padding.
pub fn encode_base64(input: &[u8]) -> String {
    let mut output = Vec::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        output.push(BASE64_TABLE[(a >> 2) as usize]);
        output.push(BASE64_TABLE[(((a & 0x03) << 4) | (b >> 4)) as usize]);
        output.push(BASE64_TABLE[(((b & 0x0f) << 2) | (c >> 6)) as usize]);
        output.push(BASE64_TABLE[(c & 0x3f) as usize]);
    }
    match remainder {
        [a] => {
            output.push(BASE64_TABLE[(a >> 2) as usize]);
            output.push(BASE64_TABLE[((a & 0x03) << 4) as usize]);
            output.push(b'=');
            output.push(b'=');
        }
        [a, b] => {
            output.push(BASE64_TABLE[(a >> 2) as usize]);
            output.push(BASE64_TABLE[(((a & 0x03) << 4) | (b >> 4)) as usize]);
            output.push(BASE64_TABLE[((b & 0x0f) << 2) as usize]);
            output.push(b'=');
        }
        _ => {}
    }
    String::from_utf8(output).expect("Base64 output is always ASCII")
}

/// Format an authority-form request target (`host:port`, `ipv4:port`, `[ipv6]:port`).
pub fn format_connect_authority(target: &Address, port: u16) -> Result<String, HttpConnectError> {
    if port == 0 {
        return Err(HttpConnectError::InvalidConfig("target port is required"));
    }
    match target {
        Address::Ipv4(octets) => Ok(format!("{}:{port}", Ipv4Addr::from(*octets))),
        Address::Ipv6(octets) => Ok(format!("[{}]:{port}", Ipv6Addr::from(*octets))),
        Address::Domain(host) => {
            if host.is_empty() {
                return Err(HttpConnectError::InvalidConfig(
                    "target host must not be empty",
                ));
            }
            if host.bytes().any(|byte| {
                byte <= 0x20
                    || byte == 0x7f
                    || matches!(byte, b':' | b'/' | b'\\' | b'@' | b'?' | b'#')
            }) {
                return Err(HttpConnectError::InvalidConfig(
                    "target host contains invalid character",
                ));
            }
            Ok(format!("{host}:{port}"))
        }
    }
}

/// Validate and serialize an HTTP/1.1 `CONNECT` request head.
pub fn build_connect_request(
    target: &Address,
    port: u16,
    auth: Option<HttpBasicAuth<'_>>,
    headers: &[(String, String)],
) -> Result<Vec<u8>, HttpConnectError> {
    if let Some(auth) = auth {
        validate_basic_credentials(Some(auth.username), Some(auth.password))
            .map_err(HttpConnectError::InvalidConfig)?;
    }
    validate_headers(headers).map_err(HttpConnectError::InvalidConfig)?;

    let authority = format_connect_authority(target, port)?;
    let mut output = format!("CONNECT {authority} HTTP/1.1\r\n").into_bytes();
    append_header(&mut output, b"Host", authority.as_bytes());

    if let Some(auth) = auth {
        let mut raw = Vec::with_capacity(auth.username.len() + 1 + auth.password.len());
        raw.extend_from_slice(auth.username.as_bytes());
        raw.push(b':');
        raw.extend_from_slice(auth.password.as_bytes());
        let encoded = encode_base64(&raw);
        let mut header_value = Vec::with_capacity(6 + encoded.len());
        header_value.extend_from_slice(b"Basic ");
        header_value.extend_from_slice(encoded.as_bytes());
        append_header(&mut output, b"Proxy-Authorization", &header_value);
    }

    let mut has_proxy_connection = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("proxy-connection") {
            has_proxy_connection = true;
        }
        append_header(&mut output, name.as_bytes(), value.as_bytes());
    }
    if !has_proxy_connection {
        append_header(&mut output, b"Proxy-Connection", b"Keep-Alive");
    }

    output.extend_from_slice(b"\r\n");
    Ok(output)
}

/// Parse and validate an HTTP CONNECT response head terminated by `\r\n\r\n`.
///
/// Returns the 2xx status code on success, [`HttpConnectError::AuthRequired`]
/// on `407`, or [`HttpConnectError::Rejected`] on any other non-2xx status.
pub fn parse_connect_response(head: &[u8]) -> Result<u16, HttpConnectError> {
    let (line, _headers) = parse_head(head).map_err(map_wire_error)?;
    let line = core::str::from_utf8(line)
        .map_err(|_| HttpConnectError::Protocol("HTTP response status line is not UTF-8"))?;

    let (version, rest) = line.split_once(' ').ok_or(HttpConnectError::Protocol(
        "HTTP response status is missing",
    ))?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(HttpConnectError::Protocol(
            "HTTP response version is not supported",
        ));
    }

    let (status_str, reason) = match rest.split_once(' ') {
        Some((status, reason)) => (status, reason.trim_end_matches([' ', '\t'])),
        None => (rest, ""),
    };
    if status_str.len() != 3 || !status_str.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HttpConnectError::Protocol(
            "HTTP response status code is invalid",
        ));
    }
    let status = status_str
        .parse::<u16>()
        .map_err(|_| HttpConnectError::Protocol("HTTP response status code is invalid"))?;

    if (200..=299).contains(&status) {
        return Ok(status);
    }
    if status == 407 {
        return Err(HttpConnectError::AuthRequired {
            status,
            reason: reason.to_string(),
        });
    }
    Err(HttpConnectError::Rejected {
        status,
        reason: reason.to_string(),
    })
}

/// Pure `#![no_std]` HTTP CONNECT outbound client.
#[derive(Debug, Default, Clone, Copy)]
pub struct HttpConnectOutbound;

impl HttpConnectOutbound {
    pub fn protocol(&self) -> ProtocolType {
        ProtocolType::new("http")
    }

    pub async fn connect<S: AsyncSocket>(
        &self,
        stream: &mut S,
        target: &Address,
        port: u16,
        auth: Option<HttpBasicAuth<'_>>,
        headers: &[(String, String)],
    ) -> Result<u16, HttpConnectError> {
        let request = build_connect_request(target, port, auth, headers)?;
        self.connect_prepared(stream, &request, |_| {}).await
    }

    pub async fn connect_prepared<S: AsyncSocket, O: FnMut(ConnectProgress) + Send>(
        &self,
        stream: &mut S,
        request: &[u8],
        mut observe: O,
    ) -> Result<u16, HttpConnectError> {
        observe(ConnectProgress::Submitting);
        stream
            .write_all(request)
            .await
            .map_err(|_| HttpConnectError::Io("failed to write HTTP CONNECT request"))?;
        observe(ConnectProgress::Submitted);

        let head =
            read_head(stream)
                .await
                .map_err(map_wire_error)?
                .ok_or(HttpConnectError::Protocol(
                    "HTTP CONNECT upstream closed before response",
                ))?;
        match parse_connect_response(&head) {
            Ok(status) => {
                observe(ConnectProgress::Confirmed);
                Ok(status)
            }
            Err(error) => {
                if error.is_upstream_rejection() {
                    observe(ConnectProgress::Rejected);
                }
                Err(error)
            }
        }
    }
}

fn map_wire_error(error: Error) -> HttpConnectError {
    match error {
        Error::Config(message) => HttpConnectError::InvalidConfig(message),
        Error::Io(message) => HttpConnectError::Io(message),
        Error::Protocol(message) | Error::Route(message) | Error::Unsupported(message) => {
            HttpConnectError::Protocol(message)
        }
    }
}
