//! Lightweight TUIC v5 configuration validation and domain enums.
//!
//! Compiled under the `validation` feature without pulling runtime or async
//! dependencies.

use std::fmt;
use std::str::FromStr;

/// Canonical protocol identifier.
pub const PROTOCOL_NAME: &str = "tuic";

/// Default client heartbeat interval in seconds (`tuic-client 1.0.0`).
pub const DEFAULT_HEARTBEAT_SECS: u64 = 3;
/// Default fragment reassembly GC interval in seconds (`tuic 1.0.0`).
pub const DEFAULT_GC_INTERVAL_SECS: u64 = 3;
/// Default fragment reassembly GC entry lifetime in seconds (`tuic 1.0.0`).
pub const DEFAULT_GC_LIFETIME_SECS: u64 = 15;
/// Default server authentication timeout in seconds (`tuic-server 1.0.0`).
pub const DEFAULT_AUTH_TIMEOUT_SECS: u64 = 3;
/// Default server stream/task header negotiation timeout in seconds.
pub const DEFAULT_TASK_NEGOTIATION_TIMEOUT_SECS: u64 = 3;
/// Default QUIC maximum idle timeout in seconds (`tuic-server 1.0.0`).
pub const DEFAULT_MAX_IDLE_TIME_SECS: u64 = 10;
/// Upstream default external UDP packet size (`tuic 1.0.0`).
pub const DEFAULT_MAX_UDP_RELAY_PACKET_SIZE: usize = 1500;
/// Maximum allowed UDP payload size (RFC 768).
pub const MAX_UDP_RELAY_PACKET_SIZE: usize = 65535;
/// Default QUIC send window (`16 MiB`).
pub const DEFAULT_SEND_WINDOW: u64 = 16 * 1024 * 1024;
/// Default QUIC per-stream receive window (`8 MiB`).
pub const DEFAULT_STREAM_RECEIVE_WINDOW: u64 = 8 * 1024 * 1024;

const MAX_TIMEOUT_SECS: u64 = 300;
const MAX_INTERVAL_SECS: u64 = 3600;
const MAX_PASSWORD_BYTES: usize = 65535;
const MAX_ALPN_BYTES: usize = 255;

/// QUIC congestion control algorithm supported by TUIC v5.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CongestionControl {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

impl CongestionControl {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::NewReno => "new_reno",
            Self::Bbr => "bbr",
        }
    }
}

impl fmt::Display for CongestionControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CongestionControl {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_congestion_control(s)
    }
}

/// TUIC v5 UDP relay transport mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UdpRelayMode {
    /// RFC 9221 QUIC unreliable datagrams.
    #[default]
    Native,
    /// QUIC unidirectional streams (one stream per fragment).
    Quic,
}

impl UdpRelayMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Quic => "quic",
        }
    }
}

impl fmt::Display for UdpRelayMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UdpRelayMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_udp_relay_mode(s)
    }
}

/// Parse a UUID string into its 16-byte big-endian RFC 4122 representation.
///
/// Accepts canonical 36-character hyphenated form (`8-4-4-4-12`) and
/// 32-character unhyphenated hex. Rejects invalid lengths, misplaced hyphens,
/// or non-hexadecimal characters.
pub fn parse_uuid(input: &str) -> Result<[u8; 16], &'static str> {
    let bytes = input.as_bytes();
    let mut hex = [0u8; 32];
    match bytes.len() {
        36 => {
            if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
                return Err("tuic uuid hyphen positions must match 8-4-4-4-12");
            }
            let mut dst = 0;
            for (idx, &b) in bytes.iter().enumerate() {
                if matches!(idx, 8 | 13 | 18 | 23) {
                    continue;
                }
                hex[dst] = decode_hex_nibble(b)?;
                dst += 1;
            }
        }
        32 => {
            for (dst, &b) in hex.iter_mut().zip(bytes.iter()) {
                *dst = decode_hex_nibble(b)?;
            }
        }
        _ => return Err("tuic uuid must be 36-char hyphenated or 32-char hex"),
    }

    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (hex[i * 2] << 4) | hex[i * 2 + 1];
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("tuic uuid contains non-hexadecimal character"),
    }
}

/// Format a 16-byte UUID as lowercase canonical `8-4-4-4-12` ASCII.
pub fn format_uuid(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (idx, &byte) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Validate a TUIC user UUID string.
pub fn validate_uuid(input: &str) -> Result<(), &'static str> {
    parse_uuid(input).map(|_| ())
}

/// Validate a TUIC user password string.
///
/// Upstream `tuic-server` / `tuic-client` 1.0.0 permit an empty password `""`
/// (passing `Some(b"")` as TLS keying material exporter context).
pub fn validate_password(password: &str) -> Result<(), &'static str> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err("tuic password exceeds maximum length (65535 bytes)");
    }
    Ok(())
}

/// Parse a congestion control name (`cubic`, `new_reno`/`newreno`, `bbr`).
pub fn parse_congestion_control(s: &str) -> Result<CongestionControl, &'static str> {
    if s.eq_ignore_ascii_case("cubic") {
        Ok(CongestionControl::Cubic)
    } else if s.eq_ignore_ascii_case("new_reno") || s.eq_ignore_ascii_case("newreno") {
        Ok(CongestionControl::NewReno)
    } else if s.eq_ignore_ascii_case("bbr") {
        Ok(CongestionControl::Bbr)
    } else {
        Err("tuic congestion_control must be one of: cubic, new_reno, bbr")
    }
}

/// Validate a congestion control name.
pub fn validate_congestion_control(s: &str) -> Result<(), &'static str> {
    parse_congestion_control(s).map(|_| ())
}

/// Parse a UDP relay mode (`native`, `quic`).
pub fn parse_udp_relay_mode(s: &str) -> Result<UdpRelayMode, &'static str> {
    if s.eq_ignore_ascii_case("native") {
        Ok(UdpRelayMode::Native)
    } else if s.eq_ignore_ascii_case("quic") {
        Ok(UdpRelayMode::Quic)
    } else {
        Err("tuic udp_relay_mode must be one of: native, quic")
    }
}

/// Validate a UDP relay mode name.
pub fn validate_udp_relay_mode(s: &str) -> Result<(), &'static str> {
    parse_udp_relay_mode(s).map(|_| ())
}

/// Validate client heartbeat interval in seconds.
pub fn validate_heartbeat(secs: u64) -> Result<(), &'static str> {
    if secs == 0 || secs > MAX_INTERVAL_SECS {
        return Err("tuic heartbeat must be between 1 and 3600 seconds");
    }
    Ok(())
}

/// Validate fragment reassembly GC interval in seconds.
pub fn validate_gc_interval(secs: u64) -> Result<(), &'static str> {
    if secs == 0 || secs > MAX_INTERVAL_SECS {
        return Err("tuic gc_interval must be between 1 and 3600 seconds");
    }
    Ok(())
}

/// Validate fragment reassembly GC lifetime in seconds.
pub fn validate_gc_lifetime(secs: u64) -> Result<(), &'static str> {
    if secs == 0 || secs > MAX_INTERVAL_SECS {
        return Err("tuic gc_lifetime must be between 1 and 3600 seconds");
    }
    Ok(())
}

/// Validate server authentication timeout in seconds.
pub fn validate_auth_timeout(secs: u64) -> Result<(), &'static str> {
    if secs == 0 || secs > MAX_TIMEOUT_SECS {
        return Err("tuic auth_timeout must be between 1 and 300 seconds");
    }
    Ok(())
}

/// Validate server stream/task header negotiation timeout in seconds.
pub fn validate_task_negotiation_timeout(secs: u64) -> Result<(), &'static str> {
    if secs == 0 || secs > MAX_TIMEOUT_SECS {
        return Err("tuic task_negotiation_timeout must be between 1 and 300 seconds");
    }
    Ok(())
}

/// Validate QUIC max idle timeout in seconds.
pub fn validate_max_idle_time(secs: u64) -> Result<(), &'static str> {
    if secs == 0 || secs > MAX_INTERVAL_SECS {
        return Err("tuic max_idle_time must be between 1 and 3600 seconds");
    }
    Ok(())
}

/// Validate maximum UDP relay packet payload size in bytes.
pub fn validate_max_udp_relay_packet_size(size: usize) -> Result<(), &'static str> {
    if size == 0 || size > MAX_UDP_RELAY_PACKET_SIZE {
        return Err("tuic max_udp_relay_packet_size must be between 1 and 65535 bytes");
    }
    Ok(())
}

/// Validate ALPN protocol list (empty list is allowed per TUIC v5 defaults).
pub fn validate_alpn(alpn: &[String]) -> Result<(), &'static str> {
    for proto in alpn {
        if proto.is_empty() || proto.len() > MAX_ALPN_BYTES {
            return Err("tuic alpn entries must be between 1 and 255 bytes");
        }
    }
    Ok(())
}
