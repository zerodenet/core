//! AnyTLS v0.0.13 wire framing, `StringMap`, and RFC 1928 SOCKS5 stream addressing.

use std::collections::HashMap;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};
use zero_core::address::Address;
use zero_core::request::Destination;

pub const PROTOCOL_VERSION: u8 = 2;
pub const PROGRAM_VERSION_NAME: &str = "anytls/0.0.13";
pub const FRAME_HEADER_LEN: usize = 7;
pub const MAX_FRAME_DATA_LEN: usize = u16::MAX as usize;
/// Chunk `cmdPSH` writes to at most 32 KiB (safely `<= 65535`) matching `anytls-go`.
pub const MAX_PSH_CHUNK_LEN: usize = 32_768;

pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Waste,
    Syn,
    Psh,
    Fin,
    Settings,
    Alert,
    UpdatePaddingScheme,
    SynAck,
    HeartRequest,
    HeartResponse,
    ServerSettings,
    Unknown(u8),
}

impl Command {
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0 => Self::Waste,
            1 => Self::Syn,
            2 => Self::Psh,
            3 => Self::Fin,
            4 => Self::Settings,
            5 => Self::Alert,
            6 => Self::UpdatePaddingScheme,
            7 => Self::SynAck,
            8 => Self::HeartRequest,
            9 => Self::HeartResponse,
            10 => Self::ServerSettings,
            other => Self::Unknown(other),
        }
    }

    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Waste => 0,
            Self::Syn => 1,
            Self::Psh => 2,
            Self::Fin => 3,
            Self::Settings => 4,
            Self::Alert => 5,
            Self::UpdatePaddingScheme => 6,
            Self::SynAck => 7,
            Self::HeartRequest => 8,
            Self::HeartResponse => 9,
            Self::ServerSettings => 10,
            Self::Unknown(b) => b,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub cmd: Command,
    pub sid: u32,
    pub len: u16,
}

impl FrameHeader {
    pub const fn new(cmd: Command, sid: u32, len: u16) -> Self {
        Self { cmd, sid, len }
    }

    pub fn encode(self) -> [u8; FRAME_HEADER_LEN] {
        let mut out = [0u8; FRAME_HEADER_LEN];
        out[0] = self.cmd.as_byte();
        out[1..5].copy_from_slice(&self.sid.to_be_bytes());
        out[5..7].copy_from_slice(&self.len.to_be_bytes());
        out
    }

    pub fn decode(buf: [u8; FRAME_HEADER_LEN]) -> Self {
        let cmd = Command::from_byte(buf[0]);
        let sid = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let len = u16::from_be_bytes([buf[5], buf[6]]);
        Self { cmd, sid, len }
    }

    /// Reads the next 7-byte header, returning `Ok(None)` on clean EOF at the frame boundary.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Self>> {
        let mut buf = [0u8; FRAME_HEADER_LEN];
        let mut read = 0usize;
        while read < FRAME_HEADER_LEN {
            let n = reader.read(&mut buf[read..]).await?;
            if n == 0 {
                if read == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated anytls frame header",
                ));
            }
            read += n;
        }
        Ok(Some(Self::decode(buf)))
    }
}

pub fn encode_frame(cmd: Command, sid: u32, data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + data.len());
    encode_frame_into(&mut out, cmd, sid, data)?;
    Ok(out)
}

pub fn encode_frame_into(dst: &mut Vec<u8>, cmd: Command, sid: u32, data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "anytls frame payload exceeds 65535 bytes",
        )
    })?;
    dst.extend_from_slice(&FrameHeader::new(cmd, sid, len).encode());
    dst.extend_from_slice(data);
    Ok(())
}

pub fn encode_waste_into(dst: &mut Vec<u8>, len: u16) {
    dst.extend_from_slice(&FrameHeader::new(Command::Waste, 0, len).encode());
    dst.resize(dst.len() + usize::from(len), 0u8);
}

/// Encodes `key=value` entries joined by `\n` (no trailing newline), matching `util/string_map.go`.
pub fn encode_string_map(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (idx, (k, v)) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out.into_bytes()
}

/// Decodes `key=value` entries split on `\n` and first `=` without trimming, matching `util/string_map.go`.
pub fn decode_string_map(bytes: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(bytes);
    let mut map = HashMap::new();
    for line in text.split('\n') {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    map
}

/// Encodes a stream destination in standard RFC 1928 SOCKS5 format (`0x01`/`0x03`/`0x04`).
pub fn encode_socks_addr(dest: &Destination) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    encode_socks_addr_into(dest, &mut out)?;
    Ok(out)
}

pub fn encode_socks_addr_into(dest: &Destination, dst: &mut Vec<u8>) -> io::Result<()> {
    match &dest.address {
        Address::Ipv4(ip) => {
            dst.push(SOCKS5_ATYP_IPV4);
            dst.extend_from_slice(ip);
        }
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            let len = u8::try_from(bytes.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 domain exceeds 255 bytes",
                )
            })?;
            dst.push(SOCKS5_ATYP_DOMAIN);
            dst.push(len);
            dst.extend_from_slice(bytes);
        }
        Address::Ipv6(ip) => {
            dst.push(SOCKS5_ATYP_IPV6);
            dst.extend_from_slice(ip);
        }
    }
    dst.extend_from_slice(&dest.port.to_be_bytes());
    Ok(())
}

/// Synchronously decodes an RFC 1928 SOCKS5 address from a byte slice, returning `(dest, consumed)`.
pub fn decode_socks_addr(buf: &[u8]) -> io::Result<(Destination, usize)> {
    let &atyp = buf
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing SOCKS5 atyp"))?;
    match atyp {
        SOCKS5_ATYP_IPV4 => {
            if buf.len() < 7 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated SOCKS5 IPv4 address",
                ));
            }
            let ip = [buf[1], buf[2], buf[3], buf[4]];
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Destination::new(Address::Ipv4(ip), port), 7))
        }
        SOCKS5_ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated SOCKS5 domain length",
                ));
            }
            let len = usize::from(buf[1]);
            let total = 2 + len + 2;
            if buf.len() < total {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated SOCKS5 domain address",
                ));
            }
            let host = String::from_utf8(buf[2..2 + len].to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in SOCKS5 domain")
            })?;
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((Destination::new(Address::Domain(host), port), total))
        }
        SOCKS5_ATYP_IPV6 => {
            if buf.len() < 19 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated SOCKS5 IPv6 address",
                ));
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Destination::new(Address::Ipv6(ip), port), 19))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported SOCKS5 address type 0x{other:02x}"),
        )),
    }
}

/// Asynchronously reads an RFC 1928 SOCKS5 destination address from an AnyTLS stream.
pub async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Destination> {
    let atyp = reader.read_u8().await?;
    let address = match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            Address::Ipv4(ip)
        }
        SOCKS5_ATYP_DOMAIN => {
            let len = usize::from(reader.read_u8().await?);
            let mut domain = vec![0u8; len];
            reader.read_exact(&mut domain).await?;
            let host = String::from_utf8(domain).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in SOCKS5 domain")
            })?;
            Address::Domain(host)
        }
        SOCKS5_ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            Address::Ipv6(ip)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 address type 0x{other:02x}"),
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(Destination::new(address, port))
}
