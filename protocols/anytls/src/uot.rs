//! sing-box UDP-over-TCP (UoT) v2 (and v1 compatibility) framing for AnyTLS UDP relay.

use bytes::{Buf, BytesMut};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};
use zero_core::address::Address;
use zero_core::request::Destination;

pub const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
pub const UOT_V1_MAGIC_HOST: &str = "sp.udp-over-tcp.arpa";

/// `sing/common/uot.AddrParser` address type codes (distinct from RFC 1928 SOCKS5!).
pub const UOT_ATYP_IPV4: u8 = 0x00;
pub const UOT_ATYP_IPV6: u8 = 0x01;
pub const UOT_ATYP_DOMAIN: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UotVersion {
    V1,
    V2,
}

pub fn uot_v2_destination() -> Destination {
    Destination::new(Address::Domain(UOT_V2_MAGIC_HOST.to_owned()), 0)
}

pub fn detect_uot_version(dest: &Destination) -> Option<UotVersion> {
    let Address::Domain(host) = &dest.address else {
        return None;
    };
    if host.eq_ignore_ascii_case(UOT_V2_MAGIC_HOST) {
        Some(UotVersion::V2)
    } else if host.eq_ignore_ascii_case(UOT_V1_MAGIC_HOST) {
        Some(UotVersion::V1)
    } else if host.contains("udp-over-tcp.arpa") {
        Some(UotVersion::V2)
    } else {
        None
    }
}

pub fn encode_uot_addr(dest: &Destination, dst: &mut Vec<u8>) -> io::Result<()> {
    match &dest.address {
        Address::Ipv4(ip) => {
            dst.push(UOT_ATYP_IPV4);
            dst.extend_from_slice(ip);
        }
        Address::Ipv6(ip) => {
            dst.push(UOT_ATYP_IPV6);
            dst.extend_from_slice(ip);
        }
        Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            let len = u8::try_from(bytes.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "UoT domain exceeds 255 bytes")
            })?;
            dst.push(UOT_ATYP_DOMAIN);
            dst.push(len);
            dst.extend_from_slice(bytes);
        }
    }
    dst.extend_from_slice(&dest.port.to_be_bytes());
    Ok(())
}

/// Attempts to parse a `uot.AddrParser` address from `buf`.
/// Returns `Ok(None)` if `buf` does not yet contain a complete address.
pub fn try_decode_uot_addr(buf: &[u8]) -> io::Result<Option<(Destination, usize)>> {
    let Some(&atyp) = buf.first() else {
        return Ok(None);
    };
    match atyp {
        UOT_ATYP_IPV4 => {
            if buf.len() < 7 {
                return Ok(None);
            }
            let ip = [buf[1], buf[2], buf[3], buf[4]];
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some((Destination::new(Address::Ipv4(ip), port), 7)))
        }
        UOT_ATYP_IPV6 => {
            if buf.len() < 19 {
                return Ok(None);
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some((Destination::new(Address::Ipv6(ip), port), 19)))
        }
        UOT_ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let len = usize::from(buf[1]);
            let total = 2 + len + 2;
            if buf.len() < total {
                return Ok(None);
            }
            let host = String::from_utf8(buf[2..2 + len].to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in UoT domain")
            })?;
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok(Some((Destination::new(Address::Domain(host), port), total)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported UoT address type 0x{other:02x}"),
        )),
    }
}

pub fn decode_uot_addr(buf: &[u8]) -> io::Result<(Destination, usize)> {
    try_decode_uot_addr(buf)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated UoT address"))
}

pub async fn read_uot_addr<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Destination> {
    let atyp = reader.read_u8().await?;
    read_uot_addr_after_atyp(reader, atyp).await
}

async fn read_uot_addr_after_atyp<R: AsyncRead + Unpin>(
    reader: &mut R,
    atyp: u8,
) -> io::Result<Destination> {
    let address = match atyp {
        UOT_ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            Address::Ipv4(ip)
        }
        UOT_ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            Address::Ipv6(ip)
        }
        UOT_ATYP_DOMAIN => {
            let len = usize::from(reader.read_u8().await?);
            let mut domain = vec![0u8; len];
            reader.read_exact(&mut domain).await?;
            let host = String::from_utf8(domain).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in UoT domain")
            })?;
            Address::Domain(host)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported UoT address type 0x{other:02x}"),
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(Destination::new(address, port))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UotRequest {
    pub is_connect: bool,
    pub destination: Destination,
}

impl UotRequest {
    pub fn new(is_connect: bool, destination: Destination) -> Self {
        Self {
            is_connect,
            destination,
        }
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(32);
        out.push(u8::from(self.is_connect));
        encode_uot_addr(&self.destination, &mut out)?;
        Ok(out)
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let flag = reader.read_u8().await?;
        let is_connect = match flag {
            0 => false,
            1 => true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid UoT v2 is_connect flag 0x{other:02x}"),
                ));
            }
        };
        let destination = read_uot_addr(reader).await?;
        Ok(Self {
            is_connect,
            destination,
        })
    }
}

pub fn encode_uot_datagram(
    is_connect: bool,
    addr: &Destination,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UoT datagram payload exceeds 65535 bytes",
        )
    })?;
    let mut out = Vec::with_capacity(if is_connect { 2 } else { 24 } + payload.len());
    if !is_connect {
        encode_uot_addr(addr, &mut out)?;
    }
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reads the next UoT datagram from an async stream, returning `Ok(None)` on clean EOF at packet boundary.
pub async fn read_uot_datagram<R: AsyncRead + Unpin>(
    reader: &mut R,
    is_connect: bool,
    connect_dest: &Destination,
) -> io::Result<Option<(Destination, Vec<u8>)>> {
    let mut first = [0u8; 1];
    let n = reader.read(&mut first).await?;
    if n == 0 {
        return Ok(None);
    }

    let (dest, len) = if is_connect {
        let second = reader.read_u8().await?;
        let len = usize::from(u16::from_be_bytes([first[0], second]));
        (connect_dest.clone(), len)
    } else {
        let dest = read_uot_addr_after_atyp(reader, first[0]).await?;
        let len = usize::from(reader.read_u16().await?);
        (dest, len)
    };

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some((dest, payload)))
}

/// Streaming UoT datagram decoder used by taskless `PacketIo` adapters.
#[derive(Debug, Clone)]
pub struct UotDatagramDecoder {
    is_connect: bool,
    connect_dest: Destination,
    buf: BytesMut,
}

impl UotDatagramDecoder {
    pub fn new(is_connect: bool, connect_dest: Destination) -> Self {
        Self {
            is_connect,
            connect_dest,
            buf: BytesMut::with_capacity(4096),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn next_datagram(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        if self.is_connect {
            if self.buf.len() < 2 {
                return Ok(None);
            }
            let len = usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]));
            if self.buf.len() < 2 + len {
                return Ok(None);
            }
            self.buf.advance(2);
            let payload = self.buf.split_to(len).to_vec();
            return Ok(Some((self.connect_dest.clone(), payload)));
        }

        let Some((dest, addr_len)) = try_decode_uot_addr(&self.buf)? else {
            return Ok(None);
        };
        if self.buf.len() < addr_len + 2 {
            return Ok(None);
        }
        let len = usize::from(u16::from_be_bytes([
            self.buf[addr_len],
            self.buf[addr_len + 1],
        ]));
        if self.buf.len() < addr_len + 2 + len {
            return Ok(None);
        }
        self.buf.advance(addr_len + 2);
        let payload = self.buf.split_to(len).to_vec();
        Ok(Some((dest, payload)))
    }
}
