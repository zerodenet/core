//! Byte-accurate TUIC v5 (`1.0.0`) wire protocol codec.
//!
//! All multi-byte integers are unsigned Big Endian (network byte order).

use std::fmt;
use zero_core::{request::Destination, Address};

/// TUIC v5 protocol version byte.
pub const VERSION: u8 = 0x05;

/// Command code: `Authenticate` (uni stream + FIN).
pub const CMD_AUTHENTICATE: u8 = 0x00;
/// Command code: `Connect` (bi stream + raw TCP payload).
pub const CMD_CONNECT: u8 = 0x01;
/// Command code: `Packet` (QUIC datagram in `native` mode, uni stream in `quic` mode).
pub const CMD_PACKET: u8 = 0x02;
/// Command code: `Dissociate` (uni stream + FIN).
pub const CMD_DISSOCIATE: u8 = 0x03;
/// Command code: `Heartbeat` (QUIC datagram).
pub const CMD_HEARTBEAT: u8 = 0x04;

/// Address type: `None` (1 byte total, no address or port).
pub const ADDR_TYPE_NONE: u8 = 0xff;
/// Address type: UTF-8 domain name + port (`[0x00][len: u8][utf8][port: u16 BE]`).
pub const ADDR_TYPE_DOMAIN: u8 = 0x00;
/// Address type: IPv4 + port (`[0x01][4B][port: u16 BE]`).
pub const ADDR_TYPE_IPV4: u8 = 0x01;
/// Address type: IPv6 + port (`[0x02][16B][port: u16 BE]`).
pub const ADDR_TYPE_IPV6: u8 = 0x02;

/// Exact byte length of `Authenticate` command (`VER + TYPE + UUID + TOKEN`).
pub const AUTHENTICATE_LEN: usize = 50;
/// Exact byte length of `Dissociate` command (`VER + TYPE + ASSOC_ID`).
pub const DISSOCIATE_LEN: usize = 4;
/// Exact byte length of `Heartbeat` command (`VER + TYPE`).
pub const HEARTBEAT_LEN: usize = 2;
/// Fixed header prefix length before `ADDR` in `Packet` (`10` bytes).
pub const PACKET_FIXED_HEADER_LEN: usize = 10;
/// Total header length of a non-first `Packet` fragment carrying `Address::None` (`11` bytes).
pub const PACKET_NONE_ADDR_HEADER_LEN: usize = PACKET_FIXED_HEADER_LEN + 1;

/// Wire-level TUIC v5 address representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireAddress {
    None,
    Domain(String, u16),
    Ipv4([u8; 4], u16),
    Ipv6([u8; 16], u16),
}

impl WireAddress {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Exact serialized wire length in bytes.
    pub fn wire_len(&self) -> usize {
        match self {
            Self::None => 1,
            Self::Domain(domain, _) => 4 + domain.len(),
            Self::Ipv4(_, _) => 7,
            Self::Ipv6(_, _) => 19,
        }
    }

    pub fn from_destination(destination: &Destination) -> Result<Self, WireError> {
        Self::from_address(&destination.address, destination.port)
    }

    pub fn from_address(address: &Address, port: u16) -> Result<Self, WireError> {
        match address {
            Address::Domain(domain) => {
                if domain.len() > u8::MAX as usize {
                    return Err(WireError::DomainTooLong(domain.len()));
                }
                Ok(Self::Domain(domain.clone(), port))
            }
            Address::Ipv4(octets) => Ok(Self::Ipv4(*octets, port)),
            Address::Ipv6(octets) => Ok(Self::Ipv6(*octets, port)),
        }
    }

    pub fn into_destination(self) -> Result<Destination, WireError> {
        let (address, port) = self.into_address_port()?;
        Ok(Destination::new(address, port))
    }

    pub fn into_address_port(self) -> Result<(Address, u16), WireError> {
        match self {
            Self::None => Err(WireError::InvalidAddress("address cannot be None")),
            Self::Domain(domain, port) => Ok((Address::Domain(domain), port)),
            Self::Ipv4(octets, port) => Ok((Address::Ipv4(octets), port)),
            Self::Ipv6(octets, port) => Ok((Address::Ipv6(octets), port)),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        match self {
            Self::None => out.push(ADDR_TYPE_NONE),
            Self::Domain(domain, port) => {
                let len = u8::try_from(domain.len())
                    .map_err(|_| WireError::DomainTooLong(domain.len()))?;
                out.push(ADDR_TYPE_DOMAIN);
                out.push(len);
                out.extend_from_slice(domain.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv4(octets, port) => {
                out.push(ADDR_TYPE_IPV4);
                out.extend_from_slice(octets);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Ipv6(octets, port) => {
                out.push(ADDR_TYPE_IPV6);
                out.extend_from_slice(octets);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let &addr_type = buf.first().ok_or(WireError::Truncated)?;
        match addr_type {
            ADDR_TYPE_NONE => Ok((Self::None, 1)),
            ADDR_TYPE_DOMAIN => {
                let &len = buf.get(1).ok_or(WireError::Truncated)?;
                let len = len as usize;
                let total = 2 + len + 2;
                if buf.len() < total {
                    return Err(WireError::Truncated);
                }
                let domain = std::str::from_utf8(&buf[2..2 + len])
                    .map_err(|_| WireError::InvalidUtf8Domain)?
                    .to_owned();
                let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
                Ok((Self::Domain(domain, port), total))
            }
            ADDR_TYPE_IPV4 => {
                if buf.len() < 7 {
                    return Err(WireError::Truncated);
                }
                let mut octets = [0u8; 4];
                octets.copy_from_slice(&buf[1..5]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Ipv4(octets, port), 7))
            }
            ADDR_TYPE_IPV6 => {
                if buf.len() < 19 {
                    return Err(WireError::Truncated);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::Ipv6(octets, port), 19))
            }
            other => Err(WireError::InvalidAddressType(other)),
        }
    }
}

/// Header fields of a TUIC v5 `Packet` (`0x02`) command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketHeader {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub size: u16,
    pub addr: WireAddress,
}

impl PacketHeader {
    /// Total wire length of this header (`10 + addr.wire_len()`).
    pub fn wire_len(&self) -> usize {
        PACKET_FIXED_HEADER_LEN + self.addr.wire_len()
    }
}

/// TUIC v5 command header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Authenticate { uuid: [u8; 16], token: [u8; 32] },
    Connect { addr: WireAddress },
    Packet(PacketHeader),
    Dissociate { assoc_id: u16 },
    Heartbeat,
}

/// Decoded QUIC datagram command (`Packet` with borrowed payload slice, or `Heartbeat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatagramCommand<'a> {
    Packet {
        header: PacketHeader,
        payload: &'a [u8],
    },
    Heartbeat,
}

/// Wire codec error for TUIC v5 framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    InvalidVersion(u8),
    InvalidCommand(u8),
    InvalidAddressType(u8),
    InvalidUtf8Domain,
    DomainTooLong(usize),
    Truncated,
    BadCommandForCarrier(&'static str),
    InvalidAddress(&'static str),
    Io(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion(ver) => write!(f, "tuic invalid protocol version: 0x{ver:02x}"),
            Self::InvalidCommand(cmd) => write!(f, "tuic invalid command type: 0x{cmd:02x}"),
            Self::InvalidAddressType(ty) => write!(f, "tuic invalid address type: 0x{ty:02x}"),
            Self::InvalidUtf8Domain => f.write_str("tuic domain address is not valid UTF-8"),
            Self::DomainTooLong(len) => write!(f, "tuic domain length {len} exceeds 255"),
            Self::Truncated => f.write_str("tuic wire frame truncated"),
            Self::BadCommandForCarrier(msg) => write!(f, "tuic bad command for carrier: {msg}"),
            Self::InvalidAddress(msg) => write!(f, "tuic invalid address: {msg}"),
            Self::Io(msg) => write!(f, "tuic wire io error: {msg}"),
        }
    }
}

impl std::error::Error for WireError {}

/// Encode an `Authenticate` (`0x00`) command into its fixed 50-byte wire buffer.
pub fn encode_authenticate(uuid: [u8; 16], token: [u8; 32]) -> [u8; AUTHENTICATE_LEN] {
    let mut out = [0u8; AUTHENTICATE_LEN];
    out[0] = VERSION;
    out[1] = CMD_AUTHENTICATE;
    out[2..18].copy_from_slice(&uuid);
    out[18..50].copy_from_slice(&token);
    out
}

/// Encode a `Connect` (`0x01`) command header.
pub fn encode_connect(addr: &WireAddress) -> Result<Vec<u8>, WireError> {
    if addr.is_none() {
        return Err(WireError::InvalidAddress(
            "connect target address cannot be None",
        ));
    }
    let mut out = Vec::with_capacity(2 + addr.wire_len());
    out.push(VERSION);
    out.push(CMD_CONNECT);
    addr.encode(&mut out)?;
    Ok(out)
}

/// Append a `Packet` (`0x02`) command header to `out`.
pub fn encode_packet_header(header: &PacketHeader, out: &mut Vec<u8>) -> Result<(), WireError> {
    out.reserve(header.wire_len());
    out.push(VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&header.assoc_id.to_be_bytes());
    out.extend_from_slice(&header.pkt_id.to_be_bytes());
    out.push(header.frag_total);
    out.push(header.frag_id);
    out.extend_from_slice(&header.size.to_be_bytes());
    header.addr.encode(out)
}

/// Encode a `Dissociate` (`0x03`) command into its fixed 4-byte wire buffer.
pub fn encode_dissociate(assoc_id: u16) -> [u8; DISSOCIATE_LEN] {
    let id = assoc_id.to_be_bytes();
    [VERSION, CMD_DISSOCIATE, id[0], id[1]]
}

/// Encode a `Heartbeat` (`0x04`) command into its fixed 2-byte wire buffer.
pub const fn encode_heartbeat() -> [u8; HEARTBEAT_LEN] {
    [VERSION, CMD_HEARTBEAT]
}

/// Encode any [`Command`] header into `out`.
pub fn encode_command(cmd: &Command, out: &mut Vec<u8>) -> Result<(), WireError> {
    match cmd {
        Command::Authenticate { uuid, token } => {
            out.extend_from_slice(&encode_authenticate(*uuid, *token));
            Ok(())
        }
        Command::Connect { addr } => {
            if addr.is_none() {
                return Err(WireError::InvalidAddress(
                    "connect target address cannot be None",
                ));
            }
            out.push(VERSION);
            out.push(CMD_CONNECT);
            addr.encode(out)
        }
        Command::Packet(header) => encode_packet_header(header, out),
        Command::Dissociate { assoc_id } => {
            out.extend_from_slice(&encode_dissociate(*assoc_id));
            Ok(())
        }
        Command::Heartbeat => {
            out.extend_from_slice(&encode_heartbeat());
            Ok(())
        }
    }
}

/// Decode one command header from the beginning of `buf`, returning `(command, bytes_consumed)`.
pub fn decode_command_prefix(buf: &[u8]) -> Result<(Command, usize), WireError> {
    if buf.len() < 2 {
        return Err(WireError::Truncated);
    }
    let ver = buf[0];
    if ver != VERSION {
        return Err(WireError::InvalidVersion(ver));
    }
    let cmd = buf[1];
    match cmd {
        CMD_AUTHENTICATE => {
            if buf.len() < AUTHENTICATE_LEN {
                return Err(WireError::Truncated);
            }
            let mut uuid = [0u8; 16];
            let mut token = [0u8; 32];
            uuid.copy_from_slice(&buf[2..18]);
            token.copy_from_slice(&buf[18..50]);
            Ok((Command::Authenticate { uuid, token }, AUTHENTICATE_LEN))
        }
        CMD_CONNECT => {
            let (addr, addr_len) = WireAddress::decode(&buf[2..])?;
            Ok((Command::Connect { addr }, 2 + addr_len))
        }
        CMD_PACKET => {
            if buf.len() < PACKET_FIXED_HEADER_LEN {
                return Err(WireError::Truncated);
            }
            let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
            let pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
            let frag_total = buf[6];
            let frag_id = buf[7];
            let size = u16::from_be_bytes([buf[8], buf[9]]);
            let (addr, addr_len) = WireAddress::decode(&buf[PACKET_FIXED_HEADER_LEN..])?;
            Ok((
                Command::Packet(PacketHeader {
                    assoc_id,
                    pkt_id,
                    frag_total,
                    frag_id,
                    size,
                    addr,
                }),
                PACKET_FIXED_HEADER_LEN + addr_len,
            ))
        }
        CMD_DISSOCIATE => {
            if buf.len() < DISSOCIATE_LEN {
                return Err(WireError::Truncated);
            }
            let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
            Ok((Command::Dissociate { assoc_id }, DISSOCIATE_LEN))
        }
        CMD_HEARTBEAT => Ok((Command::Heartbeat, HEARTBEAT_LEN)),
        other => Err(WireError::InvalidCommand(other)),
    }
}

/// Decode a TUIC v5 QUIC datagram (`Packet` or `Heartbeat`) with strict payload bounds checking.
pub fn decode_datagram(buf: &[u8]) -> Result<DatagramCommand<'_>, WireError> {
    let (cmd, pos) = decode_command_prefix(buf)?;
    match cmd {
        Command::Packet(header) => {
            let size = header.size as usize;
            let end = pos.checked_add(size).ok_or(WireError::Truncated)?;
            if end > buf.len() {
                return Err(WireError::Truncated);
            }
            Ok(DatagramCommand::Packet {
                header,
                payload: &buf[pos..end],
            })
        }
        Command::Heartbeat => Ok(DatagramCommand::Heartbeat),
        Command::Authenticate { .. } => Err(WireError::BadCommandForCarrier(
            "Authenticate is not valid on datagram",
        )),
        Command::Connect { .. } => Err(WireError::BadCommandForCarrier(
            "Connect is not valid on datagram",
        )),
        Command::Dissociate { .. } => Err(WireError::BadCommandForCarrier(
            "Dissociate is not valid on datagram",
        )),
    }
}

#[cfg(feature = "runtime")]
async fn read_address<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<WireAddress, WireError> {
    use tokio::io::AsyncReadExt;

    let mut ty = [0u8; 1];
    reader.read_exact(&mut ty).await.map_err(map_read_err)?;
    match ty[0] {
        ADDR_TYPE_NONE => Ok(WireAddress::None),
        ADDR_TYPE_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await.map_err(map_read_err)?;
            let mut domain_buf = vec![0u8; len[0] as usize];
            reader
                .read_exact(&mut domain_buf)
                .await
                .map_err(map_read_err)?;
            let domain = String::from_utf8(domain_buf).map_err(|_| WireError::InvalidUtf8Domain)?;
            let mut port_buf = [0u8; 2];
            reader
                .read_exact(&mut port_buf)
                .await
                .map_err(map_read_err)?;
            Ok(WireAddress::Domain(domain, u16::from_be_bytes(port_buf)))
        }
        ADDR_TYPE_IPV4 => {
            let mut buf = [0u8; 6];
            reader.read_exact(&mut buf).await.map_err(map_read_err)?;
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&buf[..4]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(WireAddress::Ipv4(octets, port))
        }
        ADDR_TYPE_IPV6 => {
            let mut buf = [0u8; 18];
            reader.read_exact(&mut buf).await.map_err(map_read_err)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(WireAddress::Ipv6(octets, port))
        }
        other => Err(WireError::InvalidAddressType(other)),
    }
}

#[cfg(feature = "runtime")]
fn map_read_err(err: std::io::Error) -> WireError {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        WireError::Truncated
    } else {
        WireError::Io(err.to_string())
    }
}

/// Asynchronously read one TUIC v5 command header from a QUIC stream without
/// over-reading any trailing payload bytes.
#[cfg(feature = "runtime")]
pub async fn read_command<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Command, WireError> {
    use tokio::io::AsyncReadExt;

    let mut prefix = [0u8; 2];
    reader.read_exact(&mut prefix).await.map_err(map_read_err)?;
    if prefix[0] != VERSION {
        return Err(WireError::InvalidVersion(prefix[0]));
    }
    match prefix[1] {
        CMD_AUTHENTICATE => {
            let mut rest = [0u8; 48];
            reader.read_exact(&mut rest).await.map_err(map_read_err)?;
            let mut uuid = [0u8; 16];
            let mut token = [0u8; 32];
            uuid.copy_from_slice(&rest[..16]);
            token.copy_from_slice(&rest[16..48]);
            Ok(Command::Authenticate { uuid, token })
        }
        CMD_CONNECT => {
            let addr = read_address(reader).await?;
            Ok(Command::Connect { addr })
        }
        CMD_PACKET => {
            let mut meta = [0u8; 8];
            reader.read_exact(&mut meta).await.map_err(map_read_err)?;
            let assoc_id = u16::from_be_bytes([meta[0], meta[1]]);
            let pkt_id = u16::from_be_bytes([meta[2], meta[3]]);
            let frag_total = meta[4];
            let frag_id = meta[5];
            let size = u16::from_be_bytes([meta[6], meta[7]]);
            let addr = read_address(reader).await?;
            Ok(Command::Packet(PacketHeader {
                assoc_id,
                pkt_id,
                frag_total,
                frag_id,
                size,
                addr,
            }))
        }
        CMD_DISSOCIATE => {
            let mut id = [0u8; 2];
            reader.read_exact(&mut id).await.map_err(map_read_err)?;
            Ok(Command::Dissociate {
                assoc_id: u16::from_be_bytes(id),
            })
        }
        CMD_HEARTBEAT => Ok(Command::Heartbeat),
        other => Err(WireError::InvalidCommand(other)),
    }
}
