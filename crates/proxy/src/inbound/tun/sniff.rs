use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use zero_core::{Address, Session, TargetHostSource};

use crate::transport::{RecordingStream, ReplayStream};
#[cfg(feature = "udp-runtime")]
mod borrowed;

#[cfg(all(feature = "udp-runtime", any(test, feature = "raw-ip-runtime")))]
pub(super) mod udp;

const WELL_KNOWN_SNIFF_TIMEOUT: Duration = Duration::from_millis(200);
const ARBITRARY_PORT_SNIFF_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_TLS_RECORD_LENGTH: usize = 18_432;
const MAX_CLIENT_HELLO_LENGTH: usize = 65_535;
const MAX_HTTP_HEADER_LENGTH: usize = 32 * 1024;
const BITTORRENT_HANDSHAKE_PREFIX: &[u8] = b"\x13BitTorrent protocol";
const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

#[cfg(test)]
pub(crate) async fn sniff_tcp_target<S>(session: Session, stream: S) -> (Session, ReplayStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    sniff_tcp_target_with_options(session, stream, true).await
}

pub(crate) async fn sniff_tcp_target_with_options<S>(
    mut session: Session,
    stream: S,
    override_destination: bool,
) -> (Session, ReplayStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !matches!(&session.target, Address::Ipv4(_) | Address::Ipv6(_)) {
        return (session, ReplayStream::new(stream, Vec::new()));
    }

    let timeout = match session.port {
        80 | 443 | 8000 | 8080 | 8443 | 8888 => WELL_KNOWN_SNIFF_TIMEOUT,
        _ => ARBITRARY_PORT_SNIFF_TIMEOUT,
    };

    let mut recording = RecordingStream::new(stream);
    let _timing =
        zero_platform_tokio::net_telemetry::stage(zero_platform_tokio::net_telemetry::Stage::Sniff);
    let sniffed = tokio::time::timeout(timeout, peek_tcp_target(&mut recording)).await;
    let (stream, prefix) = recording.into_parts();

    match sniffed {
        Ok(Ok(SniffOutcome::Domain {
            domain,
            source,
            protocol,
        })) => {
            session.sniffed_protocol = Some(protocol);
            if let Some(domain) = normalize_sniffed_domain(domain) {
                tracing::debug!(
                    original_target = ?session.target,
                    sniffed_domain = %domain,
                    source = source.as_str(),
                    override_destination,
                    "TUN recovered domain from application traffic"
                );
                if source == TargetHostSource::TlsSni {
                    session.sni = Some(domain.clone());
                }
                if override_destination {
                    if session.original_target.is_none() {
                        session.original_target = Some(session.target.clone());
                    }
                    session.direct_target = Some(session.target.clone());
                    session.target = Address::Domain(domain);
                } else {
                    session.route_target = Some(Address::Domain(domain));
                }
                session.target_host_source = Some(source);
            }
        }
        Ok(Ok(SniffOutcome::ProtocolOnly { protocol })) => {
            session.sniffed_protocol = Some(protocol);
        }
        Ok(Ok(SniffOutcome::EncryptedClientHello)) => {
            session.sniffed_protocol = Some("tls");
            tracing::debug!(
                original_target = ?session.target,
                "TUN observed ECH and retained deterministic DNS-reverse/IP fallback"
            );
        }
        Ok(Err(error)) => {
            tracing::trace!(error = %error, "TUN application target sniff failed");
        }
        Err(_) => {
            tracing::trace!("TUN application target sniff timed out");
        }
        Ok(Ok(SniffOutcome::None)) => {}
    }

    (session, ReplayStream::new(stream, prefix))
}

pub(super) enum SniffOutcome {
    Domain {
        domain: String,
        source: TargetHostSource,
        protocol: &'static str,
    },
    ProtocolOnly {
        protocol: &'static str,
    },
    EncryptedClientHello,
    None,
}

async fn peek_tcp_target<R>(reader: &mut R) -> io::Result<SniffOutcome>
where
    R: AsyncRead + Unpin,
{
    let mut initial = [0_u8; 512];
    let size = reader.read(&mut initial).await?;
    if size == 0 {
        return Ok(SniffOutcome::None);
    }
    let first = &initial[..size];
    match first[0] {
        0x16 => peek_tls_target_from_prefix(reader, first).await,
        0x13 => peek_bittorrent_from_prefix(reader, first).await,
        b'S' => peek_ssh_from_prefix(reader, first).await,
        b'G' | b'P' | b'D' | b'H' | b'O' | b'C' | b'T' => {
            peek_http_target_from_prefix(reader, first).await
        }
        _ => Ok(SniffOutcome::None),
    }
}

async fn peek_bittorrent_from_prefix<R>(reader: &mut R, prefix: &[u8]) -> io::Result<SniffOutcome>
where
    R: AsyncRead + Unpin,
{
    let mut buf = prefix.to_vec();
    loop {
        let check_len = buf.len().min(BITTORRENT_HANDSHAKE_PREFIX.len());
        if buf[..check_len] != BITTORRENT_HANDSHAKE_PREFIX[..check_len] {
            return Ok(SniffOutcome::None);
        }
        if buf.len() >= BITTORRENT_HANDSHAKE_PREFIX.len() {
            return Ok(SniffOutcome::ProtocolOnly {
                protocol: "bittorrent",
            });
        }
        let mut chunk = [0_u8; 32];
        let remaining = BITTORRENT_HANDSHAKE_PREFIX.len() - buf.len();
        let read = reader.read(&mut chunk[..remaining]).await?;
        if read == 0 {
            return Ok(SniffOutcome::None);
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

async fn peek_ssh_from_prefix<R>(reader: &mut R, prefix: &[u8]) -> io::Result<SniffOutcome>
where
    R: AsyncRead + Unpin,
{
    const SSH_PREFIXES: &[&[u8]] = &[b"SSH-2.0-", b"SSH-1.99-"];
    let mut buf = prefix.to_vec();
    loop {
        if SSH_PREFIXES.iter().any(|magic| buf.starts_with(magic)) {
            return Ok(SniffOutcome::ProtocolOnly { protocol: "ssh" });
        }
        let still_possible = SSH_PREFIXES
            .iter()
            .any(|magic| buf.len() < magic.len() && magic.starts_with(&buf));
        if !still_possible {
            return Ok(SniffOutcome::None);
        }
        let mut chunk = [0_u8; 16];
        let remaining = 9 - buf.len();
        let read = reader.read(&mut chunk[..remaining]).await?;
        if read == 0 {
            return Ok(SniffOutcome::None);
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

async fn peek_tls_target_from_prefix<R>(reader: &mut R, prefix: &[u8]) -> io::Result<SniffOutcome>
where
    R: AsyncRead + Unpin,
{
    let mut buffered = prefix.to_vec();
    let mut cursor = 0_usize;
    let mut handshake = Vec::new();
    let handshake_length = loop {
        while buffered.len() - cursor < 5 {
            let mut chunk = [0_u8; 256];
            let read = reader.read(&mut chunk).await?;
            if read == 0 {
                return Ok(SniffOutcome::None);
            }
            buffered.extend_from_slice(&chunk[..read]);
        }
        let record_header = &buffered[cursor..cursor + 5];
        if record_header[0] != 0x16 || record_header[1] != 0x03 || record_header[2] > 0x04 {
            return Ok(SniffOutcome::None);
        }
        let record_length = u16::from_be_bytes([record_header[3], record_header[4]]) as usize;
        if record_length == 0 || record_length > MAX_TLS_RECORD_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TLS handshake record length",
            ));
        }
        cursor += 5;

        let previous_length = handshake.len();
        handshake.resize(previous_length + record_length, 0);
        let available = buffered.len() - cursor;
        let copied = available.min(record_length);
        handshake[previous_length..previous_length + copied]
            .copy_from_slice(&buffered[cursor..cursor + copied]);
        cursor += copied;
        if copied < record_length {
            reader
                .read_exact(&mut handshake[previous_length + copied..])
                .await?;
        }

        if handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                return Ok(SniffOutcome::None);
            }
            let length = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if length > MAX_CLIENT_HELLO_LENGTH {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS ClientHello exceeds sniffing limit",
                ));
            }
            if handshake.len() >= 4 + length {
                break length;
            }
        }
    };

    sniff_tls_handshake(&handshake[..4 + handshake_length])
}

pub(super) fn sniff_tls_handshake(handshake: &[u8]) -> io::Result<SniffOutcome> {
    if handshake.len() < 4 || handshake[0] != 0x01 {
        return Ok(SniffOutcome::None);
    }
    let handshake_length =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    if handshake_length > MAX_CLIENT_HELLO_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS ClientHello exceeds sniffing limit",
        ));
    }
    let client_hello = handshake
        .get(4..4 + handshake_length)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated TLS ClientHello"))?;
    let parsed = parse_client_hello(client_hello)?;
    if parsed.encrypted_client_hello {
        return Ok(SniffOutcome::EncryptedClientHello);
    }
    Ok(match parsed.sni {
        Some(domain) => SniffOutcome::Domain {
            domain,
            source: TargetHostSource::TlsSni,
            protocol: "tls",
        },
        None => SniffOutcome::ProtocolOnly { protocol: "tls" },
    })
}

struct ParsedTlsHello {
    sni: Option<String>,
    encrypted_client_hello: bool,
}

fn parse_client_hello(client_hello: &[u8]) -> io::Result<ParsedTlsHello> {
    let mut offset = 34;
    let session_id_length = take_u8(client_hello, &mut offset)? as usize;
    take(client_hello, &mut offset, session_id_length)?;
    let cipher_suites_length = take_u16(client_hello, &mut offset)? as usize;
    take(client_hello, &mut offset, cipher_suites_length)?;
    let compression_methods_length = take_u8(client_hello, &mut offset)? as usize;
    take(client_hello, &mut offset, compression_methods_length)?;
    if offset == client_hello.len() {
        return Ok(ParsedTlsHello {
            sni: None,
            encrypted_client_hello: false,
        });
    }
    let extensions_length = take_u16(client_hello, &mut offset)? as usize;
    let extensions = take(client_hello, &mut offset, extensions_length)?;
    Ok(parse_tls_extensions(extensions))
}

fn parse_tls_extensions(extensions: &[u8]) -> ParsedTlsHello {
    let mut offset = 0;
    let mut sni = None;
    let mut encrypted_client_hello = false;
    while offset + 4 <= extensions.len() {
        let extension_type = u16::from_be_bytes([extensions[offset], extensions[offset + 1]]);
        let extension_length =
            u16::from_be_bytes([extensions[offset + 2], extensions[offset + 3]]) as usize;
        offset += 4;
        if offset + extension_length > extensions.len() {
            break;
        }
        let extension = &extensions[offset..offset + extension_length];
        if extension_type == 0 && extension.len() >= 5 && extension[2] == 0 {
            let name_length = u16::from_be_bytes([extension[3], extension[4]]) as usize;
            if 5 + name_length <= extension.len() {
                sni = std::str::from_utf8(&extension[5..5 + name_length])
                    .ok()
                    .map(ToOwned::to_owned);
            }
        } else if extension_type == 0xfe0d {
            encrypted_client_hello = true;
        }
        offset += extension_length;
    }
    ParsedTlsHello {
        sni,
        encrypted_client_hello,
    }
}

async fn peek_http_target_from_prefix<R>(reader: &mut R, prefix: &[u8]) -> io::Result<SniffOutcome>
where
    R: AsyncRead + Unpin,
{
    let mut headers = Vec::with_capacity(prefix.len().max(1024));
    headers.extend_from_slice(prefix);
    let mut chunk = [0_u8; 1024];
    loop {
        if headers.len() > MAX_HTTP_HEADER_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request headers exceed sniffing limit",
            ));
        }
        if !could_be_http_method_prefix(&headers) {
            return Ok(SniffOutcome::None);
        }
        if let Some(end) = find_http_header_end(&headers) {
            return Ok(match parse_http_request(&headers[..end]) {
                Some(Some(domain)) => SniffOutcome::Domain {
                    domain,
                    source: TargetHostSource::HttpHost,
                    protocol: "http",
                },
                Some(None) => SniffOutcome::ProtocolOnly { protocol: "http" },
                None => SniffOutcome::None,
            });
        }
        let size = reader.read(&mut chunk).await?;
        if size == 0 {
            return Ok(SniffOutcome::None);
        }
        headers.extend_from_slice(&chunk[..size]);
    }
}

fn find_http_header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|offset| offset + 4)
}

fn could_be_http_method_prefix(bytes: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| {
        if bytes.len() >= method.len() {
            bytes.starts_with(method)
        } else {
            method.starts_with(bytes)
        }
    })
}

fn parse_http_request(headers: &[u8]) -> Option<Option<String>> {
    let text = std::str::from_utf8(headers).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts.next()?;
    let target = request_parts.next()?;
    let version = request_parts.next()?;
    if request_parts.next().is_some()
        || method.is_empty()
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'-')
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return None;
    }
    let host = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host").then(|| value.trim())
    });
    Some(
        host.or_else(|| absolute_form_authority(target))
            .and_then(strip_http_port)
            .map(ToOwned::to_owned),
    )
}

#[cfg(test)]
fn parse_http_host(headers: &[u8]) -> Option<String> {
    parse_http_request(headers).flatten()
}

fn absolute_form_authority(target: &str) -> Option<&str> {
    let remainder = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))?;
    let authority = remainder.split(['/', '?', '#']).next()?;
    (!authority.is_empty() && !authority.contains('@')).then_some(authority)
}

fn strip_http_port(authority: &str) -> Option<&str> {
    if authority.starts_with('[') {
        return None;
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => Some(host),
        Some(_) => None,
        None => Some(authority),
    }
}

fn take_u8(bytes: &[u8], offset: &mut usize) -> io::Result<u8> {
    Ok(take(bytes, offset, 1)?[0])
}

fn take_u16(bytes: &[u8], offset: &mut usize) -> io::Result<u16> {
    let bytes = take(bytes, offset, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn take<'a>(bytes: &'a [u8], offset: &mut usize, length: usize) -> io::Result<&'a [u8]> {
    let end = offset.checked_add(length).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS ClientHello length overflow",
        )
    })?;
    let value = bytes
        .get(*offset..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated TLS ClientHello"))?;
    *offset = end;
    Ok(value)
}

fn normalize_sniffed_domain(domain: String) -> Option<String> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain.len() > 253
        || domain.parse::<IpAddr>().is_ok()
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return None;
    }
    Some(domain)
}

#[cfg(test)]
mod tests;
