//! TLS 1.3 record and ClientHello / ServerHello parsing and SessionID HMAC helpers.

use crate::crypto::{HmacEngine, HMAC_SIZE};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const CONTENT_TYPE_ALERT: u8 = 0x15;
pub const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;

pub const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
pub const HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;

pub const TLS_RECORD_HEADER_LEN: usize = 5;
pub const MAX_TLS_RECORD_LEN: usize = 18_432;

/// Offset of `legacy_session_id` bytes inside a ClientHello handshake message
/// (after 4B handshake header + 2B version + 32B client_random + 1B sid_len).
pub const SESSION_ID_LEN_OFFSET: usize = 38;
pub const SESSION_ID_OFFSET: usize = 39;
pub const SESSION_ID_LEN: usize = 32;
pub const SESSION_ID_TAG_OFFSET: usize = SESSION_ID_OFFSET + (SESSION_ID_LEN - HMAC_SIZE);
pub const SESSION_ID_TAG_END: usize = SESSION_ID_OFFSET + SESSION_ID_LEN;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const TLS_VERSION_1_3: u16 = 0x0304;

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic server_random.
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordHeader {
    pub content_type: u8,
    pub version: [u8; 2],
    pub length: u16,
}

impl TlsRecordHeader {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < TLS_RECORD_HEADER_LEN {
            return None;
        }
        Some(Self {
            content_type: bytes[0],
            version: [bytes[1], bytes[2]],
            length: u16::from_be_bytes([bytes[3], bytes[4]]),
        })
    }

    pub fn encode(self) -> [u8; TLS_RECORD_HEADER_LEN] {
        let len = self.length.to_be_bytes();
        [
            self.content_type,
            self.version[0],
            self.version[1],
            len[0],
            len[1],
        ]
    }
}

pub fn encode_record_header(
    content_type: u8,
    version: [u8; 2],
    length: u16,
) -> [u8; TLS_RECORD_HEADER_LEN] {
    TlsRecordHeader {
        content_type,
        version,
        length,
    }
    .encode()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedClientHello<'a> {
    pub sni: Option<&'a str>,
    pub session_id: &'a [u8; SESSION_ID_LEN],
}

/// Parses a TLS ClientHello handshake message (without the 5-byte TLS record header).
pub fn parse_client_hello(handshake: &[u8]) -> Option<ParsedClientHello<'_>> {
    if handshake.len() < SESSION_ID_TAG_END || handshake[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
        return None;
    }
    let body_len = read_u24(&handshake[1..4]);
    let msg_end = 4usize.checked_add(body_len)?;
    if msg_end > handshake.len() {
        return None;
    }
    let msg = &handshake[..msg_end];
    if msg.len() < SESSION_ID_TAG_END || msg[SESSION_ID_LEN_OFFSET] as usize != SESSION_ID_LEN {
        return None;
    }
    let session_id: &[u8; SESSION_ID_LEN] =
        msg[SESSION_ID_OFFSET..SESSION_ID_TAG_END].try_into().ok()?;

    let mut pos = SESSION_ID_TAG_END;
    if pos + 2 > msg.len() {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([msg[pos], msg[pos + 1]]) as usize;
    pos += 2;
    if cipher_suites_len == 0
        || !cipher_suites_len.is_multiple_of(2)
        || pos + cipher_suites_len > msg.len()
    {
        return None;
    }
    pos += cipher_suites_len;

    if pos + 1 > msg.len() {
        return None;
    }
    let compression_len = msg[pos] as usize;
    pos += 1;
    if compression_len == 0 || pos + compression_len > msg.len() {
        return None;
    }
    pos += compression_len;

    let mut sni = None;
    if pos < msg.len() {
        if pos + 2 > msg.len() {
            return None;
        }
        let exts_len = u16::from_be_bytes([msg[pos], msg[pos + 1]]) as usize;
        pos += 2;
        let exts_end = pos.checked_add(exts_len)?;
        if exts_end > msg.len() {
            return None;
        }
        let mut ext_pos = pos;
        while ext_pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([msg[ext_pos], msg[ext_pos + 1]]);
            let ext_len = u16::from_be_bytes([msg[ext_pos + 2], msg[ext_pos + 3]]) as usize;
            ext_pos += 4;
            let data_end = ext_pos.checked_add(ext_len)?;
            if data_end > exts_end {
                return None;
            }
            if ext_type == EXT_SERVER_NAME {
                sni = parse_sni_extension(&msg[ext_pos..data_end]);
            }
            ext_pos = data_end;
        }
        if ext_pos != exts_end {
            return None;
        }
    }

    Some(ParsedClientHello { sni, session_id })
}

fn parse_sni_extension(ext: &[u8]) -> Option<&str> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if 2 + list_len > ext.len() {
        return None;
    }
    let mut pos = 2;
    let end = 2 + list_len;
    while pos + 3 <= end {
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            return None;
        }
        if name_type == 0 {
            return core::str::from_utf8(&ext[pos..pos + name_len]).ok();
        }
        pos += name_len;
    }
    None
}

/// Signs `ClientHello.legacy_session_id[28..32]` in place using ShadowTLS v3
/// HMAC-SHA1 authentication: zeroes `session_id[28..32]`, computes
/// `HMAC-SHA1(password, handshake_bytes)[0..4]`, and writes it back.
pub fn sign_client_hello_session_id(handshake_bytes: &mut [u8], password: &[u8]) -> bool {
    if handshake_bytes.len() < SESSION_ID_TAG_END
        || handshake_bytes[0] != HANDSHAKE_TYPE_CLIENT_HELLO
        || handshake_bytes[SESSION_ID_LEN_OFFSET] as usize != SESSION_ID_LEN
    {
        return false;
    }
    handshake_bytes[SESSION_ID_TAG_OFFSET..SESSION_ID_TAG_END].fill(0);
    let tag = HmacEngine::new(password, &[handshake_bytes]).finalize_tag();
    handshake_bytes[SESSION_ID_TAG_OFFSET..SESSION_ID_TAG_END].copy_from_slice(&tag);
    true
}

/// Constant-time verification of ShadowTLS v3 `ClientHello.legacy_session_id[28..32]`.
pub fn verify_client_hello_session_id(handshake_bytes: &[u8], password: &[u8]) -> bool {
    if handshake_bytes.len() < SESSION_ID_TAG_END
        || handshake_bytes[0] != HANDSHAKE_TYPE_CLIENT_HELLO
        || handshake_bytes[SESSION_ID_LEN_OFFSET] as usize != SESSION_ID_LEN
    {
        return false;
    }
    let tag = &handshake_bytes[SESSION_ID_TAG_OFFSET..SESSION_ID_TAG_END];
    let hmac = HmacEngine::new(
        password,
        &[
            &handshake_bytes[..SESSION_ID_TAG_OFFSET],
            &[0u8; HMAC_SIZE],
            &handshake_bytes[SESSION_ID_TAG_END..],
        ],
    );
    hmac.verify_tag(tag)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedServerHello {
    pub server_random: [u8; 32],
    pub is_hello_retry_request: bool,
    pub is_tls13: bool,
}

/// Parses a TLS ServerHello handshake message (without the 5-byte TLS record header).
/// Returns `Ok(None)` if the handshake message is incomplete (fragmented across records).
pub fn parse_server_hello(handshake: &[u8]) -> Option<ParsedServerHello> {
    if handshake.len() < 4 || handshake[0] != HANDSHAKE_TYPE_SERVER_HELLO {
        return None;
    }
    let body_len = read_u24(&handshake[1..4]);
    let msg_end = 4usize.checked_add(body_len)?;
    if msg_end > handshake.len() || msg_end < 42 {
        return None;
    }
    let msg = &handshake[..msg_end];
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&msg[6..38]);
    let is_hello_retry_request = server_random == HELLO_RETRY_REQUEST_RANDOM;

    let mut pos = 38;
    let sid_len = msg[pos] as usize;
    pos += 1;
    if pos + sid_len + 3 > msg.len() {
        return None;
    }
    // Skip session_id, cipher_suite (2B), compression_method (1B).
    pos += sid_len + 3;

    let mut is_tls13 = false;
    if pos < msg.len() {
        if pos + 2 > msg.len() {
            return None;
        }
        let exts_len = u16::from_be_bytes([msg[pos], msg[pos + 1]]) as usize;
        pos += 2;
        let exts_end = pos.checked_add(exts_len)?;
        if exts_end > msg.len() {
            return None;
        }
        let mut ext_pos = pos;
        while ext_pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([msg[ext_pos], msg[ext_pos + 1]]);
            let ext_len = u16::from_be_bytes([msg[ext_pos + 2], msg[ext_pos + 3]]) as usize;
            ext_pos += 4;
            let data_end = ext_pos.checked_add(ext_len)?;
            if data_end > exts_end {
                return None;
            }
            if ext_type == EXT_SUPPORTED_VERSIONS && ext_len == 2 {
                let ver = u16::from_be_bytes([msg[ext_pos], msg[ext_pos + 1]]);
                if ver == TLS_VERSION_1_3 {
                    is_tls13 = true;
                }
            }
            ext_pos = data_end;
        }
    }

    Some(ParsedServerHello {
        server_random,
        is_hello_retry_request,
        is_tls13,
    })
}

/// Reads a single complete TLS record asynchronously.
/// Returns `Ok(None)` on a clean EOF before any header byte was read.
pub async fn read_tls_record<S: AsyncRead + Unpin>(
    io: &mut S,
    max_len: usize,
) -> io::Result<Option<(TlsRecordHeader, Vec<u8>)>> {
    let mut header_bytes = [0u8; TLS_RECORD_HEADER_LEN];
    let mut read_so_far = 0;
    while read_so_far < TLS_RECORD_HEADER_LEN {
        let n = io.read(&mut header_bytes[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated TLS record header",
            ));
        }
        read_so_far += n;
    }
    let header = TlsRecordHeader::parse(&header_bytes).expect("5-byte header");
    let length = header.length as usize;
    if length > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS record exceeds maximum length",
        ));
    }
    let mut body = vec![0u8; length];
    io.read_exact(&mut body).await?;
    Ok(Some((header, body)))
}

pub(crate) fn read_u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)
}
