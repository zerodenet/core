//! RFC 9204 Static-Table-Only QPACK encoder & decoder.
//!
//! Operates with `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0` and
//! `SETTINGS_QPACK_BLOCKED_STREAMS = 0`, requiring zero dynamic table state
//! while supporting full RFC 7541 Huffman decoding for interoperability with
//! compliant HTTP/3 peers.

use crate::h3::huffman::{self, HuffmanError};
use std::fmt;

/// Maximum header fields allowed in a single decoded field section.
pub const MAX_HEADER_COUNT: usize = 64;
/// Maximum total decoded bytes (names + values) in a single field section.
pub const MAX_FIELD_SECTION_BYTES: usize = 32 * 1024;

/// RFC 9204 Appendix A Static Table (indices `0..=98`).
pub const STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// Errors returned while decoding a QPACK field section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QpackError {
    Truncated,
    IntegerOverflow,
    DynamicTableNotSupported,
    InvalidStaticIndex(usize),
    InvalidUtf8,
    Huffman(HuffmanError),
    TooManyHeaders,
    FieldSectionTooLarge,
}

impl From<HuffmanError> for QpackError {
    fn from(err: HuffmanError) -> Self {
        Self::Huffman(err)
    }
}

impl fmt::Display for QpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated qpack field section"),
            Self::IntegerOverflow => f.write_str("qpack prefix integer overflow"),
            Self::DynamicTableNotSupported => {
                f.write_str("qpack dynamic table entries are forbidden (capacity=0)")
            }
            Self::InvalidStaticIndex(i) => write!(f, "invalid qpack static table index: {i}"),
            Self::InvalidUtf8 => f.write_str("qpack header contains non-utf8 bytes"),
            Self::Huffman(e) => write!(f, "qpack huffman error: {e}"),
            Self::TooManyHeaders => f.write_str("qpack header count exceeds limit"),
            Self::FieldSectionTooLarge => f.write_str("qpack decoded field section exceeds limit"),
        }
    }
}

impl std::error::Error for QpackError {}

fn encode_prefix_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut value: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(first_mask | (value as u8));
        return;
    }
    out.push(first_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn decode_prefix_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), QpackError> {
    let Some(&first) = buf.first() else {
        return Err(QpackError::Truncated);
    };
    let max_prefix = (1usize << prefix_bits) - 1;
    let initial = (first as usize) & max_prefix;
    if initial < max_prefix {
        return Ok((initial, 1));
    }
    let mut value = max_prefix;
    let mut shift = 0u32;
    let mut pos = 1usize;
    loop {
        let Some(&b) = buf.get(pos) else {
            return Err(QpackError::Truncated);
        };
        pos += 1;
        if shift >= 28 {
            return Err(QpackError::IntegerOverflow);
        }
        let chunk = ((b & 0x7f) as usize)
            .checked_shl(shift)
            .ok_or(QpackError::IntegerOverflow)?;
        value = value
            .checked_add(chunk)
            .ok_or(QpackError::IntegerOverflow)?;
        if (b & 0x80) == 0 {
            return Ok((value, pos));
        }
        shift += 7;
    }
}

fn encode_literal_str(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, s: &str) {
    let bytes = s.as_bytes();
    encode_prefix_int(out, first_mask, prefix_bits, bytes.len());
    out.extend_from_slice(bytes);
}

fn decode_string(
    buf: &[u8],
    prefix_bits: u8,
    huffman_bit_mask: u8,
    max_len: usize,
) -> Result<(String, usize), QpackError> {
    let Some(&first) = buf.first() else {
        return Err(QpackError::Truncated);
    };
    let is_huffman = (first & huffman_bit_mask) != 0;
    let (len, n) = decode_prefix_int(buf, prefix_bits)?;
    let end = n.checked_add(len).ok_or(QpackError::Truncated)?;
    if buf.len() < end {
        return Err(QpackError::Truncated);
    }
    let raw = &buf[n..end];
    let bytes = if is_huffman {
        huffman::decode(raw, max_len)?
    } else {
        if raw.len() > max_len {
            return Err(QpackError::FieldSectionTooLarge);
        }
        raw.to_vec()
    };
    let text = String::from_utf8(bytes).map_err(|_| QpackError::InvalidUtf8)?;
    Ok((text, end))
}

/// Encode HTTP/3 headers into a QPACK static-only Encoded Field Section (RFC 9204 §4.5).
pub fn encode_field_section<K, V>(headers: &[(K, V)]) -> Vec<u8>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut out = Vec::with_capacity(64);
    // Required Insert Count = 0, Sign = 0, Delta Base = 0
    out.push(0x00);
    out.push(0x00);

    for (k, v) in headers {
        let name = k.as_ref();
        let value = v.as_ref();

        if let Some(idx) = STATIC_TABLE
            .iter()
            .position(|&(sk, sv)| sk == name && sv == value)
        {
            // Indexed Field Line (static: T=1 -> 11xxxxxx, 6-bit prefix)
            encode_prefix_int(&mut out, 0xc0, 6, idx);
        } else if let Some(idx) = STATIC_TABLE.iter().position(|&(sk, _)| sk == name) {
            // Literal Field Line With Name Reference (N=0, T=1 -> 0101xxxx, 4-bit prefix)
            encode_prefix_int(&mut out, 0x50, 4, idx);
            // Literal value (H=0 -> 0xxxxxxx, 7-bit prefix)
            encode_literal_str(&mut out, 0x00, 7, value);
        } else {
            // Literal Field Line With Literal Name (N=0, H=0 -> 00100xxx, 3-bit prefix)
            encode_literal_str(&mut out, 0x20, 3, name);
            // Literal value (H=0 -> 0xxxxxxx, 7-bit prefix)
            encode_literal_str(&mut out, 0x00, 7, value);
        }
    }
    out
}

/// Decode a QPACK Encoded Field Section (RFC 9204 §4.5) in static-table-only mode.
pub fn decode_field_section(buf: &[u8]) -> Result<Vec<(String, String)>, QpackError> {
    if buf.len() < 2 {
        return Err(QpackError::Truncated);
    }
    let (ric, n1) = decode_prefix_int(buf, 8)?;
    if ric != 0 {
        return Err(QpackError::DynamicTableNotSupported);
    }
    let sign_bit = (buf[n1] & 0x80) != 0;
    let (delta_base, n2) = decode_prefix_int(&buf[n1..], 7)?;
    if sign_bit || delta_base != 0 {
        return Err(QpackError::DynamicTableNotSupported);
    }

    let mut pos = n1 + n2;
    let mut headers = Vec::new();
    let mut total_bytes = 0usize;

    while pos < buf.len() {
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(QpackError::TooManyHeaders);
        }
        let remaining_budget = MAX_FIELD_SECTION_BYTES.saturating_sub(total_bytes);
        let first = buf[pos];

        let (name, value) = if (first & 0x80) != 0 {
            // Indexed Field Line: 1 T xxxxxx
            let is_static = (first & 0x40) != 0;
            if !is_static {
                return Err(QpackError::DynamicTableNotSupported);
            }
            let (idx, consumed) = decode_prefix_int(&buf[pos..], 6)?;
            pos += consumed;
            let &(k, v) = STATIC_TABLE
                .get(idx)
                .ok_or(QpackError::InvalidStaticIndex(idx))?;
            (k.to_owned(), v.to_owned())
        } else if (first & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference: 01 N T xxxx
            let is_static = (first & 0x10) != 0;
            if !is_static {
                return Err(QpackError::DynamicTableNotSupported);
            }
            let (idx, n_idx) = decode_prefix_int(&buf[pos..], 4)?;
            pos += n_idx;
            let &(k, _) = STATIC_TABLE
                .get(idx)
                .ok_or(QpackError::InvalidStaticIndex(idx))?;
            let (val, n_val) = decode_string(&buf[pos..], 7, 0x80, remaining_budget)?;
            pos += n_val;
            (k.to_owned(), val)
        } else if (first & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name: 001 N H xxx
            let (name, n_name) = decode_string(&buf[pos..], 3, 0x08, remaining_budget)?;
            pos += n_name;
            let rem_val = remaining_budget.saturating_sub(name.len());
            let (val, n_val) = decode_string(&buf[pos..], 7, 0x80, rem_val)?;
            pos += n_val;
            (name, val)
        } else {
            // Post-base indexed (0001xxxx) or post-base literal (0000xxxx): requires dynamic table.
            return Err(QpackError::DynamicTableNotSupported);
        };

        total_bytes = total_bytes.saturating_add(name.len() + value.len());
        if total_bytes > MAX_FIELD_SECTION_BYTES {
            return Err(QpackError::FieldSectionTooLarge);
        }
        headers.push((name, value));
    }

    Ok(headers)
}
