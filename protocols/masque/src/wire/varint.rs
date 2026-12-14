//! RFC 9000 §16 QUIC variable-length integer codec.

use std::fmt;

/// Maximum value representable in a QUIC variable-length integer (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Errors returned by QUIC variable-length integer encoding/decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarIntError {
    /// Input value exceeds `2^62 - 1`.
    Overflow,
    /// Input buffer does not contain enough bytes to finish decoding.
    Truncated,
}

impl fmt::Display for VarIntError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overflow => f.write_str("varint value exceeds 2^62 - 1"),
            Self::Truncated => f.write_str("truncated varint"),
        }
    }
}

impl std::error::Error for VarIntError {}

/// Returns the encoded byte length (`1`, `2`, `4`, or `8`) for `value`.
pub const fn encoded_len(value: u64) -> Result<usize, VarIntError> {
    if value < (1u64 << 6) {
        Ok(1)
    } else if value < (1u64 << 14) {
        Ok(2)
    } else if value < (1u64 << 30) {
        Ok(4)
    } else if value <= MAX_VARINT {
        Ok(8)
    } else {
        Err(VarIntError::Overflow)
    }
}

/// Encode `value` into `out`, returning the number of bytes written.
pub fn encode(value: u64, out: &mut Vec<u8>) -> Result<usize, VarIntError> {
    if value < (1u64 << 6) {
        out.push(value as u8);
        Ok(1)
    } else if value < (1u64 << 14) {
        let raw = (value as u16) | (0b01 << 14);
        out.extend_from_slice(&raw.to_be_bytes());
        Ok(2)
    } else if value < (1u64 << 30) {
        let raw = (value as u32) | (0b10 << 30);
        out.extend_from_slice(&raw.to_be_bytes());
        Ok(4)
    } else if value <= MAX_VARINT {
        let raw = value | (0b11 << 62);
        out.extend_from_slice(&raw.to_be_bytes());
        Ok(8)
    } else {
        Err(VarIntError::Overflow)
    }
}

/// Decode a QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`.
pub fn decode(buf: &[u8]) -> Result<(u64, usize), VarIntError> {
    let Some(&first) = buf.first() else {
        return Err(VarIntError::Truncated);
    };
    let tag = first >> 6;
    let len = 1usize << tag;
    if buf.len() < len {
        return Err(VarIntError::Truncated);
    }
    let value = match len {
        1 => u64::from(first & 0x3f),
        2 => {
            let v = u16::from_be_bytes([first & 0x3f, buf[1]]);
            u64::from(v)
        }
        4 => {
            let v = u32::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3]]);
            u64::from(v)
        }
        8 => u64::from_be_bytes([
            first & 0x3f,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
        _ => unreachable!(),
    };
    Ok((value, len))
}

/// Asynchronously read a QUIC variable-length integer from `reader`.
///
/// Returns `Ok(None)` if the stream reached clean EOF before the first byte.
#[cfg(feature = "runtime")]
pub async fn read_async<R>(reader: &mut R) -> Result<Option<u64>, std::io::Error>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut first = [0u8; 1];
    let n = reader.read(&mut first).await?;
    if n == 0 {
        return Ok(None);
    }
    let tag = first[0] >> 6;
    let len = 1usize << tag;
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    if len > 1 {
        reader.read_exact(&mut buf[1..len]).await?;
    }
    let (value, _) =
        decode(&buf[..len]).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(value))
}
