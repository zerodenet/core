//! Measure actual HEAD exchanges. An optional warm measurement never redials.
use std::{
    borrow::Cow,
    io,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout_at,
};
use zero_config::LatencyTestMode;

use super::OutboundProbeRequest;

/// Upper bound for the optional second exchange on an already established
/// tunnel. It never extends the probe deadline, only tightens it.
const WARM_BUDGET: Duration = Duration::from_secs(1);
const MAX_HEAD_BYTES: usize = 8 * 1024;
const MAX_STATUS_BYTES: usize = 1024;
const MAX_INTERIM_RESPONSES: usize = 8;

/// Returns the cold (first byte of the first final response) sample and an
/// optional same-tunnel sample measured by a second HEAD.
pub(super) async fn exchange(
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: &OutboundProbeRequest,
    mode: LatencyTestMode,
    started: Instant,
    deadline: tokio::time::Instant,
) -> io::Result<(u64, Option<u64>)> {
    let close = request.request.as_bytes();
    if mode == LatencyTestMode::EndToEnd {
        send(socket, close).await?;
        return Ok((read_status(socket, started).await?.latency_ms, None));
    }

    send(socket, keep_alive(request).as_bytes()).await?;
    let first = read_status(socket, started).await?;
    let cold = first.latency_ms;
    let warm_deadline = deadline.min(tokio::time::Instant::now() + WARM_BUDGET);
    let warm = timeout_at(warm_deadline, async {
        if !can_reuse(socket, first).await? {
            return Ok::<_, io::Error>(None);
        }
        let started = Instant::now();
        send(socket, close).await?;
        let second = read_status(socket, started).await?;
        Ok(Some(second.latency_ms))
    })
    .await
    .ok()
    .and_then(Result::ok)
    .flatten();
    // The first response still proves reachability. Expose which sample won so
    // no caller mistakes a cold fallback for a same-tunnel measurement.
    Ok((cold, warm))
}

/// The probe request always asks for `Connection: close`; the reusable form is
/// the only place that asks the peer to keep this actual tunnel open.
fn keep_alive(request: &OutboundProbeRequest) -> Cow<'_, str> {
    match request.request.strip_suffix("Connection: close\r\n\r\n") {
        Some(prefix) => Cow::Owned(format!("{prefix}Connection: keep-alive\r\n\r\n")),
        None => Cow::Borrowed(request.request.as_str()),
    }
}

async fn send(socket: &mut (impl AsyncWrite + Unpin), request: &[u8]) -> io::Result<()> {
    socket.write_all(request).await?;
    // Needed by buffered carriers (TLS/WS/gRPC); no extra standalone flush of
    // the HTTP headers and no delay between the write and response read.
    socket.flush().await
}

const INITIAL_HEAD_CAP: usize = 512;

struct StatusRead {
    bytes: Vec<u8>,
    head_limit: usize,
    latency_ms: u64,
}

/// Read until the first final status line. Interim 1xx responses share the
/// same head budget and never become the reported sample.
async fn read_status(
    socket: &mut (impl AsyncRead + Unpin),
    started: Instant,
) -> io::Result<StatusRead> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid outbound probe HTTP response",
        )
    };
    let mut bytes = Vec::with_capacity(INITIAL_HEAD_CAP);
    let (mut used, mut consumed, mut interim) = (0, 0, 0);
    let mut first_byte_ms = None;
    loop {
        let mut full_interim = None;
        if let Some(line) = bytes[..used.min(MAX_STATUS_BYTES)]
            .iter()
            .position(|&b| b == b'\n')
        {
            if status_line(&bytes[..=line]).ok_or_else(invalid)? {
                // Keep first-byte timing (including a real interim response),
                // but publish it only after a final status proves reachability.
                bytes.truncate(used);
                return Ok(StatusRead {
                    bytes,
                    head_limit: MAX_HEAD_BYTES - consumed,
                    latency_ms: first_byte_ms.unwrap_or_else(|| elapsed_ms(started)),
                });
            }
            if interim == MAX_INTERIM_RESPONSES || bytes.get(9..12) == Some(b"101") {
                return Err(invalid()); // Too many interim replies, or a protocol switch.
            }
            full_interim = head_end(&bytes[..used]);
        } else if used >= MAX_STATUS_BYTES {
            return Err(invalid());
        }
        if let Some(end) = full_interim {
            consumed += end;
            interim += 1;
            bytes.copy_within(end..used, 0);
            used -= end;
            continue;
        }
        let limit = MAX_HEAD_BYTES - consumed;
        if used == limit {
            return Err(invalid());
        }
        if bytes.len() <= used {
            let next_len = (used + INITIAL_HEAD_CAP).min(limit);
            bytes.resize(next_len, 0);
        }
        let read_end = bytes.len().min(limit);
        let read = socket.read(&mut bytes[used..read_end]).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                if first_byte_ms.is_none() {
                    "outbound probe closed without an HTTP response"
                } else {
                    "outbound probe closed before a final HTTP response"
                },
            ));
        }
        first_byte_ms.get_or_insert_with(|| elapsed_ms(started));
        used += read;
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

fn status_line(line: &[u8]) -> Option<bool> {
    let line = line.strip_suffix(b"\r\n")?;
    let status = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    match status {
        [first @ b'1'..=b'5', b'0'..=b'9', b'0'..=b'9']
        | [first @ b'1'..=b'5', b'0'..=b'9', b'0'..=b'9', b' ', ..] => Some(*first != b'1'),
        _ => None,
    }
}

/// Only an unread, complete, persistent HTTP/1.1 head may share the tunnel.
async fn can_reuse(socket: &mut (impl AsyncRead + Unpin), first: StatusRead) -> io::Result<bool> {
    if !first.bytes.starts_with(b"HTTP/1.1 ") {
        return Ok(false);
    }
    let first_bytes = &first.bytes;
    if let Some(end) = head_end(first_bytes) {
        return Ok(end == first_bytes.len() && persistent_head(first_bytes));
    }
    let mut bytes = first.bytes;
    let mut used = bytes.len();
    while used < first.head_limit {
        if bytes.len() <= used {
            let next_len = (used + INITIAL_HEAD_CAP).min(first.head_limit);
            bytes.resize(next_len, 0);
        }
        let read_end = bytes.len().min(first.head_limit);
        let n = socket.read(&mut bytes[used..read_end]).await?;
        if n == 0 {
            break;
        }
        let check_from = used.saturating_sub(3);
        used += n;
        if let Some(end) = head_end(&bytes[check_from..used]) {
            return Ok(check_from + end == used && persistent_head(&bytes[..used]));
        }
    }
    Ok(false)
}

fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn persistent_head(bytes: &[u8]) -> bool {
    // Only the decision to reuse a HEAD connection needs the header block.
    // Refuse folding, malformed fields, and upgrades; no body parser or new
    // dependency is needed. The already validated cold sample remains valid.
    let mut lines = bytes.split_inclusive(|&byte| byte == b'\n');
    lines.next(); // status line was already checked by read_status
    while let Some(line) = lines.next() {
        let Some(line) = line.strip_suffix(b"\r\n") else {
            return false;
        };
        if line.is_empty() {
            return lines.next().is_none();
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return false;
        };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty()
            || !name
                .iter()
                .all(|&byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
            || value
                .iter()
                .any(|&byte| byte.is_ascii_control() && byte != b'\t')
            || name.eq_ignore_ascii_case(b"upgrade")
            || name.eq_ignore_ascii_case(b"connection")
                && value
                    .split(|&byte| byte == b',')
                    .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"close"))
        {
            return false;
        }
    }
    false
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
