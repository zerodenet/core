//! Minimal protocol-local HTTP/1.1 client helpers for ts2021 and DERP.
//!
//! Used over caller-supplied streams (`AsyncRead + AsyncWrite + Unpin`) so the
//! protocol crate never bypasses host dial/DNS/TLS ownership.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Maximum HTTP/1.1 response header block accepted during upgrade or key fetch.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Errors returned by HTTP/1.1 client operations.
#[derive(Debug)]
pub enum Http1Error {
    /// Underlying stream I/O failure.
    Io(io::Error),
    /// Malformed HTTP/1.1 response head.
    Parse,
    /// Response headers exceeded [`MAX_HEADER_BYTES`].
    HeaderTooLarge,
    /// Server did not return HTTP 101 for an upgrade request.
    UnexpectedStatus(u16),
    /// Server omitted or mismatched the `Upgrade` response header.
    InvalidUpgrade,
    /// Response body exceeded the caller's configured byte cap.
    BodyTooLarge,
    /// Malformed `Transfer-Encoding: chunked` framing.
    InvalidChunked,
}

impl fmt::Display for Http1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "HTTP/1.1 I/O error: {err}"),
            Self::Parse => f.write_str("malformed HTTP/1.1 response"),
            Self::HeaderTooLarge => f.write_str("HTTP/1.1 response headers too large"),
            Self::UnexpectedStatus(code) => write!(f, "unexpected HTTP/1.1 status {code}"),
            Self::InvalidUpgrade => f.write_str("HTTP/1.1 upgrade header mismatch"),
            Self::BodyTooLarge => f.write_str("HTTP/1.1 response body exceeded limit"),
            Self::InvalidChunked => f.write_str("invalid HTTP/1.1 chunked encoding"),
        }
    }
}

impl std::error::Error for Http1Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for Http1Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Stream wrapper that replays prefetched bytes before reading from `inner`.
///
/// Necessary because ts2021 and DERP servers cork the HTTP 101 reply together
/// with initial protocol frames in a single TCP segment.
#[derive(Debug)]
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Bytes,
}

impl<S> PrefixedStream<S> {
    /// Wraps `inner` with leading buffered bytes to be read first.
    pub fn new(inner: S, prefix: Bytes) -> Self {
        Self { inner, prefix }
    }

    /// Consumes the wrapper, returning the underlying stream and any unread prefix.
    pub fn into_parts(self) -> (S, Bytes) {
        (self.inner, self.prefix)
    }

    /// Immutable reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..take]);
            self.prefix.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ParsedHead {
    status: u16,
    headers: Vec<(String, String)>,
    trailing: Bytes,
}

async fn read_response_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<ParsedHead, Http1Error> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    loop {
        let mut header_slots = [httparse::EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut header_slots);
        match response.parse(&buf) {
            Ok(httparse::Status::Complete(head_len)) => {
                let status = response.code.ok_or(Http1Error::Parse)?;
                let mut headers = Vec::with_capacity(response.headers.len());
                for header in response.headers.iter() {
                    let value = std::str::from_utf8(header.value)
                        .map_err(|_| Http1Error::Parse)?
                        .trim()
                        .to_string();
                    headers.push((header.name.to_string(), value));
                }
                let _ = buf.split_to(head_len);
                return Ok(ParsedHead {
                    status,
                    headers,
                    trailing: buf.freeze(),
                });
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() >= MAX_HEADER_BYTES {
                    return Err(Http1Error::HeaderTooLarge);
                }
            }
            Err(_) => return Err(Http1Error::Parse),
        }

        let remaining = MAX_HEADER_BYTES - buf.len();
        let cap = remaining.min(tmp.len());
        let read = stream.read(&mut tmp[..cap]).await?;
        if read == 0 {
            return Err(Http1Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading HTTP/1.1 response headers",
            )));
        }
        buf.extend_from_slice(&tmp[..read]);
    }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Sends an HTTP/1.1 Upgrade request and returns the raw upgraded stream plus
/// any prefetched trailing bytes and parsed response headers.
pub async fn http1_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    method: &str,
    path: &str,
    host: &str,
    upgrade_token: &str,
    extra_headers: &[(&str, &str)],
) -> Result<(PrefixedStream<S>, Vec<(String, String)>), Http1Error> {
    let mut req = String::with_capacity(256);
    req.push_str(method);
    req.push(' ');
    req.push_str(path);
    req.push_str(" HTTP/1.1\r\nHost: ");
    req.push_str(host);
    req.push_str("\r\nUpgrade: ");
    req.push_str(upgrade_token);
    req.push_str("\r\nConnection: upgrade\r\n");
    for (name, value) in extra_headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let head = read_response_head(&mut stream).await?;
    if head.status != 101 {
        return Err(Http1Error::UnexpectedStatus(head.status));
    }
    let upgrade = find_header(&head.headers, "upgrade").ok_or(Http1Error::InvalidUpgrade)?;
    if !upgrade.eq_ignore_ascii_case(upgrade_token) {
        return Err(Http1Error::InvalidUpgrade);
    }

    Ok((PrefixedStream::new(stream, head.trailing), head.headers))
}

/// Executes a bounded HTTP/1.1 `GET` request over `stream` and returns
/// `(status_code, body_bytes)`.
pub async fn http1_get<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
    max_body: usize,
) -> Result<(u16, Vec<u8>), Http1Error> {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let head = read_response_head(stream).await?;
    read_response_body(stream, head, max_body).await
}

/// Executes a bounded HTTP/1.1 `POST` request over `stream` and returns
/// `(status_code, body_bytes)`.
pub async fn http1_post<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    max_body: usize,
) -> Result<(u16, Vec<u8>), Http1Error> {
    let mut req = String::with_capacity(256);
    req.push_str("POST ");
    req.push_str(path);
    req.push_str(" HTTP/1.1\r\nHost: ");
    req.push_str(host);
    req.push_str("\r\nContent-Type: ");
    req.push_str(content_type);
    req.push_str("\r\nContent-Length: ");
    req.push_str(&body.len().to_string());
    req.push_str("\r\n");
    for (name, value) in extra_headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");

    stream.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let head = read_response_head(stream).await?;
    read_response_body(stream, head, max_body).await
}

async fn read_response_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: ParsedHead,
    max_body: usize,
) -> Result<(u16, Vec<u8>), Http1Error> {
    let is_chunked = find_header(&head.headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    if is_chunked {
        let body = read_chunked_body(stream, head.trailing, max_body).await?;
        return Ok((head.status, body));
    }

    if let Some(cl_text) = find_header(&head.headers, "content-length") {
        let content_len: usize = cl_text.parse().map_err(|_| Http1Error::Parse)?;
        if content_len > max_body {
            return Err(Http1Error::BodyTooLarge);
        }
        let mut body = Vec::with_capacity(content_len);
        let take = head.trailing.len().min(content_len);
        body.extend_from_slice(&head.trailing[..take]);
        if body.len() < content_len {
            let start = body.len();
            body.resize(content_len, 0);
            stream.read_exact(&mut body[start..]).await?;
        }
        return Ok((head.status, body));
    }

    let mut body = Vec::new();
    if head.trailing.len() > max_body {
        return Err(Http1Error::BodyTooLarge);
    }
    body.extend_from_slice(&head.trailing);
    let mut tmp = [0u8; 4096];
    loop {
        let read = stream.read(&mut tmp).await?;
        if read == 0 {
            break;
        }
        if body.len().saturating_add(read) > max_body {
            return Err(Http1Error::BodyTooLarge);
        }
        body.extend_from_slice(&tmp[..read]);
    }
    Ok((head.status, body))
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    trailing: Bytes,
    max_body: usize,
) -> Result<Vec<u8>, Http1Error> {
    let mut reader = PrefixedStream::new(stream, trailing);
    let mut out = Vec::new();
    loop {
        let line = read_crlf_line(&mut reader, 128).await?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| Http1Error::InvalidChunked)?;
        if size == 0 {
            // Drain trailing headers until empty line.
            loop {
                let trailer = read_crlf_line(&mut reader, 1024).await?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(size) > max_body {
            return Err(Http1Error::BodyTooLarge);
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader.read_exact(&mut out[start..]).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(Http1Error::InvalidChunked);
        }
    }
}

async fn read_crlf_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_len: usize,
) -> Result<String, Http1Error> {
    let mut line = Vec::with_capacity(32);
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        line.push(byte[0]);
        if line.len() >= 2 && line[line.len() - 2] == b'\r' && line[line.len() - 1] == b'\n' {
            line.truncate(line.len() - 2);
            return String::from_utf8(line).map_err(|_| Http1Error::InvalidChunked);
        }
        if line.len() > max_len {
            return Err(Http1Error::InvalidChunked);
        }
    }
}
