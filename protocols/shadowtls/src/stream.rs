//! Authenticated post-handshake ShadowTLS v3 stream (`AsyncRead + AsyncWrite`).

use crate::crypto::{HmacEngine, HMAC_SIZE, MAX_PLAIN_CHUNK};
use crate::tls_parser::{
    encode_record_header, TlsRecordHeader, CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA,
    CONTENT_TYPE_CHANGE_CIPHER_SPEC, MAX_TLS_RECORD_LEN, TLS_RECORD_HEADER_LEN,
};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const TLS_RECORD_VERSION: [u8; 2] = [0x03, 0x03];
const COMPACT_THRESHOLD: usize = 4096;

/// ShadowTLS v3 authenticated ApplicationData (`0x17`) stream.
///
/// Wraps outgoing plaintext chunks (up to `16380` bytes) with a 5-byte TLS
/// ApplicationData header and a rolling 4-byte HMAC-SHA1 tag, and verifies
/// incoming records in constant time.
pub struct ShadowTlsV3Stream<S> {
    inner: S,
    hmac_read: HmacEngine,
    hmac_write: HmacEngine,
    /// Optional decoy `hmac_sr` state retained on the client side until the
    /// first `hmac_sr_s` server record arrives, allowing trailing decoy `0x17`
    /// records (such as TLS 1.3 `NewSessionTicket`) to be verified and skipped.
    decoy_hmac: Option<HmacEngine>,
    raw_in: Vec<u8>,
    raw_pos: usize,
    plaintext_buf: Vec<u8>,
    plaintext_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    eof: bool,
}

impl<S> ShadowTlsV3Stream<S> {
    /// Creates a client-side authenticated stream after the TLS 1.3 handshake completes.
    pub fn new_client(
        inner: S,
        initial_raw_bytes: Vec<u8>,
        hmac_read: HmacEngine,
        hmac_write: HmacEngine,
        decoy_hmac: Option<HmacEngine>,
    ) -> Self {
        Self {
            inner,
            hmac_read,
            hmac_write,
            decoy_hmac,
            raw_in: initial_raw_bytes,
            raw_pos: 0,
            plaintext_buf: Vec::new(),
            plaintext_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            eof: false,
        }
    }

    /// Creates a server-side authenticated stream after the first `hmac_sr_c`
    /// client ApplicationData record has been verified and decrypted.
    pub fn new_server(
        inner: S,
        initial_plaintext: Vec<u8>,
        initial_raw_bytes: Vec<u8>,
        hmac_read: HmacEngine,
        hmac_write: HmacEngine,
    ) -> Self {
        Self {
            inner,
            hmac_read,
            hmac_write,
            decoy_hmac: None,
            raw_in: initial_raw_bytes,
            raw_pos: 0,
            plaintext_buf: initial_plaintext,
            plaintext_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            eof: false,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn compact_raw_in(&mut self) {
        if self.raw_pos == self.raw_in.len() {
            self.raw_in.clear();
            self.raw_pos = 0;
        } else if self.raw_pos >= COMPACT_THRESHOLD {
            self.raw_in.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
    }

    fn drain_plaintext(&mut self, dst: &mut ReadBuf<'_>) -> bool {
        if self.plaintext_pos >= self.plaintext_buf.len() {
            return false;
        }
        let avail = &self.plaintext_buf[self.plaintext_pos..];
        let to_copy = avail.len().min(dst.remaining());
        dst.put_slice(&avail[..to_copy]);
        self.plaintext_pos += to_copy;
        if self.plaintext_pos >= self.plaintext_buf.len() {
            self.plaintext_buf.clear();
            self.plaintext_pos = 0;
        }
        true
    }

    /// Attempts to decode one complete TLS record already present in `raw_in`.
    /// Returns `Ok(Some(true))` if plaintext bytes were produced,
    /// `Ok(Some(false))` if a record was consumed and skipped (continue loop),
    /// or `Ok(None)` if more wire bytes are needed.
    fn try_decode_buffered_record(&mut self) -> io::Result<Option<bool>> {
        let avail = &self.raw_in[self.raw_pos..];
        if avail.len() < TLS_RECORD_HEADER_LEN {
            return Ok(None);
        }
        let header = TlsRecordHeader::parse(avail).expect("checked header len");
        let body_len = header.length as usize;
        if body_len > MAX_TLS_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowtls v3 record exceeds maximum TLS record size",
            ));
        }
        let total = TLS_RECORD_HEADER_LEN + body_len;
        if avail.len() < total {
            return Ok(None);
        }

        let body_start = self.raw_pos + TLS_RECORD_HEADER_LEN;
        let body_end = self.raw_pos + total;

        match header.content_type {
            CONTENT_TYPE_CHANGE_CIPHER_SPEC if self.decoy_hmac.is_some() => {
                self.raw_pos = body_end;
                self.compact_raw_in();
                Ok(Some(false))
            }
            CONTENT_TYPE_ALERT => {
                self.raw_pos = body_end;
                self.compact_raw_in();
                self.eof = true;
                Ok(Some(true))
            }
            CONTENT_TYPE_APPLICATION_DATA => {
                if body_len < HMAC_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "shadowtls v3 application record shorter than HMAC tag",
                    ));
                }
                let body = &self.raw_in[body_start..body_end];
                let (tag, payload) = body.split_at(HMAC_SIZE);

                if self.hmac_read.verify_and_advance(tag, payload) {
                    self.decoy_hmac = None;
                    let produced = !payload.is_empty();
                    if produced {
                        self.plaintext_buf.extend_from_slice(payload);
                    }
                    self.raw_pos = body_end;
                    self.compact_raw_in();
                    return Ok(Some(produced));
                }

                if let Some(decoy) = &mut self.decoy_hmac {
                    if decoy.verify_and_advance(tag, payload) {
                        self.raw_pos = body_end;
                        self.compact_raw_in();
                        return Ok(Some(false));
                    }
                }

                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadowtls v3 record HMAC verification failed",
                ))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unexpected TLS record content type 0x{:02x} in shadowtls v3 stream",
                    header.content_type
                ),
            )),
        }
    }
}

impl<S: AsyncWrite + Unpin> ShadowTlsV3Stream<S> {
    fn poll_flush_write_buf(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "zero-byte write while flushing shadowtls v3 record",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_pos += n;
                }
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowTlsV3Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.as_mut().get_mut();
        if this.drain_plaintext(buf) {
            return Poll::Ready(Ok(()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.try_decode_buffered_record() {
                Err(err) => return Poll::Ready(Err(err)),
                Ok(Some(true)) => {
                    if this.drain_plaintext(buf) || this.eof {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Ok(Some(false)) => continue,
                Ok(None) => {}
            }

            let mut tmp = [0u8; 8192];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        if this.raw_pos == this.raw_in.len() {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated shadowtls v3 record at EOF",
                        )));
                    }
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowTlsV3Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Apply backpressure until any previously framed record is written.
        match self.as_mut().poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }

        let this = self.as_mut().get_mut();
        let chunk_len = buf.len().min(MAX_PLAIN_CHUNK);
        let chunk = &buf[..chunk_len];
        let tag = this.hmac_write.sign_and_advance(chunk);
        let header = encode_record_header(
            CONTENT_TYPE_APPLICATION_DATA,
            TLS_RECORD_VERSION,
            (chunk_len + HMAC_SIZE) as u16,
        );

        this.write_buf.clear();
        this.write_pos = 0;
        this.write_buf
            .reserve(TLS_RECORD_HEADER_LEN + HMAC_SIZE + chunk_len);
        this.write_buf.extend_from_slice(&header);
        this.write_buf.extend_from_slice(&tag);
        this.write_buf.extend_from_slice(chunk);

        // Best-effort immediate write so callers do not always require an extra flush.
        match self.as_mut().poll_flush_write_buf(cx) {
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) | Poll::Pending => {}
        }

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
