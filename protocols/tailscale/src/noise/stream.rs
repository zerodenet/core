//! Async Noise transport stream framing (`AsyncRead + AsyncWrite + Unpin`).
//!
//! Each transport frame has layout `[0x04][len u16 BE][ciphertext || tag]` with
//! `3 + len <= 4096` (max plaintext 4077 bytes). Zero-length records are legal.
//! Any decrypt failure or partial write failure marks the stream dead.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::handshake::NoiseCipherState;
use super::{HEADER_LEN, MAX_FRAME_LEN, MAX_PLAINTEXT_LEN, MSG_TRANSPORT};

const TAG_LEN: usize = 16;

fn dead_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "noise stream closed after protocol or I/O failure",
    )
}

/// Encrypted byte stream over ts2021 Noise transport records (`type = 0x04`).
pub struct NoiseStream<S> {
    inner: S,
    cipher: NoiseCipherState,
    dead: bool,
    read_plain: Vec<u8>,
    read_plain_pos: usize,
    read_wire: Vec<u8>,
    read_wire_pos: usize,
    read_wire_target: Option<usize>,
    write_wire: Vec<u8>,
    write_wire_pos: usize,
}

impl<S> NoiseStream<S> {
    /// Wraps an already-upgraded stream with completed Noise transport cipher state.
    pub fn new(inner: S, cipher: NoiseCipherState) -> Self {
        Self {
            inner,
            cipher,
            dead: false,
            read_plain: Vec::new(),
            read_plain_pos: 0,
            read_wire: Vec::with_capacity(MAX_FRAME_LEN),
            read_wire_pos: 0,
            read_wire_target: None,
            write_wire: Vec::with_capacity(MAX_FRAME_LEN),
            write_wire_pos: 0,
        }
    }

    /// Returns true once a decrypt failure or write error has poisoned the stream.
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Exposes the underlying Noise cipher state (counters).
    pub fn cipher(&self) -> &NoiseCipherState {
        &self.cipher
    }

    /// Immutable reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Consumes the wrapper and returns the underlying stream.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Prepends already-decrypted bytes ahead of any unread plaintext buffer.
    pub(crate) fn prepend_read_plaintext(&mut self, prefix: &[u8]) {
        if prefix.is_empty() {
            return;
        }
        let remaining = &self.read_plain[self.read_plain_pos..];
        let mut merged = Vec::with_capacity(prefix.len() + remaining.len());
        merged.extend_from_slice(prefix);
        merged.extend_from_slice(remaining);
        self.read_plain = merged;
        self.read_plain_pos = 0;
    }

    fn encode_record(&mut self, plaintext: &[u8]) -> io::Result<()> {
        debug_assert!(plaintext.len() <= MAX_PLAINTEXT_LEN);
        let payload_len = plaintext.len() + TAG_LEN;
        let frame_len = HEADER_LEN + payload_len;
        self.write_wire.resize(frame_len, 0);
        self.write_wire[0] = MSG_TRANSPORT;
        self.write_wire[1..3].copy_from_slice(&(payload_len as u16).to_be_bytes());
        self.write_wire_pos = 0;
        if let Err(err) = self
            .cipher
            .encrypt_record(plaintext, &mut self.write_wire[HEADER_LEN..frame_len])
        {
            self.write_wire.clear();
            self.dead = true;
            return Err(io::Error::new(io::ErrorKind::InvalidData, err));
        }
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> NoiseStream<S> {
    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_wire_pos < self.write_wire.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_wire[self.write_wire_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    self.dead = true;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(0)) => {
                    self.dead = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying stream wrote zero bytes during noise frame flush",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.write_wire_pos += written;
                }
            }
        }
        self.write_wire.clear();
        self.write_wire_pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Sends a valid zero-length Noise transport record and flushes it.
    pub async fn write_empty_record(&mut self) -> io::Result<()> {
        poll_fn(|cx| {
            if self.dead {
                return Poll::Ready(Err(dead_error()));
            }
            self.poll_flush_write_buf(cx)
        })
        .await?;

        self.encode_record(&[])?;

        poll_fn(|cx| {
            if self.dead {
                return Poll::Ready(Err(dead_error()));
            }
            match self.poll_flush_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(err)) => {
                    self.dead = true;
                    Poll::Ready(Err(err))
                }
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            }
        })
        .await
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.dead {
            return Poll::Ready(Err(dead_error()));
        }

        if this.read_plain_pos < this.read_plain.len() {
            let available = this.read_plain.len() - this.read_plain_pos;
            let take = available.min(buf.remaining());
            buf.put_slice(&this.read_plain[this.read_plain_pos..this.read_plain_pos + take]);
            this.read_plain_pos += take;
            if this.read_plain_pos == this.read_plain.len() {
                this.read_plain.clear();
                this.read_plain_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if this.read_wire_target.is_none() {
                if this.read_wire.len() < HEADER_LEN {
                    this.read_wire.resize(HEADER_LEN, 0);
                }
                while this.read_wire_pos < HEADER_LEN {
                    let pos = this.read_wire_pos;
                    let mut rb = ReadBuf::new(&mut this.read_wire[pos..HEADER_LEN]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            this.dead = true;
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                if this.read_wire_pos == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                this.dead = true;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated noise transport header",
                                )));
                            }
                            this.read_wire_pos += n;
                        }
                    }
                }

                let msg_type = this.read_wire[0];
                let payload_len =
                    u16::from_be_bytes([this.read_wire[1], this.read_wire[2]]) as usize;
                if msg_type != MSG_TRANSPORT {
                    this.dead = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected noise transport frame type 0x{msg_type:02x}"),
                    )));
                }
                let frame_len = HEADER_LEN + payload_len;
                if payload_len < TAG_LEN || frame_len > MAX_FRAME_LEN {
                    this.dead = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid noise transport frame length {frame_len}"),
                    )));
                }
                this.read_wire.resize(frame_len, 0);
                this.read_wire_target = Some(frame_len);
            }

            let target = this.read_wire_target.expect("target initialized above");
            while this.read_wire_pos < target {
                let pos = this.read_wire_pos;
                let mut rb = ReadBuf::new(&mut this.read_wire[pos..target]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        this.dead = true;
                        return Poll::Ready(Err(err));
                    }
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            this.dead = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated noise transport body",
                            )));
                        }
                        this.read_wire_pos += n;
                    }
                }
            }

            this.read_wire_pos = 0;
            this.read_wire_target = None;

            let plain_len = match this
                .cipher
                .decrypt_record_in_place(&mut this.read_wire[HEADER_LEN..target])
            {
                Ok(len) => len,
                Err(err) => {
                    this.dead = true;
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                }
            };

            if plain_len == 0 {
                continue;
            }

            let plaintext = &this.read_wire[HEADER_LEN..HEADER_LEN + plain_len];
            let take = plain_len.min(buf.remaining());
            buf.put_slice(&plaintext[..take]);
            if take < plain_len {
                this.read_plain.clear();
                this.read_plain.extend_from_slice(&plaintext[take..]);
                this.read_plain_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.dead {
            return Poll::Ready(Err(dead_error()));
        }

        match this.poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_PLAINTEXT_LEN);
        if let Err(err) = this.encode_record(&buf[..chunk_len]) {
            return Poll::Ready(Err(err));
        }

        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.dead {
            return Poll::Ready(Err(dead_error()));
        }
        match this.poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                this.dead = true;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.dead {
            return Poll::Ready(Err(dead_error()));
        }
        match this.poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
