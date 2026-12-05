//! Logical AnyTLS multiplexed stream (`AsyncRead + AsyncWrite + Unpin + Send`).

use super::{SessionCore, WriteCommand};
use crate::wire::{encode_frame, Command, MAX_FRAME_DATA_LEN, MAX_PSH_CHUNK_LEN};
use bytes::{Buf, Bytes};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, OwnedSemaphorePermit};

pub(crate) struct StreamShared {
    closed: AtomicBool,
    remote_closed: AtomicBool,
    reported: AtomicBool,
    error: Mutex<Option<io::Error>>,
}

impl StreamShared {
    pub(crate) fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            remote_closed: AtomicBool::new(false),
            reported: AtomicBool::new(false),
            error: Mutex::new(None),
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn mark_remote_closed(&self) {
        self.remote_closed.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn mark_local_closed_no_fin(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn set_error_if_empty(&self, err: io::Error) {
        let mut slot = self.error.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(err);
        }
    }

    pub(crate) fn error_clone(&self) -> Option<io::Error> {
        let slot = self.error.lock().unwrap_or_else(|e| e.into_inner());
        slot.as_ref()
            .map(|e| io::Error::new(e.kind(), e.to_string()))
    }
}

pub(crate) struct StreamEntry {
    pub(crate) tx: mpsc::Sender<Bytes>,
    pub(crate) shared: Arc<StreamShared>,
}

type PermitFuture =
    Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, tokio::sync::AcquireError>> + Send>>;

pub struct SessionStream {
    sid: u32,
    session: Arc<SessionCore>,
    shared: Arc<StreamShared>,
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    cached_permit: Option<OwnedSemaphorePermit>,
    permit_wait: Option<PermitFuture>,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl SessionStream {
    pub(crate) fn new(
        sid: u32,
        session: Arc<SessionCore>,
        shared: Arc<StreamShared>,
        rx: mpsc::Receiver<Bytes>,
    ) -> Self {
        Self {
            sid,
            session,
            shared,
            rx,
            read_buf: Bytes::new(),
            cached_permit: None,
            permit_wait: None,
            on_drop: None,
        }
    }

    pub fn id(&self) -> u32 {
        self.sid
    }

    pub fn set_on_drop<F>(&mut self, hook: F)
    where
        F: FnOnce() + Send + 'static,
    {
        self.on_drop = Some(Box::new(hook));
    }

    /// Server-side v2 handshake acknowledgement (`cmdSYNACK(sid, "")`), idempotent (`reportOnce`).
    pub fn handshake_success(&self) {
        if self.shared.reported.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.session.peer_version() >= 2 {
            self.session
                .enqueue_control_frame(Command::SynAck, self.sid, &[]);
        }
    }

    /// Server-side v2 handshake error acknowledgement (`cmdSYNACK(sid, err)`), idempotent (`reportOnce`).
    pub fn handshake_failure(&self, err: &str) {
        if self.shared.reported.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.session.peer_version() >= 2 {
            let bytes = err.as_bytes();
            let len = bytes.len().min(MAX_FRAME_DATA_LEN);
            self.session
                .enqueue_control_frame(Command::SynAck, self.sid, &bytes[..len]);
        }
    }

    /// Local stream close: sends `cmdFIN(sid)` once unless peer already sent `cmdFIN` or session is closed.
    pub fn close_local(&self) {
        if self.shared.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.session.remove_stream(self.sid);
        if !self.shared.remote_closed.load(Ordering::Acquire) && !self.session.is_closed() {
            self.session
                .enqueue_control_frame(Command::Fin, self.sid, &[]);
        }
    }

    pub fn is_closed(&self) -> bool {
        self.shared.is_closed() || self.session.is_closed()
    }

    /// Polls for write capacity before encoding an atomic datagram frame.
    pub(crate) fn poll_write_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = self.shared.error_clone() {
            return Poll::Ready(Err(err));
        }
        if self.shared.is_closed() || self.session.is_closed() {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if self.cached_permit.is_some() {
            return Poll::Ready(Ok(()));
        }
        if let Ok(permit) = self.session.data_permits.clone().try_acquire_owned() {
            self.cached_permit = Some(permit);
            return Poll::Ready(Ok(()));
        }
        let fut = self.permit_wait.get_or_insert_with(|| {
            let permits = self.session.data_permits.clone();
            Box::pin(async move { permits.acquire_owned().await })
        });
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.permit_wait = None;
                self.cached_permit = Some(permit);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.permit_wait = None;
                let err = self
                    .shared
                    .error_clone()
                    .unwrap_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe));
                Poll::Ready(Err(err))
            }
        }
    }

    /// Submits a whole payload (such as a UoT datagram) as one or more `cmdPSH` frames.
    /// Caller should poll [`Self::poll_write_ready`] first for backpressure.
    pub(crate) fn send_psh_now(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(err) = self.shared.error_clone() {
            return Err(err);
        }
        if self.shared.is_closed() || self.session.is_closed() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        if data.is_empty() {
            return Ok(());
        }
        let mut first_permit = self.cached_permit.take();
        for chunk in data.chunks(MAX_FRAME_DATA_LEN) {
            let permit = match first_permit.take() {
                Some(p) => p,
                None => self
                    .session
                    .data_permits
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?,
            };
            let frame = encode_frame(Command::Psh, self.sid, chunk)?;
            self.session
                .write_tx
                .try_send(WriteCommand::Data {
                    frame,
                    _permit: permit,
                })
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        }
        Ok(())
    }
}

impl AsyncRead for SessionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf[..n]);
            this.read_buf.advance(n);
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        this.read_buf = chunk.slice(n..);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => {
                    if let Some(err) = this.shared.error_clone() {
                        return Poll::Ready(Err(err));
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(err) = this.shared.error_clone() {
            return Poll::Ready(Err(err));
        }
        if this.shared.is_closed() || this.session.is_closed() {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        match this.poll_write_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }

        let permit = this
            .cached_permit
            .take()
            .expect("poll_write_ready populates cached_permit");
        let chunk_len = buf.len().min(MAX_PSH_CHUNK_LEN);
        let frame = match encode_frame(Command::Psh, this.sid, &buf[..chunk_len]) {
            Ok(frame) => frame,
            Err(err) => return Poll::Ready(Err(err)),
        };

        if this
            .session
            .write_tx
            .try_send(WriteCommand::Data {
                frame,
                _permit: permit,
            })
            .is_err()
        {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = self.shared.error_clone() {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close_local();
        Poll::Ready(Ok(()))
    }
}

impl Drop for SessionStream {
    fn drop(&mut self) {
        self.close_local();
        if let Some(hook) = self.on_drop.take() {
            hook();
        }
    }
}
