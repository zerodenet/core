//! Evidence at the original H2 codec/transport boundary, before TLS or h2 can
//! turn a control frame into opaque bytes or the typed I/O cause into text.
use super::driver::rejected_h2_return;
use super::*;
use crate::split_http::managed_h2::IoOperation;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) struct ReturnIo {
    wire: TcpRelayStream,
    state: PacketMetadataWeak<State>,
    tail: Tail,
}

// An epoch begins only after the real lower transport flushes successfully.
// The h2 writer flushes the carrier after the entire encoded frame queue, so
// the next byte starts a frame. Before the first flush, even the preface is
// unproven. Retain at most one small control frame; never retain DATA/HEADERS.
#[derive(Default)]
enum Tail {
    #[default]
    Unproven,
    Control {
        frame: [u8; 17],
        used: usize,
        goaway: bool,
        wrote_control: bool,
        started_returning: bool,
    },
}

impl Tail {
    fn flushed(&mut self) {
        *self = Self::Control {
            frame: [0; 17],
            used: 0,
            goaway: false,
            wrote_control: false,
            started_returning: false,
        };
    }

    fn accepted(&mut self, mut bytes: &[u8], returning: bool) {
        const HEADER: usize = 9;
        while !bytes.is_empty() {
            let Self::Control {
                frame,
                used,
                goaway,
                wrote_control,
                started_returning,
            } = self
            else {
                return;
            };
            if *used < HEADER {
                if *used == 0 {
                    *started_returning = returning;
                }
                take(&mut bytes, frame, used, HEADER);
                if *used != HEADER {
                    return;
                }
            }
            let header = &frame[..HEADER];
            let closing = header == [0, 0, 8, 7, 0, 0, 0, 0, 0];
            let cancel = header.starts_with(&[0, 0, 4, 3, 0])
                && header[5] < 128
                && header[5..] != [0, 0, 0, 0];
            if (!closing && !cancel) || (closing && (!*started_returning || *goaway)) {
                *self = Self::Unproven;
                return;
            }
            let end = if closing { 17 } else { 13 };
            take(&mut bytes, frame, used, end);
            if *used != end {
                return;
            }
            // NO_ERROR GOAWAY and CANCEL RST_STREAM only. Nonzero GOAWAY
            // reasons or other resets are not evidence of an ordinary return.
            if frame[end - 4..end] != [0, 0, 0, if closing { 0 } else { 8 }] {
                *self = Self::Unproven;
                return;
            }
            *goaway |= closing;
            *wrote_control = true;
            *used = 0;
        }
    }

    fn closing_only(&self) -> bool {
        matches!(
            self,
            Self::Control {
                used: 0,
                goaway: true,
                ..
            }
        )
    }

    fn empty_after_flush(&self) -> bool {
        matches!(
            self,
            Self::Control {
                used: 0,
                goaway: false,
                wrote_control: false,
                ..
            }
        )
    }
}

fn take(bytes: &mut &[u8], frame: &mut [u8; 17], used: &mut usize, end: usize) {
    let n = bytes.len().min(end - *used);
    frame[*used..*used + n].copy_from_slice(&bytes[..n]);
    *used += n;
    *bytes = &bytes[n..];
}

impl ReturnIo {
    pub(super) fn new(wire: TcpRelayStream, state: &PacketMetadataArc<State>) -> Self {
        Self {
            wire,
            state: PacketMetadataArc::downgrade(state),
            tail: Tail::default(),
        }
    }

    fn returning_without_work(&self) -> bool {
        self.state.upgrade().is_some_and(|state| {
            state.returning.load(Ordering::Acquire) && !state.runtime.has_logical_work()
        })
    }

    fn observe<T>(&self, operation: IoOperation, result: &Poll<io::Result<T>>) {
        let Poll::Ready(Err(error)) = result else {
            return;
        };
        if let Some(state) = self.state.upgrade() {
            let control_only = match operation {
                IoOperation::Shutdown => self.tail.empty_after_flush(),
                IoOperation::Flush => self.tail.closing_only(),
                _ => false,
            };
            let rejected = control_only
                && state.returning.load(Ordering::Acquire)
                && !state.runtime.has_logical_work()
                && rejected_h2_return(&state.runtime, operation, error);
            state
                .retired_h2_close_rejected
                .store(rejected, Ordering::Release);
        }
    }
}

impl AsyncRead for ReturnIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.wire).poll_read(cx, buf);
        self.observe(IoOperation::Read, &result);
        result
    }
}

impl AsyncWrite for ReturnIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.wire).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = result {
            let returning = self.returning_without_work();
            self.tail.accepted(&bytes[..n], returning);
        }
        self.observe(IoOperation::Write, &result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.wire.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.wire).poll_write_vectored(cx, buffers);
        if let Poll::Ready(Ok(mut remaining)) = result {
            let returning = self.returning_without_work();
            for buffer in buffers {
                if remaining == 0 {
                    break;
                }
                let n = remaining.min(buffer.len());
                self.tail.accepted(&buffer[..n], returning);
                remaining -= n;
            }
        }
        self.observe(IoOperation::WriteVectored, &result);
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.wire).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.tail.flushed();
        }
        self.observe(IoOperation::Flush, &result);
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.wire).poll_shutdown(cx);
        self.observe(IoOperation::Shutdown, &result);
        result
    }
}

#[cfg(test)]
#[path = "../../../../../tests/split_http/h2_return_tail.rs"]
mod tests;
