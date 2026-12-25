use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;

use super::routing::AttemptObservation;
use crate::network::{EventSinkTcpDialer, EventSinkTcpStream};

pub(super) async fn fallback_connect_direct(
    dialer: &Arc<dyn EventSinkTcpDialer>,
    observation: &Option<Arc<Mutex<AttemptObservation>>>,
    host: String,
    port: u16,
    target: &str,
    detour_error: io::Error,
    deadline: tokio::time::Instant,
) -> io::Result<EventSinkConnection> {
    match tokio::time::timeout_at(deadline, dialer.connect(host, port)).await {
        Ok(Ok(stream)) => {
            if let Some(obs) = observation {
                obs.lock()
                    .expect("attempt observation")
                    .record_connected("direct".to_owned(), true);
            }
            Ok(EventSinkConnection::new(stream))
        }
        Ok(Err(direct_error)) => {
            if let Some(obs) = observation {
                obs.lock()
                    .expect("attempt observation")
                    .record_dial_failed(true);
            }
            Err(io::Error::new(
                direct_error.kind(),
                format!(
                    "direct fallback failed ({direct_error}); after detour `{target}` failed ({detour_error})"
                ),
            ))
        }
        Err(_) => {
            if let Some(obs) = observation {
                obs.lock()
                    .expect("attempt observation")
                    .record_dial_failed(true);
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "direct fallback timed out; after detour `{target}` failed ({detour_error})"
                ),
            ))
        }
    }
}

pub(super) struct EventSinkConnection {
    inner: TokioIo<Box<dyn EventSinkTcpStream>>,
}

impl EventSinkConnection {
    pub(super) fn new(stream: Box<dyn EventSinkTcpStream>) -> Self {
        Self {
            inner: TokioIo::new(stream),
        }
    }
}

impl Connection for EventSinkConnection {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl Read for EventSinkConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl Write for EventSinkConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }
}
