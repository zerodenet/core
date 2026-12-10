//! HTTP/HTTPS CONNECT outbound component backed by `StatelessOutboundFactory`.

mod options;
pub use options::{BasicAuth, OutboundOptions};

use alloc::{boxed::Box, string::String, vec::Vec};
use std::{
    error::Error as StdError,
    fmt, io,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zero_core::Address;
use zero_platform_tokio::contract::{
    component::{BuildContext, ComponentFactory, ComponentInstance, ComponentSpec},
    context::ConnectFact,
    lifecycle::BuildError,
    network::UpstreamRejection,
    stream::{BoxStream, ConnectRequest, Connected, PeerConfirmation, StreamIo},
    ChannelError, DeliveryState, Reason, RetryClass, Stage,
};
use zero_transport::{
    runner::{
        GuardedCall, HandshakeError, NoDatagram, StatelessOutboundFactory, StreamProtocolHandshake,
    },
    TcpRelayStream,
};

use crate::{
    outbound::{build_connect_request, parse_connect_response, HttpBasicAuth, HttpConnectError},
    wire::MAX_HEAD_SIZE,
};

const READ_CHUNK_SIZE: usize = 512;

/// Preserves the structured HTTP CONNECT wire error and optional original I/O cause.
#[derive(Debug)]
pub struct OutboundHandshakeError {
    wire: HttpConnectError,
    source: Option<io::Error>,
}

impl OutboundHandshakeError {
    pub fn wire(&self) -> &HttpConnectError {
        &self.wire
    }
}

impl fmt::Display for OutboundHandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.wire.fmt(f)
    }
}

impl StdError for OutboundHandshakeError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_ref()
            .map(|source| source as &(dyn StdError + 'static))
    }
}

enum WireFailure {
    Io {
        wire: HttpConnectError,
        source: io::Error,
    },
    Protocol(HttpConnectError),
}

/// Stream wrapper preserving unread tunnel bytes that arrived in the same read
/// as the HTTP CONNECT response head.
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            if self.offset == self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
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

async fn write_request_tracked<S: AsyncWrite + Unpin>(
    io: &mut S,
    request: &[u8],
    bytes_written: &AtomicUsize,
) -> Result<(), WireFailure> {
    let mut offset = 0;
    while offset < request.len() {
        let written = io
            .write(&request[offset..])
            .await
            .map_err(|source| WireFailure::Io {
                wire: HttpConnectError::Io("failed to write HTTP CONNECT request"),
                source,
            })?;
        if written == 0 {
            return Err(WireFailure::Io {
                wire: HttpConnectError::Io("failed to write HTTP CONNECT request"),
                source: io::Error::new(
                    io::ErrorKind::WriteZero,
                    "zero-byte write while sending HTTP CONNECT request",
                ),
            });
        }
        offset += written;
        bytes_written.store(offset, Ordering::Release);
    }
    io.flush().await.map_err(|source| WireFailure::Io {
        wire: HttpConnectError::Io("failed to flush HTTP CONNECT request"),
        source,
    })
}

async fn read_response_head_buffered<S: AsyncRead + Unpin>(
    io: &mut S,
) -> Result<(Vec<u8>, Vec<u8>), WireFailure> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; READ_CHUNK_SIZE];
    loop {
        let read = io
            .read(&mut chunk)
            .await
            .map_err(|source| WireFailure::Io {
                wire: HttpConnectError::Io("failed to read HTTP CONNECT response"),
                source,
            })?;
        if read == 0 {
            return Err(WireFailure::Protocol(HttpConnectError::Protocol(
                if buffer.is_empty() {
                    "HTTP CONNECT upstream closed before response"
                } else {
                    "HTTP message head ended unexpectedly"
                },
            )));
        }
        let scan_from = buffer.len().saturating_sub(3);
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(relative) = buffer[scan_from..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let head_end = scan_from + relative + 4;
            if head_end > MAX_HEAD_SIZE {
                return Err(WireFailure::Protocol(HttpConnectError::Protocol(
                    "HTTP message head is too large",
                )));
            }
            let leftover = buffer.split_off(head_end);
            return Ok((buffer, leftover));
        }
        if buffer.len() >= MAX_HEAD_SIZE {
            return Err(WireFailure::Protocol(HttpConnectError::Protocol(
                "HTTP message head is too large",
            )));
        }
    }
}

/// Direct HTTP CONNECT handshake helper over an already-connected async stream.
pub async fn connect_stream<S>(
    mut io: S,
    target: &Address,
    port: u16,
    auth: Option<HttpBasicAuth<'_>>,
    headers: &[(String, String)],
) -> Result<BoxStream, OutboundHandshakeError>
where
    S: StreamIo + Unpin + 'static,
{
    let request = build_connect_request(target, port, auth, headers)
        .map_err(|wire| OutboundHandshakeError { wire, source: None })?;
    let written = AtomicUsize::new(0);
    write_request_tracked(&mut io, &request, &written)
        .await
        .map_err(into_handshake_error)?;
    let (head, leftover) = read_response_head_buffered(&mut io)
        .await
        .map_err(into_handshake_error)?;
    parse_connect_response(&head).map_err(|wire| OutboundHandshakeError { wire, source: None })?;
    if leftover.is_empty() {
        Ok(Box::pin(io))
    } else {
        Ok(Box::pin(PrefixedStream::new(leftover, io)))
    }
}

fn into_handshake_error(failure: WireFailure) -> OutboundHandshakeError {
    match failure {
        WireFailure::Io { wire, source } => OutboundHandshakeError {
            wire,
            source: Some(source),
        },
        WireFailure::Protocol(wire) => OutboundHandshakeError { wire, source: None },
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct HttpConnectOutboundProtocol;

impl StreamProtocolHandshake for HttpConnectOutboundProtocol {
    type Options = OutboundOptions;
    type Prepared = Vec<u8>;

    fn supports_carrier_loan(&self, _options: &OutboundOptions) -> bool {
        true
    }

    fn prepare(
        &self,
        options: &OutboundOptions,
        request: &ConnectRequest,
    ) -> Result<Vec<u8>, HandshakeError> {
        build_connect_request(
            &request.destination.address,
            request.destination.port,
            options.auth.as_ref().map(BasicAuth::as_wire),
            &options.headers,
        )
        .map_err(HandshakeError::invalid_config)
    }

    async fn handshake(
        &self,
        _options: &OutboundOptions,
        mut io: TcpRelayStream,
        request: Vec<u8>,
        call: &GuardedCall<'_>,
    ) -> Result<Connected<BoxStream>, ChannelError> {
        let facts = call.facts();
        facts.record(ConnectFact::CarrierReady);
        let bytes_written = AtomicUsize::new(0);

        let exchange = async {
            write_request_tracked(&mut io, &request, &bytes_written).await?;
            facts.record(ConnectFact::RequestSubmitted);
            facts.protocol_traffic(0, request.len() as u64);

            let (head, leftover) = read_response_head_buffered(&mut io).await?;
            facts.protocol_traffic(head.len() as u64, 0);
            parse_connect_response(&head).map_err(WireFailure::Protocol)?;
            Ok::<_, WireFailure>(leftover)
        };

        let result = match call
            .run(Stage::Handshake, DeliveryState::Unknown, exchange)
            .await
        {
            Ok(inner) => inner,
            Err(mut error) => {
                if call.context().upstream.binding().prefix.is_empty()
                    && bytes_written.load(Ordering::Acquire) == 0
                {
                    error.delivery = DeliveryState::NotSubmitted;
                }
                return Err(error);
            }
        };

        match result {
            Ok(leftover) => {
                facts.record(ConnectFact::PeerConfirmed);
                let stream: BoxStream = if leftover.is_empty() {
                    Box::pin(io)
                } else {
                    Box::pin(PrefixedStream::new(leftover, io))
                };
                Ok(Connected {
                    io: stream,
                    peer_confirmation: PeerConfirmation::Confirmed,
                })
            }
            Err(WireFailure::Io { wire, source }) => {
                let mut error = call.error(Stage::Handshake, Reason::Io, DeliveryState::Unknown);
                if call.context().upstream.binding().prefix.is_empty()
                    && bytes_written.load(Ordering::Acquire) == 0
                {
                    error.delivery = DeliveryState::NotSubmitted;
                    error.retry = RetryClass::BeforeSubmission;
                }
                Err(error.with_source(OutboundHandshakeError {
                    wire,
                    source: Some(source),
                }))
            }
            Err(WireFailure::Protocol(wire)) => {
                facts.record(ConnectFact::PeerRejected);
                let error = call.error(Stage::Handshake, Reason::Protocol, DeliveryState::Unknown);
                let is_rejection = wire.is_upstream_rejection();
                let source = OutboundHandshakeError { wire, source: None };
                if is_rejection {
                    Err(error.with_source(UpstreamRejection::new(source)))
                } else {
                    Err(error.with_source(source))
                }
            }
        }
    }
}

/// Hosted HTTP/HTTPS CONNECT outbound component factory.
pub struct OutboundFactory;

impl ComponentFactory for OutboundFactory {
    type Options = OutboundOptions;

    fn describe(&self, options: &OutboundOptions) -> ComponentSpec {
        StatelessOutboundFactory::<HttpConnectOutboundProtocol, NoDatagram>::stream_only()
            .describe(options)
    }

    fn build(
        &self,
        options: Arc<OutboundOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        StatelessOutboundFactory::<HttpConnectOutboundProtocol, NoDatagram>::stream_only()
            .build(options, context)
    }
}
