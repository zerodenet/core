use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use http::header::{HeaderName, HeaderValue, AUTHORIZATION};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::http::Request;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use zero_config::{ControlConnectEndpoint, ControlConnectScheme, ControlConnectTlsConfig};

use super::dial::{resolve_server_name, ControlLinkDialer, ControlLinkStream};
use super::transport::{
    ControlConnectMetadata, ControlLinkConnection, ControlLinkFrame, ControlLinkFuture,
    ControlLinkReader, ControlLinkTransport, ControlLinkWriter,
};

enum WsStream {
    Plain(Box<dyn ControlLinkStream>),
    Tls(Box<tokio_rustls::client::TlsStream<Box<dyn ControlLinkStream>>>),
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// WebSocket (`ws://` / `wss://`) reverse control-link transport.
#[derive(Debug, Default)]
pub struct WsControlLinkTransport;

impl ControlLinkTransport for WsControlLinkTransport {
    fn supports(&self, scheme: ControlConnectScheme) -> bool {
        matches!(scheme, ControlConnectScheme::Ws | ControlConnectScheme::Wss)
    }

    fn connect<'a>(
        &'a self,
        endpoint: &'a ControlConnectEndpoint,
        metadata: &'a ControlConnectMetadata,
        detour: Option<&'a str>,
        tls: Option<&'a ControlConnectTlsConfig>,
        tls_client: Option<Arc<rustls::ClientConfig>>,
        dialer: &'a Arc<dyn ControlLinkDialer>,
    ) -> ControlLinkFuture<'a, ControlLinkConnection> {
        Box::pin(async move {
            let raw = dialer
                .connect(
                    endpoint.host.clone(),
                    endpoint.port,
                    detour.map(str::to_owned),
                )
                .await?;

            let stream = if endpoint.scheme.is_tls() {
                let tls_config = tls_client.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "missing TLS client config for wss:// endpoint",
                    )
                })?;
                let server_name = resolve_server_name(&endpoint.host, tls)?;
                let tls_stream = TlsConnector::from(tls_config)
                    .connect(server_name, raw)
                    .await
                    .map_err(|error| {
                        io::Error::new(error.kind(), format!("wss TLS handshake failed: {error}"))
                    })?;
                WsStream::Tls(Box::new(tls_stream))
            } else {
                WsStream::Plain(raw)
            };

            let request = build_upgrade_request(endpoint, metadata)?;
            let (ws_stream, _response) = tokio_tungstenite::client_async(request, stream)
                .await
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("websocket upgrade failed: {error}"),
                    )
                })?;

            let (sink, reader) = ws_stream.split();
            Ok(ControlLinkConnection {
                writer: Box::new(WsWriter { sink }),
                reader: Box::new(WsReader { stream: reader }),
                transport_keepalive: false,
            })
        })
    }
}

fn build_upgrade_request(
    endpoint: &ControlConnectEndpoint,
    metadata: &ControlConnectMetadata,
) -> io::Result<Request<()>> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(&endpoint.raw_url)
        .header("Host", endpoint.authority())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", generate_key())
        .header(zero_api::API_ID_HTTP_HEADER, zero_api::API_ID)
        .header(zero_api::VERSION_HTTP_HEADER, zero_api::KERNEL_VERSION)
        .header(
            zero_api::CORE_INSTANCE_ID_HTTP_HEADER,
            &metadata.core_instance_id,
        );

    if let Some(token) = &metadata.bearer_token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(source_id) = &metadata.source_id {
        builder = builder.header(zero_api::SOURCE_ID_HTTP_HEADER, source_id);
    }

    let mut request = builder.body(()).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("build websocket upgrade request: {error}"),
        )
    })?;

    for (name, value) in &metadata.extra_headers {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid control-link header name `{name}`: {error}"),
            )
        })?;
        let header_value = HeaderValue::from_str(value).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid control-link header value for `{name}`: {error}"),
            )
        })?;
        request.headers_mut().insert(header_name, header_value);
    }

    Ok(request)
}

struct WsWriter {
    sink: SplitSink<WebSocketStream<WsStream>, Message>,
}

impl ControlLinkWriter for WsWriter {
    fn send_text<'a>(&'a mut self, payload: String) -> ControlLinkFuture<'a, ()> {
        Box::pin(async move {
            self.sink
                .send(Message::Text(payload))
                .await
                .map_err(ws_io_error)
        })
    }

    fn send_ping<'a>(&'a mut self, payload: Vec<u8>) -> ControlLinkFuture<'a, ()> {
        Box::pin(async move {
            self.sink
                .send(Message::Ping(payload))
                .await
                .map_err(ws_io_error)
        })
    }

    fn send_pong<'a>(&'a mut self, payload: Vec<u8>) -> ControlLinkFuture<'a, ()> {
        Box::pin(async move {
            self.sink
                .send(Message::Pong(payload))
                .await
                .map_err(ws_io_error)
        })
    }

    fn close<'a>(&'a mut self) -> ControlLinkFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.sink.send(Message::Close(None)).await;
            self.sink.close().await.map_err(ws_io_error)
        })
    }
}

struct WsReader {
    stream: SplitStream<WebSocketStream<WsStream>>,
}

impl ControlLinkReader for WsReader {
    fn next_frame<'a>(&'a mut self) -> ControlLinkFuture<'a, ControlLinkFrame> {
        Box::pin(async move {
            loop {
                match self.stream.next().await {
                    Some(Ok(Message::Text(text))) => return Ok(ControlLinkFrame::Text(text)),
                    Some(Ok(Message::Binary(bytes))) => {
                        let text = String::from_utf8(bytes).map_err(|error| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("non-UTF-8 binary control frame: {error}"),
                            )
                        })?;
                        return Ok(ControlLinkFrame::Text(text));
                    }
                    Some(Ok(Message::Ping(payload))) => return Ok(ControlLinkFrame::Ping(payload)),
                    Some(Ok(Message::Pong(payload))) => return Ok(ControlLinkFrame::Pong(payload)),
                    Some(Ok(Message::Close(_))) | None => return Ok(ControlLinkFrame::Closed),
                    Some(Ok(Message::Frame(_))) => continue,
                    Some(Err(error)) => return Err(ws_io_error(error)),
                }
            }
        })
    }
}

fn ws_io_error(error: tokio_tungstenite::tungstenite::Error) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, error.to_string())
}
