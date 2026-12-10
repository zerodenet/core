//! Bidirectional gRPC transport (`grpc://` / `grpcs://`) for
//! `zero_connector::control_link`.
//!
//! Dials through the injected [`ControlLinkDialer`] (preserving TUN underlay
//! egress isolation and optional `detour` routing) and wraps the connection in
//! `tokio_rustls` when TLS/mTLS is enabled.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::{AsciiMetadataKey, MetadataValue};
use tonic::transport::{Endpoint, Uri};
use tonic::{Request, Streaming};
use tower::service_fn;
use zero_config::{ControlConnectEndpoint, ControlConnectScheme, ControlConnectTlsConfig};
use zero_connector::control_link::{
    resolve_server_name, ControlConnectMetadata, ControlLinkConnection, ControlLinkDialer,
    ControlLinkFrame, ControlLinkReader, ControlLinkStream, ControlLinkTransport,
    ControlLinkWriter,
};

use crate::pb::reverse_control_client::ReverseControlClient;
use crate::pb::ControlEnvelope;

const GRPC_OUTBOUND_BUFFER: usize = 64;

enum GrpcStream {
    Plain(Box<dyn ControlLinkStream>),
    Tls(Box<tokio_rustls::client::TlsStream<Box<dyn ControlLinkStream>>>),
}

impl AsyncRead for GrpcStream {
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

impl AsyncWrite for GrpcStream {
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

/// Outbound gRPC bidirectional-stream transport (`grpc://` / `grpcs://`) for
/// `api.control.connect`.
#[derive(Debug, Default)]
pub struct GrpcControlLinkTransport;

impl ControlLinkTransport for GrpcControlLinkTransport {
    fn supports(&self, scheme: ControlConnectScheme) -> bool {
        matches!(
            scheme,
            ControlConnectScheme::Grpc | ControlConnectScheme::Grpcs
        )
    }

    fn connect<'a>(
        &'a self,
        endpoint: &'a ControlConnectEndpoint,
        metadata: &'a ControlConnectMetadata,
        detour: Option<&'a str>,
        tls: Option<&'a ControlConnectTlsConfig>,
        tls_client: Option<Arc<rustls::ClientConfig>>,
        dialer: &'a Arc<dyn ControlLinkDialer>,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<ControlLinkConnection>> + Send + 'a>>
    {
        Box::pin(async move {
            let http_scheme = if endpoint.scheme.is_tls() {
                "https"
            } else {
                "http"
            };
            let endpoint_uri = format!("{http_scheme}://{}", endpoint.authority());

            let server_name = if endpoint.scheme.is_tls() {
                Some(resolve_server_name(&endpoint.host, tls)?)
            } else {
                None
            };
            if endpoint.scheme.is_tls() && tls_client.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing TLS client config for grpcs:// endpoint",
                ));
            }

            let host = endpoint.host.clone();
            let port = endpoint.port;
            let detour = detour.map(str::to_owned);
            let dialer = dialer.clone();
            let is_tls = endpoint.scheme.is_tls();

            let channel = Endpoint::from_shared(endpoint_uri)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?
                .http2_keep_alive_interval(metadata.heartbeat_interval)
                .keep_alive_timeout(metadata.heartbeat_timeout)
                .keep_alive_while_idle(true)
                .connect_with_connector(service_fn(move |_: Uri| {
                    let dialer = dialer.clone();
                    let host = host.clone();
                    let detour = detour.clone();
                    let tls_client = tls_client.clone();
                    let server_name = server_name.clone();
                    async move {
                        let raw = dialer.connect(host, port, detour).await?;
                        let stream = if is_tls {
                            let tls_cfg = tls_client.ok_or_else(|| {
                                io::Error::new(io::ErrorKind::InvalidInput, "missing TLS config")
                            })?;
                            let name = server_name.ok_or_else(|| {
                                io::Error::new(io::ErrorKind::InvalidInput, "missing server name")
                            })?;
                            let tls_stream = TlsConnector::from(tls_cfg)
                                .connect(name, raw)
                                .await
                                .map_err(|error| {
                                io::Error::new(
                                    error.kind(),
                                    format!("grpcs TLS handshake failed: {error}"),
                                )
                            })?;
                            GrpcStream::Tls(Box::new(tls_stream))
                        } else {
                            GrpcStream::Plain(raw)
                        };
                        Ok::<_, io::Error>(TokioIo::new(stream))
                    }
                }))
                .await
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("gRPC control-link connect failed: {error}"),
                    )
                })?;

            let mut client = ReverseControlClient::new(channel);
            let (out_tx, out_rx) = mpsc::channel::<ControlEnvelope>(GRPC_OUTBOUND_BUFFER);
            let mut request = Request::new(ReceiverStream::new(out_rx));
            apply_metadata(&mut request, metadata)?;

            let response = client.session(request).await.map_err(|status| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("gRPC ReverseControl.Session failed: {status}"),
                )
            })?;

            Ok(ControlLinkConnection {
                writer: Box::new(GrpcWriter { tx: Some(out_tx) }),
                reader: Box::new(GrpcReader {
                    stream: response.into_inner(),
                }),
                transport_keepalive: true,
            })
        })
    }
}

fn apply_metadata<T>(
    request: &mut Request<T>,
    metadata: &ControlConnectMetadata,
) -> io::Result<()> {
    let headers = request.metadata_mut();
    insert_ascii(headers, zero_api::API_ID_GRPC_METADATA, zero_api::API_ID)?;
    insert_ascii(
        headers,
        zero_api::VERSION_GRPC_METADATA,
        zero_api::KERNEL_VERSION,
    )?;
    insert_ascii(
        headers,
        zero_api::CORE_INSTANCE_ID_GRPC_METADATA,
        &metadata.core_instance_id,
    )?;
    if let Some(token) = &metadata.bearer_token {
        insert_ascii(headers, "authorization", &format!("Bearer {token}"))?;
    }
    if let Some(source_id) = &metadata.source_id {
        insert_ascii(headers, zero_api::SOURCE_ID_GRPC_METADATA, source_id)?;
    }
    for (name, value) in &metadata.extra_headers {
        let lower = name.trim().to_ascii_lowercase();
        insert_ascii(headers, &lower, value)?;
    }
    Ok(())
}

fn insert_ascii(
    metadata: &mut tonic::metadata::MetadataMap,
    key: &str,
    value: &str,
) -> io::Result<()> {
    let key = AsciiMetadataKey::from_bytes(key.as_bytes()).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid gRPC metadata key `{key}`: {error}"),
        )
    })?;
    let val = MetadataValue::try_from(value).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid gRPC metadata value for `{key}`: {error}"),
        )
    })?;
    metadata.insert(key, val);
    Ok(())
}

struct GrpcWriter {
    tx: Option<mpsc::Sender<ControlEnvelope>>,
}

impl ControlLinkWriter for GrpcWriter {
    fn send_text<'a>(
        &'a mut self,
        payload: String,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let tx = self
                .tx
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "gRPC stream closed"))?;
            tx.send(ControlEnvelope {
                payload: payload.into_bytes(),
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "gRPC stream closed"))
        })
    }

    fn send_ping<'a>(
        &'a mut self,
        _payload: Vec<u8>,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn send_pong<'a>(
        &'a mut self,
        _payload: Vec<u8>,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn close<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        self.tx.take();
        Box::pin(async { Ok(()) })
    }
}

struct GrpcReader {
    stream: Streaming<ControlEnvelope>,
}

impl ControlLinkReader for GrpcReader {
    fn next_frame<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<ControlLinkFrame>> + Send + 'a>> {
        Box::pin(async move {
            match self.stream.message().await {
                Ok(Some(envelope)) => {
                    let text = String::from_utf8(envelope.payload).map_err(|error| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("non-UTF-8 gRPC control frame: {error}"),
                        )
                    })?;
                    Ok(ControlLinkFrame::Text(text))
                }
                Ok(None) => Ok(ControlLinkFrame::Closed),
                Err(status) => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("gRPC control stream error: {status}"),
                )),
            }
        })
    }
}
