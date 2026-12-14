//! Tailscale ts2021 control-plane client over HTTP/2 inside Noise.
//!
//! Covers plain HTTP/1.1 key discovery (`GET /key?v={capver}`) and prior-knowledge
//! HTTP/2 (`h2`) requests over a [`NoiseStream`] for registration, lite map updates,
//! streaming map polls, and Noise ping probes. The HTTP/2 connection driver is
//! returned explicitly to the caller so task ownership remains with the host.

pub mod error;
pub mod map_stream;

use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CONTENT_TYPE, RETRY_AFTER};
use http::{Method, Request, StatusCode, Uri};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::http1::http1_get;
use crate::key::{MachinePublic, NodePublic};
use crate::noise::NoiseStream;
use crate::tailcfg::{KeyResponse, MapRequest, RegisterRequest, RegisterResponse};

pub use self::error::ControlError;
pub use self::map_stream::{encode_map_frame, MapPollStream};

/// Maximum response body size accepted from `GET /key?v={capver}` (64 KiB).
pub const MAX_KEY_BODY_BYTES: usize = 64 * 1024;
/// Maximum wire frame size accepted on `POST /machine/map` streams (256 MiB).
pub const MAX_MAP_WIRE_BYTES: usize = 256 * 1024 * 1024;
/// Maximum decompressed JSON size accepted on `POST /machine/map` streams (1 GiB).
pub const MAX_MAP_DECOMPRESSED_BYTES: usize = 1024 * 1024 * 1024;
/// Maximum response body size accepted from `POST /machine/register` (4 MiB).
pub const MAX_REGISTER_BODY_BYTES: usize = 4 * 1024 * 1024;

const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const TS_LB_HEADER: HeaderName = HeaderName::from_static("ts-lb");
const CONTENT_TYPE_JSON: HeaderValue = HeaderValue::from_static("application/json");

/// Normalizes an optional URL base path (e.g. `""` or `"/"` -> `""`, `"/headscale/"` -> `"/headscale"`).
fn normalize_base_path(base_path: &str) -> String {
    let trimmed = base_path.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

/// Fetches the control server's Noise static public key via `GET /key?v={capver}`.
pub async fn fetch_control_key<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    capver: u16,
) -> Result<MachinePublic, ControlError> {
    fetch_control_key_at(stream, host, "", capver).await
}

/// Fetches the control server's Noise static public key via
/// `GET {base_path}/key?v={capver}`.
pub async fn fetch_control_key_at<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    base_path: &str,
    capver: u16,
) -> Result<MachinePublic, ControlError> {
    let base = normalize_base_path(base_path);
    let path = format!("{base}/key?v={capver}");
    let (status, body) = http1_get(stream, host, &path, MAX_KEY_BODY_BYTES).await?;
    if status != StatusCode::OK.as_u16() {
        return Err(ControlError::HttpStatus {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        });
    }
    let parsed: KeyResponse = serde_json::from_slice(&body)?;
    match parsed.public_key {
        Some(pk) if !pk.is_zero() => Ok(pk),
        _ => Err(ControlError::ServerTooOld),
    }
}

/// HTTP/2 connection driver future returned by [`handshake_h2`].
///
/// Callers must drive this future on their own host-managed task scope.
pub struct Ts2021Connection<S> {
    conn: h2::client::Connection<NoiseStream<S>, Bytes>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Ts2021Connection<S> {
    /// Drives the underlying HTTP/2 connection until shutdown or error.
    pub async fn drive(self) -> Result<(), ControlError> {
        self.await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Future for Ts2021Connection<S> {
    type Output = Result<(), ControlError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.conn).poll(cx).map_err(ControlError::H2)
    }
}

/// Clonable ts2021 HTTP/2 control client handle backed by a single Noise connection.
#[derive(Clone, Debug)]
pub struct Ts2021Client {
    send_request: h2::client::SendRequest<Bytes>,
    authority: String,
    base_path: String,
}

/// Performs the prior-knowledge HTTP/2 client handshake over a [`NoiseStream`].
///
/// Returns `(client, connection_driver)` without spawning any background task.
pub async fn handshake_h2<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: NoiseStream<S>,
    authority: String,
) -> Result<(Ts2021Client, Ts2021Connection<S>), ControlError> {
    handshake_h2_at(stream, authority, String::new()).await
}

/// Performs the prior-knowledge HTTP/2 client handshake over a [`NoiseStream`]
/// with a custom control URL `base_path` prefix (e.g. `"/headscale"`).
///
/// Returns `(client, connection_driver)` without spawning any background task.
pub async fn handshake_h2_at<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: NoiseStream<S>,
    authority: String,
    base_path: String,
) -> Result<(Ts2021Client, Ts2021Connection<S>), ControlError> {
    let (send_request, conn) = h2::client::handshake(stream).await?;
    Ok((
        Ts2021Client {
            send_request,
            authority,
            base_path: normalize_base_path(&base_path),
        },
        Ts2021Connection { conn },
    ))
}

impl Ts2021Client {
    /// Target authority (`:authority`) used for requests on this connection.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Normalized base path prefix applied to `/machine/register` and `/machine/map`.
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// Registers or refreshes this node via `POST https://{authority}/machine/register`.
    pub async fn register(
        &self,
        req: &RegisterRequest,
        old_node_key: Option<NodePublic>,
    ) -> Result<RegisterResponse, ControlError> {
        let mut lb_keys = Vec::with_capacity(2);
        if let Some(old) = old_node_key.or(req.old_node_key) {
            if !old.is_zero() {
                lb_keys.push(old);
            }
        }
        if !req.node_key.is_zero() {
            lb_keys.push(req.node_key);
        }

        let body = serde_json::to_vec(req)?;
        let response = self
            .send_json_post("/machine/register", &lb_keys, Bytes::from(body))
            .await?;

        let status = response.status();
        let retry_after = extract_retry_after(response.headers());
        let recv = response.into_body();

        if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE {
            let _ = drain_h2_body(recv).await;
            return Err(ControlError::RateLimited {
                status: status.as_u16(),
                retry_after,
            });
        }
        if status != StatusCode::OK {
            let body = read_error_body(recv).await;
            return Err(ControlError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }

        let bytes = read_h2_body_bounded(recv, MAX_REGISTER_BODY_BYTES).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Sends a lite non-streaming map update (`stream=false, omit_peers=true`)
    /// to `POST https://{authority}/machine/map` and drains the response body.
    pub async fn send_map_update(&self, req: &MapRequest) -> Result<(), ControlError> {
        let mut lite = req.clone();
        lite.stream = false;
        lite.omit_peers = true;

        let lb_keys = non_zero_lb_keys(lite.node_key);
        let body = serde_json::to_vec(&lite)?;
        let response = self
            .send_json_post("/machine/map", &lb_keys, Bytes::from(body))
            .await?;

        let status = response.status();
        let retry_after = extract_retry_after(response.headers());
        let recv = response.into_body();

        if status == StatusCode::NOT_FOUND {
            let _ = drain_h2_body(recv).await;
            return Err(ControlError::NodeNotFound);
        }
        if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE {
            let _ = drain_h2_body(recv).await;
            return Err(ControlError::RateLimited {
                status: status.as_u16(),
                retry_after,
            });
        }
        if status != StatusCode::OK {
            let body = read_error_body(recv).await;
            return Err(ControlError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }

        drain_h2_body(recv).await
    }

    /// Opens a long-lived streaming map poll at `POST https://{authority}/machine/map`.
    pub async fn start_map_poll(&self, req: &MapRequest) -> Result<MapPollStream, ControlError> {
        let lb_keys = non_zero_lb_keys(req.node_key);
        let body = serde_json::to_vec(req)?;
        let response = self
            .send_json_post("/machine/map", &lb_keys, Bytes::from(body))
            .await?;

        let status = response.status();
        let retry_after = extract_retry_after(response.headers());
        let recv = response.into_body();

        if status == StatusCode::NOT_FOUND {
            let _ = drain_h2_body(recv).await;
            return Err(ControlError::NodeNotFound);
        }
        if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE {
            let _ = drain_h2_body(recv).await;
            return Err(ControlError::RateLimited {
                status: status.as_u16(),
                retry_after,
            });
        }
        if status != StatusCode::OK {
            let body = read_error_body(recv).await;
            return Err(ControlError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }

        Ok(MapPollStream::new(recv, req.compress == "zstd"))
    }

    /// Sends `HEAD https://{authority}{path_and_query}` in response to a Noise `PingRequest`.
    pub async fn ping_head(&self, path_and_query: &str) -> Result<(), ControlError> {
        let pq = normalize_path_and_query(path_and_query);
        let uri = self.build_https_uri(pq)?;
        let request = Request::builder().method(Method::HEAD).uri(uri).body(())?;

        let mut send_req = self.send_request.clone().ready().await?;
        let (response_fut, _send_stream) = send_req.send_request(request, true)?;
        let response = response_fut.await?;
        let status = response.status();
        let recv = response.into_body();
        if status.is_success() {
            drain_h2_body(recv).await
        } else {
            let body = read_error_body(recv).await;
            Err(ControlError::HttpStatus {
                status: status.as_u16(),
                body,
            })
        }
    }

    async fn send_json_post(
        &self,
        path: &str,
        lb_keys: &[NodePublic],
        body: Bytes,
    ) -> Result<http::Response<h2::RecvStream>, ControlError> {
        let full_path = if self.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{path}", self.base_path)
        };
        let uri = self.build_https_uri(&full_path)?;
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, CONTENT_TYPE_JSON);
        for key in lb_keys {
            let val = HeaderValue::from_str(&key.to_string()).map_err(http::Error::from)?;
            builder = builder.header(TS_LB_HEADER, val);
        }
        let request = builder.body(())?;

        let mut send_req = self.send_request.clone().ready().await?;
        let end_of_stream = body.is_empty();
        let (response_fut, mut send_stream) = send_req.send_request(request, end_of_stream)?;
        if !end_of_stream {
            send_h2_body(&mut send_stream, body).await?;
        }
        Ok(response_fut.await?)
    }

    fn build_https_uri(&self, path_and_query: &str) -> Result<Uri, ControlError> {
        Uri::builder()
            .scheme("https")
            .authority(self.authority.as_str())
            .path_and_query(path_and_query)
            .build()
            .map_err(ControlError::Http)
    }
}

fn non_zero_lb_keys(key: NodePublic) -> Vec<NodePublic> {
    if key.is_zero() {
        Vec::new()
    } else {
        vec![key]
    }
}

fn normalize_path_and_query(path_and_query: &str) -> &str {
    if path_and_query.starts_with('/') {
        return path_and_query;
    }
    if let Some(after_scheme) = path_and_query
        .find("://")
        .map(|idx| &path_and_query[idx + 3..])
    {
        if let Some(slash) = after_scheme.find('/') {
            return &after_scheme[slash..];
        }
        return "/";
    }
    path_and_query
}

fn extract_retry_after(headers: &http::HeaderMap) -> Option<String> {
    headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

async fn send_h2_body(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
) -> Result<(), ControlError> {
    while !data.is_empty() {
        send_stream.reserve_capacity(data.len());
        let cap = poll_fn(|cx| send_stream.poll_capacity(cx))
            .await
            .ok_or_else(|| {
                ControlError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 send stream closed before body finished",
                ))
            })??;
        let chunk_len = cap.min(data.len());
        let chunk = data.split_to(chunk_len);
        let end_of_stream = data.is_empty();
        send_stream.send_data(chunk, end_of_stream)?;
    }
    Ok(())
}

async fn read_h2_body_bounded(
    mut recv: h2::RecvStream,
    max_bytes: usize,
) -> Result<Vec<u8>, ControlError> {
    let mut out = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        let len = chunk.len();
        if out.len().saturating_add(len) > max_bytes {
            return Err(ControlError::ResponseBodyTooLarge);
        }
        out.extend_from_slice(&chunk);
        if len > 0 {
            recv.flow_control().release_capacity(len)?;
        }
    }
    Ok(out)
}

async fn drain_h2_body(mut recv: h2::RecvStream) -> Result<(), ControlError> {
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        if !chunk.is_empty() {
            recv.flow_control().release_capacity(chunk.len())?;
        }
    }
    Ok(())
}

async fn read_error_body(mut recv: h2::RecvStream) -> String {
    let mut out = Vec::new();
    while let Some(Ok(chunk)) = recv.data().await {
        let len = chunk.len();
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(out.len());
        if remaining > 0 {
            out.extend_from_slice(&chunk[..len.min(remaining)]);
        }
        if len > 0 {
            let _ = recv.flow_control().release_capacity(len);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
