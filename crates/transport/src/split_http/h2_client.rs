//! Direct HTTP/2 client adapter over `h2` for XHTTP/XMUX.
//!
//! Replaces patched `hyper::client::conn::http2` so `zero-transport` uses
//! upstream `hyper` unmodified while retaining TLS ALPS `peer_application_settings`,
//! explicit executor delegation, HTTP/2 keepalive pings, and direct `h2::Error`
//! connection failure observation.
use std::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Buf, Bytes};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::oneshot,
};

type DelegatedFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type ExecuteFn = Arc<dyn Fn(DelegatedFuture) + Send + Sync>;
type ErrorObserver = Arc<dyn Fn(h2::Error) + Send + Sync>;

pub(in crate::split_http) struct Builder<E> {
    executor: E,
    peer_application_settings: Option<Vec<u8>>,
    keep_alive_interval: Option<Duration>,
    keep_alive_timeout: Duration,
    connection_error_observer: Option<ErrorObserver>,
}

impl<E> Builder<E> {
    pub(in crate::split_http) fn new(executor: E) -> Self {
        Self {
            executor,
            peer_application_settings: None,
            keep_alive_interval: None,
            keep_alive_timeout: Duration::from_secs(20),
            connection_error_observer: None,
        }
    }

    pub(in crate::split_http) fn peer_application_settings(
        &mut self,
        settings: &[u8],
    ) -> &mut Self {
        self.peer_application_settings = Some(settings.to_vec());
        self
    }

    pub(in crate::split_http) fn keep_alive_interval(
        &mut self,
        interval: Option<Duration>,
    ) -> &mut Self {
        self.keep_alive_interval = interval;
        self
    }

    pub(in crate::split_http) fn keep_alive_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.keep_alive_timeout = timeout;
        self
    }

    pub(in crate::split_http) fn connection_error_observer<F>(&mut self, observer: F) -> &mut Self
    where
        F: Fn(h2::Error) + Send + Sync + 'static,
    {
        self.connection_error_observer = Some(Arc::new(observer));
        self
    }

    pub(in crate::split_http) async fn handshake<S, B>(
        self,
        io: S,
    ) -> Result<(SendRequest<B>, Connection), h2::Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        E: hyper::rt::Executor<DelegatedFuture> + Clone + Send + Sync + 'static,
    {
        let mut h2_builder = h2::client::Builder::new();
        if let Some(settings) = &self.peer_application_settings {
            h2_builder.peer_application_settings(settings);
        }
        let (sender, mut conn) = h2_builder.handshake::<S, Bytes>(io).await?;
        let ping_pong = self.keep_alive_interval.and_then(|_| conn.ping_pong());
        let exec: ExecuteFn = {
            let executor = self.executor.clone();
            Arc::new(move |fut| executor.execute(fut))
        };
        let closed = Arc::new(AtomicBool::new(false));
        let driver_closed = closed.clone();
        let (done_tx, done_rx) = oneshot::channel();
        let interval = self.keep_alive_interval;
        let timeout = self.keep_alive_timeout;
        let observer = self.connection_error_observer;
        (exec)(Box::pin(async move {
            struct CloseOnDrop(Arc<AtomicBool>);
            impl Drop for CloseOnDrop {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let _close = CloseOnDrop(driver_closed);
            let result = drive_connection(conn, ping_pong, interval, timeout).await;
            match result {
                Ok(()) => {
                    let _ = done_tx.send(Ok(()));
                }
                Err(error) => {
                    if let Some(observer) = observer {
                        observer(error);
                        let _ = done_tx.send(Ok(()));
                    } else {
                        let _ = done_tx.send(Err(error));
                    }
                }
            }
        }));
        Ok((
            SendRequest {
                inner: sender,
                executor: exec,
                closed,
                _body: PhantomData,
            },
            Connection { done: done_rx },
        ))
    }
}

async fn drive_connection<S>(
    mut conn: h2::client::Connection<S, Bytes>,
    ping_pong: Option<h2::PingPong>,
    interval: Option<Duration>,
    timeout: Duration,
) -> Result<(), h2::Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some((mut ping_pong, interval)) = ping_pong.zip(interval) else {
        return conn.await;
    };
    let keepalive = async move {
        loop {
            tokio::time::sleep(interval).await;
            match tokio::time::timeout(timeout, ping_pong.ping(h2::Ping::opaque())).await {
                Ok(Ok(_pong)) => {}
                Ok(Err(error)) => return Err(error),
                Err(_) => return Err(h2::Error::from(h2::Reason::CANCEL)),
            }
        }
    };
    tokio::select! {
        result = &mut conn => result,
        result = keepalive => result,
    }
}

pub(in crate::split_http) struct Connection {
    done: oneshot::Receiver<Result<(), h2::Error>>,
}

impl Future for Connection {
    type Output = Result<(), h2::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.done).poll(cx) {
            Poll::Ready(Ok(result)) => Poll::Ready(result),
            Poll::Ready(Err(_)) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(in crate::split_http) struct SendRequest<B> {
    inner: h2::client::SendRequest<Bytes>,
    executor: ExecuteFn,
    closed: Arc<AtomicBool>,
    _body: PhantomData<fn(B)>,
}

impl<B> Clone for SendRequest<B> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            executor: self.executor.clone(),
            closed: self.closed.clone(),
            _body: PhantomData,
        }
    }
}

impl<B> SendRequest<B> {
    pub(in crate::split_http) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    pub(in crate::split_http) async fn ready(&mut self) -> Result<(), h2::Error> {
        std::future::poll_fn(|cx| self.inner.poll_ready(cx)).await
    }

    pub(in crate::split_http) async fn send_request(
        &mut self,
        request: http::Request<B>,
    ) -> Result<http::Response<H2ResponseBody>, h2::Error>
    where
        B: hyper::body::Body + Send + Unpin + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        self.ready().await?;
        let (mut parts, body) = request.into_parts();
        normalize_h2_request_parts(&mut parts);
        let end_of_stream = body.is_end_stream();
        let (response_fut, send_stream) = self
            .inner
            .send_request(http::Request::from_parts(parts, ()), end_of_stream)?;
        if !end_of_stream {
            (self.executor)(Box::pin(pump_body(body, send_stream)));
        }
        let response = response_fut.await?;
        Ok(response.map(H2ResponseBody::new))
    }
}

fn normalize_h2_request_parts(parts: &mut http::request::Parts) {
    parts.version = http::Version::HTTP_2;
    for header in [
        http::header::CONNECTION,
        http::header::TRANSFER_ENCODING,
        http::header::UPGRADE,
    ] {
        parts.headers.remove(header);
    }
    parts.headers.remove("keep-alive");
    parts.headers.remove("proxy-connection");

    if parts.uri.authority().is_none() {
        if let Some(host) = parts
            .headers
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
        {
            let scheme = parts.uri.scheme_str().unwrap_or("http");
            let path = parts
                .uri
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/");
            if let Ok(uri) = format!("{scheme}://{host}{path}").parse::<http::Uri>() {
                parts.uri = uri;
            }
        }
    }
    if parts.uri.authority().is_some() {
        parts.headers.remove(http::header::HOST);
    }
}

async fn pump_body<B>(mut body: B, mut send_stream: h2::SendStream<Bytes>)
where
    B: hyper::body::Body + Unpin,
{
    enum Action {
        Data(Bytes),
        Trailers(http::HeaderMap),
        Cancel,
        Ignore,
    }
    let mut ended = false;
    loop {
        let action = match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(mut data) => Action::Data(data.copy_to_bytes(data.remaining())),
                Err(frame) => match frame.into_trailers() {
                    Ok(trailers) => Action::Trailers(trailers),
                    Err(_) => Action::Ignore,
                },
            },
            Some(Err(_)) => Action::Cancel,
            None => break,
        };
        match action {
            Action::Data(mut bytes) => {
                while !bytes.is_empty() {
                    send_stream.reserve_capacity(bytes.len());
                    match std::future::poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                        Some(Ok(capacity)) => {
                            let chunk = bytes.split_to(capacity.min(bytes.len()));
                            if send_stream.send_data(chunk, false).is_err() {
                                return;
                            }
                        }
                        Some(Err(_)) | None => return,
                    }
                }
            }
            Action::Trailers(trailers) => {
                let _ = send_stream.send_trailers(trailers);
                ended = true;
                break;
            }
            Action::Cancel => {
                send_stream.send_reset(h2::Reason::CANCEL);
                return;
            }
            Action::Ignore => {}
        }
    }
    if !ended {
        let _ = send_stream.send_data(Bytes::new(), true);
    }
}

pub(in crate::split_http) struct H2ResponseBody {
    recv: h2::RecvStream,
    data_done: bool,
}

impl H2ResponseBody {
    pub(in crate::split_http) fn new(recv: h2::RecvStream) -> Self {
        Self {
            recv,
            data_done: false,
        }
    }
}

impl hyper::body::Body for H2ResponseBody {
    type Data = Bytes;
    type Error = h2::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if !self.data_done {
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    let _ = self.recv.flow_control().release_capacity(bytes.len());
                    return Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes))));
                }
                Poll::Ready(Some(Err(error))) => {
                    self.data_done = true;
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    self.data_done = true;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        match self.recv.poll_trailers(cx) {
            Poll::Ready(Ok(Some(trailers))) => {
                Poll::Ready(Some(Ok(hyper::body::Frame::trailers(trailers))))
            }
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Pending => Poll::Pending,
        }
    }
}
