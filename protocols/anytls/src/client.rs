//! Standalone direct-TLS AnyTLS client with per-client `PaddingFactory` and LIFO session pooling.

use crate::auth::{hash_password, write_auth_packet, AUTH_HASH_LEN};
use crate::padding::{PaddingFactory, SharedPadding};
use crate::pool::{IdlePool, PoolTimingPolicy};
use crate::session::{IdleHook, SessionHandle, SessionStream};
use crate::uot::{encode_uot_datagram, read_uot_datagram, uot_v2_destination, UotRequest};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use zero_core::request::Destination;
use zero_platform_tokio::contract::CancellationToken;

pub type BoxedTlsDialer = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = io::Result<zero_platform_tokio::TcpRelayStream>>
                    + Send,
            >,
        > + Send
        + Sync,
>;

/// Standalone AnyTLS client owning a per-client `SharedPadding` and exclusive LIFO idle session pool.
#[derive(Clone)]
pub struct AnytlsClient {
    inner: Arc<ClientInner>,
}

struct ClientInner {
    password_hash: [u8; AUTH_HASH_LEN],
    padding: SharedPadding,
    pool: Arc<IdlePool<SessionHandle>>,
    all_sessions: Mutex<Vec<SessionHandle>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    cancel: CancellationToken,
    dial: BoxedTlsDialer,
}

impl AnytlsClient {
    /// Creates a client using an arbitrary async TLS stream dialer.
    pub fn with_dialer(password: &str, timing: PoolTimingPolicy, dial: BoxedTlsDialer) -> Self {
        Self::with_dialer_and_padding(password, timing, PaddingFactory::default(), dial)
    }

    pub fn with_dialer_and_padding(
        password: &str,
        timing: PoolTimingPolicy,
        initial_padding: PaddingFactory,
        dial: BoxedTlsDialer,
    ) -> Self {
        Self {
            inner: Arc::new(ClientInner {
                password_hash: hash_password(password),
                padding: SharedPadding::new(initial_padding),
                pool: Arc::new(IdlePool::new(timing)),
                all_sessions: Mutex::new(Vec::new()),
                tasks: Mutex::new(Vec::new()),
                cancel: CancellationToken::new(),
                dial,
            }),
        }
    }

    /// Convenience constructor using `zero_transport::tls::connect_tls_upstream_with_profile`.
    pub fn with_tls_profile(
        addr: SocketAddr,
        server_name: String,
        password: &str,
        tls: zero_transport::profile::OwnedClientTlsProfile,
        timing: PoolTimingPolicy,
    ) -> Self {
        let dial: BoxedTlsDialer = Arc::new(move || {
            let server_name = server_name.clone();
            let tls = tls.clone();
            Box::pin(async move {
                let tcp = TcpStream::connect(addr).await?;
                let socket = zero_platform_tokio::TokioSocket::new(tcp);
                zero_transport::tls::connect_tls_upstream_with_profile(
                    socket,
                    &tls,
                    None,
                    &server_name,
                )
                .await
                .map_err(io::Error::other)
            })
        });
        Self::with_dialer(password, timing, dial)
    }

    pub fn padding(&self) -> Arc<PaddingFactory> {
        self.inner.padding.load()
    }

    pub fn idle_session_count(&self) -> usize {
        self.inner.pool.idle_len()
    }

    /// Opens a TCP stream to `destination` (reusing the newest idle session if available).
    pub async fn open_stream(&self, destination: &Destination) -> io::Result<SessionStream> {
        let (session, mut stream) = self.acquire_session_and_open(destination).await?;
        let pool = self.inner.pool.clone();
        let ret_session = session.clone();
        stream.set_on_drop(move || {
            if !ret_session.is_closed() {
                if let Some(evicted) = pool.return_idle(ret_session.seq(), ret_session) {
                    evicted.close();
                }
            }
        });
        Ok(stream)
    }

    /// Opens a UoT v2 UDP stream (`sp.v2.udp-over-tcp.arpa:0`) and immediately sends the UoT v2 Request header.
    pub async fn open_uot_v2(
        &self,
        is_connect: bool,
        destination: Destination,
    ) -> io::Result<AnytlsUotClient> {
        let mut stream = self.open_stream(&uot_v2_destination()).await?;
        let req = UotRequest::new(is_connect, destination.clone()).encode()?;
        stream.write_all(&req).await?;
        stream.flush().await?;
        Ok(AnytlsUotClient {
            stream,
            is_connect,
            connect_dest: destination,
        })
    }

    /// Acquires or dials a session and sends a `cmdHeartRequest(sid)`, returning when `cmdHeartResponse(sid)` arrives.
    pub async fn ping(&self, sid: u32, timeout: Duration) -> io::Result<()> {
        let session = self.acquire_or_dial_session().await?;
        let res = session.ping(sid, timeout).await;
        if res.is_ok() && !session.is_closed() {
            if let Some(evicted) = self.inner.pool.return_idle(session.seq(), session) {
                evicted.close();
            }
        } else {
            session.close();
        }
        res
    }

    async fn acquire_session_and_open(
        &self,
        destination: &Destination,
    ) -> io::Result<(SessionHandle, SessionStream)> {
        // First try reusing the newest idle session (LIFO).
        let (reused, stale) = self.inner.pool.pop_newest(|s| !s.is_closed());
        for s in stale {
            s.close();
        }
        if let Some(session) = reused {
            match session.open_stream(destination) {
                Ok(stream) => return Ok((session, stream)),
                Err(_) => {
                    session.close();
                }
            }
        }

        // Dial a fresh session and open stream 1.
        let session = self.dial_session().await?;
        match session.open_stream(destination) {
            Ok(stream) => Ok((session, stream)),
            Err(err) => {
                session.close();
                Err(err)
            }
        }
    }

    async fn acquire_or_dial_session(&self) -> io::Result<SessionHandle> {
        let (reused, stale) = self.inner.pool.pop_newest(|s| !s.is_closed());
        for s in stale {
            s.close();
        }
        if let Some(session) = reused {
            return Ok(session);
        }
        self.dial_session().await
    }

    async fn dial_session(&self) -> io::Result<SessionHandle> {
        if self.inner.cancel.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let mut tls_stream = (self.inner.dial)().await?;
        let padding_snapshot = self.inner.padding.load();
        write_auth_packet(
            &mut tls_stream,
            &self.inner.password_hash,
            &padding_snapshot,
        )
        .await?;

        let (reader, writer) = tokio::io::split(tls_stream);
        let seq = self.inner.pool.next_seq();
        let session_cancel = self.inner.cancel.child_token();

        let timing = self.inner.pool.timing();
        let idle_check = if !timing.disable_reuse {
            let pool = self.inner.pool.clone();
            let hook: IdleHook = Arc::new(move || {
                for evicted in pool.reap_expired() {
                    evicted.close();
                }
            });
            Some((timing.idle_session_check_interval, hook))
        } else {
            None
        };

        let (session, driver) = SessionHandle::prepare_client(
            reader,
            writer,
            seq,
            self.inner.padding.clone(),
            session_cancel,
            idle_check,
        );

        let pool_for_close = self.inner.pool.clone();
        session.set_on_close(move || {
            pool_for_close.remove_seq(seq);
        });

        self.inner
            .all_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|s| !s.is_closed());
        self.inner
            .all_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(session.clone());

        let handle = tokio::spawn(driver);
        {
            let mut tasks = self.inner.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.retain(|h| !h.is_finished());
            tasks.push(handle);
        }

        Ok(session)
    }

    /// Closes all pooled & active sessions and awaits driver task exit.
    pub async fn close(&self) {
        self.inner.cancel.cancel();
        for s in self.inner.pool.close_all() {
            s.close();
        }
        let all: Vec<SessionHandle> = {
            std::mem::take(
                &mut *self
                    .inner
                    .all_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            )
        };
        for s in all {
            s.close();
        }
        let tasks: Vec<JoinHandle<()>> =
            { std::mem::take(&mut *self.inner.tasks.lock().unwrap_or_else(|e| e.into_inner())) };
        for task in tasks {
            let _ = task.await;
        }
    }
}

/// Client-side UoT v2 UDP tunnel over an AnyTLS stream.
pub struct AnytlsUotClient {
    stream: SessionStream,
    is_connect: bool,
    connect_dest: Destination,
}

impl AnytlsUotClient {
    pub fn stream_id(&self) -> u32 {
        self.stream.id()
    }

    pub async fn send_datagram(&mut self, dest: &Destination, payload: &[u8]) -> io::Result<()> {
        let encoded = encode_uot_datagram(self.is_connect, dest, payload)?;
        self.stream.write_all(&encoded).await?;
        self.stream.flush().await
    }

    pub async fn recv_datagram(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        read_uot_datagram(&mut self.stream, self.is_connect, &self.connect_dest).await
    }

    pub fn into_inner(self) -> SessionStream {
        self.stream
    }
}

/// Helper to start a client session over any already-connected stream (e.g. `tokio::io::duplex`).
pub async fn start_client_on_stream<S>(
    mut io: S,
    password: &str,
    padding: SharedPadding,
    cancel: CancellationToken,
) -> io::Result<(SessionHandle, zero_transport::pooled_driver::Driver)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let hash = hash_password(password);
    let snapshot = padding.load();
    write_auth_packet(&mut io, &hash, &snapshot).await?;
    let (reader, writer) = tokio::io::split(io);
    Ok(SessionHandle::prepare_client(
        reader, writer, 1, padding, cancel, None,
    ))
}
