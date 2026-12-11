//! Hosted `PoolControl` + `IdlePool` integration for AnyTLS outbound sessions and UoT v2 datagrams.

use crate::auth::{write_auth_packet, AUTH_HASH_LEN};
use crate::padding::SharedPadding;
use crate::pool::{IdlePool, PoolTimingPolicy};
use crate::session::{IdleHook, SessionHandle, SessionStream};
use crate::uot::{encode_uot_datagram, uot_v2_destination, UotDatagramDecoder, UotRequest};
use std::io;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, ReadBuf};
use zero_core::component::{ComponentInstanceId, SessionId};
use zero_core::packet::Datagram;
use zero_core::request::{DatagramTargets, Destination};
use zero_platform_tokio::contract::context::{ConnectObserver, OpenContext};
use zero_platform_tokio::contract::datagram::DatagramRequest;
use zero_platform_tokio::contract::network::{
    CarrierContext, PendingCarrierObserver, UpstreamBinding,
};
use zero_platform_tokio::contract::CancellationToken;
use zero_transport::pooled_driver::datagram::{PacketIo, PacketPoll, PooledDatagram};
use zero_transport::pooled_driver::{
    ExclusiveIo, Physical, PoolControl, PoolOptions, PooledStream, UserStream,
};
use zero_transport::profile::OwnedClientTlsProfile;
use zero_transport::RuntimeError;

pub use zero_transport::pooled_driver::PoolFactory;

#[derive(Clone)]
pub(crate) struct ManagedSession {
    pub(crate) session: SessionHandle,
    pub(crate) original: Arc<Physical>,
    pub(crate) binding: UpstreamBinding,
}

/// Shared AnyTLS outbound pool controller (one per adapter or per standalone host).
#[derive(Clone, Default)]
pub struct AnytlsSessionPool {
    control: PoolControl,
}

impl AnytlsSessionPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn scoped(
        &self,
        scope_key: Arc<str>,
        timing: PoolTimingPolicy,
        padding: SharedPadding,
    ) -> ScopedAnytlsPool {
        ScopedAnytlsPool {
            control: self.control.scoped(scope_key),
            idle: Arc::new(IdlePool::new(timing)),
            padding,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ScopedAnytlsPool {
    control: PoolControl,
    idle: Arc<IdlePool<ManagedSession>>,
    padding: SharedPadding,
}

impl ScopedAnytlsPool {
    pub(crate) fn padding(&self) -> &SharedPadding {
        &self.padding
    }

    pub(crate) fn instance(&self) -> Result<ComponentInstanceId, RuntimeError> {
        Ok(self.control.managed()?.instance())
    }

    pub(crate) fn bind_current(&self, expected: ComponentInstanceId) -> Result<Self, RuntimeError> {
        let mut current = self.clone();
        current.control = current.control.refresh()?;
        if current.instance()? != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "anytls pool generation differs from the actual dependency",
            )
            .into());
        }
        Ok(current)
    }

    pub(crate) fn pool_options(
        &self,
        profile_key: Arc<str>,
        endpoint: Destination,
        binding: UpstreamBinding,
        limit: NonZeroUsize,
        open_budget: Duration,
    ) -> Result<PoolOptions, RuntimeError> {
        let options = self
            .control
            .options(profile_key, endpoint, binding, limit, open_budget)?;
        let idle = Arc::downgrade(&self.idle);
        Ok(options.on_confirmed_close(move |instance| {
            if let Some(idle) = idle.upgrade() {
                let retired = idle.drain_matching(|entry| entry.original.instance() == instance);
                for entry in retired {
                    entry.session.close();
                }
            }
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn acquire_stream(
        &self,
        profile_key: &str,
        server_name: &str,
        password_hash: [u8; AUTH_HASH_LEN],
        tls: &OwnedClientTlsProfile,
        source_dir: Option<&PathBuf>,
        destination: &Destination,
        context: &OpenContext,
    ) -> Result<
        (
            SessionStream,
            zero_transport::pooled_driver::PoolUse,
            zero_platform_tokio::controlled_carrier::CarrierOrigin,
        ),
        RuntimeError,
    > {
        let owner = self.control.managed()?;
        let binding = context.upstream.binding().clone();
        let _operation = owner.operation()?;
        owner.prepare_epoch(profile_key, &binding).await?;

        let mut allow_idle = true;
        let (entry, usage, origin, mut stream) = loop {
            let (entry, usage, origin, from_idle) = self
                .pop_or_dial(
                    &owner,
                    profile_key,
                    &binding,
                    server_name,
                    password_hash,
                    tls,
                    source_dir,
                    context,
                    allow_idle,
                )
                .await?;

            owner.verify_epoch(&binding)?;

            match entry.session.open_stream(destination) {
                Ok(stream) => break (entry, usage, origin, stream),
                Err(err) => {
                    entry.session.close();
                    drop(usage);
                    if from_idle && !context.cancel.is_cancelled() {
                        allow_idle = false;
                        continue;
                    }
                    return Err(err.into());
                }
            }
        };

        let idle_pool = self.idle.clone();
        let return_entry = entry.clone();
        stream.set_on_drop(move || {
            if !return_entry.session.is_closed() {
                if let Some(evicted) =
                    idle_pool.return_idle(return_entry.session.seq(), return_entry)
                {
                    evicted.session.close();
                }
            }
        });

        Ok((stream, usage, origin))
    }

    #[allow(clippy::too_many_arguments)]
    async fn pop_or_dial(
        &self,
        owner: &Arc<zero_transport::pooled_driver::ManagedPool>,
        profile_key: &str,
        binding: &UpstreamBinding,
        server_name: &str,
        password_hash: [u8; AUTH_HASH_LEN],
        tls: &OwnedClientTlsProfile,
        source_dir: Option<&PathBuf>,
        context: &OpenContext,
        allow_idle: bool,
    ) -> Result<
        (
            ManagedSession,
            zero_transport::pooled_driver::PoolUse,
            zero_platform_tokio::controlled_carrier::CarrierOrigin,
            bool,
        ),
        RuntimeError,
    > {
        let expected_instance = owner.instance();
        if allow_idle {
            loop {
                let (reused, stale) = self.idle.pop_newest(|entry| {
                    !entry.session.is_closed()
                        && entry.original.instance() == expected_instance
                        && &entry.binding == binding
                });
                for s in stale {
                    s.session.close();
                }
                let Some(entry) = reused else {
                    break;
                };
                match (entry.original.user(), entry.original.origin()) {
                    (Ok(usage), Ok(origin)) => return Ok((entry, usage, origin, true)),
                    _ => {
                        entry.session.close();
                    }
                }
            }
        }

        let call = CarrierContext {
            session: context.session_identity().map_err(io::Error::other)?,
            deadline: context.deadline,
            cancel: context.cancel.clone(),
        };
        let waiting: Option<PendingCarrierObserver> = context.upstream.observed_pending_carrier();
        let tls = tls.clone();
        let server_name = server_name.to_owned();
        let source_dir = source_dir.cloned();
        let padding = self.padding.clone();
        let idle_pool = self.idle.clone();
        let timing = self.idle.timing();

        let (session, original) = owner
            .open_observed(profile_key, binding, call, waiting, move |raw| async move {
                let mut tls_stream = zero_transport::tls::connect_tls_stream_with_profile(
                    ExclusiveIo::new(raw),
                    &tls,
                    source_dir.as_deref(),
                    &server_name,
                )
                .await?;
                let pad_snapshot = padding.load();
                write_auth_packet(&mut tls_stream, &password_hash, &pad_snapshot).await?;

                let (reader, writer) = tokio::io::split(tls_stream);
                let seq = idle_pool.next_seq();
                let idle_check = if !timing.disable_reuse {
                    let pool_ref = idle_pool.clone();
                    let hook: IdleHook = Arc::new(move || {
                        for evicted in pool_ref.reap_expired() {
                            evicted.session.close();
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
                    padding,
                    CancellationToken::new(),
                    idle_check,
                );
                let pool_for_close = idle_pool.clone();
                session.set_on_close(move || {
                    pool_for_close.remove_seq(seq);
                });
                Ok((session, driver))
            })
            .await?;

        if original.instance() != expected_instance {
            session.close();
            return Err(
                io::Error::new(io::ErrorKind::PermissionDenied, "stale anytls pool owner").into(),
            );
        }
        let usage = original.user().map_err(io::Error::other)?;
        let origin = original.origin().map_err(io::Error::other)?;
        let entry = ManagedSession {
            session,
            original,
            binding: binding.clone(),
        };
        Ok((entry, usage, origin, false))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_stream(
        &self,
        profile_key: &str,
        server_name: &str,
        password_hash: [u8; AUTH_HASH_LEN],
        tls: &OwnedClientTlsProfile,
        source_dir: Option<&PathBuf>,
        destination: Destination,
        context: &OpenContext,
    ) -> Result<PooledStream, RuntimeError> {
        let (stream, usage, origin) = self
            .acquire_stream(
                profile_key,
                server_name,
                password_hash,
                tls,
                source_dir,
                &destination,
                context,
            )
            .await?;
        Ok(PooledStream {
            origin,
            io: Box::pin(UserStream::new(stream, usage)),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_datagram(
        &self,
        profile_key: &str,
        server_name: &str,
        password_hash: [u8; AUTH_HASH_LEN],
        tls: &OwnedClientTlsProfile,
        source_dir: Option<&PathBuf>,
        request: &DatagramRequest,
        context: &OpenContext,
    ) -> Result<PooledDatagram<AnytlsDatagramIo>, RuntimeError> {
        let (is_connect, connect_dest) = match &request.targets {
            DatagramTargets::Fixed(dest) => (true, dest.clone()),
            DatagramTargets::Multiple => (
                false,
                Destination::new(zero_core::Address::Ipv4([0, 0, 0, 0]), 0),
            ),
        };
        let (mut stream, usage, origin) = self
            .acquire_stream(
                profile_key,
                server_name,
                password_hash,
                tls,
                source_dir,
                &uot_v2_destination(),
                context,
            )
            .await?;

        // Immediately send the UoT v2 Request header so server `read_request` never stalls
        // and never triggers the 3-second `cmdSYNACK` timer on reused v2 sessions.
        let req_bytes = UotRequest::new(is_connect, connect_dest.clone()).encode()?;
        stream.send_psh_now(&req_bytes)?;

        let observer = context.observer.clone();
        let session_id = context.session_identity().map_err(io::Error::other)?;
        Ok(PooledDatagram {
            io: AnytlsDatagramIo {
                stream,
                is_connect,
                connect_dest: connect_dest.clone(),
                decoder: UotDatagramDecoder::new(is_connect, connect_dest),
                observer,
                session_id,
            },
            usage,
            origin,
        })
    }
}

/// Taskless `PacketIo` implementation tunneling UDP datagrams over a pooled AnyTLS UoT v2 stream.
pub struct AnytlsDatagramIo {
    stream: SessionStream,
    is_connect: bool,
    connect_dest: Destination,
    decoder: UotDatagramDecoder,
    observer: Option<Arc<dyn ConnectObserver>>,
    session_id: Option<SessionId>,
}

impl PacketIo for AnytlsDatagramIo {
    fn send(&mut self, frame: &Datagram) -> io::Result<()> {
        if self.is_connect && frame.address != self.connect_dest {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let encoded = encode_uot_datagram(self.is_connect, &frame.address, &frame.payload)?;
        self.stream.send_psh_now(&encoded)?;
        if let Some(observer) = &self.observer {
            observer.datagram_sent(self.session_id, frame.payload.len() as u64);
        }
        Ok(())
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, frame: &Datagram) -> Poll<io::Result<()>> {
        if self.is_connect && frame.address != self.connect_dest {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::InvalidInput)));
        }
        std::task::ready!(self.stream.poll_write_ready(cx))?;
        Poll::Ready(self.send(frame))
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> PacketPoll {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(packet) = self.decoder.next_datagram()? {
                return Poll::Ready(Ok(Some(packet)));
            }
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.stream).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        if !self.decoder.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated UoT datagram before EOF",
                            )));
                        }
                        return Poll::Ready(Ok(None));
                    }
                    self.decoder.push(filled);
                }
            }
        }
    }
}
