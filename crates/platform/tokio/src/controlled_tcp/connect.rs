//! Native pre-connect ownership. No task or connect future owns the descriptor.
use super::{
    socket::{NativeSocket, Socket},
    ControlledTcpControl, ControlledTcpStream, Shared, State,
};
use crate::contract::CancellationToken;
use crate::{EgressInterface, TcpConnectError};
use std::{
    future::poll_fn,
    io,
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::time::Instant;
use zero_traits::IoObserver;

/// Native TCP owner prepared before the first connect await.
///
/// Keep the returned control in a persistent resource owner. Cancellation,
/// timeout, or dropping `connect` preserves its original socket until explicit
/// `wait_closed`.
/// Windows registration consumes its input even on failure. Such a failure
/// retains the original source and descriptor identity as permanent unknown;
/// it never reconstructs a handle or returns a successful close receipt.
pub struct PendingTcpConnect {
    shared: Arc<Shared>,
    peer: SocketAddr,
    interface_bound: bool,
    last_local: Option<SocketAddr>,
    started: bool,
    transferred: bool,
    failure: Option<Arc<TcpConnectError>>,
    waiter: Arc<super::WaitTarget>,
    #[cfg(unix)]
    deferred: Option<DeferredProtection>,
}

#[cfg(unix)]
struct DeferredProtection {
    source: Option<SocketAddr>,
    routing_mark: Option<u32>,
    protector: crate::socket_protector::SocketProtectorHandle,
}
impl PendingTcpConnect {
    /// Actual selected native destination, even before a failed connect.
    /// This observation grants no socket, retry or closure authority.
    pub(crate) fn selected_peer(&self) -> SocketAddr {
        self.peer
    }

    pub(crate) fn from_socket(
        socket: TcpStream,
        peer: SocketAddr,
        interface: Option<EgressInterface>,
        parent: CancellationToken,
        observer: Option<Arc<dyn IoObserver>>,
    ) -> (Self, ControlledTcpControl) {
        let interface_bound = interface.is_some();
        let last_local = socket.local_addr().ok();
        let observations = Arc::new(super::observation::Capture::default());
        let shared = Arc::new(Shared {
            label: format!("native TCP {:?} -> {peer}", socket.local_addr().ok()),
            cancel: parent.child_token(),
            state: Mutex::new(State {
                socket: Some(Socket::Native(NativeSocket::new(
                    socket,
                    interface,
                    Some(observations.clone()),
                ))),
                closed: false,
                error: None,
                retry: None,
                unknown: None,
                closing: false,
                polling: false,
                protecting: false,
                metadata: None,
            }),
            observer: Mutex::new(observer),
            observations,
            wakes: super::IoRelays::new(),
            close_failures: Default::default(),
            protect_done: tokio::sync::Notify::new(),
        });
        // The same original native owner is installed before external code.
        // No native/state lock is held during the real boundary callback.
        let observer = shared
            .observer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(observer) = observer {
            observer.stream_boundary();
        }
        (
            Self {
                shared: shared.clone(),
                peer,
                interface_bound,
                last_local,
                started: false,
                transferred: false,
                failure: None,
                waiter: shared.wakes.write.waiter(),
                #[cfg(unix)]
                deferred: None,
            },
            ControlledTcpControl {
                shared,
                reported: false,
            },
        )
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.local_addr()
    }

    #[cfg(unix)]
    pub(crate) fn defer_protection(
        &mut self,
        source: Option<SocketAddr>,
        routing_mark: Option<u32>,
        protector: crate::socket_protector::SocketProtectorHandle,
    ) {
        self.interface_bound = false;
        self.deferred = Some(DeferredProtection {
            source,
            routing_mark,
            protector,
        });
    }

    #[cfg(unix)]
    async fn protect_original(
        &mut self,
        deadline: Instant,
        egress: Option<(&crate::EgressInterfaceControl, u64)>,
    ) -> Result<(), Arc<TcpConnectError>> {
        let Some(deferred) = self.deferred.take() else {
            return Ok(());
        };
        // RAII pin keeping the OS descriptor open while `protect_socket_async`
        // borrows it, WITHOUT holding `SocketLease` (no `polling`, no fake
        // `unknown`, and no `wakes.enter()` across the await).
        struct ProtectionPin<'a>(&'a Shared);
        impl Drop for ProtectionPin<'_> {
            fn drop(&mut self) {
                {
                    let mut state = self.0.state();
                    state.protecting = false;
                }
                self.0.protect_done.notify_waiters();
            }
        }
        let configure = async {
            let (raw_fd, pin) = {
                use std::os::fd::AsRawFd;
                let mut state = self.shared.state();
                if state.closed
                    || state.closing
                    || state.protecting
                    || self.shared.cancel.is_cancelled()
                {
                    return Err(("protect_socket", super::closed()));
                }
                let Some(Socket::Native(socket)) = state.socket.as_ref() else {
                    return Err(("protect_socket", super::closed()));
                };
                let raw_fd = socket
                    .with_unregistered_socket(|original| Ok(original.as_raw_fd()))
                    .map_err(|source| ("protect_socket", source))?;
                state.protecting = true;
                (raw_fd, ProtectionPin(&self.shared))
            };
            let protect_result = {
                // SAFETY: the pin prevents close and all native leases until
                // this borrow and the protector future have been dropped.
                let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(raw_fd) };
                crate::socket_protector::protect_socket_async(
                    &borrowed,
                    Some(deferred.protector.as_dyn()),
                    Some(deadline),
                )
                .await
            };
            drop(pin);
            protect_result.map_err(|source| ("protect_socket", source))?;
            if self.shared.cancel.is_cancelled() {
                return Err(("protect_socket", super::closed()));
            }
            if egress.is_some_and(|(egress, generation)| egress.generation() != generation) {
                return Err((
                    "select_egress",
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "TCP egress changed during protection",
                    ),
                ));
            }
            // Reacquire the same original if it has not been closed meanwhile.
            let Some(lease) = self.shared.lease() else {
                return Err(("protect_socket", super::closed()));
            };
            let Socket::Native(socket) = &*lease else {
                return Err(("protect_socket", super::closed()));
            };
            socket
                .with_unregistered_socket(|original| {
                    if let Some(source) = deferred.source {
                        socket2::SockRef::from(original)
                            .bind(&source.into())
                            .map_err(|source| io::Error::new(source.kind(), source))?;
                    }
                    Ok(())
                })
                .map_err(|source| ("bind_source", source))?;
            if let Some(interface) = &socket.interface {
                socket
                    .with_unregistered_socket(|original| {
                        crate::egress::bind_tcp_to_interface(original, self.peer, interface)
                    })
                    .map_err(|source| ("bind_interface", source))?;
                self.interface_bound = true;
            }
            socket
                .with_unregistered_socket(|original| {
                    crate::dial::apply_routing_mark(
                        &socket2::SockRef::from(original),
                        deferred.routing_mark,
                    )
                })
                .map_err(|source| ("configure_mark", source))?;
            Ok(())
        };
        configure
            .await
            .map_err(|(stage, source)| self.error(stage, source))
    }
    fn error(&self, stage: &'static str, error: io::Error) -> Arc<TcpConnectError> {
        let state = self.shared.state();
        Arc::new(TcpConnectError {
            stage,
            interface_bound: self.interface_bound,
            local_addr: state
                .socket
                .as_ref()
                .and_then(|socket| socket.local_addr().ok())
                .or(self.last_local),
            native_closed: false,
            error,
        })
    }
    /// One connect attempt. A dropped attempt is terminal; retained native I/O
    /// must be explicitly closed rather than retried or reconstructed.
    pub fn connect(
        &mut self,
        deadline: Instant,
    ) -> impl std::future::Future<Output = Result<ControlledTcpStream, Arc<TcpConnectError>>> + '_
    {
        self.connect_checked(deadline, None)
    }

    pub(crate) async fn connect_checked(
        &mut self,
        deadline: Instant,
        _egress: Option<(&crate::EgressInterfaceControl, u64)>,
    ) -> Result<ControlledTcpStream, Arc<TcpConnectError>> {
        if let Some(source) = &self.failure {
            return Err(source.clone());
        }
        if self.transferred {
            return Err(self.error(
                "connect_socket",
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "TCP stream already transferred",
                ),
            ));
        }
        let cancel = self.shared.cancel.clone();
        let _timing = crate::net_telemetry::stage(crate::net_telemetry::Stage::Dial);
        let mut attempt = Attempt {
            owner: self,
            armed: true,
        };
        let connect = async {
            #[cfg(unix)]
            if attempt.owner.deferred.is_some() {
                let protect = attempt.owner.protect_original(deadline, _egress);
                // The retained native lease must not grow each nested
                // unoptimized protocol's poll frame on a default stack.
                #[cfg(debug_assertions)]
                let protect = Box::pin(protect);
                protect.await?;
            }
            poll_fn(|cx| attempt.owner.poll_connect(cx)).await
        };
        let result = if Instant::now() >= deadline {
            drop(connect);
            Err(attempt.owner.error(
                "connect_socket",
                io::Error::new(io::ErrorKind::TimedOut, "TCP connect deadline expired"),
            ))
        } else {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(attempt.owner.error("connect_socket", super::closed())),
                result = tokio::time::timeout_at(deadline, connect) => match result {
                    Ok(result) => result,
                    Err(_) => Err(attempt.owner.error("connect_socket", io::Error::new(io::ErrorKind::TimedOut, "TCP connect deadline expired"))),
                }
            }
        };
        attempt.armed = false;
        match result {
            Ok(()) => {
                attempt.owner.transferred = true;
                Ok(ControlledTcpStream::from_shared(
                    attempt.owner.shared.clone(),
                ))
            }
            Err(source) => {
                attempt.owner.failure = Some(source.clone());
                attempt.owner.shared.cancel.cancel();
                Err(source)
            }
        }
    }
    fn poll_connect(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Arc<TcpConnectError>>> {
        self.waiter.publish(cx.waker());
        let waker = std::task::Waker::from(self.shared.wakes.write.clone());
        let mut native = Context::from_waker(&waker);
        let result = {
            let Some(mut lease) = self.shared.lease() else {
                return Poll::Ready(Err(
                    self.error_without_lock("connect_socket", super::closed())
                ));
            };
            let Socket::Native(socket) = &mut *lease else {
                return Poll::Ready(Err(
                    self.error_without_lock("connect_socket", super::closed())
                ));
            };
            if !self.started {
                self.started = true;
                if let Err((stage, source)) = socket.begin_connect(self.peer) {
                    self.last_local = socket.observed_local_addr().or(self.last_local);
                    return Poll::Ready(Err(Arc::new(TcpConnectError {
                        stage,
                        interface_bound: socket.interface.is_some(),
                        local_addr: self.last_local,
                        native_closed: false,
                        error: source,
                    })));
                }
            }
            self.last_local = socket.local_addr().ok().or(self.last_local);
            match socket.poll_connect(&mut native, self.peer) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(source)) => Err(("connect_socket", source)),
                Poll::Ready(Ok(())) => socket
                    .set_nodelay()
                    .map_err(|source| ("configure_socket", source)),
            }
        };
        Poll::Ready(result.map_err(|(stage, source)| self.error(stage, source)))
    }
    fn error_without_lock(&self, stage: &'static str, error: io::Error) -> Arc<TcpConnectError> {
        Arc::new(TcpConnectError {
            stage,
            interface_bound: self.interface_bound,
            local_addr: self.last_local,
            native_closed: false,
            error,
        })
    }
}
struct Attempt<'a> {
    owner: &'a mut PendingTcpConnect,
    armed: bool,
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.failure = Some(self.owner.error("connect_socket", super::closed()));
            self.owner.shared.cancel.cancel();
        }
    }
}

#[cfg(all(test, unix))]
#[path = "../../tests/controlled_tcp/connect_pending.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "../../tests/controlled_tcp/connect_windows.rs"]
mod windows_tests;
