//! Shared server UDP views over one persistently owned original descriptor.
//! There is one receiver and close controller; cloned senders never own close.
use super::*;
use std::{future::poll_fn, net::SocketAddr};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

pub mod origin;
mod packet;
#[cfg(test)]
mod tests;

#[cfg(target_os = "linux")]
const MAX_TRANSPARENT_REPLY_SOCKETS: usize = 256;

#[cfg(target_os = "linux")]
#[derive(Default)]
struct TransparentReplyPool {
    closed: bool,
    sockets: Vec<(SocketAddr, Arc<tokio::net::UdpSocket>)>,
}

#[cfg(target_os = "linux")]
impl TransparentReplyPool {
    fn get_or_bind(&mut self, orig_dst: SocketAddr) -> std_io::Result<Arc<tokio::net::UdpSocket>> {
        if self.closed {
            return Err(std_io::Error::new(
                std_io::ErrorKind::BrokenPipe,
                "transparent UDP listener is closed",
            ));
        }
        if let Some(pos) = self.sockets.iter().position(|(addr, _)| *addr == orig_dst) {
            let entry = self.sockets.remove(pos);
            let socket = entry.1.clone();
            self.sockets.push(entry);
            return Ok(socket);
        }
        let std_socket = crate::dial::transparent::bind_transparent_reply_socket(orig_dst)?;
        let tokio_socket = Arc::new(tokio::net::UdpSocket::from_std(std_socket)?);
        if self.sockets.len() >= MAX_TRANSPARENT_REPLY_SOCKETS {
            self.sockets.remove(0);
        }
        self.sockets.push((orig_dst, tokio_socket.clone()));
        Ok(tokio_socket)
    }

    fn close_all(&mut self) {
        self.closed = true;
        self.sockets.clear();
    }
}

struct Shared {
    socket: ControlledDatagramSocket,
    egress: Option<crate::EgressInterfaceControl>,
    retired: Mutex<bool>,
    writer: AsyncMutex<()>,
    sends: Semaphore,
    #[cfg(target_os = "linux")]
    transparent_replies: Mutex<TransparentReplyPool>,
}
impl Shared {
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.retired
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    fn packet_failure(&self) -> Option<Arc<std_io::Error>> {
        self.socket
            .entry
            .packet_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn cancelled(&self) -> std_io::Error {
        self.packet_failure()
            .map_or_else(revoked, std_io::Error::other)
    }
    fn check(&self, retired: bool) -> std_io::Result<()> {
        if let Some(source) = self.packet_failure() {
            return Err(std_io::Error::other(source));
        }
        if retired || self.socket.entry.retired.is_cancelled() {
            Err(revoked())
        } else {
            Ok(())
        }
    }
}
fn revoked() -> std_io::Error {
    std_io::Error::new(std_io::ErrorKind::NotConnected, "UDP listener is revoked")
}
/// The unique receive capability. Dropping it does not revoke other views.
pub struct ControlledDatagramListenerRx {
    shared: Arc<Shared>,
    _user: ListenerRxUser,
}
/// Send-only clones share one native writer and explicit admission capacity.
/// No packet is copied or queued here; pending sends borrow caller storage.
pub struct ControlledDatagramListenerTx {
    shared: Arc<Shared>,
    user: ListenerTxUser,
}
/// The unique explicit retirement capability. Drop is not a close receipt.
/// The original remains charged to `ControlledDatagramOwner` until OS close.
pub struct ControlledDatagramListenerControl {
    shared: Arc<Shared>,
}
impl ControlledDatagramOwner {
    /// Acquire one exact listener address. The caller supplies the total bound
    /// for waiting plus in-flight sends; overload rejects new sends immediately.
    /// No peer's view Drop retires this listener or allocates another descriptor.
    pub fn bind_listener(
        &mut self,
        address: SocketAddr,
        max_pending_sends: NonZeroUsize,
    ) -> Result<
        (
            ControlledDatagramListenerRx,
            ControlledDatagramListenerTx,
            ControlledDatagramListenerControl,
        ),
        DatagramAcquisitionError,
    > {
        self.bind_listener_with_protector(address, max_pending_sends, None)
    }
    pub fn bind_listener_with_protector(
        &mut self,
        address: SocketAddr,
        max_pending_sends: NonZeroUsize,
        protector: Option<&dyn crate::SocketProtector>,
    ) -> Result<
        (
            ControlledDatagramListenerRx,
            ControlledDatagramListenerTx,
            ControlledDatagramListenerControl,
        ),
        DatagramAcquisitionError,
    > {
        self.bind_listener_inner(address, max_pending_sends, protector, None, None, false)
    }

    pub fn bind_listener_with_egress(
        &mut self,
        address: SocketAddr,
        max_pending_sends: NonZeroUsize,
        egress: Option<&crate::EgressInterfaceControl>,
    ) -> Result<
        (
            ControlledDatagramListenerRx,
            ControlledDatagramListenerTx,
            ControlledDatagramListenerControl,
        ),
        DatagramAcquisitionError,
    > {
        let protector = if address.ip().is_loopback() {
            None
        } else {
            egress.and_then(crate::EgressInterfaceControl::socket_protector_handle)
        };
        self.bind_listener_inner(
            address,
            max_pending_sends,
            None,
            protector,
            egress.cloned(),
            false,
        )
    }

    /// Acquire one exact transparent UDP listener (`IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`).
    pub fn bind_transparent_listener(
        &mut self,
        address: SocketAddr,
        max_pending_sends: NonZeroUsize,
    ) -> Result<
        (
            ControlledDatagramListenerRx,
            ControlledDatagramListenerTx,
            ControlledDatagramListenerControl,
        ),
        DatagramAcquisitionError,
    > {
        self.bind_listener_inner(address, max_pending_sends, None, None, None, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_listener_inner(
        &mut self,
        address: SocketAddr,
        max_pending_sends: NonZeroUsize,
        protector: Option<&dyn crate::SocketProtector>,
        protector_handle: Option<crate::socket_protector::SocketProtectorHandle>,
        egress: Option<crate::EgressInterfaceControl>,
        transparent: bool,
    ) -> Result<
        (
            ControlledDatagramListenerRx,
            ControlledDatagramListenerTx,
            ControlledDatagramListenerControl,
        ),
        DatagramAcquisitionError,
    > {
        if max_pending_sends.get() > Semaphore::MAX_PERMITS {
            return Err(self.acquisition_error(
                None,
                AcquisitionOutcome::KnownNoNative,
                Arc::new(std_io::Error::new(
                    std_io::ErrorKind::InvalidInput,
                    "UDP listener send capacity exceeds semaphore capacity",
                )),
            ));
        }
        let socket = if transparent {
            self.bind_native_transparent_listener(address)?
        } else {
            match protector_handle {
                Some(handle) => {
                    self.bind_native_listener_with_protector_handle(address, Some(handle))?
                }
                None => self.bind_native_listener_with_protector(address, protector)?,
            }
        };
        let shared = Arc::new(Shared {
            socket,
            egress,
            retired: Mutex::new(false),
            writer: AsyncMutex::new(()),
            sends: Semaphore::new(max_pending_sends.get()),
            #[cfg(target_os = "linux")]
            transparent_replies: Mutex::new(TransparentReplyPool::default()),
        });
        let users = Arc::new(ListenerUsers {
            rx: std::sync::atomic::AtomicBool::new(true),
            tx: std::sync::atomic::AtomicUsize::new(1),
            changed: shared.socket.entry.source_changed.clone(),
        });
        let rx = ControlledDatagramListenerRx {
            shared: shared.clone(),
            _user: ListenerRxUser(users.clone()),
        };
        let tx = ControlledDatagramListenerTx {
            shared: shared.clone(),
            user: ListenerTxUser(users.clone()),
        };
        assert!(
            shared.socket.entry.listener_users.set(users).is_ok(),
            "one actual UDP listener IO cohort"
        );
        shared
            .socket
            .entry
            .source_published
            .store(true, std::sync::atomic::Ordering::Release);
        Ok((rx, tx, ControlledDatagramListenerControl { shared }))
    }
}
impl ControlledDatagramListenerRx {
    pub fn local_addr(&self) -> std_io::Result<SocketAddr> {
        self.shared.socket.local_addr()
    }
    pub async fn recv_from_addr(
        &mut self,
        bytes: &mut [u8],
    ) -> std_io::Result<(usize, SocketAddr)> {
        let shared = &self.shared;
        tokio::select! {
            biased;
            _ = shared.socket.entry.retired.cancelled() => Err(shared.cancelled()),
            result = poll_fn(|cx| {
                let mut prepared = match shared.socket.prepare_poll(super::wake_relay::Direction::Read, cx) {
                    Ok(prepared) => prepared,
                    Err(error) => return std::task::Poll::Ready(Err(error)),
                };
                let retired = shared.lock();
                if let Err(error) = shared.check(*retired) {
                    return std::task::Poll::Ready(Err(error));
                }
                let (result, observer) = shared.socket.poll_recv_unobserved(&prepared, bytes);
                drop(retired);
                super::observation::receive(observer, &result);
                prepared.pending(result.is_pending());
                result
            }) => result,
        }
    }
    /// Receive one datagram along with its kernel `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR`
    /// original destination on Linux `TPROXY` UDP listeners.
    pub async fn recv_from_with_orig_dst(
        &mut self,
        bytes: &mut [u8],
    ) -> std_io::Result<(usize, SocketAddr, SocketAddr)> {
        #[cfg(target_os = "linux")]
        {
            let shared = &self.shared;
            tokio::select! {
                biased;
                _ = shared.socket.entry.retired.cancelled() => Err(shared.cancelled()),
                result = poll_fn(|cx| {
                    let mut prepared = match shared.socket.prepare_poll(super::wake_relay::Direction::Read, cx) {
                        Ok(prepared) => prepared,
                        Err(error) => return std::task::Poll::Ready(Err(error)),
                    };
                    let retired = shared.lock();
                    if let Err(error) = shared.check(*retired) {
                        return std::task::Poll::Ready(Err(error));
                    }
                    let (result, observer) =
                        shared.socket.poll_recv_with_orig_dst_unobserved(&prepared, bytes);
                    drop(retired);
                    if let std::task::Poll::Ready(ref res) = result {
                        if let Some(observer) = observer.as_deref() {
                            match res {
                                Ok((size, _, _)) => observer.received_datagram(*size),
                                Err(_) => observer.error(),
                            }
                        }
                    }
                    prepared.pending(result.is_pending());
                    result
                }) => result,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = bytes;
            Err(std_io::Error::new(
                std_io::ErrorKind::Unsupported,
                "recv_from_with_orig_dst requires Linux IP_RECVORIGDSTADDR",
            ))
        }
    }
}
#[derive(Clone)]
pub struct DatagramListenerIdentity(std::sync::Weak<Shared>);
impl DatagramListenerIdentity {
    pub fn same_listener(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}
impl ControlledDatagramListenerTx {
    #[cfg(all(test, unix))]
    pub(crate) fn is_protected_at_bind(&self) -> bool {
        self.shared.socket.is_protected_at_bind()
    }
    pub fn identity(&self) -> DatagramListenerIdentity {
        DatagramListenerIdentity(Arc::downgrade(&self.shared))
    }

    pub fn local_addr(&self) -> std_io::Result<SocketAddr> {
        self.shared.socket.local_addr()
    }
    pub async fn send_to_addr(&self, bytes: &[u8], peer: SocketAddr) -> std_io::Result<usize> {
        let shared = &self.shared;
        shared.check(*shared.lock())?;
        let _admission = shared.sends.try_acquire().map_err(|_| {
            std_io::Error::new(
                std_io::ErrorKind::WouldBlock,
                "UDP listener send capacity exhausted",
            )
        })?;
        tokio::select! {
            biased;
            _ = shared.socket.entry.retired.cancelled() => Err(shared.cancelled()),
            result = async {
                // Tokio UDP stores one writer waker. Keep only one actual
                // native send poll active; waiting clones own bounded permits.
                let _writer = shared.writer.lock().await;
                poll_fn(|cx| {
                    let mut prepared = match shared.socket.prepare_poll(super::wake_relay::Direction::Write, cx) {
                        Ok(prepared) => prepared,
                        Err(error) => return std::task::Poll::Ready(Err(error)),
                    };
                    let retired = shared.lock();
                    if let Err(error) = shared.check(*retired) {
                        return std::task::Poll::Ready(Err(error));
                    }
                    let (result, observer) = shared.socket.poll_send_guarded(
                        &prepared,
                        bytes,
                        peer,
                        shared.egress.as_ref(),
                    );
                    drop(retired);
                    super::observation::send(observer, &result);
                    prepared.pending(result.is_pending());
                    result
                }).await
            } => result,
        }
    }
    /// Send a transparent UDP reply from a host-owned bounded `IP_TRANSPARENT` socket
    /// bound to `orig_dst` toward `client_src`.
    pub async fn send_from_orig_dst(
        &self,
        bytes: &[u8],
        orig_dst: SocketAddr,
        client_src: SocketAddr,
    ) -> std_io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            let shared = &self.shared;
            shared.check(*shared.lock())?;
            let _admission = shared.sends.try_acquire().map_err(|_| {
                std_io::Error::new(
                    std_io::ErrorKind::WouldBlock,
                    "UDP listener send capacity exhausted",
                )
            })?;
            let reply_socket = shared
                .transparent_replies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_bind(orig_dst)?;
            let result = tokio::select! {
                biased;
                _ = shared.socket.entry.retired.cancelled() => Err(shared.cancelled()),
                result = reply_socket.send_to(bytes, client_src) => result,
            };
            let observer = shared.socket.observer();
            if let Some(observer) = observer.as_deref() {
                match &result {
                    Ok(size) => observer.sent_datagram(*size),
                    Err(_) => observer.error(),
                }
            }
            result
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (bytes, orig_dst, client_src);
            Err(std_io::Error::new(
                std_io::ErrorKind::Unsupported,
                "transparent UDP reply requires Linux IP_TRANSPARENT",
            ))
        }
    }
}
impl ControlledDatagramListenerControl {
    /// A persistent packet-policy restoration fault is separate from native
    /// close confirmation. Closing the original does not erase this source.
    pub fn packet_failure(&self) -> Option<Arc<std_io::Error>> {
        self.shared.packet_failure()
    }
    pub fn reservation(&self) -> DatagramReservationId {
        self.shared.socket.reservation()
    }
    /// Revoke all views, waking both native I/O and writer-lock waiters. This
    /// is admission retirement, with no claim that the descriptor has closed.
    pub fn revoke(&self) {
        let mut retired = self.shared.lock();
        *retired = true;
        drop(retired);
        self.shared.socket.entry.retire_io();
    }
    /// Serialize against actual I/O polls and close the same owned original.
    /// Unknown results retain the original source and reservation in the owner.
    pub fn close(&mut self) -> Result<DatagramCloseReceipt, Arc<std_io::Error>> {
        let mut retired = self.shared.lock();
        *retired = true;
        drop(retired);
        self.shared.socket.entry.retire_io();
        #[cfg(target_os = "linux")]
        self.shared
            .transparent_replies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close_all();
        self.shared.socket.close()
    }
    /// Observation mutates the already owned original, even if callbacks panic.
    pub fn set_observer(
        &mut self,
        observer: Option<Arc<dyn zero_traits::IoObserver>>,
    ) -> std_io::Result<()> {
        let retired = self.shared.lock();
        self.shared.check(*retired)?;
        let old = self.shared.socket.replace_observer(observer.clone())?;
        drop(retired);
        super::observation::boundary(&observer, old);
        Ok(())
    }
}

/// Only actual RX/TX capabilities count here. A native close controller or an
/// observer may persist independently and cannot pretend to be an IO user.
pub(super) struct ListenerUsers {
    rx: std::sync::atomic::AtomicBool,
    tx: std::sync::atomic::AtomicUsize,
    changed: Arc<tokio::sync::Notify>,
}
impl ListenerUsers {
    pub(super) fn returned(&self) -> bool {
        !self.rx.load(std::sync::atomic::Ordering::Acquire)
            && self.tx.load(std::sync::atomic::Ordering::Acquire) == 0
    }
}
struct ListenerRxUser(Arc<ListenerUsers>);
struct ListenerTxUser(Arc<ListenerUsers>);
impl Drop for ListenerRxUser {
    fn drop(&mut self) {
        self.0.rx.store(false, std::sync::atomic::Ordering::Release);
        self.0.changed.notify_waiters();
    }
}
impl Drop for ListenerTxUser {
    fn drop(&mut self) {
        let before = self.0.tx.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        assert!(before != 0, "same actual UDP sender returned once");
        self.0.changed.notify_waiters();
    }
}
impl Clone for ControlledDatagramListenerTx {
    fn clone(&self) -> Self {
        self.user
            .0
            .tx
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |count| count.checked_add(1),
            )
            .expect("UDP sender identity capacity");
        Self {
            shared: self.shared.clone(),
            user: ListenerTxUser(self.user.0.clone()),
        }
    }
}
