//! Original native I/O; controlled mode keeps its FD in the same state owner.
use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
};
use zero_platform_tokio::{
    controlled_datagram::ControlledDatagramSocket, EgressInterface, TokioDatagramSocket,
};
pub(super) enum DirectDatagramIo {
    Raw(TokioDatagramSocket),
    Controlled(ControlledDatagramSocket),
    Bound(Box<zero_platform_tokio::contract::component::BoundDatagramSocket>),
}
impl DirectDatagramIo {
    pub(super) fn bound_guard(
        &self,
    ) -> Option<zero_platform_tokio::contract::component::DatagramBindingGuard> {
        match self {
            Self::Bound(socket) => Some(socket.guard()),
            _ => None,
        }
    }
    pub(super) fn bound_id(
        &self,
    ) -> Option<&zero_platform_tokio::contract::component::DatagramBindingId> {
        match self {
            Self::Bound(socket) => Some(socket.binding()),
            _ => None,
        }
    }
    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Raw(socket) => socket.local_addr(),
            Self::Bound(socket) => socket.local_addr(),
            Self::Controlled(socket) => socket.local_addr(),
        }
    }
    pub(super) fn egress_interface(&self) -> Option<&EgressInterface> {
        match self {
            Self::Raw(socket) => socket.egress_interface(),
            Self::Controlled(socket) => socket.egress_interface(),
            Self::Bound(socket) => socket.egress_interface(),
        }
    }
    pub(super) fn set_observer(
        &mut self,
        observer: Option<Arc<dyn zero_traits::IoObserver>>,
    ) -> io::Result<()> {
        match self {
            Self::Raw(socket) => {
                socket.set_observer(observer);
                Ok(())
            }
            Self::Controlled(socket) => socket.set_observer(observer),
            Self::Bound(socket) => socket.set_observer(observer),
        }
    }
    pub(super) async fn send_to_addr(&self, bytes: &[u8], peer: SocketAddr) -> io::Result<usize> {
        #[cfg(test)]
        if test_fault::should_fail_buffer_exhausted(peer, bytes) {
            return Err(zero_platform_tokio::buffer_exhausted_io_error());
        }
        match self {
            Self::Raw(socket) => socket.send_to_addr(bytes, peer).await,
            Self::Controlled(socket) => socket.send_to_addr(bytes, peer).await,
            Self::Bound(socket) => socket.send_to_addr(bytes, peer).await,
        }
    }
    pub(super) fn poll_recv_from_addr(
        &self,
        cx: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        match self {
            Self::Raw(socket) => socket.poll_recv_from_addr(cx, bytes),
            Self::Controlled(socket) => socket.poll_recv_from_addr(cx, bytes),
            Self::Bound(socket) => socket.poll_recv_from_addr(cx, bytes),
        }
    }
}

#[cfg(test)]
pub(crate) mod test_fault {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};

    struct Rule {
        id: u64,
        peer: SocketAddr,
        payload_prefix: Vec<u8>,
    }

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static RULES: OnceLock<Mutex<Vec<Rule>>> = OnceLock::new();

    fn rules() -> &'static Mutex<Vec<Rule>> {
        RULES.get_or_init(|| Mutex::new(Vec::new()))
    }

    pub(crate) struct BufferExhaustedGuard {
        id: u64,
    }

    impl Drop for BufferExhaustedGuard {
        fn drop(&mut self) {
            let mut guard = rules().lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|rule| rule.id != self.id);
        }
    }

    pub(crate) fn inject_buffer_exhausted(
        peer: SocketAddr,
        payload_prefix: &[u8],
    ) -> BufferExhaustedGuard {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let mut guard = rules().lock().unwrap_or_else(|e| e.into_inner());
        guard.push(Rule {
            id,
            peer,
            payload_prefix: payload_prefix.to_vec(),
        });
        BufferExhaustedGuard { id }
    }

    pub(super) fn should_fail_buffer_exhausted(peer: SocketAddr, bytes: &[u8]) -> bool {
        let Some(lock) = RULES.get() else {
            return false;
        };
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .any(|rule| rule.peer == peer && bytes.starts_with(&rule.payload_prefix))
    }
}
