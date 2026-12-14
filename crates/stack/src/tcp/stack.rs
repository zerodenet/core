use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::sync::{mpsc, Mutex};
use tracing::warn;
use zero_traits::{SocketAddress, TcpStack};

use super::{
    accept_wake, packet, Conn, ConnKey, RetransmissionResult, RetransmissionWait,
    TcpControlPackets, TcpSendControl, TcpState, UserTcpStream, MAX_TCP_CONNECTIONS,
};
use crate::packet_output::{PacketSender, WeakPacketSender};

pub(super) struct ReadyConn {
    pub(super) key: ConnKey,
    pub(super) id: u64,
    pub(super) stream: UserTcpStream,
    pub(super) src: SocketAddress,
    pub(super) dst: SocketAddress,
}

pub(super) struct TcpAcceptQueue {
    pub(super) receiver: mpsc::Receiver<ReadyConn>,
    pub(super) pending: Option<ReadyConn>,
}

#[derive(Default)]
pub(super) struct InboundConnections {
    entries: HashMap<ConnKey, Conn>,
    half_open: usize,
}

impl std::ops::Deref for InboundConnections {
    type Target = HashMap<ConnKey, Conn>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl InboundConnections {
    pub(super) fn half_open_count(&self) -> usize {
        self.half_open
    }

    pub(super) fn insert_syn(&mut self, key: ConnKey, conn: Conn) {
        let std::collections::hash_map::Entry::Vacant(slot) = self.entries.entry(key) else {
            unreachable!("new SYN must have a vacant tuple");
        };
        debug_assert!(conn.state == TcpState::SynReceived);
        slot.insert(conn);
        self.half_open += 1;
    }

    pub(super) fn get_for_feed(&mut self, key: &ConnKey) -> Option<(&mut Conn, &mut usize)> {
        Some((self.entries.get_mut(key)?, &mut self.half_open))
    }

    pub(super) fn remove(&mut self, key: &ConnKey) -> Option<Conn> {
        let conn = self.entries.remove(key)?;
        self.half_open -= usize::from(conn.state == TcpState::SynReceived);
        Some(conn)
    }

    fn retain(&mut self, mut keep: impl FnMut(&mut Conn) -> bool) {
        self.entries.retain(|_, conn| {
            let keep = keep(conn);
            self.half_open -= usize::from(!keep && conn.state == TcpState::SynReceived);
            keep
        });
    }
}

/// User-space TCP termination stack.
///
/// Implements [`TcpStack`].  Feed raw IP packets; accept established
/// connections.  Maintains a minimal per-connection TCP state machine
/// and emits response packets (SYN-ACK, ACK, FIN, RST) through an
/// internal outbound channel.
pub struct UserTcpStack {
    pub(super) connections: Arc<Mutex<InboundConnections>>,
    pub(super) accept_tx: mpsc::Sender<ReadyConn>,
    // The sole accept consumer may wait without holding the actual queue data
    // lock. Source pause must still observe that real queue while accept is Pending.
    accept_consumer: Mutex<()>,
    pub(super) accept_wake: accept_wake::AcceptWake,
    pub(super) accept_queue: StdMutex<TcpAcceptQueue>,
    pub(super) outbound: PacketSender,
    pub(super) control_packets: TcpControlPackets,
    pub(super) mss: u16,
    pub(super) task_spawner: crate::task_owner::TcpTaskSpawner,
}

impl UserTcpStack {
    /// The original Source main observes this same retained cause.
    pub fn output_failure(&self) -> Option<Arc<zero_traits::PacketDeriveError>> {
        self.control_packets.failure()
    }

    pub(crate) fn new(outbound: mpsc::Sender<Vec<u8>>, mss: u16) -> Self {
        Self::new_output(outbound.into(), mss)
    }

    /// One retransmission worker per existing connection plus its single
    /// control-packet worker. A host may grant this finite aggregate ceiling.
    pub const BACKGROUND_TASK_LIMIT: usize = MAX_TCP_CONNECTIONS + 1;

    pub(crate) fn new_output(outbound: PacketSender, mss: u16) -> Self {
        Self::new_output_with_tasks(outbound, mss, crate::task_owner::TcpTaskSpawner::default())
    }

    pub(crate) fn new_output_with_tasks(
        outbound: PacketSender,
        mss: u16,
        task_spawner: crate::task_owner::TcpTaskSpawner,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<ReadyConn>(64);
        let control_packets =
            TcpControlPackets::new_with_tasks(outbound.clone(), task_spawner.clone());
        Self {
            connections: Arc::new(Mutex::new(InboundConnections::default())),
            accept_tx: tx,
            accept_consumer: Mutex::new(()),
            accept_wake: accept_wake::AcceptWake::default(),
            accept_queue: StdMutex::new(TcpAcceptQueue {
                receiver: rx,
                pending: None,
            }),
            outbound,
            control_packets,
            mss,
            task_spawner,
        }
    }

    /// Queue a control response without awaiting while connection state is locked.
    pub(super) fn send_response(&self, pkt: packet::TcpPacketSpec<'_>) {
        self.control_packets.try_send_spec(pkt);
    }

    /// Remove connections idle beyond `timeout`.
    pub async fn cleanup_idle(&self, timeout: std::time::Duration) {
        let locked = self.connections.lock().await;
        let _accept_notifications = self.accept_wake.defer();
        #[cfg(feature = "packet-memory")]
        let _memory_notifications = self.outbound.defer_memory_notifications();
        let mut conns = locked;
        conns.retain(|conn| {
            let keep = conn.last_active.elapsed() < timeout;
            if !keep {
                conn.send_control.expire();
            }
            keep
        });
    }
}

pub(super) trait WorkerConnections: Send {
    fn retire_if_current(&mut self, key: &ConnKey, id: u64);
}

impl WorkerConnections for InboundConnections {
    fn retire_if_current(&mut self, key: &ConnKey, id: u64) {
        if self.get(key).is_some_and(|conn| conn.id == id) {
            self.remove(key);
        }
    }
}

impl WorkerConnections for HashMap<ConnKey, Conn> {
    fn retire_if_current(&mut self, key: &ConnKey, id: u64) {
        if self.get(key).is_some_and(|conn| conn.id == id) {
            self.remove(key);
        }
    }
}

pub(super) async fn run_retransmission_worker(
    connections: std::sync::Weak<Mutex<impl WorkerConnections>>,
    key: ConnKey,
    connection_id: u64,
    send_control: Arc<TcpSendControl>,
    outbound: WeakPacketSender,
) {
    loop {
        let notified = send_control.retransmission_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        match send_control.retransmission_wait(Instant::now()) {
            RetransmissionWait::Stopped => {
                // A dropped stream stops its worker. Retire the matching entry
                // so late payload cannot keep an abandoned receive buffer alive.
                // Never remove a replacement connection with the same tuple.
                if let Some(connections) = connections.upgrade() {
                    connections
                        .lock()
                        .await
                        .retire_if_current(&key, connection_id);
                }
                return;
            }
            RetransmissionWait::Idle => notified.await,
            RetransmissionWait::Delay(delay) if delay.is_zero() => {
                // Ensure a continuously due retransmission loop yields to cancellation
                // and peer tasks instead of starving ScopedWorkers shutdown.
                tokio::task::yield_now().await;
            }
            RetransmissionWait::Delay(delay) => {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = notified => {}
                }
            }
        }

        let Some(outbound) = outbound.upgrade() else {
            send_control.stop();
            if let Some(connections) = connections.upgrade() {
                connections
                    .lock()
                    .await
                    .retire_if_current(&key, connection_id);
            }
            return;
        };
        if matches!(
            send_control.retransmit_due(&outbound, Instant::now()),
            RetransmissionResult::Failed
        ) {
            send_control.wake_io();
            warn!(
                ?key,
                connection_id,
                error = ?send_control.io_error(),
                "user TCP retransmission failed"
            );
            if let Some(connections) = connections.upgrade() {
                connections
                    .lock()
                    .await
                    .retire_if_current(&key, connection_id);
            }
            return;
        }
    }
}

impl TcpStack for UserTcpStack {
    type Connection = UserTcpStream;

    async fn feed(&self, packet: &[u8]) {
        self.feed_with_peer(packet, None).await;
    }

    async fn accept(&self) -> Option<(Self::Connection, SocketAddress, SocketAddress)> {
        let _consumer = self.accept_consumer.lock().await;
        loop {
            let (key, connection_id) = std::future::poll_fn(|cx| {
                self.accept_wake.register(cx.waker());
                let _notifications = self.accept_wake.defer();
                let wake = self.accept_wake.waker();
                let mut queue = self.accept_queue.lock().expect("TCP accept queue poisoned");
                if queue.pending.is_none() {
                    let mut actual = Context::from_waker(&wake);
                    match queue.receiver.poll_recv(&mut actual) {
                        Poll::Ready(Some(ready)) => queue.pending = Some(ready),
                        Poll::Ready(None) => return Poll::Ready(None),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                let ready = queue.pending.as_ref().expect("same actual accept entry");
                Poll::Ready(Some((ready.key, ready.id)))
            })
            .await?;
            let is_current = self.connections.lock().await.get(&key).is_some_and(|conn| {
                conn.id == connection_id
                    && matches!(conn.state, TcpState::Established | TcpState::CloseWait)
            });
            if !is_current {
                // Return the stale original outside the queue data lock: stream
                // cleanup may synchronously wake the original stack producer.
                let stale = self
                    .accept_queue
                    .lock()
                    .expect("TCP accept queue poisoned")
                    .pending
                    .take();
                drop(stale);
                tracing::debug!(
                    ?key,
                    connection_id,
                    "discarding stale user TCP accept entry"
                );
                continue;
            }
            // No await may occur between taking the connection and returning it.
            // Keeping the dequeued value in `queue.pending` across the async
            // validation above makes this accept operation cancellation-safe.
            let ready = self
                .accept_queue
                .lock()
                .expect("TCP accept queue poisoned")
                .pending
                .take()
                .expect("validated TCP accept entry is pending");
            tracing::trace!(
                source = ?ready.src,
                destination = ?ready.dst,
                connection_id = ready.id,
                "user TCP connection accepted"
            );
            return Some((ready.stream, ready.src, ready.dst));
        }
    }
}
