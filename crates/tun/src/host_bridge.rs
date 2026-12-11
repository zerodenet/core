//! Host-driven in-memory packet bridge for mobile VPN extensions.
//!
//! Designed for iOS `NEPacketTunnelProvider` (`NEPacketTunnelFlow.readPackets`
//! / `writePackets` — 100% App Store compliant without private KVC) and for
//! cross-platform FFI/TUN testing on desktop hosts.
//!
//! Memory is strictly bounded by explicit packet queue capacities so a slow
//! host drain never triggers unbounded RSS growth under iOS 50 MiB jetsam.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};

use crate::{OwnedTunDevice, OwnedTunIdentity, TunCloseReceipt, TunDevice};

pub const DEFAULT_BRIDGE_RX_CAPACITY: usize = 256;
pub const DEFAULT_BRIDGE_TX_CAPACITY: usize = 256;
const MAX_IP_PACKET_BYTES: usize = 65_535;

/// Optional push callback invoked synchronously when the kernel emits an
/// outbound raw IP packet for the mobile host (e.g. `NEPacketTunnelFlow.writePackets`).
pub type OutboundPacketCallback = Arc<dyn Fn(&[u8]) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPacketError {
    Empty,
    TooLarge,
    QueueFull,
    Closed,
}

impl std::fmt::Display for HostPacketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("host packet is empty"),
            Self::TooLarge => f.write_str("host packet exceeds 65535 bytes"),
            Self::QueueFull => f.write_str("host inbound packet queue is full"),
            Self::Closed => f.write_str("host packet bridge is closed"),
        }
    }
}

impl std::error::Error for HostPacketError {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostPacketStats {
    pub rx_packets: u64,
    pub rx_dropped: u64,
    pub tx_packets: u64,
    pub tx_dropped: u64,
}

struct OutboundQueue {
    packets: VecDeque<Vec<u8>>,
    capacity: usize,
    closed: bool,
    callback: Option<OutboundPacketCallback>,
}

struct BridgeShared {
    outbound: Mutex<OutboundQueue>,
    outbound_condvar: Condvar,
    outbound_notify: Notify,
    closed: AtomicBool,
    reader: Mutex<Option<Waker>>,
    rx_packets: AtomicU64,
    rx_dropped: AtomicU64,
    tx_packets: AtomicU64,
    tx_dropped: AtomicU64,
}

impl BridgeShared {
    fn new(tx_capacity: usize) -> Self {
        Self {
            outbound: Mutex::new(OutboundQueue {
                packets: VecDeque::new(),
                capacity: tx_capacity.max(1),
                closed: false,
                callback: None,
            }),
            outbound_condvar: Condvar::new(),
            outbound_notify: Notify::new(),
            closed: AtomicBool::new(false),
            reader: Mutex::new(None),
            rx_packets: AtomicU64::new(0),
            rx_dropped: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            tx_dropped: AtomicU64::new(0),
        }
    }

    fn push_outbound(&self, packet: &[u8]) {
        let callback = {
            let mut queue = self
                .outbound
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if queue.closed {
                self.tx_dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if let Some(cb) = queue.callback.clone() {
                Some(cb)
            } else {
                if queue.packets.len() >= queue.capacity {
                    self.tx_dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                queue.packets.push_back(packet.to_vec());
                self.tx_packets.fetch_add(1, Ordering::Relaxed);
                self.outbound_condvar.notify_one();
                self.outbound_notify.notify_one();
                None
            }
        };
        if let Some(cb) = callback {
            self.tx_packets.fetch_add(1, Ordering::Relaxed);
            cb(packet);
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let reader = self
            .reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(reader) = reader {
            reader.wake();
        }
        let mut queue = self
            .outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queue.closed = true;
        queue.callback = None;
        self.outbound_condvar.notify_all();
        self.outbound_notify.notify_waiters();
    }
}

/// Host-side endpoint held by the mobile FFI / Swift / Kotlin bridge.
#[derive(Clone)]
pub struct HostPacketEndpoint {
    inbound_tx: mpsc::Sender<Vec<u8>>,
    shared: Arc<BridgeShared>,
}

impl std::fmt::Debug for HostPacketEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostPacketEndpoint")
            .field("closed", &self.is_closed())
            .field("stats", &self.stats())
            .finish()
    }
}

impl HostPacketEndpoint {
    /// Inject a raw IPv4/IPv6 packet captured by the mobile VPN host into Zero.
    ///
    /// Never blocks the host thread; returns [`HostPacketError::QueueFull`] if
    /// backpressure cap is reached.
    pub fn push_inbound(&self, packet: &[u8]) -> Result<(), HostPacketError> {
        if self.is_closed() {
            return Err(HostPacketError::Closed);
        }
        if packet.is_empty() {
            return Err(HostPacketError::Empty);
        }
        if packet.len() > MAX_IP_PACKET_BYTES {
            return Err(HostPacketError::TooLarge);
        }
        match self.inbound_tx.try_send(packet.to_vec()) {
            Ok(()) => {
                self.shared.rx_packets.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.shared.rx_dropped.fetch_add(1, Ordering::Relaxed);
                Err(HostPacketError::QueueFull)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.shared.closed.store(true, Ordering::Release);
                Err(HostPacketError::Closed)
            }
        }
    }

    /// Install or clear an outbound push callback. When set, outbound packets
    /// are delivered directly to the callback instead of being buffered in the
    /// pull queue.
    pub fn set_outbound_callback(&self, callback: Option<OutboundPacketCallback>) {
        let mut queue = self
            .shared
            .outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queue.callback = callback;
    }

    /// Non-blocking pop of one outbound raw IP packet produced by Zero.
    pub fn try_pop_outbound(&self) -> Option<Vec<u8>> {
        let mut queue = self
            .shared
            .outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queue.packets.pop_front()
    }

    /// Blocking pop with timeout for synchronous C/Swift/Kotlin drain loops.
    pub fn pop_outbound_timeout(&self, timeout: Duration) -> Option<Vec<u8>> {
        let mut queue = self
            .shared
            .outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(packet) = queue.packets.pop_front() {
            return Some(packet);
        }
        if queue.closed || timeout.is_zero() {
            return None;
        }
        let (mut queue, _) = self
            .shared
            .outbound_condvar
            .wait_timeout_while(queue, timeout, |q| q.packets.is_empty() && !q.closed)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queue.packets.pop_front()
    }

    /// Async pop of one outbound raw IP packet produced by Zero.
    pub async fn recv_outbound(&self) -> Option<Vec<u8>> {
        loop {
            let notified = self.shared.outbound_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut queue = self
                    .shared
                    .outbound
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(packet) = queue.packets.pop_front() {
                    return Some(packet);
                }
                if queue.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Close the host bridge, signaling EOF to both the kernel device and any
    /// waiting outbound drainers.
    pub fn close(&self) {
        self.shared.close();
    }

    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire) || self.inbound_tx.is_closed()
    }

    pub fn stats(&self) -> HostPacketStats {
        HostPacketStats {
            rx_packets: self.shared.rx_packets.load(Ordering::Relaxed),
            rx_dropped: self.shared.rx_dropped.load(Ordering::Relaxed),
            tx_packets: self.shared.tx_packets.load(Ordering::Relaxed),
            tx_dropped: self.shared.tx_dropped.load(Ordering::Relaxed),
        }
    }
}

/// Kernel-side TUN device backed by a [`HostPacketBridge`].
pub struct HostPacketDevice {
    name: String,
    mtu: u16,
    identity: OwnedTunIdentity,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    shared: Arc<BridgeShared>,
}

impl HostPacketDevice {
    pub fn mtu(&self) -> u16 {
        self.mtu
    }
}

impl AsyncRead for HostPacketDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        *self
            .shared
            .reader
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        if self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        match self.inbound_rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(packet)) => {
                if packet.len() > buf.remaining() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "host bridge read buffer smaller than packet",
                    )));
                }
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for HostPacketDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "host packet bridge is closed",
            )));
        }
        self.shared.push_outbound(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.close();
        Poll::Ready(Ok(()))
    }
}

impl TunDevice for HostPacketDevice {
    fn configure(&self, _addr: IpAddr, _mask: IpAddr, _mtu: u16) -> io::Result<()> {
        // Mobile VPN hosts configure interface addresses and routes via
        // NEPacketTunnelNetworkSettings / VpnService.Builder.
        Ok(())
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl OwnedTunDevice for HostPacketDevice {
    fn owned_identity(&self) -> OwnedTunIdentity {
        self.identity.clone()
    }

    fn close_owned(mut self) -> io::Result<TunCloseReceipt> {
        self.inbound_rx.close();
        self.shared.close();
        Ok(TunCloseReceipt::from_host_bridge(
            self.name.clone(),
            self.identity.clone(),
        ))
    }
}

impl Drop for HostPacketDevice {
    fn drop(&mut self) {
        // Wake host drainers on failed startup or abandoned I/O views. This
        // does not issue a receipt; only the original close owner can do so.
        self.shared.close();
    }
}

/// Factory for creating a paired kernel [`HostPacketDevice`] and host
/// [`HostPacketEndpoint`].
pub struct HostPacketBridge;

impl HostPacketBridge {
    pub fn pair(
        name: impl Into<String>,
        mtu: u16,
        rx_capacity: usize,
        tx_capacity: usize,
    ) -> (HostPacketDevice, HostPacketEndpoint) {
        let (inbound_tx, inbound_rx) = mpsc::channel(rx_capacity.max(1));
        let shared = Arc::new(BridgeShared::new(tx_capacity));
        let device = HostPacketDevice {
            name: name.into(),
            mtu,
            identity: OwnedTunIdentity::from_host_bridge(),
            inbound_rx,
            shared: shared.clone(),
        };
        let endpoint = HostPacketEndpoint { inbound_tx, shared };
        (device, endpoint)
    }
}

// ── One-shot registration for RuntimeHost PacketDeviceBinding::HostBridge ──

static NEXT_BRIDGE_ID: AtomicU64 = AtomicU64::new(1);
static PENDING_BRIDGES: OnceLock<Mutex<HashMap<u64, HostPacketDevice>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<u64, HostPacketDevice>> {
    PENDING_BRIDGES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Register a [`HostPacketDevice`] for one-shot consumption by `zero-runtime`
/// via `PacketDeviceBinding::HostBridge`.
pub fn register_host_packet_bridge(device: HostPacketDevice) -> u64 {
    let id = NEXT_BRIDGE_ID.fetch_add(1, Ordering::Relaxed);
    registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(id, device);
    id
}

/// Consume a previously registered [`HostPacketDevice`] exactly once.
pub fn take_host_packet_bridge(id: u64) -> Option<HostPacketDevice> {
    registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&id)
}

/// Drop an unconsumed [`HostPacketDevice`] if startup failed before acquisition.
pub fn drop_host_packet_bridge(id: u64) {
    if let Some(device) = take_host_packet_bridge(id) {
        let _ = device.close_owned();
    }
}

/// Persistent close owner for one acquired [`HostPacketDevice`], mirroring
/// `AdoptedTunOwner`'s explicit receipt lifecycle.
pub struct HostBridgeOwner {
    state: Mutex<HostBridgeState>,
}

enum HostBridgeState {
    Cold,
    Live {
        name: String,
        identity: OwnedTunIdentity,
        shared: Arc<BridgeShared>,
    },
    Closed(Arc<TunCloseReceipt>),
    NoNative,
}

/// Live I/O view transferred to `zero-runtime` while `HostBridgeOwner` retains
/// close authority and receipt issuance.
pub struct HostBridgeIo {
    device: HostPacketDevice,
}

impl HostBridgeIo {
    pub fn owned_identity(&self) -> &OwnedTunIdentity {
        &self.device.identity
    }
}

impl AsyncRead for HostBridgeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.device).poll_read(cx, buf)
    }
}

impl AsyncWrite for HostBridgeIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.device).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.device).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.device).poll_shutdown(cx)
    }
}

impl TunDevice for HostBridgeIo {
    fn configure(&self, addr: IpAddr, mask: IpAddr, mtu: u16) -> io::Result<()> {
        self.device.configure(addr, mask, mtu)
    }

    fn name(&self) -> &str {
        self.device.name()
    }
}

impl HostBridgeOwner {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(HostBridgeState::Cold),
        })
    }

    pub fn acquire(&self, bridge_id: u64) -> io::Result<HostBridgeIo> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !matches!(*state, HostBridgeState::Cold) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "host packet bridge owner already attempted acquisition",
            ));
        }
        let Some(device) = take_host_packet_bridge(bridge_id) else {
            *state = HostBridgeState::NoNative;
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "host packet bridge id was not registered or already consumed",
            ));
        };
        *state = HostBridgeState::Live {
            name: device.name.clone(),
            identity: device.identity.clone(),
            shared: device.shared.clone(),
        };
        Ok(HostBridgeIo { device })
    }

    pub fn stop(&self) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let HostBridgeState::Live { shared, .. } = &*state {
            shared.close();
        }
    }

    pub fn close(&self) -> Option<Arc<TunCloseReceipt>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match std::mem::replace(&mut *state, HostBridgeState::NoNative) {
            HostBridgeState::Cold | HostBridgeState::NoNative => None,
            HostBridgeState::Closed(receipt) => {
                *state = HostBridgeState::Closed(receipt.clone());
                Some(receipt)
            }
            HostBridgeState::Live {
                name,
                identity,
                shared,
            } => {
                shared.close();
                let receipt = Arc::new(TunCloseReceipt::from_host_bridge(name, identity));
                *state = HostBridgeState::Closed(receipt.clone());
                Some(receipt)
            }
        }
    }

    pub fn closed_receipt(&self) -> Option<Arc<TunCloseReceipt>> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*state {
            HostBridgeState::Closed(receipt) => Some(receipt.clone()),
            _ => None,
        }
    }

    pub fn is_known_no_native(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        matches!(*state, HostBridgeState::Cold | HostBridgeState::NoNative)
    }
}

#[cfg(test)]
mod tests;
