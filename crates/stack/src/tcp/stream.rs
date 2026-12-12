use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use super::{
    key_reversed, output, packet, tcp_flags, Conn, ConnKey, TcpControlPackets, TcpReceiveBuffer,
    TcpSendControl,
};
use crate::packet_output::{PacketPermit, PacketSender};

/// A TCP stream bridging the user-space stack to the proxy pipeline.
///
/// - `AsyncRead` returns data received from the application (via TUN).
/// - `AsyncWrite` wraps data in TCP segments and sends them through
///   the outbound packet channel (back to TUN).
pub struct UserTcpStream {
    pub(super) peer_identity: Option<Arc<str>>,
    /// Data from application (proxy reads this).
    pub(super) read: StdMutex<TcpRead>,
    /// Connection metadata + outbound writer (proxy writes this).
    pub(super) write: StdMutex<TcpWrite>,
}

pub(super) struct TcpRead {
    receive_buffer: Arc<TcpReceiveBuffer>,
    send_control: Arc<TcpSendControl>,
    control_packets: TcpControlPackets,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    sport: u16,
    dport: u16,
    snd_nxt: Arc<AtomicU32>,
    rcv_nxt: Arc<AtomicU32>,
    mss: u16,
}

pub(super) struct TcpWrite {
    /// Outbound packet channel (→ TUN writer task).
    outbound: PacketSender,
    control_packets: TcpControlPackets,
    /// Our IP (server side).
    src_ip: IpAddr,
    /// Application IP (client side).
    dst_ip: IpAddr,
    sport: u16,
    dport: u16,
    /// Next send sequence.
    snd_nxt: Arc<AtomicU32>,
    send_control: Arc<TcpSendControl>,
    /// Receive sequence (for ACK number).
    rcv_nxt: Arc<AtomicU32>,
    receive_buffer: Arc<TcpReceiveBuffer>,
    /// Have we sent FIN?
    fin_sent: Arc<AtomicBool>,
    mss: u16,
    outbound_reservation: Option<OutboundReservation>,
    memory_wait: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    memory_retry: Option<std::task::Waker>,
}

type OutboundReservation =
    Pin<Box<dyn Future<Output = Result<PacketPermit, mpsc::error::SendError<()>>> + Send>>;

impl TcpWrite {
    pub(super) fn new(
        outbound: PacketSender,
        control_packets: TcpControlPackets,
        conn_key: &ConnKey,
        conn: &Conn,
        mss: u16,
    ) -> Self {
        let rev = key_reversed(conn_key);
        let value = Self {
            outbound: outbound.with_observer(conn.observer.clone()),
            control_packets: control_packets.with_observer(conn.observer.clone()),
            src_ip: rev.0,
            dst_ip: rev.2,
            sport: rev.1,
            dport: rev.3,
            snd_nxt: Arc::clone(&conn.snd_nxt),
            send_control: Arc::clone(&conn.send_control),
            rcv_nxt: Arc::clone(&conn.rcv_nxt),
            receive_buffer: Arc::clone(&conn.receive_buffer),
            fin_sent: Arc::clone(&conn.fin_sent),
            mss,
            outbound_reservation: None,
            memory_wait: None,
            memory_retry: None,
        };
        value.refresh_persist_packet();
        value
    }

    fn refresh_persist_packet(&self) {
        // RFC 1122 §4.2.3.6: a 0-byte ACK at `snd_nxt - 1` triggers an immediate
        // window-update ACK from Windows/Linux/macOS TCP stacks when `peer_window == 0`,
        // whereas an empty ACK at `snd_nxt` is silently ignored per RFC 793.
        if let Err(source) = self.send_control.set_persist_spec(
            packet::TcpPacketSpec {
                source: self.src_ip,
                destination: self.dst_ip,
                source_port: self.sport,
                destination_port: self.dport,
                sequence: self.snd_nxt.load(Ordering::Acquire).wrapping_sub(1),
                acknowledgment: self.rcv_nxt.load(Ordering::Acquire),
                flags: tcp_flags::ACK,
                window: self.receive_buffer.window(),
                mss: None,
                window_scale: None,
                sack_permitted: false,
                timestamps: self.send_control.outgoing_timestamps(),
                sack_blocks: &[],
                payload: &[],
            },
            &self.outbound,
        ) {
            self.control_packets.reject_storage(source);
        }
    }

    fn prepare_cached(
        &mut self,
        cx: &mut Context<'_>,
        spec: packet::TcpPacketSpec<'_>,
    ) -> Poll<io::Result<output::CachedPacket>> {
        if self.memory_wait.is_none() {
            self.memory_wait = self.outbound.memory_changed();
        }
        if self
            .memory_wait
            .as_mut()
            .is_some_and(|wait| wait.as_mut().poll(cx).is_ready())
        {
            self.memory_wait = self.outbound.memory_changed();
            if self
                .memory_wait
                .as_mut()
                .is_some_and(|wait| wait.as_mut().poll(cx).is_ready())
            {
                // A second real change can race another producer taking the
                // freed credit. Never retain an already completed future.
                self.memory_wait = None;
                self.memory_retry = Some(cx.waker().clone());
            }
        }
        match output::CachedPacket::build(spec, &self.outbound) {
            Ok(packet) => {
                self.memory_wait = None;
                self.memory_retry = None;
                Poll::Ready(Ok(packet))
            }
            Err(zero_traits::PacketDeriveError::Busy)
                if self.memory_wait.is_some() || self.memory_retry.is_some() =>
            {
                Poll::Pending
            }
            Err(source) => {
                self.memory_wait = None;
                self.memory_retry = None;
                Poll::Ready(Err(io::Error::other(source)))
            }
        }
    }

    fn poll_outbound_permit(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<PacketPermit>> {
        let first_poll = self.outbound_reservation.is_none();
        if first_poll {
            self.outbound_reservation = Some(Box::pin(self.outbound.clone().reserve_owned()));
        }
        let reservation = self
            .outbound_reservation
            .as_mut()
            .expect("TCP outbound reservation present");
        match reservation.as_mut().poll(cx) {
            Poll::Pending => {
                if first_poll {
                    if let Some(owner) = self.outbound.telemetry() {
                        owner.record_tcp_output_backpressure();
                    }
                }
                Poll::Pending
            }
            Poll::Ready(Ok(permit)) => {
                self.outbound_reservation.take();
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.outbound_reservation.take();
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "local TUN packet transport closed",
                )))
            }
        }
    }
}

impl UserTcpStream {
    /// Opaque identity supplied by the authenticated IP device at SYN admission.
    pub fn peer_identity(&self) -> Option<Arc<str>> {
        self.peer_identity.clone()
    }

    pub(super) fn new(receive_buffer: Arc<TcpReceiveBuffer>, write: TcpWrite) -> Self {
        let send_control = Arc::clone(&write.send_control);
        Self {
            read: StdMutex::new(TcpRead {
                receive_buffer,
                send_control,
                control_packets: write.control_packets.clone(),
                src_ip: write.src_ip,
                dst_ip: write.dst_ip,
                sport: write.sport,
                dport: write.dport,
                snd_nxt: Arc::clone(&write.snd_nxt),
                rcv_nxt: Arc::clone(&write.rcv_nxt),
                mss: write.mss,
            }),
            write: StdMutex::new(write),
            peer_identity: None,
        }
    }

    pub(super) fn poll_read_inner(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let locked = self.read.lock().expect("TCP read lock poisoned");
        #[cfg(feature = "packet-memory")]
        let _memory_notifications = locked.control_packets.defer_memory_notifications();
        let read = locked;
        if let Some(error) = read.send_control.io_error() {
            return Poll::Ready(Err(error));
        }
        let (result, reopened) = read.receive_buffer.poll_read(cx, buf, read.mss);
        if reopened {
            let ack_num = read.rcv_nxt.load(Ordering::Acquire);
            read.send_control.record_ack_sent(ack_num);
            let (sack_buf, sack_count) = read
                .receive_buffer
                .sack_blocks(ack_num, read.send_control.max_sack_blocks());
            let update = packet::TcpPacketSpec {
                source: read.src_ip,
                destination: read.dst_ip,
                source_port: read.sport,
                destination_port: read.dport,
                sequence: read.snd_nxt.load(Ordering::Acquire),
                acknowledgment: ack_num,
                flags: tcp_flags::ACK,
                window: read.receive_buffer.window(),
                mss: None,
                window_scale: None,
                sack_permitted: false,
                timestamps: read.send_control.outgoing_timestamps(),
                sack_blocks: &sack_buf[..sack_count],
                payload: &[],
            };
            read.control_packets.try_send_spec(update);
        }
        match result {
            Poll::Ready(()) => Poll::Ready(Ok(())),
            Poll::Pending => {
                read.send_control.register_reader(cx.waker());
                if let Some(error) = read.send_control.io_error() {
                    Poll::Ready(Err(error))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    pub(super) fn poll_write_inner(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let locked = self.write.lock().expect("TCP write lock poisoned");
        #[cfg(feature = "packet-memory")]
        let _memory_notifications = locked.outbound.defer_memory_notifications();
        let mut w = locked;
        if w.fin_sent.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            )));
        }
        if let Some(error) = w.send_control.io_error() {
            return Poll::Ready(Err(error));
        }
        let snd_nxt = w.snd_nxt.load(Ordering::Acquire);
        let mut available = w.send_control.available_window(snd_nxt);
        if available == 0 {
            w.send_control.register_writer(cx.waker());
            available = w.send_control.available_window(snd_nxt);
            if available == 0 {
                return Poll::Pending;
            }
        }
        let effective_mss = w
            .mss
            .min(w.send_control.path_mss())
            .saturating_sub(w.send_control.option_overhead())
            .max(1);
        let count = data
            .len()
            .min(usize::from(effective_mss))
            .min(available as usize);
        let ack_num = w.rcv_nxt.load(Ordering::Acquire);
        let spec = packet::TcpPacketSpec {
            source: w.src_ip,
            destination: w.dst_ip,
            source_port: w.sport,
            destination_port: w.dport,
            sequence: snd_nxt,
            acknowledgment: ack_num,
            flags: tcp_flags::PSH | tcp_flags::ACK,
            window: w.receive_buffer.window(),
            mss: None,
            window_scale: None,
            sack_permitted: false,
            timestamps: w.send_control.outgoing_timestamps(),
            sack_blocks: &[],
            payload: &data[..count],
        };
        let permit = match w.poll_outbound_permit(cx) {
            Poll::Ready(Ok(permit)) => permit,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        let packet = match w.prepare_cached(cx, spec) {
            Poll::Ready(Ok(packet)) => packet,
            Poll::Ready(Err(source)) => return Poll::Ready(Err(source)),
            Poll::Pending => {
                let retry = w.memory_retry.take();
                drop(w);
                if let Some(retry) = retry {
                    retry.wake();
                }
                return Poll::Pending;
            }
        };
        let outgoing = match packet.outgoing() {
            Ok(packet) => packet,
            Err(source) => return Poll::Ready(Err(io::Error::other(source))),
        };
        let sequence_end = snd_nxt.wrapping_add(count as u32);
        w.snd_nxt.store(sequence_end, Ordering::Release);
        w.send_control.record_ack_sent(ack_num);
        w.send_control
            .track_segment(snd_nxt, sequence_end, packet.clone());
        w.refresh_persist_packet();
        permit.send_buffer(outgoing);
        Poll::Ready(Ok(count))
    }
}

impl Drop for UserTcpStream {
    fn drop(&mut self) {
        let Ok(w) = self.write.lock() else {
            return;
        };
        if w.fin_sent.load(Ordering::Acquire) || w.send_control.io_error().is_some() {
            return;
        }
        let reset = packet::TcpPacketSpec {
            source: w.src_ip,
            destination: w.dst_ip,
            source_port: w.sport,
            destination_port: w.dport,
            sequence: w.snd_nxt.load(Ordering::Acquire),
            acknowledgment: w.rcv_nxt.load(Ordering::Acquire),
            flags: tcp_flags::RST | tcp_flags::ACK,
            window: w.receive_buffer.window(),
            mss: None,
            window_scale: None,
            sack_permitted: false,
            timestamps: w.send_control.outgoing_timestamps(),
            sack_blocks: &[],
            payload: &[],
        };
        if w.control_packets.try_send_spec(reset) {
            w.fin_sent.store(true, Ordering::Release);
        }
        w.send_control.stop();
    }
}

impl AsyncRead for UserTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read_inner(cx, buf)
    }
}

impl AsyncWrite for UserTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.as_ref().get_ref().poll_write_inner(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let locked = self.write.lock().expect("TCP write lock poisoned");
        #[cfg(feature = "packet-memory")]
        let _memory_notifications = locked.outbound.defer_memory_notifications();
        let mut w = locked;
        if w.fin_sent.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = w.send_control.io_error() {
            return Poll::Ready(Err(error));
        }
        let snd_nxt = w.snd_nxt.load(Ordering::Acquire);
        let mut available = w.send_control.available_window(snd_nxt);
        if available == 0 {
            w.send_control.register_writer(cx.waker());
            available = w.send_control.available_window(snd_nxt);
            if available == 0 {
                return Poll::Pending;
            }
        }
        let spec = packet::TcpPacketSpec {
            source: w.src_ip,
            destination: w.dst_ip,
            source_port: w.sport,
            destination_port: w.dport,
            sequence: snd_nxt,
            acknowledgment: w.rcv_nxt.load(Ordering::Acquire),
            flags: tcp_flags::FIN | tcp_flags::ACK,
            window: w.receive_buffer.window(),
            mss: None,
            window_scale: None,
            sack_permitted: false,
            timestamps: w.send_control.outgoing_timestamps(),
            sack_blocks: &[],
            payload: &[],
        };
        let permit = match w.poll_outbound_permit(cx) {
            Poll::Ready(Ok(permit)) => permit,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        let packet = match w.prepare_cached(cx, spec) {
            Poll::Ready(Ok(packet)) => packet,
            Poll::Ready(Err(source)) => return Poll::Ready(Err(source)),
            Poll::Pending => {
                let retry = w.memory_retry.take();
                drop(w);
                if let Some(retry) = retry {
                    retry.wake();
                }
                return Poll::Pending;
            }
        };
        let outgoing = match packet.outgoing() {
            Ok(packet) => packet,
            Err(source) => return Poll::Ready(Err(io::Error::other(source))),
        };
        let sequence_end = snd_nxt.wrapping_add(1);
        w.snd_nxt.store(sequence_end, Ordering::Release);
        w.send_control
            .track_segment(snd_nxt, sequence_end, packet.clone());
        w.refresh_persist_packet();
        permit.send_buffer(outgoing);
        w.fin_sent.store(true, Ordering::Release);
        Poll::Ready(Ok(()))
    }
}
