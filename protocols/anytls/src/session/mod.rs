//! AnyTLS v0.0.13 multiplexed session core (client & server).

mod driver;
mod stream;

pub use driver::IdleHook;
pub use stream::SessionStream;

use crate::padding::SharedPadding;
use crate::wire::{
    encode_frame, encode_socks_addr, encode_string_map, Command, PROGRAM_VERSION_NAME,
    PROTOCOL_VERSION,
};
use bytes::Bytes;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use stream::{StreamEntry, StreamShared};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use zero_core::request::Destination;
use zero_platform_tokio::contract::CancellationToken;
use zero_transport::pooled_driver::Driver;

pub(crate) const WRITE_QUEUE_CAP: usize = 256;
pub(crate) const DATA_PERMITS: usize = 128;
pub(crate) const STREAM_RX_CAP: usize = 64;
pub(crate) const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const SYN_ACK_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) enum WriteCommand {
    SetBuffering(bool),
    Control(Vec<u8>),
    AlertAndClose(Vec<u8>),
    Data {
        frame: Vec<u8>,
        _permit: OwnedSemaphorePermit,
    },
}

pub(crate) struct SessionCore {
    pub(crate) is_client: bool,
    pub(crate) seq: u64,
    closed: AtomicBool,
    pub(crate) cancel: CancellationToken,
    peer_version: AtomicU8,
    next_sid: AtomicU32,
    pub(crate) padding: SharedPadding,
    streams: Mutex<HashMap<u32, StreamEntry>>,
    pub(crate) write_tx: mpsc::Sender<WriteCommand>,
    pub(crate) data_permits: Arc<Semaphore>,
    syn_ack_deadline: Mutex<Option<Instant>>,
    pub(crate) syn_ack_notify: Notify,
    heart_waiters: Mutex<HashMap<u32, oneshot::Sender<()>>>,
    on_close: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl SessionCore {
    pub(crate) fn new(
        is_client: bool,
        seq: u64,
        padding: SharedPadding,
        cancel: CancellationToken,
    ) -> (Arc<Self>, mpsc::Receiver<WriteCommand>) {
        let (write_tx, write_rx) = mpsc::channel(WRITE_QUEUE_CAP);
        let core = Arc::new(Self {
            is_client,
            seq,
            closed: AtomicBool::new(false),
            cancel,
            peer_version: AtomicU8::new(0),
            next_sid: AtomicU32::new(0),
            padding,
            streams: Mutex::new(HashMap::new()),
            write_tx,
            data_permits: Arc::new(Semaphore::new(DATA_PERMITS)),
            syn_ack_deadline: Mutex::new(None),
            syn_ack_notify: Notify::new(),
            heart_waiters: Mutex::new(HashMap::new()),
            on_close: Mutex::new(None),
        });
        (core, write_rx)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    pub(crate) fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Acquire)
    }

    pub(crate) fn set_peer_version(&self, version: u8) {
        self.peer_version.store(version, Ordering::Release);
    }

    pub(crate) fn syn_ack_deadline(&self) -> Option<Instant> {
        *self
            .syn_ack_deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn arm_syn_ack_deadline(&self, timeout: Duration) {
        *self
            .syn_ack_deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + timeout);
        self.syn_ack_notify.notify_one();
    }

    pub(crate) fn clear_syn_ack_deadline(&self) {
        *self
            .syn_ack_deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.syn_ack_notify.notify_one();
    }

    pub(crate) fn enqueue_control_frame(&self, cmd: Command, sid: u32, data: &[u8]) {
        if let Ok(frame) = encode_frame(cmd, sid, data) {
            let _ = self.write_tx.try_send(WriteCommand::Control(frame));
        }
    }

    pub(crate) fn stream_sender(&self, sid: u32) -> Option<mpsc::Sender<Bytes>> {
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&sid)
            .map(|entry| entry.tx.clone())
    }

    pub(crate) fn remove_stream(&self, sid: u32) -> Option<StreamEntry> {
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&sid)
    }

    /// Server-side `cmdSYN(sid)` handling: ignores duplicate active `sid`.
    pub(crate) fn accept_remote_stream(self: &Arc<Self>, sid: u32) -> Option<SessionStream> {
        if self.is_closed() {
            return None;
        }
        let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        if streams.contains_key(&sid) {
            return None;
        }
        let (tx, rx) = mpsc::channel(STREAM_RX_CAP);
        let shared = Arc::new(StreamShared::new());
        streams.insert(
            sid,
            StreamEntry {
                tx,
                shared: shared.clone(),
            },
        );
        drop(streams);
        Some(SessionStream::new(sid, self.clone(), shared, rx))
    }

    /// Remote `cmdFIN(sid)`: deletes `sid` and closes locally WITHOUT echoing `cmdFIN`.
    pub(crate) fn close_stream_from_remote(&self, sid: u32) {
        if let Some(entry) = self.remove_stream(sid) {
            entry.shared.mark_remote_closed();
            drop(entry.tx);
        }
    }

    /// Client-side `cmdSYNACK(sid, err)` failure: closes stream with `remote: <err>` and sends `cmdFIN`.
    pub(crate) fn fail_stream_with_remote_error(&self, sid: u32, err: io::Error) {
        if let Some(entry) = self.remove_stream(sid) {
            entry.shared.set_error_if_empty(err);
            let was_closed = entry.shared.is_closed();
            entry.shared.mark_local_closed_no_fin();
            drop(entry.tx);
            if !was_closed && !self.is_closed() {
                self.enqueue_control_frame(Command::Fin, sid, &[]);
            }
        }
    }

    pub(crate) fn complete_heartbeat(&self, sid: u32) {
        let waiter = self
            .heart_waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&sid);
        if let Some(tx) = waiter {
            let _ = tx.send(());
        }
    }

    /// Idempotent whole-session close: closes all streams locally WITHOUT sending `cmdFIN`.
    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.cancel.cancel();
        self.data_permits.close();
        self.clear_syn_ack_deadline();

        let drained: Vec<StreamEntry> = {
            let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams.drain().map(|(_, entry)| entry).collect()
        };
        for entry in drained {
            entry.shared.mark_local_closed_no_fin();
            drop(entry.tx);
        }

        {
            let mut waiters = self.heart_waiters.lock().unwrap_or_else(|e| e.into_inner());
            waiters.clear();
        }

        let hook = self
            .on_close
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// Handle to an active client or server AnyTLS multiplexed session.
#[derive(Clone)]
pub struct SessionHandle {
    core: Arc<SessionCore>,
}

impl SessionHandle {
    /// Prepares a client session and its taskless driver (`pooled_driver::join`).
    /// Queues `cmdSettings` in initial buffered mode so packet 1 coalesces
    /// `[cmdSettings | cmdSYN(1) | cmdPSH(1, SocksAddr)]`.
    pub fn prepare_client<R, W>(
        reader: R,
        writer: W,
        seq: u64,
        padding: SharedPadding,
        cancel: CancellationToken,
        idle_check: Option<(Duration, IdleHook)>,
    ) -> (Self, Driver)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (core, write_rx) = SessionCore::new(true, seq, padding.clone(), cancel);

        // Buffer cmdSettings + cmdSYN(1) until the first cmdPSH(1, SocksAddr) flushes packet 1.
        let _ = core.write_tx.try_send(WriteCommand::SetBuffering(true));
        let md5_hex = padding.load().md5_hex().to_owned();
        let ver_str = PROTOCOL_VERSION.to_string();
        let settings = encode_string_map(&[
            ("v", &ver_str),
            ("client", PROGRAM_VERSION_NAME),
            ("padding-md5", &md5_hex),
        ]);
        core.enqueue_control_frame(Command::Settings, 0, &settings);

        let driver = driver::build_driver(core.clone(), reader, writer, write_rx, None, idle_check);
        (Self { core }, driver)
    }

    /// Prepares a server session, returning `(SessionHandle, incoming_streams_rx, Driver)`.
    pub fn prepare_server<R, W>(
        reader: R,
        writer: W,
        padding: SharedPadding,
        cancel: CancellationToken,
        stream_backlog: usize,
    ) -> (Self, mpsc::Receiver<SessionStream>, Driver)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (core, write_rx) = SessionCore::new(false, 0, padding, cancel);
        let (stream_tx, stream_rx) = mpsc::channel(stream_backlog.max(1));
        let driver = driver::build_driver(
            core.clone(),
            reader,
            writer,
            write_rx,
            Some(stream_tx),
            None,
        );
        (Self { core }, stream_rx, driver)
    }

    pub fn seq(&self) -> u64 {
        self.core.seq
    }

    pub fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    pub fn peer_version(&self) -> u8 {
        self.core.peer_version()
    }

    pub fn cancellation(&self) -> CancellationToken {
        self.core.cancel.clone()
    }

    pub fn set_on_close<F>(&self, hook: F)
    where
        F: FnOnce() + Send + 'static,
    {
        if self.is_closed() {
            hook();
            return;
        }
        *self.core.on_close.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
    }

    pub fn close(&self) {
        self.core.close();
    }

    /// Opens a raw client stream (`cmdSYN(sid)`), flushing packet 1 buffering after `cmdSYN`.
    pub fn open_raw_stream(&self) -> io::Result<SessionStream> {
        if !self.core.is_client {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only client sessions may open streams",
            ));
        }
        if self.core.is_closed() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }

        let sid = self.core.next_sid.fetch_add(1, Ordering::AcqRel) + 1;
        let (tx, rx) = mpsc::channel(STREAM_RX_CAP);
        let shared = Arc::new(StreamShared::new());
        {
            let mut streams = self.core.streams.lock().unwrap_or_else(|e| e.into_inner());
            if self.core.is_closed() {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            streams.insert(
                sid,
                StreamEntry {
                    tx,
                    shared: shared.clone(),
                },
            );
        }

        // Spec §2: arm 3-second cmdSYNACK deadline only when sid >= 2 && peer_version >= 2.
        if sid >= 2 && self.core.peer_version() >= 2 {
            self.core.arm_syn_ack_deadline(SYN_ACK_TIMEOUT);
        }

        let syn = encode_frame(Command::Syn, sid, &[])?;
        if self
            .core
            .write_tx
            .try_send(WriteCommand::Control(syn))
            .is_err()
        {
            self.core.remove_stream(sid);
            self.core.close();
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        // Disable initial packet 1 buffering right after cmdSYN(1), so the following
        // cmdPSH(1, SocksAddr) flushes [cmdSettings | cmdSYN(1) | cmdPSH(1, SocksAddr)].
        let _ = self
            .core
            .write_tx
            .try_send(WriteCommand::SetBuffering(false));

        Ok(SessionStream::new(sid, self.core.clone(), shared, rx))
    }

    /// Opens a client stream and immediately queues the RFC 1928 SOCKS5 destination address
    /// as a single `cmdPSH(sid, SocksAddr)` frame (coalescing packet 1 on `sid == 1`).
    pub fn open_stream(&self, destination: &Destination) -> io::Result<SessionStream> {
        let mut stream = self.open_raw_stream()?;
        let encoded_dest = encode_socks_addr(destination)?;
        if let Err(err) = stream.send_psh_now(&encoded_dest) {
            stream.close_local();
            self.core.close();
            return Err(err);
        }
        Ok(stream)
    }

    /// Sends `cmdHeartRequest(sid)` and awaits the matching `cmdHeartResponse(sid)`.
    pub async fn ping(&self, sid: u32, timeout: Duration) -> io::Result<()> {
        if self.core.is_closed() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut waiters = self
                .core
                .heart_waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            waiters.insert(sid, tx);
        }
        let _ = self
            .core
            .write_tx
            .try_send(WriteCommand::SetBuffering(false));
        let frame = encode_frame(Command::HeartRequest, sid, &[])?;
        if self
            .core
            .write_tx
            .try_send(WriteCommand::Control(frame))
            .is_err()
        {
            self.core
                .heart_waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&sid);
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }

        let cancel = self.core.cancel.clone();
        let res = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            res = tokio::time::timeout(timeout, rx) => match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
                Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
            },
        };
        if res.is_err() {
            self.core
                .heart_waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&sid);
        }
        res
    }
}
