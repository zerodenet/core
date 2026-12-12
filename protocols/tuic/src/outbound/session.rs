//! Authenticated outbound TUIC v5 QUIC session and UDP association channel.

use super::driver::{self, DeferredAuth, DeferredCreds, DriverConfig};
use super::profile::Profile;
use crate::fragment::{fragment_packet, AssembledPacket};
use crate::validation::UdpRelayMode;
use crate::wire::{encode_authenticate, encode_connect, encode_dissociate, WireAddress};
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;
use zero_core::request::Destination;
use zero_core::Address;
use zero_platform_tokio::contract::{
    context::{ConnectFact, ConnectObserver},
    dns::DnsGeneration,
    lifecycle::CloseReport,
    scope::{TaskClass, TaskJoinWitness, TaskRegistrar},
    CancellationToken, ChannelError, DeliveryState, Impact, Reason, SendFailure, Stage,
};
use zero_platform_tokio::controlled_datagram::metadata_pool::MetadataPoolOrigin;
use zero_transport::quic::owned::{OwnedBiStream, OwnedConnection, OwnedZeroRttAccepted};

const ASSOC_QUEUE_CAPACITY: usize = 64;

#[derive(Default)]
struct AssocTable {
    next_id: u16,
    stopped: bool,
    map: HashMap<u16, mpsc::Sender<AssembledPacket>>,
}

pub(super) struct SessionShared {
    session_weak: Mutex<Option<Weak<TuicSession>>>,
    assocs: Mutex<AssocTable>,
    pending_dissociates: Mutex<Vec<u16>>,
    pub(super) dissociate_notify: Notify,
    zero_rtt_outcome: watch::Sender<Option<bool>>,
}

impl SessionShared {
    fn new() -> Self {
        let (zero_rtt_outcome, _rx) = watch::channel(None);
        Self {
            session_weak: Mutex::new(None),
            assocs: Mutex::new(AssocTable::default()),
            pending_dissociates: Mutex::new(Vec::new()),
            dissociate_notify: Notify::new(),
            zero_rtt_outcome,
        }
    }

    pub(super) fn record_zero_rtt(&self, accepted: bool) {
        let _ = self.zero_rtt_outcome.send_replace(Some(accepted));
    }

    fn install_session(&self, weak: Weak<TuicSession>) {
        *self.session_weak.lock().unwrap() = Some(weak);
    }

    pub(super) fn has_active_tasks(&self) -> bool {
        let has_streams = self
            .session_weak
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|w| w.strong_count() > 1);
        if has_streams {
            return true;
        }
        !self.assocs.lock().unwrap().map.is_empty()
    }

    pub(super) fn has_assoc(&self, assoc_id: u16) -> bool {
        self.assocs.lock().unwrap().map.contains_key(&assoc_id)
    }

    pub(super) fn deliver(&self, packet: AssembledPacket) {
        let sender = self
            .assocs
            .lock()
            .unwrap()
            .map
            .get(&packet.assoc_id)
            .cloned();
        if let Some(sender) = sender {
            let _ = sender.try_send(packet);
        }
    }

    pub(super) fn drain_pending_dissociates(&self) -> Vec<u16> {
        std::mem::take(&mut *self.pending_dissociates.lock().unwrap())
    }

    pub(super) fn queue_dissociate(&self, assoc_id: u16) {
        self.pending_dissociates.lock().unwrap().push(assoc_id);
        self.dissociate_notify.notify_one();
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.assocs.lock().unwrap().stopped
    }

    pub(super) fn close_all(&self) {
        let retired = {
            let mut assocs = self.assocs.lock().unwrap();
            assocs.stopped = true;
            std::mem::take(&mut assocs.map)
        };
        drop(retired);
    }
}

/// Pending outbound TUIC v5 session installed in the pool before authentication completes.
pub struct TuicPendingSession {
    connection: OwnedConnection,
    zero_rtt: Option<OwnedZeroRttAccepted>,
    zero_rtt_pending: bool,
    shared: Arc<SessionShared>,
    driver_cancel: CancellationToken,
    driver_witness: Option<TaskJoinWitness>,
    udp_relay_mode: UdpRelayMode,
    max_udp_relay_packet_size: usize,
    udp_sessions_limit: NonZeroUsize,
    udp_pending_bytes: NonZeroUsize,
    attempted: bool,
    authenticated: bool,
}

impl TuicPendingSession {
    pub fn prepare(
        connection: OwnedConnection,
        profile: &Profile,
        udp_sessions_limit: NonZeroUsize,
        udp_pending_bytes: NonZeroUsize,
    ) -> Self {
        Self::prepare_with_zero_rtt(
            connection,
            None,
            profile,
            udp_sessions_limit,
            udp_pending_bytes,
        )
    }

    pub fn prepare_with_zero_rtt(
        connection: OwnedConnection,
        zero_rtt: Option<OwnedZeroRttAccepted>,
        profile: &Profile,
        udp_sessions_limit: NonZeroUsize,
        udp_pending_bytes: NonZeroUsize,
    ) -> Self {
        let zero_rtt_pending = zero_rtt.is_some();
        Self {
            connection,
            zero_rtt,
            zero_rtt_pending,
            shared: Arc::new(SessionShared::new()),
            driver_cancel: CancellationToken::new(),
            driver_witness: None,
            udp_relay_mode: profile.udp_relay_mode(),
            max_udp_relay_packet_size: profile.max_udp_relay_packet_size(),
            udp_sessions_limit,
            udp_pending_bytes,
            attempted: false,
            authenticated: false,
        }
    }

    pub async fn authenticate(
        &mut self,
        profile: &Profile,
        tasks: &TaskRegistrar,
    ) -> Result<(), ChannelError> {
        if self.attempted {
            return Err(error(Stage::Handshake, Reason::Revoked));
        }
        self.attempted = true;
        self.driver_cancel = tasks.cancellation().child_token();

        let deferred_auth = match self.zero_rtt.take() {
            Some(accepted) => {
                // True 0-RTT connection: rustls export_keying_material requires 1-RTT
                // completion, so defer Authenticate into the tracked session driver task
                // while allowing 0-RTT Connect/Packet streams immediately.
                Some(DeferredAuth {
                    accepted,
                    creds: DeferredCreds {
                        uuid: profile.uuid(),
                        password: profile.password().as_bytes().to_vec(),
                    },
                })
            }
            None => {
                let uuid = profile.uuid();
                let mut token = [0u8; 32];
                self.connection.export_keying_material(
                    &mut token,
                    &uuid,
                    profile.password().as_bytes(),
                )?;

                let frame = encode_authenticate(uuid, token);
                let mut uni = self.connection.open_uni().await?;
                uni.write_all(&frame)
                    .await
                    .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?;
                uni.finish()
                    .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?;
                drop(uni);
                None
            }
        };

        let driver_conn = self.connection.try_clone()?;
        let shared = self.shared.clone();
        let cancel = self.driver_cancel.clone();
        let cfg = DriverConfig {
            udp_relay_mode: profile.udp_relay_mode(),
            heartbeat: profile.heartbeat(),
            gc_interval: profile.gc_interval(),
            gc_lifetime: profile.gc_lifetime(),
            udp_pending_bytes: self.udp_pending_bytes.get(),
        };

        let (_, witness) = tasks
            .spawn_tracked(
                TaskClass::Auxiliary,
                driver::run(driver_conn, shared, cancel, cfg, deferred_auth),
            )
            .map_err(|source| error(Stage::Prepare, Reason::Capacity).with_source(source))?;

        self.driver_witness = Some(witness);
        self.authenticated = true;
        Ok(())
    }

    pub fn finalize(
        mut self,
        origin: Option<MetadataPoolOrigin>,
        dns_generation: Option<DnsGeneration>,
    ) -> (Arc<TuicSession>, Option<TaskJoinWitness>) {
        let witness = self.driver_witness.clone();
        let session = Arc::new(TuicSession {
            connection: self.connection,
            shared: self.shared,
            driver_cancel: self.driver_cancel,
            driver_witness: self.driver_witness.take(),
            native_origin: Mutex::new(origin),
            dns_generation,
            udp_relay_mode: self.udp_relay_mode,
            max_udp_relay_packet_size: self.max_udp_relay_packet_size,
            udp_sessions_limit: self.udp_sessions_limit,
            authenticated: self.authenticated,
            zero_rtt_pending: self.zero_rtt_pending,
        });
        session.shared.install_session(Arc::downgrade(&session));
        (session, witness)
    }

    pub fn request_stop(&self) {
        self.driver_cancel.cancel();
    }

    pub fn stop(&self) {
        self.request_stop();
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// Active authenticated outbound TUIC v5 QUIC session.
pub struct TuicSession {
    connection: OwnedConnection,
    shared: Arc<SessionShared>,
    driver_cancel: CancellationToken,
    driver_witness: Option<TaskJoinWitness>,
    native_origin: Mutex<Option<MetadataPoolOrigin>>,
    dns_generation: Option<DnsGeneration>,
    udp_relay_mode: UdpRelayMode,
    max_udp_relay_packet_size: usize,
    udp_sessions_limit: NonZeroUsize,
    authenticated: bool,
    zero_rtt_pending: bool,
}

impl TuicSession {
    pub fn is_ready(&self) -> bool {
        self.authenticated
            && !self.driver_cancel.is_cancelled()
            && !self.shared.is_stopped()
            && self.connection.close_reason().is_none()
    }

    /// Wait for the 0-RTT acceptance outcome on a 0-RTT session (`None` for 1-RTT sessions).
    pub async fn wait_zero_rtt_accepted(&self) -> Option<bool> {
        if !self.zero_rtt_pending {
            return None;
        }
        let mut rx = self.shared.zero_rtt_outcome.subscribe();
        loop {
            if let Some(accepted) = *rx.borrow_and_update() {
                return Some(accepted);
            }
            tokio::select! {
                biased;
                _ = self.driver_cancel.cancelled() => return *rx.borrow(),
                changed = rx.changed() => {
                    if changed.is_err() {
                        return *rx.borrow();
                    }
                }
            }
        }
    }

    pub fn native_origin(&self) -> Option<MetadataPoolOrigin> {
        self.native_origin.lock().unwrap().clone()
    }

    pub fn connection(&self) -> &OwnedConnection {
        &self.connection
    }

    pub fn udp_relay_mode(&self) -> UdpRelayMode {
        self.udp_relay_mode
    }

    pub fn driver_witness(&self) -> Option<TaskJoinWitness> {
        self.driver_witness.clone()
    }

    pub fn request_stop(&self) {
        self.driver_cancel.cancel();
    }

    pub fn stop(&self) {
        self.request_stop();
        self.shared.close_all();
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }

    pub async fn open_stream(
        &self,
        destination: &Destination,
        observer: Option<Arc<dyn ConnectObserver>>,
        session_id: Option<zero_core::component::SessionId>,
    ) -> Result<OwnedBiStream, ChannelError> {
        if !self.is_ready() {
            return Err(error(Stage::Prepare, Reason::Revoked));
        }
        let wire_addr = WireAddress::from_destination(destination)
            .map_err(|source| error(Stage::Prepare, Reason::InvalidConfig).with_source(source))?;
        let header = encode_connect(&wire_addr)
            .map_err(|source| error(Stage::Prepare, Reason::Protocol).with_source(source))?;

        let (mut tx, rx) = self.connection.open_bi().await?;
        tx.write_all(&header)
            .await
            .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?;
        if let Some(observer) = &observer {
            observer.record(session_id, ConnectFact::RequestSubmitted);
            observer.protocol_traffic(session_id, 0, 0);
        }
        Ok(OwnedBiStream::from_streams(
            self.connection.try_clone()?,
            tx,
            rx,
        ))
    }

    pub fn open_udp(self: &Arc<Self>) -> Result<TuicUdpChannel, ChannelError> {
        if !self.is_ready() {
            return Err(error(Stage::Prepare, Reason::Revoked));
        }
        if self.udp_relay_mode == UdpRelayMode::Native
            && self.connection.max_datagram_size().is_none()
        {
            return Err(error(Stage::Prepare, Reason::Unsupported));
        }

        let (assoc_id, rx) = {
            let mut assocs = self.shared.assocs.lock().unwrap();
            if assocs.stopped {
                return Err(error(Stage::Prepare, Reason::Revoked));
            }
            if assocs.map.len() >= self.udp_sessions_limit.get()
                || assocs.map.len() >= u16::MAX as usize
            {
                return Err(error(Stage::Prepare, Reason::Capacity));
            }
            let mut candidate = assocs.next_id;
            loop {
                if !assocs.map.contains_key(&candidate) {
                    assocs.next_id = candidate.wrapping_add(1);
                    break;
                }
                candidate = candidate.wrapping_add(1);
            }
            let (tx, rx) = mpsc::channel(ASSOC_QUEUE_CAPACITY);
            assocs.map.insert(candidate, tx);
            (candidate, rx)
        };

        Ok(TuicUdpChannel {
            session: self.clone(),
            assoc_id,
            next_pkt_id: AtomicU16::new(0),
            rx: tokio::sync::Mutex::new(rx),
            dissociated: AtomicBool::new(false),
        })
    }
}

impl Drop for TuicSession {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Outbound logical UDP association (`assoc_id`) over a [`TuicSession`].
pub struct TuicUdpChannel {
    session: Arc<TuicSession>,
    assoc_id: u16,
    next_pkt_id: AtomicU16,
    rx: tokio::sync::Mutex<mpsc::Receiver<AssembledPacket>>,
    dissociated: AtomicBool,
}

impl TuicUdpChannel {
    pub fn assoc_id(&self) -> u16 {
        self.assoc_id
    }

    pub(super) fn dns_generation(&self) -> Option<DnsGeneration> {
        self.session.dns_generation
    }

    pub(super) fn max_payload(&self) -> usize {
        self.session.max_udp_relay_packet_size
    }

    pub fn is_closed(&self) -> bool {
        !self.session.is_ready() || self.dissociated.load(Ordering::Acquire)
    }

    pub async fn send(
        &self,
        target: &Address,
        port: u16,
        payload: &[u8],
    ) -> Result<usize, SendFailure> {
        let not_submitted = |err| SendFailure::new(err, DeliveryState::NotSubmitted);
        if self.is_closed() {
            return Err(not_submitted(error(Stage::Send, Reason::Revoked)));
        }
        let wire_addr = WireAddress::from_address(target, port).map_err(|source| {
            not_submitted(error(Stage::Send, Reason::Protocol).with_source(source))
        })?;
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::AcqRel);

        match self.session.udp_relay_mode {
            UdpRelayMode::Native => {
                let max_pkt_size = self
                    .session
                    .connection
                    .max_datagram_size()
                    .ok_or_else(|| not_submitted(error(Stage::Send, Reason::Unsupported)))?;
                let fragments =
                    fragment_packet(self.assoc_id, pkt_id, wire_addr, payload, max_pkt_size)
                        .map_err(|source| {
                            not_submitted(error(Stage::Send, Reason::Protocol).with_source(source))
                        })?;
                let mut sent = 0usize;
                for frag in fragments {
                    let len = frag.len();
                    self.session
                        .connection
                        .send_datagram(frag.into())
                        .map_err(|mut err| {
                            let delivery = if sent == 0 {
                                DeliveryState::NotSubmitted
                            } else {
                                DeliveryState::Unknown
                            };
                            err.delivery = delivery;
                            SendFailure::new(err, delivery)
                        })?;
                    sent += len;
                }
                Ok(payload.len())
            }
            UdpRelayMode::Quic => {
                let fragments =
                    fragment_packet(self.assoc_id, pkt_id, wire_addr, payload, u16::MAX as usize)
                        .map_err(|source| {
                        not_submitted(error(Stage::Send, Reason::Protocol).with_source(source))
                    })?;
                let mut submitted_any = false;
                for frag in fragments {
                    let mut uni = self
                        .session
                        .connection
                        .open_uni()
                        .await
                        .map_err(|mut err| {
                            let delivery = if submitted_any {
                                DeliveryState::Unknown
                            } else {
                                DeliveryState::NotSubmitted
                            };
                            err.delivery = delivery;
                            SendFailure::new(err, delivery)
                        })?;
                    uni.write_all(&frag).await.map_err(|source| {
                        let delivery = if submitted_any {
                            DeliveryState::Unknown
                        } else {
                            DeliveryState::NotSubmitted
                        };
                        SendFailure::new(
                            error(Stage::Send, Reason::Io).with_source(source),
                            delivery,
                        )
                    })?;
                    uni.finish().map_err(|source| {
                        SendFailure::new(
                            error(Stage::Send, Reason::Io).with_source(source),
                            DeliveryState::Unknown,
                        )
                    })?;
                    submitted_any = true;
                }
                Ok(payload.len())
            }
        }
    }

    pub async fn receive(&self) -> Result<(Address, u16, Vec<u8>), ChannelError> {
        let mut rx = self.rx.lock().await;
        let packet = rx
            .recv()
            .await
            .ok_or_else(|| error(Stage::Receive, Reason::Revoked))?;
        let (address, port) = packet
            .addr
            .into_address_port()
            .map_err(|source| error(Stage::Receive, Reason::Protocol).with_source(source))?;
        Ok((address, port, packet.payload))
    }

    /// Explicitly unregister and send `Dissociate(assoc_id)` on a QUIC uni stream.
    pub async fn retire_async(mut self, deadline: Instant) -> CloseReport {
        let first = !self.dissociated.swap(true, Ordering::AcqRel);
        let removed = self
            .session
            .shared
            .assocs
            .lock()
            .unwrap()
            .map
            .remove(&self.assoc_id);
        drop(removed);
        let rx = self.rx.get_mut();
        rx.close();
        while rx.try_recv().is_ok() {}

        if first && self.session.is_ready() {
            let conn = &self.session.connection;
            let frame = encode_dissociate(self.assoc_id);
            let _ = tokio::time::timeout_at(deadline, async {
                if let Ok(mut uni) = conn.open_uni().await {
                    if uni.write_all(&frame).await.is_ok() {
                        let _ = uni.finish();
                    }
                }
            })
            .await;
        }

        CloseReport {
            released_resources: vec![format!("TUIC original UDP association {}", self.assoc_id)],
            ..Default::default()
        }
    }
}

impl Drop for TuicUdpChannel {
    fn drop(&mut self) {
        let first = !self.dissociated.swap(true, Ordering::AcqRel);
        let removed = self
            .session
            .shared
            .assocs
            .lock()
            .unwrap()
            .map
            .remove(&self.assoc_id);
        drop(removed);
        if first && self.session.is_ready() {
            self.session.shared.queue_dissociate(self.assoc_id);
        }
    }
}

pub(super) fn error(stage: Stage, reason: Reason) -> ChannelError {
    ChannelError::new(stage, reason, Impact::Session)
}
