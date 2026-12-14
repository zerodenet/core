//! Authenticated outbound MASQUE QUIC/HTTP3 session supporting both
//! RFC 9298 `CONNECT-UDP` and RFC 9484 `CONNECT-IP` (via `zero-stack`).

use super::driver::{self, ConnectIpDriverParts, DriverArgs};
use super::profile::Profile;
use crate::h3::frame::{
    encode_control_stream_init, encode_data_frame, encode_headers_frame,
    read_control_settings_async, read_data_frame_async, read_headers_async, H3Settings,
    H3_NO_ERROR, UNI_STREAM_CONTROL, UNI_STREAM_QPACK_DECODER, UNI_STREAM_QPACK_ENCODER,
};
use crate::stack_owner::InDriverTcpTaskOwner;
use crate::validation::MasqueMode;
use crate::wire::{
    decode_capsule, destination_host_string, encode_capsule_vec, encode_h3_datagram,
    expand_connect_ip_path, expand_connect_udp_path, header_overhead, quarter_stream_id, varint,
    AssignedAddress, Capsule, IpRoute, RequestedAddress, DEFAULT_CONTEXT_ID,
};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use tokio::time::Instant;
use zero_core::request::{DatagramTargets, Destination};
use zero_core::Address;
use zero_platform_tokio::contract::{
    context::{ConnectFact, ConnectObserver},
    dns::DnsGeneration,
    lifecycle::CloseReport,
    scope::{TaskClass, TaskJoinWitness, TaskRegistrar},
    stream::BoxStream,
    CancellationToken, ChannelError, DeliveryState, Impact, Reason, SendFailure, Stage,
};
use zero_platform_tokio::controlled_datagram::metadata_pool::MetadataPoolOrigin;
use zero_stack::packet::Endpoint;
use zero_stack::{ClientTcpStack, ClientUdpSocket, ClientUdpStack};
use zero_transport::quic::owned::{
    OwnedConnection, OwnedRecvStream, OwnedSendStream, OwnedZeroRttAccepted,
};

const UDP_CHANNEL_QUEUE: usize = 64;
const IP_OUTBOUND_QUEUE: usize = 256;
const MAX_DYNAMIC_UDP_STREAMS_PER_CHANNEL: usize = 64;
const CONTROL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct UdpStreamReaderReg {
    pub qsid: u64,
    pub recv: OwnedRecvStream,
    pub cancel: CancellationToken,
}

struct UdpStreamRoute {
    destination: Destination,
    tx: mpsc::Sender<(Destination, Vec<u8>)>,
    cancel: CancellationToken,
}

pub(super) struct ConnectIpHandle {
    pub tcp: Arc<ClientTcpStack>,
    pub udp: ClientUdpStack,
    pub local_v4: Option<IpAddr>,
    pub local_v6: Option<IpAddr>,
}

pub(super) struct SessionShared {
    udp_streams: Mutex<HashMap<u64, UdpStreamRoute>>,
    udp_reader_tx: mpsc::UnboundedSender<UdpStreamReaderReg>,
    assigned_addresses: Mutex<Vec<AssignedAddress>>,
    advertised_routes: Mutex<Vec<IpRoute>>,
    zero_rtt_outcome: watch::Sender<Option<bool>>,
    stopped: AtomicBool,
}

impl SessionShared {
    fn new() -> (Self, mpsc::UnboundedReceiver<UdpStreamReaderReg>) {
        let (udp_reader_tx, udp_reader_rx) = mpsc::unbounded_channel();
        let (zero_rtt_outcome, _rx) = watch::channel(None);
        (
            Self {
                udp_streams: Mutex::new(HashMap::new()),
                udp_reader_tx,
                assigned_addresses: Mutex::new(Vec::new()),
                advertised_routes: Mutex::new(Vec::new()),
                zero_rtt_outcome,
                stopped: AtomicBool::new(false),
            },
            udp_reader_rx,
        )
    }

    pub(super) fn record_zero_rtt(&self, accepted: bool) {
        let _ = self.zero_rtt_outcome.send_replace(Some(accepted));
    }

    pub(super) fn record_assigned_addresses(&self, addrs: Vec<AssignedAddress>) {
        if !addrs.is_empty() {
            *self
                .assigned_addresses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = addrs;
        }
    }

    pub(super) fn record_advertised_routes(&self, routes: Vec<IpRoute>) {
        if !routes.is_empty() {
            *self
                .advertised_routes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = routes;
        }
    }

    pub(super) fn deliver_udp(&self, qsid: u64, payload: Vec<u8>) {
        let target = {
            let map = self
                .udp_streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.get(&qsid)
                .map(|route| (route.destination.clone(), route.tx.clone()))
        };
        if let Some((dest, tx)) = target {
            let _ = tx.try_send((dest, payload));
        }
    }

    pub(super) fn remove_udp_stream(&self, qsid: u64) {
        let removed = self
            .udp_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&qsid);
        if let Some(route) = removed {
            route.cancel.cancel();
        }
    }

    pub(super) fn close_all(&self) {
        self.stopped.store(true, Ordering::Release);
        let retired = std::mem::take(
            &mut *self
                .udp_streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for (_, route) in retired {
            route.cancel.cancel();
        }
    }
}

/// Pending outbound MASQUE session installed in the pool before HTTP/3 setup completes.
pub struct MasquePendingSession {
    connection: OwnedConnection,
    zero_rtt: Option<OwnedZeroRttAccepted>,
    zero_rtt_pending: bool,
    shared: Arc<SessionShared>,
    udp_reader_rx: Option<mpsc::UnboundedReceiver<UdpStreamReaderReg>>,
    driver_cancel: CancellationToken,
    driver_witness: Option<TaskJoinWitness>,
    mode: MasqueMode,
    authority: String,
    auth_token: Option<String>,
    udp_uri_template: String,
    ip_uri_template: String,
    mtu: u16,
    peer_h3_datagram: bool,
    connect_ip: Option<Arc<ConnectIpHandle>>,
    udp_sessions_limit: NonZeroUsize,
    attempted: bool,
    authenticated: bool,
}

impl MasquePendingSession {
    pub fn prepare(
        connection: OwnedConnection,
        profile: &Profile,
        udp_sessions_limit: NonZeroUsize,
    ) -> Self {
        Self::prepare_with_zero_rtt(connection, None, profile, udp_sessions_limit)
    }

    pub fn prepare_with_zero_rtt(
        connection: OwnedConnection,
        zero_rtt: Option<OwnedZeroRttAccepted>,
        profile: &Profile,
        udp_sessions_limit: NonZeroUsize,
    ) -> Self {
        let zero_rtt_pending = zero_rtt.is_some();
        let (shared, udp_reader_rx) = SessionShared::new();
        Self {
            connection,
            zero_rtt,
            zero_rtt_pending,
            shared: Arc::new(shared),
            udp_reader_rx: Some(udp_reader_rx),
            driver_cancel: CancellationToken::new(),
            driver_witness: None,
            mode: profile.mode(),
            authority: profile.authority(),
            auth_token: profile.auth_token().map(str::to_owned),
            udp_uri_template: profile.udp_uri_template().to_owned(),
            ip_uri_template: profile.ip_uri_template().to_owned(),
            mtu: profile.mtu(),
            peer_h3_datagram: false,
            connect_ip: None,
            udp_sessions_limit,
            attempted: false,
            authenticated: false,
        }
    }

    pub async fn authenticate(
        &mut self,
        _profile: &Profile,
        tasks: &TaskRegistrar,
    ) -> Result<(), ChannelError> {
        if self.attempted {
            return Err(error(Stage::Handshake, Reason::Revoked));
        }
        self.attempted = true;
        self.driver_cancel = tasks.cancellation().child_token();

        // 1. Open HTTP/3 control uni-stream and send MASQUE SETTINGS.
        let mut control_send = self.connection.open_uni().await?;
        let init_bytes = encode_control_stream_init(&H3Settings::masque_default())
            .map_err(|source| error(Stage::Handshake, Reason::Protocol).with_source(source))?;
        control_send
            .write_all(&init_bytes)
            .await
            .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?;

        // 2. Accept peer uni-streams until peer Control stream (0x00) delivers SETTINGS.
        let mut peer_unis = Vec::new();
        let peer_settings = tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, async {
            loop {
                let mut uni = self.connection.accept_uni().await?;
                let Some(stream_type) = varint::read_async(&mut uni)
                    .await
                    .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?
                else {
                    continue;
                };
                match stream_type {
                    UNI_STREAM_CONTROL => {
                        let settings =
                            read_control_settings_async(&mut uni)
                                .await
                                .map_err(|source| {
                                    error(Stage::Handshake, Reason::Protocol).with_source(source)
                                })?;
                        peer_unis.push(uni);
                        return Ok::<H3Settings, ChannelError>(settings);
                    }
                    UNI_STREAM_QPACK_ENCODER | UNI_STREAM_QPACK_DECODER => {
                        peer_unis.push(uni);
                    }
                    _ => {
                        // RFC 9114 §6.2.1: ignore unknown/GREASE uni-streams.
                    }
                }
            }
        })
        .await
        .map_err(|source| error(Stage::Handshake, Reason::Timeout).with_source(source))??;

        if !peer_settings.enable_connect_protocol {
            return Err(error(Stage::Handshake, Reason::Unsupported));
        }
        self.peer_h3_datagram = peer_settings.h3_datagram;

        // 3. If CONNECT-IP is enabled, negotiate the RFC 9484 CONNECT-IP tunnel stream.
        let connect_ip_driver = if self.mode.supports_ip() {
            let parts = self.setup_connect_ip().await?;
            self.connect_ip = Some(parts.handle.clone());
            Some(parts)
        } else {
            None
        };

        // 4. Spawn the single tracked session driver task.
        let driver_conn = self.connection.try_clone()?;
        let udp_reader_rx = self
            .udp_reader_rx
            .take()
            .ok_or_else(|| error(Stage::Prepare, Reason::Revoked))?;
        let driver_args = DriverArgs {
            conn: driver_conn,
            shared: self.shared.clone(),
            cancel: self.driver_cancel.clone(),
            control_send,
            peer_unis,
            peer_h3_datagram: self.peer_h3_datagram,
            udp_reader_rx,
            connect_ip: connect_ip_driver,
            zero_rtt: self.zero_rtt.take(),
        };

        let (_, witness) = tasks
            .spawn_tracked(TaskClass::Auxiliary, driver::run(driver_args))
            .map_err(|source| error(Stage::Prepare, Reason::Capacity).with_source(source))?;

        self.driver_witness = Some(witness);
        self.authenticated = true;
        Ok(())
    }

    async fn setup_connect_ip(&self) -> Result<ConnectIpDriverParts, ChannelError> {
        let path = expand_connect_ip_path(&self.ip_uri_template, "*", "*")
            .map_err(|source| error(Stage::Prepare, Reason::InvalidConfig).with_source(source))?;
        let (mut send, mut recv) = self.connection.open_bi().await?;
        let qsid = quarter_stream_id(u64::from(send.id()));

        let auth_header = self.auth_token.as_ref().map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = vec![
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":scheme", "https"),
            (":authority", &self.authority),
            (":path", &path),
            ("capsule-protocol", "?1"),
        ];
        if let Some(auth) = auth_header.as_deref() {
            headers.push(("authorization", auth));
        }

        let headers_frame = encode_headers_frame(&headers)
            .map_err(|source| error(Stage::Handshake, Reason::Protocol).with_source(source))?;
        send.write_all(&headers_frame)
            .await
            .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?;

        let response =
            tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, read_headers_async(&mut recv))
                .await
                .map_err(|source| error(Stage::Handshake, Reason::Timeout).with_source(source))?
                .map_err(|source| error(Stage::Handshake, Reason::Protocol).with_source(source))?;
        verify_200_status(&response)?;

        // Send RFC 9484 ADDRESS_REQUEST for IPv4 + IPv6 (no preference).
        let req_capsule = Capsule::AddressRequest(vec![
            RequestedAddress {
                request_id: 1,
                ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
            },
            RequestedAddress {
                request_id: 2,
                ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                prefix_len: 0,
            },
        ]);
        let req_bytes = encode_capsule_vec(&req_capsule)
            .map_err(|source| error(Stage::Handshake, Reason::Protocol).with_source(source))?;
        let data_frame = encode_data_frame(&req_bytes)
            .map_err(|source| error(Stage::Handshake, Reason::Protocol).with_source(source))?;
        send.write_all(&data_frame)
            .await
            .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?;

        // Read DATA frames until ADDRESS_ASSIGN delivers at least one local IP.
        let mut capsule_buf = Vec::new();
        let mut assigned: Vec<AssignedAddress> = Vec::new();
        let mut routes: Vec<IpRoute> = Vec::new();

        tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, async {
            while assigned.is_empty() {
                let Some(data) = read_data_frame_async(&mut recv).await.map_err(|source| {
                    error(Stage::Handshake, Reason::Protocol).with_source(source)
                })?
                else {
                    return Err(error(Stage::Handshake, Reason::Protocol));
                };
                capsule_buf.extend_from_slice(&data);
                while let Some((capsule, consumed)) =
                    decode_capsule(&capsule_buf).map_err(|source| {
                        error(Stage::Handshake, Reason::Protocol).with_source(source)
                    })?
                {
                    capsule_buf.drain(..consumed);
                    match capsule {
                        Capsule::AddressAssign(entries) => {
                            if !entries.is_empty() {
                                assigned = entries;
                            }
                        }
                        Capsule::RouteAdvertisement(r) => {
                            routes = r;
                        }
                        _ => {}
                    }
                }
            }
            Ok::<(), ChannelError>(())
        })
        .await
        .map_err(|source| error(Stage::Handshake, Reason::Timeout).with_source(source))??;

        self.shared.record_assigned_addresses(assigned.clone());
        self.shared.record_advertised_routes(routes);

        // Select local addresses compatible with configured MTU (IPv6 requires MTU >= 1280).
        let local_v4 = assigned.iter().find(|a| a.ip.is_ipv4()).map(|a| a.ip);
        let local_v6 = if self.mtu >= 1280 {
            assigned.iter().find(|a| a.ip.is_ipv6()).map(|a| a.ip)
        } else {
            None
        };
        let mut local_ips = Vec::new();
        if let Some(ip) = local_v4 {
            local_ips.push(ip);
        }
        if let Some(ip) = local_v6 {
            local_ips.push(ip);
        }
        if local_ips.is_empty() {
            return Err(error(Stage::Handshake, Reason::InvalidConfig));
        }

        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(IP_OUTBOUND_QUEUE);
        let (task_owner, workers_rx) = InDriverTcpTaskOwner::new();
        let tcp = Arc::new(
            ClientTcpStack::new_output_with_task_owner(
                local_ips.clone(),
                outbound_tx.clone().into(),
                self.mtu,
                task_owner.clone(),
            )
            .map_err(|source| error(Stage::Prepare, Reason::InvalidConfig).with_source(source))?,
        );
        let udp = ClientUdpStack::new(local_ips, outbound_tx, self.mtu).map_err(|source| {
            error(Stage::Prepare, Reason::InvalidConfig)
                .with_source(std::io::Error::other(format!("{source:?}")))
        })?;

        let handle = Arc::new(ConnectIpHandle {
            tcp,
            udp,
            local_v4,
            local_v6,
        });

        Ok(ConnectIpDriverParts {
            qsid,
            send,
            recv,
            leftover_capsule_bytes: capsule_buf,
            outbound_rx,
            workers_rx,
            task_owner,
            handle,
        })
    }

    pub fn finalize(
        mut self,
        origin: Option<MetadataPoolOrigin>,
        dns_generation: Option<DnsGeneration>,
    ) -> (Arc<MasqueSession>, Option<TaskJoinWitness>) {
        let witness = self.driver_witness.clone();
        let session = Arc::new(MasqueSession {
            connection: self.connection,
            shared: self.shared,
            driver_cancel: self.driver_cancel,
            driver_witness: self.driver_witness.take(),
            native_origin: Mutex::new(origin),
            dns_generation,
            mode: self.mode,
            authority: self.authority,
            auth_token: self.auth_token,
            udp_uri_template: self.udp_uri_template,
            mtu: self.mtu,
            peer_h3_datagram: self.peer_h3_datagram,
            connect_ip: self.connect_ip,
            udp_sessions_limit: self.udp_sessions_limit,
            authenticated: self.authenticated,
            zero_rtt_pending: self.zero_rtt_pending,
        });
        (session, witness)
    }

    pub fn request_stop(&self) {
        self.driver_cancel.cancel();
    }

    pub fn stop(&self) {
        self.request_stop();
        self.connection
            .close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
    }
}

/// Active authenticated outbound MASQUE HTTP/3 QUIC session.
pub struct MasqueSession {
    connection: OwnedConnection,
    shared: Arc<SessionShared>,
    driver_cancel: CancellationToken,
    driver_witness: Option<TaskJoinWitness>,
    native_origin: Mutex<Option<MetadataPoolOrigin>>,
    dns_generation: Option<DnsGeneration>,
    mode: MasqueMode,
    authority: String,
    auth_token: Option<String>,
    udp_uri_template: String,
    mtu: u16,
    peer_h3_datagram: bool,
    connect_ip: Option<Arc<ConnectIpHandle>>,
    udp_sessions_limit: NonZeroUsize,
    authenticated: bool,
    zero_rtt_pending: bool,
}

impl MasqueSession {
    pub fn is_ready(&self) -> bool {
        self.authenticated
            && !self.driver_cancel.is_cancelled()
            && !self.shared.stopped.load(Ordering::Acquire)
            && self.connection.close_reason().is_none()
    }

    pub fn mode(&self) -> MasqueMode {
        self.mode
    }

    pub fn assigned_addresses(&self) -> Vec<AssignedAddress> {
        self.shared
            .assigned_addresses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn advertised_routes(&self) -> Vec<IpRoute> {
        self.shared
            .advertised_routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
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

    pub fn driver_witness(&self) -> Option<TaskJoinWitness> {
        self.driver_witness.clone()
    }

    pub fn request_stop(&self) {
        self.driver_cancel.cancel();
    }

    pub fn stop(&self) {
        self.request_stop();
        self.shared.close_all();
        self.connection
            .close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
    }

    /// Establish a TCP stream over RFC 9484 `CONNECT-IP` via `zero_stack::ClientTcpStack`.
    pub async fn open_tcp_stream(
        &self,
        destination: &Destination,
        observer: Option<Arc<dyn ConnectObserver>>,
        session_id: Option<zero_core::component::SessionId>,
    ) -> Result<BoxStream, ChannelError> {
        if !self.is_ready() {
            return Err(error(Stage::Prepare, Reason::Revoked));
        }
        let Some(ip) = self.connect_ip.as_ref() else {
            return Err(error(Stage::Prepare, Reason::Unsupported));
        };
        let dst_ip = match &destination.address {
            Address::Ipv4(octets) => IpAddr::V4(Ipv4Addr::from(*octets)),
            Address::Ipv6(octets) => IpAddr::V6(Ipv6Addr::from(*octets)),
            Address::Domain(_) => {
                return Err(error(Stage::Prepare, Reason::Unsupported));
            }
        };
        let local_ip = match dst_ip {
            IpAddr::V4(_) => ip.local_v4,
            IpAddr::V6(_) => ip.local_v6,
        }
        .ok_or_else(|| error(Stage::Prepare, Reason::Unsupported))?;

        if let Some(observer) = &observer {
            observer.record(session_id, ConnectFact::RequestSubmitted);
        }
        let stream = ip
            .tcp
            .connect(local_ip, SocketAddr::new(dst_ip, destination.port))
            .await
            .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?;
        Ok(Box::pin(stream) as BoxStream)
    }

    /// Open a logical UDP datagram channel backed by `CONNECT-UDP` (RFC 9298) when
    /// mode is `ConnectUdp` or `Both`, or `CONNECT-IP` (RFC 9484) when mode is `ConnectIp`.
    pub async fn open_udp(
        self: &Arc<Self>,
        targets: DatagramTargets,
    ) -> Result<MasqueUdpChannel, ChannelError> {
        if !self.is_ready() {
            return Err(error(Stage::Prepare, Reason::Revoked));
        }

        if self.mode == MasqueMode::ConnectIp {
            let ip = self
                .connect_ip
                .as_ref()
                .ok_or_else(|| error(Stage::Prepare, Reason::Unsupported))?;
            let v4 = ip
                .local_v4
                .map(|addr| ip.udp.bind(addr))
                .transpose()
                .map_err(|source| {
                    error(Stage::Prepare, Reason::Capacity)
                        .with_source(std::io::Error::other(format!("{source:?}")))
                })?;
            let v6 = ip
                .local_v6
                .map(|addr| ip.udp.bind(addr))
                .transpose()
                .map_err(|source| {
                    error(Stage::Prepare, Reason::Capacity)
                        .with_source(std::io::Error::other(format!("{source:?}")))
                })?;
            if v4.is_none() && v6.is_none() {
                return Err(error(Stage::Prepare, Reason::Unsupported));
            }
            return Ok(MasqueUdpChannel {
                session: self.clone(),
                inner: UdpChannelInner::ConnectIp(Arc::new(ConnectIpUdpChannel {
                    v4_sender: v4.as_ref().map(ClientUdpSocket::sender),
                    v6_sender: v6.as_ref().map(ClientUdpSocket::sender),
                    v4_sock: AsyncMutex::new(v4),
                    v6_sock: AsyncMutex::new(v6),
                })),
                closed: AtomicBool::new(false),
            });
        }

        let (incoming_tx, incoming_rx) = mpsc::channel(UDP_CHANNEL_QUEUE);
        let state = Arc::new(ConnectUdpChannelState {
            incoming_tx,
            streams: AsyncMutex::new(ConnectUdpStreamTable::default()),
            max_streams: MAX_DYNAMIC_UDP_STREAMS_PER_CHANNEL.min(self.udp_sessions_limit.get()),
        });

        if let DatagramTargets::Fixed(dest) = targets {
            let entry = self
                .open_connect_udp_stream(&dest, state.incoming_tx.clone())
                .await?;
            let mut table = state.streams.lock().await;
            table.order.push_back(dest.clone());
            table.map.insert(dest, entry);
        }

        Ok(MasqueUdpChannel {
            session: self.clone(),
            inner: UdpChannelInner::ConnectUdp {
                state,
                rx: AsyncMutex::new(incoming_rx),
            },
            closed: AtomicBool::new(false),
        })
    }

    async fn open_connect_udp_stream(
        &self,
        destination: &Destination,
        incoming_tx: mpsc::Sender<(Destination, Vec<u8>)>,
    ) -> Result<ConnectUdpStreamEntry, ChannelError> {
        let host = destination_host_string(&destination.address);
        let path = expand_connect_udp_path(&self.udp_uri_template, &host, destination.port)
            .map_err(|source| error(Stage::Prepare, Reason::InvalidConfig).with_source(source))?;
        let (mut send, mut recv) = self.connection.open_bi().await?;
        let qsid = quarter_stream_id(u64::from(send.id()));

        let auth_header = self.auth_token.as_ref().map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = vec![
            (":method", "CONNECT"),
            (":protocol", "connect-udp"),
            (":scheme", "https"),
            (":authority", &self.authority),
            (":path", &path),
            ("capsule-protocol", "?1"),
        ];
        if let Some(auth) = auth_header.as_deref() {
            headers.push(("authorization", auth));
        }

        let frame = encode_headers_frame(&headers)
            .map_err(|source| error(Stage::Handshake, Reason::Protocol).with_source(source))?;
        send.write_all(&frame)
            .await
            .map_err(|source| error(Stage::Handshake, Reason::Io).with_source(source))?;

        let response =
            tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, read_headers_async(&mut recv))
                .await
                .map_err(|source| error(Stage::Handshake, Reason::Timeout).with_source(source))?
                .map_err(|source| error(Stage::Handshake, Reason::Protocol).with_source(source))?;
        verify_200_status(&response)?;

        let stream_cancel = self.driver_cancel.child_token();
        {
            let mut map = self
                .shared
                .udp_streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.shared.stopped.load(Ordering::Acquire) {
                return Err(error(Stage::Prepare, Reason::Revoked));
            }
            map.insert(
                qsid,
                UdpStreamRoute {
                    destination: destination.clone(),
                    tx: incoming_tx,
                    cancel: stream_cancel.clone(),
                },
            );
        }

        if self
            .shared
            .udp_reader_tx
            .send(UdpStreamReaderReg {
                qsid,
                recv,
                cancel: stream_cancel.clone(),
            })
            .is_err()
        {
            self.shared.remove_udp_stream(qsid);
            return Err(error(Stage::Prepare, Reason::Revoked));
        }

        Ok(ConnectUdpStreamEntry {
            qsid,
            send: Arc::new(AsyncMutex::new(send)),
            cancel: stream_cancel,
        })
    }
}

impl Drop for MasqueSession {
    fn drop(&mut self) {
        self.stop();
    }
}

fn verify_200_status(headers: &[(String, String)]) -> Result<(), ChannelError> {
    let status = headers
        .iter()
        .find(|(k, _)| k == ":status")
        .map(|(_, v)| v.as_str());
    match status {
        Some("200") => Ok(()),
        Some(code) => Err(error(Stage::Handshake, Reason::Protocol).with_source(
            std::io::Error::other(format!("masque server rejected request with HTTP {code}")),
        )),
        None => Err(error(Stage::Handshake, Reason::Protocol)),
    }
}

struct ConnectUdpStreamEntry {
    qsid: u64,
    send: Arc<AsyncMutex<OwnedSendStream>>,
    cancel: CancellationToken,
}

#[derive(Default)]
struct ConnectUdpStreamTable {
    map: HashMap<Destination, ConnectUdpStreamEntry>,
    order: VecDeque<Destination>,
}

struct ConnectUdpChannelState {
    incoming_tx: mpsc::Sender<(Destination, Vec<u8>)>,
    streams: AsyncMutex<ConnectUdpStreamTable>,
    max_streams: usize,
}

struct ConnectIpUdpChannel {
    v4_sender: Option<zero_stack::client_udp::ClientUdpSender>,
    v6_sender: Option<zero_stack::client_udp::ClientUdpSender>,
    v4_sock: AsyncMutex<Option<ClientUdpSocket>>,
    v6_sock: AsyncMutex<Option<ClientUdpSocket>>,
}

enum UdpChannelInner {
    ConnectUdp {
        state: Arc<ConnectUdpChannelState>,
        rx: AsyncMutex<mpsc::Receiver<(Destination, Vec<u8>)>>,
    },
    ConnectIp(Arc<ConnectIpUdpChannel>),
}

/// Outbound logical UDP channel over a [`MasqueSession`] (`CONNECT-UDP` or `CONNECT-IP`).
pub struct MasqueUdpChannel {
    session: Arc<MasqueSession>,
    inner: UdpChannelInner,
    closed: AtomicBool,
}

impl MasqueUdpChannel {
    pub(super) fn dns_generation(&self) -> Option<DnsGeneration> {
        self.session.dns_generation
    }

    pub(super) fn max_payload(&self) -> usize {
        if self.session.mode == MasqueMode::ConnectIp {
            usize::from(self.session.mtu).saturating_sub(48).max(512)
        } else {
            65507
        }
    }

    pub fn is_closed(&self) -> bool {
        !self.session.is_ready() || self.closed.load(Ordering::Acquire)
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
        match &self.inner {
            UdpChannelInner::ConnectUdp { state, .. } => {
                let dest = Destination::new(target.clone(), port);
                let (qsid, send_stream) = {
                    let table = state.streams.lock().await;
                    if let Some(entry) = table.map.get(&dest) {
                        (entry.qsid, entry.send.clone())
                    } else {
                        drop(table);
                        let new_entry = self
                            .session
                            .open_connect_udp_stream(&dest, state.incoming_tx.clone())
                            .await
                            .map_err(not_submitted)?;
                        let mut table = state.streams.lock().await;
                        if let Some(existing) = table.map.get(&dest) {
                            // Another concurrent caller opened the same target.
                            new_entry.cancel.cancel();
                            self.session.shared.remove_udp_stream(new_entry.qsid);
                            (existing.qsid, existing.send.clone())
                        } else {
                            while table.map.len() >= state.max_streams {
                                if let Some(oldest) = table.order.pop_front() {
                                    if let Some(evicted) = table.map.remove(&oldest) {
                                        evicted.cancel.cancel();
                                        self.session.shared.remove_udp_stream(evicted.qsid);
                                    }
                                } else {
                                    break;
                                }
                            }
                            let qsid = new_entry.qsid;
                            let send = new_entry.send.clone();
                            table.order.push_back(dest.clone());
                            table.map.insert(dest, new_entry);
                            (qsid, send)
                        }
                    }
                };

                // Try QUIC datagram first; fall back to RFC 9297 DATAGRAM capsule if oversized or disabled.
                if self.session.peer_h3_datagram {
                    if let Some(max) = self.session.connection.max_datagram_size() {
                        if let Ok(overhead) = header_overhead(qsid, DEFAULT_CONTEXT_ID) {
                            if overhead + payload.len() <= max {
                                let dg = encode_h3_datagram(qsid, DEFAULT_CONTEXT_ID, payload)
                                    .map_err(|source| {
                                        not_submitted(
                                            error(Stage::Send, Reason::Protocol)
                                                .with_source(source),
                                        )
                                    })?;
                                self.session
                                    .connection
                                    .send_datagram(dg.into())
                                    .map_err(not_submitted)?;
                                return Ok(payload.len());
                            }
                        }
                    }
                }

                // Fallback: HTTP/3 DATA frame carrying Capsule::Datagram.
                let capsule = Capsule::Datagram {
                    context_id: DEFAULT_CONTEXT_ID,
                    payload: payload.to_vec(),
                };
                let cap_bytes = encode_capsule_vec(&capsule).map_err(|source| {
                    not_submitted(error(Stage::Send, Reason::Protocol).with_source(source))
                })?;
                let frame = encode_data_frame(&cap_bytes).map_err(|source| {
                    not_submitted(error(Stage::Send, Reason::Protocol).with_source(source))
                })?;
                let mut stream = send_stream.lock().await;
                stream.write_all(&frame).await.map_err(|source| {
                    SendFailure::new(
                        error(Stage::Send, Reason::Io).with_source(source),
                        DeliveryState::Unknown,
                    )
                })?;
                Ok(payload.len())
            }
            UdpChannelInner::ConnectIp(ch) => {
                let dst_ip = match target {
                    Address::Ipv4(octets) => IpAddr::V4(Ipv4Addr::from(*octets)),
                    Address::Ipv6(octets) => IpAddr::V6(Ipv6Addr::from(*octets)),
                    Address::Domain(_) => {
                        return Err(not_submitted(error(Stage::Send, Reason::Unsupported)));
                    }
                };
                let sender = match dst_ip {
                    IpAddr::V4(_) => ch.v4_sender.as_ref(),
                    IpAddr::V6(_) => ch.v6_sender.as_ref(),
                }
                .ok_or_else(|| not_submitted(error(Stage::Send, Reason::Unsupported)))?;
                sender
                    .send_to(payload, Endpoint { ip: dst_ip, port })
                    .await
                    .map_err(|failure| {
                        SendFailure::new(
                            error(Stage::Send, Reason::Io).with_source(std::io::Error::other(
                                format!("connect-ip udp send failed: {:?}", failure.kind),
                            )),
                            DeliveryState::NotSubmitted,
                        )
                    })?;
                Ok(payload.len())
            }
        }
    }

    pub async fn receive(&self) -> Result<(Address, u16, Vec<u8>), ChannelError> {
        match &self.inner {
            UdpChannelInner::ConnectUdp { rx, .. } => {
                let mut rx = rx.lock().await;
                let (dest, payload) = rx
                    .recv()
                    .await
                    .ok_or_else(|| error(Stage::Receive, Reason::Revoked))?;
                Ok((dest.address, dest.port, payload))
            }
            UdpChannelInner::ConnectIp(ch) => {
                let mut v4_guard = ch.v4_sock.lock().await;
                let mut v6_guard = ch.v6_sock.lock().await;
                let dgram = tokio::select! {
                    biased;
                    res = async {
                        match v4_guard.as_mut() {
                            Some(s) => s.recv_from().await,
                            None => std::future::pending().await,
                        }
                    }, if v4_guard.is_some() => res,
                    res = async {
                        match v6_guard.as_mut() {
                            Some(s) => s.recv_from().await,
                            None => std::future::pending().await,
                        }
                    }, if v6_guard.is_some() => res,
                };
                let Some(dgram) = dgram else {
                    return Err(error(Stage::Receive, Reason::Revoked));
                };
                let addr = match dgram.source.ip {
                    IpAddr::V4(v4) => Address::Ipv4(v4.octets()),
                    IpAddr::V6(v6) => Address::Ipv6(v6.octets()),
                };
                Ok((addr, dgram.source.port, dgram.payload))
            }
        }
    }

    pub async fn retire_async(mut self, _deadline: Instant) -> CloseReport {
        self.closed.store(true, Ordering::Release);
        match &mut self.inner {
            UdpChannelInner::ConnectUdp { state, rx } => {
                let mut table = state.streams.lock().await;
                for (_, entry) in table.map.drain() {
                    entry.cancel.cancel();
                    self.session.shared.remove_udp_stream(entry.qsid);
                    if let Ok(mut send) = entry.send.try_lock() {
                        let _ = send.finish();
                    }
                }
                table.order.clear();
                let rx = rx.get_mut();
                rx.close();
                while rx.try_recv().is_ok() {}
            }
            UdpChannelInner::ConnectIp(ch) => {
                if let Some(mut s) = ch.v4_sock.lock().await.take() {
                    let _ = s.close();
                }
                if let Some(mut s) = ch.v6_sock.lock().await.take() {
                    let _ = s.close();
                }
            }
        }
        CloseReport {
            released_resources: vec!["MASQUE outbound UDP channel".to_owned()],
            ..Default::default()
        }
    }
}

impl Drop for MasqueUdpChannel {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let UdpChannelInner::ConnectUdp { state, .. } = &self.inner {
            if let Ok(mut table) = state.streams.try_lock() {
                for (_, entry) in table.map.drain() {
                    entry.cancel.cancel();
                    self.session.shared.remove_udp_stream(entry.qsid);
                }
                table.order.clear();
            }
        }
    }
}

pub(super) fn error(stage: Stage, reason: Reason) -> ChannelError {
    ChannelError::new(stage, reason, Impact::Session)
}
