//! Hosted AnyTLS TLS inbound component backed by `StandardTcpInboundFactory` + `AcceptedRequest::Multiplex`.

use crate::auth::{read_and_verify_auth, AuthError};
use crate::metadata::protocol_type;
use crate::padding::PaddingFactory;
use crate::server::{AnytlsInboundProfile, AnytlsInboundProfileUpdate};
use crate::session::{SessionHandle, SessionStream};
use crate::uot::{
    detect_uot_version, encode_uot_datagram, read_uot_datagram, UotRequest, UotVersion,
};
use crate::wire::read_socks_addr;
use std::io;
use std::num::NonZeroUsize;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;
use zero_core::request::{DatagramTargets, Destination, RequestFacts};
use zero_core::{InboundUdpDispatch, SessionAuth};
use zero_platform_tokio::contract::component::{
    BuildContext, ComponentFactory, ComponentInstance, ComponentSpec, ResourceAccess,
};
use zero_platform_tokio::contract::context::{
    with_deadline, AcceptContext, HandshakeContext, InboundConnectionFacts,
};
use zero_platform_tokio::contract::datagram::{
    DatagramLimits, DatagramRx, DatagramSession, DatagramTx,
};
use zero_platform_tokio::contract::inbound::{
    accept_datagram, accept_stream, AcceptedRequest, DatagramReply, DatagramReplyResult,
    InboundDatagramEvent, InboundDatagramReceipt, InboundDatagramResponse, InboundDatagramSession,
    InboundHandshake, PendingInbound, ReplyOutcome, RequestMultiplexer, StreamReply,
};
use zero_platform_tokio::contract::lifecycle::{BuildError, ChannelControl, CloseReport};
use zero_platform_tokio::contract::scope::TaskClass;
use zero_platform_tokio::contract::stream::BoxStream;
use zero_platform_tokio::contract::{
    BoxFuture, CancellationToken, ChannelError, CloseReason, DeliveryState, Impact, Reason,
    SendFailure, SendReceipt, Stage,
};
use zero_platform_tokio::TokioSocket;
use zero_traits::ServerTlsProfile;
use zero_transport::runner::{
    StandardTcpInboundFactory, StandardTcpInboundOptions, StandardTcpInboundProtocol,
};
use zero_transport::tls::source::PreparedServer;
use zero_transport::tls::TlsAcceptor;
use zero_transport::RuntimeError;

const DEFAULT_STREAM_BACKLOG: usize = 256;

/// Cold prepared listener recipe holding TLS material and active/staged profile.
#[derive(Clone)]
pub struct AnytlsInboundListenerRequest {
    profile: AnytlsInboundProfile,
    tls_acceptor: TlsAcceptor,
    tls_material: Arc<PreparedServer>,
}

impl AnytlsInboundListenerRequest {
    pub fn from_tls_profile<TTls>(
        source_dir: Option<&Path>,
        tls: &TTls,
        initial_profile: AnytlsInboundProfile,
    ) -> Result<Self, RuntimeError>
    where
        TTls: ServerTlsProfile + ?Sized,
    {
        let tls_material = PreparedServer::new(tls, source_dir, false)?;
        let tls_acceptor = tls_material.acceptor();
        Ok(Self {
            profile: initial_profile,
            tls_acceptor,
            tls_material,
        })
    }

    pub fn from_prepared_server(
        tls_material: Arc<PreparedServer>,
        initial_profile: AnytlsInboundProfile,
    ) -> Self {
        let tls_acceptor = tls_material.acceptor();
        Self {
            profile: initial_profile,
            tls_acceptor,
            tls_material,
        }
    }

    pub fn with_profile(mut self, profile: AnytlsInboundProfile) -> Self {
        self.profile = profile;
        self
    }

    pub fn tls_material(&self) -> Arc<PreparedServer> {
        self.tls_material.clone()
    }

    pub async fn accept_standard_request(
        self,
        socket: TokioSocket,
        context: HandshakeContext,
    ) -> Result<AcceptedRequest, ChannelError> {
        let mut connection = InboundConnectionFacts::from_stream(&socket);
        let caller = context
            .accepted
            .as_ref()
            .ok_or_else(|| ChannelError::new(Stage::Prepare, Reason::Revoked, Impact::Session))?;

        let mut tls_stream =
            zero_transport::inbound_stack::accept_tls_inbound_stream(socket, &self.tls_acceptor)
                .await
                .map_err(handshake_io_error)?;
        connection.verified_client_identity = tls_stream.verified_client_identity();

        let store = self.profile.user_store();
        let authenticated = read_and_verify_auth(&mut tls_stream, &store)
            .await
            .map_err(|err| match err {
                AuthError::InvalidCredentials { .. } => {
                    ChannelError::new(Stage::Handshake, Reason::Protocol, Impact::Session)
                        .with_source(err)
                }
                AuthError::Io(io_err) => handshake_io_error(io_err),
            })?;
        let auth = connection
            .bind_client_identity(Some(authenticated.user.to_session_auth()))
            .expect("client identity binding preserves Some(SessionAuth)");

        let (reader, writer) = tokio::io::split(tls_stream);
        let cancel = context.cancel.child_token();
        let (_session, requests, driver) = SessionHandle::prepare_server(
            reader,
            writer,
            self.profile.padding(),
            cancel.clone(),
            DEFAULT_STREAM_BACKLOG,
        );

        let driver_cancel = cancel.clone();
        caller.spawn(TaskClass::Auxiliary, move |_| async move {
            let _guard = driver_cancel.drop_guard();
            driver.await;
            Ok(())
        })?;

        Ok(AcceptedRequest::Multiplex(Box::new(AnytlsMultiplexer {
            requests,
            auth,
            cancel,
            facts: connection,
        })))
    }
}

pub struct AnytlsStandardInbound;

pub type InboundOptions = StandardTcpInboundOptions<AnytlsStandardInbound>;

impl AnytlsStandardInbound {
    /// Creates cold [`InboundOptions`] with staged credentials/padding and process-keyed identity.
    pub fn options(
        listen: Destination,
        request: AnytlsInboundListenerRequest,
        update: AnytlsInboundProfileUpdate,
        private_identity: &[u8],
    ) -> InboundOptions {
        StandardTcpInboundOptions::new(listen, (request, update), private_identity)
    }
}

impl StandardTcpInboundProtocol for AnytlsStandardInbound {
    type Staged = (AnytlsInboundListenerRequest, AnytlsInboundProfileUpdate);
    type Active = AnytlsInboundListenerRequest;

    fn tls_material(staged: &Self::Staged) -> Vec<Arc<PreparedServer>> {
        vec![staged.0.tls_material()]
    }

    fn activate((request, update): Self::Staged) -> Result<Self::Active, ChannelError> {
        Ok(request.with_profile(update.commit()))
    }

    fn accept(
        active: Self::Active,
        socket: TokioSocket,
        _resources: Arc<dyn ResourceAccess>,
        context: HandshakeContext,
    ) -> BoxFuture<'static, Result<AcceptedRequest, ChannelError>> {
        Box::pin(active.accept_standard_request(socket, context))
    }
}

/// Hosted AnyTLS inbound `ComponentFactory` backed by `StandardTcpInboundFactory`.
pub struct InboundFactory;

impl ComponentFactory for InboundFactory {
    type Options = InboundOptions;

    fn describe(&self, options: &InboundOptions) -> ComponentSpec {
        StandardTcpInboundFactory::<AnytlsStandardInbound>::new().describe(options)
    }

    fn build(
        &self,
        options: Arc<InboundOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        StandardTcpInboundFactory::<AnytlsStandardInbound>::new().build(options, context)
    }
}

struct AnytlsMultiplexer {
    requests: mpsc::Receiver<SessionStream>,
    auth: SessionAuth,
    cancel: CancellationToken,
    facts: InboundConnectionFacts,
}

impl Drop for AnytlsMultiplexer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl RequestMultiplexer for AnytlsMultiplexer {
    fn auth(&self) -> Option<&SessionAuth> {
        Some(&self.auth)
    }

    fn close(&mut self, _reason: &str) {
        self.cancel.cancel();
    }

    fn cancellation(&self) -> Option<CancellationToken> {
        Some(self.cancel.clone())
    }

    fn max_in_flight(&self) -> NonZeroUsize {
        NonZeroUsize::new(DEFAULT_STREAM_BACKLOG).unwrap()
    }

    fn next(
        &mut self,
        context: AcceptContext,
    ) -> BoxFuture<'_, Result<Option<PendingInbound>, ChannelError>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => Ok(None),
                _ = context.cancel.cancelled() => Err(ChannelError::new(
                    Stage::Receive,
                    Reason::Cancelled,
                    Impact::Session,
                )),
                res = with_deadline(context.deadline, self.requests.recv()) => {
                    let maybe_stream = res.map_err(|_| ChannelError::new(
                        Stage::Receive,
                        Reason::Timeout,
                        Impact::Session,
                    ))?;
                    Ok(maybe_stream.map(|stream| {
                        PendingInbound::new(AnytlsStreamHandshake {
                            stream,
                            auth: self.auth.clone(),
                            facts: self.facts.clone(),
                        })
                    }))
                }
            }
        })
    }
}

struct AnytlsStreamHandshake {
    stream: SessionStream,
    auth: SessionAuth,
    facts: InboundConnectionFacts,
}

impl InboundHandshake for AnytlsStreamHandshake {
    async fn complete(
        mut self,
        context: HandshakeContext,
    ) -> Result<AcceptedRequest, ChannelError> {
        let destination = match read_socks_addr(&mut self.stream).await {
            Ok(dest) => dest,
            Err(err) => {
                self.stream.handshake_failure("invalid destination address");
                return Err(handshake_io_error(err));
            }
        };

        if let Some(uot_version) = detect_uot_version(&destination) {
            let (is_connect, connect_dest) = match uot_version {
                UotVersion::V2 => match UotRequest::read_from(&mut self.stream).await {
                    Ok(req) => (req.is_connect, req.destination),
                    Err(err) => {
                        self.stream.handshake_failure("invalid UoT v2 request");
                        return Err(handshake_io_error(err));
                    }
                },
                UotVersion::V1 => (false, destination),
            };
            let facts = self.facts.request(
                &context,
                protocol_type(),
                is_connect.then(|| connect_dest.clone()),
                Some(self.auth),
            )?;
            let sender = self.facts.effective_source.ok_or_else(|| {
                ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Session)
            })?;
            return Ok(AcceptedRequest::Datagram(accept_datagram(
                AnytlsDatagramReply {
                    stream: self.stream,
                    facts,
                    sender,
                    is_connect,
                    connect_dest,
                },
            )));
        }

        let facts = self.facts.request(
            &context,
            protocol_type(),
            Some(destination),
            Some(self.auth),
        )?;
        Ok(AcceptedRequest::Stream(accept_stream(AnytlsStreamReply {
            stream: self.stream,
            facts,
        })))
    }
}

struct AnytlsStreamReply {
    stream: SessionStream,
    facts: RequestFacts,
}

impl StreamReply for AnytlsStreamReply {
    type Stream = BoxStream;

    fn facts(&self) -> &RequestFacts {
        &self.facts
    }

    fn before_reply_reader(&mut self) -> Option<&mut (dyn tokio::io::AsyncRead + Send + Unpin)> {
        Some(&mut self.stream)
    }

    async fn respond(self, outcome: ReplyOutcome) -> Result<Option<BoxStream>, ChannelError> {
        match outcome {
            ReplyOutcome::LocalChannelReady => {
                self.stream.handshake_success();
                Ok(Some(Box::pin(self.stream)))
            }
            ReplyOutcome::Blocked => {
                self.stream.handshake_failure("blocked");
                Ok(None)
            }
            ReplyOutcome::UpstreamFailed => {
                self.stream.handshake_failure("upstream connection failed");
                Ok(None)
            }
        }
    }
}

// ── Inbound UoT v2/v1 Datagram Reply ────────────────────────────────────────

struct DatagramShared {
    cancel: CancellationToken,
    users: AtomicUsize,
    changed: Notify,
}

struct DatagramUse(Arc<DatagramShared>);

impl Drop for DatagramUse {
    fn drop(&mut self) {
        self.0.users.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_waiters();
    }
}

struct InboundDatagramControl(Arc<DatagramShared>);

impl ChannelControl for InboundDatagramControl {
    fn cancel(&self, _reason: CloseReason) {
        self.0.cancel.cancel();
    }

    async fn wait_closed(&mut self, deadline: Instant) -> Result<CloseReport, ChannelError> {
        self.0.cancel.cancel();
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.0.users.load(Ordering::Acquire) == 0 {
                return Ok(CloseReport::default());
            }
            tokio::time::timeout_at(deadline, changed)
                .await
                .map_err(|source| {
                    ChannelError::new(Stage::Close, Reason::Timeout, Impact::Session)
                        .with_source(source)
                })?;
        }
    }
}

struct AnytlsDatagramReply {
    stream: SessionStream,
    facts: RequestFacts,
    sender: std::net::SocketAddr,
    is_connect: bool,
    connect_dest: Destination,
}

impl DatagramReply for AnytlsDatagramReply {
    type Tx = InboundUotTx;
    type Rx = InboundUotRx;
    type Control = InboundDatagramControl;

    fn facts(&self) -> &RequestFacts {
        &self.facts
    }

    async fn respond(
        self,
        outcome: ReplyOutcome,
    ) -> DatagramReplyResult<Self::Tx, Self::Rx, Self::Control> {
        match outcome {
            ReplyOutcome::LocalChannelReady => {
                self.stream.handshake_success();
            }
            ReplyOutcome::Blocked => {
                self.stream.handshake_failure("blocked");
                return Ok(None);
            }
            ReplyOutcome::UpstreamFailed => {
                self.stream.handshake_failure("upstream connection failed");
                return Ok(None);
            }
        }

        let (reader, writer) = tokio::io::split(self.stream);
        let shared = Arc::new(DatagramShared {
            cancel: CancellationToken::new(),
            users: AtomicUsize::new(2),
            changed: Notify::new(),
        });
        let targets = if self.is_connect {
            DatagramTargets::Fixed(self.connect_dest.clone())
        } else {
            DatagramTargets::Multiple
        };
        Ok(Some(InboundDatagramSession {
            negotiation: Default::default(),
            io: DatagramSession {
                tx: InboundUotTx {
                    writer: Some(writer),
                    pending: None,
                    is_connect: self.is_connect,
                    usage: DatagramUse(shared.clone()),
                },
                rx: InboundUotRx {
                    reader: Some(reader),
                    pending: None,
                    sender: self.sender,
                    is_connect: self.is_connect,
                    connect_dest: self.connect_dest,
                    usage: DatagramUse(shared.clone()),
                },
                control: InboundDatagramControl(shared),
                limits: DatagramLimits {
                    max_payload: u16::MAX as usize,
                    targets,
                    queued_bytes: u16::MAX as usize,
                },
            },
        }))
    }
}

type PendingUotWrite = BoxFuture<
    'static,
    (
        WriteHalf<SessionStream>,
        Result<InboundDatagramReceipt, SendFailure>,
    ),
>;

struct InboundUotTx {
    writer: Option<WriteHalf<SessionStream>>,
    pending: Option<PendingUotWrite>,
    is_connect: bool,
    usage: DatagramUse,
}

impl<'a> DatagramTx<InboundDatagramResponse<'a>, InboundDatagramReceipt> for InboundUotTx {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        response: &InboundDatagramResponse<'a>,
    ) -> Poll<Result<InboundDatagramReceipt, SendFailure>> {
        let this = self.get_mut();
        if this.usage.0.cancel.is_cancelled() {
            return Poll::Ready(Err(SendFailure::new(
                ChannelError::new(Stage::Send, Reason::Revoked, Impact::Session),
                DeliveryState::NotSubmitted,
            )));
        }
        if this.pending.is_none() {
            let packet =
                match encode_uot_datagram(this.is_connect, &response.source, response.payload) {
                    Ok(p) => p,
                    Err(err) => {
                        return Poll::Ready(Err(SendFailure::new(
                            io_channel_error(Stage::Send, err),
                            DeliveryState::NotSubmitted,
                        )));
                    }
                };
            let payload_len = response.payload.len();
            let mut writer = this.writer.take().expect("active UoT writer");
            this.pending = Some(Box::pin(async move {
                let res = async {
                    writer.write_all(&packet).await.map_err(|err| {
                        SendFailure::new(io_channel_error(Stage::Send, err), DeliveryState::Unknown)
                    })?;
                    writer.flush().await.map_err(|err| {
                        SendFailure::new(io_channel_error(Stage::Send, err), DeliveryState::Unknown)
                    })?;
                    Ok(InboundDatagramReceipt {
                        payload: SendReceipt::accepted(payload_len),
                        protocol_bytes: packet.len(),
                    })
                }
                .await;
                (writer, res)
            }));
        }
        match this.pending.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((writer, res)) => {
                this.pending = None;
                this.writer = Some(writer);
                Poll::Ready(res)
            }
        }
    }
}

type PendingUotRead = BoxFuture<
    'static,
    (
        ReadHalf<SessionStream>,
        io::Result<Option<(Destination, Vec<u8>)>>,
    ),
>;

struct InboundUotRx {
    reader: Option<ReadHalf<SessionStream>>,
    pending: Option<PendingUotRead>,
    sender: std::net::SocketAddr,
    is_connect: bool,
    connect_dest: Destination,
    usage: DatagramUse,
}

impl DatagramRx<InboundDatagramEvent> for InboundUotRx {
    fn poll_recv(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<InboundDatagramEvent>, ChannelError>> {
        let this = self.get_mut();
        if this.usage.0.cancel.is_cancelled() {
            return Poll::Ready(Ok(None));
        }
        if this.pending.is_none() {
            let mut reader = this.reader.take().expect("active UoT reader");
            let is_connect = this.is_connect;
            let connect_dest = this.connect_dest.clone();
            this.pending = Some(Box::pin(async move {
                let res = read_uot_datagram(&mut reader, is_connect, &connect_dest).await;
                (reader, res)
            }));
        }
        match this.pending.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((reader, res)) => {
                this.pending = None;
                this.reader = Some(reader);
                match res {
                    Ok(Some((dest, payload))) => {
                        Poll::Ready(Ok(Some(InboundDatagramEvent::Packet {
                            dispatch: InboundUdpDispatch::new(
                                protocol_type(),
                                dest.address,
                                dest.port,
                                payload,
                                None,
                            ),
                            sender: this.sender,
                            protocol_bytes: 0,
                        })))
                    }
                    Ok(None) => Poll::Ready(Ok(None)),
                    Err(err) => Poll::Ready(Err(io_channel_error(Stage::Receive, err))),
                }
            }
        }
    }
}

/// Convenience helper for building a `PaddingFactory` from optional raw scheme lines.
pub fn build_inbound_padding(lines: Option<&[String]>) -> Result<PaddingFactory, RuntimeError> {
    let Some(lines) = lines else {
        return Ok(PaddingFactory::default());
    };
    crate::validation::validate_padding_scheme(lines)
        .map_err(|msg| RuntimeError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg)))?;
    let raw = crate::validation::normalize_padding_scheme(lines);
    PaddingFactory::parse(raw.as_bytes()).ok_or_else(|| {
        RuntimeError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid anytls padding scheme",
        ))
    })
}

fn handshake_io_error(source: impl std::error::Error + Send + Sync + 'static) -> ChannelError {
    ChannelError::new(Stage::Handshake, Reason::Io, Impact::Session).with_source(source)
}

fn io_channel_error(stage: Stage, source: io::Error) -> ChannelError {
    ChannelError::new(stage, Reason::Io, Impact::Session).with_source(source)
}
