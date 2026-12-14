use std::path::Path;

use zero_platform_tokio::{TcpRelayStream, TokioSocket};
use zero_traits::{GrpcTransportProfile, ServerTlsProfile, WebSocketTransportProfile};
use zero_transport::inbound_stack::InboundStreamStack;
use zero_transport::profile::{OwnedGrpcProfile, OwnedH2Profile, OwnedWebSocketProfile};
use zero_transport::tls::TlsAcceptor;
use zero_transport::RuntimeError;

use super::options::{TrojanInboundOptionsRef, TrojanInboundUserRef};

#[derive(Clone)]
pub struct TrojanInboundListenerRequest {
    profile: crate::inbound::TrojanInboundProfile,
    tls_acceptor: TlsAcceptor,
    tls_material: std::sync::Arc<zero_transport::tls::source::PreparedServer>,
    ws: Option<OwnedWebSocketProfile>,
    grpc: Option<OwnedGrpcProfile>,
    protocol_name: &'static str,
    mux_response_backlog: crate::validation::MuxResponseBacklogPolicy,
}

/// Ordinary TCP is handed to the host without a protocol-created Session.
/// UDP associations and Trojan Mux retain their existing protocol executors.
pub enum TrojanInboundAcceptedRoute {
    Tcp {
        destination: zero_core::request::Destination,
        auth: zero_core::SessionAuth,
        stream: Box<TcpRelayStream>,
    },
    Legacy(Box<crate::mux::TrojanInboundAcceptedStream<TcpRelayStream>>),
}

impl TrojanInboundListenerRequest {
    pub(crate) fn tls_material(
        &self,
    ) -> std::sync::Arc<zero_transport::tls::source::PreparedServer> {
        self.tls_material.clone()
    }
    pub const ERROR_PROTOCOL_NAME: &'static str = "trojan";
    pub const UDP_PROTOCOL: &'static str = "trojan_udp";
    pub const MUX_PROTOCOL: &'static str = "trojan_mux";
    pub const PANIC_MESSAGE: &'static str = "trojan mux task panicked";
    pub const ABORT_ON_END: bool = false;
    pub const READ_ERROR_LOG: &'static str = "trojan mux frame read failed";

    fn new(
        profile: crate::inbound::TrojanInboundProfile,
        tls_material: std::sync::Arc<zero_transport::tls::source::PreparedServer>,
        ws: Option<OwnedWebSocketProfile>,
        grpc: Option<OwnedGrpcProfile>,
        protocol_name: &'static str,
        mux_response_backlog: crate::validation::MuxResponseBacklogPolicy,
    ) -> Self {
        Self {
            profile,
            tls_acceptor: tls_material.acceptor(),
            tls_material,
            ws,
            grpc,
            protocol_name,
            mux_response_backlog,
        }
    }

    fn from_profile_refs<TTls, TWs, TGrpc>(
        source_dir: Option<&Path>,
        profile: crate::inbound::TrojanInboundProfile,
        tls: Option<&TTls>,
        ws: Option<&TWs>,
        grpc: Option<&TGrpc>,
        mux_response_backlog: crate::validation::MuxResponseBacklogPolicy,
    ) -> Result<Self, RuntimeError>
    where
        TTls: ServerTlsProfile + ?Sized,
        TWs: WebSocketTransportProfile + ?Sized,
        TGrpc: GrpcTransportProfile + ?Sized,
    {
        let protocol_name = match (ws, grpc) {
            (Some(_), Some(_)) => {
                return Err(RuntimeError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "trojan: ws and grpc are mutually exclusive",
                )));
            }
            (Some(_), None) => "trojan+ws",
            (None, Some(_)) => "trojan+grpc",
            (None, None) => "trojan",
        };
        Ok(Self::new(
            profile,
            zero_transport::tls::source::PreparedServer::new(
                tls.ok_or_else(|| std::io::Error::other("trojan requires TLS"))?,
                source_dir,
                false,
            )?,
            ws.map(OwnedWebSocketProfile::from_profile),
            grpc.map(OwnedGrpcProfile::from_profile),
            protocol_name,
            mux_response_backlog,
        ))
    }

    pub fn from_options_refs<'a, I, TTls, TWs, TGrpc>(
        source_dir: Option<&Path>,
        options: TrojanInboundOptionsRef<I>,
        tls: Option<&TTls>,
        ws: Option<&TWs>,
        grpc: Option<&TGrpc>,
    ) -> Result<Self, RuntimeError>
    where
        I: IntoIterator<Item = TrojanInboundUserRef<'a>>,
        TTls: ServerTlsProfile + ?Sized,
        TWs: WebSocketTransportProfile + ?Sized,
        TGrpc: GrpcTransportProfile + ?Sized,
    {
        let mux_response_backlog = crate::validation::MuxResponseBacklogPolicy::from_config(
            options.mux_response_backlog_frames,
            options.mux_response_backlog_bytes,
        )
        .map_err(zero_core::Error::Config)?;
        Self::from_profile_refs(
            source_dir,
            crate::inbound::TrojanInboundProfile::from_config_users(options.users),
            tls,
            ws,
            grpc,
            mux_response_backlog,
        )
    }

    pub fn with_profile(mut self, profile: crate::inbound::TrojanInboundProfile) -> Self {
        self.profile = profile;
        self
    }

    pub fn protocol_name(&self) -> &'static str {
        self.protocol_name
    }

    pub fn error_protocol_name(&self) -> &'static str {
        Self::ERROR_PROTOCOL_NAME
    }

    pub async fn accept_route(
        self,
        socket: TokioSocket,
    ) -> Result<crate::mux::TrojanInboundAcceptedStream<TcpRelayStream>, RuntimeError> {
        let stream = self.accept_stream(socket).await?;
        self.profile
            .accept_client_owned(
                crate::inbound::TrojanInbound,
                stream,
                self.mux_response_backlog,
            )
            .await
            .map_err(RuntimeError::from)
    }

    pub async fn accept_standard_route(
        self,
        socket: TokioSocket,
    ) -> Result<TrojanInboundAcceptedRoute, RuntimeError> {
        let mut stream = self.accept_stream(socket).await?;
        let facts = self
            .profile
            .accept_request_facts(crate::inbound::TrojanInbound, &mut stream)
            .await?;
        if facts.network == zero_core::Network::Tcp && !facts.is_mux() {
            Ok(TrojanInboundAcceptedRoute::Tcp {
                destination: facts.destination,
                auth: facts.auth,
                stream: Box::new(stream),
            })
        } else {
            Ok(TrojanInboundAcceptedRoute::Legacy(Box::new(
                crate::mux::TrojanInboundAcceptedStream::from_session_stream(
                    facts.into_legacy_session(),
                    stream,
                    self.mux_response_backlog,
                ),
            )))
        }
    }

    pub async fn accept_standard_request(
        self,
        socket: TokioSocket,
        context: zero_platform_tokio::contract::context::HandshakeContext,
    ) -> Result<
        zero_platform_tokio::contract::inbound::AcceptedRequest,
        zero_platform_tokio::contract::ChannelError,
    > {
        use zero_platform_tokio::contract::{context::InboundConnectionFacts, inbound::*};
        let mut connection = InboundConnectionFacts::from_stream(&socket);
        let caller = context.accepted.as_ref().ok_or_else(|| {
            zero_platform_tokio::contract::ChannelError::new(
                zero_platform_tokio::contract::Stage::Prepare,
                zero_platform_tokio::contract::Reason::Revoked,
                zero_platform_tokio::contract::Impact::Session,
            )
        })?;
        let (mut stream, tls_metadata) =
            zero_transport::inbound_stack::accept_tls_inbound_stream_stack_scoped_with_metadata(
                socket,
                &self.tls_acceptor,
                InboundStreamStack {
                    ws: self.ws.as_ref(),
                    grpc: self.grpc.as_ref(),
                    h2: None::<&OwnedH2Profile>,
                },
                "trojan: ws and grpc are mutually exclusive",
                caller,
            )
            .await
            .map_err(crate::component::inbound::datagram::failure)?;
        connection.verified_client_identity = tls_metadata.verified_client_identity;
        let request = self
            .profile
            .accept_request_facts(crate::inbound::TrojanInbound, &mut stream)
            .await
            .map_err(crate::component::inbound::datagram::failure)?;
        if request.is_mux() {
            let auth = connection
                .bind_client_identity(Some(request.auth))
                .expect("client identity binding preserves Some(SessionAuth)");
            return crate::mux::standard_source(
                stream,
                auth,
                self.mux_response_backlog,
                &context,
                connection,
            );
        }
        let facts = connection.request(
            &context,
            zero_core::ProtocolType::new("trojan"),
            Some(request.destination),
            Some(request.auth),
        )?;
        if request.network == zero_core::Network::Tcp {
            Ok(AcceptedRequest::Stream(accept_stream(
                crate::component::inbound::TcpReply::new(stream, facts)?,
            )))
        } else {
            let sender = connection.effective_source.ok_or_else(|| {
                zero_platform_tokio::contract::ChannelError::new(
                    zero_platform_tokio::contract::Stage::Prepare,
                    zero_platform_tokio::contract::Reason::InvalidConfig,
                    zero_platform_tokio::contract::Impact::Session,
                )
            })?;
            Ok(AcceptedRequest::Datagram(accept_datagram(
                crate::component::inbound::datagram::Reply {
                    stream,
                    facts,
                    sender,
                },
            )))
        }
    }

    async fn accept_stream(&self, socket: TokioSocket) -> Result<TcpRelayStream, RuntimeError> {
        let acceptor = self.tls_material.library_acceptor()?;
        zero_transport::inbound_stack::accept_tls_inbound_stream_stack(
            socket,
            &acceptor,
            InboundStreamStack {
                ws: self.ws.as_ref(),
                grpc: self.grpc.as_ref(),
                h2: None::<&OwnedH2Profile>,
            },
            "trojan: ws and grpc are mutually exclusive",
        )
        .await
    }
}
