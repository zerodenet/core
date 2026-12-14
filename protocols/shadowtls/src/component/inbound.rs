//! Hosted ShadowTLS v3 inbound component backed by `StandardTcpInboundFactory`.

use crate::metadata::protocol_type;
use crate::server::{
    accept_shadowtls_v3, HandshakeOutcome, ServerHandshakeConfig, ShadowTlsInboundProfile,
    ShadowTlsInboundProfileUpdate,
};
use crate::stream::ShadowTlsV3Stream;
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use zero_core::request::{Destination, RequestFacts};
use zero_platform_tokio::contract::component::{
    BuildContext, ComponentFactory, ComponentInstance, ComponentSpec, ResourceAccess,
    ResourceDeclaration,
};
use zero_platform_tokio::contract::context::{HandshakeContext, InboundConnectionFacts};
use zero_platform_tokio::contract::inbound::{
    accept_stream, AcceptedRequest, CapturedFallback, ReplyOutcome, StreamReply,
};
use zero_platform_tokio::contract::lifecycle::BuildError;
use zero_platform_tokio::contract::stream::BoxStream;
use zero_platform_tokio::contract::{BoxFuture, ChannelError, Impact, Reason, Stage};
use zero_platform_tokio::TokioSocket;
use zero_traits::{FallbackEndpoint, FallbackRoute};
use zero_transport::runner::{
    StandardTcpInboundFactory, StandardTcpInboundOptions, StandardTcpInboundProtocol,
};

/// Cold/activated listener recipe holding the active user profile, decoy
/// handshake routing table, and authenticated inner detour target.
#[derive(Clone)]
pub struct ShadowTlsInboundListenerRequest {
    profile: ShadowTlsInboundProfile,
    handshake: ServerHandshakeConfig,
    detour: Destination,
}

impl ShadowTlsInboundListenerRequest {
    pub fn new(
        profile: ShadowTlsInboundProfile,
        handshake: ServerHandshakeConfig,
        detour: Destination,
    ) -> Self {
        Self {
            profile,
            handshake,
            detour,
        }
    }

    pub fn with_profile(mut self, profile: ShadowTlsInboundProfile) -> Self {
        self.profile = profile;
        self
    }

    pub fn handshake(&self) -> &ServerHandshakeConfig {
        &self.handshake
    }

    pub fn detour(&self) -> &Destination {
        &self.detour
    }

    pub fn fallback_endpoints(&self) -> Vec<FallbackEndpoint> {
        self.handshake.all_fallback_endpoints()
    }

    pub async fn accept_standard_request(
        self,
        socket: TokioSocket,
        resources: Arc<dyn ResourceAccess>,
        context: HandshakeContext,
    ) -> Result<AcceptedRequest, ChannelError> {
        let mut connection = InboundConnectionFacts::from_stream(&socket);
        let caller = context
            .accepted
            .clone()
            .ok_or_else(|| ChannelError::new(Stage::Prepare, Reason::Revoked, Impact::Session))?;

        let dial_resources = resources.clone();
        let outcome = accept_shadowtls_v3(socket, &self.profile, &self.handshake, move |target| {
            let resources = dial_resources.clone();
            let caller = caller.clone();
            async move {
                resources
                    .open_inbound_stream(caller, target.to_fallback_endpoint())
                    .await
                    .map_err(io::Error::other)
            }
        })
        .await
        .map_err(handshake_error)?;

        match outcome {
            HandshakeOutcome::Fallback {
                stream,
                captured_bytes,
                target,
                ..
            } => {
                let route = FallbackRoute {
                    endpoint: target.to_fallback_endpoint(),
                    proxy_protocol: 0,
                    source: connection.effective_source,
                    destination: connection.local_endpoint,
                };
                let fallback = CapturedFallback::new(
                    route,
                    captured_bytes,
                    stream,
                    self.handshake.max_client_hello_bytes,
                )?;
                Ok(AcceptedRequest::Fallback(Box::new(fallback)))
            }
            HandshakeOutcome::Authenticated { stream, auth, sni } => {
                connection.sni = sni;
                let facts =
                    connection.request(&context, protocol_type(), Some(self.detour), Some(auth))?;
                Ok(AcceptedRequest::Stream(accept_stream(
                    ShadowTlsStreamReply { stream, facts },
                )))
            }
        }
    }
}

pub struct ShadowTlsStandardInbound;

pub type InboundOptions = StandardTcpInboundOptions<ShadowTlsStandardInbound>;

impl ShadowTlsStandardInbound {
    /// Creates cold [`InboundOptions`] with staged credentials and process-keyed identity.
    pub fn options(
        listen: Destination,
        request: ShadowTlsInboundListenerRequest,
        update: ShadowTlsInboundProfileUpdate,
        private_identity: &[u8],
    ) -> InboundOptions {
        StandardTcpInboundOptions::new(listen, (request, update), private_identity)
    }
}

impl StandardTcpInboundProtocol for ShadowTlsStandardInbound {
    type Staged = (
        ShadowTlsInboundListenerRequest,
        ShadowTlsInboundProfileUpdate,
    );
    type Active = ShadowTlsInboundListenerRequest;

    fn default_work_tasks(_staged: &Self::Staged) -> NonZeroUsize {
        NonZeroUsize::new(8).unwrap()
    }

    fn default_work_resources(_staged: &Self::Staged) -> usize {
        8
    }

    fn extra_resources(options: &StandardTcpInboundOptions<Self>) -> Vec<ResourceDeclaration> {
        let endpoints = options
            .map_staged(|(request, _)| request.fallback_endpoints())
            .unwrap_or_default();
        if endpoints.is_empty() {
            Vec::new()
        } else {
            vec![ResourceDeclaration::InboundTargets {
                endpoints,
                max_sockets: options.source_limits().target_sockets,
            }]
        }
    }

    fn activate((request, update): Self::Staged) -> Result<Self::Active, ChannelError> {
        Ok(request.with_profile(update.commit()))
    }

    fn accept(
        active: Self::Active,
        socket: TokioSocket,
        resources: Arc<dyn ResourceAccess>,
        context: HandshakeContext,
    ) -> BoxFuture<'static, Result<AcceptedRequest, ChannelError>> {
        Box::pin(active.accept_standard_request(socket, resources, context))
    }
}

/// Hosted ShadowTLS v3 inbound `ComponentFactory` backed by `StandardTcpInboundFactory`.
pub struct InboundFactory;

impl ComponentFactory for InboundFactory {
    type Options = InboundOptions;

    fn describe(&self, options: &InboundOptions) -> ComponentSpec {
        StandardTcpInboundFactory::<ShadowTlsStandardInbound>::new().describe(options)
    }

    fn build(
        &self,
        options: Arc<InboundOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        StandardTcpInboundFactory::<ShadowTlsStandardInbound>::new().build(options, context)
    }
}

struct ShadowTlsStreamReply {
    stream: ShadowTlsV3Stream<TokioSocket>,
    facts: RequestFacts,
}

impl StreamReply for ShadowTlsStreamReply {
    type Stream = BoxStream;

    fn facts(&self) -> &RequestFacts {
        &self.facts
    }

    async fn respond(self, outcome: ReplyOutcome) -> Result<Option<BoxStream>, ChannelError> {
        match outcome {
            ReplyOutcome::LocalChannelReady => Ok(Some(Box::pin(self.stream))),
            ReplyOutcome::Blocked | ReplyOutcome::UpstreamFailed => Ok(None),
        }
    }
}

fn handshake_error(source: io::Error) -> ChannelError {
    let reason = match source.kind() {
        io::ErrorKind::InvalidData => Reason::Protocol,
        io::ErrorKind::TimedOut => Reason::Timeout,
        _ => Reason::Io,
    };
    ChannelError::new(Stage::Handshake, reason, Impact::Session).with_source(source)
}
