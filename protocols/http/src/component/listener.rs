//! Standard HTTP inbound source backed by [`StandardTcpInboundFactory`].
use alloc::boxed::Box;
use std::num::NonZeroUsize;
use std::sync::Arc;
use zero_core::request::Destination;
use zero_platform_tokio::contract::{
    component::{
        AcceptedTcpLimits, BuildContext, ComponentFactory, ComponentInstance, ComponentSpec,
        InboundSourceLimits, ResourceAccess,
    },
    context::{HandshakeContext, InboundConnectionFacts},
    inbound::AcceptedRequest,
    lifecycle::BuildError,
    BoxFuture, ChannelError, Impact, Reason, Stage,
};
use zero_transport::runner::{
    StandardTcpInboundFactory, StandardTcpInboundOptions, StandardTcpInboundProtocol,
};

pub struct HttpStandardInbound;

impl StandardTcpInboundProtocol for HttpStandardInbound {
    type Staged = Option<Arc<[u8]>>;
    type Active = Option<Arc<[u8]>>;

    fn default_work_tasks(_staged: &Self::Staged) -> NonZeroUsize {
        NonZeroUsize::new(1).unwrap()
    }

    fn default_work_resources(_staged: &Self::Staged) -> usize {
        0
    }

    fn activate(staged: Self::Staged) -> Result<Self::Active, ChannelError> {
        Ok(staged)
    }

    fn accept(
        active: Self::Active,
        socket: zero_platform_tokio::TokioSocket,
        _resources: Arc<dyn ResourceAccess>,
        _context: HandshakeContext,
    ) -> BoxFuture<'static, Result<AcceptedRequest, ChannelError>> {
        let facts = InboundConnectionFacts::from_stream(&socket);
        let io = Box::pin(socket);
        // This is a real request source, not a business exchange hidden in Control.
        Box::pin(async move {
            Ok(AcceptedRequest::Multiplex(Box::new(
                super::Requests::from_stream(io, facts).with_basic_token(active),
            )))
        })
    }
}

pub struct InboundOptions(StandardTcpInboundOptions<HttpStandardInbound>);

impl InboundOptions {
    pub fn new(
        listen: Destination,
        accepted: AcceptedTcpLimits,
        max_bind_attempts: NonZeroUsize,
    ) -> Result<Self, BuildError> {
        Self::with_basic_token(listen, accepted, max_bind_attempts, None)
    }

    pub fn with_basic_token(
        listen: Destination,
        accepted: AcceptedTcpLimits,
        max_bind_attempts: NonZeroUsize,
        basic_token: Option<&str>,
    ) -> Result<Self, BuildError> {
        if let Some(token) = basic_token {
            crate::validation::validate_basic_token(token).map_err(|source| {
                ChannelError::new(Stage::Prepare, Reason::InvalidConfig, Impact::Component)
                    .with_source(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        source,
                    ))
            })?;
        }
        let identity = basic_token.map_or(&b"http-inbound-v1"[..], str::as_bytes);
        let inner = StandardTcpInboundOptions::new(
            listen,
            basic_token.map(|v| Arc::from(v.as_bytes())),
            identity,
        )
        .with_accepted_limits(accepted, max_bind_attempts, NonZeroUsize::new(1).unwrap());
        Ok(Self(inner))
    }

    pub fn listen(&self) -> &Destination {
        self.0.listen()
    }

    pub fn source_limits(&self) -> InboundSourceLimits {
        self.0.source_limits()
    }

    pub fn with_inbound_source_limits(
        self,
        limits: InboundSourceLimits,
    ) -> Result<Self, ChannelError> {
        self.0.with_inbound_source_limits(limits).map(Self)
    }

    pub fn with_inbound_work_limits(
        self,
        tasks: NonZeroUsize,
        resources: usize,
    ) -> Result<Self, BuildError> {
        if tasks.get() < 1 {
            return Err(ChannelError::new(
                Stage::Prepare,
                Reason::InvalidConfig,
                Impact::Component,
            ));
        }
        self.0
            .with_work_limits_bounded(tasks, resources, 1, 0)
            .map(Self)
    }
}

pub struct InboundFactory;

impl ComponentFactory for InboundFactory {
    type Options = InboundOptions;

    fn describe(&self, options: &InboundOptions) -> ComponentSpec {
        StandardTcpInboundFactory::<HttpStandardInbound>::new().describe(&options.0)
    }

    fn build(
        &self,
        options: Arc<InboundOptions>,
        context: BuildContext,
    ) -> Result<ComponentInstance, BuildError> {
        let inner = Arc::new(options.0.take_into_owned()?);
        StandardTcpInboundFactory::<HttpStandardInbound>::new().build(inner, context)
    }
}
