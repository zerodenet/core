pub mod auth;
pub mod capabilities;
pub mod command;
pub mod control_link;
pub mod device_load;
pub use device_load::*;
pub mod dns;
pub use dns::*;
pub mod endpoint;
pub mod error;
pub mod event;
pub mod flow;
pub mod maintenance;
pub use maintenance::*;
pub mod packet_route;
pub use packet_route::*;
pub mod query;
pub mod request;
pub mod resource_usage;
pub mod response;
pub mod sanitize;
pub mod sink;
pub mod snapshot;
pub mod traffic;
pub mod traits;
pub use traffic::*;

pub use auth::{AuthContext, Permission};
pub use capabilities::{
    AdapterCapability, ApiCapabilities, ApiContractVersions, CapabilityState, ContractVersionRange,
    ProtocolCapability, ProtocolNetworkCapability, SinkCapability,
};
pub use command::{
    CommandRequest, CommandResponse, ConfigApplyCommand, ConfigValidateCommand,
    DiagnosticsDnsCacheCommand, DiagnosticsDnsLookupCommand, DiagnosticsFakeipLookupCommand,
    DiagnosticsProbeOutboundCommand, DiagnosticsProbeTargetCommand,
    DiagnosticsProbeTcpHalfCloseCommand, DiagnosticsTraceRouteCommand, DnsLookupRecordType,
    FakeIpClearCommand, FlowCloseCommand, ModeSetCommand, PolicyProbeCommand, PolicySelectCommand,
    PrincipalRevokeCommand, TunRecoverCommand, TunStartCommand, TunStopCommand,
};
pub use control_link::{ControlLinkPhase, ControlLinkStatus};
pub use endpoint::{
    EndpointCapabilities, EndpointConfiguration, EndpointConfigurationOrigin, EndpointCounters,
    EndpointDetailsSnapshot, EndpointDiagnoseCommand, EndpointDirections, EndpointGetQuery,
    EndpointHealthState, EndpointListQuery, EndpointListSnapshot, EndpointOperationCapability,
    EndpointOperationCommand, EndpointPersistence, EndpointRecovery, EndpointRecoveryPhase,
    EndpointRuntimeState, EndpointSetDirectionsCommand, EndpointSetStateCommand, EndpointSnapshot,
    EndpointSourceFileCapability, EndpointStateSource,
};
pub use error::{ApiError, ApiErrorCode, ErrorDetail};
pub use event::{
    event_type, ApiEvent, EventFilter, EventReplay, PassiveRelayHealthChangedPayload,
    PassiveRelayHealthState, PrincipalRevokedPayload, PublishResult,
};
pub use flow::{
    AuthInfo, EndpointRef, FlowAddressFamilyFallback, FlowConnectionAttempt, FlowEgressContext,
    FlowEventPayload, FlowFailureInfo, FlowNetworkContext, FlowNetworkInterface, FlowOutcome,
    FlowPath, FlowRecord, FlowRecordTiming, FlowResult, FlowRoute, FlowRouteLookup,
    FlowSocketBinding, FlowSource, FlowState, FlowTarget, FlowThroughput, FlowTiming,
    MatchedRuleInfo, Network, PolicyDecision, PolicyProbeCompletedPayload, PolicyProbeMember,
    PolicySelectedPayload, RouteDecision, TargetAddress, TrafficStats, WarningPayload,
};
pub use query::{
    CapabilitiesQuery, CleanupWait, ConfigApplyHealthSnapshot, ConfigQuery, ConfigRollbackStatus,
    DeviceLoadQuery, DiagnosticsQuery, FlowFilter, FlowGetQuery, FlowListQuery, HealthQuery,
    HealthSnapshot, InboundListenerFailureSnapshot, InboundListenerHealthSnapshot,
    InboundListenerRecoveryPhase, InboundListenerRecoverySnapshot, InboundListenerState,
    MetadataBudgetHealthSnapshot, OutboundDeviceCarrierKind, OutboundDeviceDiagnosticsSnapshot,
    OutboundDeviceHealthSnapshot, OutboundDeviceHealthState, OutboundDeviceQuiescenceBlocker,
    OutboundDeviceTimerPhase, PoliciesQuery, PolicyGetQuery, PrincipalFlowsQuery, PrincipalsQuery,
    QueryRequest, QueryResponse, RuntimeQuery, SinkStatusSnapshot, SinksQuery, StatsQuery,
    TunFamilyEgressAvailability, TunFamilyEgressSnapshot, TunLifecyclePhase, TunStatusQuery,
    TunStatusSnapshot,
};
pub use request::ControlRequest;
pub use response::{ApiResponse, EnvelopeError, RawResponse};
pub use sanitize::sanitize_diagnostic_summary;
pub use sink::{
    CallbackEventSink, DeadLetterSink, DeliveryBufferStatus, JsonLineEventSink, MemorySink,
    OutboxCorruptionClass, OutboxRecoveryState, OutboxRecoveryStatus, OutboxStorageStatus,
    RotatingFileSink, SinkDeliveryStatus, SinkManager, SinkStatus, SourceBufferStatus,
};
pub use snapshot::{
    AddressSnapshot, AuthSnapshot, CompletedFlowSnapshot, ConfigSnapshot, FlowSnapshot,
    ListenerSnapshot, ModeSnapshot, OutboundTargetSnapshot, OutboundTrafficStats,
    PolicyMemberSnapshot, PolicySnapshot, PrincipalFlowSnapshot, PrincipalFlowsSnapshot,
    PrincipalSnapshot, PrincipalsSnapshot, RuntimeSnapshot, StatsSnapshot, StatusSnapshot,
    UdpUpstreamStats, UrlTestSelectionSnapshot,
};
pub use traits::{
    ApiAuth, ApiCodec, CommandService, EventSink, EventSource, EventStream, EventStreamReceive,
    QueryService,
};

pub const API_ID: &str = "zero.api.v2";
pub const EVENT_SCHEMA_ID: &str = "zero.event.v2";
/// Product version of the running Zero kernel binary.
pub const KERNEL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Full 40-character lowercase Git commit SHA embedded at build time, if available.
pub const KERNEL_GIT_COMMIT: Option<&str> = option_env!("ZERO_GIT_COMMIT");
/// Rust compilation target triple of the running Zero kernel binary.
pub const KERNEL_TARGET: &str = env!("ZERO_BUILD_TARGET");
/// Normalized target OS (`linux`, `darwin`, `windows`, ...).
pub const KERNEL_TARGET_OS: &str = env!("ZERO_TARGET_OS");
/// Normalized target architecture (`amd64`, `arm64`, ...).
pub const KERNEL_TARGET_ARCH: &str = env!("ZERO_TARGET_ARCH");
/// Normalized target ABI (`gnu`, `musl`, `msvc`, `darwin`, ...).
pub const KERNEL_TARGET_ABI: &str = env!("ZERO_TARGET_ABI");
/// HTTP response header carrying the running kernel version on streaming endpoints (SSE).
pub const VERSION_HTTP_HEADER: &str = "X-Zero-Version";
/// HTTP header carrying the negotiated control API contract identifier.
pub const API_ID_HTTP_HEADER: &str = "X-Zero-Api-Id";
/// HTTP header carrying the running Zero core instance identifier.
pub const CORE_INSTANCE_ID_HTTP_HEADER: &str = "X-Zero-Core-Instance-Id";
/// HTTP header carrying optional caller-configured source identity metadata.
pub const SOURCE_ID_HTTP_HEADER: &str = "X-Zero-Source-Id";
/// gRPC initial response metadata key carrying the running kernel version.
pub const VERSION_GRPC_METADATA: &str = "x-zero-version";
/// gRPC metadata key carrying the negotiated control API contract identifier.
pub const API_ID_GRPC_METADATA: &str = "x-zero-api-id";
/// gRPC metadata key carrying the running Zero core instance identifier.
pub const CORE_INSTANCE_ID_GRPC_METADATA: &str = "x-zero-core-instance-id";
/// gRPC metadata key carrying optional caller-configured source identity metadata.
pub const SOURCE_ID_GRPC_METADATA: &str = "x-zero-source-id";
/// Schema version of the machine-readable capabilities manifest.
pub const CAPABILITIES_CONTRACT_VERSION: u32 = 1;
/// Version of query, command, response-envelope, and event control semantics.
pub const CONTROL_API_VERSION: u32 = 2;
/// Version of the accepted and exported runtime configuration JSON schema.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;
/// Version of the stable API error-code catalog.
pub const ERROR_CODE_CONTRACT_VERSION: u32 = 1;

pub type ApiResult<T> = Result<T, ApiError>;
pub type RawApiEvent = ApiEvent<serde_json::Value>;
