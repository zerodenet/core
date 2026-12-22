mod action;
pub mod auth;
mod auth_impact;
mod auto_routes;
mod error;
mod model;
mod validate;

pub use auth::AuthRequirement;
pub use auth_impact::{
    diff_principal_authorization_impact, PrincipalAuthorizationImpact,
    PrincipalAuthorizationProjection,
};
pub use error::ConfigError;
pub use mieru_config::{MieruTrafficPatternConfig, MieruTransportOptions};
pub use model::{
    normalize_host_pattern, parse_control_connect_url, ControlConnectConfig,
    ControlConnectEndpoint, ControlConnectScheme, ControlConnectTlsConfig, EndpointRoleBindingRef,
    UdpReceiveQueueConfig,
};
pub use model::{
    AnytlsUserConfig, ApiConfig, BrowserDialerConfig, ClientTlsConfig, ControlApiConfig,
    ControlGrpcConfig, ControlGrpcTlsConfig, DirectPacketDeviceBackend, DirectPacketDeviceConfig,
    DnsAddressFamilyPolicy, DnsAnswerConfig, DnsCacheConfig, DnsConfig, DnsDispatchRuleConfig,
    DnsPolicyConfig, DnsRcodeConfig, DnsReverseMappingConfig, DnsServerConfig,
    EndpointBindingConfig, EndpointConfig, EndpointProtocolConfig, EventDispatcherConfig,
    EventSinkConfig, ExhaustedDeliveryPolicy, FakeIpConfigRef, FallbackConfig,
    FallbackDestinationConfig, FallbackRuleConfig, FinalMaskConfig, GrpcConfig, H2Config,
    HookConfig, HttpUpgradeConfig, Hysteria2CongestionConfig, Hysteria2MasqueradeConfig,
    Hysteria2MasqueradeResponseConfig, Hysteria2ObfsConfig, Hysteria2QuicConfig,
    Hysteria2TransportConfig, Hysteria2UserConfig, HysteriaCarrierMasqueradeConfig,
    HysteriaTransportConfig, InboundConfig, InboundProtocolConfig, InboundRealityConfig,
    ListenConfig, LoadBalanceStrategy, LogConfig, LogFileConfig, LogRateLimit, MaskItemConfig,
    MaskRangeConfig, MasqueUserConfig, MieruTransport, MieruUserConfig, MkcpConfig, ModeConfig,
    NetworkOptionsConfig, NoiseItemConfig, OutboundAddressFamily, OutboundConfig,
    OutboundDialConfig, OutboundGroupConfig, OutboundGroupKind, OutboundProtocolConfig,
    OutboundRuntimeKind, PortSpecConfig, QuicConfig, QuicParametersConfig, RealityConfig,
    RealityFallbackRateConfig, RealityTargetConfig, ReverseSniffingConfig, RouteActionConfig,
    RouteConfig, RouteModeConfig, RouteRuleConfig, RouteRuleSetConfig, RuleConditionConfig,
    RuleSetConfig, RuleSetFormatConfig, RuleSetSourceType, RuntimeConfig, RuntimeOptionsConfig,
    ShadowsocksUserConfig, ShadowtlsHandshakeConfig, ShadowtlsUserConfig, Socks5UserConfig,
    SplitHttpConfig, SplitHttpDownloadConfig, SplitHttpRangeConfig, SplitHttpXmuxConfig,
    TailscaleSecret, TcpMaskConfig, TcpMaskItemConfig, TlsConfig, TransparentNetwork,
    TrojanUserConfig, TuicUserConfig, TunConfig, UdpHopConfig, UdpMaskConfig, UrlRewriteRule,
    VlessUserConfig, VmessUserConfig, WebSocketConfig, WireguardInboundPeerConfig,
    WireguardPeerConfig, WireguardSecret, DEFAULT_EVENT_LOG_CAPACITY, DEFAULT_LATENCY_TEST_URL,
};
pub use zero_api::CONFIG_SCHEMA_VERSION;

pub use model::{
    ClientTlsOptionsConfig, EchForceQueryConfig, ServerTlsOptionsConfig, TlsBackendConfig,
    TlsCertificateFilesConfig, TlsCertificateUsageConfig, TlsParametersConfig,
};
